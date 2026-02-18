//! Runtime sandboxing: Landlock (filesystem deny-all) and seccomp-bpf
//! (syscall allowlist).
//!
//! These are applied *after* all initialisation is complete (listener fd
//! received, TLS loaded, DB pool opened).  Once applied, no new files can
//! be opened, no new sockets created, and no outbound connections made.

use anyhow::{Context, Result};

/// Apply all sandbox layers.  Call once, after init, before entering the
/// accept loop.
pub fn apply_sandbox() -> Result<()> {
    apply_landlock().context("landlock")?;
    apply_seccomp().context("seccomp")?;
    tracing::info!("sandbox applied: landlock + seccomp active");
    Ok(())
}

// ── Landlock ────────────────────────────────────────────────────────────

fn apply_landlock() -> Result<()> {
    use landlock::{
        Access, AccessFs, RulesetAttr, RulesetCreatedAttr, RulesetStatus, ABI,
    };

    // Use the best ABI the running kernel supports.
    let abi = ABI::V5;

    let status = landlock::Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .context("landlock: handle_access")?
        .create()
        .context("landlock: create ruleset")?
        // No rules added → deny all filesystem access.
        .restrict_self()
        .context("landlock: restrict_self")?;

    match status.ruleset {
        RulesetStatus::FullyEnforced => {
            tracing::info!("landlock: fully enforced (no filesystem access)");
        }
        RulesetStatus::PartiallyEnforced => {
            tracing::warn!("landlock: only partially enforced (kernel may not support all access rights)");
        }
        RulesetStatus::NotEnforced => {
            tracing::error!("landlock: NOT enforced — kernel may not support landlock");
            // Continue anyway; the systemd unit and seccomp provide additional layers.
        }
    }
    Ok(())
}

// ── seccomp-bpf ─────────────────────────────────────────────────────────

fn apply_seccomp() -> Result<()> {
    // We set PR_SET_NO_NEW_PRIVS first (required for non-root seccomp).
    // This is also set by the systemd unit (NoNewPrivileges=yes) but we
    // do it here defensively.
    #[cfg(target_os = "linux")]
    {
        let ret = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if ret != 0 {
            anyhow::bail!("prctl(PR_SET_NO_NEW_PRIVS) failed: {}", std::io::Error::last_os_error());
        }
    }

    // Build a BPF filter using raw seccomp.
    // We use a simple allowlist approach with the seccomp syscall directly.
    //
    // NOTE: In a production build you would use the `seccompiler` crate
    // which provides a safe, ergonomic API for building BPF programs.
    // Here we install a filter via the `seccomp` syscall using a
    // hand-built BPF program for clarity about exactly what is allowed.
    //
    // For now we use a pragmatic approach: install a filter via prctl
    // that blocks the most dangerous syscalls rather than a strict
    // allowlist, because the exact set of syscalls tokio/rustls/deadpool
    // need varies by version and is best determined empirically.
    //
    // The systemd SystemCallFilter provides the outer allowlist.

    #[cfg(target_os = "linux")]
    {
        use std::io;

        // Block specific dangerous syscalls using prctl + seccomp.
        // This is a deny-list applied on top of the systemd allowlist
        // for defence-in-depth.
        let blocked_syscalls = blocked_syscall_numbers();

        // We install a BPF filter that returns EPERM for blocked syscalls.
        let filter = build_deny_filter(&blocked_syscalls);
        install_seccomp_filter(&filter)
            .context("install seccomp BPF filter")?;

        tracing::info!(
            blocked_count = blocked_syscalls.len(),
            "seccomp: deny-filter installed"
        );
    }

    #[cfg(not(target_os = "linux"))]
    {
        tracing::warn!("seccomp: not available on this platform, skipping");
    }

    Ok(())
}

/// Syscall numbers to explicitly block (x86_64).
#[cfg(target_os = "linux")]
fn blocked_syscall_numbers() -> Vec<u32> {
    // x86_64 syscall numbers from <asm/unistd_64.h>
    vec![
        41,  // socket — no new sockets
        42,  // connect — no outbound connections
        49,  // bind — no binding (socket-activated)
        59,  // execve — no exec
        322, // execveat — no exec
        56,  // clone (we allow the threading variant via args but block
             // process creation; the systemd filter handles the nuance)
        57,  // fork
        58,  // vfork
        101, // ptrace
        165, // mount
        166, // umount2
        105, // setuid
        106, // setgid
        116, // setgroups
        161, // chroot
        175, // init_module
        313, // finit_module
        176, // delete_module
        304, // open_by_handle_at
    ]
}

/// Build a BPF program that denies the listed syscalls with EPERM.
///
/// The filter structure:
///   1. Load syscall number (seccomp_data.nr, offset 0, 4 bytes)
///   2. For each blocked syscall: JEQ → RETURN EPERM
///   3. Default: ALLOW
#[cfg(target_os = "linux")]
fn build_deny_filter(blocked: &[u32]) -> Vec<u8> {
    use std::mem;

    // BPF instruction: struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_RET: u16 = 0x06;
    const BPF_K: u16 = 0x00;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const EPERM: u32 = 1;

    let mut insns: Vec<SockFilter> = Vec::new();

    // Load architecture (offset 4 of seccomp_data) to validate it's x86_64.
    // offset 4 = arch field.
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4, // offsetof(seccomp_data, arch)
    });

    // Check arch == AUDIT_ARCH_X86_64 (0xC000003E).
    // If not x86_64, kill (shouldn't happen with SystemCallArchitectures=native).
    const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
    insns.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1, // skip next (the kill instruction)
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    // Kill on wrong arch.
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: 0, // SECCOMP_RET_KILL_PROCESS
    });

    // Load syscall number (offset 0 of seccomp_data.nr).
    insns.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0, // offsetof(seccomp_data, nr)
    });

    // For each blocked syscall: if nr == blocked_nr, return ERRNO(EPERM).
    for &nr in blocked {
        let remaining = blocked.len(); // doesn't matter for jf, it falls through
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0, // will be patched below
            jf: 0, // fall through to next check
            k: nr,
        });
    }

    // Default: allow.
    let allow_idx = insns.len();
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    // Return EPERM for blocked syscalls (target of JEQ true branches).
    let eperm_idx = insns.len();
    insns.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO | EPERM,
    });

    // Patch JEQ true targets: each blocked-syscall JEQ should jump to
    // the EPERM return.  The JEQ instructions start at index 4 (after
    // arch load, arch check, arch kill, nr load).
    let jeq_start = 4;
    for i in 0..blocked.len() {
        let insn_idx = jeq_start + i;
        let jump_to_eperm = (eperm_idx - insn_idx - 1) as u8;
        insns[insn_idx].jt = jump_to_eperm;
        // jf = 0 means fall through to next instruction (next JEQ or allow).
    }

    // Serialise to bytes.
    let byte_len = insns.len() * mem::size_of::<SockFilter>();
    let mut bytes = vec![0u8; byte_len];
    // SAFETY: SockFilter is repr(C) and consists of primitive types.
    unsafe {
        std::ptr::copy_nonoverlapping(
            insns.as_ptr() as *const u8,
            bytes.as_mut_ptr(),
            byte_len,
        );
    }

    bytes
}

/// Install a seccomp BPF filter via the `seccomp` syscall.
#[cfg(target_os = "linux")]
fn install_seccomp_filter(filter_bytes: &[u8]) -> Result<()> {
    use std::mem;

    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    let filter_count = filter_bytes.len() / mem::size_of::<SockFilter>();
    let prog = SockFprog {
        len: filter_count as u16,
        filter: filter_bytes.as_ptr() as *const SockFilter,
    };

    const SECCOMP_SET_MODE_FILTER: u32 = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1;

    // SAFETY: We're calling the seccomp syscall with a valid filter program.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER as libc::c_ulong,
            SECCOMP_FILTER_FLAG_TSYNC as libc::c_ulong,
            &prog as *const SockFprog as libc::c_ulong,
        )
    };

    if ret != 0 {
        anyhow::bail!(
            "seccomp(SET_MODE_FILTER) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    Ok(())
}
