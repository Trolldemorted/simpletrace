//! Hardware breakpoint (DR0/DR7) management.
//!
//! x86 debug registers fire at instruction-fetch time and do NOT need
//! the target page to be mapped at SET time. The BP fires whenever the
//! CPU eventually executes the configured instruction address, even if
//! the page is mmapped much later. This is what makes HW BPs the right
//! tool for tracing wine-preloader-then-PE: we can arm at EXEC time
//! (when PE .text is not yet mapped), and the BP will fire when the
//! preloader eventually jumps to the entry point.
//!
//! On Linux, debug registers are stored in `task_struct.debug.arch`
//! per-thread. The tracer sets DR0 on the main thread only; wine's
//! CLONE_THREAD workers do not need DR0 since they don't execute
//! PE .text.
//!
//! ## Kernel clear-on-exec
//!
//! `execve` resets DR0-DR7 on Linux x86_64 (verified empirically:
//! `post-exec DR0=0x0 DR7=0x0`). The tracer must therefore re-arm
//! after every PTRACE_EVENT_EXEC for the target pid.
//!
//! ## Lifecycle
//!
//! 1. `arm(pid, addr)` — disable DR7, write DR0 = addr, write DR7 = L0.
//! 2. On SIGTRAP with `si_code == TRAP_HWBKPT (4)` and
//!    `rip == armed_addr` (CPU paused BEFORE the BP instruction):
//!    `disarm(pid)` — disable DR7.
//! 3. On next range: `arm(pid, next_addr)`.
//!
//! ## Errors are fatal
//!
//! `PTRACE_POKEUSER` for DR0/DR7 does not depend on memory mapping, so
//! the only realistic failure mode is `EPERM` (no ptrace permission on
//! the tracee) or kernel rejection. We treat any failure as fatal:
//! log at ERROR level, return Err, let the tracer abort with non-zero
//! exit. There is no silent retry path.

use anyhow::{Context, Result};
use libc::{c_long, c_ulong, pid_t, user};
use nix::sys::ptrace;
use nix::unistd::Pid;
use std::mem::offset_of;

/// Byte offset of `u_debugreg[0]` in `struct user` (x86_64 Linux glibc).
/// Verified by `tests/offset_of_user.c` (848 = 0x350). Computed at
/// compile time from the libc crate's struct layout to avoid
/// hardcoding a magic number.
const DEBUGREG_BASE: usize = offset_of!(user, u_debugreg);

/// Byte offset of `u_debugreg[N]` in `struct user`.
#[inline]
const fn dbreg_offset(n: usize) -> usize {
    DEBUGREG_BASE + n * std::mem::size_of::<c_ulong>()
}

/// State for the single currently-armed HW BP. At most one is armed at
/// any moment.
#[derive(Debug, Default)]
pub struct Breakpoint {
    /// Address currently in DR0 (matches what the CPU will compare at
    /// fetch time). `None` = unarmed. Note that this is the tracer's
    /// record of "I believe DR0 holds this"; the actual CPU DR0 may
    /// have been cleared by an intervening exec. The tracer must
    /// re-arm after every EXEC.
    pub addr: Option<u64>,
}

impl Breakpoint {
    pub fn new() -> Self {
        Self::default()
    }

    /// True iff a BP is currently believed armed.
    pub fn is_armed(&self) -> bool {
        self.addr.is_some()
    }

    /// Drop the BP record without touching the tracee. Use after EXEC,
    /// where the kernel has already cleared DR0/DR7 and writing back
    /// is a no-op. Calling `disarm()` here would attempt a useless
    /// POKEUSER; the result is identical but the syscall is wasted.
    pub fn clear_record(&mut self) {
        self.addr = None;
    }

    /// Disable DR0 by clearing DR7 (L0=0). DR0 itself is left set but
    /// irrelevant. Idempotent. Safe to call when already unarmed.
    pub fn disarm(&mut self, pid: pid_t) -> Result<()> {
        let p = Pid::from_raw(pid);
        ptrace::write_user(p, dbreg_offset(7) as *mut libc::c_void, 0).with_context(|| {
            format!("PTRACE_POKEUSER DR7=0 (disable DR0) failed for pid={pid}")
        })?;
        self.addr = None;
        Ok(())
    }

    /// Set DR0 = addr and enable DR7 (L0=1, R/W0=00 = exec, LEN0=00 =
    /// 1 byte). This is the only path that arms a HW BP.
    ///
    /// The previous arm (if any) is silently overwritten — `arm` is
    /// NOT idempotent at the tracee level: if DR0 is already set to a
    /// different address, calling `arm(new_addr)` while the tracee is
    /// running could fire the old BP. Callers must disarm or CONT the
    /// tracee between arm() calls. The tracer state machine guarantees
    /// this by always calling `disarm` (or BP-fire handling) before
    /// `arm`.
    pub fn arm(&mut self, pid: pid_t, addr: u64) -> Result<()> {
        let p = Pid::from_raw(pid);

        // Step 1: clear DR7 L0 first to avoid spurious fires while we
        // update DR0. If the CPU happens to fetch between steps 1 and
        // 2, no trap fires (DR7=0).
        ptrace::write_user(p, dbreg_offset(7) as *mut libc::c_void, 0).with_context(|| {
            format!("PTRACE_POKEUSER DR7=0 (pre-clear before arm) failed for pid={pid}")
        })?;

        // Step 2: set DR0 to the new address.
        ptrace::write_user(
            p,
            dbreg_offset(0) as *mut libc::c_void,
            addr as c_ulong as c_long,
        )
        .with_context(|| format!("PTRACE_POKEUSER DR0=0x{addr:x} failed for pid={pid}"))?;

        // Step 3: set DR7 = L0 (local enable, exec breakpoint, 1 byte).
        // DR7 layout:
        //   bits 0     L0  = 1 (local DR0 enable)
        //   bits 1     G0  = 0 (no global)
        //   bits 17:16 R/W0 = 00 (instruction execution)
        //   bits 19:18 LEN0 = 00 (1 byte)
        ptrace::write_user(p, dbreg_offset(7) as *mut libc::c_void, 1).with_context(|| {
            format!("PTRACE_POKEUSER DR7=0x1 (enable DR0) failed for pid={pid}")
        })?;

        self.addr = Some(addr);
        Ok(())
    }

    /// True if the given RIP matches the armed BP. With HW BPs, the
    /// CPU traps BEFORE executing the BP instruction, so RIP is exactly
    /// the BP address (no +1 like SW INT3).
    pub fn matches(&self, rip: u64) -> bool {
        match self.addr {
            Some(addr) => rip == addr,
            None => false,
        }
    }
}

/// Read registers from the child.
pub fn getregs(pid: pid_t) -> Result<libc::user_regs_struct> {
    ptrace::getregs(Pid::from_raw(pid)).context("PTRACE_GETREGS failed")
}

/// Read siginfo for the stopped child. Returns the kernel's view of
/// why it stopped (signal, code, faulting address).
pub fn getsiginfo(pid: pid_t) -> Result<libc::siginfo_t> {
    let mut si: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `si` is a valid POD siginfo_t on the stack; ptrace
    // writes through the pointer.
    let r = unsafe {
        libc::ptrace(
            libc::PTRACE_GETSIGINFO,
            pid,
            std::ptr::null_mut::<libc::c_void>(),
            &mut si as *mut _ as *mut libc::c_void,
        )
    };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        return Err(anyhow::anyhow!("PTRACE_GETSIGINFO failed: {e}"));
    }
    Ok(si)
}

/// TRAP_HWBKPT — Linux-specific si_code for hardware-breakpoint traps.
pub const TRAP_HWBKPT: i32 = 4;

/// TRAP_BRKPT — Linux-specific si_code for INT3 (software BP) traps.
#[allow(dead_code)]
pub const TRAP_BRKPT: i32 = 1;

/// TRAP_STEP — Linux-specific si_code for single-step completion.
pub const TRAP_STEP: i32 = 1; // same numeric value as TRAP_BRKPT — distinct semantic

/// Read a single byte at the child's RIP. Returns (byte0, byte1)
/// where byte0 is at RIP and byte1 is at RIP+1. Used during
/// single-step trace to classify instructions.
///
/// Caller must guarantee the page is mapped. After a HW BP fires,
/// the tracee is paused at a valid instruction address, so the
/// surrounding bytes are always readable.
pub fn peek_two_bytes(pid: pid_t, rip: u64) -> Result<(u8, u8)> {
    let aligned = rip & !3;
    let offset = (rip - aligned) as usize;

    let p = Pid::from_raw(pid);
    let word = if (rip & 3) == 0 || (rip & 3) <= 2 {
        ptrace::read(p, aligned as *mut libc::c_void)
            .with_context(|| format!("PTRACE_PEEKDATA failed at 0x{rip:x}"))?
    } else {
        let lo = ptrace::read(p, aligned as *mut libc::c_void)?;
        let hi = ptrace::read(p, (aligned + 4) as *mut libc::c_void)?;
        return Ok((((lo >> 24) & 0xff) as u8, (hi & 0xff) as u8));
    };

    let bytes = word.to_le_bytes();
    let byte0 = bytes[offset];
    let byte1 = bytes.get(offset + 1).copied().unwrap_or(0);
    Ok((byte0, byte1))
}

/// Diagnostic dump: read 16 bytes around `rip` (8 before, 8 at/after),
/// formatting each byte with its address and marking the byte at RIP
/// with `*`. Used to inspect tracee state on signal stops.
pub fn dump_around_rip(pid: pid_t, rip: u64) -> Result<String> {
    let aligned = rip & !3;
    let lo_addr = aligned.wrapping_sub(4);
    let hi_addr = aligned;

    let p = Pid::from_raw(pid);
    let lo = match ptrace::read(p, lo_addr as *mut libc::c_void) {
        Ok(w) => w,
        Err(e) => return Ok(format!("<PEEKDATA 0x{lo_addr:x} failed: {e}>")),
    };
    let hi = match ptrace::read(p, hi_addr as *mut libc::c_void) {
        Ok(w) => w,
        Err(e) => return Ok(format!("<PEEKDATA 0x{hi_addr:x} failed: {e}>")),
    };

    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&lo.to_le_bytes()[..4]);
    bytes[4..].copy_from_slice(&hi.to_le_bytes()[..4]);

    let rip_offset = (rip - lo_addr) as usize;
    debug_assert!(rip_offset < 8);

    let mut s = String::with_capacity(160);
    for (i, b) in bytes.iter().enumerate() {
        let abs_addr = lo_addr + i as u64;
        if i == rip_offset {
            s.push_str(&format!("[{b:02x}@0x{abs_addr:x}*] "));
        } else {
            s.push_str(&format!("{b:02x}@0x{abs_addr:x} "));
        }
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sanity check: the u_debugreg offset matches the value the
    /// tests/offset_of_user.c program prints (848 = 0x350 on
    /// x86_64 Linux glibc).
    #[test]
    fn debugreg_offset_matches_glibc() {
        assert_eq!(
            DEBUGREG_BASE, 848,
            "u_debugreg offset in `struct user` changed — re-verify on this glibc"
        );
    }

    #[test]
    fn dbreg_offsets_are_8_bytes_apart() {
        assert_eq!(dbreg_offset(0), 848);
        assert_eq!(dbreg_offset(1), 856);
        assert_eq!(dbreg_offset(7), 904);
    }
}
