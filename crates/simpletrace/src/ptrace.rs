//! Thin wrappers over ptrace(2). Errors are `io::Error`, so callers can tell a
//! vanished tracee (ESRCH) from a real failure.
//!
//! Breakpoints use the x86 debug registers: they fire on instruction fetch and
//! need no mapped page when armed, so an anchor can be set right after `execve`,
//! long before wine maps the PE. `execve` clears them, and every thread has its own.

use std::io;
use std::mem::{offset_of, zeroed};

use libc::{c_long, c_uint, c_void, pid_t};

/// si_code of a debug-register trap.
pub const TRAP_HWBKPT: i32 = 4;

const DEBUGREG: usize = offset_of!(libc::user, u_debugreg);

unsafe fn request(req: c_uint, pid: pid_t, addr: usize, data: usize) -> io::Result<c_long> {
    match libc::ptrace(req, pid, addr as *mut c_void, data as *mut c_void) {
        -1 => Err(io::Error::last_os_error()),
        r => Ok(r),
    }
}

pub fn traceme() -> io::Result<()> {
    unsafe { request(libc::PTRACE_TRACEME, 0, 0, 0) }.map(drop)
}

const OPTIONS: i32 = libc::PTRACE_O_TRACEFORK
    | libc::PTRACE_O_TRACEVFORK
    | libc::PTRACE_O_TRACECLONE
    | libc::PTRACE_O_TRACEEXEC
    | libc::PTRACE_O_TRACESYSGOOD;

pub fn set_options(pid: pid_t) -> io::Result<()> {
    unsafe { request(libc::PTRACE_SETOPTIONS, pid, 0, OPTIONS as usize) }.map(drop)
}

/// Have the kernel kill `pid` if the tracer dies without cleaning up: left
/// alone, it would trap on a stale breakpoint.
pub fn kill_on_exit(pid: pid_t) -> io::Result<()> {
    let options = OPTIONS | libc::PTRACE_O_EXITKILL;
    unsafe { request(libc::PTRACE_SETOPTIONS, pid, 0, options as usize) }.map(drop)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resume {
    Cont,
    Step,
    /// Continue to the next syscall entry or exit.
    Syscall,
    Detach,
}

/// Resume a stopped tracee, delivering `signal` (0 = none).
pub fn resume(pid: pid_t, how: Resume, signal: i32) -> io::Result<()> {
    let req = match how {
        Resume::Cont => libc::PTRACE_CONT,
        Resume::Step => libc::PTRACE_SINGLESTEP,
        Resume::Syscall => libc::PTRACE_SYSCALL,
        Resume::Detach => libc::PTRACE_DETACH,
    };
    unsafe { request(req, pid, 0, signal as usize) }.map(drop)
}

pub fn regs(pid: pid_t) -> io::Result<libc::user_regs_struct> {
    unsafe {
        let mut regs: libc::user_regs_struct = zeroed();
        request(libc::PTRACE_GETREGS, pid, 0, &mut regs as *mut _ as usize)?;
        Ok(regs)
    }
}

pub fn siginfo(pid: pid_t) -> io::Result<libc::siginfo_t> {
    unsafe {
        let mut si: libc::siginfo_t = zeroed();
        request(libc::PTRACE_GETSIGINFO, pid, 0, &mut si as *mut _ as usize)?;
        Ok(si)
    }
}

pub fn si_code(pid: pid_t) -> io::Result<i32> {
    siginfo(pid).map(|si| si.si_code)
}

const SIGTRAP_BIT: u64 = 1 << (libc::SIGTRAP - 1);

/// Block or unblock SIGTRAP for a stopped tracee; returns whether it was blocked.
pub fn block_sigtrap(pid: pid_t, block: bool) -> io::Result<bool> {
    let mut old = 0u64;
    unsafe { request(libc::PTRACE_GETSIGMASK, pid, size_of::<u64>(), &mut old as *mut u64 as usize) }?;
    let was = old & SIGTRAP_BIT != 0;
    if was != block {
        let new = old ^ SIGTRAP_BIT;
        unsafe { request(libc::PTRACE_SETSIGMASK, pid, size_of::<u64>(), &new as *const u64 as usize) }?;
    }
    Ok(was)
}

fn status_field(pid: pid_t, name: &str) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|l| Some(l.strip_prefix(name)?.trim().to_string()))
}

fn has_signal(pid: pid_t, set: &str, signal: i32) -> bool {
    status_field(pid, set)
        .and_then(|mask| u64::from_str_radix(&mask, 16).ok())
        .is_some_and(|mask| mask >> (signal - 1) & 1 == 1)
}

/// Whether the tracee has a handler for `signal`.
pub fn catches(pid: pid_t, signal: i32) -> bool {
    has_signal(pid, "SigCgt:", signal)
}

/// Whether `signal` was sent to this very thread and is still to come.
pub fn is_pending(pid: pid_t, signal: i32) -> bool {
    has_signal(pid, "SigPnd:", signal)
}

pub fn is_zombie(pid: pid_t) -> bool {
    status_field(pid, "State:").is_none_or(|state| state.starts_with('Z'))
}

/// Payload of a fork/clone event: the new child's pid.
pub fn event_msg(pid: pid_t) -> io::Result<pid_t> {
    unsafe {
        let mut msg: libc::c_ulong = 0;
        request(libc::PTRACE_GETEVENTMSG, pid, 0, &mut msg as *mut _ as usize)?;
        Ok(msg as pid_t)
    }
}

/// Read tracee memory; returns how many leading bytes of `buf` were filled.
pub fn read_mem(pid: pid_t, addr: u64, buf: &mut [u8]) -> usize {
    // One syscall in the common case. It fails across the end of a mapping, on
    // execute-only pages and under some seccomp profiles; PEEKDATA then sorts
    // out what is readable.
    let len = buf.len();
    let local = libc::iovec { iov_base: buf.as_mut_ptr().cast(), iov_len: len };
    let remote = libc::iovec { iov_base: addr as *mut c_void, iov_len: len };
    if unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) } == len as isize {
        return len;
    }
    let mut done = 0;
    while done < buf.len() {
        let Some(at) = addr.checked_add(done as u64) else { break };
        let skip = (at % 8) as usize;
        // PEEKDATA returns the word itself, so -1 is only an error if errno says so.
        let word = unsafe {
            *libc::__errno_location() = 0;
            let w = libc::ptrace(libc::PTRACE_PEEKDATA, pid, (at - skip as u64) as *mut c_void, 0usize);
            if w == -1 && *libc::__errno_location() != 0 {
                break;
            }
            w.to_le_bytes()
        };
        let n = (8 - skip).min(buf.len() - done);
        buf[done..done + n].copy_from_slice(&word[skip..skip + n]);
        done += n;
    }
    done
}

/// Read a little-endian integer of `size` (<= 8) bytes.
pub fn read_uint(pid: pid_t, addr: u64, size: usize) -> Option<u64> {
    let mut buf = [0u8; 8];
    (read_mem(pid, addr, &mut buf[..size]) == size).then(|| u64::from_le_bytes(buf))
}

/// Trap flag in EFLAGS.
const TF: u64 = 0x100;

/// Clear the trap flag in the EFLAGS register if ptrace reports it as set.
///
/// The kernel hides (and later removes) the flag it sets for single-stepping,
/// but forgets that it owns it once a `popf` or `iret` was stepped over. From
/// then on the flag is reported here and would outlive the stepping.
pub fn clear_trap_flag(pid: pid_t, regs: &libc::user_regs_struct) -> io::Result<()> {
    if regs.eflags & TF == 0 {
        return Ok(());
    }
    let offset = offset_of!(libc::user, regs) + offset_of!(libc::user_regs_struct, eflags);
    unsafe { request(libc::PTRACE_POKEUSER, pid, offset, (regs.eflags & !TF) as usize) }.map(drop)
}

/// Clear the trap flag in the EFLAGS image stored at `addr`.
pub fn clear_stored_trap_flag(pid: pid_t, addr: u64) -> io::Result<()> {
    let (aligned, shift) = (addr - addr % 8, (addr % 8) * 8);
    let mut word = [0; 8];
    if read_mem(pid, aligned, &mut word) != 8 {
        return Err(io::Error::from_raw_os_error(libc::EIO));
    }
    let word = u64::from_le_bytes(word) & !(TF << shift);
    unsafe { request(libc::PTRACE_POKEDATA, pid, aligned as usize, word as usize) }.map(drop)
}

fn write_debugreg(pid: pid_t, n: usize, value: u64) -> io::Result<()> {
    unsafe { request(libc::PTRACE_POKEUSER, pid, DEBUGREG + n * 8, value as usize) }.map(drop)
}

pub fn disarm(pid: pid_t) -> io::Result<()> {
    write_debugreg(pid, 7, 0)
}

/// Make a running thread stop with SIGSTOP.
pub fn interrupt(process: pid_t, thread: pid_t) -> io::Result<()> {
    match unsafe { libc::syscall(libc::SYS_tgkill, process, thread, libc::SIGSTOP) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// All threads and processes that this process traces, as (process, thread).
/// Of processes other than `target`, only the main thread is looked at.
pub fn tracees(target: pid_t) -> Vec<(pid_t, pid_t)> {
    let ids = |path: &str| -> Vec<pid_t> {
        let entries = std::fs::read_dir(path).into_iter().flatten().flatten();
        entries.filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
    };
    let me = std::process::id().to_string();
    let threads = ids(&format!("/proc/{target}/task")).into_iter().map(|thread| (target, thread));
    let processes = ids("/proc").into_iter().filter(|&p| p != target).map(|p| (p, p));
    let traced = |pid| status_field(pid, "TracerPid:").as_ref() == Some(&me) && !is_zombie(pid);
    threads.chain(processes).filter(|&(_, thread)| traced(thread)).collect()
}

/// Break on execution of `addr`: DR7 = L0, with R/W0 and LEN0 zero.
pub fn arm(pid: pid_t, addr: u64) -> io::Result<()> {
    disarm(pid)?;
    write_debugreg(pid, 0, addr)?;
    write_debugreg(pid, 7, 1)
}

#[cfg(test)]
mod tests {
    #[test]
    fn debugreg_offset_matches_glibc() {
        assert_eq!(super::DEBUGREG, 848);
    }
}
