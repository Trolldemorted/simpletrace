//! Thin wrappers over the Windows debug API.
//!
//! While a debug event is being handled, all threads of the target are stopped, so
//! their registers can be changed at will.

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    GetLastError, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, ERROR_ALREADY_EXISTS, ERROR_SEM_TIMEOUT, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
use windows_sys::Win32::System::Threading::*;

use crate::decode::Regs;

/// Trap flag: stop after the next instruction.
pub const TF: u32 = 0x100;
/// Resume flag: do not stop at a breakpoint on the next instruction.
pub const RF: u32 = 0x10000;

fn check(result: i32) -> io::Result<()> {
    match result {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// Which registers to transfer.
#[derive(Debug, Clone, Copy)]
pub enum Part {
    /// All but the breakpoints.
    General = 0x10_0007,
    Flags = 0x10_0001,
    Breakpoints = 0x10_0010,
}

#[repr(align(16))]
struct Aligned(CONTEXT);

pub struct Context(Box<Aligned>);

impl Context {
    pub fn get(thread: HANDLE, part: Part) -> io::Result<Self> {
        let mut context = Self(Box::new(Aligned(unsafe { zeroed() })));
        context.0 .0.ContextFlags = part as u32;
        check(unsafe { GetThreadContext(thread, &mut context.0 .0) })?;
        Ok(context)
    }

    /// Resume at the same place with `set` instead of TF and RF.
    pub fn set_flags(&mut self, thread: HANDLE, set: u32) -> io::Result<()> {
        self.0 .0.ContextFlags = Part::Flags as u32;
        self.0 .0.EFlags = self.0 .0.EFlags & !(TF | RF) | set;
        check(unsafe { SetThreadContext(thread, &self.0 .0) })
    }

    /// `teb`: the 64-bit thread environment block.
    #[rustfmt::skip]
    pub fn regs(&self, teb: u64) -> Regs {
        let c = &self.0 .0;
        Regs {
            rip: c.Rip, rsp: c.Rsp, rax: c.Rax, rbx: c.Rbx, rcx: c.Rcx, rdx: c.Rdx, rsi: c.Rsi, rdi: c.Rdi,
            rbp: c.Rbp, r8: c.R8, r9: c.R9, r10: c.R10, r11: c.R11, r12: c.R12, r13: c.R13, r14: c.R14, r15: c.R15,
            cs: c.SegCs.into(),
            // The 32-bit block lies behind the 64-bit one.
            fs_base: teb + 0x2000,
            gs_base: teb,
        }
    }
}

/// Break on execution of these addresses; 0 = unused.
pub fn set_breakpoints(thread: HANDLE, addresses: [u64; 4]) -> io::Result<()> {
    let mut context = Context::get(thread, Part::Breakpoints)?;
    let c = &mut context.0 .0;
    [c.Dr0, c.Dr1, c.Dr2, c.Dr3] = addresses;
    // R/W and LEN zero; only the local enable bits.
    c.Dr7 = addresses.iter().enumerate().filter(|(_, a)| **a != 0).map(|(i, _)| 1 << (2 * i)).sum();
    c.Dr6 = 0;
    c.ContextFlags = Part::Breakpoints as u32;
    check(unsafe { SetThreadContext(thread, c) })
}

/// Read target memory; returns how many leading bytes of `buf` were filled.
pub fn read_mem(process: HANDLE, addr: u64, buf: &mut [u8]) -> usize {
    let read = |buf: &mut [u8]| {
        let mut n = 0;
        let ok =
            unsafe { ReadProcessMemory(process, addr as *const c_void, buf.as_mut_ptr().cast(), buf.len(), &mut n) };
        if ok != 0 {
            n
        } else {
            0
        }
    };
    match read(buf) {
        // All or nothing: try up to the end of the page.
        0 if addr % 0x1000 + buf.len() as u64 > 0x1000 => read(&mut buf[..(0x1000 - addr % 0x1000) as usize]),
        n => n,
    }
}

/// Read a little-endian integer of `size` (<= 8) bytes.
pub fn read_uint(process: HANDLE, addr: u64, size: usize) -> Option<u64> {
    let mut buf = [0u8; 8];
    (read_mem(process, addr, &mut buf[..size]) == size).then(|| u64::from_le_bytes(buf))
}

/// Clear bits of a 32-bit integer in the target.
pub fn clear_bits(process: HANDLE, addr: u64, bits: u32) -> io::Result<()> {
    let old = read_uint(process, addr, 4).ok_or_else(io::Error::last_os_error)? as u32;
    let new = old & !bits;
    if new == old {
        return Ok(());
    }
    check(unsafe { WriteProcessMemory(process, addr as *const c_void, (&raw const new).cast(), 4, &mut 0) })
}

pub struct Exception {
    pub code: u32,
    pub address: u64,
    /// The accessed address, if it is a memory fault.
    pub accessed: u64,
    pub first_chance: bool,
}

pub enum Event {
    CreateProcess { file: Option<OwnedHandle>, process: HANDLE, thread: HANDLE, teb: u64, base: u64 },
    CreateThread { thread: HANDLE, teb: u64 },
    ExitThread { code: u32 },
    ExitProcess { code: u32 },
    LoadDll { file: Option<OwnedHandle>, base: u64 },
    UnloadDll { base: u64 },
    Exception(Exception),
    DebugString,
    Other,
}

/// Wait for an event: (process, thread, event).
pub fn wait(timeout: Duration) -> io::Result<Option<(u32, u32, Event)>> {
    let mut raw: DEBUG_EVENT = unsafe { zeroed() };
    if unsafe { WaitForDebugEventEx(&mut raw, timeout.as_millis() as u32) } == 0 {
        let e = io::Error::last_os_error();
        return if e.raw_os_error() == Some(ERROR_SEM_TIMEOUT as i32) { Ok(None) } else { Err(e) };
    }
    let own = |handle: HANDLE| (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) });
    // The event's kind tells which member is valid.
    let event = unsafe {
        match raw.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let i = raw.u.CreateProcessInfo;
                Event::CreateProcess {
                    file: own(i.hFile),
                    process: i.hProcess,
                    thread: i.hThread,
                    teb: i.lpThreadLocalBase as u64,
                    base: i.lpBaseOfImage as u64,
                }
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let i = raw.u.CreateThread;
                Event::CreateThread { thread: i.hThread, teb: i.lpThreadLocalBase as u64 }
            }
            EXIT_THREAD_DEBUG_EVENT => Event::ExitThread { code: raw.u.ExitThread.dwExitCode },
            EXIT_PROCESS_DEBUG_EVENT => Event::ExitProcess { code: raw.u.ExitProcess.dwExitCode },
            LOAD_DLL_DEBUG_EVENT => {
                let i = raw.u.LoadDll;
                Event::LoadDll { file: own(i.hFile), base: i.lpBaseOfDll as u64 }
            }
            UNLOAD_DLL_DEBUG_EVENT => Event::UnloadDll { base: raw.u.UnloadDll.lpBaseOfDll as u64 },
            EXCEPTION_DEBUG_EVENT => {
                let i = raw.u.Exception;
                let r = i.ExceptionRecord;
                Event::Exception(Exception {
                    code: r.ExceptionCode as u32,
                    address: r.ExceptionAddress as u64,
                    accessed: if r.NumberParameters >= 2 { r.ExceptionInformation[1] as u64 } else { 0 },
                    first_chance: i.dwFirstChance != 0,
                })
            }
            OUTPUT_DEBUG_STRING_EVENT => Event::DebugString,
            _ => Event::Other,
        }
    };
    Ok(Some((raw.dwProcessId, raw.dwThreadId, event)))
}

/// Resume all threads after an event. `handled`: the target does not get to see the
/// exception.
pub fn resume(process: u32, thread: u32, handled: bool) -> io::Result<()> {
    let status = if handled { DBG_CONTINUE } else { DBG_EXCEPTION_NOT_HANDLED };
    check(unsafe { ContinueDebugEvent(process, thread, status) })
}

pub fn detach(process: u32) -> io::Result<()> {
    check(unsafe { DebugActiveProcessStop(process) })
}

pub fn kill(process: HANDLE) -> io::Result<()> {
    check(unsafe { TerminateProcess(process, 1) })
}

pub fn is_wow64(process: HANDLE) -> io::Result<bool> {
    let mut wow64 = 0;
    check(unsafe { IsWow64Process(process, &mut wow64) })?;
    Ok(wow64 != 0)
}

/// Base of the 64-bit ntdll, which is the same in all processes.
pub fn ntdll() -> u64 {
    unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast()) as u64 }
}

/// Address of an export of the 64-bit ntdll.
pub fn ntdll_export(name: &std::ffi::CStr) -> Option<u64> {
    unsafe { GetProcAddress(ntdll() as _, name.as_ptr().cast()) }.map(|f| f as usize as u64)
}

pub fn this_process() -> HANDLE {
    unsafe { GetCurrentProcess() }
}

/// Path of an open file, with a `\\?\` prefix.
pub fn path_of(file: &OwnedHandle) -> io::Result<String> {
    use std::os::windows::io::AsRawHandle;
    let mut buf = vec![0u16; 0x8000];
    let len = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) };
    if len == 0 || len as usize >= buf.len() {
        return Err(io::Error::last_os_error());
    }
    Ok(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Keeps a target thread and this one on the same core: the two only ever take turns,
/// and the switch between them is several times faster that way.
pub struct Pinned {
    thread: HANDLE,
    masks: (usize, usize),
    _claim: Option<OwnedHandle>,
}

impl Pinned {
    pub fn new(thread: HANDLE) -> Option<Self> {
        let (here, mut ours, mut system) = (unsafe { GetCurrentProcessorNumber() }, 0, 0);
        check(unsafe { GetProcessAffinityMask(this_process(), &mut ours, &mut system) }).ok()?;
        let cores = || (0..usize::BITS).map(|i| (here + i) % usize::BITS).filter(|i| ours >> i & 1 == 1);
        // Two recordings at the same time must not share a core.
        let claimed = cores().find_map(|core| Some((core, Some(claim(core)?))));
        let (core, claim) = claimed.or_else(|| Some((cores().next()?, None)))?;
        unsafe {
            let theirs = SetThreadAffinityMask(thread, 1 << core);
            let ours = if theirs != 0 { SetThreadAffinityMask(GetCurrentThread(), 1 << core) } else { 0 };
            (theirs != 0).then_some(Self { thread, masks: (theirs, ours), _claim: claim })
        }
    }

    /// The target's thread must not have exited.
    pub fn release(self) {
        unsafe { SetThreadAffinityMask(self.thread, self.masks.0) };
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        if self.masks.1 != 0 {
            unsafe { SetThreadAffinityMask(GetCurrentThread(), self.masks.1) };
        }
    }
}

/// None if another simpletrace of this session has the core.
fn claim(core: u32) -> Option<OwnedHandle> {
    let name: Vec<u16> = format!("Local\\simpletrace-core-{core}\0").encode_utf16().collect();
    unsafe {
        let mutex = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        let taken = GetLastError() == ERROR_ALREADY_EXISTS;
        let mutex = (!mutex.is_null()).then(|| OwnedHandle::from_raw_handle(mutex))?;
        (!taken).then_some(mutex)
    }
}

const _: () = assert!(size_of::<usize>() == 8);
