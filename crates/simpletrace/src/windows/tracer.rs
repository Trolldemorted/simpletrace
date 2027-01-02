//! The debug event loop and range state machine. See the Linux one for the states.
//!
//! What is special about Windows:
//!
//! * A fault sets the resume flag, which hides a breakpoint on the first instruction
//!   of the exception dispatcher, and clears the trap flag. Therefore the breakpoint
//!   is on the second one.
//! * When the kernel starts a thread, or interrupts one for an exception handler or an
//!   APC, it saves a CONTEXT that is restored later, with the debug registers. They may
//!   have changed since: a START would get lost, or an old one come back, even after the
//!   tracer has detached. So that part is removed from every CONTEXT at the first
//!   opportunity, in all threads. Of a 32-bit program, only the 32-bit CONTEXTs matter.
//! * `NtContinue` replaces the trap flag. Stepping goes on at the address that it
//!   returns to.
//! * 32-bit programs run on top of a 64-bit layer (WoW64). Both are stepped alike.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use iced_x86::{Decoder, DecoderOptions};
use simpletrace_common::anchor::symbol_offset;
use simpletrace_common::status::{RangeState, TargetState};
use simpletrace_common::{Event, UNRESOLVED};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;

use crate::cli::{Anchor, Args, TraceRange};
use crate::decode::{self, Op};
use crate::modules::{image_size, Module, ModuleMap};
use crate::output;
use crate::phases::Phases;
use crate::status::{Report, Stop};
use crate::windows::debug::{self, Context, Exception, Part, Pinned, RF, TF};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub fn install_ctrl_handler() -> io::Result<()> {
    unsafe extern "system" fn interrupt(_: u32) -> i32 {
        INTERRUPTED.store(true, Ordering::Relaxed);
        1
    }
    match unsafe { SetConsoleCtrlHandler(Some(interrupt), 1) } {
        0 => Err(io::Error::last_os_error()),
        _ => Ok(()),
    }
}

/// STATUS_SINGLE_STEP and STATUS_WX86_SINGLE_STEP; breakpoints raise them, too.
const SINGLE_STEP: [u32; 2] = [0x8000_0004, 0x4000_001e];
/// STATUS_BREAKPOINT and STATUS_WX86_BREAKPOINT.
const BREAKPOINT: [u32; 2] = [0x8000_0003, 0x4000_001f];

/// Exceptions that the CPU raises, and that recur if their cause is not removed.
/// Others, like those of C++, may well come from one place any number of times.
const FAULTS: [(u32, &str); 18] = [
    (0x8000_0001, "GUARD_PAGE"),
    (0x8000_0002, "DATATYPE_MISALIGNMENT"),
    (0x8000_0003, "BREAKPOINT"),
    (0x8000_0004, "SINGLE_STEP"),
    (0x4000_001f, "BREAKPOINT"),
    (0x4000_001e, "SINGLE_STEP"),
    (0xc000_0005, "ACCESS_VIOLATION"),
    (0xc000_0006, "IN_PAGE_ERROR"),
    (0xc000_001d, "ILLEGAL_INSTRUCTION"),
    (0xc000_008d, "FLT_DENORMAL_OPERAND"),
    (0xc000_008e, "FLT_DIVIDE_BY_ZERO"),
    (0xc000_008f, "FLT_INEXACT_RESULT"),
    (0xc000_0090, "FLT_INVALID_OPERATION"),
    (0xc000_0091, "FLT_OVERFLOW"),
    (0xc000_0092, "FLT_STACK_CHECK"),
    (0xc000_0094, "INT_DIVIDE_BY_ZERO"),
    (0xc000_0095, "INT_OVERFLOW"),
    (0xc000_0096, "PRIV_INSTRUCTION"),
];

/// Without the `EXCEPTION_` of winnt.h.
fn exception_name(code: u32) -> String {
    const OTHERS: [(u32, &str); 5] = [
        (0xc000_0008, "INVALID_HANDLE"),
        (0xc000_00fd, "STACK_OVERFLOW"),
        (0xc000_0374, "HEAP_CORRUPTION"),
        (0xc000_0409, "FAIL_FAST"),
        (0xe06d_7363, "CPP_EXCEPTION"),
    ];
    match FAULTS.iter().chain(&OTHERS).find(|(c, _)| *c == code) {
        Some((_, name)) => name.to_string(),
        None => format!("0x{code:08x}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Tracing,
    Done,
}

/// How the traced thread gets through the 64-bit layer of a 32-bit program with
/// `--skip-wow64`. `back`: where it goes on in 32-bit code, 0 if unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layer {
    /// In recorded code: stepping.
    Stepped,
    /// Running freely.
    Free { back: u64 },
    /// Running freely, to the exception dispatcher first.
    Dispatching { back: u64 },
}

struct Thread {
    handle: HANDLE,
    teb: u64,
    /// What the debug registers hold; None if that is not certain.
    breakpoints: Option<[u64; 4]>,
    /// A CONTEXT with our breakpoints was or is being saved, and not cleaned yet: the
    /// thread has not got to its first instruction, or to the exception dispatcher.
    starting: bool,
    dispatching: bool,
}

/// What makes two faults the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fault {
    code: u32,
    address: u64,
    accessed: u64,
    rsp: u64,
}

/// The 32-bit ntdll's entry points from the kernel, and exits to it.
#[derive(Debug, Clone, Copy, Default)]
struct Ntdll32 {
    /// Its second instruction.
    dispatcher: u64,
    callback: u64,
    apc: u64,
    init: u64,
    continues: [u64; 2],
    raise: u64,
    callback_return: u64,
}

pub struct Tracer<'a> {
    report: &'a mut Report,
    ranges: Vec<TraceRange>,
    only_ranges: bool,
    detach: bool,
    skip_wow64: bool,
    max_repeated_faults: u64,
    left_out: u64,

    process_id: u32,
    process: HANDLE,
    threads: BTreeMap<u32, Thread>,
    wow64: bool,
    maps: ModuleMap,
    /// `LdrInitializeThunk`, the process's first instruction.
    first: u64,
    /// Second instruction of `KiUserExceptionDispatcher`.
    dispatcher: u64,
    apc: u64,
    continues: [u64; 2],
    ntdll32: Ntdll32,
    /// The loader's own breakpoints (64-bit, 32-bit) have been seen.
    loader_breakpoints: [bool; 2],

    state: State,
    current: usize,
    phases: Phases,
    fired: bool,
    /// Address of START, while waiting for it.
    armed: Option<u64>,
    /// All addresses that were armed: another thread may have been first, while this
    /// one's exception was already on its way.
    past: BTreeSet<u64>,
    warned: bool,
    end: Option<u64>,

    /// The thread being stepped.
    stepped: Option<u32>,
    pinned: Option<Pinned>,
    layer: Layer,
    /// The last recorded instruction was 32-bit code.
    from_32bit: bool,
    /// Where `NtContinue` returns to.
    continue_to: u64,
    /// `back` of the interrupted system calls below the callbacks that are running.
    callbacks: Vec<u64>,
    callback_returns: bool,
    after_pushf: Option<u64>,
    /// Reported once the instruction was executed.
    pending: Option<(u64, Event)>,

    faults: BTreeMap<u32, (Fault, u64)>,
    signal_loop: Option<(String, u64)>,
    /// (thread, code, address) of the last exception.
    last_exception: Option<(u32, u32, u64)>,
    /// The exception that nobody handled.
    fatal: Option<String>,
}

impl<'a> Tracer<'a> {
    pub fn new(args: Args, process_id: u32, report: &'a mut Report) -> Self {
        Self {
            report,
            ranges: args.trace,
            only_ranges: args.only_ranges,
            detach: args.detach,
            skip_wow64: args.skip_wow64,
            max_repeated_faults: args.max_repeated_faults,
            left_out: 0,
            process_id,
            process: std::ptr::null_mut(),
            threads: BTreeMap::new(),
            wow64: false,
            maps: ModuleMap::default(),
            first: 0,
            dispatcher: 0,
            apc: 0,
            continues: [0; 2],
            ntdll32: Ntdll32::default(),
            loader_breakpoints: [false; 2],
            state: State::Waiting,
            current: 0,
            phases: Phases::default(),
            fired: false,
            armed: None,
            past: BTreeSet::new(),
            warned: false,
            end: None,
            stepped: None,
            pinned: None,
            layer: Layer::Stepped,
            from_32bit: false,
            continue_to: 0,
            callbacks: Vec::new(),
            callback_returns: false,
            after_pushf: None,
            pending: None,
            faults: BTreeMap::new(),
            signal_loop: None,
            last_exception: None,
            fatal: None,
        }
    }

    pub fn run(&mut self, duration: Option<Duration>) -> Result<Stop> {
        let export = |name| debug::ntdll_export(name).with_context(|| format!("ntdll.dll has no {name:?}"));
        self.first = export(c"LdrInitializeThunk")?;
        self.dispatcher = second_instruction(debug::this_process(), export(c"KiUserExceptionDispatcher")?, 64)?;
        self.apc = export(c"KiUserApcDispatcher")?;
        self.continues = [export(c"NtContinue")?, debug::ntdll_export(c"NtContinueEx").unwrap_or(0)];

        let result = self.event_loop(duration.map(|d| Instant::now() + d));
        let gone = matches!(result, Ok(Stop::TargetExited | Stop::BpNeverFired | Stop::TargetKilled | Stop::Detached));
        if !gone {
            self.shutdown();
        }
        if self.left_out > 0 {
            log::info!("--only-ranges left out {} events", self.left_out);
        }
        result
    }

    fn event_loop(&mut self, deadline: Option<Instant>) -> Result<Stop> {
        loop {
            if INTERRUPTED.load(Ordering::Relaxed) {
                return Ok(Stop::Interrupted);
            }
            if let Some((signal, rip)) = self.signal_loop.take() {
                return Ok(Stop::SignalLoop { signal, rip });
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(Stop::Timeout);
            }
            if let Some(stop) = self.next_event(Duration::from_millis(200))?.1 {
                return Ok(stop);
            }
            if self.detach && self.is_over() {
                return self.let_go();
            }
        }
    }

    /// Nothing more will be recorded.
    fn is_over(&self) -> bool {
        match self.state {
            State::Waiting => false,
            State::Tracing => self.stepped.is_none(),
            State::Done => true,
        }
    }

    /// Handle the next event, if there is one in time.
    fn next_event(&mut self, timeout: Duration) -> Result<(bool, Option<Stop>)> {
        let wait = |timeout| debug::wait(timeout).context("WaitForDebugEventEx failed");
        let mut next = wait(timeout.min(Duration::from_millis(10)))?;
        if next.is_none() {
            output::flush()?;
            next = wait(timeout)?;
        }
        let Some((process, thread, event)) = next else { return Ok((false, None)) };
        let result = self.on_event(thread, event);
        let handled = !matches!(result, Ok(Next::Unhandled));
        debug::resume(process, thread, handled).context("ContinueDebugEvent failed")?;
        Ok((true, if let Next::Stop(stop) = result? { Some(stop) } else { None }))
    }

    /// Detach. No breakpoint is set any more, but exceptions of threads that ran into
    /// one before may still be under way; without a debugger, they would be fatal.
    fn let_go(&mut self) -> Result<Stop> {
        self.state = State::Done;
        self.update_breakpoints();
        let start = Instant::now();
        loop {
            let (any, stop) = self.next_event(Duration::from_millis(10))?;
            if let Some(stop) = stop {
                return Ok(stop);
            }
            let unclean = self.threads.values().any(|t| t.starting || t.dispatching);
            let limit = Duration::from_millis(if unclean { 2000 } else { 100 });
            if start.elapsed() >= limit || !any && !unclean {
                break;
            }
        }
        debug::detach(self.process_id).context("cannot detach")?;
        self.report.update(|status| status.target.state = TargetState::Detached);
        Ok(Stop::Detached)
    }

    fn shutdown(&mut self) {
        if let Err(e) = debug::kill(self.process) {
            log::warn!("cannot kill the target: {e}");
        }
        // It only ends once its last events were handled.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match debug::wait(Duration::from_millis(50)) {
                Ok(Some((process, thread, event))) => {
                    let _ = debug::resume(process, thread, true);
                    if let debug::Event::ExitProcess { .. } = event {
                        return;
                    }
                }
                Ok(None) => {}
                Err(_) => return,
            }
        }
    }

    fn on_event(&mut self, tid: u32, event: debug::Event) -> Result<Next> {
        match event {
            debug::Event::CreateProcess { file, process, thread, teb, base } => {
                self.process = process;
                self.wow64 = debug::is_wow64(process)?;
                self.add_thread(tid, thread, teb);
                let pid = self.process_id as i32;
                self.report.update(|status| {
                    (status.target.pid, status.target.state) = (Some(pid), TargetState::Running);
                });
                let path = file.map(|f| debug::path_of(&f)).transpose().unwrap_or_default().unwrap_or_default();
                let binary = path.strip_prefix(r"\\?\").unwrap_or(&path).to_string();
                output::emit(pid, &Event::Exec { binary })?;
                self.add_module(path, base)?;
                self.arm_current()?;
            }
            debug::Event::CreateThread { thread, teb } => {
                self.add_thread(tid, thread, teb);
                self.update_breakpoints();
                // Which thread created it is not known.
                let (parent_pid, child_pid) = (self.process_id as i32, tid as i32);
                self.emit_aside(None, &Event::Clone { parent_pid, child_pid, detached: false })?;
            }
            debug::Event::ExitThread { code } => {
                self.emit_aside(Some(tid), &Event::Exit { code: code as i32 })?;
                self.on_thread_exit(tid);
            }
            debug::Event::ExitProcess { code } => {
                output::emit(self.process_id as i32, &Event::Exit { code: code as i32 })?;
                return Ok(Next::Stop(self.on_target_exit(code)));
            }
            debug::Event::LoadDll { file, base } => {
                let path = file.map(|f| debug::path_of(&f)).transpose().unwrap_or_default().unwrap_or_default();
                self.add_module(path, base)?;
                match self.state {
                    State::Waiting => self.arm_current()?,
                    State::Tracing if self.end.is_none() => self.end = self.resolve_end()?,
                    _ => {}
                }
            }
            debug::Event::UnloadDll { base } => {
                let Some(module) = self.maps.remove(base) else { return Ok(Next::Handled) };
                output::emit(self.process_id as i32, &Event::Munmap { base, size: module.size })?;
                // It may come back somewhere else.
                let gone = |addr: u64| (module.base..module.base + module.size).contains(&addr);
                match self.state {
                    State::Waiting if self.armed.is_some_and(gone) => {
                        self.armed = None;
                        self.arm_current()?;
                        self.update_breakpoints();
                    }
                    State::Tracing if self.end.is_some_and(gone) => self.end = self.resolve_end()?,
                    _ => {}
                }
            }
            debug::Event::Exception(e) => return self.on_exception(tid, &e),
            debug::Event::DebugString => {
                // An exception, too, which ends here.
                self.keep_stepping(tid)?;
            }
            debug::Event::Other => {}
        }
        Ok(Next::Handled)
    }

    fn add_thread(&mut self, tid: u32, handle: HANDLE, teb: u64) {
        // Breakpoints that are never set need not be cleaned up.
        let starting = self.state != State::Done;
        self.threads.insert(tid, Thread { handle, teb, breakpoints: Some([0; 4]), starting, dispatching: false });
    }

    fn add_module(&mut self, path: String, base: u64) -> Result<()> {
        let process = self.process;
        let size = image_size(base, |addr, size| debug::read_uint(process, addr, size)).unwrap_or(0x1000);
        let mut name = path.rsplit('\\').next().unwrap_or_default().to_string();
        if self.wow64 && name.eq_ignore_ascii_case("ntdll.dll") {
            // There are two of them. The program knows the 32-bit one.
            if base == debug::ntdll() {
                name = "ntdll64.dll".into();
            } else {
                self.ntdll32 = self.inspect_ntdll32(&path, base).context("unexpected 32-bit ntdll.dll")?;
                // Its entry points need breakpoints before it runs.
                self.update_breakpoints();
            }
        }
        let event = Event::Mmap { base, size, module: Some(name.clone()), offset: 0 };
        output::emit(self.process_id as i32, &event)?;
        self.maps.add(Module { name, base, size, offset: 0, path });
        Ok(())
    }

    fn inspect_ntdll32(&self, path: &str, base: u64) -> Result<Ntdll32> {
        let export = |name| symbol_offset(path.as_ref(), name).map(|offset| base + offset);
        Ok(Ntdll32 {
            dispatcher: second_instruction(self.process, export("KiUserExceptionDispatcher")?, 32)?,
            callback: export("KiUserCallbackDispatcher")?,
            apc: export("KiUserApcDispatcher")?,
            init: export("LdrInitializeThunk")?,
            continues: [export("NtContinue")?, export("NtContinueEx").unwrap_or(0)],
            raise: export("NtRaiseException")?,
            callback_return: export("NtCallbackReturn")?,
        })
    }

    /// The breakpoints that a thread should have now.
    fn wanted(&self, tid: u32, thread: &Thread) -> [u64; 4] {
        let dispatcher32 = self.ntdll32.dispatcher;
        if self.stepped == Some(tid) {
            return match self.layer {
                Layer::Stepped => [self.continue_to, self.dispatcher, dispatcher32, 0],
                Layer::Free { back } => [back, dispatcher32, self.ntdll32.callback, self.ntdll32.apc],
                Layer::Dispatching { back } => [back, dispatcher32, self.dispatcher, 0],
            };
        }
        // What is saved now may be restored when the next START is set.
        let more = self.state == State::Waiting || self.state == State::Tracing && self.current + 1 < self.ranges.len();
        let start = self.armed.unwrap_or(0);
        let when = |needed: bool, addr: u64| if needed { addr } else { 0 };
        if self.wow64 {
            let dispatcher = when(more || thread.dispatching, dispatcher32);
            return [start, dispatcher, when(thread.starting, self.ntdll32.init), 0];
        }
        let dispatcher = when(more || thread.dispatching, self.dispatcher);
        [start, dispatcher, when(more, self.apc), when(thread.starting, self.first)]
    }

    fn update_breakpoints(&mut self) {
        let wanted: Vec<_> = self.threads.iter().map(|(&tid, thread)| (tid, self.wanted(tid, thread))).collect();
        for (tid, addresses) in wanted {
            self.set_breakpoints(tid, addresses);
        }
    }

    /// Only those of one thread, which is all that changes inside of a range.
    fn update_own_breakpoints(&mut self, tid: u32) {
        if let Some(addresses) = self.threads.get(&tid).map(|thread| self.wanted(tid, thread)) {
            self.set_breakpoints(tid, addresses);
        }
    }

    fn set_breakpoints(&mut self, tid: u32, addresses: [u64; 4]) {
        let Some(thread) = self.threads.get_mut(&tid) else { return };
        if thread.breakpoints == Some(addresses) {
            return;
        }
        match debug::set_breakpoints(thread.handle, addresses) {
            Ok(()) => thread.breakpoints = Some(addresses),
            // It is ending.
            Err(e) => log::debug!("[{tid}] cannot set breakpoints: {e}"),
        }
    }

    /// Set the breakpoint for the current range's START, or go on waiting for its module.
    fn arm_current(&mut self) -> Result<()> {
        if self.state != State::Waiting || self.armed.is_some() {
            return Ok(());
        }
        let start = self.ranges[self.current].start.as_ref().context("START without an address")?;
        let addr = if *start == Anchor::First { Some(self.first) } else { self.maps.resolve(start)? };
        let pid = self.process_id as i32;
        match addr {
            Some(addr) => {
                self.armed = Some(addr);
                self.past.insert(addr);
                self.warned = false;
                log::info!("[{pid}] armed range {} at 0x{addr:x}", self.current);
                self.phases.announce(pid, addr)?;
            }
            None if !self.warned => {
                self.warned = true;
                log::info!("[{pid}] waiting for the module of anchor {start} to be loaded");
            }
            None => {}
        }
        self.update_breakpoints();
        Ok(())
    }

    fn resolve_end(&self) -> Result<Option<u64>> {
        self.ranges[self.current].end.as_ref().map_or(Ok(None), |a| self.maps.resolve(a))
    }

    /// Report an event that is not about the recorded code itself, and that may come
    /// from anywhere at any time.
    fn emit_aside(&mut self, tid: Option<u32>, event: &Event) -> Result<()> {
        if self.only_ranges && (tid.is_none() || self.stepped != tid) {
            self.left_out += 1;
            return Ok(());
        }
        Ok(output::emit(tid.unwrap_or(self.process_id) as i32, event)?)
    }

    fn on_thread_exit(&mut self, tid: u32) {
        self.threads.remove(&tid);
        self.faults.remove(&tid);
        if self.stepped != Some(tid) {
            return;
        }
        self.stepped = None;
        self.pinned = None;
        self.pending = None;
        let range = &self.ranges[self.current];
        self.report
            .set_range(self.current, if range.end.is_none() { RangeState::Completed } else { RangeState::Incomplete });
        if range.end.is_some() || self.current + 1 < self.ranges.len() {
            log::warn!("[{tid}] exited inside of range {}; no further range is recorded", self.current);
        }
    }

    fn on_target_exit(&mut self, code: u32) -> Stop {
        if self.stepped.is_some() && self.ranges[self.current].end.is_none() {
            self.report.set_range(self.current, RangeState::Completed);
        }
        let fatal = self.fatal.take();
        let stop = match (&fatal, self.fired) {
            (Some(_), _) => Stop::TargetKilled,
            (None, false) => Stop::BpNeverFired,
            (None, true) => Stop::TargetExited,
        };
        self.report.update(|report| match fatal {
            Some(name) => (report.target.state, report.target.signal) = (TargetState::Signaled, Some(name)),
            None => (report.target.state, report.target.exit_code) = (TargetState::Exited, Some(code as i32)),
        });
        stop
    }

    fn on_exception(&mut self, tid: u32, e: &Exception) -> Result<Next> {
        let Some(thread) = self.threads.get(&tid) else { return Ok(Next::Unhandled) };
        let handle = thread.handle;
        let mut context = Context::get(handle, Part::General).context("GetThreadContext failed")?;
        let regs = context.regs(thread.teb);
        let rip = regs.rip;
        if SINGLE_STEP.contains(&e.code) {
            let entry = self.clean_at_entry(tid, &regs)?;
            let flags = if self.stepped == Some(tid) {
                self.on_step(tid, &regs)?
            } else if self.state == State::Waiting && self.armed == Some(rip) {
                self.start_range(tid, &regs)?
            } else if entry || self.past.contains(&rip) {
                // At a kernel entry, or another thread was at START first. Whatever it
                // was that stopped here, make sure that it does not do so again.
                if let Some(thread) = self.threads.get_mut(&tid) {
                    thread.breakpoints = None;
                }
                self.update_own_breakpoints(tid);
                RF
            } else {
                return self.pass_on(tid, e, regs.rsp);
            };
            context.set_flags(handle, flags).context("SetThreadContext failed")?;
            return Ok(Next::Handled);
        }
        if self.is_loader_breakpoint(e) {
            self.keep_stepping(tid)?;
            return Ok(Next::Handled);
        }
        self.pass_on(tid, e, regs.rsp)
    }

    fn pass_on(&mut self, tid: u32, e: &Exception, rsp: u64) -> Result<Next> {
        self.deliver(tid, e, rsp)?;
        Ok(Next::Unhandled)
    }

    /// If the thread has just come from the kernel with a saved CONTEXT, clean that.
    fn clean_at_entry(&mut self, tid: u32, regs: &decode::Regs) -> Result<bool> {
        let (rip, n32) = (regs.rip, self.ntdll32);
        let (context, is_32bit) = if rip == self.dispatcher || rip == self.apc {
            (regs.rsp, false)
        } else if rip == self.first {
            (regs.rcx, false)
        } else if self.wow64 && (rip == n32.dispatcher || rip == n32.init) {
            (debug::read_uint(self.process, regs.rsp + 4, 4).context("no CONTEXT on the stack")?, true)
        } else {
            return Ok(false);
        };
        self.clean_context(context, is_32bit)?;
        if let Some(thread) = self.threads.get_mut(&tid).filter(|_| is_32bit == self.wow64) {
            thread.starting &= rip != self.first && rip != n32.init;
            thread.dispatching &= rip != self.dispatcher && rip != n32.dispatcher;
        }
        Ok(true)
    }

    /// The loader stops for the debugger once per ntdll, before it initialises the program.
    fn is_loader_breakpoint(&mut self, e: &Exception) -> bool {
        let Some(i) = BREAKPOINT.iter().position(|&code| code == e.code) else { return false };
        let ntdll = if i == 0 && self.wow64 { "ntdll64.dll" } else { "ntdll.dll" };
        let inside = self.maps.image(ntdll).is_some_and(|m| (m.base..m.base + m.size).contains(&e.address));
        inside && !std::mem::replace(&mut self.loader_breakpoints[i], true)
    }

    /// Go on stepping after an exception that the target does not get to see.
    fn keep_stepping(&mut self, tid: u32) -> Result<()> {
        if self.stepped == Some(tid) && self.layer == Layer::Stepped {
            let handle = self.threads[&tid].handle;
            Context::get(handle, Part::Flags)
                .and_then(|mut context| context.set_flags(handle, TF | RF))
                .context("cannot go on stepping")?;
        }
        Ok(())
    }

    fn deliver(&mut self, tid: u32, e: &Exception, rsp: u64) -> Result<()> {
        let name = exception_name(e.code);
        let this = (tid, e.code, e.address);
        if !e.first_chance {
            log::warn!("[{tid}] {name} at 0x{:x} is not handled", e.address);
            self.fatal = Some(name.clone());
            if self.last_exception == Some(this) {
                return Ok(());
            }
        }
        self.last_exception = Some(this);
        self.count_fault(tid, e, rsp, &name);
        if self.stepped == Some(tid) {
            // The instruction that raised it is decoded again after the handler.
            if self.pending.as_ref().is_some_and(|(ip, _)| *ip == e.address) {
                self.pending = None;
            }
            self.flush(tid)?;
            if self.skips_wow64() {
                let back = match self.layer {
                    Layer::Stepped => 0,
                    Layer::Free { back } | Layer::Dispatching { back } => back,
                };
                self.layer = Layer::Dispatching { back };
            }
        } else if e.first_chance {
            if let Some(thread) = self.threads.get_mut(&tid) {
                thread.dispatching |= thread.breakpoints != Some([0; 4]);
            }
        }
        self.update_own_breakpoints(tid);
        self.emit_aside(Some(tid), &Event::Stopped { signal: name, rip: e.address })
    }

    /// Notice a target that faults forever, because its handler returns to the
    /// faulting instruction without having fixed anything.
    fn count_fault(&mut self, tid: u32, e: &Exception, rsp: u64, name: &str) {
        if self.max_repeated_faults == 0 || !FAULTS.iter().any(|(code, _)| *code == e.code) {
            return;
        }
        let fault = Fault { code: e.code, address: e.address, accessed: e.accessed, rsp };
        let (last, count) = self.faults.entry(tid).or_insert((fault, 0));
        if *last != fault {
            (*last, *count) = (fault, 0);
        }
        *count += 1;
        if *count >= self.max_repeated_faults {
            self.signal_loop = Some((name.to_string(), e.address));
        }
    }

    /// Remove what is ours from a CONTEXT in the target's memory, so that nothing of
    /// it gets into the target or is restored later.
    fn clean_context(&self, addr: u64, is_32bit: bool) -> Result<()> {
        const DEBUG_REGISTERS: u32 = 0x10;
        let (kind, flags) = if is_32bit { (0, 0xc0) } else { (0x30, 0x44) };
        debug::clear_bits(self.process, addr + kind, DEBUG_REGISTERS)
            .and_then(|()| debug::clear_bits(self.process, addr + flags, TF | RF))
            .with_context(|| format!("cannot change the CONTEXT at 0x{addr:x}"))
    }

    fn skips_wow64(&self) -> bool {
        self.skip_wow64 && self.wow64
    }

    fn start_range(&mut self, tid: u32, regs: &decode::Regs) -> Result<u32> {
        let pid = tid as i32;
        self.fired = true;
        self.armed = None;
        self.state = State::Tracing;
        self.stepped = Some(tid);
        self.layer = Layer::Stepped;
        self.from_32bit = false;
        self.continue_to = 0;
        self.callbacks.clear();
        self.callback_returns = false;
        self.pinned = Pinned::new(self.threads[&tid].handle);
        output::emit(pid, &Event::BpHit { target: self.maps.target(regs.rip), ip: regs.rip })?;
        self.report.set_range(self.current, RangeState::Tracing);
        self.end = self.resolve_end()?;
        let unresolved = if self.ranges[self.current].end.is_some() { UNRESOLVED } else { 0 };
        self.phases.start(pid, regs.rip, self.end.unwrap_or(unresolved))?;
        self.update_breakpoints();
        self.proceed(tid, regs)
    }

    fn flush(&mut self, tid: u32) -> Result<()> {
        match self.pending.take() {
            Some((_, event)) => Ok(output::emit(tid as i32, &event)?),
            None => Ok(()),
        }
    }

    /// The stepped thread stands before the next instruction to record. Returns the
    /// flags to resume with.
    fn on_step(&mut self, tid: u32, regs: &decode::Regs) -> Result<u32> {
        let rip = regs.rip;
        if let (Layer::Dispatching { back }, true) = (self.layer, rip == self.dispatcher) {
            self.layer = Layer::Free { back };
            self.update_own_breakpoints(tid);
            return Ok(RF);
        }
        if let Layer::Free { back } | Layer::Dispatching { back } = self.layer {
            if rip == self.ntdll32.callback {
                self.callbacks.push(back);
            }
            self.layer = Layer::Stepped;
        }
        if rip == self.continue_to {
            self.continue_to = 0;
        }
        self.flush(tid)?;
        self.phases.steps += 1;
        // `pushf` stores the trap flag in memory.
        if self.after_pushf.take() == Some(rip) {
            debug::clear_bits(self.process, regs.rsp, TF).context("cannot change the pushed flags")?;
        }
        if self.end == Some(rip) {
            self.end_range(tid, rip)?;
            return Ok(0);
        }
        self.proceed(tid, regs)
    }

    fn end_range(&mut self, tid: u32, rip: u64) -> Result<()> {
        self.phases.end(tid as i32, rip)?;
        self.report.set_range(self.current, RangeState::Completed);
        self.current += 1;
        self.stepped = None;
        if let Some(pinned) = self.pinned.take() {
            pinned.release();
        }
        self.state = if self.current < self.ranges.len() { State::Waiting } else { State::Done };
        self.arm_current()?;
        self.update_breakpoints();
        Ok(())
    }

    /// Examine the next instruction, and decide how to get past it.
    fn proceed(&mut self, tid: u32, regs: &decode::Regs) -> Result<u32> {
        let rip = regs.rip;
        if self.skips_wow64() && !regs.is_32bit() {
            let back = if std::mem::take(&mut self.callback_returns) {
                self.callbacks.pop().unwrap_or(0)
            } else if self.continue_to != 0 {
                std::mem::take(&mut self.continue_to)
            } else if self.from_32bit {
                // Called from there, and still on its stack.
                debug::read_uint(self.process, regs.rsp, 4).unwrap_or(0)
            } else {
                self.ntdll32.init
            };
            self.layer = Layer::Free { back };
            self.update_own_breakpoints(tid);
            return Ok(RF);
        }
        self.from_32bit = regs.is_32bit();
        self.look_at(tid, regs)?;
        if rip != 0 && (self.continues.contains(&rip) || self.ntdll32.continues.contains(&rip)) {
            let (context, target, size) = if regs.is_32bit() {
                (debug::read_uint(self.process, regs.rsp + 4, 4).unwrap_or(0), 0xb8, 4)
            } else {
                (regs.rcx, 0xf8, 8)
            };
            self.clean_context(context, regs.is_32bit())?;
            self.continue_to = debug::read_uint(self.process, context + target, size).unwrap_or(0);
        }
        if self.wow64 && rip == self.ntdll32.raise {
            // OutputDebugString: if a debugger handles the exception, the program goes on
            // in the CONTEXT that it was raised with, too.
            let context = debug::read_uint(self.process, regs.rsp + 8, 4).unwrap_or(0);
            self.continue_to = debug::read_uint(self.process, context + 0xb8, 4).unwrap_or(0);
        }
        self.callback_returns |= rip == self.ntdll32.callback_return;
        self.update_own_breakpoints(tid);
        Ok(TF | RF)
    }

    /// Prepare the event that the next instruction gives rise to.
    fn look_at(&mut self, tid: u32, regs: &decode::Regs) -> Result<()> {
        let (process, ip) = (self.process, regs.rip);
        let mut code = [0; 15];
        let len = debug::read_mem(process, ip, &mut code);
        let read = |addr, size| debug::read_uint(process, addr, size);
        let Some(op) = decode::decode(regs, &code[..len], read) else { return Ok(()) };
        match op {
            Op::PushFlags { next } => self.after_pushf = Some(next),
            Op::Ret { ret_to: None, .. } => log::warn!("[{tid}] ret at 0x{ip:x} with unreadable stack"),
            _ => self.pending = decode::event(&op, ip, &self.maps).map(|event| (ip, event)),
        }
        Ok(())
    }
}

/// What to do after an event.
enum Next {
    Handled,
    /// The target gets to see the exception.
    Unhandled,
    Stop(Stop),
}

fn second_instruction(process: HANDLE, addr: u64, bits: u32) -> Result<u64> {
    let mut code = [0; 15];
    let len = debug::read_mem(process, addr, &mut code);
    let instruction = Decoder::with_ip(bits, &code[..len], addr, DecoderOptions::NONE).decode();
    anyhow::ensure!(!instruction.is_invalid(), "cannot decode the instruction at 0x{addr:x}");
    Ok(instruction.next_ip())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_exceptions() {
        assert_eq!(exception_name(0xc000_0005), "ACCESS_VIOLATION");
        assert_eq!(exception_name(0xe06d_7363), "CPP_EXCEPTION");
        assert_eq!(exception_name(0x406d_1388), "0x406d1388");
    }
}
