//! The ptrace event loop and range state machine.
//!
//! ```text
//! Waiting --START breakpoint--> Tracing --rip == END--> Waiting (next range) | Done
//! ```
//!
//! START is armed in all threads of the target. The first one to get there is
//! stepped until it reaches END; meanwhile, the others run freely.
//!
//! Processes below the launched
//! command are followed until the target is known; from then on, new processes
//! are detached. That matters for wine, whose wineserver must be able to
//! ptrace the helper processes itself.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use libc::{pid_t, user_regs_struct};
use simpletrace_common::status::{RangeState, TargetState};
use simpletrace_common::{Event, UNRESOLVED};

use crate::cli::{Anchor, TraceRange};
use crate::decode::{self, Op, Regs};
use crate::linux::detect::{self, Match};
use crate::linux::ptrace::{self, Resume};
use crate::linux::syscalls::{self, Kind};
use crate::modules::ModuleMap;
use crate::output;
use crate::phases::Phases;
use crate::status::{Report, Stop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Running freely until the current range's START.
    Waiting,
    /// Single-stepping inside the current range.
    Tracing,
    /// All ranges finished.
    Done,
}

/// A system call that is run between two syscall stops instead of being stepped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SyscallStep {
    sets_mask: bool,
    entered: bool,
}

/// What makes two faults the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fault {
    signal: i32,
    rip: u64,
    rsp: u64,
    addr: u64,
}

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Install the signal handlers the event loop relies on. The others end
/// the run in an orderly way: a target left behind would trap on a stale breakpoint.
pub fn install_signal_handlers() -> io::Result<()> {
    extern "C" fn interrupt(_: i32) {
        INTERRUPTED.store(true, Ordering::Relaxed);
    }
    extern "C" fn tick(_: i32) {}
    unsafe {
        for (signal, handler) in [
            (libc::SIGTERM, interrupt as extern "C" fn(i32)),
            (libc::SIGINT, interrupt),
            (libc::SIGQUIT, interrupt),
            (libc::SIGHUP, interrupt),
            (libc::SIGALRM, tick),
        ] {
            let mut action: libc::sigaction = std::mem::zeroed();
            // nohup
            if signal == libc::SIGHUP
                && libc::sigaction(signal, std::ptr::null(), &mut action) == 0
                && action.sa_sigaction == libc::SIG_IGN
            {
                continue;
            }
            action = std::mem::zeroed();
            action.sa_sigaction = handler as usize;
            // No SA_RESTART: waitpid must return EINTR.
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

pub struct Tracer<'a> {
    report: &'a mut Report,
    ranges: Vec<TraceRange>,
    /// Basename identifying the target; None if the launched process is it.
    probe: Option<String>,
    launcher: pid_t,
    /// The target process.
    target: Option<pid_t>,
    /// Processes and threads that looked like the target, but turned out to be wine's
    /// launcher, see `reject_launcher`. Until they exec, this goes for their children, too.
    rejected: BTreeSet<pid_t>,
    /// The target's threads, with the breakpoint that is set in each.
    threads: BTreeMap<pid_t, Option<u64>>,
    /// The thread being stepped.
    stepped: Option<pid_t>,
    /// Threads asked to stop because their breakpoint is out of date.
    interrupted: BTreeSet<pid_t>,
    /// Stopped threads and the signals to resume them with, waiting for
    /// `interrupted`: they must not get to START before it is set everywhere.
    held: Vec<(pid_t, i32)>,
    held_since: Option<Instant>,
    /// Leave out signals outside of the ranges.
    only_ranges: bool,
    /// Leave the target alone after the last range.
    detach: bool,
    /// Doing so: every tracee was asked to stop, and is detached once it does.
    detaching: bool,
    max_repeated_faults: u64,
    /// The last fault of each thread and how often it came in a row.
    faults: BTreeMap<pid_t, (Fault, u64)>,
    signal_loop: Option<Fault>,
    /// The target is not a mere wrapper script, which its child would replace.
    is_final: bool,
    state: State,
    /// Index of the current range.
    current: usize,
    phases: Phases,
    /// The address of START, while waiting for it.
    armed: Option<u64>,
    /// START names a module that is not mapped yet.
    unresolved: bool,
    end: Option<u64>,
    maps: ModuleMap,
    /// The instruction being stepped is a syscall that may change the map.
    maps_stale: bool,
    /// The `pushf` being stepped over ends here.
    after_pushf: Option<u64>,
    /// The target stands before this instruction since an exec, already
    /// reported; resuming traps there once more before executing it.
    after_exec: Option<u64>,
    /// Reported once the instruction was executed: a signal can still get in
    /// front of it, and it is decoded again after the handler.
    pending: Option<(u64, Event)>,
    /// The next instruction is such a system call.
    syscall: Option<SyscallStep>,
    /// The target believes that SIGTRAP is blocked. If it really were, the
    /// kernel would remove its SIGTRAP handler on the next step.
    sigtrap_blocked: bool,
    fired: bool,
}

impl<'a> Tracer<'a> {
    pub fn new(
        ranges: Vec<TraceRange>,
        probe: Option<String>,
        launcher: pid_t,
        detach: bool,
        only_ranges: bool,
        max_repeated_faults: u64,
        report: &'a mut Report,
    ) -> Self {
        Self {
            report,
            ranges,
            probe,
            launcher,
            target: None,
            rejected: BTreeSet::new(),
            threads: BTreeMap::new(),
            stepped: None,
            interrupted: BTreeSet::new(),
            held: Vec::new(),
            held_since: None,
            detach,
            only_ranges,
            detaching: false,
            max_repeated_faults,
            faults: BTreeMap::new(),
            signal_loop: None,
            is_final: false,
            state: State::Waiting,
            current: 0,
            phases: Phases::default(),
            armed: None,
            unresolved: false,
            end: None,
            maps: ModuleMap::default(),
            maps_stale: false,
            after_pushf: None,
            after_exec: None,
            pending: None,
            syscall: None,
            sigtrap_blocked: false,
            fired: false,
        }
    }

    pub fn run(&mut self, duration: Option<Duration>) -> Result<Stop> {
        let result = self.event_loop(duration.map(|d| Instant::now() + d));
        if !matches!(result, Ok(Stop::ExecFailed | Stop::PtraceDenied | Stop::Detached)) {
            let exited = matches!(result, Ok(Stop::TargetExited | Stop::BpNeverFired | Stop::TargetKilled));
            self.shutdown(!exited);
        }
        if let Some(n @ 1..) = self.report.status().left_out {
            log::info!("--only-ranges left out {n} signals");
        }
        result
    }

    fn event_loop(&mut self, deadline: Option<Instant>) -> Result<Stop> {
        // The tracee stops with a plain SIGTRAP once its first exec succeeded.
        let mut status = 0;
        while unsafe { libc::waitpid(self.launcher, &mut status, libc::__WALL) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e).context("initial waitpid failed");
            }
        }
        if !libc::WIFSTOPPED(status) {
            let denied = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 126;
            return Ok(if denied { Stop::PtraceDenied } else { Stop::ExecFailed });
        }
        ptrace::set_options(self.launcher).context("PTRACE_SETOPTIONS failed")?;
        self.on_exec(self.launcher)?;
        self.settle(self.launcher, 0)?;

        // A periodic signal interrupts waitpid so that the deadline and
        // INTERRUPTED are noticed even if no tracee event ever arrives.
        let tick = libc::timeval { tv_sec: 0, tv_usec: 200_000 };
        let timer = libc::itimerval { it_interval: tick, it_value: tick };
        if unsafe { libc::setitimer(libc::ITIMER_REAL, &timer, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error()).context("setitimer failed");
        }

        loop {
            if INTERRUPTED.load(Ordering::Relaxed) {
                return Ok(Stop::Interrupted);
            }
            if let Some(Fault { signal, rip, .. }) = self.signal_loop {
                return Ok(Stop::SignalLoop { signal: signal_name(signal), rip });
            }
            if self.detaching && ptrace::tracees(self.target.unwrap_or(self.launcher)).is_empty() {
                self.report.update(|status| status.target.state = TargetState::Detached);
                return Ok(Stop::Detached);
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(Stop::Timeout);
            }
            if self.held_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(2)) {
                log::warn!("threads {:?} do not stop; they may miss START", self.interrupted);
                self.interrupted.clear();
                self.release_held()?;
            }
            let pid = unsafe { libc::waitpid(-1, &mut status, libc::__WALL) };
            if pid < 0 {
                let e = io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ECHILD) => {
                        log::error!("all processes exited and none was recognised as the target");
                        return Ok(Stop::BpNeverFired);
                    }
                    _ => return Err(e).context("waitpid failed"),
                }
            }
            if !libc::WIFSTOPPED(status) {
                let exit = Event::Exit { code: status };
                if self.target == Some(pid) {
                    output::emit(pid, &exit)?;
                    self.on_target_exit(status);
                    return Ok(match (libc::WIFEXITED(status), self.fired) {
                        (false, _) => Stop::TargetKilled,
                        (true, false) => Stop::BpNeverFired,
                        (true, true) => Stop::TargetExited,
                    });
                }
                output::emit(pid, &exit)?;
                self.on_thread_exit(pid)?;
                if self.is_over() {
                    self.start_detaching()?;
                }
                continue;
            }
            if status >> 8 == libc::SIGSTOP && !self.threads.contains_key(&pid) {
                // A new child inherits the flags of a stepped parent.
                let _ = ptrace::regs(pid).and_then(|regs| ptrace::clear_trap_flag(pid, &regs));
            }
            let handled = if self.detaching {
                self.detach_stopped(pid, status)
            } else if status >> 8 == libc::SIGSTOP && self.releases(pid) {
                ptrace::resume(pid, Resume::Detach, 0).map_err(Into::into)
            } else {
                match self.on_stop(pid, status) {
                    Ok(signal) if self.is_over() => {
                        self.held.push((pid, signal));
                        self.start_detaching()
                    }
                    Ok(signal) => self.settle(pid, signal),
                    Err(e) => Err(e),
                }
            };
            ignore_vanished(handled)?;
        }
    }

    /// Leave no tracee stopped behind: optionally kill the target, reap it and
    /// the launcher, and detach from everything else without harming it.
    fn shutdown(&mut self, kill: bool) {
        let target = self.target.unwrap_or(self.launcher);
        let mut waiting = vec![self.launcher];
        if kill {
            unsafe { libc::kill(target, libc::SIGKILL) };
            waiting.push(target);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while !waiting.is_empty() && Instant::now() < deadline {
            let mut status = 0;
            match unsafe { libc::waitpid(-1, &mut status, libc::__WALL | libc::WNOHANG) } {
                0 => std::thread::sleep(Duration::from_millis(5)),
                -1 if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted => return,
                -1 => {}
                pid if libc::WIFSTOPPED(status) => {
                    let signal = libc::WSTOPSIG(status);
                    let internal = status >> 16 != 0 || [libc::SIGTRAP, libc::SIGSTOP].contains(&(signal & 0x7f));
                    let _ = ptrace::resume(pid, Resume::Detach, if internal { 0 } else { signal });
                }
                pid => waiting.retain(|&p| p != pid),
            }
        }
    }

    /// Whether to start detaching: nothing more will be recorded, because the
    /// last range is over or the thread exited inside of its range.
    fn is_over(&self) -> bool {
        let over = match self.state {
            State::Waiting => false,
            State::Tracing => self.stepped.is_none(),
            State::Done => true,
        };
        self.detach && !self.detaching && over
    }

    /// Ask all tracees to stop, because only a stopped one can be detached.
    ///
    /// The stopped ones are asked, too, so that every tracee goes through
    /// `detach_stopped`. They report the SIGSTOP before they execute anything.
    fn start_detaching(&mut self) -> Result<()> {
        self.detaching = true;
        self.interrupted.clear();
        self.held_since = None;
        for (process, thread) in ptrace::tracees(self.target.unwrap_or(self.launcher)) {
            // It may have exited by now.
            let _ = ptrace::interrupt(process, thread);
        }
        for (pid, signal) in std::mem::take(&mut self.held) {
            ignore_vanished(ptrace::resume(pid, Resume::Cont, signal).map_err(Into::into))?;
        }
        Ok(())
    }

    /// Detach a tracee that has stopped as asked; otherwise, let it go on to there.
    fn detach_stopped(&mut self, pid: pid_t, status: i32) -> Result<()> {
        // Would kill the target if it was hit without a tracer.
        ptrace::disarm(pid)?;
        let signal = libc::WSTOPSIG(status);
        let signal = match signal {
            _ if status >> 16 != 0 => 0,
            // `interrupt_others` may have asked, too, or this is the initial stop of
            // a new child. A SIGSTOP left over would stop the target for good.
            libc::SIGSTOP if ptrace::is_pending(pid, libc::SIGSTOP) => 0,
            libc::SIGSTOP => return Ok(ptrace::resume(pid, Resume::Detach, 0)?),
            libc::SIGTRAP => {
                let breakpoint = self.threads.get(&pid).copied().flatten();
                let code = ptrace::si_code(pid)?;
                let hit = code == ptrace::TRAP_HWBKPT && breakpoint == Some(ptrace::regs(pid)?.rip);
                if hit || code == libc::SIGTRAP {
                    0
                } else {
                    signal
                }
            }
            s if s == libc::SIGTRAP | 0x80 => 0,
            libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU if !ptrace::catches(pid, signal) => 0,
            _ => signal,
        };
        Ok(ptrace::resume(pid, Resume::Cont, signal)?)
    }

    fn resume(&self, pid: pid_t, signal: i32) -> Result<()> {
        let how = if self.stepped == Some(pid) {
            if self.syscall.is_some() {
                Resume::Syscall
            } else {
                Resume::Step
            }
        } else if self.watching() && self.threads.contains_key(&pid) {
            Resume::Syscall
        } else {
            Resume::Cont
        };
        Ok(ptrace::resume(pid, how, signal)?)
    }

    /// Whether to look at the threads' system calls, because an anchor's module
    /// is not mapped yet.
    fn watching(&self) -> bool {
        match self.state {
            State::Waiting => self.unresolved,
            State::Tracing => self.end.is_none() && self.ranges[self.current].end.is_some(),
            State::Done => false,
        }
    }

    /// Bring the breakpoint of a stopped thread up to date and resume it, now or
    /// once all other threads are up to date.
    fn settle(&mut self, pid: pid_t, signal: i32) -> Result<()> {
        // Whatever it stopped for. A SIGSTOP still to come does no harm.
        self.interrupted.remove(&pid);
        if self.interrupted.is_empty() {
            self.release_held()?;
            self.update(pid)?;
            return self.resume(pid, signal);
        }
        self.held.push((pid, signal));
        self.held_since.get_or_insert_with(Instant::now);
        Ok(())
    }

    fn update(&mut self, pid: pid_t) -> Result<()> {
        if let Some(actual) = self.threads.get_mut(&pid) {
            if *actual != self.armed {
                match self.armed {
                    Some(addr) => ptrace::arm(pid, addr)
                        .with_context(|| format!("cannot set a hardware breakpoint at 0x{addr:x}"))?,
                    None => ptrace::disarm(pid)?,
                }
                *actual = self.armed;
            }
        }
        Ok(())
    }

    fn release_held(&mut self) -> Result<()> {
        self.held_since = None;
        for (pid, signal) in std::mem::take(&mut self.held) {
            ignore_vanished(self.update(pid).and_then(|()| self.resume(pid, signal)))?;
        }
        Ok(())
    }

    /// Stop all threads but `pid`, for `settle` to update them.
    fn interrupt_others(&mut self, pid: pid_t) {
        let Some(target) = self.target else { return };
        for &thread in self.threads.keys() {
            let held = self.held.iter().any(|(p, _)| *p == thread);
            // The main thread stays behind as a zombie if it exits first.
            if thread != pid && !held && !ptrace::is_zombie(thread) && ptrace::interrupt(target, thread).is_ok() {
                self.interrupted.insert(thread);
            }
        }
    }

    fn on_target_exit(&mut self, status: i32) {
        if self.stepped.is_some() && self.ranges[self.current].end.is_none() {
            self.report.set_range(self.current, RangeState::Completed);
        }
        self.report.update(|report| {
            if libc::WIFEXITED(status) {
                report.target.state = TargetState::Exited;
                report.target.exit_code = Some(libc::WEXITSTATUS(status));
            } else {
                report.target.state = TargetState::Signaled;
                report.target.signal = Some(signal_name(libc::WTERMSIG(status)));
            }
        });
    }

    fn on_thread_exit(&mut self, pid: pid_t) -> Result<()> {
        self.threads.remove(&pid);
        self.faults.remove(&pid);
        self.held.retain(|(p, _)| *p != pid);
        if self.interrupted.remove(&pid) && self.interrupted.is_empty() {
            self.release_held()?;
        }
        if self.stepped == Some(pid) {
            self.stepped = None;
            self.pending = None;
            let endless = self.ranges[self.current].end.is_none();
            self.report.set_range(self.current, if endless { RangeState::Completed } else { RangeState::Incomplete });
            if self.ranges[self.current].end.is_some() || self.current + 1 < self.ranges.len() {
                log::warn!("[{pid}] exited inside of range {}; no further range is recorded", self.current);
            }
        }
        Ok(())
    }

    /// Handle a stop; returns the signal to deliver on resume.
    fn on_stop(&mut self, pid: pid_t, status: i32) -> Result<i32> {
        let signal = libc::WSTOPSIG(status);
        match status >> 16 {
            0 => {}
            libc::PTRACE_EVENT_EXEC => return self.on_exec(pid).map(|()| 0),
            kind => return self.on_new_child(pid, kind).map(|()| 0),
        }
        if self.target.is_none() {
            self.detect(pid)?;
        }
        if signal == libc::SIGSTOP && self.is_thread(pid) {
            // The initial stop of a new thread; `settle` sets its breakpoint.
            self.threads.entry(pid).or_insert(None);
        }
        match signal {
            // Syscall entry or exit (TRACESYSGOOD).
            s if s == libc::SIGTRAP | 0x80 => {
                if self.stepped == Some(pid) {
                    self.on_syscall_stop(pid)?;
                } else if self.threads.contains_key(&pid)
                    && self.watching()
                    && syscalls::is_map(ptrace::regs(pid)?.orig_rax)
                {
                    match self.state {
                        State::Tracing => {
                            self.refresh_maps(pid)?;
                            self.end = self.resolve_end()?;
                        }
                        _ => self.arm_current(pid)?,
                    }
                }
                Ok(0)
            }
            libc::SIGTRAP => self.on_trap(pid),
            // Also the initial stop of every new child.
            libc::SIGSTOP => Ok(0),
            // Would stop the target, unless it has a handler.
            libc::SIGTSTP | libc::SIGTTIN | libc::SIGTTOU if !ptrace::catches(pid, signal) => Ok(0),
            _ => self.deliver(pid, signal),
        }
    }

    fn deliver(&mut self, pid: pid_t, signal: i32) -> Result<i32> {
        let regs = ptrace::regs(pid)?;
        let rip = regs.rip;
        self.count_fault(pid, signal, &regs)?;
        if self.stepped == Some(pid) {
            if self.pending.as_ref().is_some_and(|(ip, _)| *ip != rip) {
                self.flush(pid)?;
            }
            // The handler must be stepped into. Afterwards, the system call is
            // decoded again.
            self.syscall = None;
            // The handler's frame stores the mask to return to.
            if self.sigtrap_blocked && ptrace::catches(pid, signal) {
                ptrace::block_sigtrap(pid, true)?;
            }
        }
        self.emit_stopped(pid, signal_name(signal), rip)?;
        Ok(signal)
    }

    /// Notice a target that faults forever, because its handler returns to the
    /// faulting instruction without having fixed anything. It does not matter
    /// whether the CPU raised the signal or the target itself, e.g. by `raise`:
    /// then `si_addr` is made up of the sender's ids, which do not change either.
    fn count_fault(&mut self, pid: pid_t, signal: i32, regs: &user_regs_struct) -> Result<()> {
        const FAULTS: [i32; 5] = [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL, libc::SIGFPE, libc::SIGTRAP];
        if self.max_repeated_faults == 0 || !self.threads.contains_key(&pid) || !FAULTS.contains(&signal) {
            return Ok(());
        }
        let info = ptrace::siginfo(pid)?;
        let fault = Fault { signal, rip: regs.rip, rsp: regs.rsp, addr: unsafe { info.si_addr() } as u64 };
        let (last, count) = self.faults.entry(pid).or_insert((fault, 0));
        if *last != fault {
            (*last, *count) = (fault, 0);
        }
        *count += 1;
        if *count >= self.max_repeated_faults {
            self.signal_loop = Some(fault);
        }
        Ok(())
    }

    fn on_exec(&mut self, pid: pid_t) -> Result<()> {
        let binary = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        output::emit(pid, &Event::Exec { binary })?;
        self.rejected.remove(&pid);
        if !self.is_final {
            // Another process replaces a wrapper only if it runs the program.
            let found = self.classify(pid);
            if self.target == Some(pid) && found == Match::No {
                self.target = None;
                self.threads.clear();
                self.armed = None;
            } else if self.target.is_none() || self.target == Some(pid) || found == Match::Program {
                return self.adopt(pid, found);
            }
            return Ok(());
        }
        if self.target == Some(pid) {
            // execve ended all other threads and cleared the debug registers. If
            // another thread than the first called it, it has changed its id.
            let caller = ptrace::event_msg(pid)?;
            let stepping = self.stepped == Some(caller);
            self.threads = BTreeMap::from([(pid, None)]);
            self.interrupted.clear();
            self.held.clear();
            self.stepped = stepping.then_some(pid);
            self.armed = None;
            self.refresh_maps(pid)?;
            if stepping {
                let regs = ptrace::regs(pid)?;
                self.after_exec = Some(regs.rip);
                self.end = self.resolve_end()?;
                return self.on_instruction(pid, &regs);
            }
            self.arm_current(pid)?;
        }
        Ok(())
    }

    fn on_new_child(&mut self, pid: pid_t, kind: i32) -> Result<()> {
        let child_pid = ptrace::event_msg(pid)?;
        if kind != libc::PTRACE_EVENT_CLONE && self.target.is_some_and(|t| t == pid || self.threads.contains_key(&pid))
        {
            self.reject_launcher(pid)?;
        }
        if self.rejected.contains(&pid) {
            self.rejected.insert(child_pid);
        }
        let detached = self.releases(child_pid);
        let parent_pid = pid;
        let event = match kind {
            libc::PTRACE_EVENT_FORK => Event::Fork { parent_pid, child_pid, detached },
            libc::PTRACE_EVENT_VFORK => Event::Vfork { parent_pid, child_pid, detached },
            libc::PTRACE_EVENT_CLONE => Event::Clone { parent_pid, child_pid, detached },
            _ => return Ok(()),
        };
        Ok(output::emit(pid, &event)?)
    }

    /// Signals can come from any thread at any time, and by the hundred thousand.
    fn emit_stopped(&mut self, pid: pid_t, signal: String, rip: u64) -> Result<()> {
        if self.only_ranges && self.stepped != Some(pid) {
            self.report.leave_out();
            return Ok(());
        }
        Ok(output::emit(pid, &Event::Stopped { signal, rip })?)
    }

    /// Whether `pid` is a process of no interest, to be detached.
    fn releases(&self, pid: pid_t) -> bool {
        self.is_final && !self.is_thread(pid)
    }

    fn is_thread(&self, pid: pid_t) -> bool {
        self.target.is_some_and(|t| std::path::Path::new(&format!("/proc/{t}/task/{pid}")).exists())
    }

    /// Adopt `pid` (which must be stopped) as the target if it matches.
    fn detect(&mut self, pid: pid_t) -> Result<()> {
        self.adopt(pid, self.classify(pid))
    }

    /// If wine cannot run the program in the process that was launched, it runs its own
    /// `start.exe` there, which starts the program in another process. That happens if
    /// the file name lacks the `.exe`, if the program needs another loader (32 or 64
    /// bit), or if its preferred address is taken. The command line looks the same, so
    /// this shows only once `start.exe` is mapped. Returns whether that is so; then,
    /// the target is still to come. `pid` is a stopped thread of the target.
    fn reject_launcher(&mut self, pid: pid_t) -> Result<bool> {
        let Some(probe) = &self.probe else { return Ok(false) };
        if !self.is_final || self.state == State::Done || self.fired && self.maps.image(probe).is_some() {
            return Ok(false);
        }
        let maps = ModuleMap::read(pid)?;
        if maps.image("start.exe").is_none() || maps.image(probe).is_some() {
            return Ok(false);
        }
        if self.state == State::Tracing {
            log::warn!("[{pid}] is only wine's start.exe; the program runs in another process, which is not recorded");
            return Ok(false);
        }
        log::info!("[{pid}] is only wine's start.exe; waiting for the program itself");
        ptrace::disarm(pid)?;
        self.rejected.extend(std::mem::take(&mut self.threads).into_keys());
        self.target = None;
        self.is_final = false;
        self.armed = None;
        self.unresolved = false;
        self.interrupted.clear();
        self.report.update(|status| (status.target.pid, status.target.state) = (None, TargetState::NotFound));
        self.release_held()?;
        Ok(true)
    }

    fn classify(&self, pid: pid_t) -> Match {
        if self.rejected.contains(&pid) {
            return Match::No;
        }
        self.probe.as_ref().map_or(Match::Program, |probe| detect::classify(pid, probe))
    }

    fn adopt(&mut self, pid: pid_t, found: Match) -> Result<()> {
        if found == Match::No {
            return Ok(());
        }
        self.target = Some(pid);
        self.threads = BTreeMap::from([(pid, None)]);
        self.is_final = found == Match::Program;
        self.report.update(|status| {
            (status.target.pid, status.target.state) = (Some(pid), TargetState::Running);
        });
        if self.is_final {
            ptrace::kill_on_exit(pid)?;
        }
        self.armed = None;
        self.unresolved = false;
        output::set_log_pid(pid);
        log::info!("[{pid}] is the target");
        self.refresh_maps(pid)?;
        self.arm_current(pid)
    }

    fn on_trap(&mut self, pid: pid_t) -> Result<i32> {
        let code = ptrace::si_code(pid)?;
        if let Some(&breakpoint) = self.threads.get(&pid) {
            let regs = ptrace::regs(pid)?;
            if code == ptrace::TRAP_HWBKPT && breakpoint == Some(regs.rip) {
                if self.armed == breakpoint {
                    let first = matches!(self.ranges[self.current].start, Some(Anchor::First));
                    if !first && self.reject_launcher(pid)? {
                        return Ok(0);
                    }
                    self.armed = None;
                    self.start_range(pid, &regs)?;
                }
                // Otherwise, another thread was here first; `settle` clears it.
                return Ok(0);
            }
            // Traps the tracee caused itself: int3 is SI_KERNEL, kill() is <= 0.
            let own = code <= 0 || code == libc::SI_KERNEL || code == ptrace::TRAP_HWBKPT;
            if self.stepped == Some(pid) && !own {
                if code == libc::SIGTRAP && self.after_exec != Some(regs.rip) {
                    // About to run a signal handler; its frame has a flags image.
                    ptrace::clear_stored_trap_flag(pid, signal_frame_flags(&regs))?;
                    // The handler blocks its own signal.
                    self.sigtrap_blocked = ptrace::block_sigtrap(pid, false)?;
                    self.pending = None;
                }
                return self.on_step(pid, &regs).map(|()| 0);
            }
        }
        if code == ptrace::TRAP_HWBKPT && self.rejected.contains(&pid) {
            // Set while it looked like the target.
            ptrace::disarm(pid)?;
            return Ok(0);
        }
        // si_code SIGTRAP marks a ptrace notification, not a signal.
        if code == libc::SIGTRAP {
            Ok(0)
        } else {
            self.deliver(pid, libc::SIGTRAP)
        }
    }

    fn start_range(&mut self, pid: pid_t, regs: &user_regs_struct) -> Result<()> {
        self.fired = true;
        self.is_final = true;
        self.sigtrap_blocked = ptrace::block_sigtrap(pid, false)?;
        self.refresh_maps(pid)?;
        output::emit(pid, &Event::BpHit { target: self.maps.target(regs.rip), ip: regs.rip })?;

        self.state = State::Tracing;
        self.stepped = Some(pid);
        self.report.set_range(self.current, RangeState::Tracing);
        self.end = self.resolve_end()?;
        let unresolved = if self.ranges[self.current].end.is_some() { UNRESOLVED } else { 0 };
        self.phases.start(pid, regs.rip, self.end.unwrap_or(unresolved))?;
        if self.watching() {
            self.interrupt_others(pid);
        }
        self.on_instruction(pid, regs)
    }

    /// Entry or exit of the system call in `self.syscall`. Unlike the trap after
    /// a stepped instruction, these stops are not signals, so SIGTRAP may be
    /// blocked at them.
    fn on_syscall_stop(&mut self, pid: pid_t) -> Result<()> {
        let Some(syscall) = &mut self.syscall else { return Ok(()) };
        let sets_mask = syscall.sets_mask;
        if !std::mem::replace(&mut syscall.entered, true) {
            if sets_mask && self.sigtrap_blocked {
                ptrace::block_sigtrap(pid, true)?;
            }
            return Ok(());
        }
        self.syscall = None;
        if sets_mask {
            self.sigtrap_blocked = ptrace::block_sigtrap(pid, false)?;
        }
        let regs = ptrace::regs(pid)?;
        self.on_step(pid, &regs)
    }

    /// Report the last instruction, which has been executed.
    fn flush(&mut self, pid: pid_t) -> Result<()> {
        match self.pending.take() {
            Some((_, event)) => Ok(output::emit(pid, &event)?),
            None => Ok(()),
        }
    }

    fn on_step(&mut self, pid: pid_t, regs: &user_regs_struct) -> Result<()> {
        if self.after_exec.take() == Some(regs.rip) {
            return Ok(());
        }
        self.flush(pid)?;
        self.phases.steps += 1;
        // The trap flag used for stepping must not leak into the target, or it
        // keeps trapping after the range and dies (under wine, of
        // EXCEPTION_SINGLE_STEP). `pushf` stores it in memory, and wine saves
        // and restores the flags that way on every NT syscall.
        if self.after_pushf.take() == Some(regs.rip) {
            ptrace::clear_stored_trap_flag(pid, regs.rsp)?;
        }
        if self.maps_stale {
            self.refresh_maps(pid)?;
            self.end = self.resolve_end()?;
        }
        // The instruction at END is not part of the range: it has not executed,
        // and in a rewrite the function there may well start differently.
        if self.end == Some(regs.rip) {
            self.phases.end(pid, regs.rip)?;
            self.report.set_range(self.current, RangeState::Completed);
            self.current += 1;
            self.stepped = None;
            self.state = if self.current < self.ranges.len() { State::Waiting } else { State::Done };
            ptrace::clear_trap_flag(pid, regs)?;
            if std::mem::take(&mut self.sigtrap_blocked) {
                ptrace::block_sigtrap(pid, true)?;
            }
            return self.arm_current(pid);
        }
        self.on_instruction(pid, regs)
    }

    /// Examine the instruction about to execute.
    fn on_instruction(&mut self, pid: pid_t, regs: &user_regs_struct) -> Result<()> {
        let mut code = [0; 15];
        let len = ptrace::read_mem(pid, regs.rip, &mut code);
        let ip = regs.rip;
        let read = |addr, size| ptrace::read_uint(pid, addr, size);
        let Some(op) = decode::decode(&Regs::from(regs), &code[..len], read) else { return Ok(()) };
        match op {
            Op::Syscall { nr, abi64 } => {
                match syscalls::classify(nr, abi64) {
                    Some(Kind::Map) => self.maps_stale = true,
                    Some(kind) => self.syscall = Some(SyscallStep { sets_mask: kind == Kind::Mask, entered: false }),
                    None => {}
                }
                return Ok(());
            }
            Op::PushFlags { next } => {
                self.after_pushf = Some(next);
                return Ok(());
            }
            Op::Ret { ret_to: None, .. } => {
                log::warn!("[{pid}] ret at 0x{ip:x} with unreadable stack");
                return Ok(());
            }
            Op::Ret { ret_to, .. } => self.learn(pid, [ret_to, None])?,
            Op::Call { dest } | Op::CallInd { dest, .. } => self.learn(pid, [Some(ip), dest])?,
        }
        self.pending = decode::event(&op, ip, &self.maps).map(|event| (ip, event));
        Ok(())
    }

    /// Re-read the map if an address is in no known mapping (another thread
    /// may have mapped it).
    fn learn(&mut self, pid: pid_t, addrs: [Option<u64>; 2]) -> Result<()> {
        if addrs.into_iter().flatten().all(|a| self.maps.knows(a)) {
            return Ok(());
        }
        self.refresh_maps(pid)?;
        self.end = self.resolve_end()?;
        Ok(())
    }

    fn refresh_maps(&mut self, pid: pid_t) -> Result<()> {
        self.maps_stale = false;
        let new = ModuleMap::read(pid)?;
        for m in self.maps.minus(&new) {
            output::emit(pid, &Event::Munmap { base: m.base, size: m.size })?;
        }
        for m in new.minus(&self.maps) {
            let module = Some(m.name.clone());
            output::emit(pid, &Event::Mmap { base: m.base, size: m.size, module, offset: m.offset })?;
        }
        self.maps = new;
        Ok(())
    }

    fn resolve_end(&self) -> Result<Option<u64>> {
        self.ranges[self.current].end.as_ref().map_or(Ok(None), |a| self.maps.resolve(a))
    }

    /// Arm the breakpoint for the current range's START, or start waiting for
    /// its module to be mapped.
    fn arm_current(&mut self, pid: pid_t) -> Result<()> {
        if self.state != State::Waiting || self.armed.is_some() {
            return Ok(());
        }
        let start = self.ranges[self.current].start.clone();
        let addr = match &start {
            Some(Anchor::First) => {
                // `pid` stands at an exec. In wine mode, skip wrapper scripts.
                if self.is_final {
                    let regs = ptrace::regs(pid)?;
                    self.phases.announce(pid, regs.rip)?;
                    self.after_exec = Some(regs.rip);
                    self.start_range(pid, &regs)?;
                }
                return Ok(());
            }
            Some(anchor @ (Anchor::Module { .. } | Anchor::Symbol { .. })) => {
                self.refresh_maps(pid)?;
                self.maps.resolve(anchor)?
            }
            Some(anchor) => self.maps.resolve(anchor)?,
            None => Some(elf_entry(pid).context("cannot determine the entry point")?),
        };
        let Some(addr) = addr else {
            if !self.unresolved {
                self.unresolved = true;
                let anchor = start.expect("an unresolved anchor exists");
                log::warn!("[{pid}] waiting for the module of anchor {anchor} to be mapped");
                self.interrupt_others(pid);
            }
            return Ok(());
        };
        self.unresolved = false;
        self.armed = Some(addr);
        self.interrupt_others(pid);
        log::info!("[{pid}] armed range {} at 0x{addr:x}", self.current);
        Ok(self.phases.announce(pid, addr)?)
    }
}

/// A tracee can be killed at any time, even while stopped; its exit status is
/// still to come.
fn ignore_vanished(result: Result<()>) -> Result<()> {
    match result {
        Err(e) if e.downcast_ref::<io::Error>().and_then(io::Error::raw_os_error) == Some(libc::ESRCH) => {
            log::debug!("a thread vanished while stopped");
            Ok(())
        }
        result => result,
    }
}

impl From<&user_regs_struct> for Regs {
    #[rustfmt::skip]
    fn from(r: &user_regs_struct) -> Self {
        Self {
            rip: r.rip, rsp: r.rsp, rax: r.rax, rbx: r.rbx, rcx: r.rcx, rdx: r.rdx, rsi: r.rsi, rdi: r.rdi,
            rbp: r.rbp, r8: r.r8, r9: r.r9, r10: r.r10, r11: r.r11, r12: r.r12, r13: r.r13, r14: r.r14, r15: r.r15,
            cs: r.cs, fs_base: r.fs_base, gs_base: r.gs_base,
        }
    }
}

/// `load base + e_entry` of the main executable, from the auxiliary vector.
fn elf_entry(pid: pid_t) -> Result<u64> {
    let auxv = std::fs::read(format!("/proc/{pid}/auxv"))?;
    // 32-bit processes have 32-bit entries; EI_CLASS tells which.
    let mut class = [0; 5];
    io::Read::read_exact(&mut std::fs::File::open(format!("/proc/{pid}/exe"))?, &mut class)?;
    let word = if class[4] == 1 { 4 } else { 8 };
    let int = |b: &[u8]| b.iter().rev().fold(0u64, |n, &x| n << 8 | u64::from(x));
    auxv.chunks_exact(2 * word)
        .find(|e| int(&e[..word]) == libc::AT_ENTRY)
        .map(|e| int(&e[word..]))
        .context("no AT_ENTRY in the auxiliary vector")
}

/// Address of the saved EFLAGS, at the first instruction of a signal handler.
fn signal_frame_flags(regs: &user_regs_struct) -> u64 {
    match (regs.cs, regs.rcx) {
        // 32-bit without SA_SIGINFO: struct sigcontext_32 follows pretcode and sig.
        (0x23, 0) => regs.rsp + 8 + 64,
        // 32-bit: the third argument, struct ucontext_ia32.
        (0x23, ucontext) => ucontext + 20 + 64,
        // 64-bit: the third argument, struct ucontext.
        _ => regs.rdx + 40 + 17 * 8,
    }
}

fn signal_name(signal: i32) -> String {
    const NAMES: [&str; 31] = [
        "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "BUS", "FPE", "KILL", "USR1", "SEGV", "USR2", "PIPE", "ALRM",
        "TERM", "STKFLT", "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF",
        "WINCH", "IO", "PWR", "SYS",
    ];
    match NAMES.get(signal as usize - 1) {
        Some(name) => format!("SIG{name}"),
        None => format!("SIGRT{}", signal - 32),
    }
}
