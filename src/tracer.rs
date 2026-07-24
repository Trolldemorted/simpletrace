//! The ptrace event loop and state machine.
//!
//! ## State machine
//!
//! ```text
//!   IDLE           // no BP armed yet, PTRACE_CONT (waiting for first START)
//!   TRACING        // single-step, log call/ret, watch for range.end
//!   CONT_BETWEEN   // between range N and range N+1: PTRACE_CONT, BP at N+1 START armed
//! ```
//!
//! ## Breakpoints: hardware only
//!
//! All breakpoints are HW BPs (x86 debug registers DR0/DR7). One BP
//! is set at a time. The tracer arms DR0 = current range's start
//! address and waits for `SIGTRAP` with `si_code == TRAP_HWBKPT (4)`.
//!
//! HW BPs fire at instruction-fetch time and do NOT require the
//! target page to be mapped when DR0 is set. This is what makes
//! wine-preloader → PE tracing possible: we arm at EXEC-time (when
//! the PE .text is not yet mapped), and the BP fires whenever the
//! preloader eventually jumps to the entry point.
//!
//! **Kernel clears DR0/DR7 on `execve`.** Verified empirically:
//! `post-exec DR0=0x0 DR7=0x0`. The tracer therefore re-arms after
//! every `PTRACE_EVENT_EXEC` for the target pid. Each re-arm is a
//! single attempt — any failure is fatal (logged at ERROR, run aborts
//! with non-zero exit). There is no silent retry path.
//!
//! ## Single-step invariants
//!
//! Per PTRACE.md, the tracer uses `PTRACE_SINGLESTEP` when stepping
//! inside a traced range. Each step reports a SIGTRAP with
//! `si_code == TRAP_STEP (1)` and `si_trapno == 1` (X86_TRAP_DB),
//! which the handler distinguishes from `TRAP_HWBKPT (4)` by si_code.
//!
//! ## Output schema
//!
//! stdout (one row per line, fflushed):
//! - `BP_HIT 0xADDR`
//! - `PHASE <n> SINGLE-STEP anchor=0xADDR steps=<count>`
//! - `PHASE <n> CONT stop_addr=0xADDR steps=<count>`
//! - `CALL 0xADDR`
//! - `CALL_IND 0xADDR`
//! - `RET 0xADDR`
//! - `RET_N 0xADDR`
//!
//! stderr: `simple_logger` (level-toggled). Key events:
//! - `[pid] detected <basename> (cmdline match at EXEC)`
//! - `[pid] ARM range[0] @ 0xADDR (HW BP via DR0)`
//! - `[pid] ANCHOR[0] HIT @ 0xADDR -- PHASE 1 mode=SINGLE-STEP`

use std::io::{self, BufWriter, Write};

use anyhow::{Context, Result};
use libc::pid_t;
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::Pid;

use crate::breakpoint::{self, Breakpoint};
use crate::cli::TraceRange;
use crate::detect;
use crate::instruction;

/// Tracer state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    Tracing,
    ContBetween,
}

/// Top-level tracer. Constructed in `main`, run via `run()`.
pub struct Tracer<'a> {
    /// Trace ranges supplied by the user.
    ranges: &'a [TraceRange],
    /// Index of the *current* range (0-based).
    cur_idx: usize,
    /// Per-call counter, starting at 1.
    phase: u64,
    /// Total steps emitted (for the PHASE row's `steps=`).
    steps: u64,
    /// Single-armed HW BP.
    bp: Breakpoint,
    /// Current mode.
    state: State,
    /// Binary basename used for detection.
    basename: &'a str,
    /// Cached: is the given pid our target?
    target_pid: Option<pid_t>,
    /// Optional wall-clock deadline. When `Some(d)`, the run loop
    /// exits cleanly after `d` seconds — the safety net for runs
    /// where the tracee never reaches the BP.
    duration: Option<std::time::Duration>,
    /// True iff the BP fired at least once during this run. Recorded
    /// separately from `phase` so the post-loop exit-code logic can
    /// decide cleanly even when the timer never reaches the tracee.
    bp_fired: bool,
    /// Why the run loop exited. Set inside the loop; consumed in
    /// `run()` after the break to derive the process exit code.
    end_reason: EndReason,
}

/// Why the run loop terminated. Distinguishes the four outcomes in
/// the user-facing exit-code logic below.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndReason {
    /// Loop is still running — never observed outside the loop body.
    InProgress,
    /// Target process exited normally (`_exit(code)`).
    TargetExited,
    /// Target process was killed by a signal (e.g. SIGSEGV in
    /// UNIMPLEMENTED abort, SIGTERM from cleanup, etc.).
    TargetSignaled,
    /// The `--duration` wall-clock timer fired.
    DurationTimeout,
}

impl<'a> Tracer<'a> {
    pub fn new(
        ranges: &'a [TraceRange],
        basename: &'a str,
        duration: Option<std::time::Duration>,
    ) -> Self {
        assert!(!ranges.is_empty(), "validate_ranges must run before new");
        Self {
            ranges,
            cur_idx: 0,
            phase: 0,
            steps: 0,
            bp: Breakpoint::new(),
            state: State::Idle,
            basename,
            target_pid: None,
            duration,
            bp_fired: false,
            end_reason: EndReason::InProgress,
        }
    }

    /// Run the event loop until the target process exits (or we're
    /// killed). `wine_pid` is the pid of the wine binary we spawned;
    /// we follow all descendants via FORK/CLONE/EXEC.
    pub fn run(&mut self, wine_pid: pid_t) -> Result<()> {
        let mut stdout = BufWriter::new(io::stdout().lock());

        // Install a no-op SIGALRM handler so SIGALRM interrupts
        // `waitpid` (returns EINTR) instead of running the default
        // action (process termination). This makes the duration
        // timer observable from the event loop.
        extern "C" fn sigalrm_noop(_sig: i32) {}
        let action = nix::sys::signal::SigAction::new(
            nix::sys::signal::SigHandler::Handler(sigalrm_noop),
            nix::sys::signal::SaFlags::empty(),
            nix::sys::signal::SigSet::empty(),
        );
        unsafe { nix::sys::signal::sigaction(nix::sys::signal::Signal::SIGALRM, &action) }
            .context("sigaction(SIGALRM) failed")?;

        if let Some(dur) = self.duration {
            let itimer = libc::itimerval {
                it_interval: libc::timeval { tv_sec: 0, tv_usec: 0 },
                it_value: libc::timeval {
                    tv_sec: dur.as_secs() as libc::time_t,
                    tv_usec: dur.subsec_micros() as libc::suseconds_t,
                },
            };
            let r = unsafe { libc::setitimer(libc::ITIMER_REAL, &itimer, std::ptr::null_mut()) };
            if r != 0 {
                return Err(anyhow::anyhow!(
                    "setitimer failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            log::info!("duration timer armed: {:.3}s", dur.as_secs_f64());
        }

        // Wait for kernel auto-stop on first exec, then set options.
        match waitpid(Pid::from_raw(wine_pid), None) {
            Ok(WaitStatus::Stopped(_, Signal::SIGTRAP)) => {}
            Ok(other) => {
                self.log_info(format_args!(
                    "[{wine_pid}] unexpected initial wait status: {other:?}"
                ));
            }
            Err(e) => {
                return Err(anyhow::anyhow!("initial waitpid failed: {e}"));
            }
        }

        ptrace::setoptions(
            Pid::from_raw(wine_pid),
            ptrace::Options::PTRACE_O_TRACEFORK
                | ptrace::Options::PTRACE_O_TRACEVFORK
                | ptrace::Options::PTRACE_O_TRACEEXEC
                | ptrace::Options::PTRACE_O_TRACECLONE,
        )
        .context("PTRACE_SETOPTIONS failed on wine child")?;

        ptrace::cont(Pid::from_raw(wine_pid), None)
            .context("PTRACE_CONT failed on wine child at startup")?;

        // Main loop.
        loop {
            let wait_result = waitpid(Pid::from_raw(-1), None);
            let status = match wait_result {
                Ok(WaitStatus::Exited(pid, code)) => {
                    let pid_raw = pid.as_raw();
                    self.maybe_detect(pid_raw);
                    self.handle_exit(pid_raw, code, &mut stdout)?;
                    if Some(pid_raw) == self.target_pid {
                        self.end_reason = EndReason::TargetExited;
                        break;
                    }
                    continue;
                }
                Ok(WaitStatus::Signaled(pid, sig, _core_dumped)) => {
                    let pid_raw = pid.as_raw();
                    self.maybe_detect(pid_raw);
                    self.handle_signal_exit(pid_raw, sig as i32);
                    if Some(pid_raw) == self.target_pid {
                        self.end_reason = EndReason::TargetSignaled;
                        break;
                    }
                    if sig == Signal::SIGALRM && pid_raw == nix::unistd::getpid().as_raw() {
                        self.log_info(format_args!(
                            "duration timer fired (tracer SIGALRM) - exiting"
                        ));
                        self.end_reason = EndReason::DurationTimeout;
                        break;
                    }
                    continue;
                }
                Ok(WaitStatus::Stopped(pid, sig)) => {
                    let pid_raw = pid.as_raw();
                    self.maybe_detect(pid_raw);
                    self.handle_stop(pid_raw, sig, &mut stdout)?
                }
                Ok(WaitStatus::PtraceEvent(pid, sig, event)) => {
                    let pid_raw = pid.as_raw();
                    self.maybe_detect(pid_raw);
                    self.handle_ptrace_event(pid_raw, sig, event, &mut stdout)?
                }
                Ok(WaitStatus::Continued(pid)) => {
                    self.log_info(format_args!("[{pid}] CONTINUED"));
                    DispatchResult {
                        pid: Some(pid),
                        action: ResumeAction::Cont(None),
                    }
                }
                Ok(WaitStatus::StillAlive) => continue,
                Ok(WaitStatus::PtraceSyscall(_)) => continue,
                Err(e) => {
                    if self.duration.is_some() && e == nix::errno::Errno::EINTR {
                        self.log_info(format_args!(
                            "duration timer fired (waitpid interrupted) - exiting"
                        ));
                        self.end_reason = EndReason::DurationTimeout;
                        break;
                    }
                    return Err(e).context("waitpid failed");
                }
            };

            // After every event for the target pid (and we're not yet
            // single-stepping inside a range), ensure DR0 is armed.
            // Each attempt is one try; failure aborts. HW BPs don't
            // need the page mapped at SET time, so the only realistic
            // failure is ptrace-permission-related — and that's a
            // "we must know" condition.
            if self.target_pid == status.pid.map(|p| p.as_raw())
                && !self.bp.is_armed()
                && self.state != State::Tracing
            {
                let pid_raw = self.target_pid.unwrap();
                self.arm_current_range(pid_raw, &mut stdout)?;
            }

            let pid_i32 = match status.pid {
                Some(p) => p.as_raw(),
                None => continue,
            };
            self.resume(pid_i32, status.action)?;
        }

        stdout.flush()?;

        // Decide exit-code outcome. The user-facing rule (see
        // CLAUDE.md & the shell-script wrappers): the ONLY outcome
        // that maps to exit 0 is "target exited cleanly AND BP fired".
        // Every other path is a failure, regardless of whether the BP
        // fired: a duration-timeout cut the trace short, and a
        // duration-timeout is exactly the failure mode that previously
        // slipped past silent-success — the caller must not see
        // exit 0 for an incomplete trace. If a user considers a
        // particular abort acceptable, they can discard the non-zero
        // exit code at the call site; the default must be safe.
        let outcome = match self.end_reason {
            EndReason::TargetExited if self.bp_fired => {
                log::info!("WINETRACE_OUTCOME=SUCCESS");
                Ok(())
            }
            EndReason::TargetExited => {
                let msg = "target exited without BP ever firing — trace is empty";
                log::error!("WINETRACE_OUTCOME=BP_NEVER_FIRED: {msg}");
                Err(anyhow::anyhow!("{msg}"))
            }
            EndReason::DurationTimeout => {
                // BP state intentionally IGNORED here. A timeout means
                // the trace was cut short; the captured rows may be
                // useful but the trace is incomplete and must not
                // look successful.
                let msg = "duration timer fired — trace was cut short; abort";
                log::error!(
                    "WINETRACE_OUTCOME=TIMEOUT_ABORT: {msg} (bp_fired={})",
                    self.bp_fired,
                );
                Err(anyhow::anyhow!("{msg}"))
            }
            EndReason::TargetSignaled => {
                let msg = "target killed by signal — trace incomplete; abort";
                log::error!(
                    "WINETRACE_OUTCOME=TARGET_KILLED: {msg} (bp_fired={})",
                    self.bp_fired,
                );
                Err(anyhow::anyhow!("{msg}"))
            }
            EndReason::InProgress => {
                let msg = "run loop exited without recorded end_reason — abort";
                log::error!("WINETRACE_OUTCOME=INTERNAL: {msg}");
                Err(anyhow::anyhow!("{msg}"))
            }
        };

        outcome
    }

    fn handle_exit(
        &mut self,
        pid: pid_t,
        code: i32,
        _stdout: &mut BufWriter<io::StdoutLock>,
    ) -> Result<()> {
        // _stdout unused but kept for symmetry with handle_stop / handle_sigtrap.
        self.log_info(format_args!("[{pid}] EXITED code={code}"));
        if Some(pid) == self.target_pid {
            self.cleanup(pid)?;
            // If we exit without ever hitting the BP, that's an
            // important observation the caller should see.
            if !self.bp_fired_at_least_once() {
                log::error!(
                    "[{pid}] target exited (code={code}) without the BP ever firing — \
                     trace is empty by construction. Check the anchor address."
                );
            }
        }
        Ok(())
    }

    fn handle_signal_exit(&mut self, pid: pid_t, sig: i32) {
        self.log_info(format_args!("[{pid}] KILLED by signal {sig}"));
        if Some(pid) == self.target_pid {
            let _ = self.bp.disarm(pid);
            if !self.bp_fired_at_least_once() {
                log::error!(
                    "[{pid}] target killed by signal {sig} before BP fired — \
                     trace is empty. Check the anchor address or runtime conditions."
                );
            }
        }
    }

    fn handle_stop(
        &mut self,
        pid: pid_t,
        sig: Signal,
        stdout: &mut BufWriter<io::StdoutLock>,
    ) -> Result<DispatchResult> {
        if sig == Signal::SIGTRAP {
            return self.handle_sigtrap(pid, stdout);
        }
        // Job-control signals are unblockable. Discard them so the
        // tracee continues without seeing the signal again.
        let discard = matches!(
            sig,
            Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU
        );
        if discard {
            log::debug!(
                "[{pid}] STOPPED signal={sig:?} - discarding job-control signal, continuing"
            );
        } else {
            let regs = breakpoint::getregs(pid).ok();
            if let Some(regs) = regs {
                let dump = breakpoint::dump_around_rip(pid, regs.rip).unwrap_or_default();
                let rip = regs.rip;
                self.log_info(format_args!(
                    "[{pid}] STOPPED signal={sig:?} rip=0x{rip:x} bytes={dump}"
                ));
            } else {
                self.log_info(format_args!("[{pid}] STOPPED signal={sig:?}"));
            }
        }
        Ok(DispatchResult {
            pid: Some(Pid::from_raw(pid)),
            action: ResumeAction::Cont(if discard { None } else { Some(sig) }),
        })
    }

    fn handle_ptrace_event(
        &mut self,
        pid: pid_t,
        sig: Signal,
        event: i32,
        stdout: &mut BufWriter<io::StdoutLock>,
    ) -> Result<DispatchResult> {
        let event_name = match event {
            libc::PTRACE_EVENT_EXEC => "EXEC",
            libc::PTRACE_EVENT_FORK => "FORK",
            libc::PTRACE_EVENT_VFORK => "VFORK",
            libc::PTRACE_EVENT_CLONE => "CLONE",
            libc::PTRACE_EVENT_EXIT => "EVENT_EXIT",
            libc::PTRACE_EVENT_SECCOMP => "SECCOMP",
            _ => "?",
        };
        self.log_info(format_args!("[{pid}] EVENT {event_name}"));

        match event {
            libc::PTRACE_EVENT_EXEC => {
                // execve clears DR0/DR7 (verified empirically:
                // post-exec DR0=0x0 DR7=0x0). Drop our record so the
                // main-loop arm path re-arms on the next event for
                // this pid. The main loop's "if !bp.is_armed() && pid
                // == target && state != Tracing" check handles the
                // re-arm; no inline arm here.
                self.bp.clear_record();
                log::debug!("[{pid}] EXEC: cleared BP record (kernel resets DR0/DR7 on exec)");
            }
            libc::PTRACE_EVENT_FORK | libc::PTRACE_EVENT_VFORK | libc::PTRACE_EVENT_CLONE => {
                match ptrace::getevent(Pid::from_raw(pid)) {
                    Ok(msg) => {
                        let new_pid = msg as pid_t;
                        self.log_info(format_args!(
                            "[{pid}] {event_name} -> child pid={new_pid}"
                        ));

                        // Adopt the new pid as target only if we
                        // don't have one yet. wine spawns many
                        // CLONE_THREAD workers (cmdline still
                        // includes the PE basename); chasing them
                        // would lose the actual main-thread pid. The
                        // BP fires for whichever thread reaches the
                        // anchor, so we don't need DR0 on workers.
                        if self.target_pid.is_none()
                            && detect::cmdline_matches(new_pid, self.basename)
                        {
                            self.target_pid = Some(new_pid);
                            self.log_info(format_args!(
                                "[{new_pid}] detected {} @{event_name} (cmdline match)",
                                self.basename,
                            ));
                            self.bp.clear_record();
                        }
                    }
                    Err(e) => {
                        self.log_info(format_args!("[{pid}] getevent failed: {e}"));
                    }
                }
                return Ok(DispatchResult {
                    pid: Some(Pid::from_raw(pid)),
                    action: ResumeAction::Cont(Some(sig)),
                });
            }
            _ => {}
        }
        Ok(DispatchResult {
            pid: Some(Pid::from_raw(pid)),
            action: ResumeAction::Cont(Some(sig)),
        })
    }

    fn handle_sigtrap(
        &mut self,
        pid: pid_t,
        stdout: &mut BufWriter<io::StdoutLock>,
    ) -> Result<DispatchResult> {
        // Classify the SIGTRAP via PTRACE_GETSIGINFO:
        //   si_code == TRAP_HWBKPT (4)  -> our HW BP fired.
        //   si_code == TRAP_STEP   (1)  -> PTRACE_SINGLESTEP completion.
        //   anything else                 -> wine-internal exception
        //                                   (e.g. single-step in wine
        //                                   code we shouldn't be
        //                                   stepping into).
        let si = breakpoint::getsiginfo(pid).ok();
        let si_code = si.as_ref().map(|s| s.si_code).unwrap_or(-1);
        let si_addr = si
            .as_ref()
            .map(|s| unsafe { s.si_addr() as u64 })
            .unwrap_or(0);

        let regs = breakpoint::getregs(pid)?;
        let rip = regs.rip;

        let armed_str = match self.bp.addr {
            Some(a) => format!("armed=0x{a:x}"),
            None => "unarmed".to_string(),
        };
        self.log_info(format_args!(
            "[{pid}] SIGTRAP rip=0x{rip:x} si_code={si_code} si_addr=0x{si_addr:x} {armed_str}"
        ));

        // Detect target as last-ditch fallback if detection has not
        // yet fired (cmdline read may have failed earlier).
        if self.target_pid.is_none() {
            if detect::cmdline_matches(pid, self.basename) {
                self.target_pid = Some(pid);
                self.log_info(format_args!(
                    "[{pid}] detected {} @stop (cmdline match)",
                    self.basename,
                ));
                self.bp.clear_record();
            }
        }

        // Non-target pid: just continue.
        if Some(pid) != self.target_pid {
            return Ok(DispatchResult {
                pid: Some(Pid::from_raw(pid)),
                action: ResumeAction::Cont(None),
            });
        }

        // Distinguish our BP fire from single-step completion.
        if si_code == breakpoint::TRAP_HWBKPT {
            // Our HW BP fired.
            let arm_addr = self
                .bp
                .addr
                .ok_or_else(|| anyhow::anyhow!("TRAP_HWBKPT but BP not armed"))?;

            // Sanity: RIP should equal the BP address (no +1 for HW
            // BPs). If it doesn't, something is wrong; log and treat
            // as our BP anyway.
            if rip != arm_addr {
                log::warn!(
                    "[{pid}] HW BP trap at RIP=0x{rip:x} but armed=0x{arm_addr:x} \
                     - mismatch (kernel should report exact BP addr)"
                );
            }

            // Disarm before advancing (no rewind for HW BPs).
            self.bp.disarm(pid)?;

            writeln!(stdout, "BP_HIT 0x{arm_addr:x}")?;
            stdout.flush()?;

            self.bp_fired = true;
            self.phase += 1;
            let steps = self.steps;
            self.steps = 0;
            self.cur_idx += 1;

            if self.cur_idx >= self.ranges.len() {
                // Past the last range; switch to CONT (no more
                // logging).
                let last_end = self.ranges.last().and_then(|r| r.end);
                if let Some(end) = last_end {
                    self.state = State::ContBetween;
                    writeln!(
                        stdout,
                        "PHASE {phase} CONT stop_addr=0x{end:x} steps={steps}",
                        phase = self.phase,
                        end = end,
                        steps = steps,
                    )?;
                    stdout.flush()?;
                } else {
                    self.cur_idx = self.ranges.len() - 1;
                    self.state = State::Tracing;
                    writeln!(
                        stdout,
                        "PHASE {phase} SINGLE-STEP anchor=0x{arm_addr:x} steps={steps}",
                        phase = self.phase,
                        arm_addr = arm_addr,
                        steps = steps,
                    )?;
                    stdout.flush()?;
                }
            } else {
                // Arm the next range's BP and switch to CONT until
                // it fires.
                self.arm_current_range(pid, stdout)?;
            }

            return Ok(DispatchResult {
                pid: Some(Pid::from_raw(pid)),
                action: match self.state {
                    State::Tracing => ResumeAction::Singlestep,
                    State::Idle | State::ContBetween => ResumeAction::Cont(None),
                },
            });
        }

        // Not a BP fire. If we're in Tracing, this is a single-step
        // completion; classify the instruction and continue stepping.
        // If we're NOT in Tracing (Idle/ContBetween), the trap is
        // unexpected — log it and CONT.
        if self.state == State::Tracing {
            let (b0, b1) = breakpoint::peek_two_bytes(pid, rip)?;
            if let Some(kind) = instruction::classify(b0, b1) {
                let label = match kind {
                    instruction::OpKind::Call => "CALL",
                    instruction::OpKind::CallInd => "CALL_IND",
                    instruction::OpKind::Ret => "RET",
                    instruction::OpKind::RetN => "RET_N",
                };
                writeln!(stdout, "{label} 0x{rip:x}")?;
                stdout.flush()?;
            }
            self.steps += 1;

            // Range-end check.
            if let Some(end) = self.ranges[self.cur_idx].end {
                if rip == end {
                    self.phase += 1;
                    let steps = self.steps;
                    self.steps = 0;
                    self.cur_idx += 1;

                    if self.cur_idx >= self.ranges.len() {
                        self.state = State::ContBetween;
                        writeln!(
                            stdout,
                            "PHASE {phase} CONT stop_addr=0x{end:x} steps={steps}",
                            phase = self.phase,
                            end = end,
                            steps = steps,
                        )?;
                        stdout.flush()?;
                        return Ok(DispatchResult {
                            pid: Some(Pid::from_raw(pid)),
                            action: ResumeAction::Cont(None),
                        });
                    } else {
                        self.state = State::ContBetween;
                        writeln!(
                            stdout,
                            "PHASE {phase} CONT stop_addr=0x{end:x} steps={steps}",
                            phase = self.phase,
                            end = end,
                            steps = steps,
                        )?;
                        stdout.flush()?;
                        self.arm_current_range(pid, stdout)?;
                        return Ok(DispatchResult {
                            pid: Some(Pid::from_raw(pid)),
                            action: ResumeAction::Cont(None),
                        });
                    }
                }
            }

            return Ok(DispatchResult {
                pid: Some(Pid::from_raw(pid)),
                action: ResumeAction::Singlestep,
            });
        }

        // Not a BP fire and not in Tracing — unexpected. Log and
        // CONT (don't abort; the tracee may recover).
        log::warn!(
            "[{pid}] unexpected SIGTRAP (si_code={si_code}) outside Tracing - CONT"
        );
        Ok(DispatchResult {
            pid: Some(Pid::from_raw(pid)),
            action: ResumeAction::Cont(None),
        })
    }

    /// Arm DR0 at the current range's start address. Single attempt;
    /// failure aborts via `?`.
    fn arm_current_range(
        &mut self,
        pid: pid_t,
        stdout: &mut BufWriter<io::StdoutLock>,
    ) -> Result<()> {
        let range = self.ranges[self.cur_idx];
        let addr = match range.start {
            Some(a) => a,
            None => {
                anyhow::bail!(
                    "range {} has no start address (PE derivation was already done at startup)",
                    self.cur_idx
                );
            }
        };

        self.bp.arm(pid, addr)?;
        self.log_info(format_args!(
            "[{pid}] ARM range[{idx}] @ 0x{addr:x} (HW BP via DR0)",
            idx = self.cur_idx,
        ));

        if self.cur_idx == 0 && self.phase == 0 {
            self.state = State::ContBetween;
            writeln!(
                stdout,
                "PHASE 0 CONT anchor=0x{addr:x} steps=0",
                addr = addr,
            )?;
            stdout.flush()?;
        }

        Ok(())
    }

    /// True iff the BP has fired at least once during this run.
    /// Used by `handle_exit` / `handle_signal_exit` to detect "tracee
    /// exited without BP firing" — a fatal condition for a trace.
    fn bp_fired_at_least_once(&self) -> bool {
        self.bp_fired
    }

    fn resume(&self, pid: pid_t, action: ResumeAction) -> Result<()> {
        let p = Pid::from_raw(pid);
        match action {
            ResumeAction::Cont(sig) => {
                ptrace::cont(p, sig).with_context(|| format!("PTRACE_CONT({pid}) failed"))?;
            }
            ResumeAction::Singlestep => {
                ptrace::step(p, None)
                    .with_context(|| format!("PTRACE_SINGLESTEP({pid}) failed"))?;
            }
        }
        Ok(())
    }

    fn cleanup(&mut self, pid: pid_t) -> Result<()> {
        let _ = self.bp.disarm(pid);
        Ok(())
    }

    fn log_info(&self, args: std::fmt::Arguments<'_>) {
        log::info!("{}", args);
    }

    /// Probe `/proc/<pid>/cmdline` for the target basename and mark
    /// the pid as the trace target on first match. Idempotent.
    fn maybe_detect(&mut self, pid: pid_t) {
        if self.target_pid.is_some() {
            return;
        }
        if detect::cmdline_matches(pid, self.basename) {
            self.target_pid = Some(pid);
            self.log_info(format_args!(
                "[{pid}] detected {} (cmdline match at EXEC)",
                self.basename,
            ));
        }
    }
}

/// Internal resume action.
#[derive(Debug, Clone, Copy)]
enum ResumeAction {
    Cont(Option<Signal>),
    Singlestep,
}

/// Dispatch result: which pid to resume, and how.
struct DispatchResult {
    pid: Option<Pid>,
    action: ResumeAction,
}
