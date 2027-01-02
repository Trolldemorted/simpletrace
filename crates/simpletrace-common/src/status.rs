//! What happened in a run: the content of the `--status` file and of the
//! `OUTCOME` event that ends a trace.

use serde::{Deserialize, Serialize};

use crate::nullable;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    /// null while the recording is running. If it still is once `tracer_pid` is
    /// gone, the tracer was killed.
    #[serde(deserialize_with = "nullable")]
    pub outcome: Option<Outcome>,
    /// Details of the outcome, for humans.
    #[serde(deserialize_with = "nullable")]
    pub message: Option<String>,
    pub tracer_pid: u32,
    /// Number of ranges, and how many of them are `COMPLETED`.
    pub requested: usize,
    pub completed: usize,
    pub ranges: Vec<RangeStatus>,
    pub target: TargetStatus,
    /// Number of signals (STOPPED) that `--only-ranges` left out; null if it was not given. Traces
    /// from before this field existed do not have it, and can still be read.
    #[serde(default)]
    pub left_out: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    /// The target exited or was detached, and all ranges were completed.
    Success,
    /// The target exited or was detached, but not all ranges were completed.
    Incomplete,
    /// The target exited without reaching any START.
    BpNeverFired,
    /// `--duration` expired.
    TimeoutAbort,
    /// A signal, or on Windows an exception that nobody handled, killed the target.
    TargetKilled,
    /// The target faulted forever.
    SignalLoop,
    /// A signal interrupted the tracer.
    Interrupted,
    ExecFailed,
    PtraceDenied,
    InvalidArguments,
    /// The tracer failed.
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RangeStatus {
    /// As requested; null is the entry point.
    #[serde(deserialize_with = "nullable")]
    pub start: Option<String>,
    /// As requested; null is the end of the thread.
    #[serde(deserialize_with = "nullable")]
    pub end: Option<String>,
    pub state: RangeState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RangeState {
    /// START was not reached (yet).
    Waiting,
    Tracing,
    Completed,
    /// Started, but END was not reached.
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetStatus {
    #[serde(deserialize_with = "nullable")]
    pub pid: Option<i32>,
    pub state: TargetState,
    /// If it is `EXITED`.
    #[serde(deserialize_with = "nullable")]
    pub exit_code: Option<i32>,
    /// If it is `SIGNALED`.
    #[serde(deserialize_with = "nullable")]
    pub signal: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TargetState {
    /// Not started or not identified (yet).
    NotFound,
    Running,
    Exited,
    /// Killed by a signal that did not come from the tracer.
    Signaled,
    /// Left running after the last range, see `--detach`.
    Detached,
    /// Killed by the tracer.
    Killed,
}

impl Status {
    /// Of a run that is about to start.
    pub fn new(ranges: Vec<(Option<String>, Option<String>)>) -> Self {
        Self {
            outcome: None,
            message: None,
            tracer_pid: std::process::id(),
            requested: ranges.len(),
            completed: 0,
            ranges: ranges
                .into_iter()
                .map(|(start, end)| RangeStatus { start, end, state: RangeState::Waiting })
                .collect(),
            target: TargetStatus { pid: None, state: TargetState::NotFound, exit_code: None, signal: None },
            left_out: None,
        }
    }

    pub fn is_complete(&self) -> bool {
        self.completed == self.requested
    }
}
