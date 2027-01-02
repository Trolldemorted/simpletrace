//! Keeps the status of the run, and the `--status` file, up to date.

use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use simpletrace_common::status::{Outcome, RangeState, Status, TargetState};

use crate::cli::{Anchor, TraceRange};

/// Why the recording ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    TargetExited,
    BpNeverFired,
    Timeout,
    TargetKilled,
    Interrupted,
    SignalLoop {
        signal: String,
        rip: u64,
    },
    /// All ranges are over, and the target runs on by itself.
    Detached,
    ExecFailed,
    #[cfg(target_os = "linux")]
    PtraceDenied,
}

pub struct Report {
    path: Option<PathBuf>,
    status: Status,
}

impl Report {
    /// Replaces a file left by an earlier run at once.
    pub fn new(path: Option<PathBuf>, ranges: &[TraceRange], only_ranges: bool) -> Result<Self> {
        let name = |anchor: &Option<Anchor>| anchor.as_ref().map(Anchor::to_string);
        let mut status = Status::new(ranges.iter().map(|r| (name(&r.start), name(&r.end))).collect());
        status.left_out = only_ranges.then_some(0);
        if let Some(path) = &path {
            write(path, &status).with_context(|| format!("cannot write `{}`", path.display()))?;
        }
        Ok(Self { path, status })
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    pub fn update(&mut self, change: impl FnOnce(&mut Status)) {
        let old = self.status.clone();
        change(&mut self.status);
        self.status.completed = self.status.ranges.iter().filter(|r| r.state == RangeState::Completed).count();
        if let Some(path) = self.path.as_ref().filter(|_| self.status != old) {
            if let Err(e) = write(path, &self.status) {
                log::warn!("cannot write `{}`: {e}", path.display());
            }
        }
    }

    /// Count an event that `--only-ranges` leaves out. There can be hundreds of thousands,
    /// so the file gets the new number only with the next other change.
    pub fn leave_out(&mut self) {
        *self.status.left_out.get_or_insert(0) += 1;
    }

    pub fn set_range(&mut self, index: usize, state: RangeState) {
        self.update(|status| status.ranges[index].state = state);
    }

    pub fn finish(&mut self, outcome: Outcome, message: Option<String>) {
        self.update(|status| {
            (status.outcome, status.message) = (Some(outcome), message);
            if status.target.state == TargetState::Running {
                status.target.state = TargetState::Killed;
            }
            for range in status.ranges.iter_mut().filter(|r| r.state == RangeState::Tracing) {
                range.state = RangeState::Incomplete;
            }
        });
    }
}

/// Readers see the old or the new content, never a part of it.
fn write(path: &Path, status: &Status) -> io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let mut json = serde_json::to_string(status)?;
    json.push('\n');
    std::fs::write(&temporary, json).and_then(|()| std::fs::rename(&temporary, path)).inspect_err(|_| {
        let _ = std::fs::remove_file(&temporary);
    })
}
