//! The trace format: one JSON event per line, written by `simpletrace` and read
//! by `simpletrace-diff`.
//!
//! The field names and types are a contract with
//! `p3pyutil/trace_events.py`, which rejects unknown keys: do not add fields
//! here without changing the consumer first.

pub mod anchor;

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Target {
    Raw { raw: u64 },
    Module { module: String, offset: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[serde(rename = "CONT")]
    Cont,
    #[serde(rename = "SINGLE_STEP")]
    SingleStep,
}

/// Fields marked `skip` are only used by the tracer's text format; they are not
/// part of the JSON and are 0 or false after reading.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Event {
    Exec {
        binary: String,
    },
    Fork {
        parent_pid: i32,
        child_pid: i32,
        detached: bool,
    },
    Vfork {
        parent_pid: i32,
        child_pid: i32,
        detached: bool,
    },
    Clone {
        parent_pid: i32,
        child_pid: i32,
        detached: bool,
    },
    /// `code` is the raw waitpid status word.
    Exit {
        code: i32,
    },
    Stopped {
        signal: String,
        rip: u64,
    },
    BpHit {
        target: Target,
        #[serde(skip)]
        ip: u64,
    },
    Call {
        target: Target,
        dest: Option<Target>,
        #[serde(skip)]
        ip: u64,
    },
    CallInd {
        target: Target,
        via: String,
        dest: Option<Target>,
        #[serde(skip)]
        ip: u64,
    },
    /// `target` is the popped return address.
    Ret {
        target: u64,
        #[serde(skip)]
        ip: u64,
        #[serde(skip)]
        imm: bool,
    },
    /// `stop_addr` of a SINGLE_STEP phase is END; 0 if the range has none, and
    /// `UNRESOLVED` if its module is not mapped yet.
    Phase {
        phase_number: u64,
        mode: Mode,
        anchor: u64,
        stop_addr: u64,
        steps: u64,
    },
    /// A loaded image. The kernel's own code is `[vdso]` and `[vsyscall]`.
    Mmap {
        base: u64,
        size: u64,
        module: Option<String>,
        offset: u64,
    },
    Munmap {
        base: u64,
        size: u64,
    },
    Log {
        level: String,
        target: String,
        message: String,
    },
}

/// `stop_addr` of a range whose END has no address yet.
pub const UNRESOLVED: u64 = u64::MAX;

/// `target` of the LOG events that `Completion` is read from.
pub const LOG_TARGET: &str = "simpletrace";

/// How many of the requested ranges ran from START to END (or, without END, to
/// the end of the target). The last LOG but one of every orderly recording: a
/// trace without it was cut short.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub completed: usize,
    pub requested: usize,
}

impl Completion {
    const PREFIX: &str = "SIMPLETRACE_RANGES=";

    pub fn parse(message: &str) -> Option<Self> {
        let (completed, requested) = message.strip_prefix(Self::PREFIX)?.split_once('/')?;
        Some(Self { completed: completed.parse().ok()?, requested: requested.parse().ok()? })
    }

    pub fn is_full(&self) -> bool {
        self.completed == self.requested
    }
}

impl fmt::Display for Completion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}/{}", Self::PREFIX, self.completed, self.requested)
    }
}

#[derive(Serialize)]
struct Line<'a> {
    #[serde(flatten)]
    event: &'a Event,
    timestamp: &'a str,
    pid: i32,
}

impl Event {
    pub fn to_json(&self, pid: i32, timestamp: &str) -> String {
        serde_json::to_string(&Line { event: self, timestamp, pid }).expect("events always serialize")
    }

    /// Read one line. Unknown event kinds are errors.
    pub fn from_json(line: &str) -> serde_json::Result<Self> {
        serde_json::from_str(line)
    }

    /// The `pid` of a line.
    pub fn read_pid(line: &str) -> Option<i32> {
        #[derive(Deserialize)]
        struct Pid {
            pid: i32,
        }
        serde_json::from_str::<Pid>(line).ok().map(|p| p.pid)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Target::Raw { raw } => write!(f, "0x{raw:x}"),
            Target::Module { module, offset } => write!(f, "{module}!0x{offset:x}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(e: Event) -> serde_json::Value {
        let mut v: serde_json::Value = serde_json::from_str(&e.to_json(7, "now")).unwrap();
        assert_eq!(v.as_object_mut().unwrap().remove("timestamp").unwrap(), "now");
        v
    }

    #[test]
    fn wire_format() {
        let raw = Target::Raw { raw: 16 };
        let module = Target::Module { module: "a.dll".into(), offset: 4 };
        assert_eq!(
            json(Event::CallInd { target: module, via: "eax".into(), dest: Some(raw.clone()), ip: 1 }),
            serde_json::json!({"kind":"CALL_IND","pid":7,"via":"eax",
                "target":{"kind":"module","module":"a.dll","offset":4},
                "dest":{"kind":"raw","raw":16}})
        );
        assert_eq!(
            json(Event::BpHit { target: raw, ip: 16 }),
            serde_json::json!({"kind":"BP_HIT","pid":7,"target":{"kind":"raw","raw":16}})
        );
        assert_eq!(
            json(Event::Phase { phase_number: 1, mode: Mode::SingleStep, anchor: 1, stop_addr: 2, steps: 0 }),
            serde_json::json!({"kind":"PHASE","pid":7,"phase_number":1,"mode":"SINGLE_STEP",
                "anchor":1,"stop_addr":2,"steps":0})
        );
    }

    #[test]
    fn reads_what_it_writes() {
        let target = || Target::Module { module: "a.dll".into(), offset: 4 };
        let (parent_pid, child_pid, detached) = (1, 2, true);
        for event in [
            Event::Exec { binary: "/a".into() },
            Event::Fork { parent_pid, child_pid, detached },
            Event::Vfork { parent_pid, child_pid, detached },
            Event::Clone { parent_pid, child_pid, detached },
            Event::Exit { code: 256 },
            Event::Stopped { signal: "SIGSEGV".into(), rip: u64::MAX },
            Event::BpHit { target: target(), ip: 0 },
            Event::Call { target: target(), dest: None, ip: 0 },
            Event::CallInd { target: target(), via: "eax".into(), dest: Some(Target::Raw { raw: 1 }), ip: 0 },
            Event::Ret { target: 5, ip: 0, imm: false },
            Event::Phase { phase_number: 2, mode: Mode::Cont, anchor: 0, stop_addr: 1, steps: 9 },
            Event::Mmap { base: 1, size: 2, module: None, offset: 0 },
            Event::Munmap { base: 1, size: 2 },
            Event::Log { level: "INFO".into(), target: "t".into(), message: "m".into() },
        ] {
            assert_eq!(Event::from_json(&event.to_json(1, "now")).unwrap(), event);
        }
        assert!(Event::from_json(r#"{"kind":"NEW"}"#).is_err());
        assert_eq!(Event::read_pid(&Event::Exit { code: 0 }.to_json(7, "now")), Some(7));
        let c = Completion { completed: 1, requested: 2 };
        assert_eq!(Completion::parse(&c.to_string()), Some(c));
    }
}
