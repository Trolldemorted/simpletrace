//! The trace format: one JSON event per line, written by `simpletrace` and read
//! by `simpletrace-diff`.
//!
//! The field names and types are a contract with all readers. They reject what
//! they do not know (`Event::from_json` does, and so may others), so a new field
//! breaks older ones.

pub mod anchor;

use std::fmt;

use serde::de::{DeserializeOwned, Error};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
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
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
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
        #[serde(deserialize_with = "nullable")]
        dest: Option<Target>,
        #[serde(skip)]
        ip: u64,
    },
    CallInd {
        target: Target,
        via: String,
        #[serde(deserialize_with = "nullable")]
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
        #[serde(deserialize_with = "nullable")]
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

    /// Read one line: the event and its `pid`. Anything that the format does not
    /// define is an error, because it means that the reader misses something.
    pub fn from_json(line: &str) -> serde_json::Result<(Self, i32)> {
        let mut fields: Map<String, Value> = serde_json::from_str(line)?;
        let kind = fields.get("kind").and_then(Value::as_str).unwrap_or("an event without kind").to_string();
        let result = take::<String>(&mut fields, "timestamp")
            .and_then(|_| take(&mut fields, "pid"))
            .and_then(|pid| Ok((Event::deserialize(Value::Object(fields))?, pid)));
        result.map_err(|e| {
            // serde appends the list of all known fields.
            let message = e.to_string();
            let message = message.split(", expected ").next().unwrap_or_default();
            if message == format!("unknown variant `{kind}`") {
                return serde_json::Error::custom(format!("unknown event kind `{kind}`"));
            }
            serde_json::Error::custom(format!("{message} in {kind}"))
        })
    }
}

fn take<T: DeserializeOwned>(fields: &mut Map<String, Value>, name: &'static str) -> serde_json::Result<T> {
    let value = fields.remove(name).ok_or_else(|| serde_json::Error::missing_field(name))?;
    serde_json::from_value(value).map_err(|e| serde_json::Error::custom(format!("`{name}`: {e}")))
}

/// An optional value whose key must be there all the same: `null`, not absent.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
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
            assert_eq!(Event::from_json(&event.to_json(1, "now")).unwrap(), (event, 1));
        }
        let c = Completion { completed: 1, requested: 2 };
        assert_eq!(Completion::parse(&c.to_string()), Some(c));
    }

    #[test]
    fn rejects_what_the_format_does_not_define() {
        let target = Target::Module { module: "a.dll".into(), offset: 4 };
        let call = Event::Call { target: target.clone(), dest: Some(target), ip: 0 }.to_json(1, "now");
        let error = |from: &str, to: &str| {
            assert!(call.contains(from), "{from}");
            Event::from_json(&call.replacen(from, to, 1)).unwrap_err().to_string()
        };
        assert_eq!(error(r#""pid""#, r#""new":1,"pid""#), "unknown field `new` in CALL");
        assert_eq!(error(r#""offset""#, r#""new":1,"offset""#), "unknown field `new` in CALL");
        // Internal to the tracer.
        assert_eq!(error(r#""pid""#, r#""ip":1,"pid""#), "unknown field `ip` in CALL");
        assert_eq!(error(r#""CALL""#, r#""NEW""#), "unknown event kind `NEW`");
        assert_eq!(error(r#","pid":1"#, ""), "missing field `pid` in CALL");
        assert_eq!(error(r#""timestamp":"now","#, ""), "missing field `timestamp` in CALL");
        assert_eq!(error(r#""dest""#, r#""target""#), "missing field `dest` in CALL");
        assert!(error(r#""pid":1"#, r#""pid":"1""#).contains("`pid`: invalid type"));
        // A line that was cut off can be told from one that is wrong.
        assert!(Event::from_json(&call[..20]).unwrap_err().is_eof());
        assert!(!Event::from_json(&call.replace("pid", "new")).unwrap_err().is_eof());
    }
}
