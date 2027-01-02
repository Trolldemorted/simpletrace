//! The output stream: events and the log, as ndjson or text.

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use simpletrace_common::status::Status;
use simpletrace_common::{Event, Mode};

/// The upstream text row; events without one go to the log instead.
fn to_text(event: &Event) -> Option<String> {
    Some(match event {
        Event::BpHit { ip, .. } => format!("BP_HIT 0x{ip:x}"),
        Event::Call { ip, .. } => format!("CALL 0x{ip:x}"),
        Event::CallInd { ip, .. } => format!("CALL_IND 0x{ip:x}"),
        Event::Ret { ip, imm: false, .. } => format!("RET 0x{ip:x}"),
        Event::Ret { ip, imm: true, .. } => format!("RET_N 0x{ip:x}"),
        Event::Phase { phase_number: n, mode, anchor, stop_addr, steps } => match mode {
            Mode::SingleStep => format!("PHASE {n} SINGLE-STEP anchor=0x{anchor:x} steps={steps}"),
            Mode::Cont if *n == 0 => format!("PHASE {n} CONT anchor=0x{anchor:x} steps={steps}"),
            Mode::Cont => format!("PHASE {n} CONT stop_addr=0x{stop_addr:x} steps={steps}"),
        },
        _ => return None,
    })
}

fn timestamp() -> String {
    humantime::format_rfc3339_micros(SystemTime::now()).to_string()
}

static NDJSON: AtomicBool = AtomicBool::new(false);
/// `pid` reported on LOG lines: the traced process, 0 before it exists.
static LOG_PID: AtomicI32 = AtomicI32::new(0);

pub fn set_log_pid(pid: i32) {
    LOG_PID.store(pid, Ordering::Relaxed);
}

/// Lines that have not been written yet, and since when.
static BUFFER: Mutex<(Vec<u8>, Option<Instant>)> = Mutex::new((Vec::new(), None));
/// How long a line may be held back: consumers tail the stream live. On Windows, a
/// write can take longer than thousands of steps if the output is a file.
const DELAY: Duration = Duration::from_millis(if cfg!(windows) { 100 } else { 0 });

fn write_stdout(line: String) -> io::Result<()> {
    let mut buffer = BUFFER.lock().unwrap_or_else(PoisonError::into_inner);
    buffer.0.extend_from_slice(line.as_bytes());
    buffer.0.push(b'\n');
    if buffer.1.get_or_insert_with(Instant::now).elapsed() < DELAY && buffer.0.len() < 1 << 16 {
        return Ok(());
    }
    write_buffer(&mut buffer)
}

fn write_buffer((bytes, since): &mut (Vec<u8>, Option<Instant>)) -> io::Result<()> {
    *since = None;
    let mut out = io::stdout().lock();
    let result = out.write_all(bytes).and_then(|()| out.flush());
    bytes.clear();
    result
}

/// Write what was held back. To be called before waiting for the target.
pub fn flush() -> io::Result<()> {
    write_buffer(&mut BUFFER.lock().unwrap_or_else(PoisonError::into_inner))
}

pub fn emit(pid: i32, event: &Event) -> io::Result<()> {
    if NDJSON.load(Ordering::Relaxed) {
        return write_stdout(event.to_json(pid, &timestamp()));
    }
    match to_text(event) {
        Some(row) => write_stdout(row),
        None => {
            log::info!("[{pid}] {event:?}");
            Ok(())
        }
    }
}

/// The last line, whatever the log level.
pub fn emit_outcome(status: &Status) -> io::Result<()> {
    if NDJSON.load(Ordering::Relaxed) {
        emit(LOG_PID.load(Ordering::Relaxed), &Event::Outcome { status: status.clone() })?;
        return flush();
    }
    let outcome = serde_json::to_value(status.outcome).unwrap_or_default();
    let outcome = outcome.as_str().unwrap_or_default();
    match &status.message {
        None => log::info!("SIMPLETRACE_OUTCOME={outcome}"),
        Some(message) => log::error!("SIMPLETRACE_OUTCOME={outcome}: {message}"),
    }
    flush()
}

struct Logger;

impl log::Log for Logger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        // A broken output stream is reported by `emit`.
        let _ = if NDJSON.load(Ordering::Relaxed) {
            let event = Event::Log {
                level: record.level().to_string(),
                target: record.target().to_string(),
                message: record.args().to_string(),
            };
            write_stdout(event.to_json(LOG_PID.load(Ordering::Relaxed), &timestamp()))
        } else {
            let row = format!("{} {:5} [{}] {}", timestamp(), record.level(), record.target(), record.args());
            io::stderr().lock().write_all(format!("{row}\n").as_bytes())
        };
    }

    fn flush(&self) {}
}

pub fn init(ndjson: bool, level: log::LevelFilter) {
    NDJSON.store(ndjson, Ordering::Relaxed);
    log::set_logger(&Logger).expect("logger is installed once");
    log::set_max_level(level);
}
