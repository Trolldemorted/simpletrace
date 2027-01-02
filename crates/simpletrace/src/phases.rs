//! The `PHASE` events: 2n+1 starts range n, 2n+2 ends it.

use std::io;

use simpletrace_common::{Event, Mode};

use crate::output;

#[derive(Debug, Default)]
pub struct Phases {
    number: u64,
    announced: bool,
    /// Instructions executed in the current range.
    pub steps: u64,
}

impl Phases {
    /// Report PHASE 0, once.
    pub fn announce(&mut self, pid: i32, anchor: u64) -> io::Result<()> {
        if std::mem::replace(&mut self.announced, true) {
            return Ok(());
        }
        self.emit(pid, Mode::Cont, anchor, 0, 0)
    }

    pub fn start(&mut self, pid: i32, anchor: u64, stop_addr: u64) -> io::Result<()> {
        (self.number, self.steps) = (self.number + 1, 0);
        self.emit(pid, Mode::SingleStep, anchor, stop_addr, 0)
    }

    pub fn end(&mut self, pid: i32, stop_addr: u64) -> io::Result<()> {
        self.number += 1;
        self.emit(pid, Mode::Cont, 0, stop_addr, self.steps)
    }

    fn emit(&self, pid: i32, mode: Mode, anchor: u64, stop_addr: u64, steps: u64) -> io::Result<()> {
        output::emit(pid, &Event::Phase { phase_number: self.number, mode, anchor, stop_addr, steps })
    }
}
