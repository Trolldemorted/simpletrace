//! `--ignore-call`: drop calls of a function together with all that it runs.

use std::path::Path;

use anyhow::{Context, Result};
use simpletrace_common::anchor::{parse_hex, symbol_offset};
use simpletrace_common::Target;

use crate::Op;

pub struct Function {
    /// As given on the command line.
    pub name: String,
    module: String,
    offset: u64,
}

impl Function {
    /// `MODULE!SYMBOL` or `MODULE!0xOFFSET`. Traces have no symbols, so SYMBOL is
    /// looked up in a file: MODULE itself if it is a path, or `map`.
    pub fn resolve(arg: &str, map: Option<&Path>) -> Result<Self> {
        let (path, function) =
            arg.rsplit_once('!').with_context(|| format!("expected MODULE!SYMBOL or MODULE!0xOFFSET, not `{arg}`"))?;
        let path = Path::new(path);
        let module = path.file_name().with_context(|| format!("no module name in `{arg}`"))?;
        let offset = if function.starts_with(|c: char| c.is_ascii_digit()) {
            parse_hex(function).map_err(anyhow::Error::msg)?
        } else {
            let file = if path.is_file() {
                path
            } else {
                map.filter(|m| m.file_name().is_some_and(|n| n.eq_ignore_ascii_case(module))).with_context(|| {
                    format!("cannot look up `{arg}`: `{}` is not a file; give its path", path.display())
                })?
            };
            symbol_offset(file, function)?
        };
        Ok(Self { name: arg.to_string(), module: module.to_string_lossy().into_owned(), offset })
    }

    fn is(&self, target: &Target) -> bool {
        matches!(target, Target::Module { module, offset }
            if *offset == self.offset && module.eq_ignore_ascii_case(&self.module))
    }
}

/// Finds the events to drop in one trace.
pub struct Filter<'a> {
    functions: &'a [Function],
    /// Call sites from the ignored call inwards, while it runs.
    stack: Vec<Target>,
    /// The function that runs, and the line it was called in.
    current: (usize, usize),
    /// Calls and dropped events of each function.
    pub counts: Vec<(usize, usize)>,
}

impl<'a> Filter<'a> {
    pub fn new(functions: &'a [Function]) -> Self {
        Self { functions, stack: Vec::new(), current: (0, 0), counts: vec![(0, 0); functions.len()] }
    }

    /// Whether to drop this event.
    pub fn drops(&mut self, line: usize, op: Op, site: &Target, dest: Option<&Target>) -> bool {
        if self.stack.is_empty() {
            let Some(i) = dest.and_then(|d| self.functions.iter().position(|f| f.is(d))) else { return false };
            self.current = (i, line);
            self.counts[i].0 += 1;
        }
        self.counts[self.current.0].1 += 1;
        if op != Op::Ret {
            self.stack.push(site.clone());
        } else if let Some(i) = self.stack.iter().rposition(|call| is_after(call, site)) {
            // Calls and returns do not always pair up (`call` and `pop`, longjmp),
            // so go by the return address instead of counting.
            self.stack.truncate(i);
        }
        true
    }

    /// End of a range: the ignored function that is still running, if any.
    pub fn finish(&mut self) -> Option<String> {
        let running = !self.stack.is_empty();
        self.stack.clear();
        running.then(|| format!("`{}`, called in line {}", self.functions[self.current.0].name, self.current.1))
    }
}

/// Whether `ret` can be the return address of the call instruction at `call`,
/// which is 2 to 15 bytes long.
fn is_after(call: &Target, ret: &Target) -> bool {
    let (from, to) = match (call, ret) {
        (Target::Raw { raw: a }, Target::Raw { raw: b }) => (a, b),
        (Target::Module { module: m, offset: a }, Target::Module { module: n, offset: b }) if m == n => (a, b),
        _ => return false,
    };
    to.checked_sub(*from).is_some_and(|length| (2..=15).contains(&length))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(offset: u64) -> Target {
        Target::Module { module: "b.exe".into(), offset }
    }

    /// Which events are kept, and whether the function returned. Positive: a
    /// call from .0 to .1; .1 == 0: a return to .0.
    fn run(events: &[(u64, u64)]) -> (Vec<usize>, bool) {
        let functions = [Function::resolve("B.exe!0x1000", None).unwrap()];
        let mut filter = Filter::new(&functions);
        let kept = events.iter().enumerate().filter(|(i, &(site, dest))| {
            let (op, dest) = if dest == 0 { (Op::Ret, None) } else { (Op::Call, Some(at(dest))) };
            !filter.drops(*i, op, &at(site), dest.as_ref())
        });
        let kept = kept.map(|(i, _)| i).collect();
        (kept, filter.finish().is_none())
    }

    #[test]
    fn drops_the_call_with_all_that_it_runs() {
        // Nested calls, then an unrelated call that stays.
        assert_eq!(
            run(&[(0x10, 0x1000), (0x1004, 0x2000), (0x1009, 0), (0x15, 0), (0x15, 0x3000), (0x1a, 0)]),
            (vec![4, 5], true)
        );
        // Twice, back to back.
        assert_eq!(run(&[(0x10, 0x1000), (0x15, 0), (0x15, 0x1000), (0x1a, 0), (0x99, 0)]), (vec![4], true));
        // `call next; pop` never returns.
        assert_eq!(run(&[(0x10, 0x1000), (0x1004, 0x1009), (0x15, 0), (0x99, 0)]), (vec![3], true));
        // The function gets to its own call site again.
        assert_eq!(
            run(&[(0x10, 0x1000), (0x1004, 0x8), (0x10, 0x1000), (0x15, 0), (0x1009, 0), (0x15, 0), (0x99, 0)]),
            (vec![6], true)
        );
        // Callbacks return into the function, whoever called them.
        assert_eq!(run(&[(0x10, 0x1000), (0x7000, 0x500), (0x7002, 0), (0x15, 0), (0x99, 0)]), (vec![4], true));
    }

    #[test]
    fn notices_that_it_does_not_return() {
        assert_eq!(run(&[(0x10, 0x1000), (0x1004, 0x2000), (0x1009, 0), (0x9999, 0)]), (vec![], false));
    }

    #[test]
    fn arguments() {
        let map = Some(Path::new("/x/b.exe"));
        for bad in ["b.exe", "!0x10", "b.exe!0xzz", "b.exe!12", "c.exe!symbol"] {
            assert!(Function::resolve(bad, map).is_err(), "{bad}");
        }
        assert!(Function::resolve("dir/b.exe!0x1000", None).unwrap().is(&at(0x1000)));
    }
}
