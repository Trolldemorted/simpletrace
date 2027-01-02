//! `simpletrace-diff`: compare the call/ret streams of two ndjson traces.
//!
//! Exit codes: 0 = equivalent, 1 = divergence, 2 = unusable input.

mod ignore;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, ensure, Context, Result};
use clap::Parser;
use object::read::pe::{ImageOptionalHeader, PeFile32};
use object::{Object, ObjectSection};
use simpletrace_common::anchor::parse_hex;
use simpletrace_common::status::{Status, TargetStatus};
use simpletrace_common::{Event, Mode, Target};

use crate::ignore::{Filter, Function};

/// Compare two ndjson traces range by range.
///
/// Addresses are compared as module + offset, so relocation does not matter.
/// Exits with 0 if the traces are equivalent, 1 if they diverge or are
/// incomplete, and 2 on errors.
#[derive(Parser)]
#[command(name = "simpletrace-diff", version)]
struct Args {
    left: PathBuf,
    right: PathBuf,

    /// Treat LEFT's module OLD and RIGHT's module NEW as different builds of
    /// one program: any address in OLD matches any address in NEW, and direct
    /// matches indirect calls. Calls to other modules must still match exactly.
    #[arg(long, value_name = "OLD=NEW", value_parser = parse_pair)]
    rewrite: Vec<(String, String)>,

    /// The rewrite's PE file, with its MATCH_FUNCTION records (`.matchfn`).
    /// Calls into NEW then only match calls into OLD if the two functions are
    /// mapped to each other. Needs --rewrite with this file's name as NEW.
    #[arg(long, value_name = "NEW.EXE", requires = "rewrite")]
    map: Option<PathBuf>,

    /// Image base of OLD, which the addresses in `.matchfn` include.
    #[arg(long, value_name = "ADDR", default_value = "0x400000", value_parser = parse_hex)]
    original_base: u64,

    /// Only compare calls made from, and returns into, this module. Repeatable.
    #[arg(long, value_name = "MODULE")]
    only: Vec<String>,

    /// Skip calls made from, and returns into, this module. Repeatable. A
    /// trailing or leading `*` matches any suffix or prefix.
    #[arg(long, value_name = "MODULE")]
    ignore: Vec<String>,

    /// Skip calls made from, and returns into, the vdso, whose control flow
    /// depends on timing. Same as --ignore '[vdso]' --ignore '[vsyscall]'.
    #[arg(long)]
    ignore_kernel: bool,

    /// Drop calls of this function, on both sides, together with all that it
    /// runs until it returns. For functions that only one of the programs has,
    /// like diagnostics in a rewrite. Repeatable. To look up a symbol, MODULE
    /// must be the path of the file, unless it is that of --map.
    #[arg(long, value_name = "MODULE!SYMBOL|MODULE!0xOFFSET")]
    ignore_call: Vec<String>,

    /// Number of matching events to show before a divergence.
    #[arg(long, default_value_t = 5)]
    context: usize,
}

fn parse_pair(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((a, b)) if !a.is_empty() && !b.is_empty() => Ok((a.into(), b.into())),
        _ => Err("expected OLD=NEW".into()),
    }
}

fn is_in(target: &Target, modules: &[String]) -> bool {
    let Target::Module { module, .. } = target else { return false };
    modules.iter().any(|pattern| match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
        (Some(suffix), _) => module.ends_with(suffix),
        (_, Some(prefix)) => module.starts_with(prefix),
        _ => module == pattern,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Call,
    CallInd,
    Ret,
}

/// One compared event.
#[derive(Debug)]
struct Item {
    line: usize,
    op: Op,
    /// Call instruction, or return address for `Ret`.
    site: Target,
    dest: Option<Target>,
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.op, &self.dest) {
            (Op::Ret, _) => write!(f, "RET to {}", self.site)?,
            (op, dest) => {
                write!(f, "{} {} -> ", if op == Op::Call { "CALL" } else { "CALL_IND" }, self.site)?;
                match dest {
                    Some(dest) => write!(f, "{dest}")?,
                    None => write!(f, "?")?,
                }
            }
        }
        write!(f, "  (line {})", self.line)
    }
}

#[derive(Debug)]
struct Range {
    start: Target,
    /// The range has an END that was not reached.
    open: bool,
    /// The range has no END, so it lasts until the target ends.
    endless: bool,
    /// An ignored function that did not return before the range ended.
    unfinished: Option<String>,
    items: Vec<Item>,
}

struct Trace {
    ranges: Vec<Range>,
    /// None if the recording was cut short.
    status: Option<Status>,
    /// For each `--ignore-call`: calls and dropped events.
    ignored: Vec<(usize, usize)>,
}

/// Decides which addresses of the two traces correspond.
struct Matcher {
    rewrite: Vec<(String, String)>,
    map: Option<FunctionMap>,
}

struct FunctionMap {
    /// Basename of the rewrite.
    module: String,
    /// (rewrite RVA, original RVA)
    pairs: HashSet<(u64, u64)>,
}

impl FunctionMap {
    fn load(path: &Path, original_base: u64) -> Result<Self> {
        let bytes = std::fs::read(path)?;
        let pe = PeFile32::parse(&*bytes).context("not a PE32 file")?;
        let section = pe.section_by_name(".matchfn").context("no .matchfn section")?;
        let base = pe.nt_headers().optional_header.image_base();
        let pairs = Self::parse(section.data()?, base, original_base)?;
        let module = path.file_name().context("no file name")?.to_string_lossy().into_owned();
        Ok(Self { module, pairs })
    }

    /// Records are { u32 rewrite_address; u32 original_rva; }. Despite its
    /// name, the second field is a virtual address too.
    fn parse(data: &[u8], rewrite_base: u64, original_base: u64) -> Result<HashSet<(u64, u64)>> {
        let mut pairs = HashSet::new();
        for record in data.as_chunks::<8>().0 {
            let field = |i: usize| u64::from(u32::from_le_bytes(record[i..i + 4].try_into().unwrap()));
            let (rewrite, original) = (field(0), field(4));
            if (rewrite, original) == (0, 0) {
                continue; // section padding
            }
            let (Some(r), Some(o)) = (rewrite.checked_sub(rewrite_base), original.checked_sub(original_base)) else {
                bail!("record 0x{rewrite:x} -> 0x{original:x} lies below the image base");
            };
            pairs.insert((r, o));
        }
        ensure!(!pairs.is_empty(), ".matchfn has no records");
        Ok(pairs)
    }
}

impl Matcher {
    fn new(args: &Args) -> Result<Self> {
        let map = match &args.map {
            Some(path) => {
                let map =
                    FunctionMap::load(path, args.original_base).with_context(|| format!("`{}`", path.display()))?;
                ensure!(
                    args.rewrite.iter().any(|(_, new)| *new == map.module),
                    "--rewrite does not name `{}`",
                    map.module
                );
                Some(map)
            }
            None => None,
        };
        Ok(Self { rewrite: args.rewrite.clone(), map })
    }

    fn is_rewrite(&self, a: &Target, b: &Target) -> bool {
        matches!((a, b), (Target::Module { module: a, .. }, Target::Module { module: b, .. })
            if self.rewrite.iter().any(|(old, new)| old == a && new == b))
    }

    /// Code locations inside functions, which have no counterpart in a rewrite.
    fn same_site(&self, a: &Target, b: &Target) -> bool {
        a == b || self.is_rewrite(a, b)
    }

    /// Function entries.
    fn same_function(&self, a: &Target, b: &Target) -> bool {
        match (a, b, &self.map) {
            (Target::Module { offset: old, .. }, Target::Module { module, offset: new }, Some(map))
                if *module == map.module && self.is_rewrite(a, b) =>
            {
                map.pairs.contains(&(*new, *old))
            }
            _ => self.same_site(a, b),
        }
    }

    /// START may be anywhere in a function, or outside of all mapped ones.
    fn same_start(&self, a: &Target, b: &Target) -> bool {
        match (a, b, &self.map) {
            (Target::Module { offset: old, .. }, Target::Module { module, offset: new }, Some(map))
                if *module == map.module && self.is_rewrite(a, b) =>
            {
                map.pairs.contains(&(*new, *old)) || !map.pairs.iter().any(|(n, o)| n == new || o == old)
            }
            _ => self.same_site(a, b),
        }
    }

    fn same_item(&self, a: &Item, b: &Item) -> bool {
        let op = a.op == b.op || (a.op != Op::Ret && b.op != Op::Ret && self.is_rewrite(&a.site, &b.site));
        let dest = match (&a.dest, &b.dest) {
            (Some(a), Some(b)) => self.same_function(a, b),
            (None, None) => true,
            _ => false,
        };
        op && dest && self.same_site(&a.site, &b.site)
    }

    /// What `.matchfn` says about a destination in the rewrite.
    fn note(&self, item: &Item) -> String {
        match (&item.dest, &self.map) {
            (Some(Target::Module { module, offset }), Some(map)) if *module == map.module => {
                match map.pairs.iter().find(|(new, _)| new == offset) {
                    Some((_, old)) => format!("  [rewrite of !0x{old:x}]"),
                    None => "  [has no MATCH_FUNCTION]".into(),
                }
            }
            _ => String::new(),
        }
    }
}

fn load(path: &Path, args: &Args, functions: &[Function]) -> Result<Trace> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read `{}`", path.display()))?;
    let trace = parse(&text, args, functions).with_context(|| format!("`{}`", path.display()))?;
    let ranges = &trace.ranges;
    // Ranges without events are not an error but a finding, see `compare`: the
    // exit code must not depend on the filters.
    ensure!(!ranges.is_empty(), "`{}` contains no traced range (no BP_HIT)", path.display());
    Ok(trace)
}

fn parse(text: &str, args: &Args, functions: &[Function]) -> Result<Trace> {
    let mut filter = Filter::new(functions);
    let mut status = None;
    let mut ranges: Vec<Range> = Vec::new();
    let mut modules: BTreeMap<u64, (u64, String)> = BTreeMap::new();
    let count = text.lines().count();
    for (i, json) in text.lines().enumerate() {
        let line = i + 1;
        let (event, _) = match Event::from_json(json) {
            Ok(read) => read,
            // The tracer may have been killed while writing the last line.
            Err(e) if e.is_eof() && line == count && !text.ends_with('\n') => break,
            Err(e) => bail!("line {line}: {e}"),
        };
        let (op, site, dest) = match event {
            Event::Mmap { base, size, module, .. } => {
                if let Some(module) = module {
                    modules.insert(base, (size, module));
                }
                continue;
            }
            Event::Munmap { base, .. } => {
                modules.remove(&base);
                continue;
            }
            Event::BpHit { target, .. } => {
                if let Some(range) = ranges.last_mut() {
                    range.unfinished = filter.finish();
                }
                ranges.push(Range { start: target, open: true, endless: false, unfinished: None, items: Vec::new() });
                continue;
            }
            Event::Phase { mode, stop_addr, .. } => {
                if let Some(range) = ranges.last_mut() {
                    range.open = mode == Mode::SingleStep && stop_addr != 0;
                    range.endless = mode == Mode::SingleStep && stop_addr == 0;
                }
                continue;
            }
            Event::Call { target, dest, .. } => (Op::Call, target, dest),
            Event::CallInd { target, dest, .. } => (Op::CallInd, target, dest),
            Event::Ret { target, .. } => {
                let site = match modules.range(..=target).next_back() {
                    Some((base, (size, module))) if target - base < *size => {
                        Target::Module { module: module.clone(), offset: target - base }
                    }
                    _ => Target::Raw { raw: target },
                };
                (Op::Ret, site, None)
            }
            Event::Outcome { status: s } => {
                status = Some(s);
                continue;
            }
            Event::Log { .. }
            | Event::Exec { .. }
            | Event::Exit { .. }
            | Event::Fork { .. }
            | Event::Vfork { .. }
            | Event::Clone { .. }
            | Event::Stopped { .. } => continue,
        };
        if filter.drops(line, op, &site, dest.as_ref()) {
            continue;
        }
        if is_in(&site, &args.ignore) || (!args.only.is_empty() && !is_in(&site, &args.only)) {
            continue;
        }
        if args.ignore_kernel && is_in(&site, &["[vdso]".into(), "[vsyscall]".into()]) {
            continue;
        }
        let range = ranges.last_mut().with_context(|| format!("line {line}: call before any BP_HIT"))?;
        range.items.push(Item { line, op, site, dest });
    }
    if let Some(range) = ranges.last_mut() {
        range.unfinished = filter.finish();
    }
    Ok(Trace { ranges, status, ignored: filter.counts })
}

/// Print the first divergence of a range; returns whether there is one.
fn compare(index: usize, a: &Range, b: &Range, matcher: &Matcher, context: usize) -> bool {
    let mut diverged = false;
    let mut report = |what: String| {
        println!("range {index}: {what}");
        diverged = true;
    };
    if !matcher.same_start(&a.start, &b.start) {
        report(format!("different START: {} vs {}", a.start, b.start));
    }
    for (side, range) in [("left", a), ("right", b)] {
        if range.open {
            report(format!("END was not reached in {side}"));
        }
        if let Some(function) = &range.unfinished {
            report(format!("incomplete in {side}: ignored function {function}, did not return"));
        }
    }
    let common = a.items.iter().zip(&b.items).take_while(|(x, y)| matcher.same_item(x, y)).count();
    if common < a.items.len().max(b.items.len()) {
        report(format!("diverges after {common} matching events ({} vs {} in total)", a.items.len(), b.items.len()));
        for item in &a.items[common.saturating_sub(context)..common] {
            println!("      {item}");
        }
        for (sign, range) in [('-', a), ('+', b)] {
            match range.items.get(common) {
                Some(item) if sign == '+' => println!("    {sign} {item}{}", matcher.note(item)),
                Some(item) => println!("    {sign} {item}"),
                None => println!("    {sign} <end of range>"),
            }
        }
    }
    if a.items.is_empty() && b.items.is_empty() {
        report("no events to compare (check --only and --ignore)".into());
    }
    if !diverged {
        println!("range {index}: equivalent, {common} events from {}", a.start);
    }
    diverged
}

fn run(args: &Args) -> Result<bool> {
    let matcher = Matcher::new(args)?;
    let resolve = |arg: &String| Function::resolve(arg, args.map.as_deref());
    let functions = args.ignore_call.iter().map(resolve).collect::<Result<Vec<_>>>()?;
    let (left, right) = (load(&args.left, args, &functions)?, load(&args.right, args, &functions)?);
    for (function, (l, r)) in functions.iter().zip(left.ignored.iter().zip(&right.ignored)) {
        println!(
            "ignored {}: {} calls with {} events in left, {} calls with {} events in right",
            function.name, l.0, l.1, r.0, r.1
        );
    }
    Ok(compare_traces(&left, &right, &matcher, args.context))
}

fn compare_traces(left: &Trace, right: &Trace, matcher: &Matcher, context: usize) -> bool {
    let mut diverged = false;
    for (i, (a, b)) in left.ranges.iter().zip(&right.ranges).enumerate() {
        diverged |= compare(i, a, b, matcher, context);
    }
    let mut report = |what: String| {
        println!("{what}");
        diverged = true;
    };
    if left.ranges.len() != right.ranges.len() {
        report(format!("different number of ranges: {} vs {}", left.ranges.len(), right.ranges.len()));
    }
    for (side, trace) in [("left", left), ("right", right)] {
        match &trace.status {
            None => report(format!(
                "{side} is incomplete: no OUTCOME, so the recording was cut short (or is of an older version)"
            )),
            Some(s) if !s.is_complete() => {
                report(format!("{side} is incomplete: only {} of {} ranges completed", s.completed, s.requested));
            }
            Some(_) => {}
        }
    }
    let endless = |t: &Trace| t.ranges.last().is_some_and(|r| r.endless);
    if let (true, true, Some(l), Some(r)) = (endless(left), endless(right), &left.status, &right.status) {
        let fate = |t: &TargetStatus| (t.state, t.exit_code, t.signal.clone());
        if fate(&l.target) != fate(&r.target) {
            report(format!("the targets ended differently: {} vs {}", describe(&l.target), describe(&r.target)));
        }
    }
    diverged
}

/// How a target ended, in words.
fn describe(target: &TargetStatus) -> String {
    match (target.exit_code, &target.signal) {
        (Some(code), _) => format!("exit code {code}"),
        (_, Some(signal)) => signal.clone(),
        _ => format!("{:?}", target.state),
    }
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(false) => ExitCode::SUCCESS,
        Ok(true) => ExitCode::from(1),
        Err(e) => {
            eprintln!("simpletrace-diff: {e:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use simpletrace_common::status::TargetState;

    use super::*;

    fn args(extra: &[&str]) -> Args {
        Args::parse_from([&["simpletrace-diff", "l", "r"], extra].concat())
    }

    /// A trace of `module` loaded at `base` calling `dest`.
    fn trace(module: &str, base: u64, offset: u64, dest: u64, end: bool) -> String {
        let site = format!(r#"{{"kind":"module","module":"{module}","offset":{offset}}}"#);
        let mut s = format!(
            r#"{{"kind":"MMAP","base":{base},"size":4096,"module":"{module}","offset":0}}
{{"kind":"BP_HIT","target":{site}}}
{{"kind":"PHASE","phase_number":1,"mode":"SINGLE_STEP","anchor":1,"stop_addr":2,"steps":0}}
{{"kind":"CALL","target":{site},"dest":{{"kind":"module","module":"k.dll","offset":{dest}}}}}
{{"kind":"RET","target":{}}}
"#,
            base + offset + 5
        )
        .replace("}\n", ",\"timestamp\":\"\",\"pid\":1}\n");
        if end {
            s += "{\"kind\":\"PHASE\",\"phase_number\":2,\"mode\":\"CONT\",\"anchor\":0,\"stop_addr\":2,\"steps\":9,\"timestamp\":\"\",\"pid\":1}\n";
            s += &outcome(1, 1);
        }
        s
    }

    /// The last line, with the first `completed` of `requested` ranges completed.
    fn outcome(completed: usize, requested: usize) -> String {
        let mut status = Status::new(vec![(None, None); requested]);
        status.completed = completed;
        Event::Outcome { status }.to_json(1, "") + "\n"
    }

    #[test]
    fn traces_without_left_out() {
        let new = trace("a.exe", 0x40_0000, 16, 1, true);
        let old = new.replace(",\"left_out\":null", "");
        assert_ne!(old, new);
        assert!(!diverges(&old, &new, &[]));
    }

    fn diverges(a: &str, b: &str, extra: &[&str]) -> bool {
        let args = args(extra);
        let (a, b) = (parse(a, &args, &[]).unwrap(), parse(b, &args, &[]).unwrap());
        compare_traces(&a, &b, &Matcher::new(&args).unwrap(), 5)
    }

    #[test]
    fn comparison() {
        let base = trace("a.exe", 0x40_0000, 16, 1, true);
        assert!(!diverges(&base, &trace("a.exe", 0x90_0000, 16, 1, true), &[]), "relocation");
        assert!(diverges(&base, &trace("a.exe", 0x40_0000, 16, 2, true), &[]), "other destination");
        assert!(diverges(&base, &trace("a.exe", 0x40_0000, 32, 1, true), &[]), "other call site");
        let open = trace("a.exe", 0x40_0000, 16, 1, false);
        assert!(diverges(&open, &open, &[]), "END never reached");
        let rewrite = ["--rewrite", "a.exe=b.exe"];
        assert!(!diverges(&base, &trace("b.exe", 0x40_0000, 32, 1, true), &rewrite));
        assert!(diverges(&base, &trace("b.exe", 0x40_0000, 32, 2, true), &rewrite));
    }

    /// Whatever is missing from both traces must not be passed over.
    #[test]
    fn incomplete_traces_are_never_equivalent() {
        let good = trace("a.exe", 0x40_0000, 16, 1, true);
        assert!(!diverges(&good, &good, &[]));
        let missing = good.replace(&outcome(1, 1), &outcome(1, 2));
        assert!(diverges(&missing, &missing, &[]), "second range never started");
        let cut = good.replace(&outcome(1, 1), "");
        assert!(diverges(&cut, &cut, &[]), "recording cut short");
        let unresolved = good.replace(r#""stop_addr":2,"steps":0"#, r#""stop_addr":18446744073709551615,"steps":0"#);
        assert!(!diverges(&unresolved, &unresolved, &[]), "END resolved and reached");
        let open =
            trace("a.exe", 0x40_0000, 16, 1, false).replace(r#""stop_addr":2"#, r#""stop_addr":18446744073709551615"#);
        assert!(diverges(&open, &open, &[]), "END never resolved");
        assert!(diverges(&good, &good, &["--only", "b.exe"]), "nothing left to compare");
        assert!(diverges(&cut, &cut, &["--only", "b.exe"]), "incomplete, whatever the filter");
    }

    #[test]
    fn endless_ranges_compare_how_the_target_ended() {
        let base = trace("a.exe", 0x40_0000, 16, 1, false);
        let ended = |base: &str, state, exit_code| {
            let mut status = Status::new(vec![(None, None)]);
            status.completed = 1;
            (status.target.state, status.target.exit_code) = (state, exit_code);
            format!("{base}{}\n", Event::Outcome { status }.to_json(1, ""))
        };
        let endless = base.replace(r#""stop_addr":2"#, r#""stop_addr":0"#);
        let exited = ended(&endless, TargetState::Exited, Some(0));
        assert!(!diverges(&exited, &exited, &[]));
        assert!(diverges(&exited, &ended(&endless, TargetState::Exited, Some(1)), &[]));
        assert!(diverges(&exited, &ended(&endless, TargetState::Signaled, None), &[]));
        // It does not matter what happened after an END.
        let closed = trace("a.exe", 0x40_0000, 16, 1, true).replace(&outcome(1, 1), "");
        let code = |code| ended(&closed, TargetState::Exited, Some(code));
        assert!(!diverges(&code(0), &code(1), &[]));
    }

    #[test]
    fn addresses_outside_of_modules_compare_exactly() {
        let base = trace("a.exe", 0x40_0000, 16, 1, true);
        let raw = |addr: u64| {
            base.replace(
                r#"{"kind":"module","module":"k.dll","offset":1}"#,
                &format!(r#"{{"kind":"raw","raw":{addr}}}"#),
            )
        };
        assert!(!diverges(&raw(0x7f00_0000_0000), &raw(0x7f00_0000_0000), &[]));
        assert!(diverges(&raw(0x7f00_0000_0000), &raw(0x7f00_0000_0040), &[]));
    }

    #[test]
    fn function_map() {
        // 0x401000 -> 0x63c947, then padding.
        let data = [0, 0x10, 0x40, 0, 0x47, 0xc9, 0x63, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let pairs = FunctionMap::parse(&data, 0x40_0000, 0x40_0000).unwrap();
        assert_eq!(pairs, HashSet::from([(0x1000, 0x23_c947)]));
        assert!(FunctionMap::parse(&data[8..], 0, 0).is_err());

        let addr = |module: &str, offset| Target::Module { module: module.into(), offset };
        let map = Some(FunctionMap { module: "b.exe".into(), pairs });
        let m = Matcher { rewrite: vec![("a.exe".into(), "b.exe".into())], map };
        assert!(m.same_function(&addr("a.exe", 0x23_c947), &addr("b.exe", 0x1000)));
        assert!(!m.same_function(&addr("a.exe", 0x23_c948), &addr("b.exe", 0x1000)));
        assert!(!m.same_function(&addr("a.exe", 0x23_c947), &addr("b.exe", 0x1004)));
        assert!(m.same_site(&addr("a.exe", 1), &addr("b.exe", 2)));
        assert!(m.same_start(&addr("a.exe", 1), &addr("b.exe", 2)), "neither is a mapped function");
        assert!(!m.same_start(&addr("a.exe", 0x23_c947), &addr("b.exe", 2)));
    }

    #[test]
    fn only_a_partial_last_line_is_tolerated() {
        let good = trace("a.exe", 0, 16, 1, true);
        assert!(parse(&format!("{good}{{\"ki"), &args(&[]), &[]).is_ok());
        assert!(parse(&format!("{{\"ki\n{good}"), &args(&[]), &[]).is_err());
        // Wrong, not cut off.
        let last = Event::Exit { code: 0 }.to_json(1, "").replace("code", "new");
        assert!(parse(&format!("{good}{last}"), &args(&[]), &[]).is_err());
    }
}
