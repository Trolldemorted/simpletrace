---
name: simpletrace
description: Record and compare call/return traces of native Linux ELF programs, of PE32 programs under wine, and of native programs on Windows. Use to check that a rewrite or decompilation behaves like the original binary, to find the first point where two runs or two builds diverge, to see which functions run between two addresses, or to trace code that runs before main (PE loader, DllMain, TLS callbacks, ld.so).
---

# simpletrace

`simpletrace` runs a program and records its calls and returns inside address
ranges. `simpletrace-diff` compares two recordings. If they are not in `PATH`,
build them in the simpletrace repository with `cargo build --release`; they end up
in `target/release/`. Full reference: `--help`, and `README.md` in the repository.

## Procedure

1. Pick a START and an END (see below).
2. Record both sides with the same ranges, always with `--format ndjson` (the
   diff reads nothing else) and with `--duration`, so that a hang ends.
3. Check the exit code of each recording (see "Is the recording usable?").
4. Compare, and act on the exit code.

```sh
# Native. Arguments of the program go after `--`.
simpletrace --format ndjson --duration 60 --trace 'prog!parse:prog!finish' ./prog -- --flag >a.trace

# wine. The whole command goes after `--`; Game.exe before it names the process to trace.
simpletrace --format ndjson --duration 600 --trace 0x63c947:0x63ca80 Game.exe -- wine Game.exe /nointro >orig.trace

# On Windows: like native, no wine.
simpletrace --format ndjson --duration 600 --trace 0x63c947:0x63ca80 Game.exe -- /nointro >orig.trace

simpletrace-diff a.trace b.trace; echo $?
```

Signals are recorded for the whole session, not only inside of the ranges. Add
`--only-ranges` unless you need them: games under wine can raise hundreds of thousands.
New threads and exits are still recorded for the whole session then.

If the program should go on after the last range (a game that never exits, or to
attach gdb to it), add `--detach`: simpletrace then exits as soon as the last range is
over and leaves the program running untraced; its pid is `.target.pid` of the
`--status` file. Redirect stdout and stderr to files then, because the program keeps
them open, and end the program yourself when you are done.

Quote `--trace` values: `!` triggers history expansion in interactive shells.
In ndjson mode the program's own stdout goes to stderr, so redirecting stdout
gives a clean trace.

## Choosing ranges

`--trace START[:END]` can be repeated. The ranges run one after the other in the
given order, not independently: range 2 is armed once range 1 has ended. The
instruction at END is not executed as part of the range.

| Anchor | Use for |
|---|---|
| `0x63c947` | exes at a fixed base |
| `module!0x1179` | an offset from the load base; anything relocatable (PIE, DLL, .so) |
| `module!symbol` | exported or static symbols; PE32 C symbols keep their `_`, e.g. `game.exe!_main` |
| `@first` | the first instruction of the process; first START only |
| *(empty)*, as in `:END` | the entry point of the binary; first START only |

START is armed in all threads. The first thread to reach it is recorded until that
same thread reaches END; the others are not recorded. If several threads run the
same code, which one is first can differ between runs: choose a START that only the
interesting thread reaches, or expect false divergences.

To cover code before main, start earlier:

| START | Covers |
|---|---|
| `ntdll.dll!LdrInitializeThunk` | the PE loader and so all PE code: every DllMain and TLS callback. The usual choice under wine; about 20 s to the entry point |
| `@first` | everything. Native: ld.so. Under wine also wine's own startup, 1 to 1.5 minutes to the entry point |
| `some.dll!0x...`, `game.exe!0x...` | one DllMain or TLS callback |

Everything inside a range is single-stepped, at roughly 100,000 instructions per
second. For long programs use several short ranges, not one big one.

## Is the recording usable?

Exit code 0 means that the program exited by itself and that every range ran from
START to END. Otherwise, record with `--status a.json` and read that file, not the
event stream. It is valid at any time, also while the recording is running (then
`outcome` is null). A recording is usable for a comparison if all ranges were completed:

```sh
jq -e '.outcome != null and .completed == .requested' a.json
jq '{outcome, message, ranges, target}' a.json    # which range is missing, and how the program ended
jq .left_out a.json    # null: everything was recorded; a number: signals that --only-ranges left out
```

| Outcome (exit code 1) | Meaning, and what to check |
|---|---|
| `INCOMPLETE` | a START or END was not reached; `ranges` shows which |
| `BP_NEVER_FIRED` | START was never executed: wrong address, relocated module (use `module!0x...`), or the program did not take that path |
| `TIMEOUT_ABORT` | `--duration` ran out. Fine if all ranges were completed, e.g. for a game that never exits; otherwise raise it, or shorten the range. `--detach` avoids the wait |
| `SIGNAL_LOOP` | the program faulted 10,000 times at the same place, because its handler returns without fixing the cause. A real hang of the program, or a side effect of its environment; `--max-repeated-faults` changes the limit |
| `TARGET_KILLED` | the program died of a signal |
| `INTERRUPTED` | simpletrace got SIGTERM, SIGINT, ... |
| `INTERNAL` with `no symbol ...` | misspelt or stripped symbol in a library: use an offset |

Exit code 2 means bad arguments or an unknown symbol in the binary itself, 127
that the command could not be executed.

Events of interest are `CALL`, `CALL_IND` (with `via`) and `RET`. Offsets in the
JSON are decimal; the diff prints them in hex.

## Comparing

| `simpletrace-diff` exits with | Meaning |
|---|---|
| 0 | equivalent |
| 1 | divergence, or an incomplete recording on either side: START or END not reached, or cut short; also if `--only`/`--ignore` leave nothing to compare |
| 2 | error, or a trace in which no START was reached at all. `unknown field ...` or `unknown event kind ...`: another version of simpletrace wrote the trace; record again with the one that belongs to this `simpletrace-diff` |

```sh
# Two native runs. Turn off ASLR when recording (needed for JIT code, too); the
# vdso depends on timing.
setarch -R simpletrace --format ndjson --trace @first ./prog >a.trace
simpletrace-diff --ignore-kernel a.trace b.trace

# Two wine runs: wine's Unix half is not deterministic.
simpletrace-diff --ignore '*.so' --ignore 'libc.so*' a.trace b.trace

# Only what one module does itself.
simpletrace-diff --only game.exe a.trace b.trace

# Original (left) against rewrite (right).
simpletrace-diff --rewrite Orig.exe=New.exe --map path/to/New.exe \
    --ignore '*.so' --ignore 'libc.so*' orig.trace new.trace
```

`--rewrite OLD=NEW` accepts any call site or callee inside OLD as equal to any
inside NEW, so on its own it only checks the shape of the call sequence and the
calls into other modules. Add `--map` to also require that the called functions
correspond, according to the `MATCH_FUNCTION` records (`.matchfn`) in the
rewrite. A callee without a record is then a divergence: add the record rather
than dropping `--map`.

Addresses differ between original and rewrite, so record each with its own
START and END. Neither tool translates anchors.

Reading a divergence: `-` is left, `+` is right, and `line` is the line in the
trace file. Only the first divergence of each range is meaningful; fix it and
record again. Before blaming a rewrite, record the original twice and compare
the two: if they already diverge, the range depends on time, input or addresses.

If the rewrite calls a function that the original does not have at all (a crash
hook, diagnostics), drop it with `--ignore-call 'New.exe!_symbol'`, or with
`New.exe!0xOFFSET` as printed in the divergence. That removes the call with all that
runs until it returns. PE32 C symbols keep their `_`. Use it only for functions that
are meant to have no counterpart; for all others, add the missing record.

Do not use `--ignore`, `--only` or `--ignore-call` just to get exit code 0. Say what
was excluded when reporting that two programs are equivalent.

## On Windows

Everything above applies, with these differences (details: README, "Windows"):

* Name the program itself, not a launcher: child processes are not followed.
* PowerShell 5.1 writes UTF-16 when redirecting with `>`, which the diff cannot read. Use
  `cmd /c "simpletrace ... >a.trace"`, or PowerShell 7.4 or later.
* 32-bit programs: add `--skip-wow64` unless the 64-bit layer below them matters. It is
  several times faster. Record both sides with it or both without.
* `ntdll.dll` is the 32-bit ntdll then, `ntdll64.dll` the other one.
* `STOPPED` has exception names (`ACCESS_VIOLATION`) instead of signals.
* Compare a trace from wine with one from Windows only with `--only` for the program's
  own modules.

## Containers

Run it from any shell in the container; it does not need to be PID 1. In
Kubernetes, `capabilities: {add: [SYS_PTRACE]}` is sufficient with the
`RuntimeDefault` seccomp and AppArmor profiles (example: `tests/k8s.yaml`).

* "ptrace is not permitted here": a security profile denies it. Nothing in
  simpletrace can work around that; the container's settings have to change.
* `setarch: ... Operation not permitted`: seccomp forbids turning ASLR off.
  Record without it, and compare with `--only` for the program's own module.

## Limits

PE32+ under wine is untested. A program that
sets the trap flag itself behaves differently inside a range.
