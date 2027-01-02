# simpletrace

Records the call/ret instruction stream of a process, so that an original binary and
its rewrite, or two runs of one binary, can be compared. On x86-64 hosts, it traces

* on Linux: native ELF binaries (32 and 64 bit), and PE32 binaries under wine,
* on Windows: native PE binaries (32 and 64 bit), see [Windows](#windows).

* `simpletrace` runs a program and records one or more address ranges.
* `simpletrace-diff` compares two recordings and fails if they diverge.

```sh
# Native: arguments after `--` go to the program.
simpletrace --format ndjson --trace 'prog!parse:prog!finish' ./prog -- --flag >a.trace

# wine: the full command goes after `--`; the exe's name identifies the process.
simpletrace --format ndjson --trace 0x63c947:0x63ca80 Game.exe -- wine Game.exe /nointro >b.trace

# Windows: like native.
simpletrace --format ndjson --trace 0x63c947:0x63ca80 Game.exe -- /nointro >b.trace

simpletrace-diff a.trace c.trace   # 0 = equivalent, 1 = divergence or incomplete, 2 = error
```

## Ranges

`--trace START[:END]` is repeatable. Ranges run in the given order: the target
runs freely until START, is single-stepped until the instruction pointer equals
END, and then runs freely until the next START. Without END, stepping continues
until the target exits. The instruction at END is not part of the range.

| Anchor | Meaning |
|---|---|
| `0x63c947` | absolute address |
| `prog!0x1179` | offset from the load base of a module, named by file name |
| `ntdll.dll!LdrInitializeThunk` | exported or static symbol (PE32 C symbols keep their `_`) |
| `@first` | very first instruction of the process; first START only |
| *(empty)* | entry point of the binary; first START only |

Use module anchors for anything that can be relocated: PIE programs, shared
libraries, DLLs, and exes with `DYNAMIC_BASE`. A module that is not loaded yet
is waited for, and the breakpoint is set as soon as any thread maps it, before any
of its code runs. Module names are matched without regard to case if there is no
exact match.

### Threads

START is armed in all threads of the target, including new ones. The first thread
to reach it is recorded until that same thread reaches END; other threads run on
freely, are not recorded, and do not end the range. The next range may be entered by
another thread. Events carry the thread's id as `pid`. If the thread exits inside of
the range, a range without END is complete, one with END is not, and no further range
is recorded.

Which of several threads gets to START first can differ between runs. If they do
different work there, choose a START that only one of them reaches.

### Signals outside of the ranges

Calls and returns are recorded only inside of the ranges, but signals (`STOPPED`), new
threads and processes (`FORK`, `VFORK`, `CLONE`) and exits (`EXIT`) for the whole
session and for all threads. Many Windows programs handle access violations all the
time, which can make up most of a trace.

`--only-ranges` records signals only for the thread that is being recorded, while it is
inside of a range. All other events are recorded as before, so the trace still shows
which threads the target started and how they ended. `left_out` in the
[status](#what-happened) says how many signals were left out. If the target dies of a
signal after the range, its name is still in the outcome, but where it happened is not.

The target stops shortly for every signal all the same. If it does not have to stay
under control after the last range, `--detach` avoids that as well.

### Letting the target run on

With `--detach`, simpletrace stops recording once the last range is over, detaches from
the target and exits (exit code 0 if all ranges were completed). The target runs on
at full speed without breakpoints, and another debugger can attach, as in
`gdb -p "$(jq .target.pid a.json)"` with `--status a.json`. Without `--detach`,
simpletrace waits for the target to exit and reports its signals until then.

* The last range needs an END; without one it lasts until its thread exits.
* The target is only spared once the ranges are over. If `--duration` expires or
  simpletrace is stopped before, it is killed.
* The target keeps the standard streams it inherited. A caller that reads
  simpletrace's stderr (or, in text mode, stdout) through a pipe does not see the end of
  it before the target exits: redirect to files.
* If a container was started for simpletrace alone, it ends with it, and the target too.
* gdb needs the permission to attach: `SYS_PTRACE`, or `kernel.yama.ptrace_scope` = 0.

### Before main

| From | Covers |
|---|---|
| `@first` | everything: the dynamic linker; under wine also wine's own startup |
| `ntdll.dll!LdrInitializeThunk` | the PE loader, i.e. all PE code of the process |
| `some.dll!0x...` | e.g. a `DllMain` |
| `game.exe!0x...` | e.g. a TLS callback |
| *(empty)* | the exe's entry point |

Stepping runs at roughly 100,000 instructions per second. From `@first` to the
entry point of a trivial exe takes 1 to 1.5 minutes (6 to 8 million instructions), from
`LdrInitializeThunk` about 20 seconds.

## Comparing

Ranges are compared pairwise as sequences of calls (call site and destination)
and returns, with addresses as module + offset. The first divergence of every
range is printed with context.

Missing data never counts as equivalent, even if it is missing on both sides: a
range whose END was not reached, that was requested but never started, or that
has no events left to compare, and a recording that was cut short. The exit code
is 1 then, whatever `--only` and `--ignore` say. If the last
range has no END, how the target ended is compared, too. A target that
is stopped by `--duration` after its last END is fine.

```sh
# Two runs under wine: skip wine's Unix half, which depends on e.g. readdir order.
simpletrace-diff --ignore '*.so' --ignore 'libc.so*' a.trace b.trace

# Original against rewrite.
# (start at LdrInitializeThunk to verify the path through the PE loader, too).
simpletrace-diff --rewrite Patrician3.exe=Patrizia3.exe --map src/Patrizia3.exe orig.trace rewrite.trace
```

`--rewrite OLD=NEW` declares two modules to be builds of one program. Call sites
and return addresses inside them always match, as does a direct call with an
indirect one; calls into any other module must be identical. `--map` reads the
`MATCH_FUNCTION` records (`.matchfn`) from the rewrite and additionally requires
the called functions to be mapped to each other. A call to a function without a
record is a divergence, unless `--ignore-call` names it. START needs a record only if it is a mapped function on
one side.

`--ignore-call MODULE!SYMBOL` (or `MODULE!0xOFFSET`) is for functions that only one
side has, like a crash handler that the rewrite installs. A call of that function is
dropped together with all that runs until it returns, on both sides and before any
other filter; it needs no `MATCH_FUNCTION`. To look up a symbol, give the path of the
file as MODULE, unless it is that of `--map`. The number of dropped calls and events
is printed. If the range ends before the function returns, it is incomplete (exit
code 1), because nothing is left to compare after the call.

```sh
simpletrace-diff --rewrite Patrician3.exe=Patrizia3.exe --map src/Patrizia3.exe \
    --ignore-call 'Patrizia3.exe!_Diag_InstallCrashHandler' orig.trace rewrite.trace
```

The function must be the destination of the call itself. If the linker put a jump
thunk in between, use the offset of the thunk, as shown in the diff.

Native programs can depend on address space randomisation and on time. Run both
traces under `setarch -R`, and use `--ignore-kernel` to skip the vdso. Addresses
in anonymous memory (JIT code) have no module and are compared as they are, so they
need `setarch -R` as well.

## Output

`--format text` (default) prints `BP_HIT`, `PHASE`, `CALL`, `CALL_IND`, `RET` and
`RET_N` rows with instruction addresses, and logs to stderr. `--format ndjson`
prints one JSON event per line, including the log; the target's own stdout then
goes to stderr. The schema is described by `crates/simpletrace-common` and `tests/schema.py`.

`simpletrace-diff` checks every line of a trace against that format. A field or event
kind that it does not know, at any level, and a missing field (except for `left_out`,
which older traces do not have) are errors (exit code 2) that name the file, the line
and the field, for example if a newer version wrote the trace. Nothing is dropped silently.

### What happened?

`--status FILE` keeps a small JSON file that answers this without the event stream:

```json
{"outcome":"TIMEOUT_ABORT","message":"--duration expired with 1 of 2 ranges completed","tracer_pid":4711,
 "requested":2,"completed":1,
 "ranges":[{"start":"a.exe!_f","end":"a.exe!_g","state":"COMPLETED"},{"start":"0x401000","end":null,"state":"INCOMPLETE"}],
 "target":{"pid":4720,"state":"KILLED","exit_code":null,"signal":null},
 "left_out":null}
```

It exists as soon as the arguments are parsed, and every change replaces it
atomically, so it can be read at any time. While the recording is running,
`outcome` is null; if it still is after the process `tracer_pid` is gone,
simpletrace itself was killed. If the command line cannot be parsed at all (exit code
2), a file of an earlier run stays.

* All requested ranges ran from START to END if `completed` equals `requested`,
  whatever the outcome.
* `outcome`: `SUCCESS`, `INCOMPLETE` (the target exited or was detached before all ranges were
  completed), `BP_NEVER_FIRED` (no START was reached), `TIMEOUT_ABORT`,
  `TARGET_KILLED` (by a signal), `SIGNAL_LOOP`, `INTERRUPTED` (simpletrace got a
  signal), `EXEC_FAILED`, `PTRACE_DENIED`, `INVALID_ARGUMENTS`, `INTERNAL`.
* State of a range: `WAITING` (START not reached), `TRACING`, `COMPLETED`,
  `INCOMPLETE` (END not reached).
* State of the target: `NOT_FOUND`, `RUNNING`, `EXITED` (with `exit_code`),
  `SIGNALED` (with `signal`), `DETACHED` (left running, see `--detach`), `KILLED` (by
  simpletrace).
* `left_out`: the number of signals that `--only-ranges` left out, or null without that
  option. While the recording is running, it is as old as the last other change.

The same object is the `status` of the `OUTCOME` event that ends every orderly ndjson
recording, whatever the log level; `simpletrace-diff` needs that event. In text mode,
the log ends with `SIMPLETRACE_OUTCOME=`.

Where the API description left room:

* `EXIT.code` is the raw `waitpid` status word; on Windows, the exit code.
* `CALL_IND.via` is a register name, or `0x...`, the address of the pointer.
* `MMAP` describes a whole loaded image (`base` + image size from its headers),
  not a single mapping. Anonymous memory is not reported. The map is re-read at
  exec, at every range start and, while stepping, after every mapping syscall.
  The kernel's code is reported as `[vdso]` and `[vsyscall]`.
* `PHASE.stop_addr` is 2^64-1 if END has no address yet because its module is not
  mapped; 0 means that the range has no END.
* `CALL`, `CALL_IND` and `RET` are reported once the instruction was executed.
* SIGTSTP, SIGTTIN and SIGTTOU are swallowed, without `STOPPED`, unless the
  target has a handler for them. SIGSTOP always is.
* `detached` is true for processes that are not followed: all those created once
  the target is known. wineserver has to be able to ptrace them.
* Wine sometimes runs its own `start.exe` in the launched process, which then starts
  the program in another one: if the name lacks the `.exe`, if the program needs the
  other loader (32 or 64 bit), or if its preferred address is taken. simpletrace
  follows it there. Only a range that has already started, from `@first`, stays in
  the launched process.
* `PHASE` numbers keep increasing over all ranges: 2n+1 starts range n, 2n+2 ends it.
* `LOG.pid` is 0 before the target is launched.

Exit codes: 0 if the target exited by itself and all ranges were completed; 1 on
failure or if a range is incomplete, with the reason in the outcome (see above); 2 for
bad arguments; 127 if the command cannot be executed. On timeout (`--duration`),
SIGINT, SIGTERM, SIGHUP and SIGQUIT the target is killed, also if simpletrace
itself gets killed.

A target whose signal or exception handler returns to a faulting instruction without
having fixed anything faults forever. After 10,000 identical faults in a row (same
thread, signal, instruction, stack pointer and address) it is killed, too, whether
the CPU raised the signal or the target itself, e.g. by `raise(SIGSEGV)`. The
outcome is `SIGNAL_LOOP`. `--max-repeated-faults` changes the limit; 0 turns it off,
e.g. for a program that emulates memory accesses in a handler.

`SIMPLETRACE_LOG` (or `WINETRACE_LOG`) sets the log level: `error`, `warn`,
`info` (default), `debug` or `trace`.

## Windows

Options, events, `--status` and exit codes are those of Linux. Build with `cargo build
--release` for x86-64, which traces 32-bit programs, too. No driver and no
administrator rights are needed, unless the program itself asks for them.

The program is started directly, with the arguments after `--`; there is no `--wine` and
no `--direct`. simpletrace does not follow child processes, so name the program itself
and not a launcher.

| | Linux | Windows |
|---|---|---|
| `STOPPED.signal` | `SIGSEGV`, ... | the exception when it is raised: `ACCESS_VIOLATION`, `CPP_EXCEPTION`, ..., or its code in hex |
| `EXIT.code` | `waitpid` status | exit code |
| `pid` of an event | thread id; that of the main thread is the process id | thread id, or the process id for events of the whole process |
| `FORK`, `VFORK` | | do not exist; a new thread is a `CLONE`, whose `parent_pid` is the process id |
| `MMAP`, `MUNMAP` | found out when needed | as they happen |
| `@first` | first instruction of the loader | `LdrInitializeThunk` of the 64-bit ntdll |
| outcome `TARGET_KILLED` | died of a signal | died of an exception that nobody handled |

### 32-bit programs

They run on top of a 64-bit layer (WoW64), and both are recorded. Such a process has two
ntdll: `ntdll.dll` is the 32-bit one, which the program uses, and the 64-bit one is
called `ntdll64.dll` in traces and anchors.

`--skip-wow64` leaves that layer out. The thread runs through it at full speed, which
makes ranges with many system calls several times faster. Callbacks and exception
handlers in 32-bit code are recorded all the same. What is left is exactly what
`simpletrace-diff` keeps with `--ignore 'wow64*' --ignore ntdll64.dll`, so record both
sides in the same way. START and END must be in 32-bit code, except for a START at
`@first`.

### Speed

About 50,000 instructions per second in a virtual machine. While it is inside of a range,
the recorded thread is kept on one core together with simpletrace, which is several times
faster. Several recordings at the same time use different cores.

Lines of the trace can appear up to 0.1 s late.

### Comparing with wine

A trace from wine and one from Windows can only agree in the program's own modules
(`--only`), because the system DLLs are different programs.

### Limitations

* The program can notice the debugger (`IsDebuggerPresent`), and only one debugger can be
  attached at a time. Copy protections may refuse to run.
* `_NO_DEBUG_HEAP=1` is set for the program, unless it is set already. Otherwise Windows
  would give it a heap that fills and checks its blocks.
* A debugger that attaches after `--detach` works as usual.

## Containers

simpletrace uses `ptrace`, `/proc/<pid>` and, if permitted, `process_vm_readv`.
Hardware breakpoints are set through `ptrace`, so `perf_event_open` is not
needed. In Kubernetes:

```yaml
securityContext:
  capabilities:
    add: [SYS_PTRACE]
```

This works with the `RuntimeDefault` seccomp and AppArmor profiles (tested on k3s),
as does a non-root container without any capabilities.

`setarch -R` is blocked by common seccomp profiles. If `ptrace` itself is denied,
simpletrace says so; on Ubuntu this happens with podman's `no-new-privileges`
unless the AppArmor profile is replaced.

## Limitations

* When a breakpoint has to be set while other threads are running, they are stopped
  for a moment. Some system calls, such as `epoll_wait`, then fail with `EINTR`, as
  after any stop (see signal(7)).
* A program that sets the trap flag itself (an anti-debugging trick) loses it
  inside a traced range.
* A target that ignores SIGTRAP (`SIG_IGN`), or that has it blocked when a START is
  reached, loses its SIGTRAP disposition: the kernel resets it at the tracer's
  trap. Handlers, and blocking it inside a range, are fine.
* Only PE32 is tested under wine, not PE32+.
* On Windows, see [there](#limitations), too.

## Layout

A cargo workspace; `cargo build --release` puts both programs into `target/release`.

| Crate | |
|---|---|
| `crates/simpletrace` | the tracer; what depends on the system is in `src/linux` and `src/windows` |
| `crates/simpletrace-diff` | the comparison |
| `crates/simpletrace-common` | the trace events, which one writes and the other reads |

## Image

CI publishes `ghcr.io/trolldemorted/simpletrace` once all tests have passed. It holds
`/simpletrace`, `/simpletrace-diff` and the agent skill in `/SKILL/`, to be copied into
other images; it does not contain wine.

```dockerfile
COPY --from=ghcr.io/trolldemorted/simpletrace:latest /simpletrace /simpletrace-diff /usr/local/bin/
COPY --from=ghcr.io/trolldemorted/simpletrace:latest /SKILL/ /root/.claude/skills/simpletrace/
```

## Tests

```sh
cargo test --workspace
tests/e2e.sh [native] [wine] [full]              # needs gcc -m32, wine, i686-w64-mingw32-gcc
SEVENZIP=/path/to/7zr.exe tests/e2e.sh wine      # additionally trace a real PE32 program
powershell -ExecutionPolicy Bypass -File tests\windows.ps1   # on Windows; fixtures: tests/windows-fixtures.sh
tests/container.sh [--no-caps] [--nnp] [--user UID] native wine
# In Kubernetes: see tests/k8s.yaml
```

## Agent skill

`.claude/skills/simpletrace/SKILL.md` teaches Claude Code how to record, check and
compare traces. It is picked up automatically in this repository; copy the
directory to `~/.claude/skills/` or another project's `.claude/skills/` to use it there.
