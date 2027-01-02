#!/bin/bash
# End-to-end tests on fixtures and real binaries.
#
#   tests/e2e.sh [native] [wine] [full]     (default: native wine)
#
# native: gcc (with -m32 support). wine: wine with PE32 support and
# i686-w64-mingw32-gcc. full: trace wine from its very first instruction (slow).
# BIN overrides the directory of the binaries, SEVENZIP the path of a real
# PE32 program (7zr.exe) to trace in addition.
set -u
here=$(cd "$(dirname "$0")" && pwd)
BIN=${BIN:-$here/../target/release}
fixtures=$here/fixtures
work=$(mktemp -d)
trap 'WINEPREFIX=$work/prefix ${wineserver:-true} -k 2>/dev/null; rm -rf "$work"' EXIT
cd "$work" || exit 2
failed=0
wineserver=$(type -P wineserver || find /usr/lib /opt -name 'wineserver*' -type f 2>/dev/null | head -n 1)
[ $# -gt 0 ] || set -- native wine

# check NAME EXPECTED_EXIT_CODE COMMAND...; stdout goes to NAME.out
# Seconds until a test counts as hanging. The longest ones take 30 s on a fast machine
# and 150 s on a CI runner.
limit=600

check() {
    local name=$1 want=$2 rc
    shift 2
    timeout "$((${duration:-$limit} + 10))" "$@" >"$name.out" 2>"$name.err"
    rc=$?
    if [ "$rc" = "$want" ]; then
        echo "ok    $name"
    else
        echo "FAIL  $name: exit code $rc, expected $want"
        tail -n 5 "$name.out" "$name.err" | cut -c 1-300
        failed=1
    fi
}
trace() { # NAME EXPECTED_EXIT_CODE ARGS...
    local name=$1 want=$2
    shift 2
    check "$name" "$want" "$BIN/simpletrace" --format ndjson --duration "${duration:-$limit}" --status "$name.status" "$@"
    # The file and the last event say the same.
    [ "$want" != 0 ] && [ "$want" != 1 ] || tail -n 1 "$name.out" | grep -qF "\"status\":$(cat "$name.status")" ||
        { echo "FAIL  $name: --status differs from OUTCOME"; failed=1; }
}
survives() { # NAME: the target of test NAME was detached, and ends well by itself (it writes NAME.done)
    status "$1" '"outcome":"SUCCESS".*"state":"DETACHED"'
    for _ in $(seq 200); do
        [ -s "$1.done" ] && return
        sleep 0.1
    done
    echo "FAIL  $1: the target did not survive"
    failed=1
}
status() { # NAME PATTERN: the --status file of test NAME contains PATTERN
    grep -q -- "$2" "$1.status" && echo "ok    $1: $2" || { echo "FAIL  $1: no $2 in $(cat "$1.status")"; failed=1; }
}
compare() { check "$1" "$2" "$BIN/simpletrace-diff" "${@:3}"; }
expect() { # NAME PATTERN: the output of test NAME contains PATTERN
    grep -q -- "$2" "$1.out" || { echo "FAIL  $1: no $2"; failed=1; }
}

native() {
    gcc -O1 -o prog "$fixtures/prog.c"
    gcc -O1 -static -o prog-static "$fixtures/prog.c"
    gcc -O1 -m32 -o prog32 "$fixtures/prog.c"
    gcc -O1 -o flags "$fixtures/flags.c"
    gcc -O1 -m32 -o flags32 "$fixtures/flags.c"

    for p in prog prog32 prog-static; do
        # From the first instruction (of ld.so, if any), and a repeated range.
        for i in 1 2; do
            trace "$p-$i" 1 --trace "@first:$p!main" --trace "$p!traced:$p!main" "./$p"
        done
        expect "$p-1" '"phase_number":2'
    done
    compare same-prog 1 prog-1.out prog-2.out # the second END is never reached
    for p in prog prog32 prog-static; do
        trace "$p-a" 0 --trace "$p!traced:$p!leaf" --trace "$p!leaf:$p!traced" "./$p"
        trace "$p-b" 0 --trace "$p!traced:$p!leaf" --trace "$p!leaf:$p!traced" "./$p"
        trace "$p-c" 0 --trace "$p!traced:$p!leaf" --trace "$p!leaf:$p!traced" "./$p" -- diverge
        compare "$p-equal" 0 "$p-a.out" "$p-b.out"
        compare "$p-diverge" 1 "$p-a.out" "$p-c.out"
        trace "$p-first" 0 --trace "@first:$p!main" "./$p"
        trace "$p-first2" 0 --trace "@first:$p!main" "./$p"
        compare "$p-first-equal" 0 "$p-first.out" "$p-first2.out"
    done
    trace entry 0 --trace ":prog!main" ./prog
    for p in flags flags32; do
        trace "$p" 0 --trace "$p!traced:$p!after" "./$p"
        expect "$p" '"kind":"EXIT","code":0,'
    done

    for m in 64 32; do
        gcc -m$m -O1 -fno-pie -no-pie -o signals$m "$fixtures/signals.c"
        trace signals$m 0 --trace "signals$m!traced:signals$m!after" ./signals$m
        expect signals$m '"kind":"EXIT","code":0,'
        # The call that a signal was delivered in front of is reported once.
        local leaf
        leaf=$((0x$(nm signals$m | awk '$3 == "leaf" { print $1 }')))
        [ $m = 64 ] && leaf=$((leaf - 0x400000)) || leaf=$((leaf - 0x8048000))
        [ "$(grep -c "^{\"kind\":\"CALL\".*\"dest\":{\"kind\":\"module\",\"module\":\"signals$m\",\"offset\":$leaf}" signals$m.out)" = 1 ] ||
            { echo "FAIL  signals$m: call reported more than once, or not at all"; failed=1; }
    done

    # Ranges that only worker threads enter, or many threads at once.
    gcc -O1 -pthread -o threads "$fixtures/threads.c"
    echo '__attribute__((noinline)) void inner(void) { __asm__(""); } void plugin(void) { inner(); }' >plugin.c
    gcc -O1 -shared -fPIC -o libplugin.so plugin.c
    for i in 1 2; do
        trace "threads-$i" 0 --trace 'threads!first:threads!between' --trace 'threads!second:threads!after' \
            --trace 'libplugin.so!plugin:libplugin.so!inner' ./threads
        expect "threads-$i" '"phase_number":6'
    done
    compare threads-equal 0 threads-1.out threads-2.out
    # END is only executed by another thread than the one that is traced.
    trace threads-other-end 1 --trace 'threads!first:libplugin.so!inner' ./threads
    trace thread-exits 1 --trace 'threads!first:threads!between' ./threads -- exit
    trace thread-endless 0 --trace 'threads!first' ./threads -- exit
    for m in 64 32; do
        gcc -m$m -O1 -pthread -o race$m "$fixtures/race.c"
        for i in 1 2 3 4 5; do
            trace race$m-$i 0 --trace "race$m!first:race$m!after" --trace "race$m!second:race$m!after" ./race$m
            expect race$m-$i '"kind":"EXIT","code":0,'
            compare race$m-$i-equal 0 race$m-1.out race$m-$i.out
        done
        # The third range starts after the exec.
        trace race$m-exec 0 --trace "race$m!first:race$m!after" --trace "race$m!_start:race$m!main" \
            --trace "race$m!first:race$m!after" ./race$m -- exec
    done

    # Verdicts must not pass over what is missing or different on both sides.
    gcc -O1 -o jit "$fixtures/jit.c"
    printf '#include <unistd.h>\n__attribute__((noinline)) void after(void) { __asm__(""); }\nint main(void) { getpid(); after(); sleep(30); }\n' >sleeper.c
    gcc -O1 -o sleeper sleeper.c
    trace jit-a 0 --trace "jit!traced:jit!after" ./jit
    trace jit-b 0 --trace "jit!traced:jit!after" ./jit
    trace jit-c 0 --trace "jit!traced:jit!after" ./jit -- other
    compare jit-equal 0 jit-a.out jit-b.out
    compare jit-diverge 1 jit-a.out jit-c.out
    for i in 1 2; do
        trace "unloaded-end-$i" 1 --trace 'prog!traced:nosuch.so!0x10' ./prog
        trace "missing-range-$i" 1 --trace 'prog!traced:prog!leaf' --trace 0x1:0x2 ./prog
        expect "missing-range-$i" '"outcome":"INCOMPLETE"'
        trace "endless-$i" 0 --trace 'prog!traced' ./prog
    done
    compare unloaded-end 1 unloaded-end-1.out unloaded-end-2.out
    compare missing-range 1 missing-range-1.out missing-range-2.out
    compare endless-equal 0 endless-1.out endless-2.out
    head -n 60 endless-1.out >cut.out
    compare cut-short 1 cut.out cut.out
    # Nor does the exit code depend on the filter.
    compare unloaded-end-only 1 --only no.such.module unloaded-end-1.out unloaded-end-2.out

    # Faults forever, inside and before the range.
    gcc -O1 -o faults "$fixtures/fault-loop.c"
    trace fault-loop 1 --trace 'faults!fault' ./faults
    expect fault-loop '"outcome":"SIGNAL_LOOP"'
    trace fault-loop-outside 1 --trace 0x1 ./faults
    expect fault-loop-outside '"outcome":"SIGNAL_LOOP"'
    trace fault-limit 1 --max-repeated-faults 100 --trace 'faults!fault' ./faults
    trace fault-raised 1 --max-repeated-faults 1000 --trace 'faults!main' ./faults -- raise
    status fault-raised '"outcome":"SIGNAL_LOOP"'
    trace fault-finite 0 --trace 'faults!fault' ./faults -- finite
    duration=3 trace fault-unlimited 1 --max-repeated-faults 0 --trace 'faults!fault' ./faults
    expect fault-unlimited '"outcome":"TIMEOUT_ABORT"'

    # The --status file, at the end and during the recording.
    status missing-range-1 '"ranges":\[{"start":"prog!traced","end":"prog!leaf","state":"COMPLETED"},{"start":"0x1","end":"0x2","state":"WAITING"}\]'
    status endless-1 '"outcome":"SUCCESS","message":null'
    status endless-1 '"state":"EXITED","exit_code":0,"signal":null'
    status unloaded-end-1 '"state":"INCOMPLETE"}\]'
    status fault-loop '"state":"KILLED"'
    trace never 1 --trace 0x1 ./prog
    status never '"outcome":"BP_NEVER_FIRED"'
    printf '#include <stdlib.h>\nint main(void) { abort(); }\n' >aborts.c
    gcc -o aborts aborts.c
    trace killed 1 --trace 'aborts!main' ./aborts
    status killed '"outcome":"TARGET_KILLED".*"state":"SIGNALED","exit_code":null,"signal":"SIGABRT"'
    trace no-symbol 2 --trace 'prog!nosuch' ./prog
    status no-symbol '"outcome":"INVALID_ARGUMENTS"'
    check status-unwritable 2 "$BIN/simpletrace" --status nosuch/dir --trace 'prog!main' ./prog
    check text 1 "$BIN/simpletrace" --trace 0x1 ./prog
    [ "$(grep -c 'BP_NEVER_FIRED\|without reaching' text.err)" = 1 ] || { echo "FAIL  text: $(cat text.err)"; failed=1; }
    local signal tracer
    for signal in TERM KILL; do
        echo stale >"live-$signal.status"
        "$BIN/simpletrace" --format ndjson --status "live-$signal.status" --trace 'sleeper!main:sleeper!after' ./sleeper >"live-$signal.out" 2>/dev/null &
        tracer=$!
        for _ in $(seq 100); do
            grep -q COMPLETED "live-$signal.status" && break
            sleep 0.1
        done
        status "live-$signal" "\"outcome\":null.*\"tracer_pid\":$tracer,.*COMPLETED.*\"state\":\"RUNNING\""
        kill "-$signal" "$tracer"
        wait "$tracer"
    done
    status live-TERM '"outcome":"INTERRUPTED".*COMPLETED.*"state":"KILLED"'
    status live-KILL '"outcome":null'
    [ -z "$(ls ./*.tmp 2>/dev/null)" ] || { echo "FAIL  status: temporary files left"; failed=1; }

    # --only-ranges leaves out the signals outside of the range, and nothing else.
    gcc -O1 -pthread -o noise "$fixtures/noise.c"
    trace noise-all 0 --trace 'noise!traced:noise!after' ./noise
    trace noise-ranges 0 --only-ranges --trace 'noise!traced:noise!after' ./noise
    counts() { # NAME: number of STOPPED, CLONE and EXIT events
        echo "$(grep -c '"kind":"STOPPED"' "$1.out") $(grep -c '"kind":"CLONE"' "$1.out") $(grep -c '"kind":"EXIT"' "$1.out")"
    }
    [ "$(counts noise-ranges)" = "3 104 105" ] || { echo "FAIL  noise-ranges: $(counts noise-ranges)"; failed=1; }
    [ "$(grep -c '"kind":"CLONE"' noise-all.out)" = 104 ] || { echo "FAIL  noise-all: $(counts noise-all)"; failed=1; }
    expect noise-ranges 'only-ranges left out [0-9]* signals'
    expect noise-ranges '"kind":"OUTCOME".*"left_out":[1-9][0-9]*}'
    expect noise-all '"kind":"OUTCOME".*"left_out":null}'
    # The number is exact: what is missing compared to a full trace.
    local all ranges
    trace count-all 0 --trace 'noise!traced:noise!after' ./noise -- quiet
    trace count-ranges 0 --only-ranges --trace 'noise!traced:noise!after' ./noise -- quiet
    all=$(counts count-all) ranges=$(counts count-ranges)
    expect count-ranges "\"kind\":\"OUTCOME\".*\"left_out\":$((${all// /+} - (${ranges// /+})))}"
    trace quiet-ranges 0 --only-ranges --trace 'prog!traced' ./prog
    compare quiet-ranges-equal 0 quiet-ranges.out endless-1.out

    # --detach leaves the target running, whatever its threads and children do.
    gcc -O1 -pthread -o detach "$fixtures/detach.c"
    local pid
    for i in 1 2 3 4 5 6; do
        trace "detach-$i" 0 --detach --trace 'detach!hot:detach!cold' --trace 'detach!hot:detach!cold' \
            ./detach -- 1 "detach-$i.done" $([ "$i" -gt 3 ] && echo early)
        survives "detach-$i"
    done
    # A thread that ends its range by exiting.
    trace detach-endless 0 --detach --trace 'threads!first' ./threads -- exit
    # Another debugger can take over.
    trace detach-gdb 0 --detach --trace 'detach!hot:detach!cold' ./detach -- 8 detach-gdb.done
    pid=$(sed 's/.*"target":{"pid":\([0-9]*\).*/\1/' detach-gdb.status)
    ! grep -h '^State:.[tT]\|^TracerPid:.[^0]' /proc/"$pid"/task/*/status || { echo "FAIL  detach-gdb: not released"; failed=1; }
    # Attaching to a process that is not a child takes root, unless Yama is off.
    local sudo=
    [ "$(id -u)" = 0 ] || [ "$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)" = 0 ] || sudo="sudo -n"
    if ! command -v gdb >/dev/null; then
        echo "skip  gdb-attach: no gdb"
    elif ! $sudo true; then
        echo "skip  gdb-attach: not permitted"
    else
        check gdb-attach 0 $sudo gdb -nx -batch -p "$pid" -ex 'break cold' -ex continue -ex bt -ex 'delete' -ex detach
        expect gdb-attach 'hit Breakpoint 1.*cold'
    fi
    survives detach-gdb
    # Not before the range is over.
    duration=2 trace detach-timeout 1 --detach --trace 0x1 ./sleeper
    status detach-timeout '"outcome":"TIMEOUT_ABORT".*"state":"KILLED"'

    # A trace with anything that the format does not define is not compared.
    unknown() { # NAME SED_SCRIPT MESSAGE
        sed "$2" prog-a.out >"unknown-$1.trace"
        compare "unknown-$1-rejected" 2 prog-a.out "unknown-$1.trace"
        grep -q "^simpletrace-diff: \`unknown-$1.trace\`: line [0-9]*: $3\$" "unknown-$1-rejected.err" ||
            { echo "FAIL  unknown-$1: $(cat "unknown-$1-rejected.err")"; failed=1; }
    }
    unknown field 's/^{"kind":"CALL",/&"totally_new_field":1,/' 'unknown field `totally_new_field` in CALL'
    unknown nested 's/^\({"kind":"CALL".*\)"offset":/\1"extra":1,"offset":/' 'unknown field `extra` in CALL'
    unknown log 's/^{"kind":"LOG",/&"new":1,/' 'unknown field `new` in LOG'
    unknown kind 's/^{"kind":"EXEC"/{"kind":"NEW"/' 'unknown event kind `NEW`'
    unknown missing 's/,"pid":[0-9]*//' 'missing field `pid` in [A-Z]*'

    # The verdict does not depend on the log level.
    SIMPLETRACE_LOG=off trace quiet 0 --trace 'prog!traced' ./prog
    compare quiet-equal 0 quiet.out endless-1.out
    # Stopping the target after all ranges are complete is fine.
    for i in 1 2; do
        duration=2 trace "stopped-late-$i" 1 --trace "sleeper!main:sleeper!after" ./sleeper
        expect "stopped-late-$i" '"requested":1,"completed":1,'
    done
    compare stopped-late 0 stopped-late-1.out stopped-late-2.out

    # Killing the tracer takes the target along.
    "$BIN/simpletrace" --trace 0x1 "$(realpath "$(type -P sleep)")" -- 98765 >/dev/null 2>&1 &
    sleep 1
    { kill -KILL $! && wait $!; } 2>/dev/null
    sleep 0.5
    if pgrep -f '^/[^ ]*/sleep 98765$' >/dev/null; then echo "FAIL  tracer-killed: target survived"; failed=1; else echo "ok    tracer-killed"; fi

    # Real programs, complete runs from the first instruction. Some read their
    # own memory map, so their control flow depends on ASLR; container seccomp
    # profiles may forbid turning it off.
    local fixed=
    setarch -R true 2>/dev/null && fixed="setarch -R"
    for p in true; do
        for i in 1 2; do
            check "$p-$i" 0 $fixed "$BIN/simpletrace" --format ndjson --trace @first "$(realpath "$(type -P $p)")" -- /etc/passwd
        done
        [ -z "$fixed" ] || compare "$p-equal" 0 --ignore-kernel "$p-1.out" "$p-2.out"
    done

    trace never-fired 1 --trace 0x1 ./prog
    duration=1 trace timeout 1 --trace @first "$(realpath "$(type -P sleep)")" -- 30
    expect timeout TIMEOUT_ABORT
    trace bad-symbol 2 --trace 'prog!traced:prog!leaf' --trace 'prog!nosuch' ./prog
    trace no-trace 2 ./prog
    trace bad-anchor 2 --trace 1234 ./prog
    trace not-a-binary 2 --trace 0x1 "$fixtures/prog.c"
    trace wine-elf 2 --wine --trace 0x1 ./prog -- wine ./prog
    compare empty 2 never-fired.out never-fired.out
}

wine_env() {
    export WINEPREFIX=$work/prefix WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml=" XDG_RUNTIME_DIR=$work/run
    mkdir -p -m 700 "$XDG_RUNTIME_DIR"
    [ -d "$WINEPREFIX" ] && return
    wineboot -i >/dev/null 2>&1
    $wineserver -w

    local cc=i686-w64-mingw32-gcc
    $cc -shared -O1 -o fix.dll "$fixtures/dll.c"
    $cc -O1 -o orig.exe "$fixtures/premain.c" fix.dll
    va() { echo "0x$(i686-w64-mingw32-nm orig.exe | awk -v s="$1" '$3 == s { print $1 }')"; }
    rewrite() { # OUTPUT ORIG_LEAF [CFLAGS]
        $cc -O0 ${3:-} -DREWRITE -DORIG_LEAF="$2" -DORIG_TRACED="$(va _traced)" -DORIG_TLS="$(va _tls_callback@12)" -DORIG_FINISH="$(va _finish)" \
            -o "$1" "$fixtures/premain.c" fix.dll
    }
    rewrite good.exe "$(va _leaf)"
    rewrite evil.exe "$(va _other)"
    rewrite diag.exe "$(va _leaf)" -DDIAG
    printf '#!/bin/sh\n"$@"\n' >wrapper.sh
    chmod +x wrapper.sh
}

wine_tests() {
    wine_env
    local cc=i686-w64-mingw32-gcc tls=_tls_callback@12
    # DllMain, TLS callback, then the program itself, in one run.
    premain() { # NAME EXE COMMAND...
        local exe=$2
        trace "$1" 0 "$exe" --trace "fix.dll!_DllMain@12:$exe!$tls" --trace "$exe!$tls:$exe!_main" \
            --trace "$exe!_traced:$exe!_finish" -- "${@:3}"
        expect "$1" '"phase_number":6'
        expect "$1" '"kind":"EXIT","code":0,'
    }
    premain premain orig.exe wine ./orig.exe
    premain premain-wrapped orig.exe ./wrapper.sh wine ./orig.exe
    premain premain-diverge orig.exe wine ./orig.exe diverge
    compare premain-equal 0 --ignore '*.so' --ignore 'libc.so*' premain.out premain-wrapped.out
    compare premain-differs 1 --only orig.exe premain.out premain-diverge.out

    $cc -O1 -o bp.exe "$fixtures/breakpoint.c"
    trace breakpoint 0 bp.exe --trace 'bp.exe!_traced:bp.exe!_finish' -- wine ./bp.exe
    expect breakpoint '"kind":"EXIT","code":0,'

    $cc -O1 -o faults.exe "$fixtures/fault-loop.c"
    trace fault-loop 1 faults.exe --trace 'faults.exe!_main:faults.exe!_fault' -- wine ./faults.exe
    expect fault-loop '"outcome":"SIGNAL_LOOP"'
    trace fault-finite 0 faults.exe --trace 'faults.exe!_main:faults.exe!_fault' -- wine ./faults.exe finite
    trace fault-ranges 0 faults.exe --only-ranges --trace 'faults.exe!_main:faults.exe!_fault' -- wine ./faults.exe finite
    [ "$(grep -c SIGSEGV fault-finite.out)" = 500 ] && ! grep -q STOPPED fault-ranges.out ||
        { echo "FAIL  fault-ranges: signals after the range"; failed=1; }
    compare fault-ranges-equal 0 --only faults.exe fault-finite.out fault-ranges.out

    # Started by another Windows program, and spelt differently.
    cp orig.exe Mixed.exe
    trace via-cmd 0 orig.exe --trace 'orig.exe!_traced:orig.exe!_finish' -- wine cmd /c orig.exe
    trace via-start 0 orig.exe --trace 'orig.exe!_traced:orig.exe!_finish' -- wine start /wait orig.exe
    trace other-case 0 Mixed.exe --trace 'mixed.EXE!_traced:Mixed.exe!_finish' -- wine ./MIXED.exe
    compare via-cmd-equal 0 via-cmd.out via-start.out

    # wine starts these in a child of the launched process: without ".exe", and if the
    # address that the program prefers is taken. Not every version of wine can do the latter.
    local range='orig.exe!_traced:orig.exe!_finish'
    trace launcher 0 orig.exe --trace "$range" -- wine orig
    expect launcher "only wine's start.exe"
    compare launcher-equal 0 --only orig.exe via-cmd.out launcher.out
    trace launcher-address 0 orig.exe --trace "$(va _traced):$(va _finish)" -- wine orig
    compare launcher-address-equal 0 --only orig.exe via-cmd.out launcher-address.out
    # The launcher gets to this START, too, and even before the program.
    trace launcher-ntdll 0 orig.exe --trace 'ntdll.dll!NtContinue:orig.exe!_main' -- wine orig
    $cc -O1 -Wl,--image-base,0x7ffd0000 -o taken.exe "$fixtures/premain.c" fix.dll
    if wine ./taken.exe >/dev/null 2>&1; then
        trace launcher-taken 0 taken.exe --trace 'taken.exe!_traced:taken.exe!_finish' -- wine ./taken.exe
        expect launcher-taken "only wine's start.exe"
    fi

    $cc -O1 -o detach.exe "$fixtures/detach.c"
    for i in 1 2 3; do
        trace "detach-$i" 0 --detach --trace 'detach.exe!_hot:detach.exe!_cold' detach.exe -- wine ./detach.exe 2 "detach-$i.done"
        survives "detach-$i"
    done
    trace launcher-detach 0 --detach --trace 'detach.exe!_hot:detach.exe!_cold' detach.exe -- wine detach 2 launcher-detach.done
    survives launcher-detach

    # Only worker threads enter the ranges; one of them loads the DLL.
    $cc -O1 -o thr.exe "$fixtures/threads-pe.c"
    for i in 1 2; do
        trace "threads-$i" 0 thr.exe --trace 'thr.exe!_first:thr.exe!_between' --trace 'fix.dll!_DllMain@12:fix.dll!_dll_init' \
            --trace 'fix.dll!dll_add' -- wine ./thr.exe
        expect "threads-$i" '"kind":"EXIT","code":0,'
        expect "threads-$i" '"phase_number":5'
    done
    compare threads-equal 0 --only thr.exe --only fix.dll threads-1.out threads-2.out

    # An END in a DLL that is not loaded at START, reached or not.
    trace dll-end 1 thr.exe --trace 'thr.exe!_worker_b@4:fix.dll!0x3' -- wine ./thr.exe
    compare dll-end-incomplete 1 --only thr.exe dll-end.out dll-end.out
    trace dll-end-reached 0 thr.exe --trace 'thr.exe!_worker_b@4:fix.dll!_DllMain@12' -- wine ./thr.exe
    expect dll-end-reached '"phase_number":2'

    # Rewrites, matched through .matchfn.
    for exe in orig good evil diag; do
        trace "$exe" 0 $exe.exe --trace "$exe.exe!_traced:$exe.exe!_finish" -- wine ./$exe.exe
    done
    compare rewrite-good 0 --rewrite orig.exe=good.exe --map good.exe orig.out good.out
    compare rewrite-evil 1 --rewrite orig.exe=evil.exe --map evil.exe orig.out evil.out
    expect rewrite-evil 'rewrite of'

    # A function that only the rewrite has.
    local rw="--rewrite orig.exe=diag.exe --map diag.exe" offset
    compare diag-diverges 1 $rw orig.out diag.out
    expect diag-diverges 'has no MATCH_FUNCTION'
    compare diag-ignored 0 $rw --ignore-call 'diag.exe!_diag_install' orig.out diag.out
    expect diag-ignored ' 0 calls with 0 events in left, 1 calls with '
    offset=$(printf '0x%x' $((0x$(i686-w64-mingw32-nm diag.exe | awk '$3 == "_diag_install" { print $1 }') - 0x400000)))
    compare diag-offset 0 $rw --ignore-call "diag.exe!$offset" orig.out diag.out
    # That hides nothing else.
    trace diag-other 0 diag.exe --trace "diag.exe!_traced:diag.exe!_finish" -- wine ./diag.exe diverge
    compare diag-other-diverges 1 $rw --ignore-call 'diag.exe!_diag_install' orig.out diag-other.out
    # The range ends inside of the ignored function.
    trace diag-inside 0 diag.exe --trace "diag.exe!_traced:diag.exe!_diag_inner" -- wine ./diag.exe
    compare diag-inside-incomplete 1 --ignore-call 'diag.exe!_diag_install' diag-inside.out diag-inside.out
    expect diag-inside-incomplete 'did not return'
    compare diag-unknown 2 $rw --ignore-call 'diag.exe!nosuch' orig.out diag.out
    # The PE loader, from its first instruction to the program's first. This steps
    # through 2.7 million instructions, so do it only here, and both at once. If one
    # fails, so does the comparison.
    for exe in orig good; do
        trace "loader-$exe" 0 $exe.exe --trace "ntdll.dll!LdrInitializeThunk:$exe.exe!$tls" -- wine ./$exe.exe &
    done
    wait
    compare rewrite-loader 0 --rewrite orig.exe=good.exe --map good.exe --ignore '*.so' --ignore 'libc.so*' \
        loader-orig.out loader-good.out

    # Real programs: complete runs from the entry point.
    local hostname
    hostname=$(find / -path '*/i386-windows/hostname.exe' -not -path '/proc/*' 2>/dev/null | head -n 1)
    for real in "$hostname" "${SEVENZIP:-}"; do
        [ -n "$real" ] || continue
        local name
        name=$(basename "$real")
        cp "$real" "./$name"
        for i in 1 2; do
            trace "$name-$i" 0 "$name" --trace ":kernel32.dll!ExitProcess" -- wine "./$name"
            expect "$name-$i" '"phase_number":2'
        done
        compare "$name-equal" 0 --only "$name" "$name-1.out" "$name-2.out"
    done
}

full() {
    wine_env
    trace first 0 orig.exe --trace '@first:orig.exe!_mainCRTStartup' -- wine ./orig.exe
    expect first '"phase_number":2'
}

for suite; do
    case $suite in
        native) native ;;
        wine) wine_tests ;;
        full) full ;;
        *) echo "unknown suite $suite" >&2; exit 2 ;;
    esac
done
if python3 -c 'import pydantic' 2>/dev/null; then
    check schema 0 python3 "$here/schema.py" $(grep -l '^{"kind"' ./*.out)
else
    echo "skip  schema: no pydantic"
fi
exit $failed
