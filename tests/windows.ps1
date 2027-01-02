# End-to-end tests on native Windows, for 32-bit and 64-bit programs.
#
#   powershell -ExecutionPolicy Bypass -File tests\windows.ps1 [-Bin DIR] [-Fixtures DIR]
#
# Bin: simpletrace.exe and simpletrace-diff.exe. Fixtures: the output of
# tests/windows-fixtures.sh.
param(
    [string]$Bin = "$PSScriptRoot\..\target\release",
    [string]$Fixtures = "$PSScriptRoot\windows-fixtures",
    [int]$Limit = 900
)
$Bin = (Resolve-Path $Bin).Path
$Fixtures = (Resolve-Path $Fixtures).Path
$work = Join-Path ([IO.Path]::GetTempPath()) "simpletrace-$PID"
New-Item -ItemType Directory $work | Out-Null
$script:failed = 0

function Result($name, $ok, $why) {
    if ($ok) { "ok    $name" } else { "FAIL  ${name}: $why"; $script:failed++ }
}
# Run a program; its output goes to NAME.out and NAME.err, also that of its children.
function Check($name, $want, $program, $arguments) {
    $p = Start-Process $program -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput "$name.out" -RedirectStandardError "$name.err"
    $null = $p.Handle # or there is no exit code
    if (-not $p.WaitForExit(($Limit + 10) * 1000)) { $p.Kill(); Result $name $false 'hangs'; return }
    Result $name ($p.ExitCode -eq $want) "exit code $($p.ExitCode), expected $want"
    if ($p.ExitCode -ne $want) { Get-Content "$name.out", "$name.err" -Tail 5 }
}
function Trace($name, $want, $arguments) {
    Check $name $want "$Bin\simpletrace.exe" (@('--format', 'ndjson', '--duration', $Limit, '--status', "$name.status") + $arguments)
    if ($want -gt 1) { return }
    # The file and the last event say the same.
    $last = Get-Content "$name.out" -Tail 1
    $status = Get-Content "$name.status"
    if (-not "$last".Contains("`"status`":$status")) { Result $name $false '--status differs from OUTCOME' }
}
function Compare-Traces($name, $want, $arguments) { Check $name $want "$Bin\simpletrace-diff.exe" $arguments }
function Expect($name, $pattern, $file = "$name.out") {
    Result "${name}: $pattern" (Select-String -Quiet -Pattern $pattern $file) "not in $file"
}
function Survives($name) {
    Expect $name '"outcome":"SUCCESS".*"state":"DETACHED"' "$name.status"
    foreach ($i in 1..200) { if (Test-Path "$name.done") { break }; Start-Sleep -Milliseconds 100 }
    Result "${name}: survives" (Test-Path "$name.done") 'the target did not survive'
}

foreach ($bits in 32, 64) {
    "### $bits bit"
    $dir = Join-Path $work $bits
    Copy-Item -Recurse (Join-Path $Fixtures $bits) $dir
    Set-Location $dir
    # Decorated names of C symbols.
    if ($bits -eq 32) { $u = '_'; $tls = '_tls_callback@12'; $dllmain = '_DllMain@12'; $workerb = '_worker_b@4' }
    else { $u = ''; $tls = 'tls_callback'; $dllmain = 'DllMain'; $workerb = 'worker_b' }

    # DllMain, TLS callback, then the program itself, in one run.
    $premain = '--trace', "fix.dll!${dllmain}:orig.exe!$tls", '--trace', "orig.exe!${tls}:orig.exe!${u}main",
        '--trace', "orig.exe!${u}traced:orig.exe!${u}finish", 'orig.exe'
    Trace premain 0 $premain
    Expect premain '"phase_number":6'
    Expect premain '"kind":"EXIT","code":0,'
    Trace premain-again 0 $premain
    Trace premain-diverge 0 ($premain + '--', 'diverge')
    Compare-Traces premain-equal 0 ('--only', 'orig.exe', '--only', 'fix.dll', 'premain.out', 'premain-again.out')
    Compare-Traces premain-differs 1 ('--only', 'orig.exe', 'premain.out', 'premain-diverge.out')

    # From the program's entry point to its end, and a misspelt name.
    Trace endless 0 ('--trace', "orig.exe!${u}traced", 'orig.exe')
    Expect endless '"kind":"EXIT","code":0,'
    Trace entry 0 ('--trace', ":orig.exe!${u}main", 'orig.exe')
    Trace no-symbol 2 ('--trace', 'orig.exe!nosuch', 'orig.exe')
    Trace never 1 ('--trace', '0x10', 'orig.exe')
    Expect never '"outcome":"BP_NEVER_FIRED"'
    Set-Content bad.exe 'MZ'
    Trace bad 127 ('--trace', '0x10', 'bad.exe')
    Expect bad '"outcome":"EXEC_FAILED"' bad.status

    # Whatever the kernel calls: every call of mark() is recorded.
    foreach ($name in @('windows') + $(if ($bits -eq 32) { 'windows-skip' })) {
        $skip = if ($name -eq 'windows-skip') { '--skip-wow64' } else { @() }
        Trace $name 0 (@($skip) + '--trace', "windows.exe!${u}traced:windows.exe!${u}after", 'windows.exe', '--', "$name.marks")
        $marks = [int](Get-Content "$name.marks")
        $mark = (Get-Content offsets.txt | Where-Object { $_ -match "^windows.exe ${u}mark " }).Split(' ')[2]
        $seen = (Select-String "`"kind`":`"CALL`".*`"dest`":{`"kind`":`"module`",`"module`":`"windows.exe`",`"offset`":$mark}" "$name.out").Count
        Result "${name}: $marks calls of mark" ($seen -eq $marks -and $marks -gt 15) "recorded $seen"
        Expect $name '"signal":"ACCESS_VIOLATION"'
        Expect $name '"signal":"0xe0000001"'
    }
    if ($bits -eq 32) {
        Compare-Traces skip-equal 0 ('--only', 'windows.exe', 'windows.out', 'windows-skip.out')
        # That is all that it leaves out. Messages from the desktop can get in between, but
        # hardly twice.
        $rest = '--ignore', 'wow64*', '--ignore', 'ntdll64.dll', 'windows.out', 'windows-skip.out'
        $before = $script:failed
        $null = Compare-Traces skip-rest 0 $rest
        if ($script:failed -gt $before) {
            $script:failed = $before
            foreach ($name in 'windows', 'windows-skip') {
                $skip = if ($name -eq 'windows-skip') { '--skip-wow64' } else { @() }
                Trace $name 0 (@($skip) + '--trace', "windows.exe!${u}traced:windows.exe!${u}after", 'windows.exe', '--', "$name.marks")
            }
        }
        Compare-Traces skip-rest 0 $rest
        Result 'skip-wow64: nothing of it' (-not (Select-String -Quiet '"kind":"CALL".*"module":"(ntdll64|wow64[a-z]*).dll"' windows-skip.out)) 'recorded'
        Expect windows '"kind":"CALL".*"module":"wow64.dll"'
    }

    Trace fault-loop 1 ('--trace', "faults.exe!${u}main:faults.exe!${u}fault", 'faults.exe')
    Expect fault-loop '"outcome":"SIGNAL_LOOP"'
    Trace fault-finite 0 ('--trace', "faults.exe!${u}main:faults.exe!${u}fault", 'faults.exe', '--', 'finite')
    Trace fault-ranges 0 ('--only-ranges', '--trace', "faults.exe!${u}main:faults.exe!${u}fault", 'faults.exe', '--', 'finite')
    Expect fault-ranges '"left_out":[1-9]\d*}' fault-ranges.status
    Expect fault-finite '"left_out":null}' fault-finite.status
    Result 'fault-ranges: no signals' ((Select-String ACCESS_VIOLATION fault-finite.out).Count -eq 500 -and -not (Select-String -Quiet STOPPED fault-ranges.out)) 'signals'

    # Breakpoints do not come back or get lost with the registers that a handler restores.
    Trace in-handler 0 ('--trace', "in-handler.exe!${u}first:in-handler.exe!${u}first_end", '--trace', "in-handler.exe!${u}second:in-handler.exe!${u}second_end", 'in-handler.exe', '--', 'in-handler.done')
    Trace in-handler-detach 0 ('--detach', '--trace', "in-handler.exe!${u}first:in-handler.exe!${u}first_end", 'in-handler.exe', '--', 'in-handler-detach.done', 'wait')
    Survives in-handler-detach
    $first = '--trace', "in-handler.exe!${u}first:in-handler.exe!${u}first_end", 'in-handler.exe', '--', 'x.done'
    Trace crash 1 ($first + 'crash')
    Expect crash '"outcome":"TARGET_KILLED".*"completed":1,.*"state":"SIGNALED","exit_code":null,"signal":"0xe0000002"'
    $before = $Limit
    $Limit = 1
    Trace timeout 1 ($first + 'wait')
    $Limit = $before
    Expect timeout '"outcome":"TIMEOUT_ABORT".*"completed":1,.*"state":"KILLED"'
    Result 'timeout: target is gone' (-not (Get-Process in-handler -ErrorAction SilentlyContinue)) 'it is still running'
    foreach ($i in 1..5) {
        Trace "detach-$i" 0 ('--detach', '--trace', "detach.exe!${u}hot:detach.exe!${u}cold", 'detach.exe', '--', 2, "detach-$i.done")
        Survives "detach-$i"
    }

    # Only worker threads enter the ranges; one of them loads the DLL.
    foreach ($i in 1, 2) {
        Trace "threads-$i" 0 ('--trace', "thr.exe!${u}first:thr.exe!${u}between", '--trace', "fix.dll!${dllmain}:fix.dll!${u}dll_init", '--trace', 'fix.dll!dll_add', 'thr.exe')
        Expect "threads-$i" '"kind":"EXIT","code":0,'
        Expect "threads-$i" '"phase_number":5'
    }
    Compare-Traces threads-equal 0 ('--only', 'thr.exe', '--only', 'fix.dll', 'threads-1.out', 'threads-2.out')
    # --only-ranges keeps the threads outside of the range: both workers, and the EXIT of them and the program.
    Trace threads-ranges 0 ('--only-ranges', '--trace', "thr.exe!${u}first:thr.exe!${u}between", 'thr.exe')
    $clones, $exits = 'CLONE', 'EXIT' | ForEach-Object { @(Select-String "`"kind`":`"$_`"" threads-ranges.out).Count }
    Result 'threads-ranges: all threads' ($clones -ge 2 -and $exits -ge 3) "$clones CLONE, $exits EXIT"
    Trace dll-end 1 ('--trace', "thr.exe!${workerb}:fix.dll!0x3", 'thr.exe')
    Trace dll-end-reached 0 ('--trace', "thr.exe!${workerb}:fix.dll!$dllmain", 'thr.exe')

    # The loader: from the very first instruction, and from that of the program's own ntdll.
    $skip = if ($bits -eq 32) { @('--skip-wow64') } else { @() }
    # For a 64-bit program, both are the same.
    Trace loader-first 0 (@($skip) + '--trace', "@first:orig.exe!$tls", 'orig.exe')

    if ($bits -eq 32) {
        Trace loader-ntdll 0 ('--skip-wow64', '--trace', "ntdll.dll!LdrInitializeThunk:orig.exe!$tls", 'orig.exe')
        foreach ($exe in 'orig', 'good', 'evil') {
            Trace $exe 0 ('--skip-wow64', '--trace', "$exe.exe!_traced:$exe.exe!_finish", "$exe.exe")
        }
        Compare-Traces rewrite-good 0 ('--rewrite', 'orig.exe=good.exe', '--map', 'good.exe', 'orig.out', 'good.out')
        Compare-Traces rewrite-evil 1 ('--rewrite', 'orig.exe=evil.exe', '--map', 'evil.exe', 'orig.out', 'evil.out')
        Trace loader-good 0 ('--skip-wow64', '--trace', "ntdll.dll!LdrInitializeThunk:good.exe!$tls", 'good.exe')
        Compare-Traces loader-rewrite 0 ('--only', 'orig.exe', '--only', 'good.exe', '--only', 'fix.dll', '--rewrite', 'orig.exe=good.exe', '--map', 'good.exe', 'loader-ntdll.out', 'loader-good.out')
    }
}
Set-Location $env:TEMP
if ($env:KEEP) { "kept $work" } else { Remove-Item -Recurse -Force $work }
"$script:failed failed"
exit [int]($script:failed -gt 0)
