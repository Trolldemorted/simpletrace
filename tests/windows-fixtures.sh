#!/bin/bash
# Cross-compile the fixtures of tests/windows.ps1 into the directory $1, with a
# subdirectory for 32 and one for 64 bit. Needs gcc-mingw-w64-i686 and -x86-64.
set -eu
fixtures=$(cd "$(dirname "$0")" && pwd)/fixtures
mkdir -p "$1/32" "$1/64"
cd "$1"
for bits in 32 64; do
    [ $bits = 32 ] && cc=i686-w64-mingw32-gcc || cc=x86_64-w64-mingw32-gcc
    (
        cd $bits
        $cc -shared -O1 -o fix.dll "$fixtures/dll.c"
        $cc -O1 -o orig.exe "$fixtures/premain.c" fix.dll
        $cc -O1 -o thr.exe "$fixtures/threads-pe.c"
        $cc -O1 -o faults.exe "$fixtures/fault-loop.c"
        $cc -O1 -w -o detach.exe "$fixtures/detach.c"
        $cc -O1 -o windows.exe "$fixtures/windows.c"
        $cc -O1 -o in-handler.exe "$fixtures/in-handler.c"
        # Decimal offset from the load base, as in the traces.
        base=$(${cc%gcc}objdump -p windows.exe | awk '$1 == "ImageBase" { print $2 }')
        ${cc%gcc}nm windows.exe | while read -r address _ name; do
            case $name in mark | _mark) echo "windows.exe $name $((0x$address - 0x$base))" ;; esac
        done >offsets.txt
    )
done
# Rewrites: .matchfn has 32-bit addresses.
va() { echo "0x$(i686-w64-mingw32-nm 32/orig.exe | awk -v s="$1" '$3 == s { print $1 }')"; }
for rewrite in good:_leaf evil:_other; do
    i686-w64-mingw32-gcc -O0 -DREWRITE -DORIG_LEAF="$(va ${rewrite#*:})" -DORIG_TRACED="$(va _traced)" \
        -DORIG_TLS="$(va _tls_callback@12)" -DORIG_FINISH="$(va _finish)" \
        -o "32/${rewrite%:*}.exe" "$fixtures/premain.c" 32/fix.dll
done
