#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="${ROOT}/build/${MODE}/zeus"
MB_BIN="${MB_BIN:-/Applications/Moreboxed.app/Contents/MacOS/mb}"
MB_DATA_DIR="${MB_DATA_DIR:-${HOME}/.mb}"
MB_VM="${MB_VM:-}"
WIN_HOME="${WIN_HOME:-C:/Temp/zeus_ci}"

if [ ! -x "${ZEUS}" ]; then
    MODE="${MODE}" bash "${ROOT}/scripts/build.sh"
fi

copy_win() {
    "${MB_BIN}" --data-dir "${MB_DATA_DIR}" copy-to "${MB_VM}" "$1" "$2" >/dev/null
}

exec_win() {
    "${MB_BIN}" --data-dir "${MB_DATA_DIR}" exec "${MB_VM}" -- "$@"
}

WORK_DIR="${ROOT}/build/${MODE}/win_e2e"
mkdir -p "${WORK_DIR}"

echo "[test-win] 1. Cross-compiling ARM64 Windows COFF64 .obj AND built-in pe_link PE32+ .exe/.dll on host..."
for tc in 01_arith_64 05_abi_structs_hfa 06_varargs_control; do
    "${ZEUS}" --target=arm64-windows -O2 --verify-ir -c "${ROOT}/tests/corpus/${tc}.c" -o "${WORK_DIR}/${tc}.obj"
    copy_win "${WORK_DIR}/${tc}.obj" "${WIN_HOME}/cross_${tc}.obj"
done

# Built-in pe_link standalone PE32+ .exe (with 16 KiB __chkstk stack probe + .pdata/.xdata SEH)
cat > "${WORK_DIR}/pe_link_exe.c" << 'EOF'
extern int printf(const char *fmt, ...);
static int big_stack(int k) {
    volatile char buf[16384];
    buf[0] = (char)k;
    buf[8192] = (char)(k + 5);
    buf[16383] = (char)(k + 9);
    return (int)buf[0] + (int)buf[8192] + (int)buf[16383];
}
int main(void) {
    printf("pe_link_exe=%d\n", big_stack(10));
    return 0;
}
EOF
"${ZEUS}" --target=arm64-windows -O2 --verify-ir "${WORK_DIR}/pe_link_exe.c" -o "${WORK_DIR}/pe_link_exe.exe"
copy_win "${WORK_DIR}/pe_link_exe.exe" "${WIN_HOME}/pe_link_exe.exe"

# Built-in pe_link PE32+ .dll + auto-generated .lib + client .exe
cat > "${WORK_DIR}/pe_link_lib.c" << 'EOF'
int dll_add_mul(int a, int b) {
    return a * 10 + b;
}
EOF
cat > "${WORK_DIR}/pe_link_use.c" << 'EOF'
extern int printf(const char *fmt, ...);
extern int dll_add_mul(int a, int b);
int main(void) {
    printf("pe_link_dll=%d\n", dll_add_mul(4, 2));
    return 0;
}
EOF
"${ZEUS}" --target=arm64-windows -O2 --verify-ir -shared "${WORK_DIR}/pe_link_lib.c" -o "${WORK_DIR}/pe_link_lib.dll"
"${ZEUS}" --target=arm64-windows -O2 --verify-ir "${WORK_DIR}/pe_link_use.c" "${WORK_DIR}/pe_link_lib.lib" -o "${WORK_DIR}/pe_link_use.exe"
copy_win "${WORK_DIR}/pe_link_lib.dll" "${WIN_HOME}/pe_link_lib.dll"
copy_win "${WORK_DIR}/pe_link_use.exe" "${WIN_HOME}/pe_link_use.exe"

echo "[test-win] 2. Packing repository and PowerShell E2E runner..."
TAR_TMP="${WORK_DIR}/zeus_sync.tar"
(cd "${ROOT}" && tar -cf "${TAR_TMP}" Makefile include src tests scripts)
copy_win "${TAR_TMP}" "${WIN_HOME}/zeus_sync.tar"

PS_RUNNER="${WORK_DIR}/run_win_e2e.ps1"
cat > "${PS_RUNNER}" <<'PSEOF'
param([string]$Phase = "all")
$ErrorActionPreference = "Stop"
$env:PATH = "C:\llvm-mingw\bin;" + $env:PATH
$root = "C:\Users\dev\zeus"
$build = "$root\build\win"
$zeus = "$build\zeus.exe"
$libzeus = "$build\libzeus.a"

if ($Phase -eq "build") {
    if (Test-Path $root) { Remove-Item -Recurse -Force $root }
    New-Item -ItemType Directory -Path $root | Out-Null
    & tar.exe -xf C:\Users\dev\zeus_sync.tar -C $root
    Set-Location $root
    New-Item -ItemType Directory -Force -Path "$build\obj","$build\diff","$build\abi","$build\cross","$build\jit","$build\safec" | Out-Null

    # 1A. Host->Win cross-compiled COFF64 .obj linked with clang.exe
    foreach ($tc in @("01_arith_64","05_abi_structs_hfa","06_varargs_control")) {
        & clang.exe "C:\Users\dev\cross_${tc}.obj" -o "$build\cross\${tc}.exe"
        if ($LASTEXITCODE -ne 0) { throw "cross link failed $tc" }
        & "$build\cross\${tc}.exe" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "cross exec failed $tc" }
        Write-Output "[test-win] OK: host->win cross-compiled COFF64 $tc linked & executed!"
    }

    # 1B. Host->Win built-in pe_link PE32+ .exe (with 16 KiB __chkstk + SEH) & .dll
    $peOut = (& "C:\Users\dev\pe_link_exe.exe") -join "`n"
    if ($LASTEXITCODE -ne 0 -or $peOut -ne "pe_link_exe=44") {
        throw "built-in pe_link exe failed: rc=$LASTEXITCODE out=$peOut"
    }
    Write-Output "[test-win] OK: host->win built-in pe_link PE32+ .exe (16KiB __chkstk + SEH) executed ($peOut)!"

    $dllOut = (& "C:\Users\dev\pe_link_use.exe") -join "`n"
    if ($LASTEXITCODE -ne 0 -or $dllOut -ne "pe_link_dll=42") {
        throw "built-in pe_link dll failed: rc=$LASTEXITCODE out=$dllOut"
    }
    Write-Output "[test-win] OK: host->win built-in pe_link PE32+ .dll + .lib + .exe executed ($dllOut)!"

    # 2. Native ARM64 Windows build of libzeus.a + zeus.exe (strict C11 -Werror)
    $buildSh = Get-Content "$root\scripts\sources.sh"
    $libSrcs = @()
    $cliSrcs = @()
    $curList = ""
    foreach ($line in $buildSh) {
        if ($line -match '^LIB_SRCS=\(') { $curList = "lib"; continue }
        if ($line -match '^CLI_SRCS=\(') { $curList = "cli"; continue }
        if ($curList -ne "" -and $line -match '^\s*\)') { $curList = ""; continue }
        if ($curList -ne "") {
            $t = $line.Trim()
            if ($t -ne "" -and -not $t.StartsWith("#")) {
                if ($curList -eq "lib") { $libSrcs += $t } else { $cliSrcs += $t }
            }
        }
    }
    $cflags = @(
        "-std=c11","-O2","-Wall","-Wextra","-Werror","-Wpedantic","-Wshadow",
        "-Wconversion","-Wsign-conversion","-Wstrict-prototypes","-Wmissing-prototypes",
        "-Wundef","-Wformat=2","-Wcast-qual","-Wnull-dereference","-fno-common","-fstrict-aliasing",
        "-I$root\include","-I$root\src",
        "-DZEUS_BUILTIN_INCLUDE_DIR=\`"$($root -replace '\\','/')/include/zeus_builtin\`""
    )
    $libObjs = @()
    foreach ($s in $libSrcs) {
        $o = "$build\obj\" + ($s.Replace("/","_")) + ".o"
        & clang.exe @cflags -c $s -o $o
        if ($LASTEXITCODE -ne 0) { throw "Failed compiling $s" }
        $libObjs += $o
    }
    & llvm-ar.exe rcs $libzeus @libObjs
    if ($LASTEXITCODE -ne 0) { throw "Failed archiving libzeus.a" }
    $cliObjs = @()
    foreach ($s in $cliSrcs) {
        $o = "$build\obj\" + ($s.Replace("/","_")) + ".o"
        & clang.exe @cflags -c $s -o $o
        if ($LASTEXITCODE -ne 0) { throw "Failed compiling $s" }
        $cliObjs += $o
    }
    & clang.exe @cliObjs $libzeus -o $zeus
    if ($LASTEXITCODE -ne 0) { throw "Failed linking zeus.exe" }
    & $zeus --version
    exit 0
}

if ($Phase -eq "abi_jit") {
    Set-Location $root
    # 3A. Bidirectional clang.exe <-> zeus.exe ARM64 Windows LLP64 ABI matrix
    & clang.exe -std=c11 -O2 -c -I"$root\tests\abi" "$root\tests\abi\abi_clang.c" -o "$build\abi\abi_clang.o"
    if ($LASTEXITCODE -ne 0) { throw "abi_clang.c failed" }
    foreach ($opt in @("-O0","-O1","-O2")) {
        $tag = $opt.Substring(1)
        & $zeus $opt --verify-ir -c -I"$root\tests\abi" "$root\tests\abi\abi_zeus.c" -o "$build\abi\abi_zeus_$tag.o"
        if ($LASTEXITCODE -ne 0) { throw "zeus abi_zeus.c $opt failed" }
        & clang.exe "$build\abi\abi_clang.o" "$build\abi\abi_zeus_$tag.o" -o "$build\abi\abi_$tag.exe"
        if ($LASTEXITCODE -ne 0) { throw "link abi_$tag.exe failed" }
        & "$build\abi\abi_$tag.exe"
        if ($LASTEXITCODE -ne 0) { throw "abi_$tag.exe failed" }
        Write-Output "[test-win] OK: bidirectional clang <-> zeus ARM64 Windows ABI ($opt)"
    }

    # 3B. Extra Windows ARM64 LLP64 variadic floats in GP regs + alignas(16) struct ABI interop
    $wabiA = "$build\abi\win_llp64_a.c"
    $wabiB = "$build\abi\win_llp64_b.c"
    @"
#include <stdarg.h>
#include <stdint.h>
#include <stdalign.h>
typedef struct { alignas(16) int64_t a; double d; } S16A;
double sum_va_floats(int n, ...) {
    va_list ap;
    va_start(ap, n);
    double s = 0.0;
    for (int i = 0; i < n; i++) { s += va_arg(ap, double); }
    va_end(ap);
    return s;
}
int64_t take_s16a(uint16_t a0, S16A s, int64_t a2) {
    return (int64_t)a0 + s.a + (int64_t)(s.d * 4.0) + a2;
}
"@ | Set-Content -Path $wabiB
    @"
#include <stdio.h>
#include <stdint.h>
#include <stdalign.h>
typedef struct { alignas(16) int64_t a; double d; } S16A;
extern double sum_va_floats(int n, ...);
extern int64_t take_s16a(uint16_t a0, S16A s, int64_t a2);
int main(void) {
    _Static_assert(sizeof(long) == 4, "LLP64 long must be 4");
    _Static_assert(sizeof(void *) == 8, "LLP64 ptr must be 8");
    double v = sum_va_floats(5, 1.5, 2.25, 3.5, 4.75, 5.0);
    S16A s = { 100, 3.5 };
    int64_t r = take_s16a(7, s, 200);
    printf("%.2f %lld\n", v, (long long)r);
    return (v == 17.0 && r == 321) ? 0 : 1;
}
"@ | Set-Content -Path $wabiA
    & clang.exe -std=c11 -O2 -c $wabiA -o "$build\abi\wa_c.o"
    & clang.exe -std=c11 -O2 -c $wabiB -o "$build\abi\wb_c.o"
    & $zeus -O2 --verify-ir -c $wabiA -o "$build\abi\wa_m.o"
    & $zeus -O2 --verify-ir -c $wabiB -o "$build\abi\wb_m.o"
    & clang.exe "$build\abi\wa_c.o" "$build\abi\wb_m.o" -o "$build\abi\wabi_c2m.exe"
    & clang.exe "$build\abi\wa_m.o" "$build\abi\wb_c.o" -o "$build\abi\wabi_m2c.exe"
    $o1 = (& "$build\abi\wabi_c2m.exe") -join "`n"
    $o2 = (& "$build\abi\wabi_m2c.exe") -join "`n"
    if ($o1 -ne "17.00 321" -or $o2 -ne "17.00 321") { throw "win LLP64 va/align16 mismatch: $o1 / $o2" }
    Write-Output "[test-win] OK: Windows ARM64 LLP64 variadic-float GP-regs + alignas(16) bidirectional ABI ($o1)"

    # 3C. 32 KiB __chkstk stack probe (-O0/-O1/-O2 AOT + JIT)
    $chkSrc = "$build\cross\chkstk_test.c"
    @"
#include <stdio.h>
static int probe_big(int k) {
    volatile char buf[32768];
    buf[0] = (char)k;
    buf[16384] = (char)(k + 3);
    buf[32767] = (char)(k + 7);
    return (int)buf[0] + (int)buf[16384] + (int)buf[32767];
}
int main(void) {
    printf("chkstk=%d\n", probe_big(10));
    return 0;
}
"@ | Set-Content -Path $chkSrc
    foreach ($opt in @("-O0","-O1","-O2")) {
        & $zeus $opt -c $chkSrc -o "$build\cross\chkstk.o"
        if ($LASTEXITCODE -ne 0) { throw "chkstk -c $opt failed" }
        & clang.exe "$build\cross\chkstk.o" -o "$build\cross\chkstk.exe"
        if ($LASTEXITCODE -ne 0) { throw "chkstk link $opt failed" }
        $co = (& "$build\cross\chkstk.exe") -join "`n"
        if ($co -ne "chkstk=40") { throw "chkstk AOT $opt got: $co" }
        $jo = (& $zeus $opt -run $chkSrc) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $jo -ne "chkstk=40") { throw "chkstk JIT $opt got: $jo" }
    }
    Write-Output "[test-win] OK: 32KiB __chkstk stack probe (-O0/-O1/-O2 AOT + JIT)"

    # 3D. Native Windows W^X JIT (VirtualAlloc/VirtualProtect/FlushInstructionCache) + host callbacks + veneers
    & clang.exe -std=c11 -O1 -I"$root\include" -I"$root\src" "$root\tests\jit\test_jit_m1.c" $libzeus -o "$build\jit\test_jit_m1.exe"
    if ($LASTEXITCODE -ne 0) { throw "build test_jit_m1.exe failed" }
    & "$build\jit\test_jit_m1.exe"
    if ($LASTEXITCODE -ne 0) { throw "test_jit_m1.exe failed" }
    & clang.exe -std=c11 -O1 -I"$root\include" -I"$root\src" "$root\tests\jit\test_jit_m2.c" $libzeus -o "$build\jit\test_jit_m2.exe"
    if ($LASTEXITCODE -ne 0) { throw "build test_jit_m2.exe failed" }
    & "$build\jit\test_jit_m2.exe"
    if ($LASTEXITCODE -ne 0) { throw "test_jit_m2.exe failed" }
    Write-Output "[test-win] OK: native Windows VirtualAlloc/VirtualProtect/FlushInstructionCache W^X JIT + host callbacks + veneers!"
    exit 0
}

if ($Phase -eq "safec_pass1" -or $Phase -eq "safec_pass2") {
    Set-Location $root
    # 4A. Safe C pass/ differential tests (AOT + JIT == clang.exe)
    $allPass = Get-ChildItem "$root\tests\safec\pass\*.c" | Sort-Object Name
    if ($Phase -eq "safec_pass1") { $allPass = $allPass | Select-Object -First 5 }
    else { $allPass = $allPass | Select-Object -Skip 5 }
    $passCnt = 0
    foreach ($f in $allPass) {
        $base = $f.BaseName
        $refExe = "$build\safec\${base}_clang.exe"
        & clang.exe -std=c11 -O2 -idirafter "$root\include\zeus_builtin" -include "$root\include\zeus_builtin\safec.h" $f.FullName -o $refExe 2>$null
        if ($LASTEXITCODE -ne 0) { throw "safec clang failed on $base" }
        $refOut = (& $refExe) -join "`n"
        foreach ($opt in @("-O0","-O1","-O2")) {
            $tag = $opt.Substring(1)
            $mObj = "$build\safec\${base}_${tag}.o"
            $mExe = "$build\safec\${base}_${tag}.exe"
            & $zeus -fsafe-c $opt --verify-ir -c $f.FullName -o $mObj
            if ($LASTEXITCODE -ne 0) { throw "safec zeus -c $opt failed on $base" }
            & clang.exe $mObj -o $mExe
            if ($LASTEXITCODE -ne 0) { throw "safec link $opt failed on $base" }
            $aotOut = (& $mExe) -join "`n"
            if ($aotOut -ne $refOut) { throw "safec AOT mismatch $opt on $base" }
        }
        $jitOut = (& $zeus -fsafe-c -O1 -run $f.FullName) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $jitOut -ne $refOut) { throw "safec JIT mismatch on $base" }
        $passCnt++
    }
    Write-Output "[test-win] OK: Safe C pass/ ($passCnt/$passCnt -O0/-O1/-O2 AOT + Windows JIT == clang)"
    exit 0
}

if ($Phase -eq "safec_traps") {
    Set-Location $root
    # 4C. Safe C runtime traps (ok_s1_runtime passes, trap_*.c all trap!)
    & $zeus -fsafe-c -O2 -c "$root\tests\safec\trap\ok_s1_runtime.c" -o "$build\safec\ok_s1.o"
    & clang.exe "$build\safec\ok_s1.o" -o "$build\safec\ok_s1.exe"
    & "$build\safec\ok_s1.exe"
    if ($LASTEXITCODE -ne 0) { throw "ok_s1_runtime failed on Windows" }
    $trapCnt = 0
    foreach ($f in (Get-ChildItem "$root\tests\safec\trap\trap_*.c" | Sort-Object Name)) {
        $tObj = "$build\safec\$($f.BaseName).o"
        $tExe = "$build\safec\$($f.BaseName).exe"
        & $zeus -fsafe-c -O2 --verify-ir -c $f.FullName -o $tObj
        if ($LASTEXITCODE -ne 0) { throw "compile trap $($f.BaseName) failed" }
        & clang.exe $tObj -o $tExe
        if ($LASTEXITCODE -ne 0) { throw "link trap $($f.BaseName) failed" }
        & $tExe 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { throw "Safe C trap $($f.BaseName) did NOT trap on Windows!" }
        $trapCnt++
    }
    Write-Output "[test-win] OK: Safe C runtime traps ($trapCnt/$trapCnt trapped cleanly on Windows ARM64)"

    # 4D. Cross-TU COFF contract link checks (match succeeds, mismatch fails!)
    & $zeus -fsafe-c -c "$root\tests\safec\link\lib_def.c" -o "$build\safec\lib_def.obj"
    & $zeus -fsafe-c -c "$root\tests\safec\link\caller_match.c" -o "$build\safec\caller_match.obj"
    & $zeus -fsafe-c -c "$root\tests\safec\link\caller_mismatch.c" -o "$build\safec\caller_mismatch.obj"
    & clang.exe "$build\safec\lib_def.obj" "$build\safec\caller_match.obj" -o "$build\safec\link_ok.exe"
    if ($LASTEXITCODE -ne 0) { throw "Safe C COFF matching link failed" }
    & "$build\safec\link_ok.exe"
    if ($LASTEXITCODE -ne 0) { throw "Safe C COFF matching exec failed" }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $badErr = (& clang.exe "$build\safec\lib_def.obj" "$build\safec\caller_mismatch.obj" -o "$build\safec\link_bad.exe" 2>&1) -join "`n"
    $badRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($badRc -eq 0) { throw "Safe C COFF mismatched contract linked!" }
    if (-not $badErr.Contains("__safec_sig_sc_lib_add_")) { throw "Safe C COFF mismatch missing contract sym: $badErr" }
    Write-Output "[test-win] OK: Safe C cross-TU COFF contract link check (match OK, mismatch rejected)"
    exit 0
}

if ($Phase -eq "safec_neg") {
    Set-Location $root
    # 4B. Safe C fail/ + holes/ negative parity
    $negCnt = 0
    foreach ($dir in @("fail","holes")) {
        foreach ($f in (Get-ChildItem "$root\tests\safec\$dir\*.c" | Sort-Object Name)) {
            $firstLine = Get-Content $f.FullName -TotalCount 1
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $errOut = (& $zeus -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only $f.FullName 2>&1) -join "`n"
            $negRc = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($negRc -eq 0) { throw "Safe C FALSE ACCEPT on $dir/$($f.Name)!" }
            if ($firstLine -match 'EXPECT:\s*(\[SC\d+\])') {
                $want = $Matches[1]
                if (-not $errOut.Contains($want)) { throw "Safe C $dir/$($f.Name) expected $want, got: $errOut" }
            }
            $negCnt++
        }
    }
    Write-Output "[test-win] OK: Safe C fail/ + holes/ ($negCnt/$negCnt rejected with expected [SCxxxx])"
    exit 0
}

if ($Phase -eq "interp") {
    Set-Location $root
    New-Item -ItemType Directory -Force -Path "$build\interp" | Out-Null

    # 1. Native Windows test_interp.c (host interop, ctors/dtors/qsort tramp, step limits, Safe C clean traps, 8-thread)
    & clang.exe -std=c11 -O1 -Wall -Wextra -Werror -I"$root\include" "$root\tests\unit\test_interp.c" $libzeus -lm -lpthread -o "$build\interp\test_interp.exe"
    if ($LASTEXITCODE -ne 0) { throw "Failed building test_interp.exe on Windows" }
    & "$build\interp\test_interp.exe"
    if ($LASTEXITCODE -ne 0) { throw "test_interp.exe failed on Windows" }

    # 2. All corpus tests under zeus.exe -O2 -run-interp vs clang.exe (reuse diff ref exe if present)
    $icnt = 0
    foreach ($f in (Get-ChildItem "$root\tests\corpus\*.c" | Sort-Object Name)) {
        $base = $f.BaseName
        $refExe = "$build\diff\${base}_clang.exe"
        if (-not (Test-Path $refExe)) {
            $refExe = "$build\interp\${base}_clang.exe"
            & clang.exe -std=c11 -w -ffp-contract=off -O2 $f.FullName -o $refExe
            if ($LASTEXITCODE -ne 0) { throw "interp clang ref failed on $base" }
        }
        $refOut = (& $refExe) -join "`n"
        $iOut = (& $zeus -O2 --verify-ir -run-interp $f.FullName) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $iOut -ne $refOut) {
            throw "Windows zeus_interp mismatch on $base (rc=$LASTEXITCODE): got '$iOut' != ref '$refOut'"
        }
        $icnt++
    }
    Write-Output "[test-win] OK: Windows ARM64 LLP64 zeus_interp passed $icnt/$icnt corpus tests (-O2 == clang)!"

    # 3. Safe C pass + clean traps under zeus_interp on Windows
    $spCnt = 0
    foreach ($f in (Get-ChildItem "$root\tests\safec\pass\*.c" | Sort-Object Name)) {
        & $zeus -fsafe-c -O2 --verify-ir -run-interp $f.FullName | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Windows zeus_interp Safe C pass failed on $($f.BaseName)" }
        $spCnt++
    }
    $stCnt = 0
    foreach ($f in (Get-ChildItem "$root\tests\safec\trap\trap_*.c" | Sort-Object Name)) {
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & $zeus -fsafe-c -O2 --verify-ir -run-interp $f.FullName 2>&1 | Out-Null
        $trc = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($trc -ne 1) { throw "Windows zeus_interp Safe C trap $($f.BaseName) expected clean exit 1, got $trc" }
        $stCnt++
    }
    Write-Output "[test-win] OK: Windows ARM64 LLP64 zeus_interp Safe C ($spCnt/$spCnt pass + $stCnt/$stCnt clean traps)!"
    exit 0
}

if ($Phase -eq "bootstrap") {
    Set-Location $root
    $bootDir = "$build\bootstrap"
    if (Test-Path $bootDir) { Remove-Item -Recurse -Force $bootDir }
    New-Item -ItemType Directory -Force -Path "$bootDir\stage1","$bootDir\stage2" | Out-Null

    $buildSh = Get-Content "$root\scripts\sources.sh"
    $allSrcs = @()
    $curList = ""
    foreach ($line in $buildSh) {
        if ($line -match '^LIB_SRCS=\(') { $curList = "lib"; continue }
        if ($line -match '^CLI_SRCS=\(') { $curList = "cli"; continue }
        if ($curList -ne "" -and $line -match '^\s*\)') { $curList = ""; continue }
        if ($curList -ne "") {
            $t = $line.Trim()
            if ($t -ne "" -and -not $t.StartsWith("#")) { $allSrcs += $t }
        }
    }

    $bflags = @(
        "-O2","-DNDEBUG",
        "-I$root\include","-I$root\src",
        "-DZEUS_BUILTIN_INCLUDE_DIR=\`"$($root -replace '\\','/')/include/zeus_builtin\`""
    )

    function Build-WinStage([string]$compiler, [string]$stageDir, [string]$outExe) {
        $objs = @()
        foreach ($s in $allSrcs) {
            $o = "$stageDir\" + ($s.Replace("/","_")) + ".obj"
            & $compiler @bflags -c $s -o $o
            if ($LASTEXITCODE -ne 0) { throw "Bootstrap ($compiler) failed compiling $s" }
            $objs += $o
        }
        & $compiler @objs -o $outExe
        if ($LASTEXITCODE -ne 0) { throw "Bootstrap ($compiler) failed linking $outExe" }
    }

    Write-Output "[test-win] Bootstrap Stage 0 -> Stage 1 ($($allSrcs.Count) files at -O2 via built-in pe_link)..."
    Build-WinStage $zeus "$bootDir\stage1" "$bootDir\stage1\zeus-stage1.exe"

    Write-Output "[test-win] Bootstrap Stage 1 -> Stage 2 ($($allSrcs.Count) files at -O2 via built-in pe_link)..."
    Build-WinStage "$bootDir\stage1\zeus-stage1.exe" "$bootDir\stage2" "$bootDir\stage2\zeus-stage2.exe"

    $diffs = 0
    foreach ($s in $allSrcs) {
        $name = ($s.Replace("/","_")) + ".obj"
        $h1 = (Get-FileHash -Algorithm SHA256 "$bootDir\stage1\$name").Hash
        $h2 = (Get-FileHash -Algorithm SHA256 "$bootDir\stage2\$name").Hash
        if ($h1 -ne $h2) {
            Write-Output "[test-win] FAIL: bootstrap .obj mismatch on $name ($h1 != $h2)"
            $diffs++
        }
    }
    $eh1 = (Get-FileHash -Algorithm SHA256 "$bootDir\stage1\zeus-stage1.exe").Hash
    $eh2 = (Get-FileHash -Algorithm SHA256 "$bootDir\stage2\zeus-stage2.exe").Hash
    if ($eh1 -ne $eh2) {
        Write-Output "[test-win] FAIL: bootstrap PE32+ mismatch stage1 ($eh1) != stage2 ($eh2)"
        $diffs++
    }
    if ($diffs -ne 0) { throw "Windows 3-stage bootstrap failed with $diffs mismatches!" }

    # Verify stage2 binary executes natively (JIT + interpreter)
    & "$bootDir\stage2\zeus-stage2.exe" --version
    if ($LASTEXITCODE -ne 0) { throw "stage2 --version failed" }
    foreach ($tc in @("01_arith_64","07_sha256","09_lz77_rbtree","11_linalg_fft")) {
        $o0 = (& $zeus -O2 -run "$root\tests\corpus\$tc.c") -join "`n"
        $o2 = (& "$bootDir\stage2\zeus-stage2.exe" -O2 -run "$root\tests\corpus\$tc.c") -join "`n"
        $oi = (& "$bootDir\stage2\zeus-stage2.exe" -O2 -run-interp "$root\tests\corpus\$tc.c") -join "`n"
        if ($o0 -ne $o2 -or $o0 -ne $oi) { throw "stage2 verify mismatch on $tc" }
    }
    Write-Output "[test-win] OK: Windows ARM64 3-stage self-hosting fixpoint PASSED ($($allSrcs.Count)/$($allSrcs.Count) .obj + PE32+ .exe byte-for-byte identical, sha256=$eh2)!"
    exit 0
}

Set-Location $root
$corpus = Get-ChildItem "$root\tests\corpus\*.c" | Sort-Object Name
if ($Phase -eq "part1") { $corpus = $corpus | Select-Object -First 5 }
elseif ($Phase -eq "part2") { $corpus = $corpus | Select-Object -Skip 5 -First 5 }
elseif ($Phase -eq "part3") { $corpus = $corpus | Select-Object -Skip 10 -First 5 }
elseif ($Phase -eq "part4") { $corpus = $corpus | Select-Object -Skip 15 -First 5 }
elseif ($Phase -eq "part5") { $corpus = $corpus | Select-Object -Skip 20 -First 5 }
elseif ($Phase -eq "part6") { $corpus = $corpus | Select-Object -Skip 25 -First 5 }
elseif ($Phase -eq "part7") { $corpus = $corpus | Select-Object -Skip 30 -First 5 }
elseif ($Phase -eq "part8") { $corpus = $corpus | Select-Object -Skip 35 }
foreach ($f in $corpus) {
    $base = $f.BaseName
    $refExe = "$build\diff\${base}_clang.exe"
    & clang.exe -std=c11 -w -ffp-contract=off -O1 $f.FullName -o $refExe
    if ($LASTEXITCODE -ne 0) { throw "clang failed on $base" }
    $refOut = (& $refExe) -join "`n"
    foreach ($opt in @("-O0","-O1","-O2")) {
        $tag = $opt.Substring(1)
        $mObj = "$build\diff\${base}_${tag}.o"
        $mExe = "$build\diff\${base}_${tag}.exe"
        & $zeus $opt -c $f.FullName -o $mObj
        if ($LASTEXITCODE -ne 0) { throw "zeus -c $opt failed on $base" }
        & clang.exe $mObj -o $mExe
        if ($LASTEXITCODE -ne 0) { throw "clang link $opt failed on $base" }
        $aotOut = (& $mExe) -join "`n"
        if ($aotOut -ne $refOut) { throw "FAIL AOT $opt on $base" }
        $jitOut = (& $zeus $opt -run $f.FullName) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $jitOut -ne $refOut) { throw "FAIL JIT $opt on $base" }
    }
    Write-Output "[test-win] OK: $base (-O0 -O1 -O2 Windows W^X JIT + COFF64 AOT == clang)"
}
PSEOF
copy_win "${PS_RUNNER}" "${WIN_HOME}/run_win_e2e.ps1"

echo "[test-win] 3. Running native Windows build + cross-COFF + built-in pe_link EXE/DLL verify..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase build

echo "[test-win] 4. Running Windows ARM64 LLP64 ABI matrix + __chkstk + native W^X JIT..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase abi_jit

echo "[test-win] 5a1. Running native Windows Safe C pass/ part 1 (AOT + JIT)..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase safec_pass1

echo "[test-win] 5a2. Running native Windows Safe C pass/ part 2 (AOT + JIT)..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase safec_pass2

echo "[test-win] 5b. Running native Windows Safe C runtime traps + COFF contract link..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase safec_traps

echo "[test-win] 5c. Running native Windows Safe C fail/ + holes/ negative parity..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase safec_neg

for p in part1 part2 part3 part4 part5 part6 part7 part8; do
    echo "[test-win] 6. Running corpus ${p} (JIT + COFF64 AOT at -O0/-O1/-O2)..."
    exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase "${p}"
done

echo "[test-win] 7. Running native Windows ARM64 LLP64 zeus_interp (unit + 36 corpus + Safe C)..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase interp

echo "[test-win] 8. Running native Windows ARM64 3-stage self-hosting fixpoint (stage0 -> stage1 == stage2)..."
exec_win powershell -NoProfile -ExecutionPolicy Bypass -File ${WIN_HOME}/run_win_e2e.ps1 -Phase bootstrap

echo "[test-win] ALL ARM64 WINDOWS E2E TESTS PASSED!"
