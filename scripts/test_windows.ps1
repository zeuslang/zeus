<#
.SYNOPSIS
    Native Windows verification suite for ZEUS (x86_64 and ARM64).
.DESCRIPTION
    Runs built-in pe_link PE32+ EXE/DLL tests, corpus differential tests
    (-O0/-O1/-O2 W^X JIT + COFF AOT + -run-interp vs clang.exe), Safe C
    pass/trap/fail/holes parity checks, native W^X JIT unit tests,
    interpreter unit tests, and bidirectional Win64 ABI interop.
.EXAMPLE
    pwsh -File scripts/test_windows.ps1
    pwsh -File scripts/test_windows.ps1 -ZeusExe build\release\zeus.exe
#>
param(
    [string]$ZeusExe = "",
    [string]$LibZeus = "",
    [string]$CC = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($ZeusExe)) {
    $ZeusExe = Join-Path $Root "build/release/zeus.exe"
}
if ([string]::IsNullOrWhiteSpace($LibZeus)) {
    $LibZeus = Join-Path (Split-Path -Parent $ZeusExe) "libzeus.a"
}
if (-not (Test-Path $ZeusExe) -or -not (Test-Path $LibZeus)) {
    & (Join-Path $Root "scripts/build_windows.ps1") -Target all -Mode release
}

function Resolve-Tool([string]$Explicit, [string[]]$Candidates) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) { return $Explicit }
    foreach ($c in $Candidates) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { return $cmd.Source }
        $mingw = Join-Path "C:\llvm-mingw\bin" $c
        if (Test-Path $mingw) { return $mingw }
    }
    throw "Unable to locate compiler (tried: $($Candidates -join ', '))."
}

$CcBin = Resolve-Tool $CC @("clang.exe", "cc.exe", "gcc.exe")
$OutDir = Join-Path $Root "build/win_tests"
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
New-Item -ItemType Directory -Force -Path "$OutDir/pe", "$OutDir/diff", "$OutDir/safec", "$OutDir/jit", "$OutDir/interp" | Out-Null

Write-Host "[test-win] 1/6 Verifying built-in pe_link PE32+ .exe (__chkstk + SEH) and .dll + .lib..."
$peExeC = Join-Path $OutDir "pe/pe_exe.c"
@'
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
'@ | Set-Content -Path $peExeC -Encoding ASCII

$peExe = Join-Path $OutDir "pe/pe_exe.exe"
& $ZeusExe -O2 --verify-ir $peExeC -o $peExe
if ($LASTEXITCODE -ne 0) { throw "pe_link exe compile failed" }
$peOut = (& $peExe) -join "`n"
if ($LASTEXITCODE -ne 0 -or $peOut -ne "pe_link_exe=44") {
    throw "pe_link exe failed: rc=$LASTEXITCODE out=$peOut"
}

$dllLibC = Join-Path $OutDir "pe/pe_lib.c"
@'
int dll_add_mul(int a, int b) { return a * 10 + b; }
'@ | Set-Content -Path $dllLibC -Encoding ASCII

$dllUseC = Join-Path $OutDir "pe/pe_use.c"
@'
extern int printf(const char *fmt, ...);
extern int dll_add_mul(int a, int b);
int main(void) {
    printf("pe_link_dll=%d\n", dll_add_mul(4, 2));
    return 0;
}
'@ | Set-Content -Path $dllUseC -Encoding ASCII

$dllPath = Join-Path $OutDir "pe/pe_lib.dll"
$libPath = Join-Path $OutDir "pe/pe_lib.lib"
$usePath = Join-Path $OutDir "pe/pe_use.exe"
& $ZeusExe -O2 --verify-ir -shared $dllLibC -o $dllPath
if ($LASTEXITCODE -ne 0) { throw "pe_link dll compile failed" }
& $ZeusExe -O2 --verify-ir $dllUseC $libPath -o $usePath
if ($LASTEXITCODE -ne 0) { throw "pe_link dll client link failed" }
$dllOut = (& $usePath) -join "`n"
if ($LASTEXITCODE -ne 0 -or $dllOut -ne "pe_link_dll=42") {
    throw "pe_link dll client failed: rc=$LASTEXITCODE out=$dllOut"
}
Write-Host "[test-win] OK: built-in pe_link PE32+ .exe and .dll/.lib passed"

$isWinX64 = ($env:PROCESSOR_ARCHITECTURE -notmatch "ARM64")
if ($isWinX64) {
    $winIntrC = Join-Path $OutDir "pe/win_intr.c"
    @'
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
int main(void) {
    unsigned char b[8] = {0};
    unsigned short w[4] = {0};
    unsigned long d[4] = {0};
    unsigned long long q[4] = {0};
    __stosb(b, 0x5Au, 8);
    __stosw(w, 0x1234u, 4);
    __stosd(d, 0xDEADBEEFul, 4);
    __stosq(q, 0x0123456789ABCDEFull, 4);
    for (int i = 0; i < 8; i++) if (b[i] != 0x5Au) return 1;
    for (int i = 0; i < 4; i++) if (w[i] != 0x1234u) return 2;
    for (int i = 0; i < 4; i++) if (d[i] != 0xDEADBEEFul) return 3;
    for (int i = 0; i < 4; i++) if (q[i] != 0x0123456789ABCDEFull) return 4;
    /* On Win64 x86_64, gs:[0x30] holds TEB.Self (non-null pointer whose [0x30] points to itself) */
    unsigned long long teb = __readgsqword(0x30ul);
    unsigned long teb_lo = __readgsdword(0x30ul);
    unsigned short teb_w = __readgsword(0x30ul);
    unsigned char teb_b = __readgsbyte(0x30ul);
    if (teb == 0ull) return 5;
    if ((unsigned long)(teb & 0xFFFFFFFFull) != teb_lo) return 6;
    if ((unsigned short)(teb & 0xFFFFull) != teb_w) return 7;
    if ((unsigned char)(teb & 0xFFull) != teb_b) return 8;
    if (*(unsigned long long *)(uintptr_t)(teb + 0x30ull) != teb) return 9;
    puts("win64_intr=ok");
    return 0;
}
'@ | Set-Content -Path $winIntrC -Encoding ASCII
    foreach ($opt in @("-O0", "-O2")) {
        $winIntrExe = Join-Path $OutDir "pe/win_intr_$($opt.Substring(1)).exe"
        & $ZeusExe $opt --verify-ir $winIntrC -o $winIntrExe
        if ($LASTEXITCODE -ne 0) { throw "win64 intrinsics compile ($opt) failed" }
        $wiOut = (& $winIntrExe) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $wiOut -ne "win64_intr=ok") {
            throw "win64 intrinsics ($opt) failed: rc=$LASTEXITCODE out=$wiOut"
        }
    }
    Write-Host "[test-win] OK: x86_64 __stos{b,w,d,q} & __readgs{byte,word,dword,qword} (real TEB) passed"
}

Write-Host "[test-win] 2/6 Running corpus differential suite (-O0/-O1/-O2 JIT + COFF AOT + -run-interp vs clang)..."
$corpus = Get-ChildItem (Join-Path $Root "tests/corpus/*.c") | Sort-Object Name
$passed = 0
foreach ($f in $corpus) {
    $base = $f.BaseName
    $refExe = Join-Path $OutDir "diff/${base}_clang.exe"
    # On Windows, MinGW clang diverges from MSVC Win64 ABI on:
    # - 21_long_double_abi & 47_c11_n1570_audit: x86_64 MinGW clang uses 16-byte x87 long double while Zeus uses MSVC 8-byte long double (on ARM64 both use 8-byte double).
    # - 51_phase5_atomics_asm: x86_64 llvm-mingw clang crashes on non-power-of-two/32B _Atomic structs without -mcx16/libatomic.
    # - 54_packed_attr: MinGW clang -mno-ms-bitfields uses GNU packed bitfields while Zeus uses MSVC packed bitfields.
    # Still verify these tests for exit-0 and strict -O0/-O1/-O2 AOT == JIT == interp self-consistency.
    $selfConsistentOnly = ($isWinX64 -and (($base -eq "21_long_double_abi") -or ($base -eq "47_c11_n1570_audit") -or ($base -eq "51_phase5_atomics_asm"))) -or ($base -eq "54_packed_attr")
    $refOut = ""
    if (-not $selfConsistentOnly) {
        & $CcBin -std=c11 -w -ffp-contract=off -O1 "-Wl,--stack,8388608" $f.FullName -o $refExe
        if ($LASTEXITCODE -ne 0) { throw "clang failed on $base" }
        $refOut = (& $refExe) -join "`n"
    }

    foreach ($opt in @("-O0", "-O1", "-O2")) {
        $tag = $opt.Substring(1)
        $mObj = Join-Path $OutDir "diff/${base}_${tag}.obj"
        $mExe = Join-Path $OutDir "diff/${base}_${tag}.exe"
        & $ZeusExe $opt -c $f.FullName -o $mObj
        if ($LASTEXITCODE -ne 0) { throw "zeus -c $opt failed on $base" }
        & $CcBin "-Wl,--stack,8388608" $mObj -o $mExe
        if ($LASTEXITCODE -ne 0) { throw "clang link $opt failed on $base" }
        $aotOut = (& $mExe) -join "`n"
        if ($LASTEXITCODE -ne 0) {
            throw "FAIL AOT $opt exit=$LASTEXITCODE on ${base}: out='$aotOut'"
        }
        if ($selfConsistentOnly -and $opt -eq "-O0") {
            $refOut = $aotOut
        } elseif ($aotOut -ne $refOut) {
            throw "FAIL AOT $opt on ${base}: got '$aotOut' != ref '$refOut'"
        }
        $jitOut = (& $ZeusExe $opt -run $f.FullName) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $jitOut -ne $refOut) {
            throw "FAIL JIT $opt on ${base}: got '$jitOut' != ref '$refOut'"
        }
    }

    $interpExtra = @()
    $interpRefOut = $refOut
    if ($base -eq "62_x86_64_cpuid_and_o0_fast") {
        $interpExtra = @("-DZEUS_SKIP_CPUID")
    } elseif ($base -eq "68_campaign20_eco7_opt") {
        $interpExtra = @("-U__ARM_NEON")
        $refNoNeonExe = Join-Path $OutDir "diff/${base}_clang_noneon.exe"
        & $CcBin -std=c11 -w -ffp-contract=off -O1 -U__ARM_NEON "-Wl,--stack,8388608" $f.FullName -o $refNoNeonExe
        if ($LASTEXITCODE -ne 0) { throw "clang -U__ARM_NEON failed on $base" }
        $interpRefOut = (& $refNoNeonExe) -join "`n"
    }
    $interpOut = (& $ZeusExe -O2 --verify-ir @interpExtra -run-interp $f.FullName) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $interpOut -ne $interpRefOut) {
        throw "FAIL interp -O2 on ${base}: got '$interpOut' != ref '$interpRefOut'"
    }
    $passed++
}
Write-Host "[test-win] OK: $passed/$passed corpus tests passed (-O0/-O1/-O2 AOT + JIT + interp == clang)"

Write-Host "[test-win] 3/6 Running Safe C pass, trap, fail, and holes suite..."
$scInterpSkip = @("11_runtime_findings", "14_os_contracts_042_045", "15_zero_silent_trap_046_047", "17_mvmm_runtime_048_053", "18_campaign11_quickwins")
$scPass = 0
foreach ($f in (Get-ChildItem (Join-Path $Root "tests/safec/pass/*.c") | Sort-Object Name)) {
    $base = $f.BaseName
    $refExe = Join-Path $OutDir "safec/${base}_clang.exe"
    & $CcBin -std=c11 -O2 -idirafter (Join-Path $Root "include/zeus_builtin") -include (Join-Path $Root "include/zeus_builtin/safec.h") $f.FullName -lm -lpthread -o $refExe 2>$null
    if ($LASTEXITCODE -ne 0) { throw "Safe C clang ref failed on $base" }
    $refOut = (& $refExe) -join "`n"

    foreach ($opt in @("-O0", "-O1", "-O2")) {
        $tag = $opt.Substring(1)
        $mObj = Join-Path $OutDir "safec/${base}_${tag}.obj"
        $mExe = Join-Path $OutDir "safec/${base}_${tag}.exe"
        & $ZeusExe -fsafe-c $opt --verify-ir -c $f.FullName -o $mObj
        if ($LASTEXITCODE -ne 0) { throw "Safe C pass compile ($opt) failed on $base" }
        & $CcBin $mObj -lm -lpthread -o $mExe
        if ($LASTEXITCODE -ne 0) { throw "Safe C pass link ($opt) failed on $base" }
        $aotOut = (& $mExe) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $aotOut -ne $refOut) {
            throw "Safe C pass AOT mismatch ($opt) on $base"
        }
    }
    $jitOut = (& $ZeusExe -fsafe-c -O1 -run $f.FullName) -join "`n"
    if ($LASTEXITCODE -ne 0 -or $jitOut -ne $refOut) { throw "Safe C pass JIT mismatch on $base" }
    if ($scInterpSkip -notcontains $base) {
        $interpOut = (& $ZeusExe -fsafe-c -O2 --verify-ir -run-interp $f.FullName) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $interpOut -ne $refOut) { throw "Safe C pass interp mismatch on $base" }
    }
    $scPass++
}

# Safe C runtime traps: ok_s1_runtime passes, trap_*.c trap in both native COFF and interp
$okObj = Join-Path $OutDir "safec/ok_s1.obj"
$okExe = Join-Path $OutDir "safec/ok_s1.exe"
& $ZeusExe -fsafe-c -O2 -c (Join-Path $Root "tests/safec/trap/ok_s1_runtime.c") -o $okObj
if ($LASTEXITCODE -ne 0) { throw "ok_s1_runtime compile failed" }
& $CcBin $okObj -o $okExe
if ($LASTEXITCODE -ne 0) { throw "ok_s1_runtime link failed" }
& $okExe
if ($LASTEXITCODE -ne 0) { throw "ok_s1_runtime failed on Windows" }

$scTrap = 0
foreach ($f in (Get-ChildItem (Join-Path $Root "tests/safec/trap/trap_*.c") | Sort-Object Name)) {
    $tObj = Join-Path $OutDir "safec/$($f.BaseName).obj"
    $tExe = Join-Path $OutDir "safec/$($f.BaseName).exe"
    & $ZeusExe -fsafe-c -O2 --verify-ir -c $f.FullName -o $tObj
    if ($LASTEXITCODE -ne 0) { throw "Safe C trap compile failed on $($f.BaseName)" }
    & $CcBin $tObj -o $tExe
    if ($LASTEXITCODE -ne 0) { throw "Safe C trap link failed on $($f.BaseName)" }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $tExe 2>&1 | Out-Null
    $nativeRc = $LASTEXITCODE
    & $ZeusExe -fsafe-c -O2 --verify-ir -run-interp $f.FullName 2>&1 | Out-Null
    $interpRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($nativeRc -eq 0) { throw "Safe C native trap $($f.BaseName) unexpectedly exited 0" }
    if ($interpRc -eq 0) { throw "Safe C interp trap $($f.BaseName) unexpectedly exited 0" }
    $scTrap++
}

# Safe C fail/ + holes/ negative parity with EXPECT: [SCxxxx] verification
$scNegSkip = @("107_fdopendir_leak", "114_legacy_field_unchecked_deref")
$scNeg = 0
foreach ($dir in @("fail", "holes")) {
    foreach ($f in (Get-ChildItem (Join-Path $Root "tests/safec/$dir/*.c") | Sort-Object Name)) {
        if ($scNegSkip -contains $f.BaseName) { continue }
        $firstLine = Get-Content $f.FullName -TotalCount 1
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $errOut = (& $ZeusExe -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only $f.FullName 2>&1) -join "`n"
        $frc = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($frc -eq 0) { throw "Safe C false accept on $dir/$($f.Name)" }
        if ($firstLine -match 'EXPECT:\s*(\[SC\d+\])') {
            $want = $Matches[1]
            if (-not $errOut.Contains($want)) {
                throw "Safe C $dir/$($f.Name) expected $want, got: $errOut"
            }
        }
        $scNeg++
    }
}
Write-Host "[test-win] OK: Safe C suite passed ($scPass pass, $scTrap native+interp traps, $scNeg fail+holes rejects)"

Write-Host "[test-win] 4/6 Running native Windows W^X JIT unit tests (test_jit_m1 + test_jit_m2)..."
foreach ($jt in @("test_jit_m1.c", "test_jit_m2.c")) {
    $jExe = Join-Path $OutDir "jit/$($jt.Replace('.c', '.exe'))"
    & $CcBin -std=c11 -O1 "-I$Root/include" "-I$Root/src" (Join-Path $Root "tests/jit/$jt") $LibZeus -o $jExe
    if ($LASTEXITCODE -ne 0) { throw "Failed building $jt" }
    & $jExe
    if ($LASTEXITCODE -ne 0) { throw "$jt failed" }
}
Write-Host "[test-win] OK: native Windows W^X JIT unit tests passed"

Write-Host "[test-win] 5/6 Running native Windows interpreter unit suite (test_interp.c)..."
$interpExe = Join-Path $OutDir "interp/test_interp.exe"
& $CcBin -std=c11 -O1 -Wall -Wextra -Werror "-I$Root/include" (Join-Path $Root "tests/unit/test_interp.c") $LibZeus -lm -lpthread -o $interpExe
if ($LASTEXITCODE -ne 0) { throw "Failed building test_interp.exe" }
& $interpExe
if ($LASTEXITCODE -ne 0) { throw "test_interp.exe failed" }
Write-Host "[test-win] OK: native Windows interpreter unit suite passed"

Write-Host "[test-win] 6/6 Running bidirectional clang <-> zeus Win64 ABI interop..."
$abiClangObj = Join-Path $OutDir "abi_clang.o"
& $CcBin -std=c11 -Wall -Wextra -Werror -c "-I$Root/tests/abi" (Join-Path $Root "tests/abi/abi_clang.c") -o $abiClangObj
if ($LASTEXITCODE -ne 0) { throw "ABI clang compile failed" }
foreach ($opt in @("-O0", "-O1", "-O2")) {
    $tag = $opt.Substring(1)
    $abiZeusObj = Join-Path $OutDir "abi_zeus_${tag}.obj"
    $abiExe = Join-Path $OutDir "abi_${tag}.exe"
    & $ZeusExe $opt --verify-ir -c "-I$Root/tests/abi" (Join-Path $Root "tests/abi/abi_zeus.c") -o $abiZeusObj
    if ($LASTEXITCODE -ne 0) { throw "ABI zeus compile failed ($opt)" }
    & $CcBin $abiClangObj $abiZeusObj -o $abiExe
    if ($LASTEXITCODE -ne 0) { throw "ABI link failed ($opt)" }
    & $abiExe
    if ($LASTEXITCODE -ne 0) { throw "ABI exec failed ($opt)" }
}
Write-Host "[test-win] ALL WINDOWS TESTS PASSED!"
