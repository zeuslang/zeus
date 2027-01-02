<#
.SYNOPSIS
    Canonical 3-Stage Self-Hosting Fixpoint + Diverse Double-Compiling (DDC)
    Release Builder & Packager for Windows (x86_64 and ARM64).
.DESCRIPTION
    Never ships Stage 0 (host Clang) binaries: every released zeus.exe and
    static library (libzeus.a, libzeus_interp.a, libzeus_vm.a) is compiled by
    Zeus itself (Stage 2) after proving byte-for-byte identity across Stage 1A,
    Stage 2, and Stage 1B (DDC) in separate clean directories.
.EXAMPLE
    pwsh -File scripts/release_bootstrap_windows.ps1 -Version 0.1.0 -TargetName windows-x86_64
    pwsh -File scripts/release_bootstrap_windows.ps1 -Version 0.1.0 -TargetName windows-arm64 -SkipPackage
#>
param(
    [string]$Version = "",
    [string]$TargetName = "",
    [string]$CC = "",
    [string]$Ar = "",
    [string]$SysrootDir = "",
    [switch]$RequireSysroot,
    [string]$DistDir = "",
    [switch]$SkipPackage
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SourcesPath = Join-Path $Root "scripts/sources.sh"
if (-not (Test-Path $SourcesPath)) {
    throw "Missing canonical source manifest: $SourcesPath"
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $zeusH = Get-Content (Join-Path $Root "include/zeus.h") -Raw
    if ($zeusH -match '#define\s+ZEUS_VERSION_STRING\s+"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "Could not parse ZEUS_VERSION_STRING from include/zeus.h"
    }
}
$Version = $Version.TrimStart('v')

if ([string]::IsNullOrWhiteSpace($TargetName)) {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($arch -match "ARM64") {
        $TargetName = "windows-arm64"
    } else {
        $TargetName = "windows-x86_64"
    }
}

if ([string]::IsNullOrWhiteSpace($DistDir)) {
    $DistDir = Join-Path $Root "dist"
}

if ([string]::IsNullOrWhiteSpace($SysrootDir)) {
    $cand1 = Join-Path (Split-Path -Parent $Root) "zeus_sysroot"
    $cand2 = Join-Path (Split-Path -Parent $Root) "zeus-sysroot"
    $cand3 = Join-Path $Root "zeus_sysroot"
    if (Test-Path (Join-Path $cand1 "rt/zeus_rt.c")) {
        $SysrootDir = $cand1
    } elseif (Test-Path (Join-Path $cand2 "rt/zeus_rt.c")) {
        $SysrootDir = $cand2
    } elseif (Test-Path (Join-Path $cand3 "rt/zeus_rt.c")) {
        $SysrootDir = $cand3
    }
}
if ($RequireSysroot -and ([string]::IsNullOrWhiteSpace($SysrootDir) -or -not (Test-Path (Join-Path $SysrootDir "rt/zeus_rt.c")))) {
    throw "RequireSysroot set but valid zeus_sysroot not found (SysrootDir='$SysrootDir')"
}

function Resolve-Tool([string]$Explicit, [string[]]$Candidates) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) { return $Explicit }
    foreach ($c in $Candidates) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { return $cmd.Source }
        $mingw = Join-Path "C:\llvm-mingw\bin" $c
        if (Test-Path $mingw) { return $mingw }
    }
    throw "Unable to locate tool (tried: $($Candidates -join ', ')). Install llvm-mingw to C:\llvm-mingw or pass -CC / -Ar."
}

$CcBin = Resolve-Tool $CC @("clang.exe", "cc.exe", "gcc.exe")
$ArBin = Resolve-Tool $Ar @("llvm-ar.exe", "ar.exe")

function Parse-SourceArray([string]$FilePath, [string]$ArrayName) {
    $items = [System.Collections.Generic.List[string]]::new()
    $inArr = $false
    $startPat = "^" + [regex]::Escape($ArrayName) + "=\("
    foreach ($line in Get-Content -Path $FilePath) {
        if (-not $inArr) {
            if ($line -match $startPat) { $inArr = $true }
            continue
        }
        if ($line -match "^\s*\)") { break }
        $trimmed = ($line -replace "#.*$", "").Trim()
        if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
            $items.Add($trimmed)
        }
    }
    if ($items.Count -eq 0) {
        throw "Failed to parse non-empty array '$ArrayName' from $FilePath"
    }
    return $items
}

$LibSrcs       = Parse-SourceArray $SourcesPath "LIB_SRCS"
$InterpLibSrcs = Parse-SourceArray $SourcesPath "INTERP_LIB_SRCS"
$VmLibSrcs     = Parse-SourceArray $SourcesPath "VM_LIB_SRCS"
$CliSrcs       = Parse-SourceArray $SourcesPath "CLI_SRCS"
$AllSrcs       = [System.Collections.Generic.List[string]]::new()
foreach ($s in $LibSrcs) { $AllSrcs.Add($s) }
foreach ($s in $CliSrcs) { $AllSrcs.Add($s) }
$NSrcs = $AllSrcs.Count

$WorkRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("zeus_relboot_" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
$BootA = Join-Path $WorkRoot "boot_a"
$BootB = Join-Path $WorkRoot "boot_b"
$BootC = Join-Path $WorkRoot "boot_c"
$BootD = Join-Path $WorkRoot "boot_d"

function Stage-Tree([string]$Dst) {
    $tree = Join-Path $Dst "tree"
    New-Item -ItemType Directory -Force -Path $tree | Out-Null
    Copy-Item -Recurse -Force (Join-Path $Root "include") (Join-Path $tree "include")
    Copy-Item -Recurse -Force (Join-Path $Root "src") (Join-Path $tree "src")
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLowerInvariant()
}

$DefineBuiltin = if ($PSVersionTable.PSVersion.Major -ge 7) {
    "-DZEUS_BUILTIN_INCLUDE_DIR=`"/zeus_builtin`""
} else {
    "-DZEUS_BUILTIN_INCLUDE_DIR=\`"/zeus_builtin\`""
}

function Build-Stage0([string]$OptFlag, [string]$TreeDir, [string]$ObjDir, [string]$OutExe) {
    New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null
    $flags = @(
        "-std=c11", $OptFlag, "-DNDEBUG",
        "-Wall", "-Wextra", "-Werror", "-Wpedantic",
        "-Wshadow", "-Wconversion", "-Wsign-conversion",
        "-Wstrict-prototypes", "-Wmissing-prototypes", "-Wundef",
        "-Wformat=2", "-Wcast-qual", "-Wnull-dereference",
        "-fno-common", "-fstrict-aliasing",
        "-Iinclude", "-Isrc",
        $DefineBuiltin
    )
    $objs = [System.Collections.Generic.List[string]]::new()
    Push-Location $TreeDir
    try {
        foreach ($s in $AllSrcs) {
            $o = Join-Path $ObjDir (($s -replace '/', '_') + ".o")
            & $CcBin @flags -c $s -o $o
            if ($LASTEXITCODE -ne 0) { throw "Stage 0 ($OptFlag) failed compiling $s" }
            $objs.Add($o)
        }
        & $CcBin $OptFlag @($objs.ToArray()) "-Wl,--stack,8388608" -o $OutExe
        if ($LASTEXITCODE -ne 0) { throw "Stage 0 ($OptFlag) failed linking $OutExe (exit=$LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

function Build-WithZeus([string]$Compiler, [string]$TreeDir, [string]$ObjDir, [string]$OutExe) {
    New-Item -ItemType Directory -Force -Path $ObjDir | Out-Null
    $flags = @(
        "-O2", "-DNDEBUG",
        "-Wall", "-Wextra", "-Wconversion", "-Werror",
        "-Iinclude", "-Isrc",
        $DefineBuiltin
    )
    $objs = [System.Collections.Generic.List[string]]::new()
    Push-Location $TreeDir
    try {
        foreach ($s in $AllSrcs) {
            $o = Join-Path $ObjDir (($s -replace '/', '_') + ".obj")
            & $Compiler @flags -c $s -o $o
            if ($LASTEXITCODE -ne 0) { throw "Zeus ($Compiler) failed compiling $s (exit=$LASTEXITCODE)" }
            $objs.Add($o)
        }
        & $Compiler @($objs.ToArray()) -o $OutExe
        if ($LASTEXITCODE -ne 0) { throw "Zeus ($Compiler) failed linking $OutExe (exit=$LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

function Build-Archive([string]$ArchivePath, [string[]]$ObjFiles) {
    if (Test-Path $ArchivePath) { Remove-Item -Force $ArchivePath }
    & $ArBin rcs $ArchivePath @ObjFiles
    if ($LASTEXITCODE -ne 0) { throw "Archive creation failed ($LASTEXITCODE): $ArchivePath" }
}

try {
    New-Item -ItemType Directory -Force -Path $BootA, $BootB, $BootC, $BootD | Out-Null
    Stage-Tree $BootA
    Stage-Tree $BootB
    Stage-Tree $BootC
    Stage-Tree $BootD

    Write-Host "=================================================================="
    Write-Host "[release-bootstrap-win] Target: $TargetName (v$Version)"
    Write-Host "[release-bootstrap-win] Stage 0A seed : $CcBin -O2"
    Write-Host "[release-bootstrap-win] Stage 0B seed : $CcBin -O0 (DDC)"
    Write-Host "=================================================================="

    Write-Host "[release-bootstrap-win] 1/6 Stage 0A: building host seed with $CcBin -O2..."
    $Stage0A = Join-Path $BootA "zeus_0a.exe"
    Build-Stage0 "-O2" (Join-Path $BootA "tree") (Join-Path $BootA "obj_0a") $Stage0A

    Write-Host "[release-bootstrap-win] 2/6 Stage 0B (DDC): building diverse host seed with $CcBin -O0..."
    $Stage0B = Join-Path $BootA "zeus_0b.exe"
    Build-Stage0 "-O0" (Join-Path $BootA "tree") (Join-Path $BootA "obj_0b") $Stage0B

    Write-Host "[release-bootstrap-win] 3/6 Stage 1A: building $NSrcs sources with Stage 0A (built-in pe_link)..."
    $Stage1A = Join-Path $BootB "zeus.exe"
    Build-WithZeus $Stage0A (Join-Path $BootB "tree") (Join-Path $BootB "obj") $Stage1A

    Write-Host "[release-bootstrap-win] 4/6 Stage 1B (DDC): building $NSrcs sources with Stage 0B..."
    $Stage1B = Join-Path $BootD "zeus.exe"
    Build-WithZeus $Stage0B (Join-Path $BootD "tree") (Join-Path $BootD "obj") $Stage1B

    Write-Host "[release-bootstrap-win] 5/6 Stage 2 (Self-Host Fixpoint): building $NSrcs sources with Stage 1A..."
    $Stage2 = Join-Path $BootC "zeus.exe"
    Build-WithZeus $Stage1A (Join-Path $BootC "tree") (Join-Path $BootC "obj") $Stage2

    $ShaS1A = Get-Sha256 $Stage1A
    $ShaS2  = Get-Sha256 $Stage2
    $ShaS1B = Get-Sha256 $Stage1B

    Write-Host "[release-bootstrap-win] Stage 1A     SHA-256: $ShaS1A"
    Write-Host "[release-bootstrap-win] Stage 2      SHA-256: $ShaS2"
    Write-Host "[release-bootstrap-win] Stage 1B-DDC SHA-256: $ShaS1B"

    $diffs = 0
    foreach ($s in $AllSrcs) {
        $name = ($s -replace '/', '_') + ".obj"
        $h1a = Get-Sha256 (Join-Path $BootB "obj/$name")
        $h2  = Get-Sha256 (Join-Path $BootC "obj/$name")
        $h1b = Get-Sha256 (Join-Path $BootD "obj/$name")
        if ($h1a -ne $h2) {
            Write-Error "[release-bootstrap-win] FAIL: Stage 1A != Stage 2 .obj mismatch on $s"
            $diffs++
        }
        if ($h1a -ne $h1b) {
            Write-Error "[release-bootstrap-win] FAIL: Stage 1A != Stage 1B-DDC .obj mismatch on $s"
            $diffs++
        }
    }
    if ($ShaS1A -ne $ShaS2) {
        Write-Error "[release-bootstrap-win] FAIL: Stage 1A != Stage 2 PE32+ SHA-256 mismatch!"
        $diffs++
    }
    if ($ShaS1A -ne $ShaS1B) {
        Write-Error "[release-bootstrap-win] FAIL: Stage 1A != Stage 1B-DDC PE32+ SHA-256 mismatch!"
        $diffs++
    }

    # Verify zero temporary build path leakage in Stage 2 binary
    $rawText = [System.Text.Encoding]::ASCII.GetString([System.IO.File]::ReadAllBytes($Stage2))
    $workLeaf = Split-Path -Leaf $WorkRoot
    if ($rawText.Contains($workLeaf)) {
        Write-Error "[release-bootstrap-win] FAIL: temporary build directory '$workLeaf' leaked into Stage 2 binary!"
        $diffs++
    }

    if ($diffs -ne 0) {
        throw "Windows 3-stage bootstrap + DDC failed with $diffs discrepancies!"
    }
    Write-Host "[release-bootstrap-win] OK: Double-build 3-stage fixpoint + DDC PASSED ($NSrcs/$NSrcs .obj + PE32+ .exe bit-exact)!"

    Write-Host "[release-bootstrap-win] 6/6 Building self-hosted static libraries & verifying Stage 2..."
    $LibBuildDir = Join-Path $WorkRoot "libs"
    New-Item -ItemType Directory -Force -Path $LibBuildDir | Out-Null

    # libzeus.a
    $libObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $LibSrcs) {
        $libObjs.Add((Join-Path $BootC ("obj/" + ($s -replace '/', '_') + ".obj")))
    }
    $LibZeus = Join-Path $LibBuildDir "libzeus.a"
    Build-Archive $LibZeus $libObjs.ToArray()

    # libzeus_interp.a
    $zflags = @("-O2", "-DNDEBUG", "-Wall", "-Wextra", "-Wconversion", "-Werror", "-Iinclude", "-Isrc", $DefineBuiltin)
    Push-Location (Join-Path $BootC "tree")
    try {
        $interpExtras = @(
            @("src/api/zeus.c", "api_interp.obj"),
            @("src/repl/repl_engine.c", "repl_engine_interp.obj"),
            @("src/repl/repl_magic.c", "repl_magic_interp.obj")
        )
        foreach ($pair in $interpExtras) {
            $outObj = Join-Path $LibBuildDir $pair[1]
            & $Stage2 @zflags -DZEUS_INTERP_ONLY -c $pair[0] -o $outObj
            if ($LASTEXITCODE -ne 0) { throw "Stage 2 failed compiling $($pair[0]) (-DZEUS_INTERP_ONLY)" }
        }

        $vmFlags = @("-Os", "-DNDEBUG", "-Wall", "-Wextra", "-Wconversion", "-Werror", "-Iinclude", "-Isrc", $DefineBuiltin)
        $vmStandaloneObj = Join-Path $LibBuildDir "vm_standalone.obj"
        & $Stage2 @vmFlags -DZEUS_VM_ONLY -c "src/interp/interp_vm_standalone.c" -o $vmStandaloneObj
        if ($LASTEXITCODE -ne 0) { throw "Stage 2 failed compiling interp_vm_standalone.c" }

        foreach ($s in $VmLibSrcs) {
            if ($s -ne "src/interp/interp_vm.c") {
                $vo = Join-Path $LibBuildDir ("vm_" + ($s -replace '/', '_') + ".obj")
                & $Stage2 @vmFlags -c $s -o $vo
                if ($LASTEXITCODE -ne 0) { throw "Stage 2 failed compiling $s (-Os)" }
            }
        }
    } finally {
        Pop-Location
    }

    $interpObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $InterpLibSrcs) {
        $interpObjs.Add((Join-Path $BootC ("obj/" + ($s -replace '/', '_') + ".obj")))
    }
    $interpObjs.Add((Join-Path $LibBuildDir "api_interp.obj"))
    $interpObjs.Add((Join-Path $LibBuildDir "repl_engine_interp.obj"))
    $interpObjs.Add((Join-Path $LibBuildDir "repl_magic_interp.obj"))
    $LibZeusInterp = Join-Path $LibBuildDir "libzeus_interp.a"
    Build-Archive $LibZeusInterp $interpObjs.ToArray()

    $vmObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $VmLibSrcs) {
        if ($s -ne "src/interp/interp_vm.c") {
            $vmObjs.Add((Join-Path $LibBuildDir ("vm_" + ($s -replace '/', '_') + ".obj")))
        } else {
            $vmObjs.Add((Join-Path $BootC ("obj/" + ($s -replace '/', '_') + ".obj")))
        }
    }
    $vmObjs.Add((Join-Path $LibBuildDir "vm_standalone.obj"))
    $LibZeusVm = Join-Path $LibBuildDir "libzeus_vm.a"
    Build-Archive $LibZeusVm $vmObjs.ToArray()

    # Smoke-test Stage 2 binary (version, JIT, AOT PE32+, interp, Safe C)
    $VerLine = (& $Stage2 --version) -join " "
    if ($LASTEXITCODE -ne 0) { throw "Stage 2 --version failed" }
    Write-Host "[release-bootstrap-win] Stage 2 --version: $VerLine"

    $SmokeDir = Join-Path $WorkRoot "smoke"
    New-Item -ItemType Directory -Force -Path $SmokeDir | Out-Null

    foreach ($tc in @("01_arith_64.c", "07_sha256.c", "09_lz77_rbtree.c")) {
        $tcPath = Join-Path $Root "tests/corpus/$tc"
        $refOut = (& $Stage0A -O2 -run $tcPath) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "Stage 0A JIT failed on $tc" }

        $jitOut = (& $Stage2 -O2 -run $tcPath) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $jitOut -ne $refOut) { throw "Stage 2 JIT mismatch on $tc" }

        $interpOut = (& $Stage2 -O2 -run-interp $tcPath) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $interpOut -ne $refOut) { throw "Stage 2 interp mismatch on $tc" }

        $aotExe = Join-Path $SmokeDir ($tc.Replace(".c", "_aot.exe"))
        & $Stage2 -O2 $tcPath -o $aotExe
        if ($LASTEXITCODE -ne 0) { throw "Stage 2 AOT compile+link failed on $tc" }
        $aotOut = (& $aotExe) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $aotOut -ne $refOut) { throw "Stage 2 AOT output mismatch on $tc" }
    }

    # Safe C positive & negative check
    $scOkC = Join-Path $SmokeDir "sc_ok.c"
    @'
#include <safec.h>
#include <stdio.h>
int sum(const int *__counted_by(n) a, size_t n) __bounds_proven {
    int s = 0;
    for (size_t i = 0; i < n; i++) s += a[i];
    return s;
}
int main(void) {
    int arr[4] = {10, 20, 30, 40};
    printf("sc=%d\n", sum(arr, 4));
    return 0;
}
'@ | Set-Content -Path $scOkC -Encoding ASCII
    $scOkExe = Join-Path $SmokeDir "sc_ok.exe"
    & $Stage2 -O2 -fsafe-c -fsafe-c-bounds=proven $scOkC -o $scOkExe
    if ($LASTEXITCODE -ne 0) { throw "Stage 2 Safe C compile failed" }
    $scOut = (& $scOkExe) -join "`n"
    if ($scOut -ne "sc=100") { throw "Stage 2 Safe C smoke mismatch: $scOut" }

    $scBadC = Join-Path $SmokeDir "sc_bad.c"
    @'
#include <safec.h>
int f(int *_Nullable p) { return *p; }
'@ | Set-Content -Path $scBadC -Encoding ASCII
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    & $Stage2 -fsafe-c -fsyntax-only $scBadC 2>&1 | Out-Null
    $badRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($badRc -eq 0) { throw "Stage 2 Safe C failed to reject nullable dereference!" }

    # Verify host clang links & runs examples against Stage 2 self-hosted static libraries
    $embedJit = Join-Path $SmokeDir "embed_jit.exe"
    & $CcBin -std=c11 -O2 "-I$Root/include" (Join-Path $Root "examples/embed_jit.c") $LibZeus -o $embedJit
    if ($LASTEXITCODE -ne 0) { throw "Failed linking embed_jit against Stage 2 libzeus.a" }
    & $embedJit | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "embed_jit execution failed" }

    $embedInterp = Join-Path $SmokeDir "embed_interp.exe"
    & $CcBin -std=c11 -O2 "-I$Root/include" (Join-Path $Root "examples/embed_interp.c") $LibZeusInterp -o $embedInterp
    if ($LASTEXITCODE -ne 0) { throw "Failed linking embed_interp against Stage 2 libzeus_interp.a" }
    & $embedInterp | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "embed_interp execution failed" }

    Write-Host "[release-bootstrap-win] OK: Stage 2 self-hosted binary & static libraries passed all smoke checks!"

    if ($SkipPackage) {
        return
    }

    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
    $DistDir = (Resolve-Path $DistDir).Path
    $PkgName = "zeus-$Version-$TargetName"
    $StagePkg = Join-Path $WorkRoot $PkgName
    New-Item -ItemType Directory -Force -Path (Join-Path $StagePkg "bin"), (Join-Path $StagePkg "lib"), (Join-Path $StagePkg "include/zeus_builtin"), (Join-Path $StagePkg "share/man/man1") | Out-Null

    Copy-Item $Stage2 (Join-Path $StagePkg "bin/zeus.exe")
    Copy-Item $LibZeus (Join-Path $StagePkg "lib/libzeus.a")
    Copy-Item $LibZeusInterp (Join-Path $StagePkg "lib/libzeus_interp.a")
    Copy-Item $LibZeusVm (Join-Path $StagePkg "lib/libzeus_vm.a")
    Copy-Item (Join-Path $Root "include/zeus.h") (Join-Path $StagePkg "include/zeus.h")
    Copy-Item (Join-Path $Root "include/zeus_repl.h") (Join-Path $StagePkg "include/zeus_repl.h")
    Copy-Item (Join-Path $Root "include/zeus_builtin/*.h") (Join-Path $StagePkg "include/zeus_builtin/")
    Copy-Item -Recurse -Force (Join-Path $Root "include/zeus_wasi") (Join-Path $StagePkg "include/zeus_wasi")
    Get-ChildItem -Path (Join-Path $StagePkg "include") -Filter ".DS_Store" -Recurse -Force -ErrorAction SilentlyContinue | Remove-Item -Force
    Copy-Item (Join-Path $Root "docs/zeus.1") (Join-Path $StagePkg "share/man/man1/zeus.1")
    Copy-Item (Join-Path $Root "LICENSE") (Join-Path $StagePkg "LICENSE")
    Copy-Item (Join-Path $Root "README.md") (Join-Path $StagePkg "README.md")

    $SysrootProv = "not bundled"
    if (-not [string]::IsNullOrWhiteSpace($SysrootDir) -and (Test-Path (Join-Path $SysrootDir "rt/zeus_rt.c"))) {
        $SysrootDst = Join-Path $StagePkg "lib/zeus/sysroot"
        New-Item -ItemType Directory -Force -Path $SysrootDst | Out-Null
        foreach ($sub in @("darwin", "glibc", "mingw", "musl", "rt")) {
            $srcSub = Join-Path $SysrootDir $sub
            if (Test-Path $srcSub) {
                Copy-Item -Recurse -Force $srcSub (Join-Path $SysrootDst $sub)
            }
        }
        foreach ($meta in @("LICENSE", "THIRD_PARTY_NOTICES.md", "README.md")) {
            $srcMeta = Join-Path $SysrootDir $meta
            if (Test-Path $srcMeta) {
                Copy-Item -Force $srcMeta (Join-Path $SysrootDst $meta)
            }
        }
        Get-ChildItem -Path $SysrootDst -Filter ".DS_Store" -Recurse -Force -ErrorAction SilentlyContinue | Remove-Item -Force

        $srRev = "local"
        $gitCmd = Get-Command git -ErrorAction SilentlyContinue
        if ($null -ne $gitCmd) {
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $revOut = (& git -C $SysrootDir rev-parse --short HEAD 2>$null)
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($revOut)) {
                $srRev = $revOut.Trim()
            }
            $ErrorActionPreference = $prevEap
        }
        $SysrootProv = "lib/zeus/sysroot ($srRev)"

        # Verify the staged zeus.exe auto-discovers lib/zeus/sysroot with ZEUS_SYSROOT unset
        $srHelloC = Join-Path $SmokeDir "sr_hello.c"
        @'
#include <stdio.h>
int main(void) { puts("sysroot_ok"); return 0; }
'@ | Set-Content -Path $srHelloC -Encoding ASCII
        $srHelloOut = Join-Path $SmokeDir "sr_hello_arm64"
        $oldSr = $env:ZEUS_SYSROOT
        $oldCache = $env:ZEUS_CACHE_DIR
        try {
            Remove-Item Env:ZEUS_SYSROOT -ErrorAction SilentlyContinue
            $env:ZEUS_CACHE_DIR = (Join-Path $SmokeDir "sr_cache")
            Push-Location $SmokeDir
            try {
                & (Join-Path $StagePkg "bin/zeus.exe") --target=arm64-linux-musl --sysroot=auto -O2 $srHelloC -o $srHelloOut
                if ($LASTEXITCODE -ne 0 -or -not (Test-Path $srHelloOut)) {
                    throw "Staged zeus.exe failed --sysroot=auto smoke check against bundled lib/zeus/sysroot"
                }
            } finally {
                Pop-Location
            }
        } finally {
            if ($null -ne $oldSr) { $env:ZEUS_SYSROOT = $oldSr }
            if ($null -ne $oldCache) { $env:ZEUS_CACHE_DIR = $oldCache } else { Remove-Item Env:ZEUS_CACHE_DIR -ErrorAction SilentlyContinue }
        }
        Write-Host "[release-bootstrap-win] OK: bundled lib/zeus/sysroot ($srRev) verified via --sysroot=auto"
    }

    # Verify packaged include/zeus_wasi compiles a standalone WASI .wasm module
    $wasiSmokeC = Join-Path $SmokeDir "wasi_smoke.c"
    @'
#include <stdio.h>
int main(void) { puts("wasi_ok"); return 0; }
'@ | Set-Content -Path $wasiSmokeC -Encoding ASCII
    $wasiOut = Join-Path $SmokeDir "wasi_smoke.wasm"
    & (Join-Path $StagePkg "bin/zeus.exe") --target=wasm32 -O2 "-I$(Join-Path $StagePkg 'include/zeus_wasi')" (Join-Path $StagePkg "include/zeus_wasi/wasi_libc.c") $wasiSmokeC -o $wasiOut
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $wasiOut)) {
        throw "Staged zeus.exe failed WASI smoke check against bundled include/zeus_wasi"
    }
    Write-Host "[release-bootstrap-win] OK: bundled include/zeus_wasi verified via --target=wasm32"

    $ProvText = @"
Zeus Self-Hosted Release Build Provenance
=========================================
Version:             $Version
Target:              $TargetName
Zeus --version:      $VerLine
Bootstrap method:    3-stage cross-directory fixpoint + Diverse Double-Compiling (DDC)
Stage 0A seed:       $CcBin -O2
Stage 0B seed (DDC): $CcBin -O0
Sources verified:    $NSrcs/$NSrcs object files + final PE32+ executable bit-exact
Stage 1A SHA-256:    $ShaS1A
Stage 2  SHA-256:    $ShaS2
Stage 1B SHA-256:    $ShaS1B
Shipped binary:      Stage 2 (compiled & linked natively by Zeus itself)
Shipped libraries:   libzeus.a, libzeus_interp.a, libzeus_vm.a (compiled by Stage 2 Zeus)
Bundled sysroot:     $SysrootProv
"@
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    $ProvTextLf = ($ProvText -replace "`r`n", "`n").TrimEnd("`n") + "`n"
    [System.IO.File]::WriteAllText((Join-Path $StagePkg "BUILD_PROVENANCE.txt"), $ProvTextLf, $utf8NoBom)

    $ArchivePath = Join-Path $DistDir "$PkgName.zip"
    if (Test-Path $ArchivePath) { Remove-Item -Force $ArchivePath }
    Compress-Archive -Path $StagePkg -DestinationPath $ArchivePath -CompressionLevel Optimal
    $ArchiveSha = Get-Sha256 $ArchivePath
    [System.IO.File]::WriteAllText("$ArchivePath.sha256", "$ArchiveSha  $PkgName.zip`n", $utf8NoBom)
    Copy-Item (Join-Path $StagePkg "BUILD_PROVENANCE.txt") (Join-Path $DistDir "$PkgName.provenance.txt")

    Write-Host "[release-bootstrap-win] Packaged: $ArchivePath"
    Write-Host "[release-bootstrap-win] Archive SHA-256: $ArchiveSha"
} finally {
    if (Test-Path $WorkRoot) {
        Remove-Item -Recurse -Force $WorkRoot -ErrorAction SilentlyContinue
    }
}
