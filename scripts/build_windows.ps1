<#
.SYNOPSIS
    Canonical Windows build script for ZEUS, backed directly by scripts/sources.sh.
.DESCRIPTION
    Builds libzeus_interp.a, libzeus_vm.a, libzeus.a, and/or zeus.exe on Windows
    (ARM64 or x86_64) using llvm-mingw (clang.exe + llvm-ar.exe) or a specified CC.
    Consumes scripts/sources.sh as the single canonical source-of-truth manifest
    so sister repositories never hardcode ZEUS source lists on Windows.
.EXAMPLE
    pwsh -File scripts/build_windows.ps1 -Target all -Mode release
    pwsh -File scripts/build_windows.ps1 -Target libzeus_interp -Mode release -OutDir build\release
    pwsh -File scripts/build_windows.ps1 -Target libzeus_vm -Mode debug
#>
param(
    [ValidateSet("libzeus_interp", "libzeus_vm", "libzeus", "all")]
    [string]$Target = "all",

    [ValidateSet("debug", "release")]
    [string]$Mode = "release",

    [string]$OutDir = "",

    [string]$CC = "",

    [string]$Ar = "",

    [int]$Jobs = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SourcesPath = Join-Path $Root "scripts/sources.sh"
if (-not (Test-Path $SourcesPath)) {
    throw "Missing canonical source manifest: $SourcesPath"
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $Root (Join-Path "build" $Mode)
}
$ObjRoot = Join-Path $OutDir "obj"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $ObjRoot | Out-Null

# Locate toolchain (prefer explicit args, then PATH, then C:\llvm-mingw\bin)
function Resolve-Tool([string]$Explicit, [string[]]$Candidates) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit)) { return $Explicit }
    foreach ($c in $Candidates) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { return $cmd.Source }
        $mingw = Join-Path "C:\llvm-mingw\bin" $c
        if (Test-Path $mingw) { return $mingw }
    }
    throw "Unable to locate tool (tried: $($Candidates -join ', ')). Pass -CC / -Ar or add llvm-mingw to PATH."
}

$CcBin = Resolve-Tool $CC @("clang.exe", "cc.exe", "gcc.exe")
$ArBin = Resolve-Tool $Ar @("llvm-ar.exe", "ar.exe")

# Parse plain bash arrays from scripts/sources.sh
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

$RootFwd = $Root.Replace('\', '/')
$BuiltinDir = "$RootFwd/include/zeus_builtin"
$DefineBuiltin = if ($PSVersionTable.PSVersion.Major -ge 7) {
    "-DZEUS_BUILTIN_INCLUDE_DIR=`"$BuiltinDir`""
} else {
    "-DZEUS_BUILTIN_INCLUDE_DIR=\`"$BuiltinDir\`""
}

$BaseFlags = @(
    "-std=c11",
    "-Wall", "-Wextra", "-Werror", "-Wpedantic",
    "-Wshadow", "-Wconversion", "-Wsign-conversion",
    "-Wstrict-prototypes", "-Wmissing-prototypes", "-Wundef",
    "-Wformat=2", "-Wcast-qual", "-Wnull-dereference",
    "-fno-common", "-fstrict-aliasing",
    "-I$RootFwd/include",
    "-I$RootFwd/src",
    $DefineBuiltin
)

if ($Mode -eq "release") {
    $ModeFlags = @("-O2", "-DNDEBUG")
} else {
    $ModeFlags = @("-O0", "-g")
}

$CommonFlags = $BaseFlags + $ModeFlags

function Compile-One([string]$RelSrc, [string]$OutObj, [string[]]$ExtraFlags) {
    $srcPath = (Join-Path $Root $RelSrc).Replace('\', '/')
    $objDir = Split-Path -Parent $OutObj
    if (-not (Test-Path $objDir)) {
        New-Item -ItemType Directory -Force -Path $objDir | Out-Null
    }
    $needsBuild = $true
    if (Test-Path $OutObj) {
        $srcTime = (Get-Item $srcPath).LastWriteTimeUtc
        $objTime = (Get-Item $OutObj).LastWriteTimeUtc
        if ($objTime -ge $srcTime) {
            # Also rebuild if any header is newer than the object
            $needsBuild = $false
        }
    }
    if (-not $needsBuild) { return }
    $args = @() + $CommonFlags + $ExtraFlags + @("-c", $srcPath, "-o", $OutObj)
    & $CcBin @args
    if ($LASTEXITCODE -ne 0) {
        throw "Compilation failed ($LASTEXITCODE): $RelSrc"
    }
}

function Build-Archive([string]$ArchivePath, [string[]]$ObjFiles) {
    if (Test-Path $ArchivePath) { Remove-Item -Force $ArchivePath }
    & $ArBin rcs $ArchivePath @ObjFiles
    if ($LASTEXITCODE -ne 0) {
        throw "Archive creation failed ($LASTEXITCODE): $ArchivePath"
    }
}

$BuildLibZeus       = ($Target -eq "libzeus" -or $Target -eq "all")
$BuildLibZeusInterp = ($Target -eq "libzeus_interp" -or $Target -eq "all")
$BuildLibZeusVm     = ($Target -eq "libzeus_vm" -or $Target -eq "all")
$BuildCli           = ($Target -eq "all")

$Outputs = [System.Collections.Generic.List[string]]::new()

if ($BuildLibZeus) {
    $libObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $LibSrcs) {
        $o = (Join-Path $ObjRoot ($s -replace '\.c$', '.o')).Replace('\', '/')
        Compile-One $s $o @()
        $libObjs.Add($o)
    }
    $libPath = (Join-Path $OutDir "libzeus.a").Replace('\', '/')
    Build-Archive $libPath $libObjs.ToArray()
    $Outputs.Add($libPath)
}

if ($BuildLibZeusInterp) {
    $interpObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $InterpLibSrcs) {
        $o = (Join-Path $ObjRoot ($s -replace '\.c$', '.o')).Replace('\', '/')
        Compile-One $s $o @()
        $interpObjs.Add($o)
    }
    foreach ($s in @("src/api/zeus.c", "src/repl/repl_engine.c", "src/repl/repl_magic.c")) {
        $o = (Join-Path $ObjRoot ($s -replace '\.c$', '.interp.o')).Replace('\', '/')
        Compile-One $s $o @("-DZEUS_INTERP_ONLY")
        $interpObjs.Add($o)
    }
    $interpLibPath = (Join-Path $OutDir "libzeus_interp.a").Replace('\', '/')
    Build-Archive $interpLibPath $interpObjs.ToArray()
    $Outputs.Add($interpLibPath)
}

if ($BuildLibZeusVm) {
    $vmObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $VmLibSrcs) {
        $o = (Join-Path $ObjRoot ($s -replace '\.c$', '.o')).Replace('\', '/')
        Compile-One $s $o @()
        $vmObjs.Add($o)
    }
    $standaloneObj = (Join-Path $ObjRoot "src/interp/interp_vm_standalone.vm.o").Replace('\', '/')
    Compile-One "src/interp/interp_vm_standalone.c" $standaloneObj @("-DZEUS_VM_ONLY")
    $vmObjs.Add($standaloneObj)
    $vmLibPath = (Join-Path $OutDir "libzeus_vm.a").Replace('\', '/')
    Build-Archive $vmLibPath $vmObjs.ToArray()
    $Outputs.Add($vmLibPath)
}

if ($BuildCli) {
    $cliObjs = [System.Collections.Generic.List[string]]::new()
    foreach ($s in $CliSrcs) {
        $o = (Join-Path $ObjRoot ($s -replace '\.c$', '.o')).Replace('\', '/')
        Compile-One $s $o @()
        $cliObjs.Add($o)
    }
    $libPath = (Join-Path $OutDir "libzeus.a").Replace('\', '/')
    $zeusExe = (Join-Path $OutDir "zeus.exe").Replace('\', '/')
    $linkArgs = @() + $ModeFlags + $cliObjs.ToArray() + @($libPath, "-Wl,--stack,8388608", "-o", $zeusExe)
    & $CcBin @linkArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Link failed ($LASTEXITCODE): $zeusExe"
    }
    $Outputs.Add($zeusExe)
}

Write-Host "[build_windows] target=$Target mode=$Mode cc=$CcBin -> $($Outputs -join ' + ')"
