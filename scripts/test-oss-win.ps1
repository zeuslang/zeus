param([string]$Phase = "all")
$ErrorActionPreference = "Stop"
$env:PATH = "C:\llvm-mingw\bin;" + $env:PATH
$root = "C:\Users\dev\zeus_oss"
$corp = "C:\Users\dev\oss_corpora"
$build = "$root\build\win_oss"
$zeus = "$build\zeus.exe"
$libzeus = "$build\libzeus.a"

function Run-Diff($label, $refText, $testText) {
    if ($refText -ne $testText) {
        Write-Error "[test-oss-win] FAIL: output mismatch on $label"
        exit 1
    }
}

function Invoke-CC($mode, [string[]]$argsList) {
    if ($mode -eq "clang_o2") {
        & clang.exe -std=c11 -O2 -w @argsList
    } elseif ($mode -eq "zeus_o0") {
        & $zeus -O0 @argsList
    } else {
        & $zeus -O2 --verify-ir @argsList
    }
    if ($LASTEXITCODE -ne 0) { throw "compile failed ($mode): $($argsList -join ' ')" }
}

if ($Phase -eq "build" -or $Phase -eq "all") {
    if (Test-Path $root) { Remove-Item -Recurse -Force $root }
    New-Item -ItemType Directory -Path $root | Out-Null
    & tar.exe -xf C:\Users\dev\zeus_oss_src.tar -C $root
    if (-not (Test-Path "$corp\sqlite\sqlite3.c")) {
        if (Test-Path $corp) { Remove-Item -Recurse -Force $corp }
        New-Item -ItemType Directory -Path $corp | Out-Null
        & tar.exe -xzf C:\Users\dev\win_corpora.tar.gz -C $corp
    }
    Set-Location $root
    New-Item -ItemType Directory -Force -Path "$build\obj" | Out-Null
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
        "-std=c11","-O2","-DNDEBUG","-Wall","-Wextra","-Werror","-Wpedantic","-Wshadow",
        "-Wconversion","-Wsign-conversion","-Wstrict-prototypes","-Wmissing-prototypes",
        "-Wundef","-Wformat=2","-Wcast-qual","-Wnull-dereference","-fno-common","-fstrict-aliasing",
        "-I$root\include","-I$root\src",
        "-DZEUS_BUILTIN_INCLUDE_DIR=\`"$($root -replace '\\\\','/')/include/zeus_builtin\`""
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
    Write-Output "[test-oss-win] built zeus.exe ($(& $zeus --version))"
}

if ($Phase -eq "relink") {
    Set-Location $root
    $cflags = @(
        "-std=c11","-O2","-DNDEBUG","-Wall","-Wextra","-Werror","-Wpedantic","-Wshadow",
        "-Wconversion","-Wsign-conversion","-Wstrict-prototypes","-Wmissing-prototypes",
        "-Wundef","-Wformat=2","-Wcast-qual","-Wnull-dereference","-fno-common","-fstrict-aliasing",
        "-I$root\include","-I$root\src",
        "-DZEUS_BUILTIN_INCLUDE_DIR=\`"$($root -replace '\\\\','/')/include/zeus_builtin\`""
    )
    & clang.exe @cflags -c src/link/pe_link.c -o "$build\obj\src_link_pe_link.c.o"
    if ($LASTEXITCODE -ne 0) { throw "Failed compiling pe_link.c" }
    & llvm-ar.exe rcs $libzeus "$build\obj\src_link_pe_link.c.o"
    if ($LASTEXITCODE -ne 0) { throw "Failed updating libzeus.a" }
    & clang.exe "$build\obj\src_main.c.o" $libzeus -o $zeus
    if ($LASTEXITCODE -ne 0) { throw "Failed relinking zeus.exe" }
    Write-Output "[test-oss-win] relinked zeus.exe OK"
}

if ($Phase -eq "cjson" -or $Phase -eq "cjson_o0" -or $Phase -eq "cjson_o2" -or $Phase -eq "all") {
    # 1/6: cJSON
    Write-Output "=== [test-oss-win] 1/6: cJSON (test.c + 21 Unity suites, phase=$Phase) ==="
    $coreTests = @(
        "parse_examples","parse_number","parse_hex4","parse_string","parse_array","parse_object",
        "parse_value","print_string","print_number","print_array","print_object","print_value",
        "misc_tests","parse_with_opts","compare_tests","cjson_add","readme_examples","minify_tests"
    )
    $utilsTests = @("misc_utils_tests","old_utils_tests","json_patch_tests")
    $cjsonModes = @("clang_o2","zeus_o0","zeus_o2")
    if ($Phase -eq "cjson_o0") { $cjsonModes = @("clang_o2","zeus_o0") }
    elseif ($Phase -eq "cjson_o2") { $cjsonModes = @("clang_o2","zeus_o2") }
    $cjsonOuts = @{}
    foreach ($mode in $cjsonModes) {
        $d = "$build\cjson_$mode"
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        Invoke-CC $mode @("-I$corp\cjson","-c","$corp\cjson\cJSON.c","-o","$d\cJSON.o")
        Invoke-CC $mode @("-I$corp\cjson","-c","$corp\cjson\cJSON_Utils.c","-o","$d\cJSON_Utils.o")
        Invoke-CC $mode @("-I$corp\cjson","-I$corp\cjson\tests\unity\src","-DUNITY_WEAK_ATTRIBUTE=__attribute__((weak))","-c","$corp\cjson\tests\unity\src\unity.c","-o","$d\unity.o")
        Invoke-CC $mode @("-I$corp\cjson","-c","$corp\cjson\test.c","-o","$d\test.o")
        if ($mode -eq "zeus_o2") {
            & $zeus "$d\cJSON.o" "$d\test.o" -o "$d\test_bin.exe"
        } else {
            & clang.exe "$d\cJSON.o" "$d\test.o" -o "$d\test_bin.exe"
        }
        if ($LASTEXITCODE -ne 0) { throw "link cjson test_bin ($mode)" }
        $cjsonOuts[$mode] = (& "$d\test_bin.exe") -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "run cjson test_bin ($mode)" }
        if ($mode -ne "clang_o2") {
            foreach ($t in $coreTests) {
                Invoke-CC $mode @("-I$corp\cjson","-I$corp\cjson\tests\unity\src","-I$corp\cjson\tests","-c","$corp\cjson\tests\$t.c","-o","$d\$t.o")
                & $zeus "$d\unity.o" "$d\$t.o" -o "$d\$t.exe"
                if ($LASTEXITCODE -ne 0) { throw "link cjson $t ($mode)" }
                Push-Location "$corp\cjson\tests"
                & "$d\$t.exe" | Out-Null
                $rc = $LASTEXITCODE
                Pop-Location
                if ($rc -ne 0) { throw "cjson Unity test failed: $t ($mode)" }
            }
            foreach ($t in $utilsTests) {
                Invoke-CC $mode @("-I$corp\cjson","-I$corp\cjson\tests\unity\src","-I$corp\cjson\tests","-c","$corp\cjson\tests\$t.c","-o","$d\$t.o")
                $srcTxt = Get-Content -Raw "$corp\cjson\tests\$t.c"
                if ($srcTxt -match "cJSON_Utils\.c") {
                    & $zeus "$d\unity.o" "$d\$t.o" -o "$d\$t.exe"
                } else {
                    & $zeus "$d\unity.o" "$d\cJSON_Utils.o" "$d\$t.o" -o "$d\$t.exe"
                }
                if ($LASTEXITCODE -ne 0) { throw "link cjson $t ($mode)" }
                Push-Location "$corp\cjson\tests"
                & "$d\$t.exe" | Out-Null
                $rc = $LASTEXITCODE
                Pop-Location
                if ($rc -ne 0) { throw "cjson utils test failed: $t ($mode)" }
            }
        }
    }
    if ($cjsonOuts.ContainsKey("zeus_o0")) { Run-Diff "cJSON -O0" $cjsonOuts["clang_o2"] $cjsonOuts["zeus_o0"] }
    if ($cjsonOuts.ContainsKey("zeus_o2")) { Run-Diff "cJSON -O2" $cjsonOuts["clang_o2"] $cjsonOuts["zeus_o2"] }
    Write-Output "[test-oss-win] OK: cJSON (${Phase} test.c + 21 Unity suites + pe_link == clang -O2)"
}

if ($Phase -eq "zlib" -or $Phase -eq "all") {
    # 2/6: zlib
    Write-Output "=== [test-oss-win] 2/6: zlib (15 files + example + infcover + 10-level roundtrip) ==="
    $zlibSrcs = @(
        "adler32.c","compress.c","crc32.c","deflate.c","gzclose.c","gzlib.c","gzread.c","gzwrite.c",
        "infback.c","inffast.c","inflate.c","inftrees.c","trees.c","uncompr.c","zutil.c"
    )
    $rtSrc = "$build\zlib_roundtrip.c"
    @'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "zlib.h"
int main(void) {
    const size_t N = 65536;
    unsigned char *src = (unsigned char *)malloc(N);
    unsigned char *cmp = (unsigned char *)malloc(N + 4096);
    unsigned char *dst = (unsigned char *)malloc(N);
    if (!src || !cmp || !dst) return 1;
    uint32_t st = 0x12345678u;
    for (size_t i = 0; i < N; i++) {
        if ((i & 63u) < 40u) src[i] = (unsigned char)('A' + (i % 7u));
        else { st = st * 1664525u + 1013904223u; src[i] = (unsigned char)(st >> 24); }
    }
    uLong ref_crc = crc32(0L, src, (uInt)N);
    uLong ref_adl = adler32(0L, src, (uInt)N);
    for (int lvl = 0; lvl <= 9; lvl++) {
        uLongf clen = (uLongf)(N + 4096);
        int rc = compress2(cmp, &clen, src, (uLong)N, lvl);
        if (rc != Z_OK) return 2;
        uLongf dlen = (uLongf)N;
        rc = uncompress(dst, &dlen, cmp, clen);
        if (rc != Z_OK || dlen != N || memcmp(src, dst, N) != 0) return 3;
        printf("lvl=%d clen=%lu crc=%08lx adl=%08lx\n",
               lvl, (unsigned long)clen, (unsigned long)ref_crc, (unsigned long)ref_adl);
    }
    free(src); free(cmp); free(dst);
    return 0;
}
'@ | Set-Content -Encoding ASCII $rtSrc
    $zlibOuts = @{}
    foreach ($mode in @("clang_o2","zeus_o0","zeus_o2")) {
        $d = "$build\zlib_$mode"
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        $objs = @()
        foreach ($f in $zlibSrcs) {
            Invoke-CC $mode @("-I$corp\zlib","-c","$corp\zlib\$f","-o","$d\$f.o")
            $objs += "$d\$f.o"
        }
        Invoke-CC $mode @("-I$corp\zlib","-c","$corp\zlib\test\example.c","-o","$d\example.o")
        Invoke-CC $mode @("-I$corp\zlib","-c","$corp\zlib\test\infcover.c","-o","$d\infcover.o")
        Invoke-CC $mode @("-I$corp\zlib","-c",$rtSrc,"-o","$d\roundtrip.o")
        & clang.exe @objs "$d\example.o" -o "$d\example.exe"
        if ($LASTEXITCODE -ne 0) { throw "link zlib example ($mode)" }
        & clang.exe @objs "$d\infcover.o" -o "$d\infcover.exe"
        if ($LASTEXITCODE -ne 0) { throw "link zlib infcover ($mode)" }
        if ($mode -eq "zeus_o2") {
            & $zeus @objs "$d\roundtrip.o" -o "$d\roundtrip.exe"
        } else {
            & clang.exe @objs "$d\roundtrip.o" -o "$d\roundtrip.exe"
        }
        if ($LASTEXITCODE -ne 0) { throw "link zlib roundtrip ($mode)" }
        Push-Location $d
        $o1 = (& cmd.exe /c "`"$d\example.exe`" 2>&1") -join "`n"
        if ($LASTEXITCODE -ne 0) { Pop-Location; throw "zlib example failed ($mode)" }
        $o2 = (& cmd.exe /c "`"$d\infcover.exe`" 2>&1") -join "`n"
        if ($LASTEXITCODE -ne 0) { Pop-Location; throw "zlib infcover failed ($mode)" }
        Pop-Location
        $o3 = (& "$d\roundtrip.exe") -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "zlib roundtrip failed ($mode)" }
        $zlibOuts[$mode] = "$o1`n---`n$o2`n---`n$o3"
    }
    Run-Diff "zlib -O0" $zlibOuts["clang_o2"] $zlibOuts["zeus_o0"]
    Run-Diff "zlib -O2" $zlibOuts["clang_o2"] $zlibOuts["zeus_o2"]
    Write-Output "[test-oss-win] OK: zlib (example + infcover + 10-level roundtrip + pe_link, -O0 & -O2 == clang -O2)"
}

if ($Phase -eq "stb" -or $Phase -eq "all") {
    # 3/6: stb
    Write-Output "=== [test-oss-win] 3/6: stb (stb_sprintf + stb_ds + stb_image 77 PNGs) ==="
    $dsSrc = "$build\stb_ds_runner.c"
    @'
#define STB_DS_IMPLEMENTATION
#define STBDS_UNIT_TESTS
#include "stb_ds.h"
#include <stdio.h>
int main(void) {
    stbds_unit_tests();
    printf("stbds_unit_tests PASS\n");
    return 0;
}
'@ | Set-Content -Encoding ASCII $dsSrc
    $imgSrc = "$build\stb_img_runner.c"
    @'
#define STBI_NO_SIMD
#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#include <stdio.h>
#include <stdint.h>
int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        int w = 0, h = 0, c = 0;
        unsigned char *p = stbi_load(argv[i], &w, &h, &c, 4);
        if (!p) { printf("%d:ERR:%s\n", i, stbi_failure_reason()); continue; }
        uint32_t hsh = 2166136261u;
        size_t n = (size_t)w * (size_t)h * 4u;
        for (size_t k = 0; k < n; k++) { hsh ^= p[k]; hsh *= 16777619u; }
        printf("%d:%dx%d:%d:%08x\n", i, w, h, c, hsh);
        stbi_image_free(p);
    }
    return 0;
}
'@ | Set-Content -Encoding ASCII $imgSrc
    $pngs = @(Get-ChildItem "$corp\stb\tests\pngsuite\primary\*.png" | Sort-Object Name | ForEach-Object { $_.FullName })
    $stbOuts = @{}
    foreach ($mode in @("clang_o2","zeus_o0","zeus_o2")) {
        $d = "$build\stb_$mode"
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        Invoke-CC $mode @("-DTEST_SPRINTF","-DSTB_SPRINTF_IMPLEMENTATION","-I$corp\stb","-c","$corp\stb\tests\test_sprintf.c","-o","$d\sp.o")
        if ($mode -eq "clang_o2") {
            & clang.exe "$d\sp.o" -o "$d\sp.exe"
        } else {
            & $zeus "$d\sp.o" -o "$d\sp.exe"
        }
        if ($LASTEXITCODE -ne 0) { throw "link stb sp ($mode)" }
        & "$d\sp.exe" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "run stb sp ($mode)" }
        Invoke-CC $mode @("-I$corp\stb","-c",$imgSrc,"-o","$d\img.o")
        if ($mode -eq "zeus_o2") {
            & $zeus "$d\img.o" -o "$d\img.exe"
        } else {
            & clang.exe "$d\img.o" -o "$d\img.exe"
        }
        if ($LASTEXITCODE -ne 0) { throw "link stb img ($mode)" }
        $stbOuts[$mode] = (& "$d\img.exe" @pngs) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "run stb img ($mode)" }
        if ($mode -ne "clang_o2") {
            Invoke-CC $mode @("-I$corp\stb","-c",$dsSrc,"-o","$d\ds.o")
            & clang.exe "$d\ds.o" -o "$d\ds.exe"
            if ($LASTEXITCODE -ne 0) { throw "link stb ds ($mode)" }
            & "$d\ds.exe" | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "run stb ds ($mode)" }
        }
    }
    Run-Diff "stb -O0" $stbOuts["clang_o2"] $stbOuts["zeus_o0"]
    Run-Diff "stb -O2" $stbOuts["clang_o2"] $stbOuts["zeus_o2"]
    Write-Output "[test-oss-win] OK: stb (test_sprintf + stbds_unit_tests + stb_image $($pngs.Count) PNGs + pe_link, -O0 & -O2 == clang -O2)"
}

if ($Phase -eq "lua54" -or $Phase -eq "lua55" -or $Phase -eq "all") {
    $luaSuite = "$build\lua_suite.lua"
    @'
local s = 0
for i = 1, 2000 do
  s = s + ((i * 31) ~ (i << 3)) - (i // 7) + (i % 13)
end
print("arith", s)
local function make_adder(x) return function(y) x = x + y; return x end end
local a1, a2 = make_adder(10), make_adder(100)
print("closures", a1(5), a1(7), a2(3), a1(1))
local function tail_sum(n, acc) if n == 0 then return acc end return tail_sum(n - 1, acc + n) end
print("tail", tail_sum(10000, 0))
local Vec = {}
Vec.__index = Vec
function Vec.new(x, y) return setmetatable({x=x, y=y}, Vec) end
function Vec.__add(a, b) return Vec.new(a.x + b.x, a.y + b.y) end
function Vec.__tostring(v) return string.format("(%.2f,%.2f)", v.x, v.y) end
print("meta", tostring(Vec.new(1.5, 2.25) + Vec.new(3.5, -0.75)))
local co = coroutine.create(function() for i = 1, 8 do coroutine.yield(i * i) end return "done" end)
local cres = {}
while coroutine.status(co) ~= "dead" do local ok, val = coroutine.resume(co); assert(ok); cres[#cres+1]=tostring(val) end
print("coro", table.concat(cres, ","))
local ok, err = pcall(function() error("boom42") end)
print("pcall", ok, err:match("boom%d+"))
local packed = string.pack("<i4dI8s1", -123456, 3.5, 0x1122334455667788, "zeus")
local pi, pd, pu, ps = string.unpack("<i4dI8s1", packed)
print("pack", pi, pd, string.format("%x", pu), ps)
local loaded = assert(load(string.dump(function(x) return x * x + 1 end)))
print("dump_load", loaded(9))
print("math", string.format("%.6f %.6f", math.sin(1.0), math.sqrt(2.0)))
local weak = setmetatable({}, {__mode = "v"})
for i = 1, 5000 do local t = {i, tostring(i)}; if i % 100 == 0 then weak[i] = t end end
collectgarbage("collect")
local alive = 0
for _ in pairs(weak) do alive = alive + 1 end
print("gc_weak_alive", alive)
'@ | Set-Content -Encoding ASCII $luaSuite

    $lua55Extra = "$build\lua55_extra.lua"
    @'
local t = table.create(64)
for i = 1, 64 do t[i] = i * i end
local s = 0
for i = 1, 64 do s = s + t[i] end
print("lua55_table_create", s)
local function vsum(...args)
  local acc = 0
  for i = 1, args.n do acc = acc + args[i] end
  return acc, args.n
end
print("lua55_named_vararg", vsum(10, 20, 30, 40, 50))
'@ | Set-Content -Encoding ASCII $lua55Extra

    $luaLibSrcs = @(
        "lapi.c","lcode.c","lctype.c","ldebug.c","ldo.c","ldump.c","lfunc.c","lgc.c","llex.c","lmem.c",
        "lobject.c","lopcodes.c","lparser.c","lstate.c","lstring.c","ltable.c","ltm.c","lundump.c",
        "lvm.c","lzio.c","lauxlib.c","lbaselib.c","lcorolib.c","ldblib.c","liolib.c","lmathlib.c",
        "loadlib.c","loslib.c","lstrlib.c","ltablib.c","lutf8lib.c","linit.c"
    )

    # 4/6: Lua 5.4
    if ($Phase -eq "lua54" -or $Phase -eq "all") {
    Write-Output "=== [test-oss-win] 4/6: Lua 5.4 (33 files + luac + built-in pe_link) ==="
    $luaOuts = @{}
    foreach ($mode in @("clang_o2","zeus_o0","zeus_o2")) {
        $d = "$build\lua54_$mode"
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        $objs = @()
        foreach ($f in $luaLibSrcs) {
            Invoke-CC $mode @("-I$corp\lua\src","-c","$corp\lua\src\$f","-o","$d\$f.o")
            $objs += "$d\$f.o"
        }
        Invoke-CC $mode @("-I$corp\lua\src","-c","$corp\lua\src\lua.c","-o","$d\lua.o")
        Invoke-CC $mode @("-I$corp\lua\src","-c","$corp\lua\src\luac.c","-o","$d\luac.o")
        if ($mode -eq "zeus_o2") {
            & $zeus @objs "$d\lua.o" -o "$d\lua.exe"
            if ($LASTEXITCODE -ne 0) { throw "pe_link lua54 ($mode)" }
            & $zeus @objs "$d\luac.o" -o "$d\luac.exe"
            if ($LASTEXITCODE -ne 0) { throw "pe_link luac54 ($mode)" }
        } else {
            & clang.exe @objs "$d\lua.o" -o "$d\lua.exe"
            if ($LASTEXITCODE -ne 0) { throw "link lua54 ($mode)" }
            & clang.exe @objs "$d\luac.o" -o "$d\luac.exe"
            if ($LASTEXITCODE -ne 0) { throw "link luac54 ($mode)" }
        }
        $o1 = (& "$d\lua.exe" $luaSuite) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "run lua54 ($mode)" }
        & "$d\luac.exe" -o "$d\suite.luac" $luaSuite
        if ($LASTEXITCODE -ne 0) { throw "run luac54 ($mode)" }
        $o2 = (& "$d\lua.exe" "$d\suite.luac") -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "run lua54 bytecode ($mode)" }
        Run-Diff "Lua54 bytecode ($mode)" $o1 $o2
        $luaOuts[$mode] = $o1
    }
    Run-Diff "Lua54 -O0" $luaOuts["clang_o2"] $luaOuts["zeus_o0"]
    Run-Diff "Lua54 -O2" $luaOuts["clang_o2"] $luaOuts["zeus_o2"]
    Write-Output "[test-oss-win] OK: Lua 5.4 (33 files + luac + built-in pe_link, -O0 & -O2 == clang -O2)"
    }

    # 5/6: Lua 5.5.1
    if ($Phase -eq "lua55" -or $Phase -eq "all") {
    Write-Output "=== [test-oss-win] 5/6: Lua 5.5.1 (34 files + luac + built-in pe_link) ==="
    $lua55Outs = @{}
    foreach ($mode in @("clang_o2","zeus_o0","zeus_o2")) {
        $d = "$build\lua55_$mode"
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        $objs = @()
        foreach ($f in $luaLibSrcs) {
            Invoke-CC $mode @("-I$corp\lua55\src","-c","$corp\lua55\src\$f","-o","$d\$f.o")
            $objs += "$d\$f.o"
        }
        Invoke-CC $mode @("-I$corp\lua55\src","-c","$corp\lua55\src\lua.c","-o","$d\lua.o")
        Invoke-CC $mode @("-I$corp\lua55\src","-c","$corp\lua55\src\luac.c","-o","$d\luac.o")
        if ($mode -eq "zeus_o2") {
            & $zeus @objs "$d\lua.o" -o "$d\lua.exe"
            if ($LASTEXITCODE -ne 0) { throw "pe_link lua55 ($mode)" }
            & $zeus @objs "$d\luac.o" -o "$d\luac.exe"
            if ($LASTEXITCODE -ne 0) { throw "pe_link luac55 ($mode)" }
        } else {
            & clang.exe @objs "$d\lua.o" -o "$d\lua.exe"
            if ($LASTEXITCODE -ne 0) { throw "link lua55 ($mode)" }
            & clang.exe @objs "$d\luac.o" -o "$d\luac.exe"
            if ($LASTEXITCODE -ne 0) { throw "link luac55 ($mode)" }
        }
        $o1 = ((& "$d\lua.exe" $luaSuite) + (& "$d\lua.exe" $lua55Extra)) -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "run lua55 ($mode)" }
        & "$d\luac.exe" -o "$d\suite.luac" $luaSuite
        & "$d\luac.exe" -o "$d\extra.luac" $lua55Extra
        $o2 = ((& "$d\lua.exe" "$d\suite.luac") + (& "$d\lua.exe" "$d\extra.luac")) -join "`n"
        Run-Diff "Lua55 bytecode ($mode)" $o1 $o2
        $lua55Outs[$mode] = $o1
    }
    Run-Diff "Lua55 -O0" $lua55Outs["clang_o2"] $lua55Outs["zeus_o0"]
    Run-Diff "Lua55 -O2" $lua55Outs["clang_o2"] $lua55Outs["zeus_o2"]
    Write-Output "[test-oss-win] OK: Lua 5.5.1 (34 files + luac + built-in pe_link, -O0 & -O2 == clang -O2)"
    }
}

if ($Phase -eq "sqlite" -or $Phase -eq "all") {
    Write-Output "=== [test-oss-win] 6/6: SQLite 3 (260k LOC + FTS5/RTREE/JSON1/CTE/Triggers + built-in pe_link) ==="
    $sqSrc = "$build\sqlite_suite.c"
    @'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sqlite3.h"
static void check(int rc, sqlite3 *db, const char *ctx) {
    if (rc != SQLITE_OK && rc != SQLITE_DONE && rc != SQLITE_ROW) {
        fprintf(stderr, "SQLite error (%s): rc=%d msg=%s\n", ctx, rc, db ? sqlite3_errmsg(db) : "null");
        exit(1);
    }
}
static int print_cb(void *ud, int ncols, char **vals, char **cols) {
    (void)ud;
    for (int i = 0; i < ncols; i++)
        printf("%s=%s%s", cols[i], vals[i] ? vals[i] : "NULL", (i + 1 < ncols) ? "|" : "\n");
    return 0;
}
int main(void) {
    sqlite3 *db = NULL;
    check(sqlite3_open(":memory:", &db), db, "open");
    char *err = NULL;
    check(sqlite3_exec(db,
        "CREATE TABLE items(id INTEGER PRIMARY KEY, cat TEXT, name TEXT, price REAL, qty INTEGER);"
        "CREATE INDEX idx_cat_price ON items(cat, price);"
        "CREATE TABLE audit(msg TEXT);"
        "CREATE TRIGGER trg_ins AFTER INSERT ON items BEGIN INSERT INTO audit VALUES(NEW.cat || ':' || NEW.name); END;",
        NULL, NULL, &err), db, "schema");
    check(sqlite3_exec(db, "BEGIN;", NULL, NULL, &err), db, "begin1");
    sqlite3_stmt *ins = NULL;
    check(sqlite3_prepare_v2(db, "INSERT INTO items(cat, name, price, qty) VALUES(?, ?, ?, ?);", -1, &ins, NULL), db, "prep");
    const char *cats[4] = {"book", "tool", "food", "tech"};
    for (int i = 1; i <= 200; i++) {
        char name[32];
        snprintf(name, sizeof(name), "item_%03d", i);
        sqlite3_bind_text(ins, 1, cats[i % 4], -1, SQLITE_STATIC);
        sqlite3_bind_text(ins, 2, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(ins, 3, (double)(i % 37) * 1.25 + 0.5);
        sqlite3_bind_int(ins, 4, (i * 7) % 19 + 1);
        check(sqlite3_step(ins), db, "step");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    check(sqlite3_exec(db, "COMMIT;", NULL, NULL, &err), db, "commit1");
    check(sqlite3_exec(db, "BEGIN; DELETE FROM items WHERE id <= 50; ROLLBACK;", NULL, NULL, &err), db, "rollback");
    check(sqlite3_exec(db,
        "SELECT cat, COUNT(*) AS cnt, SUM(qty) AS sq, printf(\"%.2f\", AVG(price)) AS ap FROM items GROUP BY cat HAVING cnt > 10 ORDER BY cat;"
        "WITH RECURSIVE fib(n, a, b) AS (SELECT 1, 0, 1 UNION ALL SELECT n+1, b, a+b FROM fib WHERE n < 15) SELECT n, a, SUM(a) OVER (ORDER BY n) AS running FROM fib WHERE n >= 11;"
        "CREATE VIRTUAL TABLE docs USING fts5(title, body);"
        "INSERT INTO docs VALUES('zeus', 'fast optimizing C11 compiler and JIT engine'),('sqlite', 'embedded relational SQL database engine');"
        "SELECT title, snippet(docs, 1, '[', ']', '...', 8) AS snip FROM docs WHERE docs MATCH 'engine' ORDER BY title;"
        "CREATE VIRTUAL TABLE r USING rtree(id, minX, maxX, minY, maxY);"
        "INSERT INTO r VALUES(1, 0.0, 10.0, 0.0, 10.0), (2, 5.0, 15.0, 5.0, 15.0), (3, 20.0, 30.0, 20.0, 30.0);"
        "SELECT id FROM r WHERE maxX >= 6.0 AND minX <= 8.0 ORDER BY id;"
        "SELECT json_extract('{\"a\":[10,20,{\"b\":\"hello\"}]}', '$.a[2].b') AS jv, json_array_length('[1,2,3,4]') AS jl;"
        "SELECT COUNT(*) AS audit_cnt FROM audit; PRAGMA integrity_check;",
        print_cb, NULL, &err), db, "queries");
    sqlite3_close(db);
    return 0;
}
'@ | Set-Content -Encoding ASCII $sqSrc

    $sqOuts = @{}
    foreach ($mode in @("clang_o2","zeus_o0","zeus_o2")) {
        $d = "$build\sqlite_$mode"
        New-Item -ItemType Directory -Force -Path $d | Out-Null
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        Invoke-CC $mode @("-DSQLITE_ENABLE_FTS5","-DSQLITE_ENABLE_RTREE","-DSQLITE_THREADSAFE=1","-c","$corp\sqlite\sqlite3.c","-o","$d\sqlite3.o")
        $sw.Stop()
        Write-Output ("  SQLite3 260k LOC compile ({0,-8}): {1,7:N1} ms" -f $mode, $sw.Elapsed.TotalMilliseconds)
        Invoke-CC $mode @("-I$corp\sqlite","-c",$sqSrc,"-o","$d\sqlite_suite.o")
        if ($mode -eq "zeus_o2") {
            & $zeus "$d\sqlite3.o" "$d\sqlite_suite.o" -o "$d\sqlite_suite.exe"
        } else {
            & clang.exe "$d\sqlite3.o" "$d\sqlite_suite.o" -o "$d\sqlite_suite.exe"
        }
        if ($LASTEXITCODE -ne 0) { throw "link sqlite ($mode)" }
        $sqOuts[$mode] = (& "$d\sqlite_suite.exe") -join "`n"
        if ($LASTEXITCODE -ne 0) { throw "run sqlite ($mode)" }
    }
    Run-Diff "SQLite3 -O0" $sqOuts["clang_o2"] $sqOuts["zeus_o0"]
    Run-Diff "SQLite3 -O2" $sqOuts["clang_o2"] $sqOuts["zeus_o2"]
    Write-Output "[test-oss-win] OK: SQLite 3 (260k LOC + FTS5/RTREE/JSON1/CTE/Triggers + built-in pe_link, -O0 & -O2 == clang -O2)"
}

if ($Phase -eq "bootstrap") {
    Write-Output "=== [test-oss-win] Windows ARM64 3-Stage Self-Hosting Fixpoint Bootstrap (stage1 == stage2) ==="
    Set-Location $root
    $boot = "$root\build\win_boot"
    if (Test-Path $boot) { Remove-Item -Recurse -Force $boot }
    New-Item -ItemType Directory -Force -Path "$boot\s1","$boot\s2" | Out-Null
    $allSrcs = @()
    $curList = ""
    foreach ($line in (Get-Content "$root\scripts\sources.sh")) {
        if ($line -match '^LIB_SRCS=\(') { $curList = "lib"; continue }
        if ($line -match '^CLI_SRCS=\(') { $curList = "cli"; continue }
        if ($curList -ne "" -and $line -match '^\s*\)') { $curList = ""; continue }
        if ($curList -ne "") {
            $t = $line.Trim()
            if ($t -ne "" -and -not $t.StartsWith("#")) { $allSrcs += $t }
        }
    }
    $zflags = @(
        "-O2","-DNDEBUG","-I$root\include","-I$root\src",
        "-DZEUS_BUILTIN_INCLUDE_DIR=\`"$($root -replace '\\\\','/')/include/zeus_builtin\`""
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $s1Objs = @()
    foreach ($s in $allSrcs) {
        $o = "$boot\s1\" + ($s.Replace("/","_")) + ".obj"
        & $zeus @zflags -c $s -o $o
        if ($LASTEXITCODE -ne 0) { throw "bootstrap stage1 compile failed: $s" }
        $s1Objs += $o
    }
    & $zeus @s1Objs -o "$boot\zeus-stage1.exe"
    if ($LASTEXITCODE -ne 0) { throw "bootstrap stage1 pe_link failed" }
    $t1 = $sw.Elapsed.TotalSeconds

    $sw.Restart()
    $s2Objs = @()
    foreach ($s in $allSrcs) {
        $o = "$boot\s2\" + ($s.Replace("/","_")) + ".obj"
        & "$boot\zeus-stage1.exe" @zflags -c $s -o $o
        if ($LASTEXITCODE -ne 0) { throw "bootstrap stage2 compile failed: $s" }
        $s2Objs += $o
    }
    & "$boot\zeus-stage1.exe" @s2Objs -o "$boot\zeus-stage2.exe"
    if ($LASTEXITCODE -ne 0) { throw "bootstrap stage2 pe_link failed" }
    $t2 = $sw.Elapsed.TotalSeconds

    $mism = 0
    for ($i = 0; $i -lt $allSrcs.Count; $i++) {
        if ((Get-FileHash $s1Objs[$i] -Algorithm SHA256).Hash -ne (Get-FileHash $s2Objs[$i] -Algorithm SHA256).Hash) {
            $mism++
        }
    }
    $h1 = (Get-FileHash "$boot\zeus-stage1.exe" -Algorithm SHA256).Hash
    $h2 = (Get-FileHash "$boot\zeus-stage2.exe" -Algorithm SHA256).Hash
    if ($mism -ne 0 -or $h1 -ne $h2) {
        throw "Windows 3-stage bootstrap fixpoint mismatch: obj_mism=$mism h1=$h1 h2=$h2"
    }
    Write-Output ("[test-oss-win] OK: Windows ARM64 3-stage bootstrap fixpoint ({0}/{0} COFF .obj + PE32+ .exe byte-for-byte identical, s1={1:F2}s s2={2:F2}s, sha256={3})" -f $allSrcs.Count, $t1, $t2, $h1.Substring(0,16))
}
