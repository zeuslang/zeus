#!/usr/bin/env node
import { createRequire } from 'node:module';
import path from 'node:path';

const zeusJsPath = path.resolve(process.argv[2] || 'build/wasm/zeus.js');
const require = createRequire(import.meta.url);
const createZeusModule = require(zeusJsPath);

async function runZeus(args, files = {}) {
    let stdout = '';
    let stderr = '';
    const mod = await createZeusModule({
        noInitialRun: true,
        print: (s) => { stdout += s + '\n'; },
        printErr: (s) => { stderr += s + '\n'; },
    });
    for (const [fpath, content] of Object.entries(files)) {
        const dir = path.posix.dirname(fpath);
        if (dir && dir !== '/' && dir !== '.') {
            mod.FS.mkdirTree(dir);
        }
        mod.FS.writeFile(fpath, content);
    }
    const prevExitCode = process.exitCode;
    const rc = mod.callMain(args);
    process.exitCode = prevExitCode ?? 0;
    return { rc, stdout, stderr, mod };
}

function assert(cond, msg) {
    if (!cond) {
        console.error(`FAIL [test-wasm-emcc]: ${msg}`);
        process.exit(1);
    }
}

async function main() {
    // 1. CLI --version check
    {
        const r = await runZeus(['--version']);
        assert(r.rc === 0, `--version rc=${r.rc} stderr=${r.stderr}`);
        assert(r.stdout.includes('zeus'), `--version stdout missing 'zeus': ${r.stdout}`);
    }

    // 2. Compile C11 + Safe C source -> wasm32 module inside MEMFS, then execute in Node WebAssembly!
    {
        const src = `
#include <stdint.h>
#include <safec.h>

int fib_sum(int n) {
    int a = 0, b = 1, acc = 0;
    for (int i = 0; i < n; i++) {
        acc += a;
        int next = a + b;
        a = b;
        b = next;
    }
    return acc;
}
`;
        const r = await runZeus(
            ['--target=wasm32', '-O2', '-fsafe-c', '/work/fib.c', '-o', '/work/fib.wasm'],
            { '/work/fib.c': src }
        );
        assert(r.rc === 0, `wasm32 compile failed rc=${r.rc} stderr=${r.stderr}`);
        const wasmBytes = r.mod.FS.readFile('/work/fib.wasm');
        assert(wasmBytes.length > 32, 'emitted wasm32 module too small');
        assert(
            wasmBytes[0] === 0x00 && wasmBytes[1] === 0x61 &&
            wasmBytes[2] === 0x73 && wasmBytes[3] === 0x6d,
            'invalid WASM magic'
        );
        const inst = await WebAssembly.instantiate(wasmBytes, {});
        const got = inst.instance.exports.fib_sum(10);
        // sum of first 10 Fibonacci numbers (0,1,1,2,3,5,8,13,21,34) = 88
        assert(got === 88, `expected fib_sum(10) === 88, got ${got}`);
    }

    // 3. Cross-compile to ARM64 Linux ELF64, ARM64 Darwin Mach-O, x86_64 Windows COFF objects
    const objSrc = `
#include <stdint.h>
uint64_t mix64(uint64_t x, uint64_t y) {
    return (x * 6364136223846793005ULL) ^ (y + 1442695040888963407ULL);
}
`;
    {
        const r = await runZeus(
            ['--target=arm64-linux', '-O2', '-c', '/work/mix.c', '-o', '/work/mix_elf.o'],
            { '/work/mix.c': objSrc }
        );
        assert(r.rc === 0, `arm64-linux -c failed rc=${r.rc} stderr=${r.stderr}`);
        const b = r.mod.FS.readFile('/work/mix_elf.o');
        assert(b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46, 'ELF magic');
    }
    {
        const r = await runZeus(
            ['--target=arm64-darwin', '-O2', '-c', '/work/mix.c', '-o', '/work/mix_macho.o'],
            { '/work/mix.c': objSrc }
        );
        assert(r.rc === 0, `arm64-darwin -c failed rc=${r.rc} stderr=${r.stderr}`);
        const b = r.mod.FS.readFile('/work/mix_macho.o');
        // MH_MAGIC_64 = 0xfeedfacf (LE: cf fa ed fe)
        assert(b[0] === 0xcf && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe, 'Mach-O magic');
    }
    {
        const r = await runZeus(
            ['--target=x86_64-windows', '-O2', '-c', '/work/mix.c', '-o', '/work/mix_coff.o'],
            { '/work/mix.c': objSrc }
        );
        assert(r.rc === 0, `x86_64-windows -c failed rc=${r.rc} stderr=${r.stderr}`);
        const b = r.mod.FS.readFile('/work/mix_coff.o');
        // IMAGE_FILE_MACHINE_AMD64 = 0x8664 (LE: 64 86)
        assert(b[0] === 0x64 && b[1] === 0x86, 'COFF AMD64 magic');
    }

    // 4. Verify Safe C violation is rejected cleanly with [SC...] diagnostic
    {
        const badSrc = `
#include <safec.h>
int bad(int *_Nullable p) { return *p; }
`;
        const r = await runZeus(
            ['--target=arm64-linux', '-fsafe-c', '-c', '/work/bad.c', '-o', '/work/bad.o'],
            { '/work/bad.c': badSrc }
        );
        assert(r.rc !== 0, 'expected non-zero exit for Safe C nullable deref');
        assert(r.stderr.includes('[SC'), `expected [SC...] diagnostic, got: ${r.stderr}`);
    }

    // 5. Verify RISC-V 64 cross-object emission & in-WASM bytecode interpreter (--interp)
    {
        const r = await runZeus(
            ['--target=riscv64-linux', '-O2', '-c', '/work/mix.c', '-o', '/work/mix_rv64.o'],
            { '/work/mix.c': objSrc }
        );
        assert(r.rc === 0, `riscv64-linux -c failed rc=${r.rc} stderr=${r.stderr}`);
        const b = r.mod.FS.readFile('/work/mix_rv64.o');
        // ELF64 EM_RISCV = 243 (0xf3, 0x00 at offset 18)
        assert(b[0] === 0x7f && b[1] === 0x45 && b[18] === 0xf3 && b[19] === 0x00, 'ELF64 EM_RISCV');
    }
    {
        const interpSrc = `
#include <stdint.h>
int main(void) {
    int sum = 0;
    for (int i = 1; i <= 10; i++) sum += i;
    return sum - 55;
}
`;
        const r = await runZeus(
            ['-run-interp', '-O2', '/work/interp_ok.c'],
            { '/work/interp_ok.c': interpSrc }
        );
        assert(r.rc === 0, `-run-interp inside zeus.wasm failed rc=${r.rc} stderr=${r.stderr}`);
    }

    process.exitCode = 0;
    console.log('[test-wasm-emcc] ALL PASSED (version, wasm32 compile+exec=88, ELF64/Mach-O/COFF/RV64 cross-obj, -run-interp, Safe C diag)');
}

main().catch((err) => {
    console.error(err);
    process.exit(1);
});
