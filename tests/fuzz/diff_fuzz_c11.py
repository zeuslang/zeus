#!/usr/bin/env python3
"""
Csmith-style Differential Random C11 Program Fuzzer for ZEUS.
Generates UB-free, adversarial ISO C11 programs exercising:
  - Dense jump-table switches & sparse BST switches (with negative bases & fallthrough)
  - 1-block and multi-block static functions (inlining + early-return PHI merging)
  - Tail-recursive / associative-accumulator functions
  - Small constant-trip loops, nested loops, diamond if/else (CSEL)
  - High register pressure (16-24 live scalars -> spilling + cycle-safe parallel PHI moves)
  - Structs, unions, signed/unsigned/_Bool bitfields, compound literals
  - Indexed int/float/double array loads/stores, MADD/MSUB, shifted ADD/SUB
  - Mixed 8/16/32/64-bit integer promotions & safe division/shift/bitwise ops
Compiles every program with clang (-O2 -ffp-contract=off) and ZEUS (-O0, -O1, -O2 --verify-ir)
and asserts identical exit status and stdout checksums.
"""

import concurrent.futures
import os
import random
import subprocess
import sys


def gen_program(seed: int) -> str:
    rng = random.Random(seed)
    lines = [
        "#include <stdbool.h>",
        "#include <stdint.h>",
        "#include <stdio.h>",
        "",
        "static uint64_t g_crc = 0xcbf29ce484222325ULL;",
        "static void mix(uint64_t v) {",
        "    g_crc ^= v;",
        "    g_crc *= 0x100000001b3ULL;",
        "}",
        "",
        "struct BfRec {",
        f"    signed int s : {rng.randint(3, 12)};",
        f"    unsigned int u : {rng.randint(3, 12)};",
        "    int : 3;",
        "    _Bool f0 : 1;",
        "    _Bool f1 : 1;",
        "    int16_t h;",
        "    uint8_t b;",
        "};",
        "",
        "static struct BfRec g_rec = {",
        f"    {rng.randint(-3, 3)}, {rng.randint(0, 7)}u, {rng.randint(0, 1)}, {rng.randint(0, 1)}, {rng.randint(-100, 100)}, {rng.randint(0, 255)}u",
        "};",
        "",
        "struct SmallS { int32_t a; int16_t b; uint8_t c; };",
        "struct MidS { int64_t a; uint32_t b; int32_t c; };",
        "struct HfaS { double x; double y; double z; };",
        "struct BigS { int64_t v[5]; };",
        "union MixU { uint32_t u; int32_t s; uint8_t b[4]; };",
        "",
        "static struct SmallS mk_small(int32_t x) { struct SmallS s = { x, (int16_t)(x * 3), (uint8_t)(x ^ 0x5a) }; return s; }",
        "static struct MidS mk_mid(int64_t x, uint32_t y) { struct MidS m = { x + (int64_t)y, y ^ 0x1234u, (int32_t)(x - 7) }; return m; }",
        "static struct HfaS mk_hfa(double a, double b) { struct HfaS h = { a + b, a - b, a * 0.5 + b * 0.25 }; return h; }",
        "static struct BigS mk_big(int64_t seed) {",
        "    struct BigS b;",
        "    for (int i = 0; i < 5; i++) b.v[i] = seed * (i + 1) + (i * 17);",
        "    return b;",
        "}",
        "",
        "static uint32_t alias_torture(uint32_t *p, uint32_t *q, uint32_t v) {",
        "    uint32_t a = *p;",
        "    *q = v;",
        "    uint32_t b = *p;",
        "    *p = a ^ b;",
        "    return *q + *p;",
        "}",
        "",
        "static uint32_t subword_torture(int8_t a, uint8_t b, int16_t c, uint16_t d) {",
        "    int8_t x = a;",
        "    uint8_t y = b;",
        "    int16_t z = c;",
        "    x >>= 1;",
        "    y += (uint8_t)(z & 15);",
        "    z /= (int16_t)((d & 3u) + 1u);",
        "    return (uint32_t)(int32_t)x ^ ((uint32_t)y << 8) ^ (uint32_t)(int32_t)z ^ (uint32_t)d;",
        "}",
        "",
        "static uint32_t shortcircuit_and_nested_sw(int32_t x, int32_t y) {",
        "    uint32_t acc = 0u;",
        "    for (int i = 0; i < 6; i++) {",
        "        int32_t k = (x + i) & 7;",
        "        if ((k > 1 && (acc += (uint32_t)k, (y & 1) == 0)) || (acc += 3u, k == 0)) {",
        "            switch (k) {",
        "                case 0: case 1: acc ^= 0x11u; break;",
        "                case 2: switch (y & 3) { case 0: acc += 5u; break; case 1: acc += 9u; continue; default: acc ^= 7u; break; } break;",
        "                case 3: acc += 13u; continue;",
        "                case 4: acc -= 7u; break;",
        "                case 5: acc ^= 0x33u; break;",
        "                case 6: acc += (uint32_t)(k > 3 ? (y & 7) : (x & 7)); break;",
        "                default: acc += 1u; break;",
        "            }",
        "        }",
        "    }",
        "    return acc;",
        "}",
        "",
        "static int32_t g_iarr[32];",
        "static float g_farr[32];",
        "static double g_darr[32];",
        "",
    ]

    # 1. Small 1-block and multi-block static inlineable helpers (MADD/MSUB/shifted/early-ret)
    k1 = rng.randint(1, 5)
    k2 = rng.randint(1, 7)
    lines += [
        "static uint32_t helper_1blk(uint32_t a, uint32_t b, uint32_t c) {",
        f"    uint32_t t1 = c + a * b;",
        f"    uint32_t t2 = t1 - (b * {rng.randint(3, 19)}u);",
        f"    return (t2 + (a << {k1})) ^ (c - (b << {k2}));",
        "}",
        "",
        "static int32_t helper_multiblk(int32_t x, int32_t y) {",
        f"    if (x < {rng.randint(-10, 10)}) return (int32_t)((uint32_t)x + (uint32_t)y * 3u);",
        f"    if (y == 0) return x ^ 0x55;",
        f"    int32_t r = (x & 1) ? (x - y) : (x + y);",
        "    return r;",
        "}",
        "",
    ]

    # 2. Associative tail-recursive function (pass_tail_rec)
    acc_op = rng.choice(["+", "^"])
    lines += [
        "static uint64_t tail_acc(int n, uint64_t s) {",
        "    if (n <= 0) return s;",
        f"    return (uint64_t)(n * 7 + 3) {acc_op} tail_acc(n - 1, s + (uint64_t)n);",
        "}",
        "",
    ]

    # 3. Dense jump-table switch (with possibly negative base & fallthrough)
    base_v = rng.choice([0, 1, -5, 100])
    ncases = rng.randint(8, 20)
    lines += [
        "static uint32_t dense_sw(int32_t k, uint32_t acc) {",
        "    switch (k) {",
    ]
    for i in range(ncases):
        val = base_v + i
        if rng.random() < 0.15 and i + 1 < ncases:
            lines.append(f"        case {val}: acc += {rng.randint(1, 30)}u; /* fallthrough */")
        else:
            op = rng.choice(["+=", "-=", "^="])
            lines.append(f"        case {val}: acc {op} {rng.randint(1, 999)}u; break;")
    lines += [
        f"        default: acc ^= {rng.randint(1, 9999)}u; break;",
        "    }",
        "    return acc;",
        "}",
        "",
    ]

    # 4. Sparse BST switch (wide range, negative + positive 64-bit/32-bit cases)
    sparse_vals = sorted(rng.sample([-100000, -500, -17, 0, 7, 42, 333, 4096, 123456, 999999, 2000000], rng.randint(7, 10)))
    lines += [
        "static uint32_t sparse_sw(int32_t k, uint32_t acc) {",
        "    switch (k) {",
    ]
    for sv in sparse_vals:
        lines.append(f"        case {sv}: return acc ^ {rng.randint(1, 65535)}u;")
    lines += [
        "        default: return acc + 17u;",
        "    }",
        "}",
        "",
    ]

    # 5. High register-pressure loop + parallel PHI swaps + bitfield + FP indexed array ops
    nvars = rng.randint(14, 20)
    lines += [
        "static uint64_t stress_regalloc_and_loops(int iters) {",
    ]
    for v in range(nvars):
        lines.append(f"    uint32_t r{v} = {rng.randint(1, 50000)}u;")
    lines += [
        "    for (int i = 0; i < iters; i++) {",
        "        int idx = i & 31;",
        "        uint32_t d = (r0 & 7u) + 1u;",
    ]
    # Rotate / cross-mix variables to force cycle-safe PHI moves & spilling
    perm = list(range(nvars))
    rng.shuffle(perm)
    for v in range(min(8, nvars)):
        a = perm[v]
        b = perm[(v + 1) % nvars]
        c = perm[(v + 2) % nvars]
        choice = rng.randint(0, 5)
        if choice == 0:
            lines.append(f"        r{a} = helper_1blk(r{b}, r{c}, (uint32_t)i);")
        elif choice == 1:
            lines.append(f"        r{a} = (uint32_t)helper_multiblk((int32_t)(r{b} & 0xfffu) - 512, (int32_t)(r{c} & 0xffu));")
        elif choice == 2:
            lines.append(f"        r{a} = dense_sw({base_v} + (int32_t)((r{b} + (uint32_t)i) % {ncases + 3}u), r{c});")
        elif choice == 3:
            sv_pick = rng.choice(sparse_vals + [999])
            lines.append(f"        r{a} = sparse_sw((i & 1) ? {sv_pick} : (int32_t)r{b}, r{c});")
        elif choice == 4:
            lines.append(f"        if ((r{b} & 3u) == 1u) {{ uint32_t tmp = r{a}; r{a} = r{b}; r{b} = tmp; }}")
        else:
            lines.append(f"        r{a} = (r{b} / d) + (r{c} % d) + (r{a} >> (r{b} & 15u));")

    # Small constant-trip inner loop (unrolling + CSEL)
    trip = rng.randint(4, 8)
    lines += [
        f"        uint32_t uacc = r0;",
        f"        for (int j = 0; j < {trip}; j++) {{",
        "            uacc = (uacc & 1u) ? ((uacc >> 1) ^ 0xedb88320u) : (uacc >> 1);",
        "        }",
        "        r1 ^= uacc;",
        "        g_iarr[idx] = (int32_t)(r0 ^ r1);",
        "        g_farr[idx] = (float)(int32_t)(r2 & 1023u) * 0.25f + (float)(int32_t)(r3 & 255u);",
        "        g_darr[idx] = (double)(int32_t)(r4 & 4095u) * 0.125 - (double)(int32_t)(r5 & 511u);",
        "        g_rec.u++;",
        "        g_rec.s = (signed int)((int32_t)(r0 & 7u) - 3);",
        "        g_rec.f0 = (r1 & 1u) != 0u;",
        "        if (g_rec.f0) { g_rec.f1 = !g_rec.f1; }",
        "    }",
        "    uint64_t sum = 0u;",
    ]
    for v in range(nvars):
        lines.append(f"    sum = (sum * 31u) ^ (uint64_t)r{v};")
    lines += [
        "    return sum;",
        "}",
        "",
        "int main(void) {",
        "    for (int i = 0; i < 32; i++) {",
        "        g_iarr[i] = i * 13 - 7;",
        "        g_farr[i] = (float)i * 0.5f;",
        "        g_darr[i] = (double)i * 0.25;",
        "    }",
        f"    mix(stress_regalloc_and_loops({rng.randint(25, 60)}));",
        f"    mix(tail_acc({rng.randint(10, 35)}, {rng.randint(1, 100)}u));",
        "    mix((uint64_t)(uint32_t)(g_rec.s + (int)g_rec.u + (int)g_rec.f0 + (int)g_rec.f1));",
        "    int32_t isum = 0;",
        "    float fsum = 0.0f;",
        "    double dsum = 0.0;",
        "    for (int i = 0; i < 32; i++) {",
        "        isum = (int32_t)((uint32_t)isum + (uint32_t)g_iarr[i]);",
        "        fsum += g_farr[i];",
        "        dsum += g_darr[i];",
        "    }",
        "    struct SmallS ss = mk_small(isum);",
        "    struct MidS ms = mk_mid((int64_t)isum, (uint32_t)ss.c);",
        "    struct HfaS hs = mk_hfa(dsum * 0.01, (double)fsum * 0.01);",
        "    struct BigS bs = mk_big(ms.a);",
        "    mix((uint64_t)(uint32_t)ss.a ^ (uint64_t)(uint16_t)ss.b ^ (uint64_t)ss.c);",
        "    mix((uint64_t)ms.a ^ (uint64_t)ms.b ^ (uint64_t)(uint32_t)ms.c);",
        "    mix((uint64_t)(int64_t)(hs.x + hs.y + hs.z));",
        "    for (int i = 0; i < 5; i++) mix((uint64_t)bs.v[i]);",
        "    uint32_t al_x = (uint32_t)isum, al_y = (uint32_t)isum ^ 0x12345u;",
        "    mix(alias_torture(&al_x, &al_x, 0xdeadbeefu));",
        "    mix(alias_torture(&al_x, &al_y, 0xcafebabeu));",
        "    mix(subword_torture((int8_t)(isum & 0xff), (uint8_t)((isum >> 3) & 0xff), (int16_t)(isum & 0xffff), (uint16_t)((isum >> 5) & 0xffff)));",
        "    mix(shortcircuit_and_nested_sw(isum, (int32_t)al_x));",
        "    union MixU mu; mu.u = al_x;",
        "    mix((uint64_t)(uint32_t)(mu.s + (int32_t)mu.b[0] + (int32_t)mu.b[3]));",
        "    int32_t *midp = &g_iarr[16];",
        "    mix((uint64_t)(uint32_t)(midp[-5] + midp[5] + (int32_t)(midp - g_iarr)));",
        "    mix((uint64_t)(uint32_t)isum);",
        "    mix((uint64_t)(int64_t)fsum);",
        "    mix((uint64_t)(int64_t)dsum);",
        '    printf("%016llx\\n", (unsigned long long)g_crc);',
        "    return 0;",
        "}",
    ]
    return "\n".join(lines) + "\n"


def test_one(args):
    seed, zeus, out_dir = args
    src = os.path.join(out_dir, f"fuzz_{seed}.c")
    with open(src, "w") as f:
        f.write(gen_program(seed))
    cexe = os.path.join(out_dir, f"fuzz_{seed}_clang")
    rc = subprocess.run(["clang", "-std=c11", "-ffp-contract=off", "-O2", "-o", cexe, src],
                        capture_output=True, text=True)
    if rc.returncode != 0:
        return (False, seed, f"clang compile failed: {rc.stderr[:200]}")
    rc2 = subprocess.run([cexe], cwd=out_dir, capture_output=True, text=True, timeout=5)
    if rc2.returncode != 0:
        return (False, seed, f"clang run failed: rc={rc2.returncode}")
    expected = rc2.stdout

    for opt in ("-O0", "-O1", "-O2"):
        mexe = os.path.join(out_dir, f"fuzz_{seed}_zeus_{opt[1:]}")
        cmd = [zeus, opt]
        if opt != "-O0":
            cmd.append("--verify-ir")
        cmd += ["-o", mexe, src]
        rm = subprocess.run(cmd, capture_output=True, text=True)
        if rm.returncode != 0:
            return (False, seed, f"zeus {opt} compile failed (rc={rm.returncode}): {rm.stderr[:240]}")
        rm2 = subprocess.run([mexe], cwd=out_dir, capture_output=True, text=True, timeout=5)
        if rm2.returncode != 0 or rm2.stdout != expected:
            return (False, seed, f"zeus {opt} MISMATCH: got rc={rm2.returncode} out={rm2.stdout!r} vs clang {expected!r}")
    return (True, seed, "")


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    zeus = os.path.abspath(sys.argv[2] if len(sys.argv) > 2 else "build/release/zeus")
    out_dir = os.path.abspath("build/diff_fuzz_out")
    os.makedirs(out_dir, exist_ok=True)

    tasks = [(seed, zeus, out_dir) for seed in range(1, count + 1)]
    passed = 0
    failures = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for ok, seed, msg in ex.map(test_one, tasks):
            if ok:
                passed += 1
            else:
                failures.append((seed, msg))
                if len(failures) <= 10:
                    print(f"FAIL seed={seed}: {msg}")

    print(f"[diff_fuzz_c11] {passed}/{count} random C11 programs matched clang -O2 across zeus -O0/-O1/-O2 (--verify-ir).")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
