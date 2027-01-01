/* Automated Cross-Compiler ABI Fuzzer Generator (H2)
 * Generates N >= 200 randomized C11 function signatures mixing:
 * - 0..20 args
 * - int8_t, uint16_t, int32_t, uint64_t, float, double, long double
 * - 1..4 element HFAs (float & double)
 * - Odd-sized structs (1, 3, 5, 7, 9, 12, 15, 16, 17, 24, 32, 48 bytes)
 *   with bitfields and alignas(16)
 * - Variadic functions (...) and function pointer callbacks
 * Produces 3 files in out_dir: abi_fuzz.h, abi_fuzz_a.c, abi_fuzz_b.c
 * so caller=clang / callee=zeus AND caller=zeus / callee=clang can be tested! */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x9e3779b97f4a7c15ULL;

static uint64_t rng_next(void) {
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

typedef enum TyKind {
    TK_BOOL = 0,
    TK_I8,
    TK_U16,
    TK_I32,
    TK_U64,
    TK_I128,
    TK_U128,
    TK_F32,
    TK_F64,
    TK_LDBL,
    TK_V4I32,
    TK_V4F32,
    TK_HFA1F,
    TK_HFA2F,
    TK_HFA3F,
    TK_HFA4F,
    TK_HFA2D,
    TK_HFA3D,
    TK_HFA4D,
    TK_S1,
    TK_S3,
    TK_S5,
    TK_S7,
    TK_S7_PACK,
    TK_S8_BF,
    TK_S9,
    TK_S12,
    TK_S13_PACK,
    TK_S15,
    TK_S16,
    TK_S16_BF,
    TK_S16_ALIGN,
    TK_S17,
    TK_S24,
    TK_S32_BF,
    TK_S32_ALIGN32,
    TK_S48,
    TK_U8_MIX,
    TK_U16_MIX,
    TK_U24_MIX,
    TK_FNPTR,
    TK_COUNT
} TyKind;

static const char *ty_name(TyKind k) {
    switch (k) {
        case TK_BOOL: return "_Bool";
        case TK_I8: return "int8_t";
        case TK_U16: return "uint16_t";
        case TK_I32: return "int32_t";
        case TK_U64: return "uint64_t";
        case TK_I128: return "AbiI128";
        case TK_U128: return "AbiU128";
        case TK_F32: return "float";
        case TK_F64: return "double";
        case TK_LDBL: return "long double";
        case TK_V4I32: return "V4I32";
        case TK_V4F32: return "V4F32";
        case TK_HFA1F: return "Hfa1f";
        case TK_HFA2F: return "Hfa2f";
        case TK_HFA3F: return "Hfa3f";
        case TK_HFA4F: return "Hfa4f";
        case TK_HFA2D: return "Hfa2d";
        case TK_HFA3D: return "Hfa3d";
        case TK_HFA4D: return "Hfa4d";
        case TK_S1: return "S1";
        case TK_S3: return "S3";
        case TK_S5: return "S5";
        case TK_S7: return "S7";
        case TK_S7_PACK: return "S7Pack";
        case TK_S8_BF: return "S8Bf";
        case TK_S9: return "S9";
        case TK_S12: return "S12";
        case TK_S13_PACK: return "S13Pack";
        case TK_S15: return "S15";
        case TK_S16: return "S16";
        case TK_S16_BF: return "S16Bf";
        case TK_S16_ALIGN: return "S16Align";
        case TK_S17: return "S17";
        case TK_S24: return "S24";
        case TK_S32_BF: return "S32Bf";
        case TK_S32_ALIGN32: return "S32Align32";
        case TK_S48: return "S48";
        case TK_U8_MIX: return "U8Mix";
        case TK_U16_MIX: return "U16Mix";
        case TK_U24_MIX: return "U24Mix";
        case TK_FNPTR: return "CbFn";
        default: return "int32_t";
    }
}

static void emit_hash_arg(FILE *f, TyKind k, const char *v) {
    switch (k) {
        case TK_BOOL:
        case TK_I8:
        case TK_U16:
        case TK_I32:
        case TK_U64:
            fprintf(f, "    h = mix64(h, (uint64_t)%s);\n", v);
            break;
        case TK_I128:
        case TK_U128:
            fprintf(f, "    h = mix64(h, (uint64_t)(AbiU128)%s); h = mix64(h, (uint64_t)((AbiU128)%s >> 64));\n", v, v);
            break;
        case TK_F32:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)(%s * 16.0f));\n", v);
            break;
        case TK_F64:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)(%s * 16.0));\n", v);
            break;
        case TK_LDBL:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)(%s * 16.0L));\n", v);
            break;
        case TK_V4I32:
            fprintf(f, "    h = hash_v4i32(h, %s);\n", v);
            break;
        case TK_V4F32:
            fprintf(f, "    h = hash_v4f32(h, %s);\n", v);
            break;
        case TK_HFA1F:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)(%s.a * 16.0f));\n", v);
            break;
        case TK_HFA2F:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)((%s.a + %s.b * 3.0f) * 16.0f));\n", v, v);
            break;
        case TK_HFA3F:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)((%s.a + %s.b * 3.0f + %s.c * 5.0f) * 16.0f));\n", v, v, v);
            break;
        case TK_HFA4F:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)((%s.a + %s.b * 3.0f + %s.c * 5.0f + %s.d * 7.0f) * 16.0f));\n", v, v, v, v);
            break;
        case TK_HFA2D:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)((%s.a + %s.b * 3.0) * 16.0));\n", v, v);
            break;
        case TK_HFA3D:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)((%s.a + %s.b * 3.0 + %s.c * 5.0) * 16.0));\n", v, v, v);
            break;
        case TK_HFA4D:
            fprintf(f, "    h = mix64(h, (uint64_t)(int64_t)((%s.a + %s.b * 3.0 + %s.c * 5.0 + %s.d * 7.0) * 16.0));\n", v, v, v, v);
            break;
        case TK_S1:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.b[0]);\n", v);
            break;
        case TK_S3:
            fprintf(f, "    h = mix_bytes(h, %s.b, 3u);\n", v);
            break;
        case TK_S5:
            fprintf(f, "    h = mix_bytes(h, %s.b, 5u);\n", v);
            break;
        case TK_S7:
            fprintf(f, "    h = mix_bytes(h, %s.b, 7u);\n", v);
            break;
        case TK_S7_PACK:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)(uint32_t)%s.b); h = mix64(h, (uint64_t)%s.c);\n", v, v, v);
            break;
        case TK_S8_BF:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)(int64_t)%s.b); h = mix64(h, (uint64_t)%s.c); h = mix64(h, (uint64_t)(int64_t)(%s.f * 16.0f));\n", v, v, v, v);
            break;
        case TK_S9:
            fprintf(f, "    h = mix_bytes(h, %s.b, 9u);\n", v);
            break;
        case TK_S12:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.x); h = mix64(h, (uint64_t)%s.y); h = mix64(h, (uint64_t)%s.z);\n", v, v, v);
            break;
        case TK_S13_PACK:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.tag); h = mix64(h, (uint64_t)%s.v); h = mix64(h, (uint64_t)(uint32_t)%s.tail);\n", v, v, v);
            break;
        case TK_S15:
            fprintf(f, "    h = mix_bytes(h, %s.b, 15u);\n", v);
            break;
        case TK_S16:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)%s.b);\n", v, v);
            break;
        case TK_S16_BF:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)%s.b); h = mix64(h, (uint64_t)%s.c); h = mix64(h, (uint64_t)%s.d);\n", v, v, v, v);
            break;
        case TK_S16_ALIGN:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)(int64_t)(%s.d * 16.0));\n", v, v);
            break;
        case TK_S17:
            fprintf(f, "    h = mix_bytes(h, %s.b, 17u);\n", v);
            break;
        case TK_S24:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)%s.b); h = mix64(h, (uint64_t)%s.c);\n", v, v, v);
            break;
        case TK_S32_BF:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.bf1); h = mix64(h, (uint64_t)%s.bf2); h = mix64(h, (uint64_t)%s.hi); h = mix64(h, (uint64_t)(int64_t)(%s.w * 16.0));\n", v, v, v, v);
            break;
        case TK_S32_ALIGN32:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.a); h = mix64(h, (uint64_t)(int64_t)(%s.b * 16.0)); h = mix64(h, (uint64_t)%s.c); h = mix64(h, (uint64_t)%s.d);\n", v, v, v, v);
            break;
        case TK_S48:
            fprintf(f, "    for (int _k = 0; _k < 6; _k++) { h = mix64(h, (uint64_t)%s.v[_k]); }\n", v);
            break;
        case TK_U8_MIX:
            fprintf(f, "    h = mix64(h, (uint64_t)%s.u);\n", v);
            break;
        case TK_U16_MIX:
            fprintf(f, "    h = mix_bytes(h, %s.raw, 16u);\n", v);
            break;
        case TK_U24_MIX:
            fprintf(f, "    h = mix_bytes(h, %s.raw, 24u);\n", v);
            break;
        case TK_FNPTR:
            fprintf(f, "    h = mix64(h, (uint64_t)%s((int32_t)(h & 0xfffu), (double)((h >> 4) & 31u) * 0.25));\n", v);
            break;
        default:
            break;
    }
}

static void emit_make_val(FILE *f, TyKind k, uint32_t seed) {
    int sv = (int)(seed % 97u) - 48;
    unsigned uv = (unsigned)(seed % 251u) + 1u;
    switch (k) {
        case TK_BOOL: fprintf(f, "(_Bool)%u", (unsigned)(seed & 1u)); break;
        case TK_I8: fprintf(f, "(int8_t)%d", sv); break;
        case TK_U16: fprintf(f, "(uint16_t)%uu", (unsigned)(seed % 60000u)); break;
        case TK_I32: fprintf(f, "(int32_t)%d", sv * 131 + (int)uv); break;
        case TK_U64: fprintf(f, "UINT64_C(%llu)", (unsigned long long)(seed * 0x102030405ULL + 7ULL)); break;
        case TK_I128: fprintf(f, "make_i128(INT64_C(%d), UINT64_C(%llu))", sv * 17, (unsigned long long)(seed * 0x102030405ULL + 11ULL)); break;
        case TK_U128: fprintf(f, "make_u128(UINT64_C(%u), UINT64_C(%llu))", uv * 29u, (unsigned long long)(seed * 0x102030407ULL + 13ULL)); break;
        case TK_F32: fprintf(f, "%.3ff", (double)(sv) * 0.25); break;
        case TK_F64: fprintf(f, "%.3f", (double)(sv) * 0.125); break;
        case TK_LDBL: fprintf(f, "%.3fL", (double)(sv) * 0.125); break;
        case TK_V4I32: fprintf(f, "make_v4i32(%d, %d, %d, %d)", sv, (int)uv, sv * 3 + 1, (int)uv - 17); break;
        case TK_V4F32: fprintf(f, "make_v4f32(%.2ff, %.2ff, %.2ff, %.2ff)", (double)sv * 0.5, (double)uv * 0.25, (double)(sv + 5) * 0.25, (double)(uv + 3) * 0.125); break;
        case TK_HFA1F: fprintf(f, "((Hfa1f){ %.2ff })", (double)sv * 0.5); break;
        case TK_HFA2F: fprintf(f, "((Hfa2f){ %.2ff, %.2ff })", (double)sv * 0.5, (double)uv * 0.25); break;
        case TK_HFA3F: fprintf(f, "((Hfa3f){ %.2ff, %.2ff, %.2ff })", (double)sv * 0.5, (double)uv * 0.25, (double)(sv + 3) * 0.5); break;
        case TK_HFA4F: fprintf(f, "((Hfa4f){ %.2ff, %.2ff, %.2ff, %.2ff })", (double)sv * 0.5, (double)uv * 0.25, (double)(sv + 3) * 0.5, (double)(uv + 1) * 0.125); break;
        case TK_HFA2D: fprintf(f, "((Hfa2d){ %.3f, %.3f })", (double)sv * 0.25, (double)uv * 0.125); break;
        case TK_HFA3D: fprintf(f, "((Hfa3d){ %.3f, %.3f, %.3f })", (double)sv * 0.25, (double)uv * 0.125, (double)(sv - 2) * 0.5); break;
        case TK_HFA4D: fprintf(f, "((Hfa4d){ %.3f, %.3f, %.3f, %.3f })", (double)sv * 0.25, (double)uv * 0.125, (double)(sv - 2) * 0.5, (double)(uv + 5) * 0.25); break;
        case TK_S1: fprintf(f, "((S1){ { %uu } })", uv & 0xffu); break;
        case TK_S3: fprintf(f, "((S3){ { %uu, %uu, %uu } })", uv & 0xffu, (uv + 1u) & 0xffu, (uv + 2u) & 0xffu); break;
        case TK_S5: fprintf(f, "((S5){ { %uu, %uu, %uu, %uu, %uu } })", uv & 0xffu, (uv + 3u) & 0xffu, (uv + 7u) & 0xffu, (uv + 11u) & 0xffu, (uv + 17u) & 0xffu); break;
        case TK_S7: fprintf(f, "((S7){ { %uu, %uu, %uu, %uu, %uu, %uu, %uu } })", uv & 0xffu, (uv + 2u) & 0xffu, (uv + 4u) & 0xffu, (uv + 6u) & 0xffu, (uv + 8u) & 0xffu, (uv + 10u) & 0xffu, (uv + 12u) & 0xffu); break;
        case TK_S7_PACK: fprintf(f, "((S7Pack){ %uu, %d, %uu })", uv & 0xffu, sv * 1009, (uv * 131u) & 0xffffu); break;
        case TK_S8_BF: fprintf(f, "((S8Bf){ %uu, %d, %uu, %.2ff })", uv & 7u, (sv & 15) - 8, (uv * 17u) & 0xfffu, (double)sv * 0.25); break;
        case TK_S9: fprintf(f, "((S9){ { %uu, %uu, %uu, %uu, %uu, %uu, %uu, %uu, %uu } })", uv & 0xffu, (uv + 1u) & 0xffu, (uv + 2u) & 0xffu, (uv + 3u) & 0xffu, (uv + 4u) & 0xffu, (uv + 5u) & 0xffu, (uv + 6u) & 0xffu, (uv + 7u) & 0xffu, (uv + 8u) & 0xffu); break;
        case TK_S12: fprintf(f, "((S12){ %d, %d, %d })", sv, sv * 3 + 1, sv * 5 - 2); break;
        case TK_S13_PACK: fprintf(f, "((S13Pack){ %uu, INT64_C(%d), %d })", uv & 0xffu, sv * 10007, sv * 7 - 5); break;
        case TK_S15: fprintf(f, "make_s15(%uu)", uv); break;
        case TK_S16: fprintf(f, "((S16){ INT64_C(%d), UINT64_C(%u) })", sv * 17, uv * 31u); break;
        case TK_S16_BF: fprintf(f, "((S16Bf){ UINT64_C(%u), UINT64_C(%u), INT64_C(%d), INT64_C(%d) })", uv * 1009u, uv * 7u, sv * 257, sv * 13); break;
        case TK_S16_ALIGN: fprintf(f, "((S16Align){ INT64_C(%d), %.3f })", sv * 19, (double)uv * 0.25); break;
        case TK_S17: fprintf(f, "make_s17(%uu)", uv); break;
        case TK_S24: fprintf(f, "((S24){ INT64_C(%d), INT64_C(%d), INT64_C(%d) })", sv, sv + 100, sv - 200); break;
        case TK_S32_BF: fprintf(f, "((S32Bf){ %uu, %d, INT64_C(%d), %.3f })", uv & 0x1fu, (sv & 0x3f) - 32, sv * 99, (double)uv * 0.5); break;
        case TK_S32_ALIGN32: fprintf(f, "((S32Align32){ INT64_C(%d), %.3f, INT64_C(%d), INT64_C(%d) })", sv * 23, (double)uv * 0.25, sv * 41, (int)uv * 53); break;
        case TK_S48: fprintf(f, "make_s48(%d)", sv); break;
        case TK_U8_MIX: fprintf(f, "make_u8mix(UINT64_C(%llu))", (unsigned long long)(seed * 0x11223344ULL + 5ULL)); break;
        case TK_U16_MIX: fprintf(f, "make_u16mix(INT64_C(%d), %.3f)", sv * 37, (double)uv * 0.125); break;
        case TK_U24_MIX: fprintf(f, "make_u24mix(%uu)", uv); break;
        case TK_FNPTR: fprintf(f, "host_cb"); break;
        default: fprintf(f, "0"); break;
    }
}

static void emit_ret_from_hash(FILE *f, TyKind k) {
    switch (k) {
        case TK_BOOL: fprintf(f, "    return (_Bool)(h & 1u);\n"); break;
        case TK_I8: fprintf(f, "    return (int8_t)(h & 0x7fu);\n"); break;
        case TK_U16: fprintf(f, "    return (uint16_t)(h & 0xffffu);\n"); break;
        case TK_I32: fprintf(f, "    return (int32_t)(h & 0x7fffffffu);\n"); break;
        case TK_U64: fprintf(f, "    return h;\n"); break;
        case TK_I128: fprintf(f, "    return make_i128((int64_t)(h >> 13), h ^ UINT64_C(0x55aa55aa55aa55aa));\n"); break;
        case TK_U128: fprintf(f, "    return make_u128(h >> 7, h * UINT64_C(0x9e3779b97f4a7c15));\n"); break;
        case TK_F32: fprintf(f, "    return (float)((int32_t)(h & 0x3ffu) - 512) * 0.25f;\n"); break;
        case TK_F64: fprintf(f, "    return (double)((int32_t)(h & 0x7ffu) - 1024) * 0.125;\n"); break;
        case TK_LDBL: fprintf(f, "    return (long double)((int32_t)(h & 0x7ffu) - 1024) * 0.125L;\n"); break;
        case TK_V4I32: fprintf(f, "    return make_v4i32((int32_t)(h & 0xffffu), (int32_t)((h >> 16) & 0xffffu), (int32_t)((h >> 32) & 0xffffu), (int32_t)((h >> 48) & 0xffffu));\n"); break;
        case TK_V4F32: fprintf(f, "    return make_v4f32((float)(h & 255u) * 0.25f, (float)((h >> 8) & 255u) * 0.25f, (float)((h >> 16) & 255u) * 0.25f, (float)((h >> 24) & 255u) * 0.25f);\n"); break;
        case TK_HFA1F: fprintf(f, "    return (Hfa1f){ (float)(h & 255u) * 0.25f };\n"); break;
        case TK_HFA2F: fprintf(f, "    return (Hfa2f){ (float)(h & 255u) * 0.25f, (float)((h >> 8) & 255u) * 0.25f };\n"); break;
        case TK_HFA3F: fprintf(f, "    return (Hfa3f){ (float)(h & 255u) * 0.25f, (float)((h >> 8) & 255u) * 0.25f, (float)((h >> 16) & 255u) * 0.25f };\n"); break;
        case TK_HFA4F: fprintf(f, "    return (Hfa4f){ (float)(h & 255u) * 0.25f, (float)((h >> 8) & 255u) * 0.25f, (float)((h >> 16) & 255u) * 0.25f, (float)((h >> 24) & 255u) * 0.25f };\n"); break;
        case TK_HFA2D: fprintf(f, "    return (Hfa2d){ (double)(h & 255u) * 0.25, (double)((h >> 8) & 255u) * 0.125 };\n"); break;
        case TK_HFA3D: fprintf(f, "    return (Hfa3d){ (double)(h & 255u) * 0.25, (double)((h >> 8) & 255u) * 0.125, (double)((h >> 16) & 255u) * 0.5 };\n"); break;
        case TK_HFA4D: fprintf(f, "    return (Hfa4d){ (double)(h & 255u) * 0.25, (double)((h >> 8) & 255u) * 0.125, (double)((h >> 16) & 255u) * 0.5, (double)((h >> 24) & 255u) * 0.25 };\n"); break;
        case TK_S1: fprintf(f, "    return (S1){ { (uint8_t)(h & 0xffu) } };\n"); break;
        case TK_S3: fprintf(f, "    return (S3){ { (uint8_t)(h & 0xffu), (uint8_t)((h >> 8) & 0xffu), (uint8_t)((h >> 16) & 0xffu) } };\n"); break;
        case TK_S5: fprintf(f, "    return (S5){ { (uint8_t)(h & 0xffu), (uint8_t)((h >> 8) & 0xffu), (uint8_t)((h >> 16) & 0xffu), (uint8_t)((h >> 24) & 0xffu), (uint8_t)((h >> 32) & 0xffu) } };\n"); break;
        case TK_S7: fprintf(f, "    return (S7){ { (uint8_t)(h & 0xffu), (uint8_t)((h >> 8) & 0xffu), (uint8_t)((h >> 16) & 0xffu), (uint8_t)((h >> 24) & 0xffu), (uint8_t)((h >> 32) & 0xffu), (uint8_t)((h >> 40) & 0xffu), (uint8_t)((h >> 48) & 0xffu) } };\n"); break;
        case TK_S7_PACK: fprintf(f, "    return (S7Pack){ (uint8_t)(h & 0xffu), (int32_t)((h >> 8) & 0xffffffffu), (uint16_t)((h >> 40) & 0xffffu) };\n"); break;
        case TK_S8_BF: fprintf(f, "    return (S8Bf){ (unsigned)(h & 7u), (int)((h >> 3) & 15u) - 8, (unsigned)((h >> 7) & 0xfffu), (float)((h >> 19) & 127u) * 0.25f };\n"); break;
        case TK_S9: fprintf(f, "    return (S9){ { (uint8_t)(h & 0xffu), (uint8_t)((h >> 8) & 0xffu), (uint8_t)((h >> 16) & 0xffu), (uint8_t)((h >> 24) & 0xffu), (uint8_t)((h >> 32) & 0xffu), (uint8_t)((h >> 40) & 0xffu), (uint8_t)((h >> 48) & 0xffu), (uint8_t)((h >> 56) & 0xffu), (uint8_t)((h ^ 0x5au) & 0xffu) } };\n"); break;
        case TK_S12: fprintf(f, "    return (S12){ (int32_t)(h & 0xffffu), (int32_t)((h >> 16) & 0xffffu), (int32_t)((h >> 32) & 0xffffu) };\n"); break;
        case TK_S13_PACK: fprintf(f, "    return (S13Pack){ (uint8_t)(h & 0xffu), (int64_t)(h >> 3), (int32_t)((h >> 17) & 0xffffffffu) };\n"); break;
        case TK_S15: fprintf(f, "    return make_s15((unsigned)(h & 0xffu));\n"); break;
        case TK_S16: fprintf(f, "    return (S16){ (int64_t)(h & 0xffffffffu), h >> 17 };\n"); break;
        case TK_S16_BF: fprintf(f, "    return (S16Bf){ h & UINT64_C(0xffffffffff), (h >> 40) & 0xffffffu, (int64_t)((h >> 12) & UINT64_C(0xffffffffffff)), (int64_t)(int16_t)(h >> 48) };\n"); break;
        case TK_S16_ALIGN: fprintf(f, "    return (S16Align){ (int64_t)(h & 0xffffffffu), (double)((h >> 8) & 255u) * 0.25 };\n"); break;
        case TK_S17: fprintf(f, "    return make_s17((unsigned)(h & 0xffu));\n"); break;
        case TK_S24: fprintf(f, "    return (S24){ (int64_t)(h & 0xffffffu), (int64_t)((h >> 12) & 0xffffffu), (int64_t)((h >> 24) & 0xffffffu) };\n"); break;
        case TK_S32_BF: fprintf(f, "    return (S32Bf){ (unsigned)(h & 0x1fu), (int)((h >> 5) & 0x1fu) - 16, (int64_t)(h >> 10), (double)((h >> 3) & 127u) * 0.25 };\n"); break;
        case TK_S32_ALIGN32: fprintf(f, "    return (S32Align32){ (int64_t)(h & 0xffffffffu), (double)((h >> 8) & 255u) * 0.25, (int64_t)(h >> 16), (int64_t)(h ^ 0x12345u) };\n"); break;
        case TK_S48: fprintf(f, "    return make_s48((int)(h & 0x3ffu));\n"); break;
        case TK_U8_MIX: fprintf(f, "    return make_u8mix(h);\n"); break;
        case TK_U16_MIX: fprintf(f, "    return make_u16mix((int64_t)(h >> 9), (double)((h >> 4) & 255u) * 0.25);\n"); break;
        case TK_U24_MIX: fprintf(f, "    return make_u24mix((unsigned)(h & 0xffu));\n"); break;
        default: fprintf(f, "    return (int32_t)(h & 0x7fffffffu);\n"); break;
    }
}

int main(int argc, char **argv) {
    const char *out_dir = (argc > 1) ? argv[1] : "/tmp/abi_fuzz";
    int n_funcs = (argc > 2) ? atoi(argv[2]) : 220;
    if (n_funcs < 200) { n_funcs = 200; }
    if (argc > 3) {
        g_rng = (uint64_t)strtoull(argv[3], NULL, 10);
        if (g_rng == 0u) { g_rng = 0x9e3779b97f4a7c15ULL; }
    }

    char hpath[512], apath[512], bpath[512];
    (void)snprintf(hpath, sizeof(hpath), "%s/abi_fuzz.h", out_dir);
    (void)snprintf(apath, sizeof(apath), "%s/abi_fuzz_a.c", out_dir);
    (void)snprintf(bpath, sizeof(bpath), "%s/abi_fuzz_b.c", out_dir);

    FILE *fh = fopen(hpath, "wb");
    FILE *fa = fopen(apath, "wb");
    FILE *fb = fopen(bpath, "wb");
    if (!fh || !fa || !fb) {
        fprintf(stderr, "abi_fuzz_gen: failed to open output files in %s\n", out_dir);
        return 1;
    }

    fprintf(fh,
        "#ifndef ABI_FUZZ_H\n#define ABI_FUZZ_H\n"
        "#include <stdalign.h>\n#include <stdarg.h>\n#include <stdbool.h>\n#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n\n"
        "__extension__ typedef __int128 AbiI128;\n"
        "__extension__ typedef unsigned __int128 AbiU128;\n"
        "__extension__ typedef int32_t V4I32 __attribute__((vector_size(16)));\n"
        "__extension__ typedef float V4F32 __attribute__((vector_size(16)));\n"
        "typedef int64_t (*CbFn)(int32_t, double);\n"
        "typedef struct { float a; } Hfa1f;\n"
        "typedef struct { float a, b; } Hfa2f;\n"
        "typedef struct { float a, b, c; } Hfa3f;\n"
        "typedef struct { float a, b, c, d; } Hfa4f;\n"
        "typedef struct { double a, b; } Hfa2d;\n"
        "typedef struct { double a, b, c; } Hfa3d;\n"
        "typedef struct { double a, b, c, d; } Hfa4d;\n"
        "typedef struct { uint8_t b[1]; } S1;\n"
        "typedef struct { uint8_t b[3]; } S3;\n"
        "typedef struct { uint8_t b[5]; } S5;\n"
        "typedef struct { uint8_t b[7]; } S7;\n"
        "typedef struct __attribute__((packed)) { uint8_t a; int32_t b; uint16_t c; } S7Pack;\n"
        "typedef struct { unsigned a : 3; signed b : 5; unsigned c : 12; float f; } S8Bf;\n"
        "typedef struct { uint8_t b[9]; } S9;\n"
        "typedef struct { int32_t x, y, z; } S12;\n"
        "typedef struct __attribute__((packed)) { uint8_t tag; int64_t v; int32_t tail; } S13Pack;\n"
        "typedef struct { uint8_t b[15]; } S15;\n"
        "typedef struct { int64_t a; uint64_t b; } S16;\n"
        "typedef struct { uint64_t a : 40; uint64_t b : 24; int64_t c : 48; int64_t d : 16; } S16Bf;\n"
        "typedef struct { alignas(16) int64_t a; double d; } S16Align;\n"
        "typedef struct { uint8_t b[17]; } S17;\n"
        "typedef struct { int64_t a, b, c; } S24;\n"
        "typedef struct { unsigned bf1 : 5; signed bf2 : 7; int64_t hi; double w; } S32Bf;\n"
        "typedef struct { alignas(32) int64_t a; double b; int64_t c; int64_t d; } S32Align32;\n"
        "typedef struct { int64_t v[6]; } S48;\n"
        "typedef union { uint64_t u; double d; uint8_t raw[8]; } U8Mix;\n"
        "typedef union { struct { int64_t a; double b; } s; uint8_t raw[16]; } U16Mix;\n"
        "typedef union { struct { int64_t a; double b; int64_t c; } s; uint8_t raw[24]; } U24Mix;\n\n"
        "_Static_assert(sizeof(S1) == 1u && sizeof(S3) == 3u && sizeof(S5) == 5u, \"odd sizes\");\n"
        "_Static_assert(sizeof(S7) == 7u && sizeof(S7Pack) == 7u && sizeof(S8Bf) == 8u, \"pack/bf sizes\");\n"
        "_Static_assert(sizeof(S9) == 9u && sizeof(S12) == 12u && sizeof(S13Pack) == 13u, \"odd/pack sizes\");\n"
        "_Static_assert(sizeof(S15) == 15u && sizeof(S16) == 16u && sizeof(S16Bf) == 16u && sizeof(S17) == 17u, \"sizes\");\n"
        "_Static_assert(sizeof(S24) == 24u && sizeof(S32Align32) == 32u && sizeof(S48) == 48u, \"sizes\");\n"
        "_Static_assert(alignof(S16Align) == 16u && alignof(S32Align32) == 32u, \"alignas\");\n"
        "_Static_assert(sizeof(U8Mix) == 8u && sizeof(U16Mix) == 16u && sizeof(U24Mix) == 24u, \"union sizes\");\n"
        "_Static_assert(sizeof(V4I32) == 16u && sizeof(V4F32) == 16u, \"vec sizes\");\n\n"
        "static inline uint64_t mix64(uint64_t h, uint64_t x) {\n"
        "    h ^= x + UINT64_C(0x9e3779b97f4a7c15) + (h << 6) + (h >> 2);\n"
        "    return h;\n"
        "}\n"
        "static inline uint64_t mix_bytes(uint64_t h, const uint8_t *p, size_t n) {\n"
        "    for (size_t i = 0u; i < n; i++) { h = mix64(h, (uint64_t)p[i]); }\n"
        "    return h;\n"
        "}\n"
        "static inline AbiI128 make_i128(int64_t hi, uint64_t lo) {\n"
        "    return (AbiI128)(((AbiU128)(uint64_t)hi << 64) | (AbiU128)lo);\n"
        "}\n"
        "static inline AbiU128 make_u128(uint64_t hi, uint64_t lo) {\n"
        "    return ((AbiU128)hi << 64) | (AbiU128)lo;\n"
        "}\n"
        "static inline V4I32 make_v4i32(int32_t a, int32_t b, int32_t c, int32_t d) {\n"
        "    int32_t tmp[4] = { a, b, c, d }; V4I32 v; memcpy(&v, tmp, 16u); return v;\n"
        "}\n"
        "static inline uint64_t hash_v4i32(uint64_t h, V4I32 v) {\n"
        "    int32_t tmp[4]; memcpy(tmp, &v, 16u);\n"
        "    for (int i = 0; i < 4; i++) { h = mix64(h, (uint64_t)(uint32_t)tmp[i]); }\n"
        "    return h;\n"
        "}\n"
        "static inline V4F32 make_v4f32(float a, float b, float c, float d) {\n"
        "    float tmp[4] = { a, b, c, d }; V4F32 v; memcpy(&v, tmp, 16u); return v;\n"
        "}\n"
        "static inline uint64_t hash_v4f32(uint64_t h, V4F32 v) {\n"
        "    float tmp[4]; memcpy(tmp, &v, 16u);\n"
        "    for (int i = 0; i < 4; i++) { h = mix64(h, (uint64_t)(int64_t)(tmp[i] * 16.0f)); }\n"
        "    return h;\n"
        "}\n"
        "static inline U8Mix make_u8mix(uint64_t u) { U8Mix x; x.u = u; return x; }\n"
        "static inline U16Mix make_u16mix(int64_t a, double b) {\n"
        "    U16Mix x; memset(&x, 0, sizeof(x)); x.s.a = a; x.s.b = b; return x;\n"
        "}\n"
        "static inline U24Mix make_u24mix(unsigned u) {\n"
        "    U24Mix x; for (int i = 0; i < 24; i++) { x.raw[i] = (uint8_t)((u + (unsigned)i * 5u) & 0xffu); } return x;\n"
        "}\n"
        "static inline S15 make_s15(unsigned u) {\n"
        "    S15 s; for (int i = 0; i < 15; i++) { s.b[i] = (uint8_t)((u + (unsigned)i * 7u) & 0xffu); } return s;\n"
        "}\n"
        "static inline S17 make_s17(unsigned u) {\n"
        "    S17 s; for (int i = 0; i < 17; i++) { s.b[i] = (uint8_t)((u + (unsigned)i * 11u) & 0xffu); } return s;\n"
        "}\n"
        "static inline S48 make_s48(int v) {\n"
        "    S48 s; for (int i = 0; i < 6; i++) { s.v[i] = (int64_t)(v * (i + 1) + i * 13); } return s;\n"
        "}\n"
        "int64_t host_cb(int32_t x, double d);\n\n"
    );

    fprintf(fa,
        "#include \"abi_fuzz.h\"\n#include <stdio.h>\n\n"
        "int64_t host_cb(int32_t x, double d) {\n"
        "    return (int64_t)x * 13 + (int64_t)(d * 8.0);\n"
        "}\n\n"
        "int main(void) {\n"
        "    uint64_t total = UINT64_C(0x123456789abcdef0);\n"
    );

    fprintf(fb, "#include \"abi_fuzz.h\"\n\n");

    for (int fi = 0; fi < n_funcs; fi++) {
        bool is_va = ((fi % 15) == 14);
        TyKind ret_k = is_va ? TK_U64 : (TyKind)(rng_next() % (uint64_t)(TK_COUNT - 1));
        int nargs = is_va ? (1 + (int)(rng_next() % 5u)) : (int)(rng_next() % 21u);
        int nva = is_va ? (1 + (int)(rng_next() % 10u)) : 0;

        TyKind args[24];
        for (int a = 0; a < nargs; a++) {
            args[a] = (TyKind)(rng_next() % (uint64_t)TK_COUNT);
        }
        /* ISO C11 7.16.1.4p4: last named param before '...' must not undergo default promotion */
        if (is_va) {
            TyKind last_k = args[nargs - 1];
            if (last_k == TK_BOOL || last_k == TK_I8 || last_k == TK_U16 || last_k == TK_F32) {
                args[nargs - 1] = TK_I32;
            }
        }
        /* Signature in header + callee file B */
        fprintf(fh, "%s abi_fn_%d(", ty_name(ret_k), fi);
        fprintf(fb, "%s abi_fn_%d(", ty_name(ret_k), fi);
        if (nargs == 0 && !is_va) {
            fprintf(fh, "void");
            fprintf(fb, "void");
        } else {
            for (int a = 0; a < nargs; a++) {
                if (a > 0) { fprintf(fh, ", "); fprintf(fb, ", "); }
                fprintf(fh, "%s a%d", ty_name(args[a]), a);
                fprintf(fb, "%s a%d", ty_name(args[a]), a);
            }
            if (is_va) {
                fprintf(fh, ", ...");
                fprintf(fb, ", ...");
            }
        }
        fprintf(fh, ");\n");
        fprintf(fb, ") {\n    uint64_t h = UINT64_C(%llu);\n",
                (unsigned long long)((uint64_t)(fi + 1) * 0x1111111111ULL));

        for (int a = 0; a < nargs; a++) {
            char vname[16];
            (void)snprintf(vname, sizeof(vname), "a%d", a);
            emit_hash_arg(fb, args[a], vname);
        }

        /* Variadic body + caller arguments (scalars + struct-by-value va_arg!) */
        int va_kinds[12];
        if (is_va) {
            fprintf(fb, "    va_list ap;\n    va_start(ap, a%d);\n", nargs - 1);
            for (int v = 0; v < nva; v++) {
                int vk = (int)(rng_next() % 7u);
                va_kinds[v] = vk;
                if (vk == 0) {
                    fprintf(fb, "    { int32_t _x = va_arg(ap, int32_t); h = mix64(h, (uint64_t)_x); }\n");
                } else if (vk == 1) {
                    fprintf(fb, "    { int64_t _x = va_arg(ap, int64_t); h = mix64(h, (uint64_t)_x); }\n");
                } else if (vk == 2) {
                    fprintf(fb, "    { double _x = va_arg(ap, double); h = mix64(h, (uint64_t)(int64_t)(_x * 16.0)); }\n");
                } else if (vk == 3) {
                    fprintf(fb, "    { S12 _x = va_arg(ap, S12); h = mix64(h, (uint64_t)_x.x); h = mix64(h, (uint64_t)_x.y); h = mix64(h, (uint64_t)_x.z); }\n");
                } else if (vk == 4) {
                    fprintf(fb, "    { S16 _x = va_arg(ap, S16); h = mix64(h, (uint64_t)_x.a); h = mix64(h, (uint64_t)_x.b); }\n");
                } else if (vk == 5) {
                    fprintf(fb, "    { Hfa2d _x = va_arg(ap, Hfa2d); h = mix64(h, (uint64_t)(int64_t)((_x.a + _x.b * 3.0) * 16.0)); }\n");
                } else {
                    fprintf(fb, "    { S24 _x = va_arg(ap, S24); h = mix64(h, (uint64_t)_x.a); h = mix64(h, (uint64_t)_x.b); h = mix64(h, (uint64_t)_x.c); }\n");
                }
            }
            fprintf(fb, "    va_end(ap);\n");
        }
        emit_ret_from_hash(fb, ret_k);
        fprintf(fb, "}\n\n");

        /* Call site in file A */
        fprintf(fa, "    {\n        %s _r = abi_fn_%d(", ty_name(ret_k), fi);
        for (int a = 0; a < nargs; a++) {
            if (a > 0) { fprintf(fa, ", "); }
            emit_make_val(fa, args[a], (uint32_t)(fi * 31 + a * 7 + 1));
        }
        if (is_va) {
            for (int v = 0; v < nva; v++) {
                fprintf(fa, ", ");
                if (va_kinds[v] == 0) {
                    fprintf(fa, "(int32_t)%d", (fi + v * 17) - 50);
                } else if (va_kinds[v] == 1) {
                    fprintf(fa, "INT64_C(%lld)", (long long)(fi * 100003LL + v * 97LL));
                } else if (va_kinds[v] == 2) {
                    fprintf(fa, "%.3f", (double)((fi + v) % 41 - 20) * 0.25);
                } else if (va_kinds[v] == 3) {
                    emit_make_val(fa, TK_S12, (uint32_t)(fi * 19 + v * 11 + 3));
                } else if (va_kinds[v] == 4) {
                    emit_make_val(fa, TK_S16, (uint32_t)(fi * 23 + v * 13 + 5));
                } else if (va_kinds[v] == 5) {
                    emit_make_val(fa, TK_HFA2D, (uint32_t)(fi * 29 + v * 17 + 7));
                } else {
                    emit_make_val(fa, TK_S24, (uint32_t)(fi * 37 + v * 19 + 9));
                }
            }
        }
        fprintf(fa, ");\n        uint64_t h = total;\n");
        emit_hash_arg(fa, ret_k, "_r");
        fprintf(fa, "        total = h;\n    }\n");
    }

    fprintf(fh, "\n#endif\n");
    fprintf(fa, "    printf(\"abi_fuzz_%d=0x%%016llx\\n\", (unsigned long long)total);\n    return 0;\n}\n", n_funcs);

    fclose(fh);
    fclose(fa);
    fclose(fb);
    return 0;
}
