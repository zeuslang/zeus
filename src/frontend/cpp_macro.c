#include "frontend/cpp_internal.h"

static bool hs_contains(const HideSet *hs, ZeusStr name) {
    for (const HideSet *cur = hs; cur != NULL; cur = cur->next) {
        if (cur->name.ptr == name.ptr) {
            return true;
        }
    }
    return false;
}

static HideSet *hs_add(ZeusArena *arena, HideSet *hs, ZeusStr name) {
    if (hs_contains(hs, name)) {
        return hs;
    }
    HideSet *n = ZEUS_ARENA_NEW(arena, HideSet);
    ZEUS_ASSERT(n != NULL);
    n->name = name;
    n->next = hs;
    return n;
}

static HideSet *hs_intersect(ZeusArena *arena, const HideSet *a, const HideSet *b) {
    HideSet *res = NULL;
    for (const HideSet *cur = a; cur != NULL; cur = cur->next) {
        if (hs_contains(b, cur->name)) {
            res = hs_add(arena, res, cur->name);
        }
    }
    return res;
}

/* ---------- Character classification & PP Lexing ---------- */


bool pp_macros_identical(const PpMacro *a, const PpMacro *b) {
    if (a->is_func_like != b->is_func_like || a->is_variadic != b->is_variadic ||
        a->param_count != b->param_count || a->va_name.ptr != b->va_name.ptr) {
        return false;
    }
    for (uint32_t i = 0u; i < a->param_count; i++) {
        if (a->params[i].ptr != b->params[i].ptr) { return false; }
    }
    const PpTok *ta = a->body;
    const PpTok *tb = b->body;
    while (ta != NULL && tb != NULL) {
        if (ta->kind != tb->kind || ta->raw_len != tb->raw_len ||
            memcmp(ta->raw, tb->raw, ta->raw_len) != 0) {
            return false;
        }
        ta = ta->next;
        tb = tb->next;
    }
    return ta == NULL && tb == NULL;
}


PpMacro *cpp_define_macro_obj(CppState *cpp, ZeusStr name) {
    cpp->macro_epoch++;
    uint32_t b = name.hash & (CPP_MACRO_BUCKETS - 1u);
    for (PpMacro *m = cpp->buckets[b]; m != NULL; m = m->next) {
        if (m->name.ptr == name.ptr) {
            PpMacro *next = m->next;
            memset(m, 0, sizeof(*m));
            m->name = name;
            m->def_trace_id = UINT32_MAX;
            m->next = next;
            return m;
        }
    }
    PpMacro *m = ZEUS_ARENA_NEW(cpp->arena, PpMacro);
    ZEUS_ASSERT(m != NULL);
    m->name = name;
    m->def_trace_id = UINT32_MAX;
    m->next = cpp->buckets[b];
    cpp->buckets[b] = m;
    cpp->macro_bits[b >> 6] |= (UINT64_C(1) << (b & 63u));
    if (name.len == 1u && (unsigned char)name.ptr[0] < 128u) {
        unsigned char c0 = (unsigned char)name.ptr[0];
        cpp->single_macro_bits[c0 >> 6] |= (UINT64_C(1) << (c0 & 63u));
    }
    return m;
}

void cpp_undef_macro(CppState *cpp, ZeusStr name) {
    cpp->macro_epoch++;
    uint32_t b = name.hash & (CPP_MACRO_BUCKETS - 1u);
    PpMacro **pp = &cpp->buckets[b];
    while (*pp != NULL) {
        if ((*pp)->name.ptr == name.ptr) {
            *pp = (*pp)->next;
            if (cpp->buckets[b] == NULL) {
                cpp->macro_bits[b >> 6] &= ~(UINT64_C(1) << (b & 63u));
            }
            if (name.len == 1u && (unsigned char)name.ptr[0] < 128u) {
                unsigned char c0 = (unsigned char)name.ptr[0];
                cpp->single_macro_bits[c0 >> 6] &= ~(UINT64_C(1) << (c0 & 63u));
            }
            return;
        }
        pp = &(*pp)->next;
    }
}

void cpp_define_str(CppState *cpp, const char *name, const char *val) {
    ZeusStr interned = zeus_intern(cpp->interner, name);
    PpMacro *m = cpp_define_macro_obj(cpp, interned);
    if (val != NULL && val[0] != '\0') {
        size_t vlen = strlen(val);
        char *owned = zeus_arena_strndup(cpp->arena, val, vlen);
        m->body = pp_lex_buffer(cpp, "<predefined>", owned, vlen);
        if (m->body != NULL) {
            m->body->at_bol = false;
            m->body->has_space = false;
        }
    }
}

void cpp_define_simple_num(CppState *cpp, const char *name, const char *val_lit) {
    ZeusStr interned = zeus_intern(cpp->interner, name);
    PpMacro *m = cpp_define_macro_obj(cpp, interned);
    PpTok *tok = pp_alloc_tok(cpp);
    memset(tok, 0, sizeof(*tok));
    tok->kind = PP_NUMBER;
    tok->raw = val_lit;
    tok->raw_len = (uint32_t)strlen(val_lit);
    tok->loc.filename = "<predefined>";
    tok->loc.line = 1u;
    tok->loc.col = 1u;
    m->body = tok;
}

void cpp_define_u64(CppState *cpp, const char *name, uint64_t val) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%llu", (unsigned long long)val);
    size_t len = (n > 0) ? (size_t)n : 1u;
    char *owned = zeus_arena_strndup(cpp->arena, buf, len);
    cpp_define_simple_num(cpp, name, owned);
}

void cpp_init_predefined(CppState *cpp) {
    /* Populate 512-bit L1 keyword bloom filter for fast O(1) non-keyword rejection */
    static const char *const k_c11_kws[] = {
        "if", "do", "int", "for", "auto", "char", "case", "else", "enum", "goto", "long", "void",
        "break", "const", "float", "short", "union", "while", "_Bool", "double", "extern",
        "inline", "return", "static", "struct", "sizeof", "signed", "switch", "default",
        "typedef", "continue", "register", "restrict", "unsigned", "volatile", "_Alignas",
        "_Alignof", "_Atomic", "_Generic", "_Noreturn", "_Static_assert", "_Thread_local"
    };
    for (size_t ki = 0u; ki < sizeof(k_c11_kws) / sizeof(k_c11_kws[0]); ki++) {
        uint32_t kh = zeus_hash_bytes_inline(k_c11_kws[ki], strlen(k_c11_kws[ki]));
        cpp->kw_bits[(kh >> 6) & 7u] |= (UINT64_C(1) << (kh & 63u));
    }
    if (cpp->c23_mode) {
        static const char *const k_c23_kws[] = {
            "bool", "true", "false", "nullptr", "typeof", "typeof_unqual",
            "alignas", "alignof", "constexpr", "thread_local", "static_assert"
        };
        for (size_t ki = 0u; ki < sizeof(k_c23_kws) / sizeof(k_c23_kws[0]); ki++) {
            uint32_t kh = zeus_hash_bytes_inline(k_c23_kws[ki], strlen(k_c23_kws[ki]));
            cpp->kw_bits[(kh >> 6) & 7u] |= (UINT64_C(1) << (kh & 63u));
        }
    }

    /* Strict ISO C11 / opt-in ISO C23 conformance macros */
    cpp_define_simple_num(cpp, "__STDC__", "1");
    cpp_define_simple_num(cpp, "__STDC_VERSION__", cpp->c23_mode ? "202311L" : "201112L");
    if (cpp->c23_mode) {
        cpp_define_simple_num(cpp, "__STDC_EMBED_NOT_FOUND__", "0");
        cpp_define_simple_num(cpp, "__STDC_EMBED_FOUND__", "1");
        cpp_define_simple_num(cpp, "__STDC_EMBED_EMPTY__", "2");
    }
    cpp_define_simple_num(cpp, "__STDC_HOSTED__", "1");
    cpp_define_simple_num(cpp, "__STDC_NO_VLA__", "1");
    cpp_define_simple_num(cpp, "__STDC_NO_COMPLEX__", "1");
    cpp_define_simple_num(cpp, "__STDC_NO_THREADS__", "1");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_BOOL_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_CHAR_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_CHAR16_T_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_CHAR32_T_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_WCHAR_T_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_SHORT_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_INT_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_LONG_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_LLONG_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__GCC_ATOMIC_POINTER_LOCK_FREE", "2");
    cpp_define_simple_num(cpp, "__ATOMIC_RELAXED", "0");
    cpp_define_simple_num(cpp, "__ATOMIC_CONSUME", "1");
    cpp_define_simple_num(cpp, "__ATOMIC_ACQUIRE", "2");
    cpp_define_simple_num(cpp, "__ATOMIC_RELEASE", "3");
    cpp_define_simple_num(cpp, "__ATOMIC_ACQ_REL", "4");
    cpp_define_simple_num(cpp, "__ATOMIC_SEQ_CST", "5");
    cpp_define_simple_num(cpp, "__ZEUS__", "1");
    if (cpp->opts != NULL && cpp->opts->safec_mode) {
        cpp_define_simple_num(cpp, "__SAFE_C__", "1");
    }

    /* Target-parameterized macros (zero host #ifdef!) */
    const ZeusTarget *t = cpp->target;
    cpp_define_u64(cpp, "__SIZEOF_POINTER__", t->ptr_size);
    cpp_define_u64(cpp, "__SIZEOF_LONG__", t->long_size);
    cpp_define_u64(cpp, "__SIZEOF_WCHAR_T__", t->wchar_size);
    cpp_define_u64(cpp, "__SIZEOF_LONG_DOUBLE__", t->long_double_size);
    cpp_define_simple_num(cpp, "__SIZEOF_SHORT__", "2");
    cpp_define_simple_num(cpp, "__SIZEOF_INT__", "4");
    cpp_define_simple_num(cpp, "__SIZEOF_LONG_LONG__", "8");
    if (t->ptr_size == 8u || t->arch == ZEUS_ARCH_WASM32) {
        cpp_define_simple_num(cpp, "__SIZEOF_INT128__", "16");
    }
    cpp_define_simple_num(cpp, "__SIZEOF_FLOAT__", "4");
    cpp_define_simple_num(cpp, "__SIZEOF_DOUBLE__", "8");
    cpp_define_simple_num(cpp, "__ORDER_LITTLE_ENDIAN__", "1234");
    cpp_define_simple_num(cpp, "__ORDER_BIG_ENDIAN__", "4321");
    cpp_define_simple_num(cpp, "__BYTE_ORDER__", "1234");
    cpp_define_simple_num(cpp, "__LITTLE_ENDIAN__", "1");
    cpp_define_simple_num(cpp, "__CHAR_BIT__", "8");
    cpp_define_simple_num(cpp, "__SCHAR_MAX__", "127");
    cpp_define_simple_num(cpp, "__SHRT_MAX__", "32767");
    cpp_define_simple_num(cpp, "__INT_MAX__", "2147483647");
    cpp_define_simple_num(cpp, "__LONG_LONG_MAX__", "9223372036854775807LL");
    cpp_define_str(cpp, "__INT8_TYPE__", "signed char");
    cpp_define_str(cpp, "__UINT8_TYPE__", "unsigned char");
    cpp_define_str(cpp, "__INT16_TYPE__", "short");
    cpp_define_str(cpp, "__UINT16_TYPE__", "unsigned short");
    cpp_define_str(cpp, "__INT32_TYPE__", "int");
    cpp_define_str(cpp, "__UINT32_TYPE__", "unsigned int");
    cpp_define_str(cpp, "__INT64_TYPE__", t->long_size == 8u ? "long" : "long long");
    cpp_define_str(cpp, "__UINT64_TYPE__", t->long_size == 8u ? "unsigned long" : "unsigned long long");
    cpp_define_str(cpp, "__INT_LEAST8_TYPE__", "signed char");
    cpp_define_str(cpp, "__UINT_LEAST8_TYPE__", "unsigned char");
    cpp_define_str(cpp, "__INT_LEAST16_TYPE__", "short");
    cpp_define_str(cpp, "__UINT_LEAST16_TYPE__", "unsigned short");
    cpp_define_str(cpp, "__INT_LEAST32_TYPE__", "int");
    cpp_define_str(cpp, "__UINT_LEAST32_TYPE__", "unsigned int");
    cpp_define_str(cpp, "__INT_LEAST64_TYPE__", t->long_size == 8u ? "long" : "long long");
    cpp_define_str(cpp, "__UINT_LEAST64_TYPE__", t->long_size == 8u ? "unsigned long" : "unsigned long long");
    cpp_define_str(cpp, "__INT_FAST8_TYPE__", "signed char");
    cpp_define_str(cpp, "__UINT_FAST8_TYPE__", "unsigned char");
    cpp_define_str(cpp, "__INT_FAST16_TYPE__", "short");
    cpp_define_str(cpp, "__UINT_FAST16_TYPE__", "unsigned short");
    cpp_define_str(cpp, "__INT_FAST32_TYPE__", "int");
    cpp_define_str(cpp, "__UINT_FAST32_TYPE__", "unsigned int");
    cpp_define_str(cpp, "__INT_FAST64_TYPE__", t->long_size == 8u ? "long" : "long long");
    cpp_define_str(cpp, "__UINT_FAST64_TYPE__", t->long_size == 8u ? "unsigned long" : "unsigned long long");
    cpp_define_str(cpp, "__INTMAX_TYPE__", t->long_size == 8u ? "long" : "long long");
    cpp_define_str(cpp, "__UINTMAX_TYPE__", t->long_size == 8u ? "unsigned long" : "unsigned long long");
    cpp_define_simple_num(cpp, "__FLT_RADIX__", "2");
    cpp_define_simple_num(cpp, "__FLT_MANT_DIG__", "24");
    cpp_define_simple_num(cpp, "__FLT_DIG__", "6");
    cpp_define_str(cpp, "__FLT_MIN_EXP__", "(-125)");
    cpp_define_simple_num(cpp, "__FLT_MAX_EXP__", "128");
    cpp_define_str(cpp, "__FLT_MIN_10_EXP__", "(-37)");
    cpp_define_simple_num(cpp, "__FLT_MAX_10_EXP__", "38");
    cpp_define_simple_num(cpp, "__FLT_MIN__", "1.17549435082228750797e-38F");
    cpp_define_simple_num(cpp, "__FLT_MAX__", "3.40282346638528859812e+38F");
    cpp_define_simple_num(cpp, "__FLT_EPSILON__", "1.19209289550781250000e-7F");
    cpp_define_simple_num(cpp, "__DBL_MANT_DIG__", "53");
    cpp_define_simple_num(cpp, "__DBL_DIG__", "15");
    cpp_define_str(cpp, "__DBL_MIN_EXP__", "(-1021)");
    cpp_define_simple_num(cpp, "__DBL_MAX_EXP__", "1024");
    cpp_define_str(cpp, "__DBL_MIN_10_EXP__", "(-307)");
    cpp_define_simple_num(cpp, "__DBL_MAX_10_EXP__", "308");
    cpp_define_simple_num(cpp, "__DBL_MIN__", "2.22507385850720138309e-308");
    cpp_define_simple_num(cpp, "__DBL_MAX__", "1.79769313486231570815e+308");
    cpp_define_simple_num(cpp, "__DBL_EPSILON__", "2.22044604925031308085e-16");
    cpp_define_simple_num(cpp, "__LDBL_MANT_DIG__", t->long_double_size == 16u ? "113" : "53");
    cpp_define_simple_num(cpp, "__LDBL_DIG__", t->long_double_size == 16u ? "33" : "15");
    cpp_define_str(cpp, "__LDBL_MIN_EXP__", t->long_double_size == 16u ? "(-16381)" : "(-1021)");
    cpp_define_simple_num(cpp, "__LDBL_MAX_EXP__", t->long_double_size == 16u ? "16384" : "1024");
    cpp_define_simple_num(cpp, "__LDBL_MIN__", "2.22507385850720138309e-308L");
    cpp_define_simple_num(cpp, "__LDBL_MAX__", "1.79769313486231570815e+308L");
    cpp_define_simple_num(cpp, "__LDBL_EPSILON__", "2.22044604925031308085e-16L");
    cpp_define_simple_num(cpp, "__LONG_MAX__", t->long_size == 8u ? "9223372036854775807L" : "2147483647L");
    cpp_define_str(cpp, "__WCHAR_TYPE__",
                   t->wchar_size == 2u ? "unsigned short"
                                       : (t->wchar_is_signed ? "int" : "unsigned int"));
    cpp_define_simple_num(cpp, "__WCHAR_MAX__",
                          t->wchar_size == 2u ? "65535"
                                              : (t->wchar_is_signed ? "2147483647" : "4294967295U"));
    cpp_define_str(cpp, "__WCHAR_MIN__",
                   t->wchar_is_signed ? "(-2147483647 - 1)"
                                      : (t->wchar_size == 2u ? "0" : "0U"));
    if (!t->wchar_is_signed) {
        cpp_define_simple_num(cpp, "__WCHAR_UNSIGNED__", "1");
    }

    if (!t->char_is_signed) {
        cpp_define_simple_num(cpp, "__CHAR_UNSIGNED__", "1");
    }
    if (t->ptr_size == 8u && t->long_size == 8u) {
        cpp_define_simple_num(cpp, "__LP64__", "1");
        cpp_define_simple_num(cpp, "_LP64", "1");
        cpp_define_str(cpp, "__SIZE_TYPE__", "unsigned long");
        cpp_define_str(cpp, "__PTRDIFF_TYPE__", "long");
        cpp_define_str(cpp, "__INTPTR_TYPE__", "long");
        cpp_define_str(cpp, "__UINTPTR_TYPE__", "unsigned long");
        cpp_define_simple_num(cpp, "__SIZE_MAX__", "18446744073709551615UL");
        cpp_define_simple_num(cpp, "__PTRDIFF_MAX__", "9223372036854775807L");
    } else if (t->ptr_size == 8u) {
        cpp_define_str(cpp, "__SIZE_TYPE__", "unsigned long long");
        cpp_define_str(cpp, "__PTRDIFF_TYPE__", "long long");
        cpp_define_str(cpp, "__INTPTR_TYPE__", "long long");
        cpp_define_str(cpp, "__UINTPTR_TYPE__", "unsigned long long");
        cpp_define_simple_num(cpp, "__SIZE_MAX__", "18446744073709551615ULL");
        cpp_define_simple_num(cpp, "__PTRDIFF_MAX__", "9223372036854775807LL");
    } else {
        cpp_define_str(cpp, "__SIZE_TYPE__", "unsigned int");
        cpp_define_str(cpp, "__PTRDIFF_TYPE__", "int");
        cpp_define_str(cpp, "__INTPTR_TYPE__", "int");
        cpp_define_str(cpp, "__UINTPTR_TYPE__", "unsigned int");
        cpp_define_simple_num(cpp, "__SIZE_MAX__", "4294967295U");
        cpp_define_simple_num(cpp, "__PTRDIFF_MAX__", "2147483647");
    }

    switch (t->arch) {
        case ZEUS_ARCH_ARM64: {
            uint32_t tf = cpp->opts != NULL ? cpp->opts->target_features : 0u;
            bool darwin_a64 = (t->os == ZEUS_OS_DARWIN);
            bool has_crc32 = ((tf & ZEUS_FEAT_ARM64_CRC32) != 0u) ||
                             (darwin_a64 && (tf & ZEUS_FEAT_ARM64_NO_CRC32) == 0u);
            bool has_crypto = ((tf & ZEUS_FEAT_ARM64_CRYPTO) != 0u) ||
                              (darwin_a64 && (tf & ZEUS_FEAT_ARM64_NO_CRYPTO) == 0u);
            bool has_dotprod = ((tf & ZEUS_FEAT_ARM64_DOTPROD) != 0u) ||
                               (darwin_a64 && (tf & ZEUS_FEAT_ARM64_NO_DOTPROD) == 0u);
            bool has_fp16 = ((tf & ZEUS_FEAT_ARM64_FP16) != 0u) ||
                            (darwin_a64 && (tf & ZEUS_FEAT_ARM64_NO_FP16) == 0u);
            cpp_define_simple_num(cpp, "__aarch64__", "1");
            cpp_define_simple_num(cpp, "__AARCH64EL__", "1");
            cpp_define_simple_num(cpp, "__arm64__", "1");
            cpp_define_simple_num(cpp, "__ARM_ARCH", "8");
            cpp_define_simple_num(cpp, "__ARM_ARCH_ISA_A64", "1");
            cpp_define_simple_num(cpp, "__ARM_64BIT_STATE", "1");
            cpp_define_simple_num(cpp, "__ARM_ACLE", "200");
            cpp_define_simple_num(cpp, "__ARM_FP", "0xE");
            cpp_define_simple_num(cpp, "__ARM_NEON", "1");
            cpp_define_simple_num(cpp, "__ARM_NEON__", "1");
            cpp_define_simple_num(cpp, "__ARM_NEON_FP", "0xE");
            cpp_define_simple_num(cpp, "__ARM_FEATURE_FMA", "1");
            if (has_crc32) {
                cpp_define_simple_num(cpp, "__ARM_FEATURE_CRC32", "1");
            }
            if (has_crypto) {
                cpp_define_simple_num(cpp, "__ARM_FEATURE_CRYPTO", "1");
                cpp_define_simple_num(cpp, "__ARM_FEATURE_AES", "1");
                cpp_define_simple_num(cpp, "__ARM_FEATURE_SHA2", "1");
            }
            if (has_dotprod) {
                cpp_define_simple_num(cpp, "__ARM_FEATURE_DOTPROD", "1");
            }
            if (has_fp16) {
                cpp_define_simple_num(cpp, "__ARM_FP16_FORMAT_IEEE", "1");
                cpp_define_simple_num(cpp, "__ARM_FEATURE_FP16_VECTOR_ARITHMETIC", "1");
                cpp_define_simple_num(cpp, "__ARM_FEATURE_FP16_SCALAR_ARITHMETIC", "1");
            }
            break;
        }
        case ZEUS_ARCH_X86_64: {
            uint32_t tf = cpp->opts != NULL ? cpp->opts->target_features : 0u;
            bool darwin_x64 = (t->os == ZEUS_OS_DARWIN);
            bool has_avx2  = (tf & ZEUS_FEAT_AVX2) != 0u;
            bool has_avx   = has_avx2 || (tf & ZEUS_FEAT_AVX) != 0u;
            bool has_sse42 = has_avx || (tf & ZEUS_FEAT_SSE42) != 0u;
            bool has_sse41 = has_sse42 || (tf & ZEUS_FEAT_SSE41) != 0u ||
                             (darwin_x64 && (tf & ZEUS_FEAT_NO_SSE41) == 0u);
            bool has_ssse3 = has_sse41 || (tf & ZEUS_FEAT_SSSE3) != 0u ||
                             (darwin_x64 && (tf & ZEUS_FEAT_NO_SSSE3) == 0u);
            bool has_sse3  = has_ssse3 || (tf & ZEUS_FEAT_SSE3) != 0u;
            cpp_define_simple_num(cpp, "__x86_64__", "1");
            cpp_define_simple_num(cpp, "__x86_64", "1");
            cpp_define_simple_num(cpp, "__amd64__", "1");
            cpp_define_simple_num(cpp, "__amd64", "1");
            cpp_define_simple_num(cpp, "__MMX__", "1");
            cpp_define_simple_num(cpp, "__SSE__", "1");
            cpp_define_simple_num(cpp, "__SSE2__", "1");
            cpp_define_simple_num(cpp, "__SSE_MATH__", "1");
            cpp_define_simple_num(cpp, "__SSE2_MATH__", "1");
            if (has_sse3)  { cpp_define_simple_num(cpp, "__SSE3__", "1"); }
            if (has_ssse3) { cpp_define_simple_num(cpp, "__SSSE3__", "1"); }
            if (has_sse41) { cpp_define_simple_num(cpp, "__SSE4_1__", "1"); }
            if (has_sse42) { cpp_define_simple_num(cpp, "__SSE4_2__", "1"); }
            if (has_avx)   { cpp_define_simple_num(cpp, "__AVX__", "1"); }
            if (has_avx2)  { cpp_define_simple_num(cpp, "__AVX2__", "1"); }
            if ((tf & ZEUS_FEAT_FMA) != 0u) { cpp_define_simple_num(cpp, "__FMA__", "1"); }
            break;
        }
        case ZEUS_ARCH_WASM32:
            cpp_define_simple_num(cpp, "__wasm__", "1");
            cpp_define_simple_num(cpp, "__wasm32__", "1");
            if (cpp->opts != NULL && (cpp->opts->target_features & ZEUS_FEAT_WASM_WASI_P2) != 0u) {
                cpp_define_simple_num(cpp, "__wasi_p2__", "1");
                cpp_define_simple_num(cpp, "__ZEUS_WASI_P2__", "1");
            }
            break;
        case ZEUS_ARCH_RISCV64:
            cpp_define_simple_num(cpp, "__riscv", "1");
            cpp_define_simple_num(cpp, "__riscv_xlen", "64");
            cpp_define_simple_num(cpp, "__riscv_flen", "64");
            cpp_define_simple_num(cpp, "__riscv_atomic", "1");
            cpp_define_simple_num(cpp, "__riscv_mul", "1");
            cpp_define_simple_num(cpp, "__riscv_div", "1");
            cpp_define_simple_num(cpp, "__riscv_compressed", "1");
            cpp_define_simple_num(cpp, "__riscv_float_abi_double", "1");
            cpp_define_simple_num(cpp, "__riscv_cmodel_medany", "1");
            break;
        case ZEUS_ARCH_WASM64:
            cpp_define_simple_num(cpp, "__wasm__", "1");
            cpp_define_simple_num(cpp, "__wasm64__", "1");
            if (cpp->opts != NULL && (cpp->opts->target_features & ZEUS_FEAT_WASM_WASI_P2) != 0u) {
                cpp_define_simple_num(cpp, "__wasi_p2__", "1");
                cpp_define_simple_num(cpp, "__ZEUS_WASI_P2__", "1");
            }
            break;
    }

    switch (t->os) {
        case ZEUS_OS_DARWIN:
            cpp_define_simple_num(cpp, "__APPLE__", "1");
            cpp_define_simple_num(cpp, "__MACH__", "1");
            cpp_define_simple_num(cpp, "TARGET_OS_MAC", "1");
            cpp_define_simple_num(cpp, "TARGET_OS_OSX", "1");
            if (t->arch == ZEUS_ARCH_ARM64) {
                cpp_define_simple_num(cpp, "TARGET_CPU_ARM64", "1");
                cpp_define_simple_num(cpp, "__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__", "110000");
            } else if (t->arch == ZEUS_ARCH_X86_64) {
                cpp_define_simple_num(cpp, "TARGET_CPU_X86_64", "1");
                cpp_define_simple_num(cpp, "__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__", "101500");
            }
            break;
        case ZEUS_OS_LINUX:
            cpp_define_simple_num(cpp, "__linux__", "1");
            cpp_define_simple_num(cpp, "__gnu_linux__", "1");
            cpp_define_simple_num(cpp, "__unix__", "1");
            break;
        case ZEUS_OS_WINDOWS:
            cpp_define_simple_num(cpp, "_WIN32", "1");
            cpp_define_simple_num(cpp, "__SEH__", "1");
            cpp_define_str(cpp, "WINPTHREADS_INLINE", "inline");
            cpp_define_str(cpp, "WINPTHREADS_ALWAYS_INLINE", "inline");
            if (t->ptr_size == 8u) {
                cpp_define_simple_num(cpp, "_WIN64", "1");
            }
            if (t->arch == ZEUS_ARCH_ARM64) {
                cpp_define_simple_num(cpp, "_M_ARM64", "1");
                cpp_define_simple_num(cpp, "_ARM64_", "1");
            } else if (t->arch == ZEUS_ARCH_X86_64) {
                cpp_define_simple_num(cpp, "_M_AMD64", "1");
                cpp_define_simple_num(cpp, "_M_X64", "1");
                cpp_define_simple_num(cpp, "_AMD64_", "1");
                cpp_define_simple_num(cpp, "__USE_MINGW_SETJMP_NON_SEH", "1");
            }
            break;
        case ZEUS_OS_WASI:
            cpp_define_simple_num(cpp, "__wasi__", "1");
            break;
    }
    if (t->obj_format == ZEUS_OBJ_ELF) {
        cpp_define_simple_num(cpp, "__ELF__", "1");
    }
    if (!t->char_is_signed) {
        cpp_define_simple_num(cpp, "__CHAR_UNSIGNED__", "1");
    }

    /* Dynamic built-in macros */
    PpMacro *m_file = cpp_define_macro_obj(cpp, zeus_intern(cpp->interner, "__FILE__"));
    m_file->is_builtin_file = true;
    PpMacro *m_line = cpp_define_macro_obj(cpp, zeus_intern(cpp->interner, "__LINE__"));
    m_line->is_builtin_line = true;
    PpMacro *m_cnt = cpp_define_macro_obj(cpp, zeus_intern(cpp->interner, "__COUNTER__"));
    m_cnt->is_builtin_counter = true;
    cpp_define_str(cpp, "__DATE__", "\"Jan 01 2026\"");
    cpp_define_str(cpp, "__TIME__", "\"00:00:00\"");

    /* Apply user -D / -U overrides in exact CLI order */
    if (cpp->opts != NULL) {
        for (size_t i = 0u; i < cpp->opts->define_count; i++) {
            const ZeusCppDefine *d = &cpp->opts->defines[i];
            if (d->name == NULL) {
                continue;
            }
            if (cpp->opts->safec_mode && is_protected_safec_macro(d->name)) {
                ZeusSourceLoc cloc = {"<command-line>", 1u, 1u, 0u, 0u};
                zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, cloc,
                               "[SC0090] cannot redefine or undefine protected Safe C macro '%s'",
                               d->name);
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_NOTE, cloc,
                              "Safe C annotation macros cannot be altered or disabled via -D/-U");
                cpp->had_error = true;
                continue;
            }
            if (d->value == NULL) {
                cpp_undef_macro(cpp, zeus_intern(cpp->interner, d->name));
            } else {
                cpp_define_str(cpp, d->name, d->value);
            }
        }
    }
}

/* ---------- Stringification (#) and Token Pasting (##) ---------- */

PpTok *stringify_tokens(CppState *cpp, const PpTok *toks, ZeusSourceLoc loc) {
    ZeusBuf buf;
    zeus_buf_init(&buf);
    (void)zeus_buf_push_u8(&buf, '"');

    bool first = true;
    for (const PpTok *t = toks; t != NULL; t = t->next) {
        if (t->kind == PP_PLACEMARKER) { continue; }
        if (!first && t->has_space) {
            (void)zeus_buf_push_u8(&buf, ' ');
        }
        first = false;
        bool escape = (t->kind == PP_STR || t->kind == PP_CHAR);
        for (uint32_t i = 0u; i < t->raw_len; i++) {
            char ch = t->raw[i];
            if (escape && (ch == '\\' || ch == '"')) {
                (void)zeus_buf_push_u8(&buf, '\\');
            }
            (void)zeus_buf_push_u8(&buf, (uint8_t)ch);
        }
    }
    (void)zeus_buf_push_u8(&buf, '"');

    char *copy = zeus_arena_strndup(pp_scratch_arena(cpp), (const char *)buf.data, buf.len);
    size_t out_len = buf.len;
    zeus_buf_free(&buf);

    PpTok *res = pp_alloc_tok(cpp);
    memset(res, 0, sizeof(*res));
    res->kind = PP_STR;
    res->loc = loc;
    res->raw = copy;
    res->raw_len = (uint32_t)out_len;
    return res;
}

static PpTok *paste_two_tokens(CppState *cpp, const PpTok *lhs, const PpTok *rhs) {
    ZeusArena *sa = pp_scratch_arena(cpp);
    size_t total = (size_t)lhs->raw_len + (size_t)rhs->raw_len;
    char *buf = (char *)zeus_arena_alloc_aligned(sa, total + 1u, 1u);
    ZEUS_ASSERT(buf != NULL);
    memcpy(buf, lhs->raw, lhs->raw_len);
    memcpy(buf + lhs->raw_len, rhs->raw, rhs->raw_len);
    buf[total] = '\0';

    PpTok *lexed = pp_lex_buffer(cpp, lhs->loc.filename, buf, total);
    if (lexed == NULL || lexed->next != NULL) {
        zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, lhs->loc,
                       "pasting '%.*s' and '%.*s' does not produce a valid preprocessing token",
                       (int)lhs->raw_len, lhs->raw, (int)rhs->raw_len, rhs->raw);
        cpp->had_error = true;
        return pp_clone_tok(cpp, lhs);
    }
    lexed->loc = lhs->loc;
    lexed->at_bol = lhs->at_bol;
    lexed->has_space = lhs->has_space;
    lexed->hideset = hs_intersect(sa, lhs->hideset, rhs->hideset);
    return lexed;
}

/* ---------- Macro Expansion ---------- */

PpTok *expand_token_list(CppState *cpp, PpTok *input);

static bool find_param_index(const PpMacro *m, ZeusStr name, uint32_t *out_idx) {
    for (uint32_t i = 0u; i < m->param_count; i++) {
        if (m->params[i].ptr == name.ptr) {
            *out_idx = i;
            return true;
        }
    }
    return false;
}

static PpTok *clone_list(CppState *cpp, const PpTok *src, PpTok **out_tail, ZeusSourceLoc loc) {
    PpTok head;
    head.next = NULL;
    PpTok *tail = &head;
    for (const PpTok *cur = src; cur != NULL; cur = cur->next) {
        if (cur->kind == PP_END_MACRO || cur->kind == PP_PLACEMARKER) { continue; }
        if (!cpp_consume_macro_token(cpp, loc)) {
            if (out_tail != NULL) { *out_tail = NULL; }
            return NULL;
        }
        PpTok *c = pp_clone_tok(cpp, cur);
        tail->next = c;
        tail = c;
    }
    if (out_tail != NULL) {
        *out_tail = tail == &head ? NULL : tail;
    }
    return head.next;
}

static bool arg_list_has_macro(const CppState *cpp, const PpTok *toks) {
    for (const PpTok *t = toks; t != NULL; t = t->next) {
        if (t->kind == PP_IDENT && cpp_find_macro(cpp, t->ident) != NULL) {
            return true;
        }
    }
    return false;
}

typedef struct MacroSubCtx {
    CppState *cpp;
    const PpMacro *m;
    const PpTok *inv_tok;
    ZeusStr va_ident;
    PpTok **raw_args;
    PpTok **exp_args;
    uint8_t *exp_done;
    PpTok *va_arg;
    PpTok *exp_va;
    bool exp_va_done;
} MacroSubCtx;

static PpTok *macro_sub_get_exp_va(MacroSubCtx *sc) {
    if (!sc->exp_va_done) {
        if (sc->va_arg != NULL && arg_list_has_macro(sc->cpp, sc->va_arg)) {
            PpTok *va_copy = clone_list(sc->cpp, sc->va_arg, NULL, sc->inv_tok->loc);
            if (sc->cpp->token_limit_hit) {
                return NULL;
            }
            sc->exp_va = expand_token_list(sc->cpp, va_copy);
            if (sc->cpp->token_limit_hit) {
                return NULL;
            }
        } else {
            sc->exp_va = sc->va_arg;
        }
        sc->exp_va_done = true;
    }
    return sc->exp_va;
}

static PpTok *macro_sub_get_exp_arg(MacroSubCtx *sc, uint32_t pidx) {
    if (!sc->exp_done[pidx]) {
        PpTok *arg_toks = sc->raw_args[pidx];
        if (arg_toks != NULL && arg_list_has_macro(sc->cpp, arg_toks)) {
            PpTok *arg_copy = clone_list(sc->cpp, arg_toks, NULL, sc->inv_tok->loc);
            if (sc->cpp->token_limit_hit) {
                return NULL;
            }
            sc->exp_args[pidx] = expand_token_list(sc->cpp, arg_copy);
            if (sc->cpp->token_limit_hit) {
                return NULL;
            }
        } else {
            sc->exp_args[pidx] = arg_toks;
        }
        sc->exp_done[pidx] = 1u;
    }
    return sc->exp_args[pidx];
}

static PpTok *macro_sub_tokens(MacroSubCtx *sc, PpTok *body, bool allow_va_opt,
                               PpTok **out_tail_ptr);

static PpTok *macro_sub_eval_va_opt(MacroSubCtx *sc, PpTok *va_opt_tok, PpTok **out_end_tok,
                                    PpTok **out_tail) {
    if (out_tail != NULL) { *out_tail = NULL; }
    PpTok *last = va_opt_tok->next;
    PpTok *p_cur = va_opt_tok->next->next;
    PpTok *content_start = p_cur;
    PpTok *rparen = NULL;
    int depth = 1;
    while (p_cur != NULL && depth > 0) {
        last = p_cur;
        if (pp_tok_is_char(p_cur, '(')) {
            depth++;
        } else if (pp_tok_is_char(p_cur, ')')) {
            depth--;
            if (depth == 0) {
                rparen = p_cur;
                break;
            }
        }
        p_cur = p_cur->next;
    }
    if (out_end_tok != NULL) {
        *out_end_tok = (rparen != NULL) ? rparen : last;
    }

    PpTok *exp_va = macro_sub_get_exp_va(sc);
    if (sc->cpp->token_limit_hit || exp_va == NULL) {
        return NULL;
    }

    PpTok opt_head;
    opt_head.next = NULL;
    PpTok *opt_tail = &opt_head;
    for (PpTok *q = content_start; q != NULL && q != rparen; q = q->next) {
        PpTok *cl = pp_clone_tok(sc->cpp, q);
        opt_tail->next = cl;
        opt_tail = cl;
    }
    if (opt_head.next == NULL) {
        return NULL;
    }
    return macro_sub_tokens(sc, opt_head.next, false, out_tail);
}

static PpTok *macro_sub_tokens(MacroSubCtx *sc, PpTok *body, bool allow_va_opt,
                               PpTok **out_tail_ptr) {
    CppState *cpp = sc->cpp;
    const PpMacro *m = sc->m;
    const PpTok *inv_tok = sc->inv_tok;
    ZeusStr va_ident = sc->va_ident;

    if (out_tail_ptr != NULL) { *out_tail_ptr = NULL; }

    PpTok out_head;
    out_head.next = NULL;
    PpTok *out_tail = &out_head;
    bool pending_space = false;

    for (PpTok *t = body; t != NULL; t = t->next) {
        if (cpp->token_limit_hit) {
            return NULL;
        }
        /* Stringification: # param or # __VA_OPT__(...) */
        if (m->is_func_like && t->kind == PP_PUNCT && pp_tok_is_punct(t, "#") &&
            t->next != NULL && t->next->kind == PP_IDENT) {
            PpTok *pt = t->next;
            if (allow_va_opt && m->is_variadic && pt->ident.ptr == cpp->kw_va_opt.ptr &&
                pt->next != NULL && pp_tok_is_char(pt->next, '(')) {
                PpTok *end_tok = pt;
                PpTok *opt_toks = macro_sub_eval_va_opt(sc, pt, &end_tok, NULL);
                if (cpp->token_limit_hit) {
                    return NULL;
                }
                if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                    return NULL;
                }
                PpTok *str_tok = stringify_tokens(cpp, opt_toks, inv_tok->loc);
                str_tok->has_space = t->has_space || pending_space;
                pending_space = false;
                out_tail->next = str_tok;
                out_tail = str_tok;
                t = end_tok;
                continue;
            }
            uint32_t pidx = 0u;
            bool is_va = m->is_variadic && pt->ident.ptr == va_ident.ptr;
            if (is_va || find_param_index(m, pt->ident, &pidx)) {
                if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                    return NULL;
                }
                PpTok *str_tok = stringify_tokens(cpp, is_va ? sc->va_arg : sc->raw_args[pidx], inv_tok->loc);
                str_tok->has_space = t->has_space || pending_space;
                pending_space = false;
                out_tail->next = str_tok;
                out_tail = str_tok;
                t = pt;
                continue;
            }
        }

        /* Handle , ## __VA_ARGS__ (GNU variadic comma-elision extension):
         * empty __VA_ARGS__ swallows ',' and '##'; non-empty keeps ',' and skips '##' */
        if (m->is_func_like && m->is_variadic && pp_tok_is_char(t, ',') &&
            t->next != NULL && t->next->kind == PP_PUNCT && pp_tok_is_punct(t->next, "##") &&
            t->next->next != NULL && t->next->next->kind == PP_IDENT &&
            t->next->next->ident.ptr == va_ident.ptr) {
            if (sc->va_arg == NULL) {
                t = t->next->next;
                continue;
            }
            if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                return NULL;
            }
            PpTok *comma = pp_clone_tok(cpp, t);
            if (pending_space) { comma->has_space = true; pending_space = false; }
            out_tail->next = comma;
            out_tail = comma;
            t = t->next; /* Advance to '##'; loop increment lands on __VA_ARGS__ */
            continue;
        }

        /* Token pasting: A ## B (including A ## __VA_OPT__(...)) */
        if (t->kind == PP_PUNCT && t->raw_len >= 2u && pp_tok_is_punct(t, "##")) {
            PpTok *rhs = t->next;
            if (rhs == NULL) {
                break;
            }
            PpTok *rhs_list = NULL;
            PpTok *rhs_tail = NULL;
            if (allow_va_opt && m->is_func_like && m->is_variadic && rhs->kind == PP_IDENT &&
                rhs->ident.ptr == cpp->kw_va_opt.ptr && rhs->next != NULL &&
                pp_tok_is_char(rhs->next, '(')) {
                PpTok *end_tok = rhs;
                rhs_list = macro_sub_eval_va_opt(sc, rhs, &end_tok, &rhs_tail);
                t = end_tok;
            } else if (m->is_func_like && rhs->kind == PP_IDENT) {
                t = rhs;
                uint32_t pidx = 0u;
                if (m->is_variadic && rhs->ident.ptr == va_ident.ptr) {
                    rhs_list = clone_list(cpp, sc->va_arg, &rhs_tail, inv_tok->loc);
                } else if (find_param_index(m, rhs->ident, &pidx)) {
                    rhs_list = clone_list(cpp, sc->raw_args[pidx], &rhs_tail, inv_tok->loc);
                } else {
                    if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                        return NULL;
                    }
                    rhs_list = pp_clone_tok(cpp, rhs);
                    rhs_tail = rhs_list;
                }
            } else {
                t = rhs;
                if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                    return NULL;
                }
                rhs_list = pp_clone_tok(cpp, rhs);
                rhs_tail = rhs_list;
            }
            if (cpp->token_limit_hit) {
                return NULL;
            }

            if (rhs_list == NULL) {
                continue;
            }
            if (out_tail == &out_head) {
                if (pending_space) { rhs_list->has_space = true; pending_space = false; }
                out_tail->next = rhs_list;
                out_tail = rhs_tail;
            } else if (out_tail->kind == PP_PLACEMARKER) {
                bool pm_space = out_tail->has_space || pending_space;
                pending_space = false;
                *out_tail = *rhs_list;
                out_tail->has_space = pm_space;
                if (rhs_list->next != NULL) {
                    out_tail = rhs_tail;
                }
            } else {
                PpTok *pasted = paste_two_tokens(cpp, out_tail, rhs_list);
                /* Replace out_tail with pasted, then append rhs_list->next */
                pasted->next = rhs_list->next;
                *out_tail = *pasted;
                if (rhs_list->next != NULL) {
                    out_tail = rhs_tail;
                }
            }
            continue;
        }

        /* Parameter substitution & __VA_OPT__(...) */
        if (m->is_func_like && t->kind == PP_IDENT) {
            if (allow_va_opt && m->is_variadic && t->ident.ptr == cpp->kw_va_opt.ptr &&
                t->next != NULL && pp_tok_is_char(t->next, '(')) {
                bool opt_has_space = t->has_space;
                PpTok *end_tok = t;
                PpTok *opt_tail = NULL;
                PpTok *opt_res = macro_sub_eval_va_opt(sc, t, &end_tok, &opt_tail);
                t = end_tok;
                if (cpp->token_limit_hit) {
                    return NULL;
                }
                if (opt_res != NULL) {
                    opt_res->has_space = opt_has_space || pending_space;
                    pending_space = false;
                    out_tail->next = opt_res;
                    out_tail = opt_tail;
                } else {
                    bool opt_next_paste = (t->next != NULL && t->next->kind == PP_PUNCT &&
                                           t->next->raw_len >= 2u && pp_tok_is_punct(t->next, "##"));
                    if (opt_next_paste) {
                        if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                            return NULL;
                        }
                        PpTok *pm = pp_alloc_tok(cpp);
                        memset(pm, 0, sizeof(*pm));
                        pm->kind = PP_PLACEMARKER;
                        pm->loc = inv_tok->loc;
                        pm->has_space = opt_has_space || pending_space;
                        pending_space = false;
                        out_tail->next = pm;
                        out_tail = pm;
                    } else {
                        pending_space = pending_space || opt_has_space;
                    }
                }
                continue;
            }
            uint32_t pidx = 0u;
            bool is_va = m->is_variadic && t->ident.ptr == va_ident.ptr;
            if (is_va || find_param_index(m, t->ident, &pidx)) {
                PpTok *arg_toks = is_va ? sc->va_arg : sc->raw_args[pidx];
                bool next_is_paste = (t->next != NULL && t->next->kind == PP_PUNCT &&
                                      t->next->raw_len >= 2u && pp_tok_is_punct(t->next, "##"));
                PpTok *sub = NULL;
                PpTok *sub_tail = NULL;
                if (next_is_paste) {
                    sub = clone_list(cpp, arg_toks, &sub_tail, inv_tok->loc);
                } else if (arg_toks != NULL) {
                    PpTok *expanded = is_va ? macro_sub_get_exp_va(sc)
                                            : macro_sub_get_exp_arg(sc, pidx);
                    if (cpp->token_limit_hit) {
                        return NULL;
                    }
                    sub = clone_list(cpp, expanded, &sub_tail, inv_tok->loc);
                }
                if (cpp->token_limit_hit) {
                    return NULL;
                }
                if (sub != NULL) {
                    sub->has_space = t->has_space || pending_space;
                    pending_space = false;
                    out_tail->next = sub;
                    out_tail = sub_tail;
                } else if (next_is_paste) {
                    /* ISO C11 §6.10.3.3p2: empty argument before ## produces a placemarker */
                    if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
                        return NULL;
                    }
                    PpTok *pm = pp_alloc_tok(cpp);
                    memset(pm, 0, sizeof(*pm));
                    pm->kind = PP_PLACEMARKER;
                    pm->loc = inv_tok->loc;
                    pm->has_space = t->has_space || pending_space;
                    pending_space = false;
                    out_tail->next = pm;
                    out_tail = pm;
                } else {
                    pending_space = pending_space || t->has_space;
                }
                continue;
            }
        }

        if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
            return NULL;
        }
        PpTok *c = pp_clone_tok(cpp, t);
        if (pending_space) {
            c->has_space = true;
            pending_space = false;
        }
        out_tail->next = c;
        out_tail = c;
    }

    /* Strip any remaining PP_PLACEMARKER tokens (C11 §6.10.3.3p3 / C23 §6.10.4.2) */
    {
        PpTok *prev = &out_head;
        bool carry_space = false;
        for (PpTok *c = out_head.next; c != NULL; ) {
            PpTok *nxt = c->next;
            if (c->kind == PP_PLACEMARKER) {
                if (c->has_space) { carry_space = true; }
                prev->next = nxt;
            } else {
                if (carry_space) {
                    c->has_space = true;
                    carry_space = false;
                }
                prev = c;
            }
            c = nxt;
        }
        out_tail = (prev == &out_head) ? NULL : prev;
    }

    if (out_tail_ptr != NULL) { *out_tail_ptr = out_tail; }
    return out_head.next;
}

PpTok *expand_one_macro(CppState *cpp, PpMacro *m, PpTok *inv_tok, PpTok **rest_in,
                               PpTok **out_tail_ptr) {
    if (out_tail_ptr != NULL) { *out_tail_ptr = NULL; }
    if (m == NULL || inv_tok->no_expand || m->is_expanding) {
        return NULL;
    }

    /* Built-in dynamic macros */
    if (m->is_builtin_file || m->is_builtin_line || m->is_builtin_counter) {
        if (!cpp_consume_macro_token(cpp, inv_tok->loc)) {
            return NULL;
        }
        char buf[512];
        PpTok *res = pp_alloc_tok(cpp);
        memset(res, 0, sizeof(*res));
        res->loc = inv_tok->loc;
        res->at_bol = inv_tok->at_bol;
        res->has_space = inv_tok->has_space;
        if (m->is_builtin_file) {
            const char *fn = inv_tok->loc.filename != NULL ? inv_tok->loc.filename : "";
            ZeusBuf fb;
            zeus_buf_init(&fb);
            (void)zeus_buf_push_u8(&fb, '"');
            for (const char *p = fn; *p != '\0'; p++) {
                if (*p == '\\' || *p == '"') {
                    (void)zeus_buf_push_u8(&fb, '\\');
                }
                (void)zeus_buf_push_u8(&fb, (uint8_t)*p);
            }
            (void)zeus_buf_push_u8(&fb, '"');
            res->kind = PP_STR;
            res->raw = zeus_arena_strndup(cpp->arena, (const char *)fb.data, fb.len);
            res->raw_len = (uint32_t)fb.len;
            zeus_buf_free(&fb);
        } else {
            uint32_t v = m->is_builtin_line ? inv_tok->loc.line : cpp->counter_val++;
            int n = snprintf(buf, sizeof(buf), "%u", v);
            res->kind = PP_NUMBER;
            res->raw = zeus_arena_strndup(cpp->arena, buf, n > 0 ? (size_t)n : 1u);
            res->raw_len = (uint32_t)strlen(res->raw);
        }
        if (out_tail_ptr != NULL) { *out_tail_ptr = res; }
        return res;
    }

    if (cpp->macro_depth >= ZEUS_MAX_MACRO_DEPTH) {
        zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, inv_tok->loc,
                      "maximum macro expansion depth exceeded");
        cpp->had_error = true;
        return NULL;
    }

    PpTok *raw_args_buf[16];
    PpTok *exp_args_buf[16];
    uint8_t exp_done_buf[16];
    PpTok **raw_args = NULL;
    PpTok **exp_args = NULL;
    uint8_t *exp_done = NULL;
    PpTok *va_arg = NULL;
    HideSet *hs = NULL;

    ZeusArena *sa = pp_scratch_arena(cpp);
    if (!m->is_func_like) {
        hs = hs_add(sa, inv_tok->hideset, m->name);
    } else {
        /* Function-like macro only expands if followed by '(' (skipping PP_END_MACRO sentinels) */
        PpTok *lp = *rest_in;
        while (lp != NULL && lp->kind == PP_END_MACRO) {
            lp->end_macro->is_expanding = false;
            lp = lp->next;
        }
        if (!pp_tok_is_char(lp, '(')) {
            return NULL;
        }
        PpTok *cur = lp->next; /* skip '(' */
        if (m->param_count > 0u) {
            if (m->param_count <= 16u) {
                memset(raw_args_buf, 0, sizeof(PpTok *) * m->param_count);
                memset(exp_done_buf, 0, m->param_count);
                raw_args = raw_args_buf;
                exp_args = exp_args_buf;
                exp_done = exp_done_buf;
            } else {
                raw_args = ZEUS_ARENA_NEW_ARRAY(sa, PpTok *, m->param_count);
                exp_args = ZEUS_ARENA_NEW_ARRAY(sa, PpTok *, m->param_count);
                exp_done = ZEUS_ARENA_NEW_ARRAY(sa, uint8_t, m->param_count);
            }
        }

        uint32_t arg_idx = 0u;
        bool closed = false;
        HideSet *rparen_hs = NULL;

        while (cur != NULL && cur->kind == PP_END_MACRO) {
            cur->end_macro->is_expanding = false;
            cur = cur->next;
        }
        if (pp_tok_is_char(cur, ')')) {
            rparen_hs = cur->hideset;
            cur = cur->next;
            closed = true;
            if (m->param_count == 1u && !m->is_variadic) {
                /* F() with 1 parameter passes 1 empty argument */
                arg_idx = 1u;
            }
        } else {
            PpTok arg_head;
            arg_head.next = NULL;
            PpTok *arg_tail = &arg_head;
            int paren_depth = 0;

            while (cur != NULL) {
                if (cur->kind == PP_END_MACRO) {
                    cur->end_macro->is_expanding = false;
                    cur = cur->next;
                    continue;
                }
                if (pp_tok_is_char(cur, '(')) {
                    paren_depth++;
                } else if (pp_tok_is_char(cur, ')')) {
                    if (paren_depth == 0) {
                        rparen_hs = cur->hideset;
                        cur = cur->next;
                        closed = true;
                        break;
                    }
                    paren_depth--;
                } else if (pp_tok_is_char(cur, ',') && paren_depth == 0) {
                    if (arg_idx < m->param_count) {
                        raw_args[arg_idx++] = arg_head.next;
                        arg_head.next = NULL;
                        arg_tail = &arg_head;
                        cur = cur->next;
                        continue;
                    } else if (!m->is_variadic) {
                        arg_idx++;
                        arg_head.next = NULL;
                        arg_tail = &arg_head;
                        cur = cur->next;
                        continue;
                    }
                }
                PpTok *c = pp_clone_tok(cpp, cur);
                c->at_bol = false;
                if (c->kind == PP_IDENT && !c->no_expand) {
                    PpMacro *cm = cpp_find_macro(cpp, c->ident);
                    if (cm != NULL && cm->is_expanding) {
                        c->no_expand = true;
                    }
                }
                arg_tail->next = c;
                arg_tail = c;
                cur = cur->next;
            }

            if (arg_idx < m->param_count) {
                raw_args[arg_idx++] = arg_head.next;
            } else if (m->is_variadic) {
                va_arg = arg_head.next;
            } else {
                arg_idx++;
            }
        }

        if (!closed) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, inv_tok->loc,
                           "unterminated argument list invoking macro '%s'", m->name.ptr);
            cpp->had_error = true;
            *rest_in = cur;
            return NULL;
        }
        if (arg_idx != m->param_count) {
            zeus_diag_emitf(cpp->diags, ZEUS_DIAG_ERROR, inv_tok->loc,
                           "macro '%s' expects %u arguments, got %u",
                           m->name.ptr, m->param_count, arg_idx);
            cpp->had_error = true;
        }
        *rest_in = cur;
        hs = hs_add(sa, hs_intersect(sa, inv_tok->hideset, rparen_hs), m->name);
    }

    cpp->macro_depth++;

    MacroSubCtx sc;
    sc.cpp = cpp;
    sc.m = m;
    sc.inv_tok = inv_tok;
    sc.va_ident = (m->va_name.ptr != NULL) ? m->va_name : cpp->kw_va_args;
    sc.raw_args = raw_args;
    sc.exp_args = exp_args;
    sc.exp_done = exp_done;
    sc.va_arg = va_arg;
    sc.exp_va = NULL;
    sc.exp_va_done = false;

    PpTok *out_tail = NULL;
    PpTok *out_first = macro_sub_tokens(&sc, m->body, true, &out_tail);
    if (cpp->token_limit_hit) {
        cpp->macro_depth--;
        return NULL;
    }

    /* Stamp location, macro trace provenance, and wrap with PP_END_MACRO */
    (void)hs;
    uint32_t exp_trace_id = inv_tok->trace_id;
    if (cpp->out_tokens_for_trace != NULL && m->def_loc.filename != NULL && out_first != NULL) {
        if (inv_tok->trace_id == UINT32_MAX) {
            if (m->def_trace_id == UINT32_MAX) {
                ZeusSourceLoc cloc = inv_tok->loc;
                m->def_trace_id = zeus_token_list_add_macro_trace(cpp->out_tokens_for_trace,
                                                                 m->name.ptr, m->def_loc, cloc,
                                                                 UINT32_MAX);
            }
            exp_trace_id = m->def_trace_id;
        } else {
            ZeusSourceLoc cloc = inv_tok->loc;
            exp_trace_id = zeus_token_list_add_macro_trace(cpp->out_tokens_for_trace,
                                                          m->name.ptr, m->def_loc, cloc,
                                                          inv_tok->trace_id);
        }
    }
    for (PpTok *c = out_first; c != NULL; c = c->next) {
        c->loc = inv_tok->loc;
        c->trace_id = exp_trace_id;
        c->at_bol = false;
    }

    if (out_first != NULL) {
        out_first->at_bol = inv_tok->at_bol;
        out_first->has_space = inv_tok->has_space;
        m->is_expanding = true;
        PpTok *end_tok = pp_alloc_tok(cpp);
        memset(end_tok, 0, sizeof(*end_tok));
        end_tok->kind = PP_END_MACRO;
        end_tok->end_macro = m;
        out_tail->next = end_tok;
        out_tail = end_tok;
        if (out_tail_ptr != NULL) { *out_tail_ptr = out_tail; }
    }

    cpp->macro_depth--;
    return out_first;
}

PpTok *expand_token_list(CppState *cpp, PpTok *input) {
    PpTok out_head;
    out_head.next = NULL;
    PpTok *out_tail = &out_head;

    PpTok *cur = input;
    while (cur != NULL && !cpp->had_error) {
        if (cur->kind == PP_END_MACRO) {
            cur->end_macro->is_expanding = false;
            cur = cur->next;
            continue;
        }
        if (cur->kind == PP_IDENT && !cur->no_expand) {
            PpTok *rest = cur->next;
            PpMacro *m = cpp_find_macro(cpp, cur->ident);
            if (m != NULL) {
                if (m->is_expanding) {
                    cur->no_expand = true;
                } else {
                    PpTok *la = rest;
                    while (la != NULL && la->kind == PP_END_MACRO) { la = la->next; }
                    if (!m->is_func_like || (la != NULL && pp_tok_is_char(la, '('))) {
                        bool had_sp = cur->has_space;
                        PpTok *rep_tail = NULL;
                        PpTok *rep = expand_one_macro(cpp, m, cur, &rest, &rep_tail);
                        if (rep != NULL) {
                            /* Splice replacement onto front of rest and rescan */
                            rep_tail->next = rest;
                            cur = rep;
                        } else {
                            if (had_sp && rest != NULL) {
                                rest->has_space = true;
                            }
                            cur = rest;
                        }
                        continue;
                    }
                }
            }
        }

        PpTok *next = cur->next;
        cur->next = NULL;
        out_tail->next = cur;
        out_tail = cur;
        cur = next;
    }

    return out_head.next;
}

