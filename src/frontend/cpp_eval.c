#include "frontend/cpp_internal.h"

/* ---------- #if Constant Expression Evaluator ---------- */

typedef struct IfEval {
    CppState *cpp;
    const PpTok *cur;
    ZeusSourceLoc loc;
    uint32_t depth;
    bool depth_exceeded;
} IfEval;


static IfVal eval_if_ternary(IfEval *ev, bool active);

static bool if_enter_depth(IfEval *ev) {
    if (ev->depth_exceeded) {
        return false;
    }
    if (ev->depth >= ZEUS_MAX_PARSE_DEPTH) {
        ev->depth_exceeded = true;
        zeus_diag_emit(ev->cpp->diags, ZEUS_DIAG_ERROR, ev->loc,
                      "maximum #if expression nesting depth exceeded");
        ev->cpp->had_error = true;
        return false;
    }
    ev->depth++;
    return true;
}

static void if_leave_depth(IfEval *ev) {
    ZEUS_ASSERT(ev->depth > 0u);
    ev->depth--;
}

static bool if_match(IfEval *ev, const char *p) {
    if (pp_tok_is_punct(ev->cur, p)) {
        ev->cur = ev->cur->next;
        return true;
    }
    return false;
}

static IfVal eval_if_primary(IfEval *ev, bool active) {
    IfVal zero = {0, false};
    if (ev->cur == NULL || ev->depth_exceeded) {
        return zero;
    }
    if (if_match(ev, "(")) {
        if (!if_enter_depth(ev)) {
            return zero;
        }
        IfVal v = eval_if_ternary(ev, active);
        (void)if_match(ev, ")");
        if_leave_depth(ev);
        return v;
    }
    if (ev->cur->kind == PP_NUMBER || ev->cur->kind == PP_CHAR) {
        ZeusToken tok;
        memset(&tok, 0, sizeof(tok));
        if (zeus_lex_pp_token(ev->cur->raw, ev->cur->raw_len, ev->cur->loc,
                             ev->cpp->arena, ev->cpp->interner, ev->cpp->diags, &tok)) {
            ZeusSourceLoc tloc = ev->cur->loc;
            ev->cur = ev->cur->next;
            if (tok.kind == TOK_FLOAT_LIT) {
                zeus_diag_emit(ev->cpp->diags, ZEUS_DIAG_ERROR, tloc,
                              "floating constant in preprocessor expression");
                ev->cpp->had_error = true;
                return zero;
            }
            IfVal r;
            r.val = (int64_t)tok.int_val;
            if (tok.kind == TOK_CHAR_LIT) {
                if (tok.int_suffix == 0u && tok.int_val <= 0xffu &&
                    ev->cpp->target != NULL && ev->cpp->target->char_is_signed) {
                    r.val = (int64_t)(int8_t)(uint8_t)tok.int_val;
                }
                r.is_unsigned = (tok.int_suffix == 2u || tok.int_suffix == 3u) ||
                                (tok.int_suffix == 1u && ev->cpp->target != NULL &&
                                 !ev->cpp->target->wchar_is_signed);
            } else {
                r.is_unsigned = ((tok.int_suffix & INT_SUF_U) != 0u) ||
                                (tok.int_val > (uint64_t)INT64_MAX);
            }
            return r;
        }
        ev->cur = ev->cur->next;
        return zero;
    }
    if (ev->cur->kind == PP_IDENT) {
        /* C23 6.10.1p7: true -> 1, false -> 0 in #if; otherwise undefined ident -> 0 */
        ZeusStr id = ev->cur->ident;
        ZeusSourceLoc id_loc = ev->cur->loc;
        if (id_loc.filename == NULL || id_loc.line == 0u) { id_loc = ev->loc; }
        ev->cur = ev->cur->next;
        if (ev->cpp->c23_mode && id.ptr != NULL) {
            if (id.len == 4u && memcmp(id.ptr, "true", 4u) == 0) {
                IfVal one = {1, false};
                return one;
            }
            if (id.len == 5u && memcmp(id.ptr, "false", 5u) == 0) {
                return zero;
            }
        }
        if (active && id.ptr != NULL &&
            (ev->cpp->cur_file_flags & ZEUS_FILE_SYSTEM) == 0u) {
            (void)zeus_diag_warnf(ev->cpp->diags, ZEUS_WARN_UNDEF, "undef", id_loc,
                                 "'%s' is not defined, evaluates to 0", id.ptr);
        }
        return zero;
    }
    ev->cur = ev->cur->next;
    return zero;
}

static IfVal eval_if_unary(IfEval *ev, bool active) {
    IfVal zero = {0, false};
    if (ev->depth_exceeded) {
        return zero;
    }
    if (if_match(ev, "+")) {
        if (!if_enter_depth(ev)) { return zero; }
        IfVal v = eval_if_unary(ev, active);
        if_leave_depth(ev);
        return v;
    }
    if (if_match(ev, "-")) {
        if (!if_enter_depth(ev)) { return zero; }
        IfVal v = eval_if_unary(ev, active);
        if_leave_depth(ev);
        v.val = (int64_t)(0u - (uint64_t)v.val);
        return v;
    }
    if (if_match(ev, "~")) {
        if (!if_enter_depth(ev)) { return zero; }
        IfVal v = eval_if_unary(ev, active);
        if_leave_depth(ev);
        v.val = (int64_t)(~(uint64_t)v.val);
        return v;
    }
    if (if_match(ev, "!")) {
        if (!if_enter_depth(ev)) { return zero; }
        IfVal v = eval_if_unary(ev, active);
        if_leave_depth(ev);
        IfVal r = {v.val == 0 ? 1 : 0, false};
        return r;
    }
    return eval_if_primary(ev, active);
}

static int if_prec(const PpTok *t) {
    if (t == NULL || t->kind != PP_PUNCT) { return 0; }
    if (pp_tok_is_punct(t, "*") || pp_tok_is_punct(t, "/") || pp_tok_is_punct(t, "%")) { return 10; }
    if (pp_tok_is_punct(t, "+") || pp_tok_is_punct(t, "-")) { return 9; }
    if (pp_tok_is_punct(t, "<<") || pp_tok_is_punct(t, ">>")) { return 8; }
    if (pp_tok_is_punct(t, "<") || pp_tok_is_punct(t, "<=") ||
        pp_tok_is_punct(t, ">") || pp_tok_is_punct(t, ">=")) { return 7; }
    if (pp_tok_is_punct(t, "==") || pp_tok_is_punct(t, "!=")) { return 6; }
    if (pp_tok_is_punct(t, "&")) { return 5; }
    if (pp_tok_is_punct(t, "^")) { return 4; }
    if (pp_tok_is_punct(t, "|")) { return 3; }
    if (pp_tok_is_punct(t, "&&")) { return 2; }
    if (pp_tok_is_punct(t, "||")) { return 1; }
    return 0;
}

static IfVal eval_if_bin(IfEval *ev, int min_prec, bool active) {
    IfVal lhs = eval_if_unary(ev, active);
    for (;;) {
        if (ev->depth_exceeded) {
            break;
        }
        int prec = if_prec(ev->cur);
        if (prec < min_prec) {
            break;
        }
        const PpTok *op = ev->cur;
        ev->cur = ev->cur->next;
        bool rhs_active = active;
        if (pp_tok_is_punct(op, "&&")) {
            rhs_active = active && (lhs.val != 0);
        } else if (pp_tok_is_punct(op, "||")) {
            rhs_active = active && (lhs.val == 0);
        }
        if (!if_enter_depth(ev)) {
            break;
        }
        IfVal rhs = eval_if_bin(ev, prec + 1, rhs_active);
        if_leave_depth(ev);
        if (ev->depth_exceeded) {
            break;
        }
        bool u = lhs.is_unsigned || rhs.is_unsigned;
        uint64_t lu = (uint64_t)lhs.val;
        uint64_t ru = (uint64_t)rhs.val;

        if (pp_tok_is_punct(op, "||")) { lhs.val = (lhs.val != 0 || rhs.val != 0) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, "&&")) { lhs.val = (lhs.val != 0 && rhs.val != 0) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, "|")) { lhs.val = (int64_t)(lu | ru); lhs.is_unsigned = u; }
        else if (pp_tok_is_punct(op, "^")) { lhs.val = (int64_t)(lu ^ ru); lhs.is_unsigned = u; }
        else if (pp_tok_is_punct(op, "&")) { lhs.val = (int64_t)(lu & ru); lhs.is_unsigned = u; }
        else if (pp_tok_is_punct(op, "==")) { lhs.val = (lu == ru) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, "!=")) { lhs.val = (lu != ru) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, "<")) { lhs.val = (u ? (lu < ru) : (lhs.val < rhs.val)) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, "<=")) { lhs.val = (u ? (lu <= ru) : (lhs.val <= rhs.val)) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, ">")) { lhs.val = (u ? (lu > ru) : (lhs.val > rhs.val)) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, ">=")) { lhs.val = (u ? (lu >= ru) : (lhs.val >= rhs.val)) ? 1 : 0; lhs.is_unsigned = false; }
        else if (pp_tok_is_punct(op, "<<")) {
            uint64_t sh = ru & 63u;
            lhs.val = (int64_t)(lu << sh);
        } else if (pp_tok_is_punct(op, ">>")) {
            uint64_t sh = ru & 63u;
            lhs.val = lhs.is_unsigned ? (int64_t)(lu >> sh) : (lhs.val >> sh);
        } else if (pp_tok_is_punct(op, "+")) { lhs.val = (int64_t)(lu + ru); lhs.is_unsigned = u; }
        else if (pp_tok_is_punct(op, "-")) { lhs.val = (int64_t)(lu - ru); lhs.is_unsigned = u; }
        else if (pp_tok_is_punct(op, "*")) { lhs.val = (int64_t)(lu * ru); lhs.is_unsigned = u; }
        else if (pp_tok_is_punct(op, "/")) {
            if (ru == 0u) {
                if (active) {
                    zeus_diag_emit(ev->cpp->diags, ZEUS_DIAG_ERROR, ev->loc,
                                  "division by zero in #if expression");
                    ev->cpp->had_error = true;
                }
                lhs.val = 0;
            } else if (u) {
                lhs.val = (int64_t)(lu / ru);
            } else if (lhs.val == INT64_MIN && rhs.val == -1) {
                lhs.val = INT64_MIN;
            } else {
                lhs.val = lhs.val / rhs.val;
            }
            lhs.is_unsigned = u;
        } else if (pp_tok_is_punct(op, "%")) {
            if (ru == 0u) {
                if (active) {
                    zeus_diag_emit(ev->cpp->diags, ZEUS_DIAG_ERROR, ev->loc,
                                  "modulo by zero in #if expression");
                    ev->cpp->had_error = true;
                }
                lhs.val = 0;
            } else if (u) {
                lhs.val = (int64_t)(lu % ru);
            } else if (lhs.val == INT64_MIN && rhs.val == -1) {
                lhs.val = 0;
            } else {
                lhs.val = lhs.val % rhs.val;
            }
            lhs.is_unsigned = u;
        }
    }
    return lhs;
}

static IfVal eval_if_ternary(IfEval *ev, bool active) {
    IfVal cond = eval_if_bin(ev, 1, active);
    if (ev->depth_exceeded || !if_match(ev, "?")) {
        return cond;
    }
    if (!if_enter_depth(ev)) {
        return cond;
    }
    IfVal t = eval_if_ternary(ev, active && cond.val != 0);
    (void)if_match(ev, ":");
    IfVal f = eval_if_ternary(ev, active && cond.val == 0);
    if_leave_depth(ev);
    IfVal res = (cond.val != 0) ? t : f;
    res.is_unsigned = t.is_unsigned || f.is_unsigned;
    return res;
}


static bool cpp_has_builtin_name(const char *name) {
    if (name == NULL || name[0] != '_') { return false; }
    static const char *const k_builtins[] = {
        "__builtin_va_start", "__builtin_va_end", "__builtin_va_copy",
        "__builtin_offsetof", "__builtin_constant_p", "__builtin_choose_expr",
        "__builtin_types_compatible_p",
        "__builtin_expect", "__builtin_expect_with_probability", "__builtin_unpredictable",
        "__builtin_counted_by_ref",
        "__builtin_assume", "__builtin_assume_aligned",
        "__builtin_object_size", "__builtin_dynamic_object_size",
        "__builtin_unreachable", "__builtin_trap", "__builtin_prefetch",
        "__builtin_frame_address", "__builtin_return_address",
        "__builtin_sponentry", "__builtin_alloca",
        "__builtin_add_overflow", "__builtin_sub_overflow", "__builtin_mul_overflow",
        "__builtin_add_overflow_p", "__builtin_sub_overflow_p", "__builtin_mul_overflow_p",
        "__builtin_sadd_overflow", "__builtin_saddl_overflow", "__builtin_saddll_overflow",
        "__builtin_uadd_overflow", "__builtin_uaddl_overflow", "__builtin_uaddll_overflow",
        "__builtin_ssub_overflow", "__builtin_ssubl_overflow", "__builtin_ssubll_overflow",
        "__builtin_usub_overflow", "__builtin_usubl_overflow", "__builtin_usubll_overflow",
        "__builtin_smul_overflow", "__builtin_smull_overflow", "__builtin_smulll_overflow",
        "__builtin_umul_overflow", "__builtin_umull_overflow", "__builtin_umulll_overflow",
        "__builtin_memcpy", "__builtin_memmove", "__builtin_memset", "__builtin_memcmp",
        "__builtin_memchr", "__builtin_strlen", "__builtin_strcmp", "__builtin_strncmp",
        "__builtin_strcpy", "__builtin_strncpy", "__builtin_strcat", "__builtin_strncat",
        "__builtin_strchr", "__builtin_strrchr", "__builtin_strstr", "__builtin_strdup",
        "__builtin_malloc", "__builtin_calloc", "__builtin_realloc", "__builtin_free",
        "__builtin_abort", "__builtin_exit", "__builtin_printf", "__builtin_sprintf",
        "__builtin_snprintf", "__builtin_puts", "__builtin_putchar",
        "__builtin_abs", "__builtin_labs", "__builtin_llabs",
        "__builtin___memcpy_chk", "__builtin___memmove_chk", "__builtin___memset_chk",
        "__builtin___strcpy_chk", "__builtin___strncpy_chk",
        "__builtin___strcat_chk", "__builtin___strncat_chk",
        "__builtin___stpcpy_chk", "__builtin___stpncpy_chk",
        "__builtin___sprintf_chk", "__builtin___snprintf_chk",
        "__builtin___vsprintf_chk", "__builtin___vsnprintf_chk",
        "__builtin_clz", "__builtin_clzl", "__builtin_clzll", "__builtin_clzg",
        "__builtin_ctz", "__builtin_ctzl", "__builtin_ctzll", "__builtin_ctzg",
        "__builtin_ffs", "__builtin_ffsl", "__builtin_ffsll",
        "__builtin_clrsb", "__builtin_clrsbl", "__builtin_clrsbll",
        "__builtin_parity", "__builtin_parityl", "__builtin_parityll",
        "__builtin_popcount", "__builtin_popcountl", "__builtin_popcountll",
        "__builtin_bswap16", "__builtin_bswap32", "__builtin_bswap64",
        "__builtin_bitreverse8", "__builtin_bitreverse16",
        "__builtin_bitreverse32", "__builtin_bitreverse64",
        "__builtin_rotateleft8", "__builtin_rotateleft16",
        "__builtin_rotateleft32", "__builtin_rotateleft64",
        "__builtin_rotateright8", "__builtin_rotateright16",
        "__builtin_rotateright32", "__builtin_rotateright64",
        "__builtin_arm_crc32b", "__builtin_arm_crc32h",
        "__builtin_arm_crc32w", "__builtin_arm_crc32d",
        "__builtin_arm_crc32cb", "__builtin_arm_crc32ch",
        "__builtin_arm_crc32cw", "__builtin_arm_crc32cd",
        "__builtin_aarch64_crc32b", "__builtin_aarch64_crc32h",
        "__builtin_aarch64_crc32w", "__builtin_aarch64_crc32d",
        "__builtin_aarch64_crc32cb", "__builtin_aarch64_crc32ch",
        "__builtin_aarch64_crc32cw", "__builtin_aarch64_crc32cd",
        "__builtin_fabsf", "__builtin_fabs", "__builtin_fabsl",
        "__builtin_copysign", "__builtin_copysignf", "__builtin_copysignl",
        "__builtin_huge_val", "__builtin_huge_valf", "__builtin_huge_vall",
        "__builtin_inf", "__builtin_inff", "__builtin_infl",
        "__builtin_nan", "__builtin_nanf", "__builtin_nanl",
        "__builtin_isnan", "__builtin_isinf", "__builtin_isfinite",
        "__builtin_isunordered", "__builtin_isgreater", "__builtin_isgreaterequal",
        "__builtin_isless", "__builtin_islessequal", "__builtin_islessgreater",
        "__builtin_signbit", "__builtin_signbitf", "__builtin_signbitl",
        "__builtin___clear_cache",
        "__atomic_load", "__atomic_load_n",
        "__atomic_store", "__atomic_store_n",
        "__atomic_exchange", "__atomic_exchange_n",
        "__atomic_compare_exchange", "__atomic_compare_exchange_n",
        "__atomic_fetch_add", "__atomic_fetch_sub", "__atomic_fetch_and",
        "__atomic_fetch_or", "__atomic_fetch_xor", "__atomic_fetch_nand",
        "__atomic_add_fetch", "__atomic_sub_fetch", "__atomic_and_fetch",
        "__atomic_or_fetch", "__atomic_xor_fetch", "__atomic_nand_fetch",
        "__atomic_is_lock_free", "__atomic_always_lock_free",
        "__atomic_test_and_set", "__atomic_clear",
        "__atomic_thread_fence", "__atomic_signal_fence",
        "__c11_atomic_init", "__c11_atomic_load", "__c11_atomic_store",
        "__c11_atomic_exchange", "__c11_atomic_compare_exchange_strong",
        "__c11_atomic_compare_exchange_weak", "__c11_atomic_fetch_add",
        "__c11_atomic_fetch_sub", "__c11_atomic_fetch_and",
        "__c11_atomic_fetch_or", "__c11_atomic_fetch_xor", "__c11_atomic_fetch_nand",
        "__c11_atomic_is_lock_free",
        "__sync_val_compare_and_swap", "__sync_bool_compare_and_swap",
        "__sync_fetch_and_add", "__sync_fetch_and_sub", "__sync_fetch_and_and",
        "__sync_fetch_and_or", "__sync_fetch_and_xor", "__sync_fetch_and_nand",
        "__sync_add_and_fetch", "__sync_sub_and_fetch", "__sync_and_and_fetch",
        "__sync_or_and_fetch", "__sync_xor_and_fetch", "__sync_nand_and_fetch",
        "__sync_lock_test_and_set", "__sync_lock_release", "__sync_synchronize"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_builtins); i++) {
        if (strcmp(name, k_builtins[i]) == 0) { return true; }
    }
    return false;
}

static bool cpp_has_attribute_name(const char *raw) {
    if (raw == NULL || raw[0] == '\0') { return false; }
    size_t len = strlen(raw);
    if (len >= 4u && raw[0] == '_' && raw[1] == '_' &&
        raw[len - 1u] == '_' && raw[len - 2u] == '_') {
        raw += 2;
        len -= 4u;
    }
    static const char *const k_attrs[] = {
        "aligned", "packed", "weak", "visibility", "noinline", "always_inline",
        "gnu_inline", "unused", "used", "noreturn", "constructor", "destructor",
        "format", "malloc", "alloc_size", "alloc_align", "pure", "const",
        "warn_unused_result", "deprecated", "unavailable", "fallthrough",
        "cold", "hot", "may_alias", "section", "nonnull", "returns_nonnull",
        "ext_vector_type", "vector_size", "no_sanitize", "no_stack_protector",
        "export_name", "import_module", "import_name", "annotate", "annotate_type",
        "counted_by", "counted_by_or_null", "sized_by", "sized_by_or_null",
        "ended_by", "null_terminated", "capability", "guarded_by", "pt_guarded_by",
        "requires_capability", "acquire_capability", "release_capability",
        "locks_excluded", "acquired_before", "acquired_after",
        "callback", "safec_pre", "safec_post", "safec_when", "safec_lock_rank",
        "require_explicit_initialization", "transparent_union"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_attrs); i++) {
        if (strlen(k_attrs[i]) == len && memcmp(raw, k_attrs[i], len) == 0) {
            return true;
        }
    }
    return false;
}

static bool cpp_has_feature_name(const CppState *cpp, const char *name, bool is_ext) {
    if (name == NULL || name[0] == '\0') { return false; }
    static const char *const k_c11_feats[] = {
        "c_atomic", "c_alignas", "c_alignof", "c_generic_selections",
        "c_static_assert", "c_thread_local", "attribute_ext_vector_type",
        "attribute_availability", "nullability", "nullability_on_arrays"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_c11_feats); i++) {
        if (strcmp(name, k_c11_feats[i]) == 0) { return true; }
    }
    if (cpp != NULL && (cpp->c23_mode || is_ext)) {
        if (strcmp(name, "c_fixed_enum") == 0 ||
            strcmp(name, "c_typeof") == 0 ||
            strcmp(name, "c_nullptr") == 0) {
            return true;
        }
    }
    if (is_ext) {
        if (strcmp(name, "gnu_asm") == 0 ||
            strcmp(name, "statement_expressions") == 0) {
            return true;
        }
    }
    return false;
}

static const char *cpp_has_c_attribute_val(const CppState *cpp, const char *raw) {
    if (cpp == NULL || !cpp->c23_mode || raw == NULL) { return "0"; }
    size_t len = strlen(raw);
    if (len >= 4u && raw[0] == '_' && raw[1] == '_' &&
        raw[len - 1u] == '_' && raw[len - 2u] == '_') {
        raw += 2;
        len -= 4u;
    }
    if (len == 10u && memcmp(raw, "deprecated", 10u) == 0) { return "201904L"; }
    if (len == 11u && memcmp(raw, "fallthrough", 11u) == 0) { return "201904L"; }
    if (len == 12u && memcmp(raw, "maybe_unused", 12u) == 0) { return "201910L"; }
    if (len == 9u && memcmp(raw, "nodiscard", 9u) == 0) { return "202003L"; }
    if (len == 8u && memcmp(raw, "noreturn", 8u) == 0) { return "202202L"; }
    if (len == 9u && memcmp(raw, "_Noreturn", 9u) == 0) { return "202202L"; }
    if (len == 12u && memcmp(raw, "reproducible", 12u) == 0) { return "202207L"; }
    if (len == 11u && memcmp(raw, "unsequenced", 11u) == 0) { return "202207L"; }
    return "0";
}

static bool cpp_has_declspec_attribute_name(const char *name) {
    if (name == NULL || name[0] == '\0') { return false; }
    static const char *const k_ds[] = {
        "align", "dllexport", "dllimport", "noinline", "noreturn",
        "thread", "restrict", "deprecated", "selectany"
    };
    for (size_t i = 0u; i < ZEUS_ARRAY_LEN(k_ds); i++) {
        if (strcmp(name, k_ds[i]) == 0) { return true; }
    }
    return false;
}

bool is_macro_or_builtin_defined(CppState *cpp, ZeusStr name) {
    if (name.ptr == cpp->kw_has_include.ptr || name.ptr == cpp->kw_has_include_next.ptr ||
        name.ptr == cpp->kw_has_embed.ptr || name.ptr == cpp->kw_has_builtin.ptr ||
        name.ptr == cpp->kw_has_attribute.ptr || name.ptr == cpp->kw_has_feature.ptr ||
        name.ptr == cpp->kw_has_extension.ptr || name.ptr == cpp->kw_has_c_attribute.ptr ||
        name.ptr == cpp->kw_has_declspec_attribute.ptr) {
        return true;
    }
    return cpp_find_macro(cpp, name) != NULL;
}


bool eval_if_line(CppState *cpp, const char *cur_file, PpTok *line_toks, ZeusSourceLoc loc) {
    ZeusStr kw_defined = cpp->kw_defined;
    ZeusStr kw_has_inc = cpp->kw_has_include;
    ZeusStr kw_has_inc_next = cpp->kw_has_include_next;
    ZeusStr kw_has_emb = cpp->kw_has_embed;
    ZeusStr kw_has_bi = cpp->kw_has_builtin;
    ZeusStr kw_has_attr = cpp->kw_has_attribute;
    ZeusStr kw_has_feat = cpp->kw_has_feature;
    ZeusStr kw_has_ext = cpp->kw_has_extension;
    ZeusStr kw_has_cattr = cpp->kw_has_c_attribute;
    ZeusStr kw_has_ds = cpp->kw_has_declspec_attribute;

    /* Fast path for trivial #if 0 / #if 1 / #if defined(X) / #if !defined(X) */
    if (line_toks != NULL) {
        if (line_toks->next == NULL && line_toks->kind == PP_NUMBER && line_toks->raw_len == 1u) {
            if (line_toks->raw[0] == '0') { return false; }
            if (line_toks->raw[0] >= '1' && line_toks->raw[0] <= '9') { return true; }
        }
        bool neg = false;
        PpTok *p0 = line_toks;
        if (pp_tok_is_char(p0, '!') && p0->next != NULL) {
            neg = true;
            p0 = p0->next;
        }
        if (p0->kind == PP_IDENT && p0->ident.ptr == kw_defined.ptr && p0->next != NULL) {
            PpTok *p1 = p0->next;
            if (pp_tok_is_char(p1, '(') && p1->next != NULL && p1->next->kind == PP_IDENT &&
                pp_tok_is_char(p1->next->next, ')') && p1->next->next->next == NULL) {
                bool d = is_macro_or_builtin_defined(cpp, p1->next->ident);
                return neg ? !d : d;
            }
            if (p1->kind == PP_IDENT && p1->next == NULL) {
                bool d = is_macro_or_builtin_defined(cpp, p1->ident);
                return neg ? !d : d;
            }
        }
    }

    /* Expand macros while resolving `defined` and `__has_include` inline so macro-generated
     * `defined(X)` checks `X` before `X` itself is macro-expanded. */
    PpTok out_head;
    out_head.next = NULL;
    PpTok *out_tail = &out_head;

    /* line_toks is freshly lexed by pp_cur_lex_line and owned exclusively by eval_if_line */
    PpTok *cur = line_toks;
    while (cur != NULL && !cpp->had_error) {
        if (cur->kind == PP_IDENT &&
            (cur->ident.ptr == kw_has_bi.ptr || cur->ident.ptr == kw_has_attr.ptr ||
             cur->ident.ptr == kw_has_feat.ptr || cur->ident.ptr == kw_has_ext.ptr ||
             cur->ident.ptr == kw_has_cattr.ptr || cur->ident.ptr == kw_has_ds.ptr) &&
            cur->next != NULL && pp_tok_is_punct(cur->next, "(")) {
            PpTok *next = cur->next->next;
            const char *res_str = "0";
            if (next != NULL && next->kind == PP_IDENT && next->ident.ptr != NULL) {
                if (cur->ident.ptr == kw_has_bi.ptr) {
                    res_str = cpp_has_builtin_name(next->ident.ptr) ? "1" : "0";
                } else if (cur->ident.ptr == kw_has_attr.ptr) {
                    res_str = cpp_has_attribute_name(next->ident.ptr) ? "1" : "0";
                } else if (cur->ident.ptr == kw_has_feat.ptr) {
                    res_str = cpp_has_feature_name(cpp, next->ident.ptr, false) ? "1" : "0";
                } else if (cur->ident.ptr == kw_has_ext.ptr) {
                    res_str = cpp_has_feature_name(cpp, next->ident.ptr, true) ? "1" : "0";
                } else if (cur->ident.ptr == kw_has_cattr.ptr) {
                    /* Skip optional gnu:: / clang:: scope prefix -> return 0 for vendor-scoped */
                    if (next->next != NULL && pp_tok_is_punct(next->next, ":") &&
                        next->next->next != NULL && pp_tok_is_punct(next->next->next, ":")) {
                        res_str = "0";
                    } else {
                        res_str = cpp_has_c_attribute_val(cpp, next->ident.ptr);
                    }
                } else if (cur->ident.ptr == kw_has_ds.ptr) {
                    res_str = cpp_has_declspec_attribute_name(next->ident.ptr) ? "1" : "0";
                }
            }
            int pdepth = 1;
            while (next != NULL && pdepth > 0) {
                if (pp_tok_is_punct(next, "(")) { pdepth++; }
                else if (pp_tok_is_punct(next, ")")) { pdepth--; }
                next = next->next;
            }
            PpTok *num = pp_alloc_tok(cpp);
            memset(num, 0, sizeof(*num));
            num->kind = PP_NUMBER;
            num->loc = cur->loc;
            num->raw = res_str;
            num->raw_len = (uint32_t)strlen(res_str);
            out_tail->next = num;
            out_tail = num;
            cur = next;
            continue;
        }
        if (cur->kind == PP_IDENT &&
            (cur->ident.ptr == kw_has_inc.ptr || cur->ident.ptr == kw_has_inc_next.ptr) &&
            cur->next != NULL && pp_tok_is_punct(cur->next, "(")) {
            bool is_has_next = (cur->ident.ptr == kw_has_inc_next.ptr);
            PpTok *next = cur->next->next;
            PpTok arg_head;
            arg_head.next = NULL;
            PpTok *arg_tail = &arg_head;
            int pdepth = 1;
            while (next != NULL && pdepth > 0) {
                if (pp_tok_is_punct(next, "(")) { pdepth++; }
                else if (pp_tok_is_punct(next, ")")) {
                    pdepth--;
                    if (pdepth == 0) { next = next->next; break; }
                }
                PpTok *cp = pp_clone_tok(cpp, next);
                arg_tail->next = cp;
                arg_tail = cp;
                next = next->next;
            }
            PpTok *at = arg_head.next;
            if (at != NULL && at->kind != PP_STR && !pp_tok_is_punct(at, "<")) {
                at = expand_token_list(cpp, at);
            }
            bool is_angled = false;
            char hname[512];
            size_t hlen = 0u;
            if (at != NULL && at->kind == PP_STR && at->raw_len >= 2u) {
                is_angled = false;
                hlen = at->raw_len - 2u;
                if (hlen >= sizeof(hname)) { hlen = sizeof(hname) - 1u; }
                memcpy(hname, at->raw + 1u, hlen);
                hname[hlen] = '\0';
            } else if (at != NULL && pp_tok_is_punct(at, "<")) {
                is_angled = true;
                at = at->next;
                while (at != NULL && !pp_tok_is_punct(at, ">")) {
                    if (hlen + at->raw_len + 1u < sizeof(hname)) {
                        memcpy(hname + hlen, at->raw, at->raw_len);
                        hlen += at->raw_len;
                    }
                    at = at->next;
                }
                hname[hlen] = '\0';
            }
            bool found = false;
            if (hlen > 0u) {
                char *resolved = is_has_next
                                     ? resolve_include_path_ex(cpp, cur_file, hname, is_angled, true,
                                                               cpp->cur_inc_dir_idx, NULL, NULL, NULL, NULL)
                                     : resolve_include_path(cpp, cur_file, hname, is_angled, NULL, NULL, NULL);
                found = (resolved != NULL);
            }
            PpTok *num = pp_alloc_tok(cpp);
            memset(num, 0, sizeof(*num));
            num->kind = PP_NUMBER;
            num->loc = cur->loc;
            num->raw = found ? "1" : "0";
            num->raw_len = 1u;
            out_tail->next = num;
            out_tail = num;
            cur = next;
            continue;
        }
        if (cur->kind == PP_IDENT && cur->ident.ptr == kw_has_emb.ptr &&
            cur->next != NULL && pp_tok_is_punct(cur->next, "(")) {
            PpTok *next = cur->next->next;
            PpTok arg_head;
            arg_head.next = NULL;
            PpTok *arg_tail = &arg_head;
            int pdepth = 1;
            while (next != NULL && pdepth > 0) {
                if (pp_tok_is_punct(next, "(")) { pdepth++; }
                else if (pp_tok_is_punct(next, ")")) {
                    pdepth--;
                    if (pdepth == 0) { next = next->next; break; }
                }
                PpTok *cp = pp_clone_tok(cpp, next);
                arg_tail->next = cp;
                arg_tail = cp;
                next = next->next;
            }
            PpTok *at = arg_head.next;
            if (at != NULL && at->kind != PP_STR && !pp_tok_is_punct(at, "<")) {
                at = expand_token_list(cpp, at);
            }
            bool is_angled = false;
            char hname[512];
            size_t hlen = 0u;
            PpTok *pp = NULL;
            if (at != NULL && at->kind == PP_STR && at->raw_len >= 2u) {
                is_angled = false;
                hlen = at->raw_len - 2u;
                if (hlen >= sizeof(hname)) { hlen = sizeof(hname) - 1u; }
                memcpy(hname, at->raw + 1u, hlen);
                hname[hlen] = '\0';
                pp = at->next;
            } else if (at != NULL && pp_tok_is_punct(at, "<")) {
                is_angled = true;
                at = at->next;
                while (at != NULL && !pp_tok_is_punct(at, ">")) {
                    if (hlen + at->raw_len + 1u < sizeof(hname)) {
                        memcpy(hname + hlen, at->raw, at->raw_len);
                        hlen += at->raw_len;
                    }
                    at = at->next;
                }
                hname[hlen] = '\0';
                if (at != NULL && pp_tok_is_punct(at, ">")) { pp = at->next; }
            }
            bool params_ok = (hlen > 0u);
            bool has_lim = false;
            uint64_t lim_v = 0u;
            if (pp != NULL) {
                pp = expand_token_list(cpp, pp);
            }
            while (params_ok && pp != NULL) {
                if (pp->kind != PP_IDENT || pp->ident.ptr == NULL) {
                    params_ok = false;
                    break;
                }
                const char *pn = pp->ident.ptr;
                pp = pp->next;
                if (pp == NULL || !pp_tok_is_punct(pp, "(")) {
                    params_ok = false;
                    break;
                }
                PpTok *pargs = embed_collect_paren_args(cpp, &pp);
                if (strcmp(pn, "limit") == 0 || strcmp(pn, "__limit__") == 0) {
                    IfVal iv = eval_if_line_val(cpp, cur_file, pargs, cur->loc);
                    if (!iv.is_unsigned && iv.val < 0) {
                        params_ok = false;
                    } else {
                        has_lim = true;
                        lim_v = (uint64_t)iv.val;
                    }
                } else if (strcmp(pn, "prefix") == 0 || strcmp(pn, "__prefix__") == 0 ||
                           strcmp(pn, "suffix") == 0 || strcmp(pn, "__suffix__") == 0 ||
                           strcmp(pn, "if_empty") == 0 || strcmp(pn, "__if_empty__") == 0) {
                    /* supported standard parameter */
                } else {
                    params_ok = false;
                }
            }
            const char *res_digit = "0";
            if (params_ok) {
                size_t probe_len = 0u;
                ZeusReadFileStatus rst = embed_resolve_and_read(cpp, cur_file, hname, is_angled,
                                                               has_lim, lim_v, 0u, true,
                                                               NULL, &probe_len);
                if (rst == ZEUS_READ_FILE_OK) {
                    res_digit = (probe_len == 0u) ? "2" : "1";
                }
            }
            PpTok *num = pp_alloc_tok(cpp);
            memset(num, 0, sizeof(*num));
            num->kind = PP_NUMBER;
            num->loc = cur->loc;
            num->raw = res_digit;
            num->raw_len = 1u;
            out_tail->next = num;
            out_tail = num;
            cur = next;
            continue;
        }
        if (cur->kind == PP_IDENT && cur->ident.ptr == kw_defined.ptr) {
            PpTok *next = cur->next;
            while (next != NULL && next->kind == PP_END_MACRO) {
                next->end_macro->is_expanding = false;
                next = next->next;
            }
            bool has_lparen = false;
            if (next != NULL && pp_tok_is_punct(next, "(")) {
                has_lparen = true;
                next = next->next;
                while (next != NULL && next->kind == PP_END_MACRO) {
                    next->end_macro->is_expanding = false;
                    next = next->next;
                }
            }
            bool is_def = false;
            if (next != NULL && next->kind == PP_IDENT) {
                is_def = is_macro_or_builtin_defined(cpp, next->ident);
                next = next->next;
            } else {
                zeus_diag_emit(cpp->diags, ZEUS_DIAG_ERROR, cur->loc,
                              "expected macro name after 'defined'");
                cpp->had_error = true;
            }
            if (has_lparen) {
                while (next != NULL && next->kind == PP_END_MACRO) {
                    next->end_macro->is_expanding = false;
                    next = next->next;
                }
                if (next != NULL && pp_tok_is_punct(next, ")")) {
                    next = next->next;
                }
            }
            PpTok *num = pp_alloc_tok(cpp);
            memset(num, 0, sizeof(*num));
            num->kind = PP_NUMBER;
            num->loc = cur->loc;
            num->raw = is_def ? "1" : "0";
            num->raw_len = 1u;
            out_tail->next = num;
            out_tail = num;
            cur = next;
            continue;
        }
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
                        PpTok *rep_tail = NULL;
                        PpTok *rep = expand_one_macro(cpp, m, cur, &rest, &rep_tail);
                        if (rep != NULL) {
                            rep_tail->next = rest;
                            cur = rep;
                        } else {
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

    IfEval ev = {cpp, out_head.next, loc, 0u, false};
    IfVal res = eval_if_ternary(&ev, true);
    return res.val != 0;
}

IfVal eval_if_line_val(CppState *cpp, const char *cur_file, PpTok *line_toks,
                              ZeusSourceLoc loc) {
    (void)cur_file;
    PpTok *exp = expand_token_list(cpp, line_toks);
    IfEval ev = {cpp, exp, loc, 0u, false};
    return eval_if_ternary(&ev, true);
}

/* ---------- File Inclusion & #pragma once ---------- */

