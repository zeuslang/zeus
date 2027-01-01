#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${MODE:-debug}"
ZEUS="$ROOT/build/$MODE/zeus"
TMP_DIR="$ROOT/build/$MODE/diag_tests"
mkdir -p "$TMP_DIR"

if [[ ! -x "$ZEUS" ]]; then
    echo "[test-diag] error: $ZEUS not found; run make build first" >&2
    exit 1
fi

PASS=0
FAIL=0

expect_err() {
    local name="$1"
    local expect_substr="$2"
    local code="$3"
    local src="$TMP_DIR/${name}.c"
    local obj="$TMP_DIR/${name}.o"
    printf '%s\n' "$code" > "$src"

    local out=""
    local rc=0
    out="$("$ZEUS" -O0 -c "$src" -o "$obj" 2>&1)" || rc=$?

    if [[ "$rc" -eq 0 ]]; then
        echo "[test-diag] FAIL ($name): expected error containing '$expect_substr', but compile succeeded!" >&2
        FAIL=$((FAIL + 1))
        return
    fi
    if [[ "$out" != *"$expect_substr"* ]]; then
        echo "[test-diag] FAIL ($name): expected diagnostic containing '$expect_substr', got:" >&2
        echo "$out" >&2
        FAIL=$((FAIL + 1))
        return
    fi
    PASS=$((PASS + 1))
}

# C11 6.8.4.2p3: duplicate case values & multiple defaults
expect_err "dup_case" "duplicate case" \
    'int f(int x) { switch (x) { case 1: return 1; case 1: return 2; } return 0; }'
expect_err "dup_default" "multiple 'default'" \
    'int f(int x) { switch (x) { default: return 1; default: return 2; } }'
expect_err "case_outside_switch" "not within a switch" \
    'int f(void) { case 1: return 0; }'
expect_err "default_outside_switch" "not within a switch" \
    'int f(void) { default: return 0; }'
expect_err "switch_non_int" "not an integer" \
    'int f(double x) { switch (x) { default: return 0; } }'

# C11 6.8.6.2 / 6.8.6.3: break / continue placement
expect_err "break_outside" "not within a loop or switch" \
    'void f(void) { break; }'
expect_err "continue_outside" "not within a loop" \
    'void f(void) { continue; }'
expect_err "continue_in_switch" "not within a loop" \
    'void f(int x) { switch (x) { case 1: continue; } }'

# C11 6.8.6.4p1: return constraints
expect_err "return_val_in_void" "void function should not return a value" \
    'void f(void) { return 42; }'
expect_err "return_empty_in_nonvoid" "non-void function must return a value" \
    'int f(void) { return; }'

# C11 6.5.3.4p1 & 6.5.3.2p1: sizeof / & on bitfields, register vars, functions
expect_err "sizeof_bitfield" "bit-field" \
    'struct S { unsigned a : 3; }; int f(struct S s) { return (int)sizeof(s.a); }'
expect_err "addr_bitfield" "bit-field" \
    'struct S { unsigned a : 3; }; void *f(struct S *s) { return &s->a; }'
expect_err "addr_register" "register variable" \
    'int *f(void) { register int x = 1; return &x; }'
expect_err "sizeof_func" "function type" \
    'int g(void); int f(void) { return (int)sizeof(g); }'

# C11 6.5.16p2: assignment / inc / dec to const or non-modifiable lvalue
expect_err "assign_const" "const-qualified" \
    'void f(void) { const int x = 5; x = 6; }'
expect_err "compound_assign_const" "const-qualified" \
    'void f(void) { const int x = 5; x += 1; }'
expect_err "pre_inc_const" "const-qualified" \
    'void f(void) { const int x = 5; ++x; }'
expect_err "post_inc_const" "const-qualified" \
    'void f(void) { const int x = 5; x++; }'
expect_err "assign_const_member" "const-qualified" \
    'struct S { int x; }; void f(const struct S *p) { p->x = 1; }'
expect_err "assign_struct_with_const_field" "const-qualified" \
    'struct S { const int x; }; void f(struct S *a, struct S b) { *a = b; }'
expect_err "assign_array" "modifiable lvalue" \
    'void f(void) { int a[2] = {0}; int b[2] = {1}; a = b; }'
expect_err "assign_rvalue" "modifiable lvalue" \
    'void f(int x) { (x + 1) = 2; }'

# C11 6.7: duplicate members, duplicate params, duplicate locals, void variable, bad bitfield
expect_err "dup_struct_member" "duplicate member" \
    'struct S { int x; double x; };'
expect_err "dup_param" "redefinition of parameter" \
    'int f(int a, int a) { return a; }'
expect_err "dup_local" "redefinition of" \
    'int f(void) { int x = 1; int x = 2; return x; }'
expect_err "void_var" "incomplete type 'void'" \
    'void f(void) { void x; }'
expect_err "bitfield_too_wide" "invalid bitfield width" \
    'struct S { unsigned a : 33; };'
expect_err "bitfield_negative" "invalid bitfield width" \
    'struct S { int a : -1; };'

# C11 6.7.10 / 6.7.5 / 6.8.6.1: _Static_assert, _Alignas, undeclared goto label
expect_err "static_assert_fail" "static assertion failed" \
    '_Static_assert(sizeof(int) == 99, "bad int size");'
expect_err "static_assert_nonconst" "integer constant expression" \
    'void f(int x) { _Static_assert(x == 0, "nope"); }'
expect_err "alignas_non_pow2" "power-of-two" \
    '_Alignas(3) int g;'
expect_err "undeclared_label" "undeclared label" \
    'void f(void) { goto missing; }'
expect_err "dup_label" "duplicate label" \
    'void f(void) { L: ; L: ; }'

# C11 6.5.1.1 / 6.5.3.4 / 6.5.6 / 6.3.2.2: _Generic, sizeof/_Alignof, ptr/void/scalar ops
expect_err "generic_dup_type" "duplicate type" \
    'int f(int x) { return _Generic(x, int: 1, int: 2); }'
expect_err "generic_dup_default" "duplicate default" \
    'int f(int x) { return _Generic(x, default: 1, default: 2); }'
expect_err "generic_no_match" "no matching type" \
    'int f(double x) { return _Generic(x, int: 1, char: 2); }'
expect_err "sizeof_incomplete" "incomplete type" \
    'struct Incomplete; int f(void) { return (int)sizeof(struct Incomplete); }'
expect_err "sizeof_void" "incomplete type" \
    'int f(void) { return (int)sizeof(void); }'
expect_err "alignof_incomplete" "incomplete or function type" \
    'struct S; int f(void) { return (int)_Alignof(struct S); }'
expect_err "alignof_void" "incomplete or function type" \
    'int f(void) { return (int)_Alignof(void); }'
expect_err "ptr_add_ptr" "cannot add two pointers" \
    'void f(int *a, int *b) { (void)(a + b); }'
expect_err "ptr_sub_incompat" "incompatible types in subtraction" \
    'void f(int *a, double *b) { (void)(a - b); }'
expect_err "void_expr_in_add" "invalid use of void" \
    'void g(void); int f(void) { return g() + 1; }'
expect_err "non_scalar_if" "scalar type" \
    'struct S { int a; }; void f(struct S s) { if (s) {} }'
expect_err "non_scalar_while" "scalar type" \
    'struct S { int a; }; void f(struct S s) { while (s) {} }'
expect_err "non_scalar_lognot" "scalar type" \
    'struct S { int a; }; int f(struct S s) { return !s; }'
expect_err "assign_const_pointee" "const-qualified" \
    'void f(void) { int x = 1; const int *p = &x; *p = 2; }'
expect_err "assign_const_ptr" "const-qualified" \
    'void f(void) { int x = 1, y = 2; int * const p = &x; p = &y; }'
expect_err "assign_comma_rval" "modifiable lvalue" \
    'void f(void) { int a = 1, b = 2; (a, b) = 3; }'
expect_err "assign_ternary_rval" "modifiable lvalue" \
    'void f(int c) { int a = 1, b = 2; (c ? a : b) = 3; }'
expect_err "assign_cast_rval" "modifiable lvalue" \
    'void f(void) { int a = 1; (int)a = 2; }'

# C11 6.7.2.1 / 6.7.2.2 / 6.7.6.2 / 6.2.2 / 6.10.3: struct/FAM/bitfield/enum/linkage/macro
expect_err "struct_self_contain" "incomplete type" \
    'struct S { struct S x; };'
expect_err "incomplete_array_local" "incomplete type" \
    'void f(void) { int a[]; }'
expect_err "bitfield_float" "non-integer type" \
    'struct S { double x : 3; };'
expect_err "bitfield_named_zero" "zero width" \
    'struct S { int x : 0; };'
expect_err "fam_not_last" "flexible array member" \
    'struct S { int a[]; int b; };'
expect_err "fam_alone" "flexible array member" \
    'struct S { int a[]; };'
expect_err "fam_in_union" "flexible array member" \
    'union U { int a; int b[]; };'
expect_err "dup_enum_const" "redefinition of enumerator" \
    'enum E { A = 1, A = 2 };'
expect_err "array_of_funcs" "array of functions" \
    'int (a[3])(void);'
expect_err "linkage_conflict_ext_static" "follows non-static" \
    'extern int f(void); static int f(void) { return 1; }'
expect_err "func_redecl_diff_ret" "conflicting types" \
    'int f(int); double f(int);'
expect_err "func_redecl_diff_args" "conflicting types" \
    'int f(int); int f(int, int);'
expect_err "typedef_conflict" "conflicting typedef" \
    'typedef int T; typedef double T;'
expect_err "macro_redef_mismatch" "redefined with different definition" \
    $'#define X 1\n#define X 2\nint f(void) { return X; }'

# WG14 N1316 / N1356 / C11 6.5.4 / 6.5.16.1 / 6.7p3
expect_err "n1356_bool_bitfield_width" "invalid bitfield width" \
    'struct S { _Bool b : 2; };'
expect_err "n1316_assign_ptr_to_float" "pointer and floating type" \
    'void f(void *p) { float x = 0.0f; x = p; }'
expect_err "n1316_assign_float_to_ptr" "pointer and floating type" \
    'void f(float x) { void *p = 0; p = x; }'
expect_err "n1316_init_ptr_to_float" "pointer and floating type" \
    'void f(void *p) { float x = p; (void)x; }'
expect_err "n1316_call_float_to_ptr" "pointer and floating type" \
    'void g(void *); void f(float x) { g(x); }'
expect_err "n1316_return_float_as_ptr" "pointer and floating type" \
    'void *f(double d) { return d; }'
expect_err "n1316_cast_ptr_to_double" "cannot cast between pointer and floating" \
    'double f(void *p) { return (double)p; }'
expect_err "n1316_cast_double_to_ptr" "cannot cast between pointer and floating" \
    'void *f(double d) { return (void *)d; }'
expect_err "cast_struct_to_int" "invalid cast involving non-scalar" \
    'struct S { int x; }; int f(struct S s) { return (int)s; }'
expect_err "assign_struct_to_int" "aggregate and scalar" \
    'struct S { int x; }; int f(struct S s) { int a = 0; a = s; return a; }'
expect_err "assign_incompat_struct" "incompatible struct or union" \
    'struct A { int x; }; struct B { int x; }; void f(struct A a, struct B b) { a = b; }'
expect_err "same_scope_typedef_var_collision" "different kind of symbol" \
    'void f(void) { typedef int T; int T = 1; (void)T; }'
expect_err "same_scope_var_typedef_collision" "different kind of symbol" \
    'void f(void) { int T = 1; typedef int T; (void)T; }'
expect_err "same_scope_enum_typedef_collision" "different kind of symbol" \
    'void f(void) { enum { E = 1 }; typedef int E; }'

# C11 6.7.2.4 / 6.7.3 _Atomic constraints
expect_err "c11_atomic_spec_array" "cannot specify an array or function" \
    '_Atomic(int[4]) x;'
expect_err "c11_atomic_spec_func" "cannot specify an array or function" \
    '_Atomic(int(int)) x;'
expect_err "c11_atomic_spec_const" "cannot specify an atomic or qualified" \
    '_Atomic(const int) x;'
expect_err "c11_atomic_spec_nested_atomic" "cannot specify an atomic or qualified" \
    'typedef _Atomic int AI; _Atomic(AI) x;'
expect_err "c11_atomic_qual_array" "cannot be applied to array or function" \
    'typedef int A[4]; _Atomic A x;'
expect_err "c11_atomic_qual_func" "cannot be applied to array or function" \
    'typedef int F(int); _Atomic F x;'
expect_err "c11_atomic_load_void_ptr" "non-void object type" \
    '#include <stdatomic.h>
void f(void *p) { (void)atomic_load(p); }'

# C11 6.7.1 / 6.2.4 _Thread_local constraints
expect_err "c11_tls_func_decl" "_Thread_local is not allowed on functions" \
    '_Thread_local int f(void);'
expect_err "c11_tls_func_block" "_Thread_local is not allowed on function declarations" \
    'void g(void) { _Thread_local int f(void); }'
expect_err "c11_tls_param" "_Thread_local is not allowed on function parameters" \
    'void f(_Thread_local int x) { (void)x; }'
expect_err "c11_tls_block_auto" "block-scope _Thread_local variable must be static or extern" \
    'void f(void) { _Thread_local int x = 1; (void)x; }'
expect_err "c11_tls_typedef_combo" "_Thread_local cannot be combined" \
    '_Thread_local typedef int T;'
expect_err "c11_tls_auto_combo" "_Thread_local cannot be combined" \
    'void f(void) { _Thread_local auto int x = 1; (void)x; }'
expect_err "c11_tls_register_combo" "_Thread_local cannot be combined" \
    'void f(void) { _Thread_local register int x = 1; (void)x; }'
expect_err "c11_tls_redecl_conflict" "conflicts with previous declaration" \
    'int g_x; _Thread_local int g_x;'
expect_err "c11_tls_static_init_addr" "cannot initialize static object with address of thread-local" \
    '_Thread_local int tl_x = 1; int *gp = &tl_x;'

# N1570 clause-by-clause audit & WG14 DR constraint regressions
expect_err "n1570_6534_dr010_typedef_arr" "incomplete type" \
    'typedef int T[]; T a = {1}; int c = sizeof(T);'
expect_err "n1570_6762_dr047_incomp_elem" "array has incomplete element type" \
    'struct S; extern struct S a[1];'
expect_err "n1570_6762_dr119_multi_incomp" "array has incomplete element type" \
    'void f(void) { static int a[][] = {{1}}; (void)a; }'
expect_err "n1570_691_dr084_incomp_param" "parameter has incomplete type" \
    'struct S; void f(struct S x) { (void)x; }'
expect_err "n1570_6763_dr295_void_param" "may not have 'void' type" \
    'void f(void x);'
expect_err "n1570_6321_dr116_reg_arr_decay" "address of register variable requested" \
    'void f(void) { register int a[4] = {0}; (void)a; }'
expect_err "n1570_6722_dr118_enum_sizeof" "incomplete type" \
    'enum E { V = sizeof(enum E) };'
expect_err "n1570_6101_dr304_pp_unterm_char" "unterminated character literal" \
    $'#if '\''test\n#endif\nint x;'
expect_err "n1570_6511_generic_void" "complete object type" \
    'int x = _Generic(1, void: 1, default: 2);'
expect_err "n1570_6511_generic_func" "complete object type" \
    'int x = _Generic(1, int(void): 1, default: 2);'
expect_err "n1570_675p2_alignas_typedef" "_Alignas cannot be applied" \
    '_Alignas(8) typedef int T;'
expect_err "n1570_675p2_alignas_bitfield" "_Alignas cannot be applied" \
    'struct S { _Alignas(8) int b : 3; };'
expect_err "n1570_675p2_alignas_func" "_Alignas cannot be applied" \
    '_Alignas(16) void f(void);'
expect_err "n1570_675p2_alignas_param" "_Alignas cannot be applied" \
    'void f(_Alignas(16) int x) { (void)x; }'
expect_err "n1570_675p2_alignas_register" "_Alignas cannot be applied" \
    'void f(void) { _Alignas(16) register int x = 1; (void)x; }'
expect_err "n1570_675p4_alignas_smaller" "less than minimum alignment" \
    '_Alignas(1) int x;'
expect_err "n1570_692p3_static_tentative_incomp" "tentative definition with internal linkage" \
    'static int a[];'

# Object-like macro containing '#' is valid in -E preprocessing (C11 6.10.3.2),
# while stray '#' in compiled C source is still rejected cleanly.
if printf '#define FIXUP .section ".fixup",#alloc,#execinstr\nFIXUP\n' | "${ZEUS}" -E - >/dev/null 2>&1; then
    PASS=$((PASS + 1))
else
    echo "FAIL [cpp_obj_macro_hash]: -E rejected valid '#' in object-like macro" >&2
    FAIL=$((FAIL + 1))
fi
expect_err "stray_hash_in_c" "expected expression" $'#define BAD #\nint x = BAD 1;'

# =========================================================================
# Phase 3: Caret Diagnostics, ANSI Colors, Macro Backtraces, Warnings & Depfiles
# =========================================================================

expect_warn() {
    local name="$1"
    local flags="$2"
    local expect_substr="$3"
    local code="$4"
    local src="$TMP_DIR/${name}.c"
    local obj="$TMP_DIR/${name}.o"
    printf '%s\n' "$code" > "$src"
    local out=""
    local rc=0
    # shellcheck disable=SC2086
    out="$("$ZEUS" -O0 $flags -c "$src" -o "$obj" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 ]]; then
        echo "[test-diag] FAIL ($name): expected warning-only rc=0, got rc=$rc: $out" >&2
        FAIL=$((FAIL + 1)); return
    fi
    if [[ "$out" != *"$expect_substr"* ]]; then
        echo "[test-diag] FAIL ($name): expected warning '$expect_substr', got: $out" >&2
        FAIL=$((FAIL + 1)); return
    fi
    PASS=$((PASS + 1))
}

expect_clean() {
    local name="$1"
    local flags="$2"
    local code="$3"
    local src="$TMP_DIR/${name}.c"
    local obj="$TMP_DIR/${name}.o"
    printf '%s\n' "$code" > "$src"
    local out=""
    local rc=0
    # shellcheck disable=SC2086
    out="$("$ZEUS" -O0 $flags -c "$src" -o "$obj" 2>&1)" || rc=$?
    if [[ "$rc" -ne 0 || -n "$out" ]]; then
        echo "[test-diag] FAIL ($name): expected 0 warnings/errors, got rc=$rc out='$out'" >&2
        FAIL=$((FAIL + 1)); return
    fi
    PASS=$((PASS + 1))
}

# 1. Caret underline (^~~~) and ANSI color control
expect_err "caret_snippet" "^" 'int f(void) { int broken_var = ; return 0; }'
{
    printf '%s\n' 'int f(void) { return missing_ident; }' > "$TMP_DIR/color_t.c"
    c_on="$("$ZEUS" -fcolor-diagnostics -O0 -c "$TMP_DIR/color_t.c" -o "$TMP_DIR/color_t.o" 2>&1 || true)"
    c_off="$("$ZEUS" -fno-color-diagnostics -O0 -c "$TMP_DIR/color_t.c" -o "$TMP_DIR/color_t.o" 2>&1 || true)"
    if [[ "$c_on" == *$'\033['* && "$c_off" != *$'\033['* && "$c_off" == *"^~~~~"* ]]; then
        PASS=$((PASS + 1))
    else
        echo "[test-diag] FAIL (color_caret): on='$c_on' off='$c_off'" >&2
        FAIL=$((FAIL + 1))
    fi
}

# 2. Macro expansion backtrace chain (nested macros)
{
    printf '%s\n' \
        '#define INNER_BAD (const_x = 99)' \
        '#define OUTER_BAD INNER_BAD' \
        'void f(void) { const int const_x = 1; OUTER_BAD; }' > "$TMP_DIR/macro_bt.c"
    m_out="$("$ZEUS" -fno-color-diagnostics -O0 -c "$TMP_DIR/macro_bt.c" -o "$TMP_DIR/macro_bt.o" 2>&1 || true)"
    if [[ "$m_out" == *"const-qualified"* && "$m_out" == *"expanded from macro 'INNER_BAD'"* && "$m_out" == *"expanded from macro 'OUTER_BAD'"* ]]; then
        PASS=$((PASS + 1))
    else
        echo "[test-diag] FAIL (macro_backtrace): got: $m_out" >&2
        FAIL=$((FAIL + 1))
    fi
}

# 3. User-code warning flags
expect_warn "w_unused_var" "-Wall" "unused variable 'dead_v'" \
    'int f(void) { int dead_v = 5; return 0; }'
expect_clean "w_unused_var_attr" "-Wall -Werror" \
    'int f(void) { int __attribute__((unused)) ok_v = 5; int cast_v = 6; (void)cast_v; return 0; }'
expect_warn "w_unused_param" "-Wextra" "unused parameter 'unused_p'" \
    'int f(int a, int unused_p) { return a; }'
expect_clean "w_unused_param_ok" "-Wall -Wextra -Werror" \
    'int f(int a, int __attribute__((unused)) p2, int p3) { (void)p3; return a; }'
expect_warn "w_uninit" "-Wall" "is uninitialized when used here" \
    'int f(void) { int x; return x + 1; }'
expect_clean "w_uninit_ok" "-Wall -Werror" \
    'int f(int c) { int x; if (c) { x = 1; } else { x = 2; } return x; }'
expect_warn "w_shadow" "-Wshadow" "shadows a previous local" \
    'int f(int x) { { int x = 2; return x; } }'
expect_warn "w_format_mismatch" "-Wall" "expects argument of type 'char *'" \
    'extern int printf(const char *, ...); void f(void) { printf("%s", 123); }'
expect_warn "w_format_few_args" "-Wall" "more '%' conversions than data arguments" \
    'extern int printf(const char *, ...); void f(void) { printf("%d %d", 1); }'
expect_clean "w_format_ok" "-Wall -Werror" \
    'extern int printf(const char *, ...); void f(void) { printf("%d %s %.2f %p", 1, "hi", 2.5, (void *)0); }'
expect_warn "w_return_type" "-Wall" "control reaches end of non-void function" \
    'int f(int c) { if (c) return 1; }'
expect_clean "w_return_type_main" "-Wall -Werror" \
    'int main(void) { }'
expect_warn "w_sign_compare" "-Wextra" "different signedness" \
    'int f(int s, unsigned u) { return s < u; }'
expect_clean "w_sign_compare_const" "-Wextra -Werror" \
    'int f(unsigned u) { return u < 10; }'
expect_warn "w_conversion" "-Wconversion" "loses precision" \
    'int f(double d) { int i = d; return i; }'
expect_clean "w_conversion_explicit" "-Wconversion -Werror" \
    'int f(double d) { int i = (int)d; return i; }'
expect_clean "w_no_flag" "-Wall -Wno-unused-variable -Werror" \
    'int f(void) { int dead_v = 1; return 0; }'
expect_clean "w_suppress_all" "-Wall -Wextra -w -Werror" \
    'int f(int unused_p) { int dead_v; return dead_v; }'
# -Werror must fail compilation on warnings, and -Wno-error must revert
{
    printf '%s\n' 'int f(void) { int dead_v = 1; return 0; }' > "$TMP_DIR/werr.c"
    rc_err=0
    "$ZEUS" -Wall -Werror -c "$TMP_DIR/werr.c" -o "$TMP_DIR/werr.o" >/dev/null 2>&1 || rc_err=$?
    rc_noerr=0
    "$ZEUS" -Wall -Werror -Wno-error -c "$TMP_DIR/werr.c" -o "$TMP_DIR/werr.o" >/dev/null 2>&1 || rc_noerr=$?
    if [[ "$rc_err" -ne 0 && "$rc_noerr" -eq 0 ]]; then
        PASS=$((PASS + 1))
    else
        echo "[test-diag] FAIL (werror_toggle): rc_err=$rc_err rc_noerr=$rc_noerr" >&2
        FAIL=$((FAIL + 1))
    fi
}

# 4. Dependency files (-M, -MM, -MD, -MMD, -MF, -MT, -MQ, -MP) + real make incremental rebuild
{
    DEP_DIR="$TMP_DIR/dep_make_test"
    rm -rf "$DEP_DIR" && mkdir -p "$DEP_DIR"
    printf '%s\n' '#define VAL_A 10' > "$DEP_DIR/hdr_a.h"
    printf '%s\n' '#include "hdr_a.h"' '#define VAL_B (VAL_A + 5)' > "$DEP_DIR/hdr_b.h"
    printf '%s\n' '#include <stdint.h>' '#include "hdr_b.h"' 'int get_val(void) { return VAL_B; }' > "$DEP_DIR/mod.c"
    # -MM omits system <stdint.h>, keeps user headers, -MQ escapes '$' -> '$$'
    mm_out="$("$ZEUS" -MM -MQ 'foo$bar.o' -MP "$DEP_DIR/mod.c")"
    if [[ "$mm_out" == *'foo$$bar.o:'* && "$mm_out" == *"hdr_b.h"* && "$mm_out" == *"hdr_a.h"* && "$mm_out" != *"stdint.h"* ]]; then
        PASS=$((PASS + 1))
    else
        echo "[test-diag] FAIL (dep_MM_MQ): got: $mm_out" >&2
        FAIL=$((FAIL + 1))
    fi
    # -M includes system <stdint.h>
    m_out="$("$ZEUS" -M -MT custom.o "$DEP_DIR/mod.c")"
    if [[ "$m_out" == *"custom.o:"* && "$m_out" == *"stdint.h"* && "$m_out" == *"hdr_a.h"* ]]; then
        PASS=$((PASS + 1))
    else
        echo "[test-diag] FAIL (dep_M_MT): got: $m_out" >&2
        FAIL=$((FAIL + 1))
    fi
    # Real make incremental rebuild test using -MMD -MP -MF
    cat > "$DEP_DIR/Makefile" << EOF
ZEUS = $ZEUS
all: mod.o
mod.o: mod.c
	\$(ZEUS) -O1 -MMD -MP -MF mod.d -c mod.c -o mod.o
	@echo REBUILT >> build.log
-include mod.d
EOF
    (cd "$DEP_DIR" && make -s && make -s)
    cnt1="$(wc -l < "$DEP_DIR/build.log" | tr -d ' ')"
    sleep 1
    printf '%s\n' '#define VAL_A 20' > "$DEP_DIR/hdr_a.h"
    (cd "$DEP_DIR" && make -s)
    cnt2="$(wc -l < "$DEP_DIR/build.log" | tr -d ' ')"
    if [[ "$cnt1" == "1" && "$cnt2" == "2" ]]; then
        PASS=$((PASS + 1))
    else
        echo "[test-diag] FAIL (make_incremental_rebuild): cnt1=$cnt1 cnt2=$cnt2" >&2
        FAIL=$((FAIL + 1))
    fi
}

# 5. CLI tooling, assembly emission (-S), response files (@file), --ar, -E, dumps, and error paths
{
    CLI_DIR="$TMP_DIR/cli_tooling"
    rm -rf "$CLI_DIR" && mkdir -p "$CLI_DIR"
    printf '%s\n' '#define FORCE_INC_VAL 77' > "$CLI_DIR/forced.h"
    printf '%s\n' \
        '#include <stdint.h>' \
        'int helper_fn(int x) { return x + FORCE_INC_VAL; }' \
        'int main(void) { return helper_fn(3) == 80 ? 0 : 1; }' > "$CLI_DIR/cli_prog.c"

    # -S text assembly emission (ARM64 + x86_64)
    "$ZEUS" -O2 -include "$CLI_DIR/forced.h" -S "$CLI_DIR/cli_prog.c" -o "$CLI_DIR/cli_arm64.s"
    grep -q "helper_fn" "$CLI_DIR/cli_arm64.s"
    "$ZEUS" --target=x86_64-darwin -O2 -include "$CLI_DIR/forced.h" -S "$CLI_DIR/cli_prog.c" -o "$CLI_DIR/cli_x64.s"
    grep -q "helper_fn" "$CLI_DIR/cli_x64.s"
    PASS=$((PASS + 1))

    # -E preprocessing with -o and -MD
    "$ZEUS" -E -include "$CLI_DIR/forced.h" -MD -MF "$CLI_DIR/cli_pp.d" "$CLI_DIR/cli_prog.c" -o "$CLI_DIR/cli_prog.i"
    grep -q "77" "$CLI_DIR/cli_prog.i"
    "$ZEUS" -x cpp-output -O1 -c "$CLI_DIR/cli_prog.i" -o "$CLI_DIR/cli_from_i.o"
    PASS=$((PASS + 1))

    # @response files (nested + quoted)
    printf '%s\n' "-O2" "-include" "\"$CLI_DIR/forced.h\"" > "$CLI_DIR/sub.rsp"
    printf '%s\n' "@$CLI_DIR/sub.rsp" "-c" "$CLI_DIR/cli_prog.c" "-o" "$CLI_DIR/cli_rsp.o" > "$CLI_DIR/top.rsp"
    "$ZEUS" "@$CLI_DIR/top.rsp"
    PASS=$((PASS + 1))

    # zeus --ar subcommand (auto, --gnu, --bsd, --no-symtab)
    "$ZEUS" --ar rcs "$CLI_DIR/lib_auto.a" "$CLI_DIR/cli_rsp.o"
    "$ZEUS" --ar --gnu rcs "$CLI_DIR/lib_gnu.a" "$CLI_DIR/cli_rsp.o"
    "$ZEUS" --ar --bsd --no-symtab rc "$CLI_DIR/lib_bsd.a" "$CLI_DIR/cli_rsp.o"
    PASS=$((PASS + 1))

    # -dumpversion, -v, --help, -fcolor-diagnostics, -fno-color-diagnostics, -fsyntax-only
    "$ZEUS" -dumpversion >/dev/null
    "$ZEUS" --version >/dev/null
    "$ZEUS" --help >/dev/null
    "$ZEUS" -fcolor-diagnostics -fsyntax-only -include "$CLI_DIR/forced.h" "$CLI_DIR/cli_prog.c"
    "$ZEUS" -fno-color-diagnostics -fdiagnostics-color=auto -fsyntax-only -include "$CLI_DIR/forced.h" "$CLI_DIR/cli_prog.c"
    PASS=$((PASS + 1))

    # Dump flags (--dump-tokens, --dump-ast, --dump-ir, --dump-ir-opt, --dump-asm, --dump-safec-cfg)
    # covering SIMD, atomics, TLS, computed goto, varargs, alloca, Safe C CFG in ir_dump.c
    "$ZEUS" -O2 --dump-tokens --dump-ast --dump-ir --dump-ir-opt --dump-asm \
        -c "$ROOT/tests/corpus/50_phase4_opt_simd.c" -o "$CLI_DIR/d_simd.o" >/dev/null 2>&1
    "$ZEUS" -O2 --dump-ir --dump-ir-opt \
        -c "$ROOT/tests/corpus/45_c11_atomics.c" -o "$CLI_DIR/d_atom.o" >/dev/null 2>&1
    "$ZEUS" -O2 --dump-ir --dump-ir-opt \
        -c "$ROOT/tests/corpus/46_c11_tls.c" -o "$CLI_DIR/d_tls.o" >/dev/null 2>&1
    "$ZEUS" -O1 --dump-ir --dump-ir-opt \
        -c "$ROOT/tests/corpus/20_computed_goto.c" -o "$CLI_DIR/d_cgoto.o" >/dev/null 2>&1
    "$ZEUS" -O1 --dump-ir --dump-ir-opt \
        -c "$ROOT/tests/corpus/44_dyn_alloca.c" -o "$CLI_DIR/d_alloca.o" >/dev/null 2>&1
    "$ZEUS" -O1 --dump-ir --dump-ir-opt \
        -c "$ROOT/tests/corpus/06_varargs_control.c" -o "$CLI_DIR/d_va.o" >/dev/null 2>&1
    "$ZEUS" -fsafe-c -fsafe-c-bounds=proven -fsyntax-only --dump-safec-cfg -Rsafe-c-unsafe \
        "$ROOT/tests/safec/pass/03_proven_dot.c" >/dev/null 2>&1
    PASS=$((PASS + 1))

    # Extended CLI driver, archive, linker-flag, cross-target -L/-l, -S, and --use-system-ld paths
    printf '%s\n' 'int helper_fn(int x) { return x + 7; }' > "$CLI_DIR/libhelper.c"
    printf '%s\n' 'extern int helper_fn(int); int main(void) { return helper_fn(3) == 10 ? 0 : 1; }' > "$CLI_DIR/use_helper.c"
    "$ZEUS" -O1 -c "$CLI_DIR/libhelper.c" -o "$CLI_DIR/libhelper.o"
    "$ZEUS" --ar rcs "$CLI_DIR/libhelper.a" "$CLI_DIR/libhelper.o"
    "$ZEUS" --ar --gnu rcs "$CLI_DIR/libhelper_gnu.a" "$CLI_DIR/libhelper.o"
    "$ZEUS" --ar --bsd --no-symtab rc "$CLI_DIR/libhelper_bsd.a" "$CLI_DIR/libhelper.o"
    "$ZEUS" -O1 "$CLI_DIR/use_helper.c" -L "$CLI_DIR" -lhelper -lm -lpthread -Wl,-rpath,"$CLI_DIR" -o "$CLI_DIR/use_helper_bin"
    "$CLI_DIR/use_helper_bin"
    # Shared library + -install_name / -rpath / -MD on direct link (Darwin)
    if [[ "$(uname -s)" == "Darwin" ]]; then
        "$ZEUS" -O1 -shared -install_name "@rpath/libh.dylib" "$CLI_DIR/libhelper.c" -o "$CLI_DIR/libh.dylib"
        "$ZEUS" -O1 -MD -MF "$CLI_DIR/use_h.d" -MT "custom_tgt" -MP "$CLI_DIR/use_helper.c" \
            -L"$CLI_DIR" -lh -rpath "$CLI_DIR" -o "$CLI_DIR/use_h_dyn"
        "$CLI_DIR/use_h_dyn"
    fi
    # Cross-target -L/-l/-Wl flag resolution (Linux ELF & Windows PE)
    "$ZEUS" --target=arm64-linux -O1 -c "$CLI_DIR/libhelper.c" -o "$CLI_DIR/libhelper_lin.o"
    "$ZEUS" --ar --gnu rcs "$CLI_DIR/libhl.a" "$CLI_DIR/libhelper_lin.o"
    "$ZEUS" --target=arm64-linux -O1 -shared -Wl,-soname,libhl.so "$CLI_DIR/libhelper.c" -o "$CLI_DIR/libhl.so"
    "$ZEUS" --target=arm64-linux -O1 "$CLI_DIR/use_helper.c" -L "$CLI_DIR" -lhl -lm -Wl,-rpath=/tmp -o "$CLI_DIR/lin_bin"
    "$ZEUS" --target=arm64-windows -O1 -shared -Wl,--out-implib="$CLI_DIR/libhw.lib" \
        "$CLI_DIR/libhelper.c" -o "$CLI_DIR/hw.dll"
    "$ZEUS" --target=arm64-windows -O1 "$CLI_DIR/use_helper.c" -L "$CLI_DIR" -lhw -lbcrypt -o "$CLI_DIR/win_bin.exe"
    # System linker fallback (--use-system-ld) + -S text assembly + stdin '-' + -framework (Darwin)
    "$ZEUS" -O1 -S "$CLI_DIR/libhelper.c" -o "$CLI_DIR/libhelper.s"
    printf 'int stdin_fn(void) { return 42; }\n' | "$ZEUS" -O1 -x c - -c -o "$CLI_DIR/stdin.o"
    "$ZEUS" -O1 --use-system-ld "$CLI_DIR/use_helper.c" "$CLI_DIR/libhelper.o" -o "$CLI_DIR/sysld_bin"
    "$CLI_DIR/sysld_bin"
    if [[ "$(uname -s)" == "Darwin" ]]; then
        printf '%s\n' 'int main(void) { return 0; }' > "$CLI_DIR/fw_test.c"
        "$ZEUS" -O1 "$CLI_DIR/fw_test.c" -framework Foundation -o "$CLI_DIR/fw_bin"
        "$CLI_DIR/fw_bin"
    fi
    PASS=$((PASS + 1))

    # C8.5.2: Strict warning parity (-Wmissing-prototypes, -Wstrict-prototypes, -Wundef, -Wcast-qual),
    # <intrin.h> intrinsics, zero-flag embedded builtin headers, and tree-sitter/runtime/src/atomic.h
    cat > "$CLI_DIR/w_strict_test.c" << 'EOF'
#if UNDEF_MACRO_C852
int never_here(void);
#endif
int old_style();
int no_proto_fn(int x) { return x + 1; }
int drop_const(const int *p) { return *(int *)p; }
EOF
    "$ZEUS" -O0 -Wmissing-prototypes -Wstrict-prototypes -Wundef -Wcast-qual \
        -c "$CLI_DIR/w_strict_test.c" -o "$CLI_DIR/w_strict_test.o" 2> "$CLI_DIR/w_strict.err"
    for wflag in "Wundef" "Wstrict-prototypes" "Wmissing-prototypes" "Wcast-qual"; do
        if ! grep -q "$wflag" "$CLI_DIR/w_strict.err"; then
            echo "[test-diag] FAIL (C8.5.2 warnings): missing -$wflag in:" >&2
            cat "$CLI_DIR/w_strict.err" >&2
            FAIL=$((FAIL + 1))
        else
            PASS=$((PASS + 1))
        fi
    done
    # Verify -Werror=<flag> promotes each new warning to an error
    for wflag in "undef" "strict-prototypes" "missing-prototypes" "cast-qual"; do
        set +e
        "$ZEUS" -O0 "-Werror=$wflag" -c "$CLI_DIR/w_strict_test.c" \
            -o "$CLI_DIR/w_err_${wflag}.o" >/dev/null 2>&1
        wrc=$?
        set -e
        if [[ "$wrc" -eq 0 ]]; then
            echo "[test-diag] FAIL (C8.5.2 -Werror=$wflag): expected non-zero exit" >&2
            FAIL=$((FAIL + 1))
        else
            PASS=$((PASS + 1))
        fi
    done
    # Verify clean code emits 0 warnings under all strict flags
    cat > "$CLI_DIR/w_clean.c" << 'EOF'
#define DEFINED_FLAG 1
#if defined(DEFINED_FLAG) && DEFINED_FLAG
int clean_fn(const int *p);
int clean_fn(const int *p) {
    const int *q = (const int *)p;
    return *q;
}
#endif
EOF
    "$ZEUS" -O0 -Wall -Wextra -Werror -Wmissing-prototypes -Wstrict-prototypes -Wundef -Wcast-qual \
        -c "$CLI_DIR/w_clean.c" -o "$CLI_DIR/w_clean.o"
    PASS=$((PASS + 1))

    # Verify bundled <intrin.h> & <stdatomic.h> resolve with zero -isystem flags and execute cleanly
    cat > "$CLI_DIR/intrin_test.c" << 'EOF'
#include <intrin.h>
#include <stdatomic.h>
#include <stdio.h>
int main(void) {
    long v = 10L;
    long r1 = _InterlockedIncrement(&v);
    long r2 = _InterlockedDecrement(&v);
    long r3 = _InterlockedExchangeAdd(&v, 5L);
    long r4 = _InterlockedCompareExchange(&v, 42L, 15L);
    unsigned long idx = 99UL;
    unsigned char b1 = _BitScanForward(&idx, 0x00100000UL);
    unsigned long ridx = 99UL;
    unsigned char b2 = _BitScanReverse(&ridx, 0x00100000UL);
    unsigned short bs16 = _byteswap_ushort(0x1234u);
    unsigned long bs32 = _byteswap_ulong(0x12345678UL);
    unsigned long long bs64 = _byteswap_uint64(0x0123456789ABCDEFULL);
    unsigned int rl = _rotl(0x12345678u, 8);
    unsigned int rr = _rotr(0x12345678u, 8);
    _ReadWriteBarrier();
    if (r1 != 11L || r2 != 10L || r3 != 10L || r4 != 15L || v != 42L) return 1;
    if (!b1 || idx != 20UL || !b2 || ridx != 20UL) return 2;
    if (bs16 != 0x3412u || bs32 != 0x78563412UL || bs64 != 0xEFCDAB8967452301ULL) return 3;
    if (rl != 0x34567812u || rr != 0x78123456u) return 4;
    return 0;
}
EOF
    "$ZEUS" -O2 -Wall -Wextra -Werror "$CLI_DIR/intrin_test.c" -o "$CLI_DIR/intrin_test"
    "$CLI_DIR/intrin_test"
    PASS=$((PASS + 1))

    # Optional read-only check against ../atlas/deps/tree-sitter/runtime/src/atomic.h if present
    if [[ -f "$ROOT/../atlas/deps/tree-sitter/runtime/src/atomic.h" ]]; then
        cat > "$CLI_DIR/ts_atomic_chk.c" << EOF
#include "$ROOT/../atlas/deps/tree-sitter/runtime/src/atomic.h"
int ts_atomic_smoke(void);
int ts_atomic_smoke(void) {
    size_t v = 7u;
    uint32_t c = 3u;
    return (int)(atomic_load(&v) + atomic_inc(&c) + atomic_dec(&c));
}
EOF
        "$ZEUS" -std=c11 -Wall -Wextra -Werror -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-qual \
            -O2 -c "$CLI_DIR/ts_atomic_chk.c" -o "$CLI_DIR/ts_atomic_chk.o"
        PASS=$((PASS + 1))
    fi

    # Campaign 17 M3: -Wredundant-cast & -Wunused-function lint tests
    cat > "$CLI_DIR/c17_lints.c" << 'EOF'
static int dead_helper(int x) { return x + 1; }
static inline int ok_inline_helper(int x) { return x + 2; }
__attribute__((unused)) static int ok_unused_attr(int x) { return x + 3; }
static int live_helper(int x) { return x * 2; }
int use_lints(int a, const int *p) {
    int b = (int)a;       /* redundant cast */
    (void)b;              /* (void) discard: never redundant */
    void *np = (void *)0; /* NULL cast: never redundant */
    (void)np;
    long l = (long)a;     /* widening cast: not redundant */
    const int *q = (const int *)p; /* redundant pointer cast */
    return live_helper((int)l + *q);
}
EOF
    lint_out="$("$ZEUS" -Wredundant-cast -Wunused-function -c "$CLI_DIR/c17_lints.c" -o "$CLI_DIR/c17_lints.o" 2>&1)"
    if [[ "$lint_out" != *"redundant-cast"* ]] ||
       [[ "$lint_out" != *"unused function 'dead_helper'"* ]] ||
       [[ "$lint_out" == *"ok_inline_helper"* ]] ||
       [[ "$lint_out" == *"ok_unused_attr"* ]] ||
       [[ "$lint_out" == *"live_helper"* ]]; then
        echo "[test-diag] FAIL (c17_lints): unexpected output:" >&2
        echo "$lint_out" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi
    set +e
    "$ZEUS" -Werror=redundant-cast -c "$CLI_DIR/c17_lints.c" -o "$CLI_DIR/c17_lints_err.o" >/dev/null 2>&1
    rc_rc=$?
    "$ZEUS" -Werror=unused-function -c "$CLI_DIR/c17_lints.c" -o "$CLI_DIR/c17_lints_err2.o" >/dev/null 2>&1
    rc_uf=$?
    set -e
    if [[ "$rc_rc" -eq 0 || "$rc_uf" -eq 0 ]]; then
        echo "[test-diag] FAIL (c17_lints -Werror promotion): rc_rc=$rc_rc rc_uf=$rc_uf" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi

    # Campaign 22 (C19-3 & C19-4): formatted Safe C hints + caret accuracy after backslash-newline splices
    cat > "$CLI_DIR/c22_splice_hint.c" << 'EOF'
#define C22_MULTILINE_ADD(a, b) \
    ((a) + \
     (b))

#include <safec.h>
#include <stdint.h>

typedef ZB_DISTINCT uint64_t VmId;

int main(void) {
    uint64_t raw = C22_MULTILINE_ADD(40u, 2u);
    VmId v = 10;
    v += raw;
    return (int)(uint64_t)v;
}
EOF
    set +e
    c22_out="$("$ZEUS" -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only "$CLI_DIR/c22_splice_hint.c" 2>&1)"
    c22_rc=$?
    set -e
    if [[ "$c22_rc" -eq 0 ]] ||
       [[ "$c22_out" != *":13:7: error: [SC0212]"* ]] ||
       [[ "$c22_out" != *"'(VmId)expr'"* ]] ||
       [[ "$c22_out" == *"'(%s)expr'"* ]] ||
       [[ "$c22_out" != *"13 |     v += raw;"* ]]; then
        echo "[test-diag] FAIL (c22_splice_hint): unexpected diagnostic output:" >&2
        echo "$c22_out" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi

    cat > "$CLI_DIR/c22_out_hint.c" << 'EOF'
#include <safec.h>
void bad_out(_Out int *out_val, int cond) {
    if (cond) { *out_val = 1; }
}
EOF
    set +e
    c22_out2="$("$ZEUS" -fsafe-c -fsafe-c-bounds=runtime -fsyntax-only "$CLI_DIR/c22_out_hint.c" 2>&1)"
    c22_rc2=$?
    set -e
    if [[ "$c22_rc2" -eq 0 ]] ||
       [[ "$c22_out2" != *"[SC0208]"* ]] ||
       [[ "$c22_out2" != *"assign to *out_val on every path"* ]] ||
       [[ "$c22_out2" == *"assign to *%s"* ]]; then
        echo "[test-diag] FAIL (c22_out_hint): unexpected diagnostic output:" >&2
        echo "$c22_out2" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi

    # Campaign 26: -ferror-limit=N, -ferror-limit=0 (unlimited), and zero post-cap orphan notes
    {
        echo "#include <safec.h>"
        echo "int many_errs(int *_Nullable p) {"
        echo "    int s = 0;"
        for k in $(seq 1 80); do
            echo "    s += *p;"
        done
        echo "    return s;"
        echo "}"
    } > "$CLI_DIR/c26_many_errs.c"
    set +e
    c26_lim3="$("$ZEUS" -fsafe-c -fsafe-c-bounds=runtime -ferror-limit=3 -fsyntax-only "$CLI_DIR/c26_many_errs.c" 2>&1)"
    c26_rc3=$?
    c26_lim0="$("$ZEUS" -fsafe-c -fsafe-c-bounds=runtime -ferror-limit=0 -fsyntax-only "$CLI_DIR/c26_many_errs.c" 2>&1)"
    c26_rc0=$?
    set -e
    c26_e3="$(printf '%s\n' "$c26_lim3" | grep -c 'error: \[SC0020\]' || true)"
    c26_n3="$(printf '%s\n' "$c26_lim3" | grep -c ': note: ' || true)"
    c26_e0="$(printf '%s\n' "$c26_lim0" | grep -c 'error: \[SC0020\]' || true)"
    if [[ "$c26_rc3" -eq 0 ]] || [[ "$c26_e3" -ne 3 ]] || [[ "$c26_n3" -ne 3 ]] ||
       [[ "$c26_lim3" != *"too many errors emitted, stopping now [-ferror-limit=]"* ]] ||
       [[ "$c26_rc0" -eq 0 ]] || [[ "$c26_e0" -ne 80 ]]; then
        echo "[test-diag] FAIL (c26_error_limit): rc3=$c26_rc3 e3=$c26_e3 n3=$c26_n3 rc0=$c26_rc0 e0=$c26_e0" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi

    # -Wduplicated-branches (enabled via -Wextra / -Wduplicated-branches, silenced via -Wno-duplicated-branches)
    cat > "$CLI_DIR/dup_branch_test.c" <<'EOF'
#define ZGIT_OK 0
int dup_fn(int c) {
    int r = c ? ZGIT_OK : ZGIT_OK;
    if (c) { r = 1; } else { r = 1; }
    return r;
}
EOF
    set +e
    dup_out="$("$ZEUS" -Wextra -fsyntax-only "$CLI_DIR/dup_branch_test.c" 2>&1)"
    dup_rc=$?
    dup_err_out="$("$ZEUS" -Wextra -Werror -fsyntax-only "$CLI_DIR/dup_branch_test.c" 2>&1)"
    dup_err_rc=$?
    dup_no_out="$("$ZEUS" -Wextra -Wno-duplicated-branches -Werror -fsyntax-only "$CLI_DIR/dup_branch_test.c" 2>&1)"
    dup_no_rc=$?
    set -e
    dup_cnt="$(printf '%s\n' "$dup_out" | grep -c '\-Wduplicated-branches' || true)"
    if [[ "$dup_rc" -ne 0 || "$dup_cnt" -ne 2 || "$dup_err_rc" -eq 0 || "$dup_no_rc" -ne 0 || -n "$dup_no_out" ]]; then
        echo "[test-diag] FAIL (duplicated_branches): rc=$dup_rc cnt=$dup_cnt err_rc=$dup_err_rc no_rc=$dup_no_rc" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi

    # Enforced _Must_use / warn_unused_result (default-on, silenced by (void)fn() or -Wno-unused-result)
    cat > "$CLI_DIR/must_use_test.c" <<'EOF'
#include <safec.h>
_Must_use static int must_fn(int x) { return x + 1; }
int main(void) {
    (void)must_fn(1);
    must_fn(2);
    return 0;
}
EOF
    set +e
    mu_out="$("$ZEUS" -fsyntax-only "$CLI_DIR/must_use_test.c" 2>&1)"
    mu_rc=$?
    mu_err_out="$("$ZEUS" -Werror=unused-result -fsyntax-only "$CLI_DIR/must_use_test.c" 2>&1)"
    mu_err_rc=$?
    mu_no_out="$("$ZEUS" -Wno-unused-result -Werror -fsyntax-only "$CLI_DIR/must_use_test.c" 2>&1)"
    mu_no_rc=$?
    set -e
    mu_cnt="$(printf '%s\n' "$mu_out" | grep -c '\-Wunused-result' || true)"
    if [[ "$mu_rc" -ne 0 || "$mu_cnt" -ne 1 || "$mu_err_rc" -eq 0 || "$mu_no_rc" -ne 0 || -n "$mu_no_out" ]]; then
        echo "[test-diag] FAIL (must_use): rc=$mu_rc cnt=$mu_cnt err_rc=$mu_err_rc no_rc=$mu_no_rc" >&2
        FAIL=$((FAIL + 1))
    else
        PASS=$((PASS + 1))
    fi

    # CLI error handling paths (must exit non-zero cleanly without crashing)
    for bad_args in \
        "--unknown-cli-flag" \
        "-ferror-limit=abc" \
        "-o" \
        "-MF" \
        "-MT" \
        "-x bogus" \
        "-fsafe-c-bounds=invalid" \
        "-fsafe-c-panic=invalid" \
        "-fsafe-c -fsyntax-only $ROOT/tests/safec/pass/03_proven_dot.c" \
        "-fsafe-c -fno-bounds-safety $CLI_DIR/cli_prog.c" \
        "@$CLI_DIR/does_not_exist.rsp"; do
        set +e
        # shellcheck disable=SC2086
        "$ZEUS" $bad_args >/dev/null 2>&1
        brc=$?
        set -e
        if [[ "$brc" -eq 0 || "$brc" -ge 128 ]]; then
            echo "[test-diag] FAIL (cli_bad_args: $bad_args): rc=$brc" >&2
            FAIL=$((FAIL + 1))
        else
            PASS=$((PASS + 1))
        fi
    done
}

if [[ "$FAIL" -ne 0 ]]; then
    echo "[test-diag:$MODE] FAILED: $FAIL/$((PASS + FAIL)) diagnostic checks failed." >&2
    exit 1
fi
echo "[test-diag:$MODE] ALL $PASS C11 CONSTRAINT & TOOLING DIAGNOSTIC TESTS PASSED."
