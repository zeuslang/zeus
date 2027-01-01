#include "backend/x86_64/x86_64_enc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;

static void check_bytes(const char *name, const ZeusBuf *b, const uint8_t *exp, size_t n) {
    g_checks++;
    if (b->len != n || memcmp(b->data, exp, n) != 0) {
        fprintf(stderr, "FAIL [test_x86_64_enc] %s: got %zu bytes (", name, b->len);
        for (size_t i = 0u; i < b->len; i++) { fprintf(stderr, "%02x ", b->data[i]); }
        fprintf(stderr, "), expected %zu bytes (", n);
        for (size_t i = 0u; i < n; i++) { fprintf(stderr, "%02x ", exp[i]); }
        fprintf(stderr, ")\n");
        exit(1);
    }
}

int main(void) {
    ZeusBuf b;
    zeus_buf_init(&b);

    /* push rbp; mov rbp, rsp; pop rbp; ret */
    (void)x64_push(&b, X64_RBP);
    (void)x64_mov_rr(&b, true, X64_RBP, X64_RSP);
    (void)x64_pop(&b, X64_RBP);
    (void)x64_ret(&b);
    {
        const uint8_t exp[] = { 0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3 };
        check_bytes("prologue_epilogue", &b, exp, sizeof(exp));
    }

    /* mov rax, [rsp + 0x10] -> SIB 0x24 required for RSP */
    b.len = 0u;
    (void)x64_load_mem(&b, 8u, false, X64_RAX, X64_RSP, 16);
    {
        const uint8_t exp[] = { 0x48, 0x8b, 0x44, 0x24, 0x10 };
        check_bytes("ldr_rsp_disp8", &b, exp, sizeof(exp));
    }

    /* mov r12, [rbp + 0] -> mod=01 disp8=0 required for RBP! */
    b.len = 0u;
    (void)x64_load_mem(&b, 8u, false, X64_R12, X64_RBP, 0);
    {
        const uint8_t exp[] = { 0x4c, 0x8b, 0x65, 0x00 };
        check_bytes("ldr_r12_rbp0", &b, exp, sizeof(exp));
    }

    /* mov byte [rdi], sil -> REX=0x40 required for SIL */
    b.len = 0u;
    (void)x64_store_mem(&b, 1u, X64_RSI, X64_RDI, 0);
    {
        const uint8_t exp[] = { 0x40, 0x88, 0x37 };
        check_bytes("str_sil_rdi", &b, exp, sizeof(exp));
    }

    /* addsd xmm0, xmm8 */
    b.len = 0u;
    (void)x64_fadd(&b, true, X64_XMM0, X64_XMM8);
    {
        const uint8_t exp[] = { 0xf2, 0x41, 0x0f, 0x58, 0xc0 };
        check_bytes("addsd_xmm0_xmm8", &b, exp, sizeof(exp));
    }

    /* lea rax, [rip + 0] */
    b.len = 0u;
    size_t doff = 0u;
    (void)x64_lea_rip(&b, X64_RAX, 0, &doff);
    {
        const uint8_t exp[] = { 0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00 };
        check_bytes("lea_rip", &b, exp, sizeof(exp));
        if (doff != 3u) { fprintf(stderr, "FAIL disp_off\n"); exit(1); }
    }

    /* imul r10, r11; cqo; idiv rcx */
    b.len = 0u;
    (void)x64_imul_rr(&b, true, X64_R10, X64_R11);
    (void)x64_cdq_cqo(&b, true);
    (void)x64_idiv(&b, true, X64_RCX);
    {
        const uint8_t exp[] = { 0x4d, 0x0f, 0xaf, 0xd3, 0x48, 0x99, 0x48, 0xf7, 0xf9 };
        check_bytes("imul_cqo_idiv", &b, exp, sizeof(exp));
    }

    /* AVX2 256-bit YMM & FMA3 golden assertions (verified against clang -mavx2 -mfma) */
    b.len = 0u;
    (void)x64_vmovdqu_load(&b, true, X64_XMM0, X64_RDI, 0);
    {
        const uint8_t exp[] = { 0xc5, 0xfe, 0x6f, 0x07 };
        check_bytes("vmovdqu_ymm0_rdi", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_vmovdqu_load(&b, true, X64_XMM8, X64_R9, 32);
    {
        const uint8_t exp[] = { 0xc4, 0x41, 0x7e, 0x6f, 0x41, 0x20 };
        check_bytes("vmovdqu_ymm8_r9_32", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_vmovdqu_store(&b, true, X64_XMM0, X64_RDI, 32);
    {
        const uint8_t exp[] = { 0xc5, 0xfe, 0x7f, 0x47, 0x20 };
        check_bytes("vmovdqu_store_ymm0", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_vpaddd(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vpaddd(&b, true, X64_XMM8, X64_XMM9, X64_XMM10);
    (void)x64_vpmulld(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    {
        const uint8_t exp[] = {
            0xc5, 0xf5, 0xfe, 0xc2,
            0xc4, 0x41, 0x35, 0xfe, 0xc2,
            0xc4, 0xe2, 0x75, 0x40, 0xc2
        };
        check_bytes("avx2_vpaddd_vpmulld", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_vaddps(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vmulps(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vaddpd(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vmulpd(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    {
        const uint8_t exp[] = {
            0xc5, 0xf4, 0x58, 0xc2,
            0xc5, 0xf4, 0x59, 0xc2,
            0xc5, 0xf5, 0x58, 0xc2,
            0xc5, 0xf5, 0x59, 0xc2
        };
        check_bytes("avx2_fp_add_mul", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_vfmadd231ps(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vfmadd231pd(&b, true, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vfmadd231ps(&b, false, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vfmadd231pd(&b, false, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vfmadd231ss(&b, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vfmadd231sd(&b, X64_XMM0, X64_XMM1, X64_XMM2);
    (void)x64_vfmadd231sd(&b, X64_XMM8, X64_XMM9, X64_XMM10);
    (void)x64_vzeroupper(&b);
    {
        const uint8_t exp[] = {
            0xc4, 0xe2, 0x75, 0xb8, 0xc2,
            0xc4, 0xe2, 0xf5, 0xb8, 0xc2,
            0xc4, 0xe2, 0x71, 0xb8, 0xc2,
            0xc4, 0xe2, 0xf1, 0xb8, 0xc2,
            0xc4, 0xe2, 0x71, 0xb9, 0xc2,
            0xc4, 0xe2, 0xf1, 0xb9, 0xc2,
            0xc4, 0x42, 0xb1, 0xb9, 0xc2,
            0xc5, 0xf8, 0x77
        };
        check_bytes("fma3_vfmadd231_vzeroupper", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_vmovdqa_rr(&b, true, X64_XMM1, X64_XMM11);
    (void)x64_vpbroadcastd(&b, true, X64_XMM10, X64_XMM10);
    (void)x64_vbroadcastss(&b, true, X64_XMM10, X64_XMM10);
    (void)x64_vbroadcastsd(&b, X64_XMM10, X64_XMM10);
    (void)x64_vextracti128(&b, X64_XMM1, X64_XMM11, 1u);
    (void)x64_vextractf128(&b, X64_XMM1, X64_XMM11, 1u);
    (void)x64_vpshufd(&b, false, X64_XMM1, X64_XMM0, 0x4eu);
    (void)x64_vaddss(&b, X64_XMM0, X64_XMM0, X64_XMM1);
    (void)x64_vaddsd(&b, X64_XMM0, X64_XMM0, X64_XMM1);
    {
        const uint8_t exp[] = {
            0xc4, 0xc1, 0x7d, 0x6f, 0xcb,
            0xc4, 0x42, 0x7d, 0x58, 0xd2,
            0xc4, 0x42, 0x7d, 0x18, 0xd2,
            0xc4, 0x42, 0x7d, 0x19, 0xd2,
            0xc4, 0x63, 0x7d, 0x39, 0xd9, 0x01,
            0xc4, 0x63, 0x7d, 0x19, 0xd9, 0x01,
            0xc5, 0xf9, 0x70, 0xc8, 0x4e,
            0xc5, 0xfa, 0x58, 0xc1,
            0xc5, 0xfb, 0x58, 0xc1
        };
        check_bytes("avx2_256_broadcast_extract_reduce", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_lock_cmpxchg(&b, 1u, X64_R10, X64_R11);
    (void)x64_lock_cmpxchg(&b, 2u, X64_R10, X64_R11);
    (void)x64_lock_cmpxchg(&b, 4u, X64_R10, X64_R11);
    (void)x64_lock_cmpxchg(&b, 8u, X64_R10, X64_R11);
    {
        const uint8_t exp[] = {
            0xf0, 0x45, 0x0f, 0xb0, 0x1a,
            0xf0, 0x66, 0x45, 0x0f, 0xb1, 0x1a,
            0xf0, 0x45, 0x0f, 0xb1, 0x1a,
            0xf0, 0x4d, 0x0f, 0xb1, 0x1a
        };
        check_bytes("lock_cmpxchg_1_2_4_8", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_mfence(&b);
    (void)x64_xchg_mem(&b, 1u, X64_R10, X64_RAX);
    (void)x64_xchg_mem(&b, 2u, X64_R10, X64_RAX);
    (void)x64_xchg_mem(&b, 4u, X64_R10, X64_RAX);
    (void)x64_xchg_mem(&b, 8u, X64_R10, X64_RAX);
    (void)x64_lock_xadd(&b, 1u, X64_R10, X64_RAX);
    (void)x64_lock_xadd(&b, 2u, X64_R10, X64_RAX);
    (void)x64_lock_xadd(&b, 4u, X64_R10, X64_RAX);
    (void)x64_lock_xadd(&b, 8u, X64_R10, X64_RAX);
    {
        const uint8_t exp[] = {
            0x0f, 0xae, 0xf0,
            0x41, 0x86, 0x02,
            0x66, 0x41, 0x87, 0x02,
            0x41, 0x87, 0x02,
            0x49, 0x87, 0x02,
            0xf0, 0x41, 0x0f, 0xc0, 0x02,
            0xf0, 0x66, 0x41, 0x0f, 0xc1, 0x02,
            0xf0, 0x41, 0x0f, 0xc1, 0x02,
            0xf0, 0x49, 0x0f, 0xc1, 0x02
        };
        check_bytes("mfence_xchg_lock_xadd", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    {
        size_t d1 = 0u, d2 = 0u;
        (void)x64_mov_rip_load32(&b, X64_RAX, 0x1234, &d1);
        (void)x64_call_mem_indirect(&b, X64_RDI);
        (void)x64_mov_fs_zero(&b, X64_RAX);
        (void)x64_mov_gs_off32(&b, X64_R10, 0x58u);
        (void)x64_lea_disp32(&b, X64_RAX, X64_RAX, -16, &d2);
        const uint8_t exp[] = {
            0x8b, 0x05, 0x34, 0x12, 0x00, 0x00,
            0xff, 0x17,
            0x64, 0x48, 0x8b, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00,
            0x65, 0x4c, 0x8b, 0x14, 0x25, 0x58, 0x00, 0x00, 0x00,
            0x48, 0x8d, 0x80, 0xf0, 0xff, 0xff, 0xff
        };
        check_bytes("tls_x86_64_encs", &b, exp, sizeof(exp));
        if (d1 != 2u || d2 != 29u) {
            fprintf(stderr, "FAIL [tls_x86_64_encs]: disp offs d1=%zu d2=%zu\n", d1, d2);
            return 1;
        }
        g_checks++;
    }

    /* SSE2 / SSE4.1 SIMD golden assertions (movdqu/movups/movupd, paddd/psubd/pmulld, fp, bitops) */
    b.len = 0u;
    (void)x64_movdqu_load(&b, X64_XMM0, X64_RDI, 0);
    (void)x64_movdqu_store(&b, X64_XMM8, X64_RDI, 16);
    (void)x64_movups_load(&b, X64_XMM0, X64_RDI, 0);
    (void)x64_movups_store(&b, X64_XMM1, X64_RSI, 16);
    (void)x64_movupd_load(&b, X64_XMM2, X64_RDI, 0);
    (void)x64_movupd_store(&b, X64_XMM9, X64_R8, 32);
    {
        const uint8_t exp[] = {
            0xf3, 0x0f, 0x6f, 0x07,
            0xf3, 0x44, 0x0f, 0x7f, 0x47, 0x10,
            0x0f, 0x10, 0x07,
            0x0f, 0x11, 0x4e, 0x10,
            0x66, 0x0f, 0x10, 0x17,
            0x66, 0x45, 0x0f, 0x11, 0x48, 0x20
        };
        check_bytes("sse2_vec_load_store", &b, exp, sizeof(exp));
    }
    b.len = 0u;
    (void)x64_paddd(&b, X64_XMM0, X64_XMM1);
    (void)x64_psubd(&b, X64_XMM0, X64_XMM1);
    (void)x64_pmulld(&b, X64_XMM0, X64_XMM1);
    (void)x64_pmulld(&b, X64_XMM8, X64_XMM9);
    (void)x64_addps(&b, X64_XMM0, X64_XMM1);
    (void)x64_mulps(&b, X64_XMM0, X64_XMM1);
    (void)x64_addpd(&b, X64_XMM0, X64_XMM1);
    (void)x64_mulpd(&b, X64_XMM0, X64_XMM1);
    (void)x64_pand(&b, X64_XMM0, X64_XMM1);
    (void)x64_por(&b, X64_XMM0, X64_XMM1);
    (void)x64_pxor(&b, X64_XMM0, X64_XMM1);
    (void)x64_pshufd(&b, X64_XMM0, X64_XMM1, 0x4eu);
    {
        const uint8_t exp[] = {
            0x66, 0x0f, 0xfe, 0xc1,
            0x66, 0x0f, 0xfa, 0xc1,
            0x66, 0x0f, 0x38, 0x40, 0xc1,
            0x66, 0x45, 0x0f, 0x38, 0x40, 0xc1,
            0x0f, 0x58, 0xc1,
            0x0f, 0x59, 0xc1,
            0x66, 0x0f, 0x58, 0xc1,
            0x66, 0x0f, 0x59, 0xc1,
            0x66, 0x0f, 0xdb, 0xc1,
            0x66, 0x0f, 0xeb, 0xc1,
            0x66, 0x0f, 0xef, 0xc1,
            0x66, 0x0f, 0x70, 0xc1, 0x4e
        };
        check_bytes("sse2_sse41_alu_shuffle", &b, exp, sizeof(exp));
    }

    /* LEA scaled-index + disp, CMOVcc, ROR, BSWAP, POPCNT, TZCNT, LZCNT */
    b.len = 0u;
    (void)x64_lea_sib(&b, true, X64_RAX, X64_RDI, X64_RSI, 2u, 16);
    (void)x64_cmovcc(&b, true, X64_CC_G, X64_RAX, X64_RCX);
    (void)x64_shift_imm(&b, false, 1u, X64_RAX, 7u);
    (void)x64_bswap(&b, true, X64_R8);
    (void)x64_popcnt(&b, true, X64_RAX, X64_RDI);
    (void)x64_tzcnt(&b, true, X64_RAX, X64_RDI);
    (void)x64_lzcnt(&b, false, X64_R10, X64_R11);
    {
        const uint8_t exp[] = {
            0x48, 0x8d, 0x44, 0xb7, 0x10,
            0x48, 0x0f, 0x4f, 0xc1,
            0xc1, 0xc8, 0x07,
            0x49, 0x0f, 0xc8,
            0xf3, 0x48, 0x0f, 0xb8, 0xc7,
            0xf3, 0x48, 0x0f, 0xbc, 0xc7,
            0xf3, 0x45, 0x0f, 0xbd, 0xd3
        };
        check_bytes("lea_sib_cmov_ror_bswap_bitcnt", &b, exp, sizeof(exp));
    }

    /* Immediate-to-memory stores, 3-op IMUL, TEST imm, memory-operand ALU/CMP */
    b.len = 0u;
    (void)x64_store_imm_mem(&b, 1u, X64_RDX, 0, 0);
    (void)x64_store_imm_mem(&b, 2u, X64_RDI, 4, 0x1234);
    (void)x64_store_imm_mem(&b, 4u, X64_R8, 0, 42);
    (void)x64_store_imm_mem(&b, 8u, X64_RDI, 0, -1);
    (void)x64_store_imm_sib(&b, 1u, X64_RDX, X64_R11, 0u, 0, 0);
    (void)x64_imul_rri(&b, false, X64_R12, X64_R14, 7);
    (void)x64_imul_rri(&b, true, X64_R8, X64_R8, 0x4e67c6a7);
    (void)x64_test_ri32(&b, false, X64_RDX, 1u);
    (void)x64_test_ri32(&b, false, X64_RSI, 0x40u);
    (void)x64_test_ri32(&b, false, X64_RAX, 0x100u);
    (void)x64_cmp_rm(&b, true, X64_RDX, X64_RBP, -0x58);
    (void)x64_add_rm(&b, false, X64_R9, X64_RBP, -0x10);
    {
        const uint8_t exp[] = {
            0xc6, 0x02, 0x00,
            0x66, 0xc7, 0x47, 0x04, 0x34, 0x12,
            0x41, 0xc7, 0x00, 0x2a, 0x00, 0x00, 0x00,
            0x48, 0xc7, 0x07, 0xff, 0xff, 0xff, 0xff,
            0x42, 0xc6, 0x04, 0x1a, 0x00,
            0x45, 0x6b, 0xe6, 0x07,
            0x4d, 0x69, 0xc0, 0xa7, 0xc6, 0x67, 0x4e,
            0xf6, 0xc2, 0x01,
            0x40, 0xf6, 0xc6, 0x40,
            0xf7, 0xc0, 0x00, 0x01, 0x00, 0x00,
            0x48, 0x3b, 0x55, 0xa8,
            0x44, 0x03, 0x4d, 0xf0
        };
        check_bytes("store_imm_imul_rri_test_alu_rm", &b, exp, sizeof(exp));
    }

    zeus_buf_free(&b);
    printf("test_x86_64_enc: %d golden assertions passed.\n", g_checks);
    return 0;
}
