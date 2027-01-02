#ifndef ZEUS_X86_64_ENC_H
#define ZEUS_X86_64_ENC_H

#include "core/buf.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Internal namespace prefixing: keep static-archive exports strictly zeus_* */
#define x64_add_ri32 zeus_x64_add_ri32
#define x64_add_rm zeus_x64_add_rm
#define x64_add_rr zeus_x64_add_rr
#define x64_addpd zeus_x64_addpd
#define x64_addps zeus_x64_addps
#define x64_and_ri32 zeus_x64_and_ri32
#define x64_and_rm zeus_x64_and_rm
#define x64_and_rr zeus_x64_and_rr
#define x64_bsf zeus_x64_bsf
#define x64_bsr zeus_x64_bsr
#define x64_bswap zeus_x64_bswap
#define x64_call_mem_indirect zeus_x64_call_mem_indirect
#define x64_call_reg zeus_x64_call_reg
#define x64_call_rel32 zeus_x64_call_rel32
#define x64_cdq_cqo zeus_x64_cdq_cqo
#define x64_cmovcc zeus_x64_cmovcc
#define x64_cmp_ri32 zeus_x64_cmp_ri32
#define x64_cmp_rm zeus_x64_cmp_rm
#define x64_cmp_rr zeus_x64_cmp_rr
#define x64_cmppd zeus_x64_cmppd
#define x64_cmpps zeus_x64_cmpps
#define x64_cpuid zeus_x64_cpuid
#define x64_cvtsd2ss zeus_x64_cvtsd2ss
#define x64_cvtsi2fp zeus_x64_cvtsi2fp
#define x64_cvtss2sd zeus_x64_cvtss2sd
#define x64_cvttfp2si zeus_x64_cvttfp2si
#define x64_div zeus_x64_div
#define x64_divpd zeus_x64_divpd
#define x64_divps zeus_x64_divps
#define x64_fadd zeus_x64_fadd
#define x64_fadd_mem zeus_x64_fadd_mem
#define x64_fdiv zeus_x64_fdiv
#define x64_fdiv_mem zeus_x64_fdiv_mem
#define x64_fmul zeus_x64_fmul
#define x64_fmul_mem zeus_x64_fmul_mem
#define x64_fsqrt zeus_x64_fsqrt
#define x64_fsub zeus_x64_fsub
#define x64_fsub_mem zeus_x64_fsub_mem
#define x64_idiv zeus_x64_idiv
#define x64_imul_r zeus_x64_imul_r
#define x64_imul_rr zeus_x64_imul_rr
#define x64_imul_rri zeus_x64_imul_rri
#define x64_jcc_rel32 zeus_x64_jcc_rel32
#define x64_jmp_reg zeus_x64_jmp_reg
#define x64_jmp_rel32 zeus_x64_jmp_rel32
#define x64_lea_disp32 zeus_x64_lea_disp32
#define x64_lea_mem zeus_x64_lea_mem
#define x64_lea_mem_sz zeus_x64_lea_mem_sz
#define x64_lea_rip zeus_x64_lea_rip
#define x64_lea_sib zeus_x64_lea_sib
#define x64_load_fp zeus_x64_load_fp
#define x64_load_fp_sib zeus_x64_load_fp_sib
#define x64_load_mem zeus_x64_load_mem
#define x64_load_mem_sib zeus_x64_load_mem_sib
#define x64_lock_cmpxchg zeus_x64_lock_cmpxchg
#define x64_lock_cmpxchg16b zeus_x64_lock_cmpxchg16b
#define x64_lock_xadd zeus_x64_lock_xadd
#define x64_lzcnt zeus_x64_lzcnt
#define x64_mfence zeus_x64_mfence
#define x64_mov_fs_zero zeus_x64_mov_fs_zero
#define x64_mov_gp_to_xmm zeus_x64_mov_gp_to_xmm
#define x64_mov_gs_off32 zeus_x64_mov_gs_off32
#define x64_load_gs_mem zeus_x64_load_gs_mem
#define x64_mov_ri32 zeus_x64_mov_ri32
#define x64_mov_ri64 zeus_x64_mov_ri64
#define x64_mov_rip_load zeus_x64_mov_rip_load
#define x64_mov_rip_load32 zeus_x64_mov_rip_load32
#define x64_mov_rr zeus_x64_mov_rr
#define x64_mov_xmm_to_gp zeus_x64_mov_xmm_to_gp
#define x64_movdqa_rr zeus_x64_movdqa_rr
#define x64_movdqu_load zeus_x64_movdqu_load
#define x64_movdqu_store zeus_x64_movdqu_store
#define x64_movfp_rr zeus_x64_movfp_rr
#define x64_movmskpd zeus_x64_movmskpd
#define x64_movmskps zeus_x64_movmskps
#define x64_movsx_rr zeus_x64_movsx_rr
#define x64_movupd_load zeus_x64_movupd_load
#define x64_movupd_store zeus_x64_movupd_store
#define x64_movups_load zeus_x64_movups_load
#define x64_movups_store zeus_x64_movups_store
#define x64_movzx_rr zeus_x64_movzx_rr
#define x64_mul_r zeus_x64_mul_r
#define x64_mulpd zeus_x64_mulpd
#define x64_mulps zeus_x64_mulps
#define x64_neg zeus_x64_neg
#define x64_not zeus_x64_not
#define x64_or_ri32 zeus_x64_or_ri32
#define x64_or_rm zeus_x64_or_rm
#define x64_or_rr zeus_x64_or_rr
#define x64_paddb zeus_x64_paddb
#define x64_paddd zeus_x64_paddd
#define x64_paddq zeus_x64_paddq
#define x64_paddw zeus_x64_paddw
#define x64_palignr zeus_x64_palignr
#define x64_pand zeus_x64_pand
#define x64_pandn zeus_x64_pandn
#define x64_pause zeus_x64_pause
#define x64_pcmpeqb zeus_x64_pcmpeqb
#define x64_pcmpeqd zeus_x64_pcmpeqd
#define x64_pcmpeqq zeus_x64_pcmpeqq
#define x64_pcmpeqw zeus_x64_pcmpeqw
#define x64_pcmpgtb zeus_x64_pcmpgtb
#define x64_pcmpgtd zeus_x64_pcmpgtd
#define x64_pcmpgtq zeus_x64_pcmpgtq
#define x64_pcmpgtw zeus_x64_pcmpgtw
#define x64_pmaxsb zeus_x64_pmaxsb
#define x64_pmaxsd zeus_x64_pmaxsd
#define x64_pmaxsw zeus_x64_pmaxsw
#define x64_pmaxub zeus_x64_pmaxub
#define x64_pmaxud zeus_x64_pmaxud
#define x64_pmaxuw zeus_x64_pmaxuw
#define x64_pminsb zeus_x64_pminsb
#define x64_pminsd zeus_x64_pminsd
#define x64_pminsw zeus_x64_pminsw
#define x64_pminub zeus_x64_pminub
#define x64_pminud zeus_x64_pminud
#define x64_pminuw zeus_x64_pminuw
#define x64_pmovmskb zeus_x64_pmovmskb
#define x64_pmovsxdq zeus_x64_pmovsxdq
#define x64_pmuldq zeus_x64_pmuldq
#define x64_pmulld zeus_x64_pmulld
#define x64_pmullw zeus_x64_pmullw
#define x64_pmuludq zeus_x64_pmuludq
#define x64_pop zeus_x64_pop
#define x64_popcnt zeus_x64_popcnt
#define x64_por zeus_x64_por
#define x64_pshufb zeus_x64_pshufb
#define x64_pshufd zeus_x64_pshufd
#define x64_psll_imm zeus_x64_psll_imm
#define x64_psllw_imm zeus_x64_psllw_imm
#define x64_psrad_imm zeus_x64_psrad_imm
#define x64_psraw_imm zeus_x64_psraw_imm
#define x64_psrl_imm zeus_x64_psrl_imm
#define x64_psrlw_imm zeus_x64_psrlw_imm
#define x64_psubb zeus_x64_psubb
#define x64_psubd zeus_x64_psubd
#define x64_psubq zeus_x64_psubq
#define x64_psubw zeus_x64_psubw
#define x64_punpcklbw zeus_x64_punpcklbw
#define x64_punpckldq zeus_x64_punpckldq
#define x64_punpcklqdq zeus_x64_punpcklqdq
#define x64_punpcklwd zeus_x64_punpcklwd
#define x64_push zeus_x64_push
#define x64_pxor zeus_x64_pxor
#define x64_ret zeus_x64_ret
#define x64_setcc zeus_x64_setcc
#define x64_shift_cl zeus_x64_shift_cl
#define x64_shift_imm zeus_x64_shift_imm
#define x64_store_fp zeus_x64_store_fp
#define x64_store_fp_sib zeus_x64_store_fp_sib
#define x64_store_imm_mem zeus_x64_store_imm_mem
#define x64_store_imm_sib zeus_x64_store_imm_sib
#define x64_store_mem zeus_x64_store_mem
#define x64_store_mem_sib zeus_x64_store_mem_sib
#define x64_sub_ri32 zeus_x64_sub_ri32
#define x64_sub_rm zeus_x64_sub_rm
#define x64_sub_rr zeus_x64_sub_rr
#define x64_subpd zeus_x64_subpd
#define x64_subps zeus_x64_subps
#define x64_test_ri32 zeus_x64_test_ri32
#define x64_test_rr zeus_x64_test_rr
#define x64_tzcnt zeus_x64_tzcnt
#define x64_ucomi zeus_x64_ucomi
#define x64_ud2 zeus_x64_ud2
#define x64_vaddpd zeus_x64_vaddpd
#define x64_vaddps zeus_x64_vaddps
#define x64_vaddsd zeus_x64_vaddsd
#define x64_vaddss zeus_x64_vaddss
#define x64_vbroadcastsd zeus_x64_vbroadcastsd
#define x64_vbroadcastss zeus_x64_vbroadcastss
#define x64_vcmppd zeus_x64_vcmppd
#define x64_vcmpps zeus_x64_vcmpps
#define x64_vdivpd zeus_x64_vdivpd
#define x64_vdivps zeus_x64_vdivps
#define x64_vextractf128 zeus_x64_vextractf128
#define x64_vextracti128 zeus_x64_vextracti128
#define x64_vfmadd231pd zeus_x64_vfmadd231pd
#define x64_vfmadd231ps zeus_x64_vfmadd231ps
#define x64_vfmadd231sd zeus_x64_vfmadd231sd
#define x64_vfmadd231ss zeus_x64_vfmadd231ss
#define x64_vmov_gp_to_xmm zeus_x64_vmov_gp_to_xmm
#define x64_vmov_xmm_to_gp zeus_x64_vmov_xmm_to_gp
#define x64_vmovdqa_rr zeus_x64_vmovdqa_rr
#define x64_vmovdqu_load zeus_x64_vmovdqu_load
#define x64_vmovdqu_store zeus_x64_vmovdqu_store
#define x64_vmovmskpd zeus_x64_vmovmskpd
#define x64_vmovmskps zeus_x64_vmovmskps
#define x64_vmovupd_load zeus_x64_vmovupd_load
#define x64_vmovupd_store zeus_x64_vmovupd_store
#define x64_vmovups_load zeus_x64_vmovups_load
#define x64_vmovups_store zeus_x64_vmovups_store
#define x64_vmulpd zeus_x64_vmulpd
#define x64_vmulps zeus_x64_vmulps
#define x64_vpaddb zeus_x64_vpaddb
#define x64_vpaddd zeus_x64_vpaddd
#define x64_vpaddq zeus_x64_vpaddq
#define x64_vpaddw zeus_x64_vpaddw
#define x64_vpalignr zeus_x64_vpalignr
#define x64_vpand zeus_x64_vpand
#define x64_vpandn zeus_x64_vpandn
#define x64_vpbroadcastb zeus_x64_vpbroadcastb
#define x64_vpbroadcastd zeus_x64_vpbroadcastd
#define x64_vpbroadcastq zeus_x64_vpbroadcastq
#define x64_vpbroadcastw zeus_x64_vpbroadcastw
#define x64_vpcmpeqb zeus_x64_vpcmpeqb
#define x64_vpcmpeqd zeus_x64_vpcmpeqd
#define x64_vpcmpeqq zeus_x64_vpcmpeqq
#define x64_vpcmpeqw zeus_x64_vpcmpeqw
#define x64_vpcmpgtb zeus_x64_vpcmpgtb
#define x64_vpcmpgtd zeus_x64_vpcmpgtd
#define x64_vpcmpgtq zeus_x64_vpcmpgtq
#define x64_vpcmpgtw zeus_x64_vpcmpgtw
#define x64_vpmaxsb zeus_x64_vpmaxsb
#define x64_vpmaxsd zeus_x64_vpmaxsd
#define x64_vpmaxsw zeus_x64_vpmaxsw
#define x64_vpmaxub zeus_x64_vpmaxub
#define x64_vpmaxud zeus_x64_vpmaxud
#define x64_vpmaxuw zeus_x64_vpmaxuw
#define x64_vpminsb zeus_x64_vpminsb
#define x64_vpminsd zeus_x64_vpminsd
#define x64_vpminsw zeus_x64_vpminsw
#define x64_vpminub zeus_x64_vpminub
#define x64_vpminud zeus_x64_vpminud
#define x64_vpminuw zeus_x64_vpminuw
#define x64_vpmovmskb zeus_x64_vpmovmskb
#define x64_vpmulld zeus_x64_vpmulld
#define x64_vpmullw zeus_x64_vpmullw
#define x64_vpor zeus_x64_vpor
#define x64_vpshufb zeus_x64_vpshufb
#define x64_vpshufd zeus_x64_vpshufd
#define x64_vpslld_imm zeus_x64_vpslld_imm
#define x64_vpsllq_imm zeus_x64_vpsllq_imm
#define x64_vpsllw_imm zeus_x64_vpsllw_imm
#define x64_vpsrad_imm zeus_x64_vpsrad_imm
#define x64_vpsraw_imm zeus_x64_vpsraw_imm
#define x64_vpsrld_imm zeus_x64_vpsrld_imm
#define x64_vpsrlq_imm zeus_x64_vpsrlq_imm
#define x64_vpsrlw_imm zeus_x64_vpsrlw_imm
#define x64_vpsubb zeus_x64_vpsubb
#define x64_vpsubd zeus_x64_vpsubd
#define x64_vpsubq zeus_x64_vpsubq
#define x64_vpsubw zeus_x64_vpsubw
#define x64_vpxor zeus_x64_vpxor
#define x64_vsubpd zeus_x64_vsubpd
#define x64_vsubps zeus_x64_vsubps
#define x64_vzeroupper zeus_x64_vzeroupper
#define x64_xchg_mem zeus_x64_xchg_mem
#define x64_xor_ri32 zeus_x64_xor_ri32
#define x64_xor_rm zeus_x64_xor_rm
#define x64_xor_rr zeus_x64_xor_rr


/* x86_64 General-Purpose Registers */
#define X64_RAX 0u
#define X64_RCX 1u
#define X64_RDX 2u
#define X64_RBX 3u
#define X64_RSP 4u
#define X64_RBP 5u
#define X64_RSI 6u
#define X64_RDI 7u
#define X64_R8  8u
#define X64_R9  9u
#define X64_R10 10u
#define X64_R11 11u
#define X64_R12 12u
#define X64_R13 13u
#define X64_R14 14u
#define X64_R15 15u

/* x86_64 SSE2 XMM Registers */
#define X64_XMM0  0u
#define X64_XMM1  1u
#define X64_XMM2  2u
#define X64_XMM3  3u
#define X64_XMM4  4u
#define X64_XMM5  5u
#define X64_XMM6  6u
#define X64_XMM7  7u
#define X64_XMM8  8u
#define X64_XMM9  9u
#define X64_XMM10 10u
#define X64_XMM11 11u
#define X64_XMM12 12u
#define X64_XMM13 13u
#define X64_XMM14 14u
#define X64_XMM15 15u

/* Condition codes (x86_64 Jcc / SETcc / CMOVcc low 4 bits) */
typedef enum X64Cond {
    X64_CC_O  = 0x0,
    X64_CC_NO = 0x1,
    X64_CC_B  = 0x2, /* unsigned <  */
    X64_CC_AE = 0x3, /* unsigned >= */
    X64_CC_E  = 0x4, /* == */
    X64_CC_NE = 0x5, /* != */
    X64_CC_BE = 0x6, /* unsigned <= */
    X64_CC_A  = 0x7, /* unsigned >  */
    X64_CC_S  = 0x8,
    X64_CC_NS = 0x9,
    X64_CC_P  = 0xa, /* parity (NaN) */
    X64_CC_NP = 0xb, /* not parity */
    X64_CC_L  = 0xc, /* signed <  */
    X64_CC_GE = 0xd, /* signed >= */
    X64_CC_LE = 0xe, /* signed <= */
    X64_CC_G  = 0xf  /* signed >  */
} X64Cond;

/* Stack & control flow */
bool x64_push(ZeusBuf *b, uint32_t reg);
bool x64_pop(ZeusBuf *b, uint32_t reg);
bool x64_ret(ZeusBuf *b);
bool x64_ud2(ZeusBuf *b);
bool x64_call_rel32(ZeusBuf *b, int32_t rel32, size_t *out_disp_off);
bool x64_call_reg(ZeusBuf *b, uint32_t reg);
bool x64_jmp_reg(ZeusBuf *b, uint32_t reg);
bool x64_jmp_rel32(ZeusBuf *b, int32_t rel32, size_t *out_disp_off);
bool x64_jcc_rel32(ZeusBuf *b, X64Cond cc, int32_t rel32, size_t *out_disp_off);

/* Moves, immediates, RIP-relative addressing */
bool x64_mov_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_mov_ri64(ZeusBuf *b, uint32_t dst, uint64_t imm);
bool x64_mov_ri32(ZeusBuf *b, uint32_t dst, uint32_t imm);
bool x64_lea_mem(ZeusBuf *b, uint32_t dst, uint32_t base, int32_t disp);
bool x64_lea_mem_sz(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_lea_sib(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, uint32_t idx,
                 uint8_t scale_shift, int32_t disp);
bool x64_lea_rip(ZeusBuf *b, uint32_t dst, int32_t disp32, size_t *out_disp_off);
bool x64_mov_rip_load(ZeusBuf *b, uint32_t dst, int32_t disp32, size_t *out_disp_off);
bool x64_mov_rip_load32(ZeusBuf *b, uint32_t dst, int32_t disp32, size_t *out_disp_off);
bool x64_call_mem_indirect(ZeusBuf *b, uint32_t base_reg);
bool x64_mov_fs_zero(ZeusBuf *b, uint32_t dst);
bool x64_mov_gs_off32(ZeusBuf *b, uint32_t dst, uint32_t off32);
bool x64_load_gs_mem(ZeusBuf *b, uint32_t bytes, uint32_t dst, uint32_t base);
bool x64_lea_disp32(ZeusBuf *b, uint32_t dst, uint32_t base, int32_t disp32, size_t *out_disp_off);

/* Memory load/store (bytes: 1, 2, 4, 8) */
bool x64_load_mem(ZeusBuf *b, uint32_t bytes, bool sign_ext, uint32_t dst,
                  uint32_t base, int32_t disp);
bool x64_store_mem(ZeusBuf *b, uint32_t bytes, uint32_t src, uint32_t base, int32_t disp);
bool x64_store_imm_mem(ZeusBuf *b, uint32_t bytes, uint32_t base, int32_t disp, int32_t imm);
bool x64_load_mem_sib(ZeusBuf *b, uint32_t bytes, bool sign_ext, uint32_t dst,
                      uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp);
bool x64_store_mem_sib(ZeusBuf *b, uint32_t bytes, uint32_t src,
                       uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp);
bool x64_store_imm_sib(ZeusBuf *b, uint32_t bytes,
                       uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp, int32_t imm);
bool x64_lock_cmpxchg(ZeusBuf *b, uint32_t bytes, uint32_t base, uint32_t src);
bool x64_lock_cmpxchg16b(ZeusBuf *b, uint32_t base);
bool x64_xchg_mem(ZeusBuf *b, uint32_t bytes, uint32_t base, uint32_t reg);
bool x64_lock_xadd(ZeusBuf *b, uint32_t bytes, uint32_t base, uint32_t reg);
bool x64_mfence(ZeusBuf *b);
bool x64_pause(ZeusBuf *b);
bool x64_cpuid(ZeusBuf *b);

/* Integer ALU */
bool x64_add_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_sub_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_and_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_or_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_xor_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_cmp_rr(ZeusBuf *b, bool is64, uint32_t a, uint32_t breg);
bool x64_test_rr(ZeusBuf *b, bool is64, uint32_t a, uint32_t breg);
bool x64_test_ri32(ZeusBuf *b, bool is64, uint32_t reg, uint32_t imm);
bool x64_add_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_sub_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_and_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_or_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_xor_rm(ZeusBuf *b, bool is64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_cmp_rm(ZeusBuf *b, bool is64, uint32_t reg, uint32_t base, int32_t disp);
bool x64_add_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm);
bool x64_sub_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm);
bool x64_and_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm);
bool x64_or_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm);
bool x64_xor_ri32(ZeusBuf *b, bool is64, uint32_t dst, int32_t imm);
bool x64_cmp_ri32(ZeusBuf *b, bool is64, uint32_t reg, int32_t imm);
bool x64_imul_rr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_imul_rri(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src, int32_t imm);
bool x64_mul_r(ZeusBuf *b, bool is64, uint32_t src);
bool x64_imul_r(ZeusBuf *b, bool is64, uint32_t src);
bool x64_neg(ZeusBuf *b, bool is64, uint32_t reg);
bool x64_not(ZeusBuf *b, bool is64, uint32_t reg);
bool x64_cdq_cqo(ZeusBuf *b, bool is64);
bool x64_idiv(ZeusBuf *b, bool is64, uint32_t divisor);
bool x64_div(ZeusBuf *b, bool is64, uint32_t divisor);
bool x64_shift_cl(ZeusBuf *b, bool is64, uint32_t subop, uint32_t dst);
bool x64_shift_imm(ZeusBuf *b, bool is64, uint32_t subop, uint32_t dst, uint8_t imm8);
/* subop for shift: 4=SHL, 5=SHR, 7=SAR, 1=ROR */

/* Extensions, bit ops, conditionals */
bool x64_movsx_rr(ZeusBuf *b, bool dst64, uint32_t src_bytes, uint32_t dst, uint32_t src);
bool x64_movzx_rr(ZeusBuf *b, uint32_t src_bytes, uint32_t dst, uint32_t src);
bool x64_setcc(ZeusBuf *b, X64Cond cc, uint32_t dst);
bool x64_cmovcc(ZeusBuf *b, bool is64, X64Cond cc, uint32_t dst, uint32_t src);
bool x64_bsr(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_bsf(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_tzcnt(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_lzcnt(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);
bool x64_bswap(ZeusBuf *b, bool is64, uint32_t reg);
bool x64_popcnt(ZeusBuf *b, bool is64, uint32_t dst, uint32_t src);

/* Scalar SSE2 floating-point (is_f64: true=double/sd, false=float/ss) */
bool x64_movfp_rr(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src);
bool x64_load_fp(ZeusBuf *b, bool is_f64, uint32_t dst_xmm, uint32_t base, int32_t disp);
bool x64_store_fp(ZeusBuf *b, bool is_f64, uint32_t src_xmm, uint32_t base, int32_t disp);
bool x64_load_fp_sib(ZeusBuf *b, bool is_f64, uint32_t dst_xmm,
                     uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp);
bool x64_store_fp_sib(ZeusBuf *b, bool is_f64, uint32_t src_xmm,
                      uint32_t base, uint32_t idx, uint8_t scale_shift, int32_t disp);
bool x64_mov_gp_to_xmm(ZeusBuf *b, bool is64, uint32_t dst_xmm, uint32_t src_gp);
bool x64_mov_xmm_to_gp(ZeusBuf *b, bool is64, uint32_t dst_gp, uint32_t src_xmm);
bool x64_fadd(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src);
bool x64_fsub(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src);
bool x64_fmul(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src);
bool x64_fdiv(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src);
bool x64_fsqrt(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t src);
bool x64_pcmpeqd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_psrl_imm(ZeusBuf *b, bool is_q, uint32_t reg, uint8_t imm8);
bool x64_psll_imm(ZeusBuf *b, bool is_q, uint32_t reg, uint8_t imm8);
bool x64_fadd_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_fsub_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_fmul_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_fdiv_mem(ZeusBuf *b, bool is_f64, uint32_t dst, uint32_t base, int32_t disp);
bool x64_ucomi(ZeusBuf *b, bool is_f64, uint32_t a, uint32_t breg);
bool x64_cvtss2sd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_cvtsd2ss(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_cvtsi2fp(ZeusBuf *b, bool dst_f64, bool src_i64, uint32_t dst_xmm, uint32_t src_gp);
bool x64_cvttfp2si(ZeusBuf *b, bool dst_i64, bool src_f64, uint32_t dst_gp, uint32_t src_xmm);

/* 128-bit SSE2 / SSE4.1 Packed SIMD Encoders */
bool x64_movdqu_load(ZeusBuf *b, uint32_t dst_xmm, uint32_t base, int32_t disp);
bool x64_movdqu_store(ZeusBuf *b, uint32_t src_xmm, uint32_t base, int32_t disp);
bool x64_movups_load(ZeusBuf *b, uint32_t dst_xmm, uint32_t base, int32_t disp);
bool x64_movups_store(ZeusBuf *b, uint32_t src_xmm, uint32_t base, int32_t disp);
bool x64_movupd_load(ZeusBuf *b, uint32_t dst_xmm, uint32_t base, int32_t disp);
bool x64_movupd_store(ZeusBuf *b, uint32_t src_xmm, uint32_t base, int32_t disp);
bool x64_pshufd(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_punpcklbw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_punpcklwd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_punpcklqdq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_punpckldq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_paddb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_psubb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_paddw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_psubw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmullw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_paddd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_psubd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_movdqa_rr(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_paddq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_psubq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmovsxdq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmuldq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmulld(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmuludq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pminub(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmaxub(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pminsw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmaxsw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pminsb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmaxsb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pminuw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmaxuw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pminsd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmaxsd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pminud(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmaxud(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pand(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pandn(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_por(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pxor(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpeqb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpeqw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpeqq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpgtb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpgtw(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpgtd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pcmpgtq(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_pmovmskb(ZeusBuf *b, uint32_t dst_gp, uint32_t src_xmm);
bool x64_pshufb(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_palignr(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_psllw_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8);
bool x64_psrlw_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8);
bool x64_psraw_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8);
bool x64_psrad_imm(ZeusBuf *b, uint32_t reg, uint8_t imm8);
bool x64_cmpps(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_cmppd(ZeusBuf *b, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_movmskps(ZeusBuf *b, uint32_t dst_gp, uint32_t src_xmm);
bool x64_movmskpd(ZeusBuf *b, uint32_t dst_gp, uint32_t src_xmm);
bool x64_addps(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_subps(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_mulps(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_divps(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_addpd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_subpd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_mulpd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_divpd(ZeusBuf *b, uint32_t dst, uint32_t src);

/* AVX2 (128/256-bit VEX) & FMA3 Encoders (is256: true=ymm, false=xmm) */
bool x64_vmovdqa_rr(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src);
bool x64_vmovdqu_load(ZeusBuf *b, bool is256, uint32_t dst, uint32_t base, int32_t disp);
bool x64_vmovdqu_store(ZeusBuf *b, bool is256, uint32_t src, uint32_t base, int32_t disp);
bool x64_vmovups_load(ZeusBuf *b, bool is256, uint32_t dst, uint32_t base, int32_t disp);
bool x64_vmovups_store(ZeusBuf *b, bool is256, uint32_t src, uint32_t base, int32_t disp);
bool x64_vmovupd_load(ZeusBuf *b, bool is256, uint32_t dst, uint32_t base, int32_t disp);
bool x64_vmovupd_store(ZeusBuf *b, bool is256, uint32_t src, uint32_t base, int32_t disp);
bool x64_vmov_gp_to_xmm(ZeusBuf *b, bool is64, uint32_t xmm, uint32_t gp);
bool x64_vmov_xmm_to_gp(ZeusBuf *b, bool is64, uint32_t gp, uint32_t xmm);
bool x64_vpbroadcastb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src);
bool x64_vpbroadcastw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src);
bool x64_vpbroadcastd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src);
bool x64_vpbroadcastq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src);
bool x64_vbroadcastss(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src);
bool x64_vbroadcastsd(ZeusBuf *b, uint32_t dst, uint32_t src);
bool x64_vpaddb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpaddw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpaddd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpaddq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpsubb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpsubw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpsubd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpsubq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmullw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmulld(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpand(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpandn(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpor(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpxor(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpminub(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmaxub(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpminsw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmaxsw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpminsb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmaxsb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpminuw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmaxuw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpminsd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmaxsd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpminud(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmaxud(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpeqb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpeqw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpeqd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpgtb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpgtw(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpgtd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpeqq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpcmpgtq(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpmovmskb(ZeusBuf *b, bool is256, uint32_t dst_gp, uint32_t src);
bool x64_vpshufb(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vpalignr(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2, uint8_t imm8);
bool x64_vpsllw_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpsrlw_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpsraw_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpslld_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpsrld_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpsrad_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpsllq_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vpsrlq_imm(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vaddps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vsubps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vmulps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vdivps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vaddpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vsubpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vmulpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vdivpd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vcmpps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2, uint8_t imm8);
bool x64_vcmppd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2, uint8_t imm8);
bool x64_vmovmskps(ZeusBuf *b, bool is256, uint32_t dst_gp, uint32_t src);
bool x64_vmovmskpd(ZeusBuf *b, bool is256, uint32_t dst_gp, uint32_t src);
bool x64_vextracti128(ZeusBuf *b, uint32_t dst_xmm, uint32_t src_ymm, uint8_t imm8);
bool x64_vextractf128(ZeusBuf *b, uint32_t dst_xmm, uint32_t src_ymm, uint8_t imm8);
bool x64_vpshufd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src, uint8_t imm8);
bool x64_vaddss(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vaddsd(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vfmadd231ps(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vfmadd231pd(ZeusBuf *b, bool is256, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vfmadd231ss(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vfmadd231sd(ZeusBuf *b, uint32_t dst, uint32_t src1, uint32_t src2);
bool x64_vzeroupper(ZeusBuf *b);

#endif /* ZEUS_X86_64_ENC_H */
