/* **********************************************************
 * Copyright (c) 2021-2026 Google, Inc.  All rights reserved.
 * Copyright (c) 2016 ARM Limited. All rights reserved.
 * **********************************************************/

/*
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * * Redistributions of source code must retain the above copyright notice,
 *   this list of conditions and the following disclaimer.
 *
 * * Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 *
 * * Neither the name of ARM Limited nor the names of its contributors may be
 *   used to endorse or promote products derived from this software without
 *   specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL ARM LIMITED OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
 * SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
 * DAMAGE.
 */

#include "../globals.h"
#include "arch.h"
#include "instr.h"
#include "decode.h"
#include "disassemble.h"
#include "disasm_gen.h"

/* in disassemble_shared.c */
void
internal_opnd_disassemble(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                          dcontext_t *dcontext, opnd_t opnd, bool use_size_sfx);
void
reg_disassemble(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT, reg_id_t reg,
                dr_opnd_flags_t flags, const char *prefix, const char *suffix);

#define DISASM_A64_IDX_SZ_FROM_OP 4
#define DISASM_A64_IDX_SZ_HS_2LANE 5

static const char elem_chars[4] = { 'b', 'h', 's', 'd' };

static const char *const pred_names[] = {
    "",   /* DR_PRED_NONE */
    "eq", /* DR_PRED_EQ */
    "ne", /* DR_PRED_NE */
    "cs", /* DR_PRED_CS */
    "cc", /* DR_PRED_CC */
    "mi", /* DR_PRED_MI */
    "pl", /* DR_PRED_PL */
    "vs", /* DR_PRED_VS */
    "vc", /* DR_PRED_VC */
    "hi", /* DR_PRED_HI */
    "ls", /* DR_PRED_LS */
    "ge", /* DR_PRED_GE */
    "lt", /* DR_PRED_LT */
    "gt", /* DR_PRED_GT */
    "le", /* DR_PRED_LE */
    "al", /* DR_PRED_AL */
    "nv", /* DR_PRED_NV */
    "",   /* DR_PRED_MASKED */
};

int
d_r_print_encoding_first_line_to_buffer(char *buf, size_t bufsz,
                                        size_t *sofar DR_PARAM_INOUT, byte *pc,
                                        byte *next_pc, instr_t *instr)
{
    print_to_buffer(buf, bufsz, sofar, " %08x   ", *(uint *)pc);
    return 0;
}

void
d_r_print_encoding_second_line_to_buffer(char *buf, size_t bufsz,
                                         size_t *sofar DR_PARAM_INOUT, byte *pc,
                                         byte *next_pc, int extra_sz,
                                         const char *extra_bytes_prefix)
{
    ASSERT_NOT_IMPLEMENTED(false); /* TODO i#1569 */
}

static const char *
shift_name(dr_shift_type_t shift)
{
    static const char *const names[] = { "lsl", "lsr", "asr", "ror", "mul" };
    int i = shift;
    return (0 <= i && i < sizeof(names) / sizeof(*names) ? names[i] : "<UNKNOWN SHIFT>");
}

static const char *
extend_name(dr_extend_type_t extend)
{
    static const char *const names[] = { "uxtb", "uxth", "uxtw", "uxtx",
                                         "sxtb", "sxth", "sxtw", "sxtx" };
    int i = extend;
    return (0 <= i && i < sizeof(names) / sizeof(*names) ? names[i]
                                                         : "<UNKNOWN EXTENSION>");
}

void
opnd_base_disp_scale_disassemble(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                                 opnd_t opnd)
{
    bool scaled;
    uint amount;
    dr_extend_type_t extend = opnd_get_index_extend(opnd, &scaled, &amount);
    const char *name = extend_name(extend);
    const char *sep =
        TESTANY(DR_DISASM_ARM | DR_DISASM_AARCH64, DYNAMO_OPTION(disasm_mask)) ? ", "
                                                                               : ",";
    if (scaled) {
        if (extend == DR_EXTEND_UXTX)
            name = shift_name(DR_SHIFT_LSL);

        print_to_buffer(buf, bufsz, sofar, "%s%s #%d", sep, name, amount);
    } else if (extend != DR_EXTEND_UXTX)
        print_to_buffer(buf, bufsz, sofar, "%s%s", sep, name);
}

bool
opnd_disassemble_arch(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT, opnd_t opnd)
{
    if (opnd_is_immed_int(opnd) && TESTANY(DR_OPND_IS_SHIFT, opnd_get_flags(opnd))) {
        dr_shift_type_t t = (dr_shift_type_t)opnd_get_immed_int(opnd);
        print_to_buffer(buf, bufsz, sofar, "%s", shift_name(t));
        return true;
    }
    if (opnd_is_immed_int(opnd) && TESTANY(DR_OPND_IS_EXTEND, opnd_get_flags(opnd))) {
        dr_extend_type_t t = (dr_extend_type_t)opnd_get_immed_int(opnd);
        print_to_buffer(buf, bufsz, sofar, "%s", extend_name(t));
        return true;
    }
    if (opnd_is_immed_int(opnd) && TESTANY(DR_OPND_IS_CONDITION, opnd_get_flags(opnd))) {
        dr_pred_type_t pred = DR_PRED_EQ + opnd_get_immed_int(opnd);
        print_to_buffer(buf, bufsz, sofar, "%s", pred_names[pred]);
        return true;
    }
    return false;
}

static int
get_vec_reg_bytes(reg_id_t reg, DR_PARAM_OUT int *bytes_out)
{
    int bytes = 0;
    int rnum = -1;
    if (reg >= DR_REG_Q0 && reg <= DR_REG_Q31) {
        bytes = 16;
        rnum = (int)(reg - DR_REG_Q0);
    } else if (reg >= DR_REG_D0 && reg <= DR_REG_D31) {
        bytes = 8;
        rnum = (int)(reg - DR_REG_D0);
    } else if (reg >= DR_REG_S0 && reg <= DR_REG_S31) {
        bytes = 4;
        rnum = (int)(reg - DR_REG_S0);
    } else if (reg >= DR_REG_H0 && reg <= DR_REG_H31) {
        bytes = 2;
        rnum = (int)(reg - DR_REG_H0);
    } else if (reg >= DR_REG_B0 && reg <= DR_REG_B31) {
        bytes = 1;
        rnum = (int)(reg - DR_REG_B0);
    }
    if (bytes_out != NULL)
        *bytes_out = bytes;
    return rnum;
}

static void
print_vec_reg_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                      const aarch64_disasm_desc_t *desc, opnd_t opnd, bool is_dst,
                      int esz, bool elem_only, bool in_reg_list)
{
    reg_id_t reg = opnd_get_reg(opnd);
    int bytes = 0;
    int rnum = get_vec_reg_bytes(reg, &bytes);
    if (!elem_only && esz == 4 && bytes == 16) {
        print_to_buffer(buf, bufsz, sofar, "v%d.1q", rnum);
        return;
    }
    if (rnum < 0 || esz < 0 || esz > 3) {
        reg_disassemble(buf, bufsz, sofar, reg, opnd_get_flags(opnd), "", "");
        return;
    }
    if (elem_only) {
        if (TESTANY(DISASM_A64_BFDOT_2H, desc->flags))
            print_to_buffer(buf, bufsz, sofar, "v%d.2h", rnum);
        else if (TESTANY(DISASM_A64_DOT_4B, desc->flags))
            print_to_buffer(buf, bufsz, sofar, "v%d.4b", rnum);
        else
            print_to_buffer(buf, bufsz, sofar, "v%d.%c", rnum, elem_chars[esz]);
        return;
    }
    if ((is_dst && TESTANY(DISASM_A64_FORCE_Q_DST, desc->flags)) ||
        (!is_dst && TESTANY(DISASM_A64_FORCE_Q_SRC, desc->flags))) {
        bytes = 16;
    } else if (!in_reg_list && !TESTANY(DISASM_A64_KEEP_1D, desc->flags) && bytes == 8 &&
               esz == 3) {
        print_to_buffer(buf, bufsz, sofar, "d%d", rnum);
        return;
    }
    int lanes = bytes >> esz;
    if (lanes <= 0)
        lanes = 1;
    print_to_buffer(buf, bufsz, sofar, "v%d.%d%c", rnum, lanes, elem_chars[esz]);
}

static void
decode_imm5_elem_lane(int64 imm5, DR_PARAM_OUT int *esz_out, DR_PARAM_OUT int *lane_out)
{
    uint v = (uint)(imm5 & 0x1f);
    int b = 0;
    if (v == 0) {
        *esz_out = -1;
        *lane_out = 0;
        return;
    }
    while (((v >> b) & 1) == 0 && b < 4)
        b++;
    *esz_out = b;
    *lane_out = (int)(v >> (b + 1));
}

static void
print_prfop_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT, int64 val,
                    bool is_sve)
{
    static const char *const type_names[3] = { "pld", "pli", "pst" };
    uint u = (uint)val;
    uint t = is_sve ? ((u & 8) != 0 ? 2u : 0u) : ((u >> 3) & 3u);
    uint lvl = (u >> 1) & 3u;
    bool is_strm = (u & 1u) != 0;
    uint limit = is_sve ? 16u : 24u;
    if (t < 3 && lvl < 3 && u < limit) {
        print_to_buffer(buf, bufsz, sofar, "%sl%u%s", type_names[t], lvl + 1,
                        is_strm ? "strm" : "keep");
    } else {
        print_to_buffer(buf, bufsz, sofar, "#%u", u);
    }
}

static void
print_sysreg_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT, uint v)
{
    print_to_buffer(buf, bufsz, sofar, "s%u_%u_c%u_c%u_%u", 2 + ((v >> 14) & 1),
                    (v >> 11) & 7, (v >> 7) & 15, (v >> 3) & 15, v & 7);
}

static int
count_mask_bits(uint mask)
{
    int cnt = 0;
    while (mask != 0) {
        cnt += (mask & 1u) ? 1 : 0;
        mask >>= 1;
    }
    return cnt;
}

static bool
mask_has_idx(uint mask, int idx)
{
    return idx >= 0 && idx < 32 && TESTANY(1u << idx, mask);
}

static bool
instr_find_z_reg(instr_t *instr, DR_PARAM_OUT opnd_t *z_out)
{
    int i;
    for (i = 0; i < instr_num_dsts(instr); i++) {
        opnd_t op = instr_get_dst(instr, i);
        if (opnd_is_reg(op) && reg_is_z(opnd_get_reg(op))) {
            if (z_out != NULL)
                *z_out = op;
            return true;
        }
    }
    for (i = 0; i < instr_num_srcs(instr); i++) {
        opnd_t op = instr_get_src(instr, i);
        if (opnd_is_reg(op) && reg_is_z(opnd_get_reg(op))) {
            if (z_out != NULL)
                *z_out = op;
            return true;
        }
    }
    return false;
}

static int
compute_elem_sz(const aarch64_disasm_desc_t *desc, instr_t *instr, bool is_dst, int idx)
{
    if (TESTANY(DISASM_A64_IMM5_DUP, desc->flags) && instr_num_srcs(instr) >= 2) {
        opnd_t im = instr_get_src(instr, 1);
        if (opnd_is_immed_int(im)) {
            int esz = -1, lane = 0;
            decode_imm5_elem_lane(opnd_get_immed_int(im), &esz, &lane);
            return esz;
        }
    }
    if (TESTANY(DISASM_A64_INS_IMM5_IMM4, desc->flags) && instr_num_dsts(instr) >= 2) {
        opnd_t im = instr_get_dst(instr, 1);
        if (opnd_is_immed_int(im)) {
            int esz = -1, lane = 0;
            decode_imm5_elem_lane(opnd_get_immed_int(im), &esz, &lane);
            return esz;
        }
    }
    int esz = desc->fixed_elem_sz;
    if (esz < 0 && desc->sz_src_idx >= 0 && desc->sz_src_idx < instr_num_srcs(instr)) {
        opnd_t sz_op = instr_get_src(instr, desc->sz_src_idx);
        if (opnd_is_immed_int(sz_op))
            esz = (int)opnd_get_immed_int(sz_op);
    }
    if (esz < 0)
        return -1;
    if (TESTANY(DISASM_A64_DOT_DOUBLE_SZ, desc->flags) && is_dst &&
        mask_has_idx(desc->double_sz_dst_mask, idx)) {
        esz += 2;
    } else if ((is_dst && mask_has_idx(desc->double_sz_dst_mask, idx)) ||
               (!is_dst && mask_has_idx(desc->double_sz_src_mask, idx))) {
        esz += 1;
    } else if ((is_dst && mask_has_idx(desc->half_sz_dst_mask, idx)) ||
               (!is_dst && mask_has_idx(desc->half_sz_src_mask, idx))) {
        esz -= 1;
    }
    return esz;
}

static int
compute_idx_elem_sz(const aarch64_disasm_desc_t *desc, instr_t *instr, opnd_t reg_op)
{
    if (TESTANY(DISASM_A64_IMM5_DUP | DISASM_A64_INS_IMM5_IMM4, desc->flags))
        return compute_elem_sz(desc, instr, false, 0);
    if (desc->idx_elem_sz >= 0 && desc->idx_elem_sz <= 3)
        return desc->idx_elem_sz;
    if (desc->idx_elem_sz == DISASM_A64_IDX_SZ_FROM_OP ||
        desc->idx_elem_sz == DISASM_A64_IDX_SZ_HS_2LANE ||
        TESTANY(DISASM_A64_INS_IMM5_IDX, desc->flags)) {
        if (desc->idx_elem_sz == DISASM_A64_IDX_SZ_FROM_OP && opnd_is_reg(reg_op) &&
            reg_is_z(opnd_get_reg(reg_op)) && opnd_is_element_vector_reg(reg_op)) {
            return -1; /* Z reg already carries .b/.h/.s/.d suffix. */
        }
        if (desc->sz_src_idx >= 0 && desc->sz_src_idx < instr_num_srcs(instr)) {
            opnd_t sz_op = instr_get_src(instr, desc->sz_src_idx);
            if (opnd_is_immed_int(sz_op))
                return (int)opnd_get_immed_int(sz_op);
        }
    }
    return -1;
}

static void
print_mem_opnd_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                       dcontext_t *dcontext, const aarch64_disasm_desc_t *desc,
                       instr_t *instr, opnd_t opnd)
{
    if (TESTANY(DISASM_A64_MEMX0_AS_REG, desc->flags) && opnd_is_base_disp(opnd) &&
        opnd_get_base(opnd) != REG_NULL && opnd_get_index(opnd) == REG_NULL &&
        opnd_get_disp(opnd) == 0) {
        reg_disassemble(buf, bufsz, sofar, opnd_get_base(opnd), 0, "", "");
        return;
    }
    if (TESTANY(DISASM_A64_SVE_MUL_VL, desc->flags) && opnd_is_base_disp(opnd) &&
        opnd_get_base(opnd) != REG_NULL && opnd_get_index(opnd) == REG_NULL) {
        int disp = opnd_get_disp(opnd);
        if (disp != 0) {
            int vl_bytes = (int)(dr_get_vector_length() / 8);
            int scale = vl_bytes;
            opnd_t zop;
            bool has_z = instr_find_z_reg(instr, &zop);
            int nlist = count_mask_bits(desc->list_dst_mask | desc->list_src_mask);
            if (!has_z && opnd_get_size(opnd) == OPSZ_SVE_PREDLEN_BYTES) {
                scale = vl_bytes / 8;
            } else if (has_z && nlist <= 1 && opnd_is_element_vector_reg(zop) &&
                       opnd_get_size(opnd) != OPSZ_0 &&
                       opnd_get_size(opnd) != OPSZ_SVE_VECLEN_BYTES) {
                int xfer_bytes = opnd_size_in_bytes(opnd_get_size(opnd));
                int z_elem_bytes = opnd_size_in_bytes(opnd_get_vector_element_size(zop));
                if (xfer_bytes > 0 && z_elem_bytes > 0)
                    scale = (vl_bytes * xfer_bytes) / z_elem_bytes;
            }
            if (scale > 0 && (disp % scale) == 0) {
                print_to_buffer(buf, bufsz, sofar, "[");
                reg_disassemble(buf, bufsz, sofar, opnd_get_base(opnd), 0, "", "");
                print_to_buffer(buf, bufsz, sofar, ", #%d, mul vl]", disp / scale);
                return;
            }
        }
    }
    if (TESTANY(DISASM_A64_PRE_INDEX, desc->flags) && opnd_is_base_disp(opnd) &&
        opnd_get_base(opnd) != REG_NULL && opnd_get_disp(opnd) == 0 &&
        opnd_get_index(opnd) == REG_NULL) {
        print_to_buffer(buf, bufsz, sofar, "[");
        reg_disassemble(buf, bufsz, sofar, opnd_get_base(opnd), 0, "", "");
        print_to_buffer(buf, bufsz, sofar, ", #0]!");
        return;
    }
    internal_opnd_disassemble(buf, bufsz, sofar, dcontext, opnd, false);
    if (TESTANY(DISASM_A64_PRE_INDEX, desc->flags)) {
        print_to_buffer(buf, bufsz, sofar, "!");
    } else if (TESTANY(DISASM_A64_POST_INDEX, desc->flags) &&
               desc->post_off_src_idx >= 0 &&
               desc->post_off_src_idx < instr_num_srcs(instr)) {
        print_to_buffer(buf, bufsz, sofar, ", ");
        internal_opnd_disassemble(buf, bufsz, sofar, dcontext,
                                  instr_get_src(instr, desc->post_off_src_idx), false);
    }
}

static void
print_opnd_lane_suffix_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                               const aarch64_disasm_desc_t *desc, instr_t *instr,
                               bool is_dst, int idx, opnd_t opnd)
{
    if (TESTANY(DISASM_A64_IMM5_DUP, desc->flags) && !is_dst && idx == 0 &&
        instr_num_srcs(instr) >= 2) {
        opnd_t im = instr_get_src(instr, 1);
        if (opnd_is_immed_int(im)) {
            int esz = -1, lane = 0;
            decode_imm5_elem_lane(opnd_get_immed_int(im), &esz, &lane);
            print_to_buffer(buf, bufsz, sofar, "[%d]", lane);
        }
        return;
    }
    if (TESTANY(DISASM_A64_INS_IMM5_IDX, desc->flags) && is_dst && idx == 0 &&
        instr_num_dsts(instr) >= 2) {
        opnd_t im = instr_get_dst(instr, 1);
        if (opnd_is_immed_int(im)) {
            print_to_buffer(buf, bufsz, sofar, "[" INT64_FORMAT_STRING "]",
                            (int64)opnd_get_immed_int(im));
        }
        return;
    }
    if (TESTANY(DISASM_A64_INS_IMM5_IMM4, desc->flags)) {
        if (is_dst && idx == 0 && instr_num_dsts(instr) >= 2) {
            opnd_t im = instr_get_dst(instr, 1);
            if (opnd_is_immed_int(im)) {
                int esz = -1, lane = 0;
                decode_imm5_elem_lane(opnd_get_immed_int(im), &esz, &lane);
                print_to_buffer(buf, bufsz, sofar, "[%d]", lane);
            }
            return;
        }
        if (!is_dst && idx == 0 && instr_num_srcs(instr) >= 2 &&
            instr_num_dsts(instr) >= 2) {
            opnd_t im = instr_get_src(instr, 1);
            opnd_t d_im = instr_get_dst(instr, 1);
            if (opnd_is_immed_int(im) && opnd_is_immed_int(d_im)) {
                int esz = -1, d_lane = 0;
                decode_imm5_elem_lane(opnd_get_immed_int(d_im), &esz, &d_lane);
                int s_lane = (int)opnd_get_immed_int(im);
                if (esz > 0)
                    s_lane >>= esz;
                print_to_buffer(buf, bufsz, sofar, "[%d]", s_lane);
            }
            return;
        }
    }
    if (!TESTANY(DISASM_A64_REG_LIST_IDX, desc->flags) && desc->idx_src_idx >= 0 &&
        desc->idx_src_idx < instr_num_srcs(instr) &&
        desc->idx_target_is_dst == (is_dst ? 1 : 0) && desc->idx_target_idx == idx) {
        opnd_t idx_op = instr_get_src(instr, desc->idx_src_idx);
        if (opnd_is_immed_int(idx_op)) {
            int64 lane_val = (int64)opnd_get_immed_int(idx_op);
            if (TESTANY(DISASM_A64_VINDEX_H_HS, desc->flags) &&
                compute_idx_elem_sz(desc, instr, opnd) == 2) {
                lane_val >>= 1;
            }
            print_to_buffer(buf, bufsz, sofar, "[" INT64_FORMAT_STRING "]", lane_val);
        }
    }
}

static void
print_opnd_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                   dcontext_t *dcontext, const aarch64_disasm_desc_t *desc,
                   instr_t *instr, bool is_dst, int idx, opnd_t opnd,
                   DR_PARAM_INOUT bool *need_comma, bool space_only, bool in_reg_list)
{
    if (*need_comma)
        print_to_buffer(buf, bufsz, sofar, space_only ? " " : ", ");
    *need_comma = true;

    if (!is_dst && idx == desc->zero_fp_src_idx) {
        print_to_buffer(buf, bufsz, sofar, "#0.0");
        return;
    }
    if (TESTANY(DISASM_A64_HAS_PRFOP, desc->flags) && !is_dst && idx == 0 &&
        opnd_is_immed_int(opnd)) {
        print_prfop_aarch64(buf, bufsz, sofar, opnd_get_immed_int(opnd),
                            TESTANY(DISASM_A64_IS_SVE, desc->flags));
        return;
    }
    if (opnd_is_base_disp(opnd)) {
        print_mem_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, opnd);
        return;
    }
    if (((TESTANY(DISASM_A64_MSR, desc->flags) &&
          ((is_dst && idx == 0) || (!is_dst && idx == 1))) ||
         (instr_get_opcode(instr) == OP_mrs && !is_dst && idx == 0)) &&
        opnd_is_immed_int(opnd)) {
        print_sysreg_aarch64(buf, bufsz, sofar, (uint)opnd_get_immed_int(opnd));
        return;
    }
    if (TESTANY(DISASM_A64_SYS, desc->flags) && !is_dst && (idx == 1 || idx == 2) &&
        opnd_is_immed_int(opnd)) {
        print_to_buffer(buf, bufsz, sofar, "c" INT64_FORMAT_STRING,
                        (int64)opnd_get_immed_int(opnd));
        return;
    }
    if (TESTANY(DISASM_A64_UNSUFFIXED_PRED, desc->flags) && opnd_is_reg(opnd) &&
        opnd_get_reg(opnd) >= DR_REG_P0 && opnd_get_reg(opnd) <= DR_REG_P15) {
        print_to_buffer(buf, bufsz, sofar, "p%d", (int)(opnd_get_reg(opnd) - DR_REG_P0));
        return;
    }
    bool is_vec = opnd_is_reg(opnd) &&
        ((is_dst && mask_has_idx(desc->vec_dst_mask, idx)) ||
         (!is_dst && mask_has_idx(desc->vec_src_mask, idx)));
    bool elem_only = opnd_is_reg(opnd) &&
        ((is_dst && mask_has_idx(desc->elem_only_dst_mask, idx)) ||
         (!is_dst && mask_has_idx(desc->elem_only_src_mask, idx)));
    if (is_dst && idx == 0 && opnd_is_reg(opnd) &&
        ((TESTANY(DISASM_A64_IMM5_DUP, desc->flags) && !is_vec) ||
         TESTANY(DISASM_A64_SCALAR_REDUCE, desc->flags))) {
        int esz = compute_elem_sz(desc, instr, true, 0);
        int rnum = get_vec_reg_bytes(opnd_get_reg(opnd), NULL);
        if (rnum >= 0 && esz >= 0 && esz <= 3) {
            print_to_buffer(buf, bufsz, sofar, "%c%d", elem_chars[esz], rnum);
            return;
        }
    }
    if (TESTANY(DISASM_A64_SCALAR_D, desc->flags) && opnd_is_reg(opnd) && !is_vec &&
        !elem_only && !in_reg_list && opnd_get_reg(opnd) >= DR_REG_Q0 &&
        opnd_get_reg(opnd) <= DR_REG_Q31) {
        print_to_buffer(buf, bufsz, sofar, "d%d", (int)(opnd_get_reg(opnd) - DR_REG_Q0));
        return;
    }
    if (opnd_is_reg(opnd) && (is_vec || elem_only || in_reg_list)) {
        int esz = elem_only ? compute_idx_elem_sz(desc, instr, opnd)
                            : compute_elem_sz(desc, instr, is_dst, idx);
        if (opnd_is_element_vector_reg(opnd) && !reg_is_z(opnd_get_reg(opnd))) {
            /* vdq_q_sd_* stores element size as a reg flag. */
            opnd_size_t es = opnd_get_vector_element_size(opnd);
            esz = (es == OPSZ_4) ? 2 : (es == OPSZ_8) ? 3 : esz;
        }
        if (esz >= 0) {
            print_vec_reg_aarch64(buf, bufsz, sofar, desc, opnd, is_dst, esz, elem_only,
                                  in_reg_list);
        } else {
            internal_opnd_disassemble(buf, bufsz, sofar, dcontext, opnd, false);
        }
    } else {
        internal_opnd_disassemble(buf, bufsz, sofar, dcontext, opnd, false);
    }

    print_opnd_lane_suffix_aarch64(buf, bufsz, sofar, desc, instr, is_dst, idx, opnd);
}

static bool
should_skip_zero_shift_pair(const aarch64_disasm_desc_t *desc, instr_t *instr, int i)
{
    int next = i + 1;
    if (next >= instr_num_srcs(instr))
        return false;
    if (!mask_has_idx(desc->omit_if_zero_src_mask, next))
        return false;
    opnd_t val_op = instr_get_src(instr, next);
    return opnd_is_immed_int(val_op) && opnd_get_immed_int(val_op) == 0;
}

static void
print_opnd_group_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                         dcontext_t *dcontext, const aarch64_disasm_desc_t *desc,
                         instr_t *instr, bool is_dst, uint skip_mask, uint list_mask,
                         int count, DR_PARAM_INOUT bool *need_comma, bool gov_only_pass,
                         bool skip_gov_pass)
{
    int i;
    bool printed_list = false;
    for (i = 0; i < count; i++) {
        if (mask_has_idx(skip_mask, i))
            continue;
        if (!is_dst && should_skip_zero_shift_pair(desc, instr, i)) {
            i++;
            continue;
        }
        opnd_t op = is_dst ? instr_get_dst(instr, i) : instr_get_src(instr, i);
        bool is_gov = !is_dst && opnd_is_reg(op) &&
            (opnd_get_reg(op) >= DR_REG_P0 && opnd_get_reg(op) <= DR_REG_P15);
        if (gov_only_pass && !is_gov)
            continue;
        if (skip_gov_pass && is_gov)
            continue;

        if (mask_has_idx(list_mask, i)) {
            if (printed_list)
                continue;
            printed_list = true;
            if (*need_comma)
                print_to_buffer(buf, bufsz, sofar, ", ");
            print_to_buffer(buf, bufsz, sofar, "{");
            bool first_in_list = true;
            int j;
            for (j = i; j < count; j++) {
                if (!mask_has_idx(list_mask, j) || mask_has_idx(skip_mask, j))
                    continue;
                bool dummy = !first_in_list;
                opnd_t lop = is_dst ? instr_get_dst(instr, j) : instr_get_src(instr, j);
                print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, is_dst, j,
                                   lop, &dummy, false, true);
                first_in_list = false;
            }
            print_to_buffer(buf, bufsz, sofar, "}");
            if (TESTANY(DISASM_A64_REG_LIST_IDX, desc->flags) && desc->idx_src_idx >= 0 &&
                desc->idx_src_idx < instr_num_srcs(instr)) {
                opnd_t idx_op = instr_get_src(instr, desc->idx_src_idx);
                if (opnd_is_immed_int(idx_op)) {
                    print_to_buffer(buf, bufsz, sofar, "[" INT64_FORMAT_STRING "]",
                                    (int64)opnd_get_immed_int(idx_op));
                }
            }
            *need_comma = true;
            continue;
        }

        print_opnd_aarch64(
            buf, bufsz, sofar, dcontext, desc, instr, is_dst, i, op, need_comma,
            !is_dst && mask_has_idx(desc->no_comma_before_src_mask, i), false);
    }
}

static void
print_neon_tbl_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                       dcontext_t *dcontext, const aarch64_disasm_desc_t *desc,
                       instr_t *instr, DR_PARAM_INOUT bool *need_comma)
{
    int i;
    print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, true, 0,
                       instr_get_dst(instr, 0), need_comma, false, false);
    opnd_t base_v = instr_get_src(instr, 0);
    opnd_t len_op = instr_get_src(instr, 2);
    int rnum = opnd_is_reg(base_v) ? get_vec_reg_bytes(opnd_get_reg(base_v), NULL) : -1;
    int len = opnd_is_immed_int(len_op) ? (int)opnd_get_immed_int(len_op) : 0;
    if (rnum >= 0 && len >= 0 && len < 4) {
        print_to_buffer(buf, bufsz, sofar, ", {");
        for (i = 0; i <= len; i++) {
            if (i > 0)
                print_to_buffer(buf, bufsz, sofar, ", ");
            print_to_buffer(buf, bufsz, sofar, "v%d.16b", (rnum + i) % 32);
        }
        print_to_buffer(buf, bufsz, sofar, "}");
    } else {
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 0, base_v,
                           need_comma, false, false);
    }
    print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 1,
                       instr_get_src(instr, 1), need_comma, false, false);
}

static void
print_store_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                    dcontext_t *dcontext, const aarch64_disasm_desc_t *desc,
                    instr_t *instr, DR_PARAM_INOUT bool *need_comma)
{
    int ndst = instr_num_dsts(instr);
    int nsrc = instr_num_srcs(instr);
    int i;
    for (i = 0; i < ndst; i++) {
        if (mask_has_idx(desc->skip_dst_mask, i))
            continue;
        opnd_t op = instr_get_dst(instr, i);
        if (!opnd_is_base_disp(op)) {
            print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, true, i, op,
                               need_comma, false, false);
        }
    }
    print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false,
                             desc->skip_src_mask, desc->list_src_mask, nsrc, need_comma,
                             false, false);
    for (i = 0; i < ndst; i++) {
        if (mask_has_idx(desc->skip_dst_mask, i))
            continue;
        opnd_t op = instr_get_dst(instr, i);
        if (opnd_is_base_disp(op)) {
            print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, true, i, op,
                               need_comma, false, false);
        }
    }
}

void
instr_disassemble_aarch64(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                          dcontext_t *dcontext, instr_t *instr, uint raw_enc,
                          bool has_raw_enc)
{
    int ndst = instr_num_dsts(instr);
    int nsrc = instr_num_srcs(instr);
    int i;
    bool need_comma = false;
    const aarch64_disasm_desc_t *desc = NULL;

    if (has_raw_enc) {
        int idx = lookup_disasm_desc_idx(raw_enc);
        if (idx >= 0)
            desc = &aarch64_disasm_descs[idx];
    } else if (instr_raw_bits_valid(instr) && instr_get_raw_bits(instr) != NULL &&
               instr_length(dcontext, instr) == AARCH64_INSTR_SIZE) {
        uint enc = 0;
        memcpy(&enc, instr_get_raw_bits(instr), sizeof(enc));
        int idx = lookup_disasm_desc_idx(enc);
        if (idx >= 0)
            desc = &aarch64_disasm_descs[idx];
    }

    if (instr_get_opcode(instr) == OP_psb && ndst == 0 && nsrc == 0) {
        print_to_buffer(buf, bufsz, sofar, "csync");
        return;
    }

    if ((instr_get_opcode(instr) == OP_dmb || instr_get_opcode(instr) == OP_dsb ||
         instr_get_opcode(instr) == OP_isb || instr_get_opcode(instr) == OP_clrex) &&
        ndst == 0 && nsrc == 1 && opnd_is_immed_int(instr_get_src(instr, 0))) {
        int opc = instr_get_opcode(instr);
        uint opt = (uint)(opnd_get_immed_int(instr_get_src(instr, 0)) & 0xf);
        if (opc == OP_isb || opc == OP_clrex) {
            if (opt != 15)
                print_to_buffer(buf, bufsz, sofar, "#%u", opt);
        } else {
            static const char *const barrier_opts[16] = {
                NULL, "oshld", "oshst", "osh", NULL, "nshld", "nshst", "nsh",
                NULL, "ishld", "ishst", "ish", NULL, "ld",    "st",    "sy",
            };
            if (barrier_opts[opt] != NULL)
                print_to_buffer(buf, bufsz, sofar, "%s", barrier_opts[opt]);
            else
                print_to_buffer(buf, bufsz, sofar, "#%u", opt);
        }
        return;
    }

    if (desc == NULL) {
        /* Fallback for synthetic instructions without raw bits. */
        for (i = 0; i < ndst; i++) {
            if (need_comma)
                print_to_buffer(buf, bufsz, sofar, ", ");
            internal_opnd_disassemble(buf, bufsz, sofar, dcontext,
                                      instr_get_dst(instr, i), false);
            need_comma = true;
        }
        for (i = 0; i < nsrc; i++) {
            opnd_t op = instr_get_src(instr, i);
            if (need_comma) {
                bool is_shift_amt = false;
                if (i > 0) {
                    opnd_t prev_op = instr_get_src(instr, i - 1);
                    is_shift_amt = opnd_is_immed_int(prev_op) &&
                        TESTANY(DR_OPND_IS_SHIFT | DR_OPND_IS_EXTEND,
                                opnd_get_flags(prev_op));
                }
                print_to_buffer(buf, bufsz, sofar, is_shift_amt ? " " : ", ");
            }
            internal_opnd_disassemble(buf, bufsz, sofar, dcontext, op, false);
            need_comma = true;
        }
        return;
    }

    if (TESTANY(DISASM_A64_CBZ, desc->flags) && nsrc >= 2) {
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 1,
                           instr_get_src(instr, 1), &need_comma, false, false);
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 0,
                           instr_get_src(instr, 0), &need_comma, false, false);
        return;
    }

    if (TESTANY(DISASM_A64_TBZ, desc->flags) && nsrc >= 3) {
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 1,
                           instr_get_src(instr, 1), &need_comma, false, false);
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 2,
                           instr_get_src(instr, 2), &need_comma, false, false);
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 0,
                           instr_get_src(instr, 0), &need_comma, false, false);
        return;
    }

    if (TESTANY(DISASM_A64_MSR, desc->flags) && ndst == 0 && nsrc >= 2) {
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 1,
                           instr_get_src(instr, 1), &need_comma, false, false);
        print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, 0,
                           instr_get_src(instr, 0), &need_comma, false, false);
        return;
    }

    if (TESTANY(DISASM_A64_NEON_TBL, desc->flags) && ndst >= 1 && nsrc >= 3) {
        print_neon_tbl_aarch64(buf, bufsz, sofar, dcontext, desc, instr, &need_comma);
        return;
    }

    if (TESTANY(DISASM_A64_SYS, desc->flags) && instr_get_opcode(instr) == OP_sys &&
        ndst == 1) {
        opnd_t dst0 = instr_get_dst(instr, 0);
        print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false,
                                 desc->skip_src_mask, desc->list_src_mask, nsrc,
                                 &need_comma, false, false);
        if (!(opnd_is_reg(dst0) && opnd_get_reg(dst0) == DR_REG_XZR)) {
            print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, true,
                                     desc->skip_dst_mask, desc->list_dst_mask, ndst,
                                     &need_comma, false, false);
        }
        return;
    }

    if (TESTANY(DISASM_A64_STORE, desc->flags)) {
        print_store_aarch64(buf, bufsz, sofar, dcontext, desc, instr, &need_comma);
        return;
    }

    if (TESTANY(DISASM_A64_ATOMIC_SRC_FIRST, desc->flags)) {
        print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false,
                                 desc->skip_src_mask, desc->list_src_mask, nsrc,
                                 &need_comma, false, false);
        print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, true,
                                 desc->skip_dst_mask, desc->list_dst_mask, ndst,
                                 &need_comma, false, false);
    } else {
        print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, true,
                                 desc->skip_dst_mask, desc->list_dst_mask, ndst,
                                 &need_comma, false, false);

        uint src_skip = desc->skip_src_mask;
        if (TESTANY(DISASM_A64_LOGIC_IMM, desc->flags))
            src_skip |= (1u << 2);

        if (TESTANY(DISASM_A64_SVE_GOV_BEFORE_MEM, desc->flags)) {
            print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false,
                                     src_skip, desc->list_src_mask, nsrc, &need_comma,
                                     true, false);
            print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false,
                                     src_skip, desc->list_src_mask, nsrc, &need_comma,
                                     false, true);
        } else {
            print_opnd_group_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false,
                                     src_skip, desc->list_src_mask, nsrc, &need_comma,
                                     false, false);
        }
    }

    if (TESTANY(DISASM_A64_TRAILING_ZERO_IMM, desc->flags))
        print_to_buffer(buf, bufsz, sofar, ", #0");

    if (TESTANY(DISASM_A64_SHLL_SHIFT, desc->flags)) {
        int esz = compute_elem_sz(desc, instr, false, 0);
        if (esz >= 0 && esz <= 2)
            print_to_buffer(buf, bufsz, sofar, ", #%d", 8 << esz);
    }

    if (TESTANY(DISASM_A64_ATOMIC_RMW, desc->flags)) {
        for (i = 0; i < nsrc; i++) {
            opnd_t op = instr_get_src(instr, i);
            if (opnd_is_base_disp(op)) {
                print_opnd_aarch64(buf, bufsz, sofar, dcontext, desc, instr, false, i, op,
                                   &need_comma, false, false);
                break;
            }
        }
    }

    if (desc->cmode_src_idx >= 0 && desc->cmode_src_idx < nsrc) {
        opnd_t cm_op = instr_get_src(instr, desc->cmode_src_idx);
        if (opnd_is_immed_int(cm_op)) {
            uint shift = (uint)(opnd_get_immed_int(cm_op) & 0xff);
            if (shift != 0) {
                print_to_buffer(buf, bufsz, sofar, ", %s #%u",
                                desc->cmode_is_msl ? "msl" : "lsl", shift);
            }
        }
    }
}

bool
opnd_disassemble_noimplicit(char *buf, size_t bufsz, size_t *sofar DR_PARAM_INOUT,
                            dcontext_t *dcontext, instr_t *instr, byte optype,
                            opnd_t opnd, bool prev, bool multiple_encodings, bool dst,
                            int *idx DR_PARAM_OUT)
{
    ASSERT_NOT_IMPLEMENTED(false); /* TODO i#1569 */
    return false;
}

void
print_instr_prefixes(dcontext_t *dcontext, instr_t *instr, char *buf, size_t bufsz,
                     size_t *sofar DR_PARAM_OUT)
{
}

void
print_opcode_name(instr_t *instr, const char *name, char *buf, size_t bufsz,
                  size_t *sofar DR_PARAM_OUT)
{
    if (TESTANY(DR_DISASM_AARCH64, DYNAMO_OPTION(disasm_mask)) &&
        (strncmp(name, "dc_", 3) == 0 || strncmp(name, "ic_", 3) == 0)) {
        if (instr_num_srcs(instr) > 0 || instr_num_dsts(instr) > 0)
            print_to_buffer(buf, bufsz, sofar, "%c%c %s,", name[0], name[1], name + 3);
        else
            print_to_buffer(buf, bufsz, sofar, "%c%c %s", name[0], name[1], name + 3);
        return;
    }
    if (TESTANY(DR_DISASM_AARCH64, DYNAMO_OPTION(disasm_mask)) &&
        instr_get_opcode(instr) == OP_umov && instr_num_dsts(instr) > 0 &&
        instr_num_srcs(instr) >= 3) {
        opnd_t dst0 = instr_get_dst(instr, 0);
        opnd_t sz_op = instr_get_src(instr, 2);
        if (opnd_is_reg(dst0) && opnd_is_immed_int(sz_op)) {
            opnd_size_t dsz = reg_get_size(opnd_get_reg(dst0));
            int64 esz = opnd_get_immed_int(sz_op);
            if ((dsz == OPSZ_4 && esz == 2) || (dsz == OPSZ_8 && esz == 3)) {
                print_to_buffer(buf, bufsz, sofar, "mov");
                return;
            }
        }
    }
    if (instr_get_predicate(instr) != DR_PRED_NONE &&
        instr_get_predicate(instr) != DR_PRED_MASKED) {
        if (instr_get_opcode(instr) == OP_bcond) {
            print_to_buffer(buf, bufsz, sofar, "b.%s",
                            pred_names[instr_get_predicate(instr)]);
        } else {
            print_to_buffer(buf, bufsz, sofar, "%s.%s", name,
                            pred_names[instr_get_predicate(instr)]);
        }
    } else
        print_to_buffer(buf, bufsz, sofar, "%s", name);
}
