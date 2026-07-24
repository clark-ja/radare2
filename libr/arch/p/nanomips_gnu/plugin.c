/* radare2 - GPL-3.0-only - Copyright 2026 - radare2 contributors */

#include <r_arch.h>
#include "../../include/disas-asm.h"
#include "nanomips.h"

int print_insn_nanomips(bfd_vma memaddr, struct disassemble_info *info);

static int nanomips_buffer_read_memory(bfd_vma memaddr, bfd_byte *dst, unsigned int length, struct disassemble_info *info) {
	if (memaddr < info->buffer_vma) {
		return -1;
	}
	const bfd_vma delta = memaddr - info->buffer_vma;
	if (delta > info->buffer_length || length > info->buffer_length - delta) {
		return -1;
	}
	memcpy (dst, info->buffer + delta, length);
	return 0;
}

static int symbol_at_address(bfd_vma addr, struct disassemble_info *info) {
	return 0;
}

static void memory_error_func(int status, bfd_vma memaddr, struct disassemble_info *info) {
}

DECLARE_GENERIC_PRINT_ADDRESS_FUNC_NOGLOBALS()
DECLARE_GENERIC_FPRINTF_FUNC_NOGLOBALS()

static void nanomips_print_address_func(bfd_vma address, struct disassemble_info *info) {
	generic_print_address_func ((ut32)address, info);
}

#define NANOMIPS_MAX_OPERANDS 16
#define NANOMIPS_CP0_PROFILE_OFFSET 152
#define NANOMIPS_CP0_PROFILE_REGS (32 * 32)
#define NANOMIPS_PGPR_PROFILE_OFFSET (NANOMIPS_CP0_PROFILE_OFFSET + 4 * NANOMIPS_CP0_PROFILE_REGS)
#define NANOMIPS_HWR_PROFILE_OFFSET (NANOMIPS_PGPR_PROFILE_OFFSET + 4 * 32)

typedef enum {
	NANOMIPS_OPERAND_NONE,
	NANOMIPS_OPERAND_REG,
	NANOMIPS_OPERAND_IMM,
	NANOMIPS_OPERAND_ADDRESS,
	NANOMIPS_OPERAND_REG_LIST
} NanomipsOperandKind;

typedef struct {
	NanomipsOperandKind kind;
	enum nanomips_reg_operand_type reg_type;
	st64 value;
	ut32 reg_mask;
	unsigned int reg_pair[2];
	int access;
} NanomipsDecodedOperand;

typedef struct {
	NanomipsDecodedOperand operands[NANOMIPS_MAX_OPERANDS];
	int count;
} NanomipsDecoded;

static const char *nanomips_gpr_name(unsigned int regno) {
	static const char *names[32] = {
		"zero", "at", "t4", "t5", "a0", "a1", "a2", "a3",
		"a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3",
		"s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7",
		"t8", "t9", "k0", "k1", "gp", "sp", "fp", "ra"
	};
	return regno < R_ARRAY_SIZE (names)? names[regno]: NULL;
}

static int nanomips_operand_access(const struct nanomips_opcode *opcode, int ordinal) {
	if (ordinal == 2 && !strcmp (opcode->name, "mfc0")) {
		return R_PERM_R;
	}
	if (ordinal == 2 && !strcmp (opcode->name, "mtc0")) {
		return R_PERM_W;
	}
	if (ordinal == 1 && !strcmp (opcode->name, "swpc")) {
		return R_PERM_R;
	}
	if (ordinal == 2 && (!strcmp (opcode->name, "scwp")
			|| !strcmp (opcode->name, "scwpe"))) {
		return R_PERM_R;
	}
	int access = 0;
	if ((ordinal == 1 && (opcode->pinfo & INSN_READ_1))
			|| (ordinal == 2 && (opcode->pinfo & INSN_READ_2))
			|| (ordinal == 3 && (opcode->pinfo & INSN_READ_3))) {
		access |= R_PERM_R;
	}
	if ((ordinal == 1 && (opcode->pinfo & INSN_WRITE_1))
			|| (ordinal == 2 && (opcode->pinfo & INSN_WRITE_2))) {
		access |= R_PERM_W;
	}
	if (ordinal == 1 && r_str_startswith (opcode->name, "crc32")) {
		access |= R_PERM_R;
	}
	return access;
}

static NanomipsDecodedOperand *nanomips_append_operand(NanomipsDecoded *decoded, const struct nanomips_opcode *opcode, NanomipsOperandKind kind) {
	if (decoded->count >= NANOMIPS_MAX_OPERANDS) {
		return NULL;
	}
	NanomipsDecodedOperand *result = &decoded->operands[decoded->count++];
	result->kind = kind;
	result->access = nanomips_operand_access (opcode, decoded->count);
	return result;
}

static ut16 nanomips_read_u16(const ut8 *bytes, bool big_endian) {
	return big_endian? r_read_be16 (bytes): r_read_le16 (bytes);
}

static bfd_uint64_t nanomips_read_insn(const ut8 *bytes, int length, bool big_endian) {
	const ut16 first = nanomips_read_u16 (bytes, big_endian);
	if (length == 2) {
		return first;
	}
	const ut16 second = nanomips_read_u16 (bytes + 2, big_endian);
	if (length == 4) {
		return ((bfd_uint64_t)first << 16) | second;
	}
	const ut16 third = nanomips_read_u16 (bytes + 4, big_endian);
	return first | ((bfd_uint64_t)second << 48) | ((bfd_uint64_t)third << 32);
}

static ut32 nanomips_save_restore_mask(unsigned int uval, bool mode16) {
	unsigned int freg;
	unsigned int count;
	bool fp = false;
	bool gp = false;
	bool ra = false;
	ut32 mask = 0;
	if (mode16) {
		freg = 30 | (uval >> 4);
		count = uval & 0xf;
	} else {
		freg = (uval >> 6) & 0x1f;
		count = (uval >> 1) & 0xf;
		if (count > 0) {
			gp = uval & 1;
		}
	}
	if (freg == 30 && count > 0) {
		fp = true;
	}
	if ((freg == 31 && count > 0) || (freg == 30 && count > 1)) {
		ra = true;
	}
	if (freg + count == 45) {
		gp = true;
	}
	count -= gp;
	if (fp) {
		mask |= 1U << 30;
		if (count > 0) {
			freg = (freg & 0x10) | ((freg + 1) % 32);
			count--;
		}
	}
	if (ra) {
		mask |= 1U << 31;
		if (count > 0) {
			freg = (freg & 0x10) | ((freg + 1) % 32);
			count--;
		}
	}
	while (count > 0 && freg < 32) {
		mask |= 1U << freg++;
		count--;
	}
	if (gp) {
		mask |= 1U << 28;
	}
	return mask;
}

static void nanomips_decode_operands(const struct nanomips_opcode *opcode, bfd_uint64_t insn, bfd_vma addr, int length, NanomipsDecoded *decoded) {
	struct nanomips_print_arg_state {
		unsigned int last_int;
		enum nanomips_reg_operand_type last_reg_type;
		unsigned int last_regno;
		unsigned int dest_regno;
		bool seen_dest;
	} state = {0};
	const char *s;
	for (s = opcode->args; *s; s++) {
		if (*s == ',' || *s == '(' || *s == ')') {
			continue;
		}
		if (*s == '#') {
			s++;
			continue;
		}
		const struct nanomips_operand *operand = decode_nanomips_operand (s);
		if (!operand) {
			continue;
		}
		unsigned int uval;
		if (operand->type == OP_INT_WORD
				|| operand->type == OP_UINT_WORD
				|| operand->type == OP_PC_WORD
				|| operand->type == OP_GPREL_WORD
				|| operand->type == OP_IMM_WORD) {
			uval = insn >> 32;
		} else {
			uval = nanomips_extract_operand (operand, insn);
		}
		NanomipsDecodedOperand *result = NULL;
		switch (operand->type) {
		case OP_INT:
		case OP_IMM_INT:
			state.last_int = nanomips_decode_int_operand ((const struct nanomips_int_operand *)operand, uval);
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = (st32)state.last_int;
			}
			break;
		case OP_MAPPED_INT:
			state.last_int = ((const struct nanomips_mapped_int_operand *)operand)->int_map[uval];
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = (st32)state.last_int;
			}
			break;
		case OP_MSB: {
			const struct nanomips_msb_operand *msb = (const struct nanomips_msb_operand *)operand;
			st64 value = uval + msb->bias;
			if (msb->add_lsb) {
				value -= state.last_int;
			}
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = value;
			}
			break;
		}
		case OP_REG:
		case OP_OPTIONAL_REG:
		case OP_MAPPED_CHECK_PREV:
		case OP_BASE_CHECK_OFFSET: {
			const struct nanomips_reg_operand *reg = (const struct nanomips_reg_operand *)operand;
			uval = nanomips_decode_reg_operand (reg, uval);
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG);
			if (result) {
				result->reg_type = reg->reg_type;
				result->value = uval;
			}
			state.last_reg_type = reg->reg_type;
			state.last_regno = uval;
			if (!state.seen_dest) {
				state.seen_dest = true;
				state.dest_regno = uval;
			}
			break;
		}
		case OP_REG_PAIR: {
			const struct nanomips_reg_pair_operand *pair = (const struct nanomips_reg_pair_operand *)operand;
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG_LIST);
			if (result) {
				result->reg_type = pair->reg_type;
				result->reg_pair[0] = pair->reg1_map[uval];
				result->reg_pair[1] = pair->reg2_map[uval];
				result->reg_mask = (1U << result->reg_pair[0]) | (1U << result->reg_pair[1]);
			}
			break;
		}
		case OP_PCREL: {
			const struct nanomips_pcrel_operand *pcrel = (const struct nanomips_pcrel_operand *)operand;
			bfd_vma base_pc = addr + length;
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_ADDRESS);
			if (result) {
				result->value = (ut32)nanomips_decode_pcrel_operand (pcrel, base_pc, uval);
			}
			break;
		}
		case OP_NON_ZERO_PCREL_S1: {
			const struct nanomips_pcrel_operand pcrel = {
				{{OP_PCREL, operand->size, operand->lsb, 0, 0},
					(1 << operand->size) - 1, 0, 1, true}, 0, 0, 0
			};
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_ADDRESS);
			if (result) {
				result->value = (ut32)nanomips_decode_pcrel_operand (&pcrel, addr + length, uval);
			}
			break;
		}
		case OP_CHECK_PREV:
		case OP_NON_ZERO_REG:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG);
			if (result) {
				result->reg_type = OP_REG_GP;
				result->value = uval & 31;
			}
			state.last_reg_type = OP_REG_GP;
			state.last_regno = uval & 31;
			if (!state.seen_dest) {
				state.seen_dest = true;
				state.dest_regno = state.last_regno;
			}
			break;
		case OP_SAVE_RESTORE_LIST:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG_LIST);
			if (result) {
				result->reg_type = OP_REG_GP;
				result->reg_mask = nanomips_save_restore_mask (uval, !(opcode->mask >> 16));
			}
			break;
		case OP_SAVE_RESTORE_FP_LIST:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG_LIST);
			if (result) {
				result->reg_type = OP_REG_FP;
				result->reg_mask = uval >= 31? UT32_MAX: (1U << (uval + 1)) - 1;
			}
			break;
		case OP_REPEAT_PREV_REG:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG);
			if (result) {
				result->reg_type = state.last_reg_type;
				result->value = state.last_regno;
			}
			break;
		case OP_REPEAT_DEST_REG:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_REG);
			if (result) {
				result->reg_type = state.last_reg_type;
				result->value = state.dest_regno;
			}
			break;
		case OP_HI20_PCREL:
		case OP_HI20_SCALE:
		case OP_HI20_INT:
			state.last_int = nanomips_decode_hi20_int_operand (operand, uval);
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = (st32)state.last_int;
			}
			break;
		case OP_IMM_WORD: {
			const struct nanomips_int_operand *int_op = (const struct nanomips_int_operand *)operand;
			state.last_int = ((uval >> 16) & 0xffff) | (uval << 16);
			state.last_int += int_op->bias;
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = (st32)state.last_int;
			}
			break;
		}
		case OP_INT_WORD:
		case OP_GPREL_WORD:
		case OP_UINT_WORD:
			state.last_int = ((uval >> 16) & 0xffff) | (uval << 16);
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = operand->type == OP_UINT_WORD? state.last_int: (st32)state.last_int;
			}
			break;
		case OP_PC_WORD:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_ADDRESS);
			if (result) {
				ut32 offset = ((uval >> 16) & 0xffff) | (uval << 16);
				result->value = (ut32)(addr + length + offset);
			}
			break;
		case OP_NEG_INT:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = -(st64)uval;
			}
			break;
		case OP_CP0SEL:
			result = nanomips_append_operand (decoded, opcode, NANOMIPS_OPERAND_IMM);
			if (result) {
				result->value = uval;
			}
			break;
		case OP_DONT_CARE:
		case OP_COPY_BITS:
		default:
			break;
		}
		if (*s == 'm' || *s == '+' || *s == '-' || *s == '`') {
			s++;
		}
	}
}

static bool name_is(const struct nanomips_opcode *opcode, const char *name) {
	return opcode && !strcmp (opcode->name, name);
}

static bool is_conditional_branch(const struct nanomips_opcode *opcode) {
	if (!opcode) {
		return false;
	}
	const char *name = opcode->name;
	return !strcmp (name, "bbeqzc")
		|| !strcmp (name, "bbnezc")
		|| !strcmp (name, "beqzc")
		|| !strcmp (name, "beqc")
		|| !strcmp (name, "beqic")
		|| !strcmp (name, "blezc")
		|| !strcmp (name, "bgezc")
		|| !strcmp (name, "bgec")
		|| !strcmp (name, "bgeic")
		|| !strcmp (name, "bgeuc")
		|| !strcmp (name, "bgeiuc")
		|| !strcmp (name, "bgtzc")
		|| !strcmp (name, "bltzc")
		|| !strcmp (name, "bltc")
		|| !strcmp (name, "bltic")
		|| !strcmp (name, "bltuc")
		|| !strcmp (name, "bltiuc")
		|| !strcmp (name, "bnezc")
		|| !strcmp (name, "bnec")
		|| !strcmp (name, "bneic")
		|| !strcmp (name, "bposge32c");
}

static bool is_indirect_jump(const struct nanomips_opcode *opcode) {
	return name_is (opcode, "jrc")
		|| name_is (opcode, "jrc.hb")
		|| name_is (opcode, "brsc");
}

static bool is_indirect_call(const struct nanomips_opcode *opcode) {
	return name_is (opcode, "jalrc")
		|| name_is (opcode, "jalrc.hb")
		|| name_is (opcode, "balrsc");
}

static bool is_return(const struct nanomips_opcode *opcode, const char *mnemonic) {
	if (name_is (opcode, "restore.jrc")
			|| name_is (opcode, "jraddiusp")
			|| name_is (opcode, "eret")
			|| name_is (opcode, "eretnc")
			|| name_is (opcode, "deret")) {
		return true;
	}
	return (name_is (opcode, "jrc") || name_is (opcode, "jrc.hb"))
		&& mnemonic && (strstr (mnemonic, " ra") || strstr (mnemonic, "\tra"));
}

static bool has_prefix(const struct nanomips_opcode *opcode, const char *prefix) {
	return opcode && r_str_startswith (opcode->name, prefix);
}

static bool is_load(const struct nanomips_opcode *opcode) {
	return has_prefix (opcode, "lb")
		|| has_prefix (opcode, "lh")
		|| has_prefix (opcode, "ll")
		|| has_prefix (opcode, "lw")
		|| name_is (opcode, "ld")
		|| name_is (opcode, "ualh")
		|| name_is (opcode, "ualw")
		|| name_is (opcode, "ualwm")
		|| name_is (opcode, "uld")
		|| name_is (opcode, "ulh")
		|| name_is (opcode, "ulw");
}

static bool is_store(const struct nanomips_opcode *opcode) {
	return (has_prefix (opcode, "sb") && !name_is (opcode, "sdbbp"))
		|| has_prefix (opcode, "sc")
		|| name_is (opcode, "sd")
		|| name_is (opcode, "sh")
		|| name_is (opcode, "she")
		|| name_is (opcode, "shx")
		|| name_is (opcode, "shxs")
		|| has_prefix (opcode, "sw")
		|| name_is (opcode, "uash")
		|| name_is (opcode, "uasw")
		|| name_is (opcode, "uaswm")
		|| name_is (opcode, "usd")
		|| name_is (opcode, "ush")
		|| name_is (opcode, "usw");
}

static void classify_family(RAnalOp *op, const struct nanomips_opcode *opcode) {
	if (opcode->pinfo & (INSN_FP_S | INSN_FP_D)) {
		op->family = R_ANAL_OP_FAMILY_FPU;
	} else if (opcode->ase & (ASE_MSA | ASE_MSA64)) {
		op->family = R_ANAL_OP_FAMILY_VEC;
	} else if (opcode->ase & (ASE_DSP | ASE_DSP64)) {
		op->family = R_ANAL_OP_FAMILY_SIMD;
	} else if (opcode->ase & (ASE_CRC | ASE_CRC64)) {
		op->family = R_ANAL_OP_FAMILY_CRYPTO;
	} else if (opcode->ase & (ASE_VIRT | ASE_VIRT64 | ASE_GINV_VIRT)
			|| name_is (opcode, "dvp")
			|| name_is (opcode, "evp")) {
		op->family = R_ANAL_OP_FAMILY_VIRT;
	} else if (opcode->ase & ASE_MT) {
		op->family = R_ANAL_OP_FAMILY_THREAD;
	} else if (opcode->ase & (ASE_TLB | ASE_GINV)
			|| has_prefix (opcode, "cache")
			|| name_is (opcode, "di")
			|| name_is (opcode, "ei")
			|| name_is (opcode, "eret")
			|| name_is (opcode, "eretnc")
			|| name_is (opcode, "deret")
			|| name_is (opcode, "mfc0")
			|| name_is (opcode, "mtc0")
			|| name_is (opcode, "rdpgpr")
			|| name_is (opcode, "wrpgpr")
			|| name_is (opcode, "wait")) {
		op->family = R_ANAL_OP_FAMILY_PRIV;
	} else if (has_prefix (opcode, "sync")
			|| name_is (opcode, "ehb")
			|| name_is (opcode, "pause")) {
		op->family = R_ANAL_OP_FAMILY_THREAD;
	}
}

static void classify_nonbranch(RAnalOp *op, const struct nanomips_opcode *opcode) {
	if (name_is (opcode, "nop")) {
		op->type = R_ANAL_OP_TYPE_NOP;
	} else if (name_is (opcode, "save")) {
		op->type = R_ANAL_OP_TYPE_PUSH;
	} else if (name_is (opcode, "restore")) {
		op->type = R_ANAL_OP_TYPE_POP;
	} else if (has_prefix (opcode, "sync")
			|| name_is (opcode, "ehb")
			|| name_is (opcode, "pause")
			|| name_is (opcode, "wait")) {
		op->type = R_ANAL_OP_TYPE_SYNC;
	} else if (has_prefix (opcode, "cache")
			|| has_prefix (opcode, "pref")
			|| has_prefix (opcode, "tlb")
			|| name_is (opcode, "di")
			|| name_is (opcode, "ei")
			|| name_is (opcode, "dvp")
			|| name_is (opcode, "evp")
			|| name_is (opcode, "dmt")
			|| name_is (opcode, "emt")
			|| name_is (opcode, "dvpe")
			|| name_is (opcode, "evpe")) {
		op->type = R_ANAL_OP_TYPE_IO;
	} else if (name_is (opcode, "syscall")) {
		op->type = R_ANAL_OP_TYPE_SWI;
	} else if (has_prefix (opcode, "crc32")) {
		op->type = R_ANAL_OP_TYPE_CRYPTO;
	} else if (name_is (opcode, "break")
			|| name_is (opcode, "sdbbp")
			|| name_is (opcode, "sigrie")
			|| name_is (opcode, "teq")
			|| name_is (opcode, "tne")) {
		op->type = R_ANAL_OP_TYPE_TRAP;
	} else if (name_is (opcode, "move")
			|| name_is (opcode, "movep")
			|| name_is (opcode, "movn")
			|| name_is (opcode, "movz")
			|| name_is (opcode, "li")
			|| name_is (opcode, "lui")
			|| name_is (opcode, "mfc0")
			|| name_is (opcode, "mtc0")
			|| name_is (opcode, "rdpgpr")
			|| name_is (opcode, "wrpgpr")
			|| name_is (opcode, "rdhwr")) {
		op->type = R_ANAL_OP_TYPE_MOV;
	} else if (name_is (opcode, "clo")
			|| name_is (opcode, "clz")) {
		op->type = R_ANAL_OP_TYPE_LENGTH;
	} else if (name_is (opcode, "seb")
			|| name_is (opcode, "seh")) {
		op->type = R_ANAL_OP_TYPE_CAST;
	} else if (name_is (opcode, "addiupc")
			|| name_is (opcode, "aluipc")
			|| name_is (opcode, "lapc")
			|| name_is (opcode, "lapc.b")
			|| name_is (opcode, "lapc.h")) {
		op->type = R_ANAL_OP_TYPE_LEA;
	} else if (has_prefix (opcode, "cmp")
			|| has_prefix (opcode, "seq")
			|| has_prefix (opcode, "sge")
			|| has_prefix (opcode, "sgt")
			|| has_prefix (opcode, "sle")
			|| has_prefix (opcode, "slt")
			|| has_prefix (opcode, "sne")) {
		op->type = R_ANAL_OP_TYPE_CMP;
	} else if (has_prefix (opcode, "add")
			|| name_is (opcode, "madd")
			|| name_is (opcode, "maddu")
			|| name_is (opcode, "lsa")) {
		op->type = R_ANAL_OP_TYPE_ADD;
	} else if (has_prefix (opcode, "sub")
			|| name_is (opcode, "neg")
			|| name_is (opcode, "negu")
			|| name_is (opcode, "msub")
			|| name_is (opcode, "msubu")) {
		op->type = R_ANAL_OP_TYPE_SUB;
	} else if (has_prefix (opcode, "mul")
			|| has_prefix (opcode, "muh")) {
		op->type = R_ANAL_OP_TYPE_MUL;
	} else if (has_prefix (opcode, "div")) {
		op->type = R_ANAL_OP_TYPE_DIV;
	} else if (has_prefix (opcode, "mod")
			|| has_prefix (opcode, "rem")) {
		op->type = R_ANAL_OP_TYPE_MOD;
	} else if (has_prefix (opcode, "and")
			|| name_is (opcode, "ext")) {
		op->type = R_ANAL_OP_TYPE_AND;
	} else if (has_prefix (opcode, "xor")) {
		op->type = R_ANAL_OP_TYPE_XOR;
	} else if (has_prefix (opcode, "nor")) {
		op->type = R_ANAL_OP_TYPE_NOR;
	} else if (name_is (opcode, "not")) {
		op->type = R_ANAL_OP_TYPE_NOT;
	} else if (has_prefix (opcode, "or")
			|| name_is (opcode, "ins")) {
		op->type = R_ANAL_OP_TYPE_OR;
	} else if (has_prefix (opcode, "sll")
			|| has_prefix (opcode, "shll")) {
		op->type = R_ANAL_OP_TYPE_SHL;
	} else if (has_prefix (opcode, "sra")
			|| has_prefix (opcode, "shra")) {
		op->type = R_ANAL_OP_TYPE_SAR;
	} else if (has_prefix (opcode, "srl")
			|| has_prefix (opcode, "shrl")
			|| name_is (opcode, "extw")) {
		op->type = R_ANAL_OP_TYPE_SHR;
	} else if (has_prefix (opcode, "rol")
			|| has_prefix (opcode, "rotl")) {
		op->type = R_ANAL_OP_TYPE_ROL;
	} else if (has_prefix (opcode, "ror")
			|| has_prefix (opcode, "rotr")
			|| name_is (opcode, "rotx")
			|| name_is (opcode, "bitrev")
			|| name_is (opcode, "bitrevb")
			|| name_is (opcode, "bitrevh")
			|| name_is (opcode, "bitrevw")
			|| name_is (opcode, "bitswap")
			|| name_is (opcode, "byterevh")
			|| name_is (opcode, "byterevw")
			|| name_is (opcode, "wsbh")) {
		op->type = R_ANAL_OP_TYPE_ROR;
	}
}

static void classify(RAnalOp *op, const struct disassemble_info *info, const struct nanomips_opcode *opcode, const char *mnemonic) {
	op->delay = 0;
	if (!opcode || info->insn_type == dis_noninsn) {
		op->type = R_ANAL_OP_TYPE_ILL;
		return;
	}
	classify_family (op, opcode);
	if ((opcode->pinfo & INSN_LOAD_MEMORY) || is_load (opcode)) {
		op->type = R_ANAL_OP_TYPE_LOAD;
		op->direction = R_ANAL_OP_DIR_READ;
		return;
	}
	if ((opcode->pinfo & INSN_STORE_MEMORY) || is_store (opcode)) {
		op->type = R_ANAL_OP_TYPE_STORE;
		op->direction = R_ANAL_OP_DIR_WRITE;
		return;
	}
	if (is_return (opcode, mnemonic)) {
		op->type = R_ANAL_OP_TYPE_RET;
		op->direction = R_ANAL_OP_DIR_EXEC;
		op->eob = true;
		return;
	}
	if (is_conditional_branch (opcode)) {
		op->type = R_ANAL_OP_TYPE_CJMP;
		op->jump = info->target;
		op->fail = op->addr + op->size;
		op->direction = R_ANAL_OP_DIR_EXEC;
		return;
	}
	if (name_is (opcode, "bc")) {
		op->type = R_ANAL_OP_TYPE_JMP;
		op->jump = info->target;
		op->direction = R_ANAL_OP_DIR_EXEC;
		op->eob = true;
		return;
	}
	if (name_is (opcode, "balc") || name_is (opcode, "move.balc")) {
		op->type = R_ANAL_OP_TYPE_CALL;
		op->jump = info->target;
		op->fail = op->addr + op->size;
		op->direction = R_ANAL_OP_DIR_EXEC;
		return;
	}
	if (is_indirect_call (opcode)) {
		op->type = R_ANAL_OP_TYPE_RCALL;
		op->fail = op->addr + op->size;
		op->direction = R_ANAL_OP_DIR_EXEC;
		return;
	}
	if (is_indirect_jump (opcode)) {
		op->type = R_ANAL_OP_TYPE_RJMP;
		op->direction = R_ANAL_OP_DIR_EXEC;
		op->eob = true;
		return;
	}
	classify_nonbranch (op, opcode);
}

static int nanomips_memory_width(const struct nanomips_opcode *opcode) {
	const char *name = opcode->name;
	if (name[0] == 'l' || name[0] == 's' || name[0] == 'u') {
		if (strstr (name, "lb") || strstr (name, "sb")) {
			return 1;
		}
		if (strstr (name, "lh") || strstr (name, "sh")) {
			return 2;
		}
		if (name_is (opcode, "ld") || name_is (opcode, "sd")
				|| name_is (opcode, "uld") || name_is (opcode, "usd")) {
			return 8;
		}
	}
	return 4;
}

static RAnalValue *nanomips_append_value(RVecRArchValue *values, const char *reg, int access) {
	RAnalValue *value = RVecRArchValue_emplace_back (values);
	value->type = R_ANAL_VAL_REG;
	value->reg = reg;
	value->access = access;
	return value;
}

static void nanomips_append_reg_mask(RVecRArchValue *values, ut32 reg_mask, int access) {
	unsigned int regno;
	for (regno = 0; regno < 32; regno++) {
		if (reg_mask & (1U << regno)) {
			nanomips_append_value (values, nanomips_gpr_name (regno), access);
		}
	}
}

static int nanomips_memory_base(const NanomipsDecoded *decoded) {
	int i;
	for (i = 0; i < decoded->count; i++) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_ADDRESS) {
			return -1;
		}
	}
	for (i = decoded->count - 1; i >= 0; i--) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG
				&& operand->reg_type == OP_REG_GP
				&& (operand->access & R_PERM_R)) {
			return i;
		}
	}
	return -1;
}

static st64 nanomips_memory_displacement(const NanomipsDecoded *decoded, int base_index) {
	int i;
	for (i = base_index - 1; i >= 0; i--) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_IMM) {
			return decoded->operands[i].value;
		}
	}
	return 0;
}

static void nanomips_set_memory_metadata(RArchSession *as, RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	if (op->type != R_ANAL_OP_TYPE_LOAD && op->type != R_ANAL_OP_TYPE_STORE) {
		return;
	}
	const bool load = op->type == R_ANAL_OP_TYPE_LOAD;
	const int base_index = nanomips_memory_base (decoded);
	const st64 displacement = nanomips_memory_displacement (decoded, base_index);
	int address_index = -1;
	int i;
	for (i = 0; i < decoded->count; i++) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_ADDRESS) {
			address_index = i;
		}
	}
	op->refptr = nanomips_memory_width (opcode);
	if (base_index >= 0) {
		const NanomipsDecodedOperand *base = &decoded->operands[base_index];
		op->ireg = nanomips_gpr_name (base->value);
		op->disp = displacement;
		if (base->value == 28 && as->config->gp) {
			op->ptr = (ut32)(as->config->gp + displacement);
		}
		if (base->value == 29 || base->value == 30) {
			op->stackop = load? R_ANAL_STACK_GET: R_ANAL_STACK_SET;
			op->ptr = displacement;
		}
	} else if (address_index >= 0) {
		op->ptr = (ut32)decoded->operands[address_index].value;
	}
}

static void nanomips_set_reference_metadata(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	if (op->type != R_ANAL_OP_TYPE_LEA) {
		return;
	}
	op->direction = R_ANAL_OP_DIR_REF;
	int i;
	if (name_is (opcode, "aluipc")) {
		const ut32 page = (ut32)op->addr & ~0xfffU;
		for (i = 0; i < decoded->count; i++) {
			const NanomipsDecodedOperand *operand = &decoded->operands[i];
			if (operand->kind == NANOMIPS_OPERAND_IMM) {
				op->ptr = page + ((ut32)operand->value << 12);
				return;
			}
		}
	}
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_ADDRESS) {
			op->ptr = (ut32)operand->value;
			return;
		}
	}
}

static void nanomips_fill_memory_values(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const bool load = op->type == R_ANAL_OP_TYPE_LOAD;
	const int width = nanomips_memory_width (opcode);
	const int base_index = nanomips_memory_base (decoded);
	const st64 displacement = nanomips_memory_displacement (decoded, base_index);
	int address_index = -1;
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_ADDRESS) {
			address_index = i;
		}
		if (operand->kind != NANOMIPS_OPERAND_REG || operand->reg_type != OP_REG_GP) {
			continue;
		}
		if (i == base_index) {
			continue;
		}
		const char *reg = nanomips_gpr_name (operand->value);
		if (load && (operand->access & R_PERM_W)) {
			nanomips_append_value (&op->dsts, reg, R_PERM_W);
		} else if (!load && (operand->access & R_PERM_R || i == 0)) {
			nanomips_append_value (&op->srcs, reg, R_PERM_R);
		}
	}

	RAnalValue *memory = RVecRArchValue_emplace_back (load? &op->srcs: &op->dsts);
	memory->type = R_ANAL_VAL_MEM;
	memory->access = load? R_PERM_R: R_PERM_W;
	memory->memref = width;
	memory->delta = displacement;
	if (base_index >= 0) {
		const NanomipsDecodedOperand *base = &decoded->operands[base_index];
		memory->reg = nanomips_gpr_name (base->value);
		if (base_index > 0) {
			const NanomipsDecodedOperand *index = &decoded->operands[base_index - 1];
			if (index->kind == NANOMIPS_OPERAND_REG
					&& index->reg_type == OP_REG_GP
					&& (index->access & R_PERM_R)) {
				memory->regdelta = nanomips_gpr_name (index->value);
			}
		}
	} else if (address_index >= 0) {
		memory->base = (ut32)decoded->operands[address_index].value;
		memory->absolute = true;
	}
}

static void nanomips_fill_values(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	if (op->type == R_ANAL_OP_TYPE_LOAD || op->type == R_ANAL_OP_TYPE_STORE) {
		nanomips_fill_memory_values (op, opcode, decoded);
		return;
	}
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG && operand->reg_type == OP_REG_GP) {
			const char *reg = nanomips_gpr_name (operand->value);
			if (operand->access & R_PERM_R) {
				nanomips_append_value (&op->srcs, reg, R_PERM_R);
			}
			if (operand->access & R_PERM_W) {
				nanomips_append_value (&op->dsts, reg, R_PERM_W);
			}
		} else if (operand->kind == NANOMIPS_OPERAND_REG_LIST && operand->reg_type == OP_REG_GP) {
			const bool restore = r_str_startswith (opcode->name, "restore");
			nanomips_append_reg_mask (restore? &op->dsts: &op->srcs,
				operand->reg_mask, restore? R_PERM_W: R_PERM_R);
		} else if (operand->kind == NANOMIPS_OPERAND_IMM) {
			RAnalValue *value = RVecRArchValue_emplace_back (&op->srcs);
			value->type = R_ANAL_VAL_IMM;
			value->imm = operand->value;
			value->access = R_PERM_R;
		}
	}
	if (opcode->pinfo & INSN_WRITE_GPR_31) {
		nanomips_append_value (&op->dsts, "ra", R_PERM_W);
	}
}

static void nanomips_set_stack_metadata(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	if (name_is (opcode, "save") || name_is (opcode, "restore")
			|| name_is (opcode, "restore.jrc")) {
		int i;
		for (i = 0; i < decoded->count; i++) {
			if (decoded->operands[i].kind == NANOMIPS_OPERAND_IMM) {
				op->stackop = R_ANAL_STACK_INC;
				op->stackptr = name_is (opcode, "save")
					? decoded->operands[i].value
					: -decoded->operands[i].value;
				break;
			}
		}
		return;
	}
	if (!name_is (opcode, "addiu") || decoded->count < 2) {
		return;
	}
	const NanomipsDecodedOperand *dst = &decoded->operands[0];
	if (dst->kind != NANOMIPS_OPERAND_REG || dst->reg_type != OP_REG_GP || dst->value != 29) {
		return;
	}
	bool reads_sp = dst->access & R_PERM_R;
	int i;
	for (i = 1; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG
				&& operand->reg_type == OP_REG_GP
				&& (operand->access & R_PERM_R)) {
			reads_sp = operand->value == 29;
		}
	}
	if (!reads_sp) {
		return;
	}
	for (i = 1; i < decoded->count; i++) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_IMM) {
			op->stackop = R_ANAL_STACK_INC;
			op->stackptr = -decoded->operands[i].value;
			return;
		}
	}
}

static const char *nanomips_esil_reg(const NanomipsDecodedOperand *operand) {
	if (operand->kind != NANOMIPS_OPERAND_REG || operand->reg_type != OP_REG_GP) {
		return NULL;
	}
	return nanomips_gpr_name (operand->value);
}

static bool nanomips_esil_value(const NanomipsDecodedOperand *operand) {
	return nanomips_esil_reg (operand)
		|| operand->kind == NANOMIPS_OPERAND_IMM
		|| operand->kind == NANOMIPS_OPERAND_ADDRESS;
}

static void nanomips_esil_append_value(RStrBuf *esil, const NanomipsDecodedOperand *operand) {
	const char *reg = nanomips_esil_reg (operand);
	if (reg) {
		r_strbuf_append (esil, reg);
	} else if (operand->kind == NANOMIPS_OPERAND_ADDRESS) {
		r_strbuf_appendf (esil, "0x%" PFMT64x, (ut64)operand->value);
	} else {
		r_strbuf_appendf (esil, "%" PFMT64d, operand->value);
	}
}

static int nanomips_esil_destination(const NanomipsDecoded *decoded) {
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (nanomips_esil_reg (operand) && (operand->access & R_PERM_W)) {
			return i;
		}
	}
	return -1;
}

static int nanomips_esil_sources(const NanomipsDecoded *decoded, const NanomipsDecodedOperand **sources, int capacity) {
	int count = 0;
	int i;
	for (i = 0; i < decoded->count && count < capacity; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if ((nanomips_esil_reg (operand) && (operand->access & R_PERM_R))
				|| operand->kind == NANOMIPS_OPERAND_IMM) {
			sources[count++] = operand;
		}
	}
	return count;
}

static const NanomipsDecodedOperand *nanomips_esil_address(const NanomipsDecoded *decoded) {
	int i;
	for (i = decoded->count - 1; i >= 0; i--) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_ADDRESS) {
			return &decoded->operands[i];
		}
	}
	return NULL;
}

static bool nanomips_esil_assign(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	if (dst_index < 0) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (i != dst_index && nanomips_esil_value (operand)) {
			nanomips_esil_append_value (&op->esil, operand);
			r_strbuf_appendf (&op->esil, ",%s,=", dst);
			return true;
		}
	}
	return false;
}

static bool nanomips_esil_unary_operands(const NanomipsDecoded *decoded, const char **dst, const NanomipsDecodedOperand **src) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[2];
	if (dst_index < 0 || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	*dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	*src = sources[0];
	return true;
}

static bool nanomips_esil_negate(RAnalOp *op, const NanomipsDecoded *decoded) {
	const char *dst;
	const NanomipsDecodedOperand *src;
	if (!nanomips_esil_unary_operands (decoded, &dst, &src)) {
		return false;
	}
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, src);
	r_strbuf_appendf (&op->esil, ",0,-,%s,=", dst);
	return true;
}

static bool nanomips_esil_sign_extend(RAnalOp *op, const NanomipsDecoded *decoded, int bits) {
	const char *dst;
	const NanomipsDecodedOperand *src;
	if (!nanomips_esil_unary_operands (decoded, &dst, &src)) {
		return false;
	}
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	const ut32 mask = bits == 8? 0xff: 0xffff;
	const ut32 sign = bits == 8? 0x80: 0x8000;
	const ut32 high = bits == 8? 0xffffff00: 0xffff0000;
	r_strbuf_appendf (&op->esil, "0x%x,", mask);
	nanomips_esil_append_value (&op->esil, src);
	r_strbuf_appendf (&op->esil, ",&,DUP,0x%x,&,?{,0x%x,|,},%s,=",
		sign, high, dst);
	return true;
}

static bool nanomips_esil_count_leading(RAnalOp *op, const NanomipsDecoded *decoded, bool ones) {
	const char *dst;
	const NanomipsDecodedOperand *src;
	if (!nanomips_esil_unary_operands (decoded, &dst, &src)) {
		return false;
	}
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	if (ones) {
		r_strbuf_append (&op->esil, "0xffffffff,");
	}
	nanomips_esil_append_value (&op->esil, src);
	r_strbuf_appendf (&op->esil, "%s,!,?{,32,%s,=,BREAK,},",
		ones? ",^": "", dst);
	if (ones) {
		r_strbuf_append (&op->esil, "0xffffffff,");
	}
	nanomips_esil_append_value (&op->esil, src);
	r_strbuf_appendf (&op->esil, "%s,%s,=,0,"
		"%s,0xffff0000,&,!,?{,16,%s,<<=,16,+,},"
		"%s,0xff000000,&,!,?{,8,%s,<<=,8,+,},"
		"%s,0xf0000000,&,!,?{,4,%s,<<=,4,+,},"
		"%s,0xc0000000,&,!,?{,2,%s,<<=,2,+,},"
		"%s,0x80000000,&,!,?{,1,+,},%s,=",
		ones? ",^": "", dst, dst, dst, dst, dst, dst, dst,
		dst, dst, dst, dst);
	return true;
}

static bool nanomips_esil_binary(RAnalOp *op, const NanomipsDecoded *decoded, const char *operation) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 1) {
		return false;
	}
	if (source_count == 1) {
		sources[1] = sources[0];
		sources[0] = &decoded->operands[dst_index];
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",%s,%s,=", operation, dst);
	return true;
}

static bool nanomips_esil_multiply_high(RAnalOp *op, const NanomipsDecoded *decoded, bool sign) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	if (sign) {
		r_strbuf_append (&op->esil, "32,32,");
		nanomips_esil_append_value (&op->esil, sources[1]);
		r_strbuf_append (&op->esil, ",~,32,");
		nanomips_esil_append_value (&op->esil, sources[0]);
		r_strbuf_append (&op->esil, ",~");
	} else {
		r_strbuf_append (&op->esil, "32,");
		nanomips_esil_append_value (&op->esil, sources[1]);
		r_strbuf_append (&op->esil, ",0xffffffff,&,");
		nanomips_esil_append_value (&op->esil, sources[0]);
		r_strbuf_append (&op->esil, ",0xffffffff,&");
	}
	r_strbuf_appendf (&op->esil, ",*,>>,%s,=", dst);
	return true;
}

static bool nanomips_esil_division(RAnalOp *op, const NanomipsDecoded *decoded, bool sign, bool remainder) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	if (sign) {
		r_strbuf_append (&op->esil, "32,");
		nanomips_esil_append_value (&op->esil, sources[1]);
		r_strbuf_append (&op->esil, ",~,32,");
		nanomips_esil_append_value (&op->esil, sources[0]);
		r_strbuf_appendf (&op->esil, ",~,%s,%s,=", remainder? "~%": "~/", dst);
	} else {
		nanomips_esil_append_value (&op->esil, sources[1]);
		r_strbuf_append (&op->esil, ",0xffffffff,&,");
		nanomips_esil_append_value (&op->esil, sources[0]);
		r_strbuf_appendf (&op->esil, ",0xffffffff,&,%s,%s,=", remainder? "%": "/", dst);
	}
	return true;
}

static bool nanomips_rotx_arguments(const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded, int *shift, int *shiftx, bool *stripe) {
	if (name_is (opcode, "bitrev") || name_is (opcode, "bitrevb")
			|| name_is (opcode, "bitswap")) {
		*shift = 7;
		*shiftx = 8;
		*stripe = true;
		return true;
	}
	if (name_is (opcode, "bitrevh")) {
		*shift = 15;
		*shiftx = 16;
		*stripe = false;
		return true;
	}
	if (name_is (opcode, "bitrevw")) {
		*shift = 31;
		*shiftx = 0;
		*stripe = false;
		return true;
	}
	if (name_is (opcode, "byterevh") || name_is (opcode, "wsbh")) {
		*shift = 8;
		*shiftx = 24;
		*stripe = false;
		return true;
	}
	if (name_is (opcode, "byterevw")) {
		*shift = 24;
		*shiftx = 8;
		*stripe = false;
		return true;
	}
	if (!name_is (opcode, "rotx")) {
		return false;
	}
	const NanomipsDecodedOperand *sources[4];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (source_count < 3
			|| sources[1]->kind != NANOMIPS_OPERAND_IMM
			|| sources[2]->kind != NANOMIPS_OPERAND_IMM) {
		return false;
	}
	*shift = sources[1]->value;
	*shiftx = sources[2]->value;
	*stripe = source_count > 3 && sources[3]->kind == NANOMIPS_OPERAND_IMM
		&& sources[3]->value;
	return true;
}

static bool nanomips_esil_rotx(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const char *dst;
	const NanomipsDecodedOperand *src;
	int shift;
	int shiftx;
	bool stripe;
	if (!nanomips_esil_unary_operands (decoded, &dst, &src)
			|| !nanomips_rotx_arguments (opcode, decoded, &shift, &shiftx, &stripe)) {
		return false;
	}
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	int map[64];
	int next[64];
	int i;
	for (i = 0; i < 64; i++) {
		map[i] = i & 31;
	}
	for (i = 0; i < 64; i++) {
		next[i] = map[i];
	}
	for (i = 0; i < 47; i++) {
		int select = (i & 8)? shift: shiftx;
		if (stripe && !(i & 4)) {
			select = ~select;
		}
		if (select & 16) {
			next[i] = map[i + 16];
		}
	}
	memcpy (map, next, sizeof (map));
	for (i = 0; i < 39; i++) {
		const int select = (i & 4)? shift: shiftx;
		if (select & 8) {
			next[i] = map[i + 8];
		}
	}
	memcpy (map, next, sizeof (map));
	for (i = 0; i < 35; i++) {
		const int select = (i & 2)? shift: shiftx;
		if (select & 4) {
			next[i] = map[i + 4];
		}
	}
	memcpy (map, next, sizeof (map));
	for (i = 0; i < 33; i++) {
		const int select = (i & 1)? shift: shiftx;
		if (select & 2) {
			next[i] = map[i + 2];
		}
	}
	memcpy (map, next, sizeof (map));
	if (shift & 1) {
		for (i = 0; i < 32; i++) {
			next[i] = map[i + 1];
		}
	}
	for (i = 0; i < 32; i++) {
		if (i) {
			r_strbuf_appendf (&op->esil, ",%d,%d,", i, next[i]);
			nanomips_esil_append_value (&op->esil, src);
			r_strbuf_append (&op->esil, ",>>,1,&,<<,|");
		} else {
			r_strbuf_appendf (&op->esil, "%d,", next[i]);
			nanomips_esil_append_value (&op->esil, src);
			r_strbuf_append (&op->esil, ",>>,1,&");
		}
	}
	r_strbuf_appendf (&op->esil, ",%s,=", dst);
	return true;
}

static bool nanomips_esil_extw(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 3
			|| sources[2]->kind != NANOMIPS_OPERAND_IMM) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[2]);
	r_strbuf_append (&op->esil, ",32,");
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",0xffffffff,&,<<,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",0xffffffff,&,|,>>,0xffffffff,&,%s,=", dst);
	return true;
}

static bool nanomips_esil_shift(RAnalOp *op, const NanomipsDecoded *decoded, const char *operation) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",0x1f,&,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",%s,%s,=", operation, dst);
	return true;
}

static void nanomips_esil_append_comparison_value(RStrBuf *esil, const NanomipsDecodedOperand *operand, bool sign) {
	if (sign) {
		r_strbuf_append (esil, "32,");
	}
	nanomips_esil_append_value (esil, operand);
	if (sign) {
		r_strbuf_append (esil, ",~");
	} else {
		r_strbuf_append (esil, ",0xffffffff,&");
	}
}

static bool nanomips_esil_comparison(RAnalOp *op, const NanomipsDecoded *decoded, const char *operation, bool sign) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_comparison_value (&op->esil, sources[1], sign);
	r_strbuf_append (&op->esil, ",");
	nanomips_esil_append_comparison_value (&op->esil, sources[0], sign);
	r_strbuf_appendf (&op->esil, ",%s,%s,=", operation, dst);
	return true;
}

static bool nanomips_esil_equality(RAnalOp *op, const NanomipsDecoded *decoded, const char *operation) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",%s,$z,%s,=", operation, dst);
	return true;
}

static bool nanomips_esil_conditional_move(RAnalOp *op, const NanomipsDecoded *decoded, bool move_if_zero) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[1]);
	if (move_if_zero) {
		r_strbuf_append (&op->esil, ",!");
	}
	r_strbuf_append (&op->esil, ",?{,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",%s,=,}", dst);
	return true;
}

static bool nanomips_esil_effective_address(RStrBuf *esil, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded, int base_index) {
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (address) {
		nanomips_esil_append_value (esil, address);
		return true;
	}
	if (base_index < 0) {
		return false;
	}
	const NanomipsDecodedOperand *base = &decoded->operands[base_index];
	if (name_is (opcode, "llwp") || name_is (opcode, "llwpe")
			|| name_is (opcode, "scwp") || name_is (opcode, "scwpe")) {
		nanomips_esil_append_value (esil, base);
		return true;
	}
	const NanomipsDecodedOperand *offset = NULL;
	int i;
	for (i = 1; i < base_index; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_IMM
				|| (nanomips_esil_reg (operand) && (operand->access & R_PERM_R))) {
			offset = operand;
		}
	}
	const bool scaled_index = offset && nanomips_esil_reg (offset)
		&& (name_is (opcode, "lhxs") || name_is (opcode, "lhuxs")
			|| name_is (opcode, "lwxs") || name_is (opcode, "shxs")
			|| name_is (opcode, "swxs"));
	if (scaled_index) {
		r_strbuf_appendf (esil, "%d,", nanomips_memory_width (opcode) == 2? 1: 2);
		nanomips_esil_append_value (esil, offset);
		r_strbuf_append (esil, ",<<");
	} else if (offset) {
		nanomips_esil_append_value (esil, offset);
	} else {
		r_strbuf_append (esil, "0");
	}
	r_strbuf_append (esil, ",");
	nanomips_esil_append_value (esil, base);
	r_strbuf_append (esil, ",+");
	return true;
}

static bool nanomips_esil_scalar_memory(const struct nanomips_opcode *opcode) {
	return !name_is (opcode, "ll")
		&& !name_is (opcode, "lle")
		&& !name_is (opcode, "llwp")
		&& !name_is (opcode, "llwpe")
		&& !name_is (opcode, "lwm")
		&& !name_is (opcode, "sc")
		&& !name_is (opcode, "sce")
		&& !name_is (opcode, "scwp")
		&& !name_is (opcode, "scwpe")
		&& !name_is (opcode, "swm")
		&& !name_is (opcode, "ualwm")
		&& !name_is (opcode, "uaswm");
}

static bool nanomips_esil_signed_load(const struct nanomips_opcode *opcode) {
	return name_is (opcode, "lb")
		|| name_is (opcode, "lbe")
		|| name_is (opcode, "lbx")
		|| name_is (opcode, "lh")
		|| name_is (opcode, "lhe")
		|| name_is (opcode, "lhx")
		|| name_is (opcode, "lhxs")
		|| name_is (opcode, "ualh");
}

static bool nanomips_esil_memory(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const bool load = op->type == R_ANAL_OP_TYPE_LOAD;
	const int base_index = nanomips_memory_base (decoded);
	const int width = nanomips_memory_width (opcode);
	int value_index = -1;
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (!nanomips_esil_reg (operand) || i == base_index) {
			continue;
		}
		if ((load && (operand->access & R_PERM_W))
				|| (!load && (operand->access & R_PERM_R))) {
			value_index = i;
			break;
		}
	}
	if (value_index < 0) {
		return false;
	}
	const char *value_reg = nanomips_esil_reg (&decoded->operands[value_index]);
	if (!load) {
		r_strbuf_appendf (&op->esil, "%s,", value_reg);
	}
	if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	if (load) {
		if (!strcmp (value_reg, "zero")) {
			r_strbuf_set (&op->esil, ",");
			return true;
		}
		r_strbuf_appendf (&op->esil, ",[%d],%s,=", width, value_reg);
		if (nanomips_esil_signed_load (opcode) && width == 1) {
			r_strbuf_appendf (&op->esil, ",8,%s,~=", value_reg);
			op->sign = true;
		} else if (nanomips_esil_signed_load (opcode) && width == 2) {
			r_strbuf_appendf (&op->esil, ",16,%s,~=", value_reg);
			op->sign = true;
		}
	} else {
		r_strbuf_appendf (&op->esil, ",=[%d],0,llbit,=", width);
	}
	return true;
}

static bool nanomips_esil_atomic_memory(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const bool load = name_is (opcode, "ll") || name_is (opcode, "lle");
	const int base_index = nanomips_memory_base (decoded);
	int value_index = -1;
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (!nanomips_esil_reg (operand) || i == base_index) {
			continue;
		}
		if ((load && (operand->access & R_PERM_W))
				|| (!load && (operand->access & R_PERM_R))) {
			value_index = i;
			break;
		}
	}
	if (value_index < 0 || base_index < 0) {
		return false;
	}
	const char *value_reg = nanomips_esil_reg (&decoded->operands[value_index]);
	if (load) {
		if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
			return false;
		}
		r_strbuf_append (&op->esil, ",DUP,lladdr,=");
		if (strcmp (value_reg, "zero")) {
			r_strbuf_appendf (&op->esil, ",[4],%s,=", value_reg);
		} else {
			r_strbuf_append (&op->esil, ",DROP");
		}
		r_strbuf_append (&op->esil, ",1,llbit,=,4,llsize,=");
		return true;
	}
	if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	r_strbuf_append (&op->esil, ",lladdr,==,$z,llbit,&,4,llsize,==,$z,&,?{,");
	r_strbuf_appendf (&op->esil, "%s,", value_reg);
	if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	r_strbuf_append (&op->esil, ",=[4]");
	if (strcmp (value_reg, "zero")) {
		r_strbuf_appendf (&op->esil, ",1,%s,=", value_reg);
	}
	r_strbuf_append (&op->esil, ",}{,");
	if (strcmp (value_reg, "zero")) {
		r_strbuf_appendf (&op->esil, "0,%s,=", value_reg);
	}
	r_strbuf_append (&op->esil, ",},0,llbit,=");
	return true;
}

static bool nanomips_esil_atomic_pair(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const bool load = name_is (opcode, "llwp") || name_is (opcode, "llwpe");
	const int base_index = nanomips_memory_base (decoded);
	if (base_index < 0 || decoded->count < 3) {
		return false;
	}
	const char *first = nanomips_esil_reg (&decoded->operands[0]);
	const char *second = nanomips_esil_reg (&decoded->operands[1]);
	if (!first || !second || !strcmp (first, second)) {
		return false;
	}
	if (load) {
		if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
			return false;
		}
		r_strbuf_append (&op->esil, ",DUP,lladdr,=");
		if (strcmp (first, "zero")) {
			r_strbuf_appendf (&op->esil, ",DUP,[4],%s,=", first);
		}
		r_strbuf_append (&op->esil, ",4,+");
		if (strcmp (second, "zero")) {
			r_strbuf_appendf (&op->esil, ",[4],%s,=", second);
		} else {
			r_strbuf_append (&op->esil, ",DROP");
		}
		r_strbuf_append (&op->esil, ",1,llbit,=,8,llsize,=");
		return true;
	}
	if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	r_strbuf_append (&op->esil, ",lladdr,==,$z,llbit,&,8,llsize,==,$z,&,?{,");
	r_strbuf_appendf (&op->esil, "%s,", first);
	if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	r_strbuf_appendf (&op->esil, ",=[4],%s,", second);
	if (!nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	r_strbuf_append (&op->esil, ",4,+,=[4]");
	if (strcmp (first, "zero")) {
		r_strbuf_appendf (&op->esil, ",1,%s,=", first);
	}
	r_strbuf_append (&op->esil, ",}{,");
	if (strcmp (first, "zero")) {
		r_strbuf_appendf (&op->esil, "0,%s,=", first);
	}
	r_strbuf_append (&op->esil, ",},0,llbit,=");
	return true;
}

static unsigned int nanomips_multiple_reg(unsigned int first, int index, bool store) {
	if (store && first == 0) {
		return 0;
	}
	const unsigned int regno = first + index;
	return regno < 32? regno: regno - 16;
}

static bool nanomips_esil_multiple_memory(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const bool load = op->type == R_ANAL_OP_TYPE_LOAD;
	const int base_index = nanomips_memory_base (decoded);
	if (base_index < 0 || decoded->count < 4) {
		return false;
	}
	const NanomipsDecodedOperand *first = &decoded->operands[0];
	if (!nanomips_esil_reg (first)) {
		return false;
	}
	int count = 0;
	int i;
	for (i = base_index + 1; i < decoded->count; i++) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_IMM) {
			count = (int)decoded->operands[i].value;
			break;
		}
	}
	if (count < 1 || count > 8
			|| !nanomips_esil_effective_address (&op->esil, opcode, decoded, base_index)) {
		return false;
	}
	for (i = 0; i < count; i++) {
		const unsigned int regno = nanomips_multiple_reg (first->value, i, !load);
		const char *reg = nanomips_gpr_name (regno);
		if (i) {
			r_strbuf_append (&op->esil, ",4,+");
		}
		if (load) {
			r_strbuf_append (&op->esil, ",DUP,[4]");
			if (regno == 0) {
				r_strbuf_append (&op->esil, ",DROP");
			} else {
				r_strbuf_appendf (&op->esil, ",%s,=", reg);
			}
		} else {
			r_strbuf_appendf (&op->esil, ",DUP,%s,SWAP,=[4]", reg);
		}
	}
	r_strbuf_append (&op->esil, ",DROP");
	if (!load) {
		r_strbuf_append (&op->esil, ",0,llbit,=");
	}
	return true;
}

static bool nanomips_cp0_operands(const NanomipsDecoded *decoded, const char **gpr, unsigned int *regno, unsigned int *sel) {
	const NanomipsDecodedOperand *cp0 = NULL;
	const NanomipsDecodedOperand *select = NULL;
	int i;
	*gpr = NULL;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG && operand->reg_type == OP_REG_GP) {
			*gpr = nanomips_gpr_name (operand->value);
		} else if (operand->kind == NANOMIPS_OPERAND_REG) {
			cp0 = operand;
		} else if (cp0 && operand->kind == NANOMIPS_OPERAND_IMM) {
			select = operand;
			break;
		}
	}
	if (!*gpr || !cp0) {
		return false;
	}
	if (cp0->reg_type == OP_REG_CP0) {
		*regno = (unsigned int)cp0->value >> NANOMIPSOP_SH_CP0SEL;
		*sel = (unsigned int)cp0->value & NANOMIPSOP_MASK_CP0SEL;
		return true;
	}
	if ((cp0->reg_type == OP_REG_CP0SEL || cp0->reg_type == OP_REG_COPRO) && select) {
		*regno = (unsigned int)cp0->value;
		*sel = (unsigned int)select->value;
		return *regno < 32 && *sel < 32;
	}
	return false;
}

static bool nanomips_esil_cp0_transfer(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const char *gpr;
	unsigned int regno;
	unsigned int sel;
	if (!nanomips_cp0_operands (decoded, &gpr, &regno, &sel)) {
		return false;
	}
	if (name_is (opcode, "mfc0")) {
		if (!strcmp (gpr, "zero")) {
			r_strbuf_set (&op->esil, ",");
		} else {
			r_strbuf_appendf (&op->esil, "cp0_%u_%u,%s,=", regno, sel, gpr);
		}
	} else {
		r_strbuf_appendf (&op->esil, "%s,cp0_%u_%u,=", gpr, regno, sel);
	}
	return true;
}

static bool nanomips_esil_interrupt_control(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const char *dst = NULL;
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG
				&& operand->reg_type == OP_REG_GP
				&& (operand->access & R_PERM_W)) {
			dst = nanomips_gpr_name (operand->value);
			break;
		}
	}
	if (dst && strcmp (dst, "zero")) {
		r_strbuf_appendf (&op->esil, "cp0_12_0,%s,=,", dst);
	}
	r_strbuf_appendf (&op->esil, "cp0_12_0,%s,cp0_12_0,=",
		name_is (opcode, "di")? "0xfffffffe,&": "1,|");
	return true;
}

static bool nanomips_esil_vp_control(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const char *dst = NULL;
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG
				&& operand->reg_type == OP_REG_GP
				&& (operand->access & R_PERM_W)) {
			dst = nanomips_gpr_name (operand->value);
			break;
		}
	}
	if (dst && strcmp (dst, "zero")) {
		r_strbuf_appendf (&op->esil, "cp0_0_4,%s,=,", dst);
	}
	r_strbuf_appendf (&op->esil, "cp0_0_4,%s,cp0_0_4,=",
		name_is (opcode, "dvp")? "1,|": "0xfffffffe,&");
	return true;
}

static bool nanomips_esil_crc32(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	if (decoded->count < 2) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[0]);
	const char *src = nanomips_esil_reg (&decoded->operands[1]);
	if (!dst || !src) {
		return false;
	}
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	const char suffix = opcode->name[strlen (opcode->name) - 1];
	const int width = suffix == 'b'? 8: suffix == 'h'? 16: 32;
	const ut32 mask = width == 32? UT32_MAX: (1U << width) - 1;
	const ut32 polynomial = r_str_startswith (opcode->name, "crc32c")
		? 0x82f63b78
		: 0xedb88320;
	r_strbuf_appendf (&op->esil, "0x%x,%s,&,%s,^=", mask, src, dst);
	int i;
	for (i = 0; i < width; i++) {
		r_strbuf_appendf (&op->esil,
			",1,%s,&,?{,1,%s,>>,0x%x,^,%s,=,}{,1,%s,>>,%s,=,}",
			dst, dst, polynomial, dst, dst, dst);
	}
	return true;
}

static bool nanomips_esil_shadow_register(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	if (decoded->count < 2) {
		return false;
	}
	const NanomipsDecodedOperand *first = &decoded->operands[0];
	const NanomipsDecodedOperand *second = &decoded->operands[1];
	const char *first_reg = nanomips_esil_reg (first);
	const char *second_reg = nanomips_esil_reg (second);
	if (!first_reg || !second_reg) {
		return false;
	}
	if (first->value == 0) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	if (name_is (opcode, "rdpgpr")) {
		r_strbuf_appendf (&op->esil, "pgpr_%u,%s,=", (unsigned int)second->value, first_reg);
	} else {
		r_strbuf_appendf (&op->esil, "%s,pgpr_%u,=", second_reg, (unsigned int)first->value);
	}
	return true;
}

static bool nanomips_hwr_operands(const NanomipsDecoded *decoded, const char **gpr, unsigned int *regno, unsigned int *sel) {
	const NanomipsDecodedOperand *hwr = NULL;
	const NanomipsDecodedOperand *select = NULL;
	int i;
	*gpr = NULL;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (operand->kind == NANOMIPS_OPERAND_REG && operand->reg_type == OP_REG_GP) {
			*gpr = nanomips_gpr_name (operand->value);
		} else if (operand->kind == NANOMIPS_OPERAND_REG) {
			hwr = operand;
		} else if (hwr && operand->kind == NANOMIPS_OPERAND_IMM) {
			select = operand;
			break;
		}
	}
	if (!*gpr || !hwr) {
		return false;
	}
	if (hwr->reg_type == OP_REG_HW) {
		*regno = (unsigned int)hwr->value >> NANOMIPSOP_SH_HWRSEL;
		*sel = (unsigned int)hwr->value & NANOMIPSOP_MASK_HWRSEL;
		return true;
	}
	if ((hwr->reg_type == OP_REG_HWRSEL || hwr->reg_type == OP_REG_COPRO) && select) {
		*regno = (unsigned int)hwr->value;
		*sel = (unsigned int)select->value;
		return *regno < 32 && *sel < 32;
	}
	return false;
}

static bool nanomips_esil_hardware_register(RAnalOp *op, const NanomipsDecoded *decoded) {
	const char *gpr;
	unsigned int regno;
	unsigned int sel;
	if (!nanomips_hwr_operands (decoded, &gpr, &regno, &sel)) {
		return false;
	}
	if (!strcmp (gpr, "zero")) {
		r_strbuf_set (&op->esil, ",");
	} else {
		r_strbuf_appendf (&op->esil, "hwr_%u_%u,%s,=", regno, sel, gpr);
	}
	return true;
}

static bool nanomips_esil_exception_return(RAnalOp *op, const struct nanomips_opcode *opcode) {
	if (name_is (opcode, "deret")) {
		r_strbuf_append (&op->esil, "cp0_24_0,pc,:=,0xbfffffff,cp0_23_0,&=");
		return true;
	}
	r_strbuf_append (&op->esil,
		"4,cp0_12_0,&,?{,"
		"cp0_30_0,pc,:=,0xfffffffb,cp0_12_0,&=,"
		"}{,"
		"cp0_14_0,pc,:=,0xfffffffd,cp0_12_0,&=,"
		"}");
	if (name_is (opcode, "eret")) {
		r_strbuf_append (&op->esil, ",0,llbit,=");
	}
	return true;
}

static bool nanomips_esil_direct_jump(RAnalOp *op, const NanomipsDecoded *decoded) {
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (!address) {
		return false;
	}
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=");
	return true;
}

static bool nanomips_esil_call(RAnalOp *op, const NanomipsDecoded *decoded) {
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (!address) {
		return false;
	}
	r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",ra,=,", op->addr + op->size);
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=");
	return true;
}

static bool nanomips_esil_indirect_jump(RAnalOp *op, const NanomipsDecoded *decoded) {
	const NanomipsDecodedOperand *sources[2];
	if (nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_append (&op->esil, ",pc,:=");
	return true;
}

static bool nanomips_esil_indirect_call(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	const NanomipsDecodedOperand *sources[2];
	if (nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	const int dst_index = nanomips_esil_destination (decoded);
	const char *link = dst_index >= 0
		? nanomips_esil_reg (&decoded->operands[dst_index])
		: "ra";
	if (!(opcode->pinfo & INSN_WRITE_GPR_31) && dst_index < 0) {
		return false;
	}
	r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",%s,=,", op->addr + op->size, link);
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_append (&op->esil, ",pc,:=");
	return true;
}

static bool nanomips_esil_branch_zero(RAnalOp *op, const NanomipsDecoded *decoded, bool branch_if_zero) {
	const NanomipsDecodedOperand *sources[2];
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (!address || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	nanomips_esil_append_value (&op->esil, sources[0]);
	if (branch_if_zero) {
		r_strbuf_append (&op->esil, ",!");
	}
	r_strbuf_append (&op->esil, ",?{,");
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=,}");
	return true;
}

static bool nanomips_esil_branch_compare(RAnalOp *op, const NanomipsDecoded *decoded, const char *operation, bool sign) {
	const NanomipsDecodedOperand *sources[3];
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (!address || source_count < 2) {
		return false;
	}
	if (!strcmp (operation, "==") || !strcmp (operation, "!=")) {
		nanomips_esil_append_value (&op->esil, sources[1]);
		r_strbuf_append (&op->esil, ",");
		nanomips_esil_append_value (&op->esil, sources[0]);
		r_strbuf_append (&op->esil, ",==,$z");
		if (!strcmp (operation, "!=")) {
			r_strbuf_append (&op->esil, ",!");
		}
	} else {
		nanomips_esil_append_comparison_value (&op->esil, sources[1], sign);
		r_strbuf_append (&op->esil, ",");
		nanomips_esil_append_comparison_value (&op->esil, sources[0], sign);
		r_strbuf_appendf (&op->esil, ",%s", operation);
	}
	r_strbuf_append (&op->esil, ",?{,");
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=,}");
	return true;
}

static bool nanomips_esil_branch_signed_zero(RAnalOp *op, const NanomipsDecoded *decoded, const char *operation) {
	const NanomipsDecodedOperand *sources[2];
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (!address || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	r_strbuf_append (&op->esil, "0,32,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",~,%s,?{,", operation);
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=,}");
	return true;
}

static bool nanomips_esil_bit_branch(RAnalOp *op, const NanomipsDecoded *decoded, bool branch_if_zero) {
	const NanomipsDecodedOperand *sources[3];
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (!address || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 2) {
		return false;
	}
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",1,<<,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_append (&op->esil, ",&");
	if (branch_if_zero) {
		r_strbuf_append (&op->esil, ",!");
	}
	r_strbuf_append (&op->esil, ",?{,");
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=,}");
	return true;
}

static bool nanomips_esil_lui(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[2];
	if (dst_index < 0 || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	r_strbuf_append (&op->esil, "12,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",<<,%s,=", dst);
	return true;
}

static bool nanomips_esil_not(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[2];
	if (dst_index < 0 || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",0xffffffff,^,%s,=", dst);
	return true;
}

static bool nanomips_esil_nor(RAnalOp *op, const NanomipsDecoded *decoded) {
	if (!nanomips_esil_binary (op, decoded, "|")) {
		return false;
	}
	const int dst_index = nanomips_esil_destination (decoded);
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (strcmp (dst, "zero")) {
		r_strbuf_appendf (&op->esil, ",0xffffffff,%s,^=", dst);
	}
	return true;
}

static bool nanomips_esil_movep(RAnalOp *op, const NanomipsDecoded *decoded) {
	const char *dst[2] = {NULL};
	const char *src[2] = {NULL};
	if (decoded->count < 3) {
		return false;
	}
	const NanomipsDecodedOperand *first = &decoded->operands[0];
	const NanomipsDecodedOperand *third = &decoded->operands[2];
	if (first->kind == NANOMIPS_OPERAND_REG_LIST
			&& first->reg_type == OP_REG_GP
			&& (first->access & R_PERM_W)) {
		dst[0] = nanomips_gpr_name (first->reg_pair[0]);
		dst[1] = nanomips_gpr_name (first->reg_pair[1]);
		src[0] = nanomips_esil_reg (&decoded->operands[1]);
		src[1] = nanomips_esil_reg (third);
	} else if (third->kind == NANOMIPS_OPERAND_REG_LIST
			&& third->reg_type == OP_REG_GP
			&& (third->access & R_PERM_R)) {
		dst[0] = nanomips_esil_reg (first);
		dst[1] = nanomips_esil_reg (&decoded->operands[1]);
		src[0] = nanomips_gpr_name (third->reg_pair[0]);
		src[1] = nanomips_gpr_name (third->reg_pair[1]);
	}
	if (!dst[0] || !dst[1] || !src[0] || !src[1]) {
		return false;
	}
	if (!strcmp (dst[0], "zero") && !strcmp (dst[1], "zero")) {
		r_strbuf_set (&op->esil, ",");
	} else if (!strcmp (dst[0], "zero")) {
		r_strbuf_appendf (&op->esil, "%s,%s,=", src[1], dst[1]);
	} else if (!strcmp (dst[1], "zero")) {
		r_strbuf_appendf (&op->esil, "%s,%s,=", src[0], dst[0]);
	} else {
		r_strbuf_appendf (&op->esil, "%s,%s,%s,=,%s,=",
			src[1], src[0], dst[0], dst[1]);
	}
	return true;
}

static bool nanomips_esil_lsa(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[4];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 3) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	nanomips_esil_append_value (&op->esil, sources[2]);
	r_strbuf_append (&op->esil, ",");
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",<<,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",+,%s,=", dst);
	return true;
}

static bool nanomips_esil_bitfield(RAnalOp *op, const NanomipsDecoded *decoded, bool insert) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[4];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (dst_index < 0 || source_count < 3) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	const NanomipsDecodedOperand *src = sources[0];
	const NanomipsDecodedOperand *position = sources[1];
	const NanomipsDecodedOperand *width = sources[2];
	if (position->kind != NANOMIPS_OPERAND_IMM
			|| width->kind != NANOMIPS_OPERAND_IMM
			|| position->value < 0 || position->value > 31
			|| width->value < 1 || width->value > 32
			|| position->value + width->value > 32) {
		return false;
	}
	const ut32 mask = width->value == 32
		? UT32_MAX
		: (1U << width->value) - 1;
	if (insert) {
		const ut32 clear_mask = ~(mask << position->value);
		r_strbuf_appendf (&op->esil, "0x%x,%s,&,", clear_mask, dst);
		nanomips_esil_append_value (&op->esil, position);
		r_strbuf_appendf (&op->esil, ",0x%x,", mask);
		nanomips_esil_append_value (&op->esil, src);
		r_strbuf_appendf (&op->esil, ",&,<<,|,%s,=", dst);
	} else {
		nanomips_esil_append_value (&op->esil, position);
		r_strbuf_append (&op->esil, ",");
		nanomips_esil_append_value (&op->esil, src);
		r_strbuf_appendf (&op->esil, ",>>,0x%x,&,%s,=", mask, dst);
	}
	return true;
}

static bool nanomips_esil_aluipc(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[2];
	if (dst_index < 0 || nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1
			|| sources[0]->kind != NANOMIPS_OPERAND_IMM) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (!strcmp (dst, "zero")) {
		r_strbuf_set (&op->esil, ",");
		return true;
	}
	r_strbuf_append (&op->esil, "12,");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_appendf (&op->esil, ",<<,0x%" PFMT64x ",+,%s,=",
		op->addr & ~(ut64)0xfff, dst);
	return true;
}

static bool nanomips_esil_move_balc(RAnalOp *op, const NanomipsDecoded *decoded) {
	const int dst_index = nanomips_esil_destination (decoded);
	const NanomipsDecodedOperand *sources[2];
	const NanomipsDecodedOperand *address = nanomips_esil_address (decoded);
	if (dst_index < 0 || !address
			|| nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources)) < 1) {
		return false;
	}
	const char *dst = nanomips_esil_reg (&decoded->operands[dst_index]);
	if (strcmp (dst, "zero")) {
		nanomips_esil_append_value (&op->esil, sources[0]);
		r_strbuf_appendf (&op->esil, ",%s,=,", dst);
	}
	r_strbuf_appendf (&op->esil, "0x%" PFMT64x ",ra,=", op->addr + op->size);
	r_strbuf_append (&op->esil, ",");
	nanomips_esil_append_value (&op->esil, address);
	r_strbuf_append (&op->esil, ",pc,:=");
	return true;
}

static bool nanomips_esil_trap(RAnalOp *op, const NanomipsDecoded *decoded) {
	st64 code = 0;
	int i;
	for (i = 0; i < decoded->count; i++) {
		if (decoded->operands[i].kind == NANOMIPS_OPERAND_IMM) {
			code = decoded->operands[i].value;
			break;
		}
	}
	r_strbuf_appendf (&op->esil, "%" PFMT64d ",%" PFMT64d ",TRAP", code, code);
	return true;
}

static bool nanomips_esil_conditional_trap(RAnalOp *op, const NanomipsDecoded *decoded, bool equal) {
	const NanomipsDecodedOperand *sources[3];
	const int source_count = nanomips_esil_sources (decoded, sources, R_ARRAY_SIZE (sources));
	if (source_count < 2) {
		return false;
	}
	st64 code = 0;
	int i;
	for (i = 2; i < source_count; i++) {
		if (sources[i]->kind == NANOMIPS_OPERAND_IMM) {
			code = sources[i]->value;
			break;
		}
	}
	nanomips_esil_append_value (&op->esil, sources[1]);
	r_strbuf_append (&op->esil, ",");
	nanomips_esil_append_value (&op->esil, sources[0]);
	r_strbuf_append (&op->esil, ",==,$z");
	if (!equal) {
		r_strbuf_append (&op->esil, ",!");
	}
	r_strbuf_appendf (&op->esil, ",?{,%" PFMT64d ",%" PFMT64d ",TRAP,}", code, code);
	return true;
}

static bool nanomips_save_restore_info(const NanomipsDecoded *decoded, st64 *frame, ut32 *reg_mask) {
	bool found_frame = false;
	int i;
	*reg_mask = 0;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		if (!found_frame && operand->kind == NANOMIPS_OPERAND_IMM) {
			*frame = operand->value;
			found_frame = true;
		} else if (operand->kind == NANOMIPS_OPERAND_REG_LIST
				&& operand->reg_type == OP_REG_GP) {
			*reg_mask |= operand->reg_mask;
		}
	}
	return found_frame;
}

static bool nanomips_esil_save_restore(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	static const unsigned int reg_order[] = {
		30, 31, 16, 17, 18, 19, 20, 21, 22, 23, 28
	};
	st64 frame = 0;
	ut32 reg_mask;
	if (!nanomips_save_restore_info (decoded, &frame, &reg_mask)) {
		return false;
	}
	const bool save = name_is (opcode, "save");
	st64 offset = frame - 4;
	size_t i;
	if (save) {
		r_strbuf_appendf (&op->esil, "%" PFMT64d ",sp,-=", frame);
	}
	for (i = 0; i < R_ARRAY_SIZE (reg_order); i++) {
		const unsigned int regno = reg_order[i];
		if (!(reg_mask & (1U << regno))) {
			continue;
		}
		const char *reg = nanomips_gpr_name (regno);
		if (save) {
			r_strbuf_appendf (&op->esil, ",%s,%" PFMT64d ",sp,+,=[4]", reg, offset);
		} else {
			r_strbuf_appendf (&op->esil, "%s%" PFMT64d ",sp,+,[4],%s,=",
				r_strbuf_length (&op->esil)? ",": "", offset, reg);
		}
		offset -= 4;
	}
	if (save && (reg_mask & (1U << 30))) {
		r_strbuf_append (&op->esil, ",sp,fp,=");
	} else if (!save) {
		r_strbuf_appendf (&op->esil, "%s%" PFMT64d ",sp,+=",
			r_strbuf_length (&op->esil)? ",": "", frame);
		if (name_is (opcode, "restore.jrc")) {
			r_strbuf_append (&op->esil, ",ra,pc,:=");
		}
	}
	if (save) {
		r_strbuf_append (&op->esil, ",0,llbit,=");
	}
	return true;
}

static void nanomips_fill_esil(RAnalOp *op, const struct nanomips_opcode *opcode, const NanomipsDecoded *decoded) {
	r_strbuf_set (&op->esil, "");
	if (name_is (opcode, "nop")) {
		r_strbuf_set (&op->esil, ",");
	} else if (has_prefix (opcode, "sync")
			|| has_prefix (opcode, "cache")
			|| has_prefix (opcode, "pref")
			|| name_is (opcode, "ehb")
			|| name_is (opcode, "pause")
			|| name_is (opcode, "wait")) {
		r_strbuf_set (&op->esil, ",");
	} else if (name_is (opcode, "mfc0") || name_is (opcode, "mtc0")) {
		nanomips_esil_cp0_transfer (op, opcode, decoded);
	} else if (name_is (opcode, "di") || name_is (opcode, "ei")) {
		nanomips_esil_interrupt_control (op, opcode, decoded);
	} else if (name_is (opcode, "dvp") || name_is (opcode, "evp")) {
		nanomips_esil_vp_control (op, opcode, decoded);
	} else if (has_prefix (opcode, "crc32")) {
		nanomips_esil_crc32 (op, opcode, decoded);
	} else if (name_is (opcode, "rdpgpr") || name_is (opcode, "wrpgpr")) {
		nanomips_esil_shadow_register (op, opcode, decoded);
	} else if (name_is (opcode, "rdhwr")) {
		nanomips_esil_hardware_register (op, decoded);
	} else if (name_is (opcode, "eret") || name_is (opcode, "eretnc")
			|| name_is (opcode, "deret")) {
		nanomips_esil_exception_return (op, opcode);
	} else if (name_is (opcode, "save") || name_is (opcode, "restore")
			|| name_is (opcode, "restore.jrc")) {
		nanomips_esil_save_restore (op, opcode, decoded);
	} else if (name_is (opcode, "lwm") || name_is (opcode, "swm")
			|| name_is (opcode, "ualwm") || name_is (opcode, "uaswm")) {
		nanomips_esil_multiple_memory (op, opcode, decoded);
	} else if (name_is (opcode, "ll") || name_is (opcode, "lle")
			|| name_is (opcode, "sc") || name_is (opcode, "sce")) {
		nanomips_esil_atomic_memory (op, opcode, decoded);
	} else if (name_is (opcode, "llwp") || name_is (opcode, "llwpe")
			|| name_is (opcode, "scwp") || name_is (opcode, "scwpe")) {
		nanomips_esil_atomic_pair (op, opcode, decoded);
	} else if ((op->type == R_ANAL_OP_TYPE_LOAD || op->type == R_ANAL_OP_TYPE_STORE)
			&& nanomips_esil_scalar_memory (opcode)) {
		nanomips_esil_memory (op, opcode, decoded);
	} else if (name_is (opcode, "bc")) {
		nanomips_esil_direct_jump (op, decoded);
	} else if (name_is (opcode, "move.balc")) {
		nanomips_esil_move_balc (op, decoded);
	} else if (name_is (opcode, "balc")) {
		nanomips_esil_call (op, decoded);
	} else if (is_indirect_jump (opcode)) {
		nanomips_esil_indirect_jump (op, decoded);
	} else if (is_indirect_call (opcode)) {
		nanomips_esil_indirect_call (op, opcode, decoded);
	} else if (name_is (opcode, "beqzc")) {
		nanomips_esil_branch_zero (op, decoded, true);
	} else if (name_is (opcode, "bnezc")) {
		nanomips_esil_branch_zero (op, decoded, false);
	} else if (name_is (opcode, "beqc") || name_is (opcode, "beqic")) {
		nanomips_esil_branch_compare (op, decoded, "==", false);
	} else if (name_is (opcode, "bnec") || name_is (opcode, "bneic")) {
		nanomips_esil_branch_compare (op, decoded, "!=", false);
	} else if (name_is (opcode, "bltc") || name_is (opcode, "bltic")) {
		nanomips_esil_branch_compare (op, decoded, "<", true);
	} else if (name_is (opcode, "bgec") || name_is (opcode, "bgeic")) {
		nanomips_esil_branch_compare (op, decoded, ">=", true);
	} else if (name_is (opcode, "bltuc") || name_is (opcode, "bltiuc")) {
		nanomips_esil_branch_compare (op, decoded, "<", false);
	} else if (name_is (opcode, "bgeuc") || name_is (opcode, "bgeiuc")) {
		nanomips_esil_branch_compare (op, decoded, ">=", false);
	} else if (name_is (opcode, "bltzc")) {
		nanomips_esil_branch_signed_zero (op, decoded, "<");
	} else if (name_is (opcode, "bgezc")) {
		nanomips_esil_branch_signed_zero (op, decoded, ">=");
	} else if (name_is (opcode, "bgtzc")) {
		nanomips_esil_branch_signed_zero (op, decoded, ">");
	} else if (name_is (opcode, "blezc")) {
		nanomips_esil_branch_signed_zero (op, decoded, "<=");
	} else if (name_is (opcode, "bbeqzc")) {
		nanomips_esil_bit_branch (op, decoded, true);
	} else if (name_is (opcode, "bbnezc")) {
		nanomips_esil_bit_branch (op, decoded, false);
	} else if (name_is (opcode, "move") || name_is (opcode, "li")
			|| name_is (opcode, "lapc") || name_is (opcode, "lapc.b")
			|| name_is (opcode, "lapc.h") || name_is (opcode, "addiupc")) {
		nanomips_esil_assign (op, decoded);
	} else if (name_is (opcode, "movep")) {
		nanomips_esil_movep (op, decoded);
	} else if (name_is (opcode, "lui")) {
		nanomips_esil_lui (op, decoded);
	} else if (name_is (opcode, "aluipc")) {
		nanomips_esil_aluipc (op, decoded);
	} else if (name_is (opcode, "neg") || name_is (opcode, "negu")) {
		nanomips_esil_negate (op, decoded);
	} else if (name_is (opcode, "seb")) {
		nanomips_esil_sign_extend (op, decoded, 8);
	} else if (name_is (opcode, "seh")) {
		nanomips_esil_sign_extend (op, decoded, 16);
	} else if (name_is (opcode, "clz")) {
		nanomips_esil_count_leading (op, decoded, false);
	} else if (name_is (opcode, "clo")) {
		nanomips_esil_count_leading (op, decoded, true);
	} else if (name_is (opcode, "movn")) {
		nanomips_esil_conditional_move (op, decoded, false);
	} else if (name_is (opcode, "movz")) {
		nanomips_esil_conditional_move (op, decoded, true);
	} else if (name_is (opcode, "add") || name_is (opcode, "addi")
			|| name_is (opcode, "addiu") || name_is (opcode, "addu")) {
		nanomips_esil_binary (op, decoded, "+");
	} else if (name_is (opcode, "sub") || name_is (opcode, "subu")) {
		nanomips_esil_binary (op, decoded, "-");
	} else if (name_is (opcode, "mul") || name_is (opcode, "mulu")) {
		nanomips_esil_binary (op, decoded, "*");
	} else if (name_is (opcode, "muh")) {
		nanomips_esil_multiply_high (op, decoded, true);
	} else if (name_is (opcode, "muhu")) {
		nanomips_esil_multiply_high (op, decoded, false);
	} else if (name_is (opcode, "div")) {
		nanomips_esil_division (op, decoded, true, false);
	} else if (name_is (opcode, "divu")) {
		nanomips_esil_division (op, decoded, false, false);
	} else if (name_is (opcode, "mod")) {
		nanomips_esil_division (op, decoded, true, true);
	} else if (name_is (opcode, "modu")) {
		nanomips_esil_division (op, decoded, false, true);
	} else if (name_is (opcode, "and") || name_is (opcode, "andi")) {
		nanomips_esil_binary (op, decoded, "&");
	} else if (name_is (opcode, "or") || name_is (opcode, "ori")) {
		nanomips_esil_binary (op, decoded, "|");
	} else if (name_is (opcode, "xor") || name_is (opcode, "xori")) {
		nanomips_esil_binary (op, decoded, "^");
	} else if (name_is (opcode, "nor")) {
		nanomips_esil_nor (op, decoded);
	} else if (name_is (opcode, "not")) {
		nanomips_esil_not (op, decoded);
	} else if (name_is (opcode, "sll") || name_is (opcode, "sllv")) {
		nanomips_esil_shift (op, decoded, "<<");
	} else if (name_is (opcode, "srl") || name_is (opcode, "srlv")) {
		nanomips_esil_shift (op, decoded, ">>");
	} else if (name_is (opcode, "sra") || name_is (opcode, "srav")) {
		nanomips_esil_shift (op, decoded, "ASR");
	} else if (name_is (opcode, "ror") || name_is (opcode, "rorv")
			|| name_is (opcode, "rotr") || name_is (opcode, "rotrv")) {
		nanomips_esil_shift (op, decoded, "ROR");
	} else if (name_is (opcode, "rotx")
			|| name_is (opcode, "bitrev")
			|| name_is (opcode, "bitrevb")
			|| name_is (opcode, "bitrevh")
			|| name_is (opcode, "bitrevw")
			|| name_is (opcode, "bitswap")
			|| name_is (opcode, "byterevh")
			|| name_is (opcode, "byterevw")
			|| name_is (opcode, "wsbh")) {
		nanomips_esil_rotx (op, opcode, decoded);
	} else if (name_is (opcode, "extw")) {
		nanomips_esil_extw (op, decoded);
	} else if (name_is (opcode, "lsa")) {
		nanomips_esil_lsa (op, decoded);
	} else if (name_is (opcode, "ext")) {
		nanomips_esil_bitfield (op, decoded, false);
	} else if (name_is (opcode, "ins")) {
		nanomips_esil_bitfield (op, decoded, true);
	} else if (name_is (opcode, "seqi")) {
		nanomips_esil_equality (op, decoded, "==");
	} else if (name_is (opcode, "slti") || name_is (opcode, "slt")) {
		nanomips_esil_comparison (op, decoded, "<", true);
	} else if (name_is (opcode, "sltiu") || name_is (opcode, "sltu")) {
		nanomips_esil_comparison (op, decoded, "<", false);
	} else if (name_is (opcode, "teq")) {
		nanomips_esil_conditional_trap (op, decoded, true);
	} else if (name_is (opcode, "tne")) {
		nanomips_esil_conditional_trap (op, decoded, false);
	} else if (name_is (opcode, "break") || name_is (opcode, "sdbbp")
			|| name_is (opcode, "sigrie") || name_is (opcode, "syscall")) {
		nanomips_esil_trap (op, decoded);
	}
}

static void nanomips_fill_opex(RAnalOp *op, const NanomipsDecoded *decoded) {
	PJ *pj = pj_new ();
	if (!pj) {
		return;
	}
	pj_o (pj);
	pj_ka (pj, "operands");
	int i;
	for (i = 0; i < decoded->count; i++) {
		const NanomipsDecodedOperand *operand = &decoded->operands[i];
		pj_o (pj);
		if (operand->access) {
			int rw = 0;
			if (operand->access & R_PERM_R) {
				rw |= 1;
			}
			if (operand->access & R_PERM_W) {
				rw |= 2;
			}
			pj_ki (pj, "rw", rw);
		}
		switch (operand->kind) {
		case NANOMIPS_OPERAND_REG:
			pj_ks (pj, "type", "reg");
			if (operand->reg_type == OP_REG_GP) {
				pj_ks (pj, "value", nanomips_gpr_name (operand->value));
			} else {
				pj_ki (pj, "value", operand->value);
			}
			break;
		case NANOMIPS_OPERAND_IMM:
			pj_ks (pj, "type", "imm");
			pj_kN (pj, "value", operand->value);
			break;
		case NANOMIPS_OPERAND_ADDRESS:
			pj_ks (pj, "type", "address");
			pj_kn (pj, "value", operand->value);
			break;
		case NANOMIPS_OPERAND_REG_LIST: {
			pj_ks (pj, "type", "reglist");
			pj_ka (pj, "value");
			unsigned int regno;
			for (regno = 0; regno < 32; regno++) {
				if (operand->reg_mask & (1U << regno)) {
					const char *name = operand->reg_type == OP_REG_GP
						? nanomips_gpr_name (regno)
						: NULL;
					if (name) {
						pj_s (pj, name);
					} else {
						pj_i (pj, regno);
					}
				}
			}
			pj_end (pj);
			break;
		}
		default:
			pj_ks (pj, "type", "invalid");
			break;
		}
		pj_end (pj);
	}
	pj_end (pj);
	pj_end (pj);
	r_strbuf_set (&op->opex, pj_string (pj));
	pj_free (pj);
}

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	R_RETURN_VAL_IF_FAIL (as && as->config && op, false);
	if (op->size < 2) {
		return false;
	}

	ut8 bytes[6] = {0};
	const int available = R_MIN ((int)sizeof (bytes), op->size);
	memcpy (bytes, op->bytes, available);

	RStrBuf *sb = r_strbuf_new (NULL);

	struct disassemble_info disasm_obj = {0};
	disasm_obj.buffer = bytes;
	disasm_obj.buffer_vma = op->addr;
	disasm_obj.buffer_length = available;
	disasm_obj.read_memory_func = nanomips_buffer_read_memory;
	disasm_obj.symbol_at_address_func = symbol_at_address;
	disasm_obj.memory_error_func = memory_error_func;
	disasm_obj.print_address_func = nanomips_print_address_func;
	disasm_obj.endian = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config)
		? BFD_ENDIAN_BIG
		: BFD_ENDIAN_LITTLE;
	disasm_obj.fprintf_func = generic_fprintf_func;
	disasm_obj.stream = sb;
	disasm_obj.mach = bfd_mach_nanomipsisa32r6;

	op->size = print_insn_nanomips (op->addr, &disasm_obj);
	disasm_obj.target = (ut32)disasm_obj.target;
	const struct nanomips_opcode *opcode = disasm_obj.private_data;
	const char *mnemonic = r_strbuf_get (sb);
	classify (op, &disasm_obj, opcode, mnemonic);
	if (opcode && op->size > 0) {
		NanomipsDecoded decoded = {0};
		const bfd_uint64_t insn = nanomips_read_insn (bytes, op->size,
			R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config));
		nanomips_decode_operands (opcode, insn, op->addr, op->size, &decoded);
		nanomips_set_stack_metadata (op, opcode, &decoded);
		nanomips_set_memory_metadata (as, op, opcode, &decoded);
		nanomips_set_reference_metadata (op, opcode, &decoded);
		if (mask & R_ARCH_OP_MASK_ESIL) {
			nanomips_fill_esil (op, opcode, &decoded);
		}
		if (mask & R_ARCH_OP_MASK_VAL) {
			nanomips_fill_values (op, opcode, &decoded);
		}
		if (mask & R_ARCH_OP_MASK_OPEX) {
			nanomips_fill_opex (op, &decoded);
		}
	}
	if (mask & R_ARCH_OP_MASK_DISASM) {
		op->mnemonic = r_strbuf_drain (sb);
		sb = NULL;
		r_str_replace_ch (op->mnemonic, '\t', ' ', true);
	}
	r_strbuf_free (sb);
	return op->size > 0;
}

static int info(RArchSession *as, ut32 query) {
	switch (query) {
	case R_ARCH_INFO_CODE_ALIGN:
	case R_ARCH_INFO_DATA_ALIGN:
	case R_ARCH_INFO_MINOP_SIZE:
		return 2;
	case R_ARCH_INFO_MAXOP_SIZE:
		return 6;
	}
	return 0;
}

static char *regs(RArchSession *as) {
	const char *profile =
		"=PC	pc\n"
		"=SP	sp\n"
		"=BP	fp\n"
		"=RA	ra\n"
		"=A0	a0\n"
		"=A1	a1\n"
		"=A2	a2\n"
		"=A3	a3\n"
		"=A4	a4\n"
		"=A5	a5\n"
		"=A6	a6\n"
		"=A7	a7\n"
		"=R0	a0\n"
		"=R1	a1\n"
		"gpr	zero	.32	0	0\n"
		"gpr	at	.32	4	0\n"
		"gpr	t4	.32	8	0\n"
		"gpr	t5	.32	12	0\n"
		"gpr	a0	.32	16	0\n"
		"gpr	a1	.32	20	0\n"
		"gpr	a2	.32	24	0\n"
		"gpr	a3	.32	28	0\n"
		"gpr	a4	.32	32	0\n"
		"gpr	a5	.32	36	0\n"
		"gpr	a6	.32	40	0\n"
		"gpr	a7	.32	44	0\n"
		"gpr	t0	.32	48	0\n"
		"gpr	t1	.32	52	0\n"
		"gpr	t2	.32	56	0\n"
		"gpr	t3	.32	60	0\n"
		"gpr	s0	.32	64	0\n"
		"gpr	s1	.32	68	0\n"
		"gpr	s2	.32	72	0\n"
		"gpr	s3	.32	76	0\n"
		"gpr	s4	.32	80	0\n"
		"gpr	s5	.32	84	0\n"
		"gpr	s6	.32	88	0\n"
		"gpr	s7	.32	92	0\n"
		"gpr	t8	.32	96	0\n"
		"gpr	t9	.32	100	0\n"
		"gpr	k0	.32	104	0\n"
		"gpr	k1	.32	108	0\n"
		"gpr	gp	.32	112	0\n"
		"gpr	sp	.32	116	0\n"
		"gpr	fp	.32	120	0\n"
		"gpr	ra	.32	124	0\n"
		"gpr	pc	.32	128	0\n"
		"gpr	hi	.32	132	0\n"
		"gpr	lo	.32	136	0\n"
		"gpr	lladdr	.32	140	0\n"
		"gpr	llbit	.32	144	0\n"
		"gpr	llsize	.32	148	0\n";
	RStrBuf *result = r_strbuf_new (profile);
	if (!result) {
		return NULL;
	}
	unsigned int regno;
	unsigned int sel;
	for (regno = 0; regno < 32; regno++) {
		for (sel = 0; sel < 32; sel++) {
			const unsigned int offset = NANOMIPS_CP0_PROFILE_OFFSET + 4 * (regno * 32 + sel);
			r_strbuf_appendf (result, "gpr\tcp0_%u_%u\t.32\t%u\t0\n",
				regno, sel, offset);
		}
	}
	for (regno = 0; regno < 32; regno++) {
		const unsigned int offset = NANOMIPS_PGPR_PROFILE_OFFSET + 4 * regno;
		r_strbuf_appendf (result, "gpr\tpgpr_%u\t.32\t%u\t0\n", regno, offset);
	}
	for (regno = 0; regno < 32; regno++) {
		for (sel = 0; sel < 32; sel++) {
			const unsigned int offset = NANOMIPS_HWR_PROFILE_OFFSET + 4 * (regno * 32 + sel);
			r_strbuf_appendf (result, "gpr\thwr_%u_%u\t.32\t%u\t0\n",
				regno, sel, offset);
		}
	}
	return r_strbuf_drain (result);
}

const RArchPlugin r_arch_plugin_nanomips = {
	.meta = {
		.name = "nanomips",
		.author = "MIPS Tech LLC, radare2 contributors",
		.desc = "nanoMIPS disassembler (GNU binutils)",
		.license = "GPL-3.0-only",
	},
	.arch = "nanomips",
	.cpus = "nanomips32r6,i7200",
	.bits = R_SYS_BITS_PACK1 (32),
	.endian = R_SYS_ENDIAN_LITTLE | R_SYS_ENDIAN_BIG,
	.info = info,
	.decode = decode,
	.regs = regs,
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_nanomips,
	.version = R2_VERSION
};
#endif
