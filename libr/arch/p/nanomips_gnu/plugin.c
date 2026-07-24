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
				result->reg_mask = (1U << pair->reg1_map[uval]) | (1U << pair->reg2_map[uval]);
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

static void classify_nonbranch(RAnalOp *op, const struct nanomips_opcode *opcode) {
	if (name_is (opcode, "nop")) {
		op->type = R_ANAL_OP_TYPE_NOP;
	} else if (name_is (opcode, "save")) {
		op->type = R_ANAL_OP_TYPE_PUSH;
	} else if (name_is (opcode, "restore")) {
		op->type = R_ANAL_OP_TYPE_POP;
	} else if (name_is (opcode, "syscall")) {
		op->type = R_ANAL_OP_TYPE_SWI;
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
			|| name_is (opcode, "lui")) {
		op->type = R_ANAL_OP_TYPE_MOV;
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
			|| name_is (opcode, "maddu")) {
		op->type = R_ANAL_OP_TYPE_ADD;
	} else if (has_prefix (opcode, "sub")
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
	} else if (has_prefix (opcode, "and")) {
		op->type = R_ANAL_OP_TYPE_AND;
	} else if (has_prefix (opcode, "xor")) {
		op->type = R_ANAL_OP_TYPE_XOR;
	} else if (has_prefix (opcode, "nor")) {
		op->type = R_ANAL_OP_TYPE_NOR;
	} else if (name_is (opcode, "not")) {
		op->type = R_ANAL_OP_TYPE_NOT;
	} else if (has_prefix (opcode, "or")) {
		op->type = R_ANAL_OP_TYPE_OR;
	} else if (has_prefix (opcode, "sll")
			|| has_prefix (opcode, "shll")) {
		op->type = R_ANAL_OP_TYPE_SHL;
	} else if (has_prefix (opcode, "sra")
			|| has_prefix (opcode, "shra")) {
		op->type = R_ANAL_OP_TYPE_SAR;
	} else if (has_prefix (opcode, "srl")
			|| has_prefix (opcode, "shrl")) {
		op->type = R_ANAL_OP_TYPE_SHR;
	} else if (has_prefix (opcode, "rol")
			|| has_prefix (opcode, "rotl")) {
		op->type = R_ANAL_OP_TYPE_ROL;
	} else if (has_prefix (opcode, "ror")
			|| has_prefix (opcode, "rotr")) {
		op->type = R_ANAL_OP_TYPE_ROR;
	}
}

static void classify(RAnalOp *op, const struct disassemble_info *info, const struct nanomips_opcode *opcode, const char *mnemonic) {
	op->delay = 0;
	if (!opcode || info->insn_type == dis_noninsn) {
		op->type = R_ANAL_OP_TYPE_ILL;
		return;
	}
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
		"gpr	lo	.32	136	0\n";
	return strdup (profile);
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
