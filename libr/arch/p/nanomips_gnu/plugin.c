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
