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

static bool decode(RArchSession *as, RAnalOp *op, RArchDecodeMask mask) {
	R_RETURN_VAL_IF_FAIL (as && as->config && op, false);
	if (op->size < 2) {
		return false;
	}

	ut8 bytes[6] = {0};
	const int available = R_MIN ((int)sizeof (bytes), op->size);
	memcpy (bytes, op->bytes, available);

	RStrBuf *sb = NULL;
	if (mask & R_ARCH_OP_MASK_DISASM) {
		sb = r_strbuf_new (NULL);
	}

	struct disassemble_info disasm_obj = {0};
	disasm_obj.buffer = bytes;
	disasm_obj.buffer_vma = op->addr;
	disasm_obj.buffer_length = available;
	disasm_obj.read_memory_func = nanomips_buffer_read_memory;
	disasm_obj.symbol_at_address_func = symbol_at_address;
	disasm_obj.memory_error_func = memory_error_func;
	disasm_obj.print_address_func = generic_print_address_func;
	disasm_obj.endian = R_ARCH_CONFIG_IS_BIG_ENDIAN (as->config)
		? BFD_ENDIAN_BIG
		: BFD_ENDIAN_LITTLE;
	disasm_obj.fprintf_func = generic_fprintf_func;
	disasm_obj.stream = sb;
	disasm_obj.mach = bfd_mach_nanomipsisa32r6;

	op->size = print_insn_nanomips (op->addr, &disasm_obj);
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
};

#ifndef R2_PLUGIN_INCORE
R_API RLibStruct radare_plugin = {
	.type = R_LIB_TYPE_ARCH,
	.data = &r_arch_plugin_nanomips,
	.version = R2_VERSION
};
#endif
