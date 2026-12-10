/*
  SPDX-License-Identifier: GPL-2.0-only

  Copyright (C) 2019 Facebook

  Derived from ctf_encoder.c, which is:

  Copyright (C) Arnaldo Carvalho de Melo <acme@redhat.com>
  Copyright (C) Red Hat Inc
 */

#include <linux/btf.h>
#include "dwarves.h"
#include "elf_symtab.h"
#include "btf_encoder.h"
#include "gobuffer.h"

#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <ctype.h> /* for isalpha() and isalnum() */
#include <stdlib.h> /* for qsort() and bsearch() */
#include <inttypes.h>
#include <limits.h>

#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>

#include <unistd.h>

#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <search.h> /* for tsearch(), tfind() and tdestroy() */
#include <pthread.h>

#define BTF_BASE_ELF_SEC	".BTF.base"
#define BTF_IDS_SECTION		".BTF_ids"
#define BTF_ID_FUNC_PFX		"__BTF_ID__func__"
#define BTF_ID_SET8_PFX		"__BTF_ID__set8__"
#define BTF_SET8_KFUNCS		(1 << 0)
#define BTF_KFUNC_TYPE_TAG	"bpf_kfunc"
#define BTF_FASTCALL_TAG       "bpf_fastcall"
#define BPF_ARENA_ATTR         "address_space(1)"

#define BTF_LOC_PARAM_SIGNED	0x1
#define BTF_LOC_PARAM_CONST	0x2
#define BTF_LOC_PARAM_ADDR	0x4
#define BTF_LOC_PARAM_REG	0x8
#define BTF_LOC_PARAM_DEREF	0x10
#define BTF_LOC_PARAM_OFFSET	0x20

/* kfunc flags, see include/linux/btf.h in the kernel source */
#define KF_FASTCALL   (1 << 12)
#define KF_ARENA_RET  (1 << 13)
#define KF_ARENA_ARG1 (1 << 14)
#define KF_ARENA_ARG2 (1 << 15)

struct btf_id_and_flag {
	uint32_t id;
	uint32_t flags;
};

/*
 * This corresponds to the same macro defined in
 * include/linux/kallsyms.h
 */
#define KSYM_NAME_LEN 128

/* Adapted from include/linux/btf_ids.h */
struct btf_id_set8 {
        uint32_t cnt;
        uint32_t flags;
	struct btf_id_and_flag pairs[];
};

struct btf_encoder_func_parm {
	int name_off;
	uint32_t type_id;
};

struct btf_encoder_func_annot {
	int value;
	int16_t component_idx;
};

struct loc_param {
	uint32_t flags;
	uint32_t values[2];
	/* Section the address value is relative to, 0 for the image base. */
	uint32_t section_idx;
	uint8_t nvalues;
	uint8_t size;
};

struct loc {
	char *name;
	struct loc_param *params;
	uint16_t nparams;
	int func_id;
	int loc_proto_id;
	uint32_t section_idx;
	uint32_t section_offset;
};

struct elf_function_sym {
	const char *name;
	uint64_t addr;
};

/* state used to do later encoding of saved functions */
struct btf_encoder_func_state {
	struct elf_function *elf;
	struct elf_function_sym *sym;
	struct loc *loc;
	uint64_t addr;
	uint32_t type_id_off;
	uint16_t nr_parms;
	uint16_t nr_annots;
	uint8_t optimized_parms:1;
	uint8_t unexpected_reg:1;
	uint8_t inconsistent_proto:1;
	uint8_t uncertain_parm_loc:1;
	uint8_t reordered_parm:1;
	uint8_t signature_changed:1;
	uint8_t optimized_symbol:1;
	uint8_t ambiguous_addr:1;
	int ret_type_id;
	struct btf_encoder_func_parm *parms;
	struct btf_encoder_func_annot *annots;
};

struct btf_encoder_func_states {
	struct btf_encoder_func_state *array;
	int cnt;
	int cap;
};

struct elf_function {
	char		*name;
	struct elf_function_sym *syms;
	uint16_t	sym_cnt;
	uint16_t 	ambiguous_addr:1;
	uint16_t	kfunc:1;
	uint32_t	kfunc_flags;
};

struct elf_secinfo {
	uint64_t    addr;
	const char *name;
	uint64_t    sz;
	uint64_t    flags;
	uint32_t    type;
	bool        include;
	struct gobuffer secinfo;
};

struct elf_functions {
	struct list_head node; /* for elf_functions_list */
	Elf *elf; /* source ELF */
	struct elf_symtab *symtab;
	struct elf_function *entries;
	int cnt;
};

/*
 * cu: cu being processed.
 */
struct btf_encoder {
	struct list_head  node;
	struct btf        *btf;
	struct cu         *cu;
	const char	  *source_filename;
	const char	  *filename;
	struct elf_symtab *symtab;
	uint32_t	  type_id_off;
	bool		  has_index_type,
			  need_index_type,
			  raw_output,
			  verbose,
			  force,
			  gen_floats,
			  skip_encoding_decl_tag,
			  tag_kfuncs,
			  gen_distilled_base,
			  encode_attributes,
			  true_signature;
	uint32_t	  array_index_id;
	uint32_t	  *type_id_null_adj;
	/*
	 * Maps DWARF core_id → actual BTF type id.  Populated by
	 * btf_encoder__precompute_btf_ids() before encoding begins.
	 *
	 * Entry value 0 means "skipped" (e.g. DW_TAG_unspecified_type);
	 * this is safe as a sentinel because BTF type id 0 is void and
	 * the first real type id is always >= 1.
	 *
	 * tag__nr_btf_ids() is the single source of truth for how many
	 * BTF ids each DWARF tag consumes; both precompute and encode
	 * use it so the mapping stays consistent.
	 */
	uint32_t	  *btf_id_map;
	uint32_t	  btf_id_map_sz;
	/*
	 * Final extra/skipped counts from btf_encoder__precompute_btf_ids(),
	 * used to compute the fallback array_index_id when "int" is absent.
	 */
	uint32_t	  btf_id_extra;
	uint32_t	  btf_id_skipped;
	struct elf_secinfo *secinfo;
	size_t             seccnt;
	uint64_t           addr_base;
	bool               is_rel;
	int                encode_vars;
	struct btf_encoder_func_states func_states;
	struct btf_encoder_func_states loc_states;
	/* This is a list of elf_functions tables, one per ELF.
	 * Multiple ELF modules can be processed in one pahole run,
	 * so we have to store elf_functions tables per ELF.
	 */
	struct list_head elf_functions_list;
};

static int btf_encoder__add_locsec(struct btf_encoder *encoder);
static bool btf_encoder__addr_to_section(struct btf_encoder *encoder,
					 Dwarf_Addr addr, uint64_t flags,
					 uint32_t *section_idx,
					 uint32_t *section_offset);

/* Half open interval representing range of addresses containing kfuncs */
struct btf_kfunc_set_range {
	uint64_t start;
	uint64_t end;
};

static inline void elf_function__clear(struct elf_function *func)
{
	free(func->name);
	if (func->sym_cnt)
		free(func->syms);
	memset(func, 0, sizeof(*func));
}

static inline void elf_functions__delete(struct elf_functions *funcs)
{
	for (int i = 0; i < funcs->cnt; i++)
		elf_function__clear(&funcs->entries[i]);
	free(funcs->entries);
	elf_symtab__delete(funcs->symtab);
	free(funcs);
}

static int elf_functions__collect(struct elf_functions *functions);

struct elf_functions *elf_functions__new(Elf *elf)
{
	struct elf_functions *funcs;
	int err;

	funcs = calloc(1, sizeof(*funcs));
	if (!funcs) {
		err = -ENOMEM;
		goto out_delete;
	}

	funcs->symtab = elf_symtab__new(NULL, elf);
	if (!funcs->symtab) {
		err = -1;
		goto out_delete;
	}

	funcs->elf = elf;
	err = elf_functions__collect(funcs);
	if (err < 0)
		goto out_delete;

	return funcs;

out_delete:
	elf_functions__delete(funcs);
	return NULL;
}

static inline void elf_functions_list__clear(struct list_head *elf_functions_list)
{
	struct elf_functions *funcs;
	struct list_head *pos, *tmp;

	list_for_each_safe(pos, tmp, elf_functions_list) {
		funcs = list_entry(pos, struct elf_functions, node);
		list_del(&funcs->node);
		elf_functions__delete(funcs);
	}
}

static struct elf_functions *elf_functions__find(const Elf *elf, const struct list_head *elf_functions_list)
{
	struct elf_functions *funcs;
	struct list_head *pos;

	list_for_each(pos, elf_functions_list) {
		funcs = list_entry(pos, struct elf_functions, node);
		if (funcs->elf == elf)
			return funcs;
	}
	return NULL;
}

#define PERCPU_SECTION ".data..percpu"

/*
 * This depends on the GNU extension to eliminate the stray comma in the zero
 * arguments case.
 *
 * The difference between elf_errmsg(-1) and elf_errmsg(elf_errno()) is that the
 * latter clears the current error.
 */
#define elf_error(fmt, ...) \
        fprintf(stderr, "%s: " fmt ": %s.\n", __func__, ##__VA_ARGS__, elf_errmsg(-1))

/*
 * This depends on the GNU extension to eliminate the stray comma in the zero
 * arguments case.
 *
 * The difference between elf_errmsg(-1) and elf_errmsg(elf_errno()) is that the
 * latter clears the current error.
 */
#define elf_error(fmt, ...) \
	fprintf(stderr, "%s: " fmt ": %s.\n", __func__, ##__VA_ARGS__, elf_errmsg(-1))

static int btf_var_secinfo_cmp(const void *a, const void *b)
{
	const struct btf_var_secinfo *av = a;
	const struct btf_var_secinfo *bv = b;

	return av->offset - bv->offset;
}

#define BITS_PER_BYTE 8
#define BITS_PER_BYTE_MASK (BITS_PER_BYTE - 1)
#define BITS_PER_BYTE_MASKED(bits) ((bits) & BITS_PER_BYTE_MASK)
#define BITS_ROUNDDOWN_BYTES(bits) ((bits) >> 3)
#define BITS_ROUNDUP_BYTES(bits) (BITS_ROUNDDOWN_BYTES(bits) + !!BITS_PER_BYTE_MASKED(bits))

static const char * const btf_kind_str[] = {
	[BTF_KIND_UNKN]		= "UNKNOWN",
	[BTF_KIND_INT]		= "INT",
	[BTF_KIND_PTR]		= "PTR",
	[BTF_KIND_ARRAY]	= "ARRAY",
	[BTF_KIND_STRUCT]	= "STRUCT",
	[BTF_KIND_UNION]	= "UNION",
	[BTF_KIND_ENUM]		= "ENUM",
	[BTF_KIND_FWD]		= "FWD",
	[BTF_KIND_TYPEDEF]	= "TYPEDEF",
	[BTF_KIND_VOLATILE]	= "VOLATILE",
	[BTF_KIND_CONST]	= "CONST",
	[BTF_KIND_RESTRICT]	= "RESTRICT",
	[BTF_KIND_FUNC]		= "FUNC",
	[BTF_KIND_FUNC_PROTO]	= "FUNC_PROTO",
	[BTF_KIND_VAR]          = "VAR",
	[BTF_KIND_DATASEC]      = "DATASEC",
	[BTF_KIND_FLOAT]        = "FLOAT",
	[BTF_KIND_DECL_TAG]     = "DECL_TAG",
	[BTF_KIND_TYPE_TAG]     = "TYPE_TAG",
	[BTF_KIND_ENUM64]	= "ENUM64",
	[BTF_KIND_LOC_PARAM]	= "LOC_PARAM",
	[BTF_KIND_LOC_PROTO]	= "LOC_PROTO",
	[BTF_KIND_LOCSEC]	= "LOCSEC",
};

static const char *btf__printable_name(const struct btf *btf, uint32_t offset)
{
	if (!offset)
		return "(anon)";
	else
		return btf__str_by_offset(btf, offset);
}

static const char * btf__int_encoding_str(uint8_t encoding)
{
	if (encoding == 0)
		return "(none)";
	else if (encoding == BTF_INT_SIGNED)
		return "SIGNED";
	else if (encoding == BTF_INT_CHAR)
		return "CHAR";
	else if (encoding == BTF_INT_BOOL)
		return "BOOL";
	else
		return "UNKN";
}

__attribute ((format (printf, 6, 7)))
static void btf__log_err(const struct btf *btf, int kind, const char *name,
			 bool output_cr, int libbpf_err, const char *fmt, ...)
{
	fprintf(stderr, "[%u] %s %s", btf__type_cnt(btf),
		btf_kind_str[kind], name ?: "(anon)");

	if (fmt && *fmt) {
		va_list ap;

		fprintf(stderr, " ");
		va_start(ap, fmt);
		vfprintf(stderr, fmt, ap);
		va_end(ap);
	}

	if (libbpf_err < 0)
		fprintf(stderr, " (libbpf error %d)", libbpf_err);

	if (output_cr)
		fprintf(stderr, "\n");
}

__attribute ((format (printf, 5, 6)))
static void btf_encoder__log_type(const struct btf_encoder *encoder, const struct btf_type *t,
				  bool err, bool output_cr, const char *fmt, ...)
{
	const struct btf *btf = encoder->btf;
	uint8_t kind;
	FILE *out;

	if (!encoder->verbose && !err)
		return;

	kind = BTF_INFO_KIND(t->info);
	out = err ? stderr : stdout;

	fprintf(out, "[%u] %s %s",
		btf__type_cnt(btf) - 1, btf_kind_str[kind],
		btf__printable_name(btf, t->name_off));

	if (fmt && *fmt) {
		va_list ap;

		fprintf(out, " ");
		va_start(ap, fmt);
		vfprintf(out, fmt, ap);
		va_end(ap);
	}

	if (output_cr)
		fprintf(out, "\n");
}

__attribute ((format (printf, 5, 6)))
static void btf_encoder__log_member(const struct btf_encoder *encoder, const struct btf_type *t,
				    const struct btf_member *member, bool err, const char *fmt, ...)
{
	const struct btf *btf = encoder->btf;
	FILE *out;

	if (!encoder->verbose && !err)
		return;

	out = err ? stderr : stdout;

	if (btf_kflag(t))
		fprintf(out, "\t%s type_id=%u bitfield_size=%u bits_offset=%u",
			btf__printable_name(btf, member->name_off),
			member->type,
			BTF_MEMBER_BITFIELD_SIZE(member->offset),
			BTF_MEMBER_BIT_OFFSET(member->offset));
	else
		fprintf(out, "\t%s type_id=%u bits_offset=%u",
			btf__printable_name(btf, member->name_off),
			member->type,
			member->offset);

	if (fmt && *fmt) {
		va_list ap;

		fprintf(out, " ");
		va_start(ap, fmt);
		vfprintf(out, fmt, ap);
		va_end(ap);
	}

	fprintf(out, "\n");
}

__attribute ((format (printf, 6, 7)))
static void btf_encoder__log_func_param(struct btf_encoder *encoder, const char *name, uint32_t type,
					bool err, bool is_last_param, const char *fmt, ...)
{
	FILE *out;

	if (!encoder->verbose && !err)
		return;

	out = err ? stderr : stdout;

	if (is_last_param && !type)
		fprintf(out, "vararg)\n");
	else
		fprintf(out, "%u %s%s", type, name, is_last_param ? ")\n" : ", ");

	if (fmt && *fmt) {
		va_list ap;

		fprintf(out, " ");
		va_start(ap, fmt);
		vfprintf(out, fmt, ap);
		va_end(ap);
	}
}

static int32_t btf_encoder__add_float(struct btf_encoder *encoder, const struct base_type *bt, const char *name)
{
	int32_t id = btf__add_float(encoder->btf, name, BITS_ROUNDUP_BYTES(bt->bit_size));

	if (id < 0) {
		btf__log_err(encoder->btf, BTF_KIND_FLOAT, name, true, id,
			     "Error emitting BTF type");
	} else {
		const struct btf_type *t;

		t = btf__type_by_id(encoder->btf, id);
		btf_encoder__log_type(encoder, t, false, true, "size=%u nr_bits=%u", t->size, bt->bit_size);
	}

	return id;
}

static int32_t btf_encoder__add_base_type(struct btf_encoder *encoder, const struct base_type *bt, const char *name)
{
	const struct btf_type *t;
	uint8_t encoding = 0;
	uint16_t byte_sz;
	int32_t id;

	if (bt->is_signed) {
		encoding = BTF_INT_SIGNED;
	} else if (bt->is_bool) {
		encoding = BTF_INT_BOOL;
	} else if (bt->float_type && encoder->gen_floats) {
		/*
		 * Encode floats as BTF_KIND_FLOAT if allowed, otherwise (in
		 * compatibility mode) encode them as BTF_KIND_INT - that's not
		 * fully correct, but that's what it used to be.
		 */
		if (bt->float_type == BT_FP_SINGLE ||
		    bt->float_type == BT_FP_DOUBLE ||
		    bt->float_type == BT_FP_LDBL)
			return btf_encoder__add_float(encoder, bt, name);
		fprintf(stderr, "Complex, interval and imaginary float types are not supported\n");
		return -1;
	}

	/* dwarf5 may emit DW_ATE_[un]signed_{num} base types where
	 * {num} is not power of 2 and may exceed 128. Such attributes
	 * are mostly used to record operation for an actual parameter
	 * or variable.
	 * For example,
	 *     DW_AT_location        (indexed (0x3c) loclist = 0x00008fb0:
	 *         [0xffffffff82808812, 0xffffffff82808817):
	 *             DW_OP_breg0 RAX+0,
	 *             DW_OP_convert (0x000e97d5) "DW_ATE_unsigned_64",
	 *             DW_OP_convert (0x000e97df) "DW_ATE_unsigned_8",
	 *             DW_OP_stack_value,
	 *             DW_OP_piece 0x1,
	 *             DW_OP_breg0 RAX+0,
	 *             DW_OP_convert (0x000e97d5) "DW_ATE_unsigned_64",
	 *             DW_OP_convert (0x000e97da) "DW_ATE_unsigned_32",
	 *             DW_OP_lit8,
	 *             DW_OP_shr,
	 *             DW_OP_convert (0x000e97da) "DW_ATE_unsigned_32",
	 *             DW_OP_convert (0x000e97e4) "DW_ATE_unsigned_24",
	 *             DW_OP_stack_value, DW_OP_piece 0x3
	 *     DW_AT_name    ("ebx")
	 *     DW_AT_decl_file       ("/linux/arch/x86/events/intel/core.c")
	 *
	 * In the above example, at some point, one unsigned_32 value
	 * is right shifted by 8 and the result is converted to unsigned_32
	 * and then unsigned_24.
	 *
	 * BTF does not need such DW_OP_* information so let us sanitize
	 * these non-regular int types to avoid libbpf/kernel complaints.
	 */
	byte_sz = BITS_ROUNDUP_BYTES(bt->bit_size);
	if (!byte_sz || (byte_sz & (byte_sz - 1)) || byte_sz > 16) {
		name = "__SANITIZED_FAKE_INT__";
		byte_sz = 4;
	}

	id = btf__add_int(encoder->btf, name, byte_sz, encoding);
	if (id < 0) {
		btf__log_err(encoder->btf, BTF_KIND_INT, name, true, id, "Error emitting BTF type");
	} else {
		t = btf__type_by_id(encoder->btf, id);
		btf_encoder__log_type(encoder, t, false, true, "size=%u nr_bits=%u encoding=%s%s",
				      t->size, bt->bit_size, btf__int_encoding_str(encoding),
				      id < 0 ? " Error in emitting BTF" : "" );
	}

	return id;
}

static int32_t btf_encoder__add_ref_type(struct btf_encoder *encoder, uint16_t kind, uint32_t type,
					 const char *name, bool kind_flag)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	int32_t id;

	switch (kind) {
	case BTF_KIND_PTR:
		id = btf__add_ptr(btf, type);
		break;
	case BTF_KIND_VOLATILE:
		id = btf__add_volatile(btf, type);
		break;
	case BTF_KIND_CONST:
		id = btf__add_const(btf, type);
		break;
	case BTF_KIND_RESTRICT:
		id = btf__add_restrict(btf, type);
		break;
	case BTF_KIND_TYPEDEF:
		id = btf__add_typedef(btf, name, type);
		break;
	case BTF_KIND_TYPE_TAG:
		id = btf__add_type_tag(btf, name, type);
		break;
	case BTF_KIND_FWD:
		id = btf__add_fwd(btf, name, kind_flag);
		break;
	case BTF_KIND_FUNC:
		id = btf__add_func(btf, name, BTF_FUNC_STATIC, type);
		break;
	default:
		btf__log_err(btf, kind, name, true, 0, "Unexpected kind for reference");
		return -1;
	}

	if (id > 0) {
		t = btf__type_by_id(btf, id);
		if (kind == BTF_KIND_FWD)
			btf_encoder__log_type(encoder, t, false, true, "%s", kind_flag ? "union" : "struct");
		else
			btf_encoder__log_type(encoder, t, false, true, "type_id=%u", t->type);
	} else {
		btf__log_err(btf, kind, name, true, id, "Error emitting BTF type");
	}
	return id;
}

static int32_t btf_encoder__add_array(struct btf_encoder *encoder, uint32_t type, uint32_t index_type, uint32_t nelems)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	const struct btf_array *array;
	int32_t id;

	id = btf__add_array(btf, index_type, type, nelems);
	if (id > 0) {
		t = btf__type_by_id(btf, id);
		array = btf_array(t);
		btf_encoder__log_type(encoder, t, false, true, "type_id=%u index_type_id=%u nr_elems=%u",
				      array->type, array->index_type, array->nelems);
	} else {
		btf__log_err(btf, BTF_KIND_ARRAY, NULL, true, id,
			      "type_id=%u index_type_id=%u nr_elems=%u Error emitting BTF type",
			      type, index_type, nelems);
	}
	return id;
}

static int btf_encoder__add_field(struct btf_encoder *encoder, const char *name, uint32_t type, uint32_t bitfield_size, uint32_t offset)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	const struct btf_member *m;
	int err;

	err = btf__add_field(btf, name, type, offset, bitfield_size);
	t = btf__type_by_id(btf, btf__type_cnt(btf) - 1);
	if (err) {
		fprintf(stderr, "[%u] %s %s's field '%s' offset=%u bit_size=%u type=%u Error emitting field\n",
			btf__type_cnt(btf) - 1, btf_kind_str[btf_kind(t)],
			btf__printable_name(btf, t->name_off),
			name, offset, bitfield_size, type);
	} else {
		m = &btf_members(t)[btf_vlen(t) - 1];
		btf_encoder__log_member(encoder, t, m, false, NULL);
	}
	return err;
}

static int32_t btf_encoder__add_struct(struct btf_encoder *encoder, uint8_t kind, const char *name, uint32_t size)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	int32_t id;

	switch (kind) {
	case BTF_KIND_STRUCT:
		id = btf__add_struct(btf, name, size);
		break;
	case BTF_KIND_UNION:
		id = btf__add_union(btf, name, size);
		break;
	default:
		btf__log_err(btf, kind, name, true, 0, "Unexpected kind of struct");
		return -1;
	}

	if (id < 0) {
		btf__log_err(btf, kind, name, true, id, "Error emitting BTF type");
	} else {
		t = btf__type_by_id(btf, id);
		btf_encoder__log_type(encoder, t, false, true, "size=%u", t->size);
	}

	return id;
}

static int32_t btf_encoder__add_enum(struct btf_encoder *encoder, const char *name, struct type *etype,
				     struct conf_load *conf_load)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	int32_t id, size;
	bool is_enum32;

	size = BITS_ROUNDUP_BYTES(etype->size);
	is_enum32 = size <= 4 || conf_load->skip_encoding_btf_enum64;
	if (is_enum32)
		id = btf__add_enum(btf, name, size);
	else if (btf__add_enum64)
		id = btf__add_enum64(btf, name, size, etype->is_signed_enum);
	else {
		fprintf(stderr, "btf__add_enum64 is not available, is libbpf < 1.0?\n");
		return -ENOTSUP;
	}

	if (id > 0) {
		t = btf__type_by_id(btf, id);
		btf_encoder__log_type(encoder, t, false, true, "size=%u", t->size);
	} else {
		btf__log_err(btf, is_enum32 ? BTF_KIND_ENUM : BTF_KIND_ENUM64, name, true, id,
			      "size=%u Error emitting BTF type", size);
	}
	return id;
}

static int btf_encoder__add_enum_val(struct btf_encoder *encoder, const char *name, int64_t value,
				     struct type *etype, struct conf_load *conf_load)
{
	const char *fmt_str;
	int err;

	/* If enum64 is not allowed, generate enum32 with unsigned int value. In enum64-supported
	 * libbpf library, btf__add_enum_value() will set the kflag (sign bit) in common_type
	 * if the value is negative.
	 */
	if (conf_load->skip_encoding_btf_enum64)
		err = btf__add_enum_value(encoder->btf, name, (uint32_t)value);
	else if (etype->size <= 32)
		err = btf__add_enum_value(encoder->btf, name, value);
	else if (btf__add_enum64_value)
		err = btf__add_enum64_value(encoder->btf, name, value);
	else {
		fprintf(stderr, "btf__add_enum64_value is not available, is libbpf < 1.0?\n");
		return -ENOTSUP;
	}

	if (!err) {
		if (encoder->verbose) {
			if (conf_load->skip_encoding_btf_enum64) {
				printf("\t%s val=%u\n", name, (uint32_t)value);
			} else {
				fmt_str = etype->is_signed_enum ? "\t%s val=%lld\n" : "\t%s val=%llu\n";
				printf(fmt_str, name, (unsigned long long)value);
			}
		}
	} else {
		if (conf_load->skip_encoding_btf_enum64) {
			fprintf(stderr, "\t%s val=%u Error emitting BTF enum value\n", name, (uint32_t)value);
		} else {
			fmt_str = etype->is_signed_enum ? "\t%s val=%lld Error emitting BTF enum value\n"
							: "\t%s val=%llu Error emitting BTF enum value\n";
			fprintf(stderr, fmt_str, name, (unsigned long long)value);
		}
	}
	return err;
}

static int32_t btf_encoder__add_func_param(struct btf_encoder *encoder, const char *name, uint32_t type, bool is_last_param)
{
	int err = btf__add_func_param(encoder->btf, name, type);

	if (!err) {
		btf_encoder__log_func_param(encoder, name, type, false, is_last_param, NULL);
		return 0;
	} else {
		btf_encoder__log_func_param(encoder, name, type, true, is_last_param, "Error adding func param");
		return -1;
	}
}

static int32_t btf_encoder__tag_type(struct btf_encoder *encoder, uint32_t tag_type)
{
	if (tag_type == 0)
		return 0;

	/* Map is authoritative when it covers this id: entry 0 means
	 * skipped (DW_TAG_unspecified_type, dwz-pruned) → void. */
	if (encoder->btf_id_map && tag_type < encoder->btf_id_map_sz)
		return encoder->btf_id_map[tag_type];

	/* Fallback for map-absent CUs (nr == 0) or out-of-range ids;
	 * adjust for NULL holes left by dwz alt PU pruning */
	uint32_t adj = encoder->type_id_null_adj ? encoder->type_id_null_adj[tag_type] : 0;

	return encoder->type_id_off + tag_type - adj;
}

static int btf__tag_bpf_arena_ptr(struct btf *btf, int ptr_id)
{
	const struct btf_type *ptr;
	int tagged_type_id;

	ptr = btf__type_by_id(btf, ptr_id);
	if (!btf_is_ptr(ptr))
		return -EINVAL;

	tagged_type_id = btf__add_type_attr(btf, BPF_ARENA_ATTR, ptr->type);
	if (tagged_type_id < 0)
		return tagged_type_id;

	return btf__add_ptr(btf, tagged_type_id);
}

static int btf__tag_bpf_arena_arg(struct btf *btf, struct btf_encoder_func_state *state, int idx)
{
	int id;

	if (state->nr_parms <= idx)
		return -EINVAL;

	id = btf__tag_bpf_arena_ptr(btf, state->parms[idx].type_id);
	if (id < 0) {
		btf__log_err(btf, BTF_KIND_TYPE_TAG, BPF_ARENA_ATTR, true, id,
			"Error adding BPF_ARENA_ATTR for an argument of kfunc '%s'", state->elf->name);
		return id;
	}
	state->parms[idx].type_id = id;

	return id;
}

/* Modifies state->ret_type_id and state->parms[i].type_id for flagged kfuncs */
static int btf__add_bpf_arena_type_tags(struct btf *btf, struct btf_encoder_func_state *state)
{
	uint32_t flags = state->elf->kfunc_flags;
	int ret_type_id;
	int err;

	if (!btf__add_type_attr) {
		fprintf(stderr, "btf__add_type_attr is not available, is libbpf < 1.6?\n");
		return -ENOTSUP;
	}

	if (KF_ARENA_RET & flags) {
		ret_type_id = btf__tag_bpf_arena_ptr(btf, state->ret_type_id);
		if (ret_type_id < 0) {
			btf__log_err(btf, BTF_KIND_TYPE_TAG, BPF_ARENA_ATTR, true, ret_type_id,
				"Error adding BPF_ARENA_ATTR for return type of kfunc '%s'", state->elf->name);
			return ret_type_id;
		}
		state->ret_type_id = ret_type_id;
	}

	if (KF_ARENA_ARG1 & flags) {
		err = btf__tag_bpf_arena_arg(btf, state, 0);
		if (err < 0)
			return err;
	}

	if (KF_ARENA_ARG2 & flags) {
		err = btf__tag_bpf_arena_arg(btf, state, 1);
		if (err < 0)
			return err;
	}

	return 0;
}

static inline bool is_kfunc_state(struct btf_encoder_func_state *state)
{
	return state && state->elf && state->elf->kfunc;
}

static int32_t btf_encoder__emit_func_proto(struct btf_encoder *encoder,
					    uint32_t type_id,
					    uint16_t nr_params)
{
	const struct btf_type *t;
	uint32_t ret;

	ret = btf__add_func_proto(encoder->btf, type_id);
	if (ret > 0) {
		t = btf__type_by_id(encoder->btf, ret);
		btf_encoder__log_type(encoder, t, false, false,
			"return=%u args=(%s", t->type, !nr_params ? "void)\n" : "");
	} else {
		btf__log_err(encoder->btf, BTF_KIND_FUNC_PROTO, NULL, true, ret,
			     "return=%u vlen=%u Error emitting BTF type",
			     type_id, nr_params);
	}

	return ret;
}

static int32_t btf_encoder__add_func_proto_for_ftype(struct btf_encoder *encoder,
						     struct ftype *ftype)
{
	uint16_t nr_params, param_idx;
	struct parameter *param;
	int32_t id, type_id;
	const char *name;

	assert(ftype != NULL);

	/* add btf_type for func_proto */
	nr_params = ftype->nr_parms + (ftype->unspec_parms ? 1 : 0);
	type_id = btf_encoder__tag_type(encoder, ftype->tag.type);

	id = btf_encoder__emit_func_proto(encoder, type_id, nr_params);
	if (id < 0)
		return id;

	/* add parameters */
	param_idx = 0;

	ftype__for_each_parameter(ftype, param) {
		name = parameter__name(param);
		type_id = btf_encoder__tag_type(encoder, param->tag.type);
		++param_idx;
		if (btf_encoder__add_func_param(encoder, name, type_id, param_idx == nr_params))
			return -1;
	}

	if (ftype->unspec_parms) {
		++param_idx;
		if (btf_encoder__add_func_param(encoder, NULL, 0, param_idx == nr_params))
			return -1;
	}

	return id;
}

static int32_t btf_encoder__add_func_proto_for_state(struct btf_encoder *encoder,
						     struct btf_encoder_func_state *state)
{
	const struct btf *btf = encoder->btf;
	struct btf_encoder_func_parm *p;
	uint16_t nr_params, param_idx;
	char tmp_name[KSYM_NAME_LEN];
	int32_t id, type_id;
	const char *name;
	bool is_last;

	type_id = state->ret_type_id;
	nr_params = state->nr_parms;

	id = btf_encoder__emit_func_proto(encoder, type_id, nr_params);
	if (id < 0)
		return id;

	/* add parameters */
	for (param_idx = 0; param_idx < nr_params; param_idx++) {
		p = &state->parms[param_idx];
		name = btf__name_by_offset(btf, p->name_off);
		is_last = param_idx == (nr_params - 1);

		/* adding BTF data may result in a move of the
		 * name string memory, so make a temporary copy.
		 */
		strncpy(tmp_name, name, sizeof(tmp_name) - 1);
		tmp_name[sizeof(tmp_name) - 1] = '\0';

		type_id = p->type_id;
		if (btf_encoder__add_func_param(encoder, tmp_name, type_id, is_last))
			return -1;
	}

	return id;
}

static int32_t btf_encoder__add_var(struct btf_encoder *encoder, uint32_t type, const char *name, uint32_t linkage)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	int32_t id;

	id = btf__add_var(btf, name, linkage, type);
	if (id > 0) {
		t = btf__type_by_id(btf, id);
		btf_encoder__log_type(encoder, t, false, true, "type=%u linkage=%u", t->type, btf_var(t)->linkage);
	} else {
		btf__log_err(btf, BTF_KIND_VAR, name, true, id,
			     "type=%u linkage=%u Error emitting BTF type",
			     type, linkage);
	}
	return id;
}

static int32_t btf_encoder__add_var_secinfo(struct btf_encoder *encoder, size_t shndx,
					    uint32_t type, uint32_t offset, uint32_t size)
{
	struct btf_var_secinfo si = {
		.type = type,
		.offset = offset,
		.size = size,
	};
	return gobuffer__add(&encoder->secinfo[shndx].secinfo, &si, sizeof(si));
}

static int32_t btf_encoder__add_datasec(struct btf_encoder *encoder, size_t shndx)
{
	struct gobuffer *var_secinfo_buf = &encoder->secinfo[shndx].secinfo;
	const char *section_name = encoder->secinfo[shndx].name;
	struct btf *btf = encoder->btf;
	size_t sz = gobuffer__size(var_secinfo_buf);
	uint16_t nr_var_secinfo = sz / sizeof(struct btf_var_secinfo);
	struct btf_var_secinfo *last_vsi, *vsi;
	const struct btf_type *t;
	uint32_t datasec_sz;
	int32_t err, id, i;

	qsort(var_secinfo_buf->entries, nr_var_secinfo,
	      sizeof(struct btf_var_secinfo), btf_var_secinfo_cmp);

	last_vsi = (struct btf_var_secinfo *)var_secinfo_buf->entries + nr_var_secinfo - 1;
	datasec_sz = last_vsi->offset + last_vsi->size;

	id = btf__add_datasec(btf, section_name, datasec_sz);
	if (id < 0) {
		btf__log_err(btf, BTF_KIND_DATASEC, section_name, true, id,
			     "size=%u vlen=%u Error emitting BTF type",
			     datasec_sz, nr_var_secinfo);
	} else {
		t = btf__type_by_id(btf, id);
		btf_encoder__log_type(encoder, t, false, true, "size=%u vlen=%u", t->size, nr_var_secinfo);
	}

	for (i = 0; i < nr_var_secinfo; i++) {
		vsi = (struct btf_var_secinfo *)var_secinfo_buf->entries + i;
		err = btf__add_datasec_var_info(btf, vsi->type, vsi->offset, vsi->size);
		if (!err) {
			if (encoder->verbose)
				printf("\ttype=%u offset=%u size=%u\n",
				       vsi->type, vsi->offset, vsi->size);
		} else {
			fprintf(stderr, "\ttype=%u offset=%u size=%u Error emitting BTF datasec var info\n",
				       vsi->type, vsi->offset, vsi->size);
			return -1;
		}
	}

	return id;
}

static int32_t btf_encoder__add_decl_tag(struct btf_encoder *encoder, const char *value, uint32_t type,
					 int component_idx)
{
	struct btf *btf = encoder->btf;
	const struct btf_type *t;
	int32_t id;

	id = btf__add_decl_tag(btf, value, type, component_idx);
	if (id > 0) {
		t = btf__type_by_id(btf, id);
		btf_encoder__log_type(encoder, t, false, true, "type_id=%u component_idx=%d",
				      t->type, component_idx);
	} else {
		btf__log_err(btf, BTF_KIND_DECL_TAG, value, true, id,
			     "component_idx=%d Error emitting BTF type",
			     component_idx);
	}

	return id;
}

static void btf_encoder__log_func_skip(struct btf_encoder *encoder, struct elf_function *func,
				       const char *fmt, ...)
{
	va_list ap;

	if (!encoder->verbose)
		return;
	printf("%s : skipping BTF encoding of function due to ", func->name);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
}

static bool names__match(struct btf *btf1, const struct btf_type *t1,
			struct btf *btf2, const struct btf_type *t2)
{
	const char *str1;
	const char *str2;

	if ((btf1 == btf2) && (t1->name_off == t2->name_off))
		return true;

	str1 = btf__name_by_offset(btf1, t1->name_off);
	str2 = btf__name_by_offset(btf2, t2->name_off);

	return strcmp(str1, str2) == 0;
}

static int fwd__kind(const struct btf_type *t)
{
	if (btf_kind(t) == BTF_KIND_FWD)
		return btf_kflag(t) ? BTF_KIND_UNION : BTF_KIND_STRUCT;
	return btf_kind(t);
}

static bool types__match(struct btf_encoder *encoder,
			 struct btf *btf1, int type_id1,
			 struct btf *btf2, int type_id2)
{
	uint32_t id1 = type_id1;
	uint32_t id2 = type_id2;

	do {
		const struct btf_type *t1;
		const struct btf_type *t2;
		int k1;
		int k2;

		if ((btf1 == btf2) && (id1 == id2))
			return true;
		if (!id1 || !id2)
			return id1 == id2;

		t1 = btf__type_by_id(btf1, id1);
		t2 = btf__type_by_id(btf2, id2);

		k1 = fwd__kind(t1);
		k2 = fwd__kind(t2);

		if (k1 != k2) {
			/* loose matching allows us to match const/non-const
			 * parameters.
			 */
			if (k1 == BTF_KIND_CONST) {
				id1 = t1->type;
				continue;
			}
			if (k2 == BTF_KIND_CONST) {
				id2 = t2->type;
				continue;
			}
			return false;
		}

		switch (k1) {
		case BTF_KIND_INT:
			if (t1->size != t2->size)
				return false;
			if (*(__u32 *)(t1 + 1) != *(__u32 *)(t2 + 1))
				return false;
			return names__match(btf1, t1, btf2, t2);
		case BTF_KIND_FLOAT:
			if (t1->size != t2->size)
				return false;
			return names__match(btf1, t1, btf2, t2);
		case BTF_KIND_TYPEDEF:
		case BTF_KIND_STRUCT:
		case BTF_KIND_UNION:
		case BTF_KIND_ENUM:
		case BTF_KIND_ENUM64:
			return names__match(btf1, t1, btf2, t2);
		case BTF_KIND_PTR:
		case BTF_KIND_VOLATILE:
		case BTF_KIND_CONST:
		case BTF_KIND_RESTRICT:
		case BTF_KIND_TYPE_TAG:
			id1 = t1->type;
			id2 = t2->type;
			break;
		case BTF_KIND_ARRAY: {
			const struct btf_array *a1 = btf_array(t1);
			const struct btf_array *a2 = btf_array(t2);

			if (a1->nelems != a2->nelems)
				return false;
			id1 = a1->type;
			id2 = a2->type;
			break;
		}
		case BTF_KIND_FUNC_PROTO: {
			const struct btf_param *p1 = btf_params(t1);
			const struct btf_param *p2 = btf_params(t2);
			int i, vlen = btf_vlen(t1);

			if (vlen != btf_vlen(t2))
				return false;
			if (!types__match(encoder, btf1, t1->type,
					  btf2, t2->type))
				return false;
			for (i = 0; i < vlen; i++, p1++, p2++) {
				if (!types__match(encoder, btf1, p1->type,
						  btf2, p2->type))
					return false;
			}
			return true;
		}
		default:
			return false;
		}
	} while (1);

	return false;
}

static bool funcs__match(struct btf_encoder *encoder,
			 struct btf_encoder_func_state *s1,
			 struct btf_encoder_func_state *s2)
{
	struct elf_function *func = s1->elf;
	struct btf *btf = encoder->btf;
	uint8_t i;

	if (s1->nr_parms != s2->nr_parms) {
		btf_encoder__log_func_skip(encoder, func,
					   "param count mismatch; %d params != %d params\n",
					   s1->nr_parms, s2->nr_parms);
		return false;
	}
	if (!types__match(encoder, btf, s1->ret_type_id, btf, s2->ret_type_id)) {
		btf_encoder__log_func_skip(encoder, func, "return type mismatch\n");
		return false;
	}
	if (s1->nr_parms == 0)
		return true;

	for (i = 0; i < s1->nr_parms; i++) {
		if (!types__match(encoder, btf, s1->parms[i].type_id,
				  btf, s2->parms[i].type_id)) {
			if (encoder->verbose) {
				const char *p1 = btf__name_by_offset(btf, s1->parms[i].name_off);
				const char *p2 = btf__name_by_offset(btf, s2->parms[i].name_off);

				btf_encoder__log_func_skip(encoder, func,
							   "param type mismatch for param#%d %s %s %s\n",
							   i + 1,
							   p1 ?: "",
							   p1 && p2 ? "!=" : "",
							   p2 ?: "");
			}
			return false;
		}
	}
	return true;
}

static struct btf_encoder_func_state *
btf_encoder__alloc_func_state(struct btf_encoder_func_states *func_states)
{
	struct btf_encoder_func_state *state, *tmp;

	if (func_states->cnt >= func_states->cap) {

		/* We only need to grow to accommodate duplicate
		 * function declarations across different CUs, so the
		 * rate of the array growth shouldn't be high.
		 */
		func_states->cap += 64;

		tmp = realloc(func_states->array, sizeof(*tmp) * func_states->cap);
		if (!tmp)
			return NULL;

		func_states->array = tmp;
	}

	state = &func_states->array[func_states->cnt++];
	memset(state, 0, sizeof(*state));

	return state;
}

static void loc__delete(struct loc *loc)
{
	if (!loc)
		return;
	free(loc->name);
	free(loc->params);
	free(loc);
}

static void btf_encoder_func_state__clear(struct btf_encoder_func_state *state)
{
	free(state->parms);
	free(state->annots);
	loc__delete(state->loc);
	memset(state, 0, sizeof(*state));
}

static void btf_encoder__drop_func_state(struct btf_encoder_func_states *func_states,
					 struct btf_encoder_func_state *state)
{
	btf_encoder_func_state__clear(state);
	if (func_states->cnt > 0 && state == &func_states->array[func_states->cnt - 1])
		func_states->cnt--;
}

static bool str_contains_suffix(const char *str, const char * const *suffixes, size_t nr_suffixes)
{
	const char *suffix = strchr(str, '.');

	if (!suffix)
		return false;
	for (size_t i = 0; i < nr_suffixes; i++) {
		if (strstr(suffix, suffixes[i]))
			return true;
	}
	return false;
}

/* some "." suffixes do not correspond to real functions;
 * - .part for partial inline
 * - .cold for rarely-used codepath extracted for better code locality
 */
static bool str_contains_non_fn_suffix(const char *str)
{
	static const char * const skip[] = {
		".cold",
		".part"
	};

	return str_contains_suffix(str, skip, ARRAY_SIZE(skip));
}

static bool str_contains_optimized_fn_suffix(const char *str)
{
	static const char * const suffixes[] = {
		".constprop",
		".isra",
	};

	return str_contains_suffix(str, suffixes, ARRAY_SIZE(suffixes));
}

static bool elf_function__has_ambiguous_address(struct elf_function *func)
{
	struct elf_function_sym *sym;
	uint64_t addr;

	if (func->sym_cnt <= 1)
		return false;

	addr = 0;
	for (int i = 0; i < func->sym_cnt; i++) {
		sym = &func->syms[i];
		if (addr && addr != sym->addr)
			return true;
		else
			addr = sym->addr;
	}

	return false;
}

static int32_t btf_encoder__save_func(struct btf_encoder *encoder, struct function *fn,
				      struct elf_function *func, struct loc *loc)
{
	struct btf_encoder_func_states *func_states = loc ? &encoder->loc_states :
							    &encoder->func_states;
	struct btf_encoder_func_state *state = btf_encoder__alloc_func_state(func_states);
	struct ftype *ftype = &fn->proto;
	struct btf *btf = encoder->btf;
	struct llvm_annotation *annot;
	struct parameter *param;
	uint8_t param_idx = 0;
	int str_off, err = 0;

	if (!state)
		return -ENOMEM;

	state->addr = function__addr(fn);
	state->elf = func;
	state->loc = loc;
	state->nr_parms = ftype->nr_parms + (ftype->unspec_parms ? 1 : 0);
	state->ret_type_id = btf_encoder__tag_type(encoder, ftype->tag.type);
	if (state->nr_parms > 0) {
		state->parms = zalloc(state->nr_parms * sizeof(*state->parms));
		if (!state->parms) {
			err = -ENOMEM;
			goto out;
		}
	}
	if (encoder->true_signature && state->addr && func) {
		int i;

		for (i = 0; i < func->sym_cnt; i++) {
			if (state->addr != func->syms[i].addr)
				continue;
			/* Only need to record address for '.'-suffixed
			 * functions, since we only currently need true
			 * signatures for them.
			 */
			if (!strchr(func->syms[i].name, '.'))
				continue;
			state->sym = &func->syms[i];
			break;
		}
	}
	/*
	 * A kfunc keeps the ABI of its C prototype, so avoid setting
	 * state flags, otherwise the kfunc may be treated as
	 * optimized and skipped, or lose parameters in BTF.  For other
	 * cases, ensure the optimizations/uncertainties are reflected
	 * in state flags.
	 */
	if (loc || !is_kfunc_state(state)) {
		state->inconsistent_proto = ftype->inconsistent_proto;
		state->unexpected_reg = ftype->unexpected_reg;
		state->optimized_parms = ftype->optimized_parms;
		state->uncertain_parm_loc = ftype->uncertain_parm_loc;
		state->reordered_parm = ftype->reordered_parm;
		state->signature_changed = ftype->signature_changed;
		if (state->addr && func) {
			for (int i = 0; i < func->sym_cnt; i++) {
				if (state->addr != func->syms[i].addr)
					continue;
				if (str_contains_optimized_fn_suffix(func->syms[i].name)) {
					state->optimized_symbol = 1;
					break;
				}
			}
		}
	}

	ftype__for_each_parameter(ftype, param) {
		const char *name;
		char *final_name = NULL;

		/* No location info/optimized + reordered means optimized out. */
		if (!loc && state->reordered_parm && (!param->has_loc || param->optimized)) {
			state->nr_parms--;
			continue;
		}
		if (!loc && encoder->true_signature && state->signature_changed &&
		    param->optimized) {
			state->nr_parms--;
			continue;
		}

		name = parameter__name(param);
		if (!name) {
			name = "";
		} else if (encoder->true_signature &&
			   ftype->signature_changed &&
			   param->true_sig_member_name) {
			/* Non-null param->true_sig_member_name indicates that the parameter
			 * name is <parameter_name>__<field_name>.
			 */
			if (asprintf(&final_name, "%s__%s", name, param->true_sig_member_name) == -1) {
				err = -ENOMEM;
				goto out;
			}
			name = final_name;
		}

		str_off = btf__add_str(btf, name);
		if (final_name)
			free(final_name);

		if (str_off < 0) {
			err = str_off;
			goto out;
		}
		state->parms[param_idx].name_off = str_off;
		state->parms[param_idx].type_id = btf_encoder__tag_type(encoder, param->tag.type);
		param_idx++;
	}
	if (ftype->unspec_parms)
		state->parms[param_idx].type_id = 0;

	if (loc)
		return 0;

	list_for_each_entry(annot, &fn->annots, node)
		state->nr_annots++;
	if (state->nr_annots) {
		uint8_t idx = 0;

		state->annots = zalloc(state->nr_annots * sizeof(*state->annots));
		if (!state->annots) {
			err = -ENOMEM;
			goto out;
		}
		list_for_each_entry(annot, &fn->annots, node) {
			str_off = btf__add_str(encoder->btf, annot->value);
			if (str_off < 0) {
				err = str_off;
				goto out;
			}
			state->annots[idx].value = str_off;
			state->annots[idx].component_idx = annot->component_idx;
			idx++;
		}
	}
	return 0;
out:
	btf_encoder__drop_func_state(func_states, state);
	return err;
}

static int btf__add_kfunc_decl_tag(struct btf *btf, const char *tag, __u32 id, const char *kfunc)
{
	int err = btf__add_decl_tag(btf, tag, id, -1);

	if (err < 0) {
		fprintf(stderr, "%s: failed to insert kfunc decl tag for '%s': %d\n",
			__func__, kfunc, err);
		return err;
	}
	return 0;
}

static int btf__tag_kfunc(struct btf *btf, struct elf_function *kfunc, __u32 btf_fn_id)
{
	int err;

	/* Note we are unconditionally adding the btf_decl_tag even
	 * though vmlinux may already contain btf_decl_tags for kfuncs.
	 * We are ok to do this b/c we will later btf__dedup() to remove
	 * any duplicates.
	 */
	err = btf__add_kfunc_decl_tag(btf, BTF_KFUNC_TYPE_TAG, btf_fn_id, kfunc->name);
	if (err < 0)
		return err;

	if (kfunc->kfunc_flags & KF_FASTCALL) {
		err = btf__add_kfunc_decl_tag(btf, BTF_FASTCALL_TAG, btf_fn_id, kfunc->name);
		if (err < 0)
			return err;
	}
	return 0;
}

static int32_t btf_encoder__add_func(struct btf_encoder *encoder,
				     struct btf_encoder_func_state *state)
{
	int btf_fnproto_id, btf_fn_id, tag_type_id = 0;
	struct elf_function *func = state->elf;
	char tmp_value[KSYM_NAME_LEN];
	int16_t component_idx = -1;
	const char *value;
	const char *name;
	uint16_t idx;

	btf_fnproto_id = btf_encoder__add_func_proto_for_state(encoder, state);
	name = func->name;
	if (encoder->true_signature && state->sym)
		name = state->sym->name;

	if (btf_fnproto_id >= 0)
		btf_fn_id = btf_encoder__add_ref_type(encoder, BTF_KIND_FUNC, btf_fnproto_id,
						      name, false);
	if (btf_fnproto_id < 0 || btf_fn_id < 0) {
		printf("error: failed to encode function '%s': invalid %s\n",
		       name, btf_fnproto_id < 0 ? "proto" : "func");
		return -1;
	}

	for (idx = 0; idx < state->nr_annots; idx++) {
		struct btf_encoder_func_annot *a = &state->annots[idx];

		value = btf__str_by_offset(encoder->btf, a->value);
		/* adding BTF data may result in a mode of the
		 * value string memory, so make a temporary copy.
		 */
		strncpy(tmp_value, value, sizeof(tmp_value) - 1);
		component_idx = a->component_idx;

		tag_type_id = btf_encoder__add_decl_tag(encoder, tmp_value,
							btf_fn_id, component_idx);
		if (tag_type_id < 0)
			break;
	}
	if (tag_type_id < 0) {
		fprintf(stderr,
			"error: failed to encode tag '%s' to func %s with component_idx %d\n",
			value, name, component_idx);
		return -1;
	}

	return btf_fn_id;
}

static int btf_encoder__add_bpf_kfunc(struct btf_encoder *encoder,
				      struct btf_encoder_func_state *state)
{
	int btf_fn_id, err;

	if (encoder->tag_kfuncs && encoder->encode_attributes) {
		err = btf__add_bpf_arena_type_tags(encoder->btf, state);
		if (err < 0)
			return err;
	}

	btf_fn_id = btf_encoder__add_func(encoder, state);
	if (btf_fn_id < 0)
		return -1;

	if (encoder->tag_kfuncs && !encoder->skip_encoding_decl_tag) {
		err = btf__tag_kfunc(encoder->btf, state->elf, btf_fn_id);
		if (err < 0)
			return err;
	}

	return 0;
}

static int elf_function__name_cmp(const void *_a, const void *_b)
{
	const struct elf_function *a = _a;
	const struct elf_function *b = _b;

	return strcmp(a->name, b->name);
}

static int saved_functions_cmp(const void *_a, const void *_b)
{
	const struct btf_encoder_func_state *a = _a;
	const struct btf_encoder_func_state *b = _b;
	int ret;

	ret = elf_function__name_cmp(a->elf, b->elf);
	if (ret)
		return ret;

	/* For the same function, sort the out-of-line (real) instances, which
	 * have a function address, before the inlined (abstract) ones, which do
	 * not. saved_functions_combine() compares every state in a group against
	 * the first (anchor) one, so keeping a real instance as the anchor
	 * ensures real instances are still compared against each other for
	 * prototype consistency.
	 */
	return (a->addr == 0) - (b->addr == 0);
}

static int saved_functions_combine(struct btf_encoder *encoder,
				   struct btf_encoder_func_state *a,
				   struct btf_encoder_func_state *b)
{
	uint8_t unexpected, inconsistent, uncertain_parm_loc, reordered_parm;

	if (a->elf != b->elf)
		return 1;

	unexpected = a->unexpected_reg | b->unexpected_reg;
	inconsistent = a->inconsistent_proto | b->inconsistent_proto;
	uncertain_parm_loc = a->uncertain_parm_loc | b->uncertain_parm_loc;
	reordered_parm = a->reordered_parm | b->reordered_parm;

	if ((!encoder->true_signature || !!a->addr == !!b->addr) &&
	    !unexpected && !inconsistent && !reordered_parm && !funcs__match(encoder, a, b))
		inconsistent = 1;
	a->unexpected_reg = b->unexpected_reg = unexpected;
	a->inconsistent_proto = b->inconsistent_proto = inconsistent;
	a->uncertain_parm_loc = b->uncertain_parm_loc = uncertain_parm_loc;
	a->reordered_parm = b->reordered_parm = reordered_parm;

	return 0;
}

static void btf_encoder__delete_func_states(struct btf_encoder_func_states *func_states)
{
	for (int i = 0; i < func_states->cnt; i++)
		btf_encoder_func_state__clear(&func_states->array[i]);
	free(func_states->array);
	func_states->array = NULL;
	func_states->cnt = 0;
	func_states->cap = 0;
}

/*
 * Returns: 1 if true signature added, 0 if not and < 0 on error.
 */
static int btf_encoder__add_true_signature(struct btf_encoder *encoder,
					   int idx)
{
	struct btf_encoder_func_state *saved_fns = encoder->func_states.array;
	struct btf_encoder_func_state *state = &saved_fns[idx];
	int nr_saved_fns = encoder->func_states.cnt;
	int err, i;

	/*
	 * Add true signatures for case where we have an exact
	 * symbol match by address from DWARF->ELF and have a
	 * "." suffixed name.
	 */
	for (i = idx; i < nr_saved_fns; i++) {
		struct btf_encoder_func_state *true_state = &saved_fns[i];

		if (state->elf != true_state->elf)
			return 0;
		if (!true_state->sym)
			continue;
		/*
		 * Unexpected reg, uncertain parm loc and
		 * ambiguous address mean we cannot trust fentry.
		 */
		if (true_state->unexpected_reg ||
		    true_state->uncertain_parm_loc ||
		    true_state->ambiguous_addr)
			continue;
		err = btf_encoder__add_func(encoder, true_state);
		if (err < 0)
			return err;
		return 1;
	}
	return 0;
}

static bool btf_encoder_func_state__skip_optimized_parms(struct btf_encoder *encoder,
							 struct btf_encoder_func_state *state)
{
	return !encoder->true_signature &&
	       state->optimized_parms &&
	       (state->signature_changed || state->optimized_symbol);
}

static struct btf_encoder_func_state *btf_encoder__select_canonical_state(struct btf_encoder *encoder,
									  struct btf_encoder_func_state *combined_states,
									  int combined_cnt)
{
	int i, j;

	/*
	 * The same elf_function is shared amongst combined functions,
	 * as per saved_functions_combine().
	 */
	struct elf_function *elf = combined_states[0].elf;
	struct btf_encoder_func_state *first = NULL;

	for (i = 0; i < combined_cnt; i++) {
		struct btf_encoder_func_state *state = &combined_states[i];

		for (j = 0; j < elf->sym_cnt; j++) {
			if (state->addr != elf->syms[j].addr)
				continue;
			if (!first)
				first = state;
			if (!btf_encoder_func_state__skip_optimized_parms(encoder, state))
				return state;
		}
	}

	return first ?: &combined_states[0];
}

static int btf_encoder__add_saved_funcs(struct btf_encoder *encoder, bool skip_encoding_inconsistent_proto)
{
	struct btf_encoder_func_state *saved_fns = encoder->func_states.array;
	int nr_saved_fns = encoder->func_states.cnt;
	int err = 0, i = 0, j;

	if (nr_saved_fns == 0)
		goto out;

	/* Sort the saved_fns so that we can merge multiple states of
	 * the "same" function into one, before adding it to the BTF.
	 */
	qsort(saved_fns, nr_saved_fns, sizeof(*saved_fns), saved_functions_cmp);

	for (i = 0; i < nr_saved_fns; i = j) {
		struct btf_encoder_func_state *state = &saved_fns[i];
		struct btf_encoder_func_state *canonical_state;
		char *skip_reason = NULL;

		/* Compare across sorted functions that match by name/prefix;
		 * share inconsistent/unexpected reg state between them.
		 */
		j = i + 1;

		while (j < nr_saved_fns && saved_functions_combine(encoder, &saved_fns[i], &saved_fns[j]) == 0)
			j++;

		/* Add true signatures for case where we have an exact
		 * symbol match by address from DWARF->ELF and have a
		 * "." suffixed name.
		 */
		if (encoder->true_signature) {
			err = btf_encoder__add_true_signature(encoder, i);
			switch (err) {
			case 0:
				break;
			case 1:
				/* If true signature was added, skip below */
				continue;
			default:
				goto out;
			}
		}

		canonical_state = j - i > 1 ?
			btf_encoder__select_canonical_state(encoder, state, j - i) : state;

		/* Do not exclude functions with optimized-out parameters by
		 * default; they may still be called with the right parameter
		 * values, and just not use them.  Exclude optimized parameters
		 * only when default BTF cannot represent a changed ABI
		 * signature; true_signature can rewrite those signatures.
		 * Also exclude functions with unexpected register use, multiple
		 * inconsistent prototypes or uncertain parameter locations.
		 * The location based checks do not apply to kfuncs.
		 */
		if (!is_kfunc_state(state)) {
			if (state->unexpected_reg)
				skip_reason = "unexpected register usage for parameter\n";
			if (state->uncertain_parm_loc)
				skip_reason = "uncertain parameter location\n";
			if (state->reordered_parm)
				skip_reason = "reordered parameters\n";
			if (btf_encoder_func_state__skip_optimized_parms(encoder, canonical_state))
				skip_reason = "optimized parameters\n";
		}
		if (skip_encoding_inconsistent_proto && state->inconsistent_proto)
			skip_reason = "inconsistet prototype\n";
		if (state->elf->ambiguous_addr)
			skip_reason = "ambiguous address\n";

		if (skip_reason) {
			btf_encoder__log_func_skip(encoder, saved_fns[i].elf,
						   skip_reason, 0, 0);
		} else {
			/*
			 * We're to add the current function within
			 * BTF. Although, from all functions that have
			 * possibly been combined via
			 * saved_functions_combine(), ensure to only
			 * select and emit BTF for the most canonical
			 * function definition.
			 */
			state = canonical_state;
			if (is_kfunc_state(state))
				err = btf_encoder__add_bpf_kfunc(encoder, state);
			else
				err = btf_encoder__add_func(encoder, state);
			if (err < 0)
				goto out;
		}
	}

out:
	btf_encoder__delete_func_states(&encoder->func_states);

	return err;
}

static struct elf_functions *btf_encoder__elf_functions(struct btf_encoder *encoder)
{
	struct elf_functions *funcs = NULL;

	if (!encoder->cu || !encoder->cu->elf)
		return NULL;

	funcs = elf_functions__find(encoder->cu->elf, &encoder->elf_functions_list);
	if (!funcs) {
		funcs = elf_functions__new(encoder->cu->elf);
		if (funcs)
			list_add(&funcs->node, &encoder->elf_functions_list);
	}

	return funcs;
}

static struct elf_function *btf_encoder__find_function(const struct btf_encoder *encoder, const char *name)
{
	struct elf_functions *funcs = elf_functions__find(encoder->cu->elf, &encoder->elf_functions_list);
	struct elf_function key = { .name = (char*)name };

	return bsearch(&key, funcs->entries, funcs->cnt, sizeof(key), elf_function__name_cmp);
}

static bool btf_name_char_ok(char c, bool first)
{
	if (c == '_' || c == '.')
		return true;

	return first ? isalpha(c) : isalnum(c);
}

/* Check whether the given name is valid in vmlinux btf. */
static bool btf_name_valid(const char *p)
{
	const char *limit;

	if (!btf_name_char_ok(*p, true))
		return false;

	/* set a limit on identifier length */
	limit = p + KSYM_NAME_LEN;
	p++;
	while (*p && p < limit) {
		if (!btf_name_char_ok(*p, false))
			return false;
		p++;
	}

	return !*p;
}

static void dump_invalid_symbol(const char *msg, const char *sym,
				int verbose, bool force)
{
	if (force) {
		if (verbose)
			fprintf(stderr, "PAHOLE: Warning: %s, ignored (sym: '%s').\n",
				msg, sym);
		return;
	}

	fprintf(stderr, "PAHOLE: Error: %s (sym: '%s').\n", msg, sym);
	fprintf(stderr, "PAHOLE: Error: Use '--btf_encode_force' to ignore such symbols and force emit the btf.\n");
}

static int32_t btf_encoder__add_struct_type(struct btf_encoder *encoder, struct tag *tag)
{
	struct type *type = tag__type(tag);
	struct class_member *pos;
	const char *name = type__name(type);
	int32_t type_id;
	uint8_t kind;

	kind = (tag->tag == DW_TAG_union_type) ?
		BTF_KIND_UNION : BTF_KIND_STRUCT;

	type_id = btf_encoder__add_struct(encoder, kind, name, type->size);
	if (type_id < 0)
		return type_id;

	type__for_each_data_member(type, pos) {
		/*
		 * dwarf_loader uses DWARF's recommended bit offset addressing
		 * scheme, which conforms to BTF requirement, so no conversion
		 * is required.
		 */
		name = class_member__name(pos);
		if (btf_encoder__add_field(encoder, name, btf_encoder__tag_type(encoder, pos->tag.type),
					   pos->bitfield_size, pos->bit_offset))
			return -1;
	}



	return type_id;
}

static int32_t btf_encoder__add_enum_type(struct btf_encoder *encoder, struct tag *tag,
					  struct conf_load *conf_load)
{
	struct type *etype = tag__type(tag);
	struct enumerator *pos;
	const char *name = type__name(etype);
	int32_t type_id;

	type_id = btf_encoder__add_enum(encoder, name, etype, conf_load);
	if (type_id < 0)
		return type_id;

	type__for_each_enumerator(etype, pos) {
		switch (pos->tag.tag) {
		case DW_TAG_enumerator:
			name = enumerator__name(pos);
			if (btf_encoder__add_enum_val(encoder, name, pos->value, etype, conf_load))
				return -1;
			break;
		case DW_TAG_subprogram:
			if (encoder->verbose)
				fprintf(stderr, "BTF: DW_TAG_subprogram in enumeration '%s' not supported, skipping\n",
					type__name(etype) ?: "(anonymous)");
			break;
		default:
			fprintf(stderr, "BTF: unexpected DW_TAG_%s in enumeration '%s', skipping\n",
				dwarf_tag_name(pos->tag.tag), type__name(etype) ?: "(anonymous)");
			break;
		}
	}

	return type_id;
}

/*
 * How many BTF type IDs will encoding this tag consume?
 *  0 — skipped (DW_TAG_unspecified_type)
 *  1 — the common case
 *  D — multi-dimensional arrays (one BTF_KIND_ARRAY per dimension)
 *
 * Both btf_encoder__precompute_btf_ids() and btf_encoder__encode_tag()
 * must agree on this; keeping the logic in one place prevents drift.
 */
static int tag__nr_btf_ids(const struct tag *tag)
{
	if (tag->tag == DW_TAG_unspecified_type)
		return 0;
	if (tag->tag == DW_TAG_array_type) {
		int dims = tag__array_type(tag)->dimensions;
		return dims < 1 ? 1 : dims;
	}
	return 1;
}

static int btf_encoder__encode_tag(struct btf_encoder *encoder, struct tag *tag,
				   const struct cu *cu __maybe_unused,
				   struct conf_load *conf_load)
{
	/* single out type 0 as it represents special type "void" */
	uint32_t ref_type_id = btf_encoder__tag_type(encoder, tag->type);
	struct base_type *bt;
	const char *name;

	/*
	 * Any case that returns 0 (skip) must have a matching entry in
	 * tag__nr_btf_ids(); the precompute map depends on agreement.
	 * The drift check will catch mismatches at runtime.
	 */
	switch (tag->tag) {
	case DW_TAG_base_type:
		bt   = tag__base_type(tag);
		name = __base_type__name(bt);
		return btf_encoder__add_base_type(encoder, bt, name);
	case DW_TAG_const_type:
		return btf_encoder__add_ref_type(encoder, BTF_KIND_CONST, ref_type_id, NULL, false);
	case DW_TAG_pointer_type:
		return btf_encoder__add_ref_type(encoder, BTF_KIND_PTR, ref_type_id, NULL, false);
	case DW_TAG_restrict_type:
		return btf_encoder__add_ref_type(encoder, BTF_KIND_RESTRICT, ref_type_id, NULL, false);
	case DW_TAG_volatile_type:
		return btf_encoder__add_ref_type(encoder, BTF_KIND_VOLATILE, ref_type_id, NULL, false);
	case DW_TAG_typedef:
		name = namespace__name(tag__namespace(tag));
		return btf_encoder__add_ref_type(encoder, BTF_KIND_TYPEDEF, ref_type_id, name, false);
	case DW_TAG_LLVM_annotation:
	case DW_TAG_GNU_annotation:
		name = tag__btf_type_tag(tag)->value;
		return btf_encoder__add_ref_type(encoder, BTF_KIND_TYPE_TAG, ref_type_id, name, false);
	case DW_TAG_structure_type:
	case DW_TAG_union_type:
	case DW_TAG_class_type:
		name = namespace__name(tag__namespace(tag));
		if (tag__type(tag)->declaration)
			return btf_encoder__add_ref_type(encoder, BTF_KIND_FWD, 0, name, tag->tag == DW_TAG_union_type);
		else
			return btf_encoder__add_struct_type(encoder, tag);
	case DW_TAG_array_type: {
		/*
		 * BTF represents each array dimension as a separate chained
		 * BTF_KIND_ARRAY node.  Emit from innermost to outermost so
		 * that each outer node can reference the one just emitted.
		 * For int a[3][4] (dimensions=2, nr_entries=[3,4]):
		 *   i=1: ARRAY(type=int,   nelems=4) → id_inner
		 *   i=0: ARRAY(type=id_inner, nelems=3) → returned id
		 */
		struct array_type *at = tag__array_type(tag);
		int32_t id = ref_type_id;
		int i;

		encoder->need_index_type = true;
		/*
		 * Malformed DWARF may produce 0 dimensions; emit one
		 * BTF_KIND_ARRAY with 0 elements rather than returning the
		 * bare element type (which would trigger an ID drift error).
		 */
		if (at->dimensions == 0) {
			return btf_encoder__add_array(encoder, id, encoder->array_index_id, 0);
		}
		for (i = at->dimensions - 1; i >= 0; --i) {
			id = btf_encoder__add_array(encoder, id, encoder->array_index_id, at->nr_entries[i]);
			if (id < 0)
				return id;
		}
		return id;
	}
	case DW_TAG_enumeration_type:
		return btf_encoder__add_enum_type(encoder, tag, conf_load);
	case DW_TAG_subroutine_type:
		return btf_encoder__add_func_proto_for_ftype(encoder, tag__ftype(tag));
        case DW_TAG_unspecified_type:
		/* Just don't encode this for now, converting anything with this type to void (0) instead.
		 *
		 * If we end up needing to encode this, one possible hack is to do as follows, as "const void".
		 *
		 * Returning zero means we skipped encoding a DWARF type.
		 */
               // btf_encoder__add_ref_type(encoder, BTF_KIND_CONST, 0, NULL, false);
               return 0;
	default:
		fprintf(stderr, "Unsupported DW_TAG_%s(0x%x): type: 0x%x\n",
			dwarf_tag_name(tag->tag), tag->tag, ref_type_id);
		return -1;
	}
}

static int btf_encoder__write_raw_file(struct btf_encoder *encoder)
{
	const char *filename = encoder->filename;
	uint32_t raw_btf_size;
	const void *raw_btf_data;
	int fd, err;

	raw_btf_data = btf__raw_data(encoder->btf, &raw_btf_size);
	if (raw_btf_data == NULL) {
		fprintf(stderr, "%s: btf__raw_data failed!\n", __func__);
		return -1;
	}

	fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC, 0640);
	if (fd < 0) {
		fprintf(stderr, "%s: Couldn't open %s for writing the raw BTF info: %s\n", __func__, filename, strerror(errno));
		return -1;
	}
	err = write(fd, raw_btf_data, raw_btf_size);
	if (err < 0)
		fprintf(stderr, "%s: Couldn't write the raw BTF info to %s: %s\n", __func__, filename, strerror(errno));

	close(fd);

	if ((uint32_t)err != raw_btf_size) {
		fprintf(stderr, "%s: Could only write %d bytes to %s of raw BTF info out of %d, aborting\n", __func__, err, filename, raw_btf_size);
		unlink(filename);
		err = -1;
	} else {
		/* go from bytes written == raw_btf_size to an indication that all went fine */
		err = 0;
	}

	return err;
}

static int btf_encoder__write_elf(struct btf_encoder *encoder, const struct btf *btf,
				  const char *btf_secname)
{
	const char *filename = encoder->filename;
	GElf_Shdr shdr_mem, *shdr;
	Elf_Data *btf_data = NULL;
	Elf_Scn *scn = NULL;
	Elf *elf = NULL;
	const void *raw_btf_data;
	uint32_t raw_btf_size;
	int fd, err = -1;
	size_t strndx;

	fd = open(filename, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "Cannot open %s\n", filename);
		return -1;
	}

	if (elf_version(EV_CURRENT) == EV_NONE) {
		elf_error("Cannot set libelf version");
		goto out;
	}

	elf = elf_begin(fd, ELF_C_RDWR, NULL);
	if (elf == NULL) {
		elf_error("Cannot update ELF file");
		goto out;
	}

	elf_flagelf(elf, ELF_C_SET, ELF_F_DIRTY);

	/*
	 * First we look if there was already a .BTF section to overwrite.
	 */

	elf_getshdrstrndx(elf, &strndx);
	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		shdr = gelf_getshdr(scn, &shdr_mem);
		if (shdr == NULL)
			continue;
		char *secname = elf_strptr(elf, strndx, shdr->sh_name);
		if (secname != NULL && strcmp(secname, btf_secname) == 0) {
			btf_data = elf_getdata(scn, btf_data);
			break;
		}
	}

	raw_btf_data = btf__raw_data(btf, &raw_btf_size);

	if (btf_data) {
		/* Existing .BTF section found */
		btf_data->d_buf = (void *)raw_btf_data;
		btf_data->d_size = raw_btf_size;
		elf_flagdata(btf_data, ELF_C_SET, ELF_F_DIRTY);

		if (elf_update(elf, ELF_C_NULL) >= 0 &&
		    elf_update(elf, ELF_C_WRITE) >= 0)
			err = 0;
		else
			elf_error("elf_update failed");
	} else {
		const char *objcopy;
		char tmp_fn[PATH_MAX];
		char add_section[PATH_MAX + 64];

		/*
		 * The kernel build uses $(OBJCOPY) --add-section for
		 * BTF since v5.2 (2019), supporting both GNU objcopy
		 * and llvm-objcopy interchangeably.  Prefer
		 * llvm-objcopy, fall back to objcopy.
		 */
		objcopy = getenv("LLVM_OBJCOPY");
		if (!objcopy)
			objcopy = getenv("OBJCOPY");

		/* Use objcopy to add a .BTF section */
		snprintf(tmp_fn, sizeof(tmp_fn), "%s.btf", filename);
		close(fd);
		fd = creat(tmp_fn, S_IRUSR | S_IWUSR);
		if (fd == -1) {
			fprintf(stderr, "%s: open(%s) failed!\n", __func__,
				tmp_fn);
			goto out;
		}

		if (write(fd, raw_btf_data, raw_btf_size) != raw_btf_size) {
			fprintf(stderr, "%s: write of %d bytes to '%s' failed: %d!\n",
				__func__, raw_btf_size, tmp_fn, errno);
			goto unlink;
		}

		snprintf(add_section, sizeof(add_section), "%s=%s",
			 btf_secname, tmp_fn);

		if (!objcopy) {
			int rc = exec_objcopy("llvm-objcopy",
					      add_section, filename);
			if (rc == 0)
				goto success;

			if (rc != -ENOENT) {
				fprintf(stderr, "%s: failed to add %s section to '%s'\n",
					__func__, btf_secname, filename);
				goto unlink;
			}

			objcopy = "objcopy";
		}

		if (exec_objcopy(objcopy, add_section, filename)) {
			fprintf(stderr, "%s: failed to add %s section to '%s'\n",
				__func__, btf_secname, filename);
			goto unlink;
		}
	success:
		err = 0;
	unlink:
		unlink(tmp_fn);
	}

out:
	if (fd != -1)
		close(fd);
	if (elf)
		elf_end(elf);
	return err;
}

/* Returns if `sym` points to a kfunc set */
static int is_sym_kfunc_set(GElf_Sym *sym, const char *name, Elf_Data *idlist, size_t idlist_addr)
{
	void *ptr = idlist->d_buf;
	struct btf_id_set8 *set;
	ptrdiff_t off;

	/* kfuncs are only found in BTF_SET8's */
	if (!strstarts(name, BTF_ID_SET8_PFX))
		return false;

	off = sym->st_value - idlist_addr;
	if (off < 0 || (size_t)off + sizeof(*set) > idlist->d_size) {
		fprintf(stderr, "%s: symbol '%s' out of bounds\n", __func__, name);
		return false;
	}

	/* Check the set8 flags to see if it was marked as kfunc */
	set = ptr + off;
	return set->flags & BTF_SET8_KFUNCS;
}

/*
 * Parse BTF_ID symbol and return the func name.
 *
 * Returns:
 *	Caller-owned string containing func name if successful.
 *	NULL if !func or on error.
 */
static char *get_func_name(const char *sym)
{
	char *func, *end;

	/* Example input: __BTF_ID__func__vfs_close__1
	 *
	 * The goal is to strip the prefix and suffix such that we only
	 * return vfs_close.
	 */

	if (!strstarts(sym, BTF_ID_FUNC_PFX))
		return NULL;

	/* Strip prefix and handle malformed input such as  __BTF_ID__func___ */
	const char *func_sans_prefix = sym + sizeof(BTF_ID_FUNC_PFX) - 1;
	if (!strstr(func_sans_prefix, "__"))
                return NULL;

	func = strdup(func_sans_prefix);
	if (!func)
		return NULL;

	/* Strip suffix */
	end = strrchr(func, '_');
	if (!end || *(end - 1) != '_') {
		free(func);
		return NULL;
	}
	*(end - 1) = '\0';

	return func;
}

static int btf_encoder__collect_kfuncs(struct btf_encoder *encoder)
{
	const char *filename = encoder->source_filename;
	struct gobuffer btf_kfunc_ranges = {};
	Elf_Data *symbols = NULL;
	Elf_Data *idlist = NULL;
	Elf_Scn *symscn = NULL;
	int symbols_shndx = -1;
	size_t idlist_addr = 0;
	int fd = -1, err = -1;
	int idlist_shndx = -1;
	size_t strtabidx = 0;
	Elf_Scn *scn = NULL;
	Elf *elf = NULL;
	GElf_Shdr shdr;
	size_t strndx;
	char *secname;
	int nr_syms;
	int i = 0;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		fprintf(stderr, "Cannot open %s\n", filename);
		goto out;
	}

	if (elf_version(EV_CURRENT) == EV_NONE) {
		elf_error("Cannot set libelf version");
		goto out;
	}

	elf = elf_begin(fd, ELF_C_READ_MMAP, NULL);
	if (elf == NULL) {
		elf_error("Cannot update ELF file");
		goto out;
	}

	/* Locate symbol table and .BTF_ids sections */
	if (elf_getshdrstrndx(elf, &strndx) < 0)
		goto out;

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		Elf_Data *data;

		i++;
		if (!gelf_getshdr(scn, &shdr)) {
			elf_error("Failed to get ELF section(%d) hdr", i);
			goto out;
		}

		secname = elf_strptr(elf, strndx, shdr.sh_name);
		if (!secname) {
			elf_error("Failed to get ELF section(%d) hdr name", i);
			goto out;
		}

		if (shdr.sh_type == SHT_SYMTAB) {
			data = elf_getdata(scn, 0);
			if (!data) {
				elf_error("Failed to get ELF section(%d) data", i);
				goto out;
			}

			symbols_shndx = i;
			symscn = scn;
			symbols = data;
			strtabidx = shdr.sh_link;
		} else if (!strcmp(secname, BTF_IDS_SECTION)) {
			/* .BTF_ids section consists of uint32_t elements,
			 * and thus might need byte order conversion.
			 * However, it has type PROGBITS, hence elf_getdata()
			 * won't automatically do the conversion.
			 * Use elf_getdata_rawchunk() instead,
			 * ELF_T_WORD tells it to do the necessary conversion.
			 */
			data = elf_getdata_rawchunk(elf, shdr.sh_offset, shdr.sh_size, ELF_T_WORD);
			if (!data) {
				elf_error("Failed to get %s ELF section(%d) data",
					  BTF_IDS_SECTION, i);
				goto out;
			}

			idlist_shndx = i;
			idlist_addr = shdr.sh_addr;
			idlist = data;
		}
	}

	/* Cannot resolve symbol or .BTF_ids sections. Nothing to do. */
	if (symbols_shndx == -1 || idlist_shndx == -1) {
		err = 0;
		goto out;
	}

	if (!gelf_getshdr(symscn, &shdr)) {
		elf_error("Failed to get ELF symbol table header");
		goto out;
	}
	nr_syms = shdr.sh_size / shdr.sh_entsize;

	/* First collect all kfunc set ranges.
	 *
	 * Note we choose not to sort these ranges and accept a linear
	 * search when doing lookups. Reasoning is that the number of
	 * sets is ~O(100) and not worth the additional code to optimize.
	 */
	for (i = 0; i < nr_syms; i++) {
		struct btf_kfunc_set_range range = {};
		const char *name;
		GElf_Sym sym;

		if (!gelf_getsym(symbols, i, &sym)) {
			elf_error("Failed to get ELF symbol(%d)", i);
			goto out;
		}

		if (sym.st_shndx != idlist_shndx)
			continue;

		name = elf_strptr(elf, strtabidx, sym.st_name);
		if (name == NULL || !is_sym_kfunc_set(&sym, name, idlist, idlist_addr))
			continue;

		range.start = sym.st_value;
		range.end = sym.st_value + sym.st_size;
		gobuffer__add(&btf_kfunc_ranges, &range, sizeof(range));
	}

	/* Now inject BTF with kfunc decl tag for detected kfuncs */
	for (i = 0; i < nr_syms; i++) {
		const struct btf_kfunc_set_range *ranges;
		const struct btf_id_and_flag *pair;
		struct elf_function *elf_fn;
		unsigned int ranges_cnt;
		char *func, *name;
		ptrdiff_t off;
		GElf_Sym sym;
		bool found;
		unsigned int j;

		if (!gelf_getsym(symbols, i, &sym)) {
			elf_error("Failed to get ELF symbol(%d)", i);
			goto out;
		}

		if (sym.st_shndx != idlist_shndx)
			continue;

		name = elf_strptr(elf, strtabidx, sym.st_name);
		if (name == NULL)
			continue;
		func = get_func_name(name);
		if (!func)
			continue;

		/* Check if function belongs to a kfunc set */
		ranges = gobuffer__entries(&btf_kfunc_ranges);
		ranges_cnt = gobuffer__nr_entries(&btf_kfunc_ranges);
		found = false;
		for (j = 0; j < ranges_cnt; j++) {
			size_t addr = sym.st_value;

			if (ranges[j].start <= addr && addr < ranges[j].end) {
				found = true;
				off = addr - idlist_addr;
				if (off < 0 || off + sizeof(*pair) > idlist->d_size) {
					fprintf(stderr, "%s: kfunc '%s' offset outside section '%s'\n",
						__func__, func, BTF_IDS_SECTION);
					free(func);
					goto out;
				}
				pair = idlist->d_buf + off;
				break;
			}
		}
		if (!found) {
			free(func);
			continue;
		}

		elf_fn = btf_encoder__find_function(encoder, func);
		if (elf_fn) {
			elf_fn->kfunc = true;
			elf_fn->kfunc_flags = pair->flags;
		}
		free(func);
	}

	err = 0;
out:
	__gobuffer__delete(&btf_kfunc_ranges);
	if (elf)
		elf_end(elf);
	if (fd != -1)
		close(fd);
	return err;
}

int btf_encoder__encode(struct btf_encoder *encoder, struct conf_load *conf)
{
	int err;
	size_t shndx;

	err = btf_encoder__add_saved_funcs(encoder, conf->skip_encoding_btf_inconsistent_proto);
	if (err < 0)
		return err;
	if (encoder->loc_states.cnt) {
		err = btf_encoder__add_locsec(encoder);
		if (err)
			return err;
	}

	for (shndx = 1; shndx < encoder->seccnt; shndx++)
		if (gobuffer__size(&encoder->secinfo[shndx].secinfo))
			btf_encoder__add_datasec(encoder, shndx);

	/* Empty file, nothing to do, so... done! */
	if (btf__type_cnt(encoder->btf) == 1)
		return 0;

	if (btf__dedup(encoder->btf, NULL)) {
		fprintf(stderr, "%s: btf__dedup failed!\n", __func__);
		return -1;
	}
	if (encoder->raw_output) {
		err = btf_encoder__write_raw_file(encoder);
	} else {
		/* non-embedded libbpf may not have btf__distill_base() or a
		 * definition of BTF_BASE_ELF_SEC, so conditionally compile
		 * distillation code.  Like other --btf_features, it will
		 * silently ignore the feature request if libbpf does not
		 * support it.
		 */
		if (encoder->gen_distilled_base) {
			struct btf *btf = NULL, *distilled_base = NULL;

			if (!btf__distill_base) {
				fprintf(stderr, "btf__distill_base is not available, is libbpf < 1.5?\n");
				return -ENOTSUP;
			}

			if (btf__distill_base(encoder->btf, &distilled_base, &btf) < 0) {
				fprintf(stderr, "could not generate distilled base BTF: %s\n",
					strerror(errno));
				return -1;
			}
			err = btf_encoder__write_elf(encoder, btf, BTF_ELF_SEC);
			if (!err)
				err = btf_encoder__write_elf(encoder, distilled_base, BTF_BASE_ELF_SEC);
			btf__free(btf);
			btf__free(distilled_base);
			return err;
		}
		err = btf_encoder__write_elf(encoder, encoder->btf, BTF_ELF_SEC);
	}

	elf_functions_list__clear(&encoder->elf_functions_list);
	return err;
}

static inline int elf_function__push_sym(struct elf_function *func, struct elf_function_sym *sym) {
	struct elf_function_sym *tmp;

	if (func->sym_cnt)
		tmp = realloc(func->syms, (func->sym_cnt + 1) * sizeof(func->syms[0]));
	else
		tmp = calloc(sizeof(func->syms[0]), 1);

	if (!tmp)
		return -ENOMEM;

	func->syms = tmp;
	func->syms[func->sym_cnt] = *sym;
	func->sym_cnt++;

	return 0;
}

static int elf_functions__collect(struct elf_functions *functions)
{
	uint32_t nr_symbols = elf_symtab__nr_symbols(functions->symtab);
	struct elf_function_sym func_sym;
	struct elf_function *func, *tmp;
	const char *sym_name, *suffix;
	Elf32_Word sym_sec_idx;
	int err = 0, i, j;
	uint32_t core_id;
	GElf_Sym sym;

	/* We know that number of functions is less than number of symbols,
	 * so we can overallocate temporarily.
	 */
	functions->entries = calloc(nr_symbols, sizeof(*functions->entries));
	if (!functions->entries) {
		err = -ENOMEM;
		goto out_free;
	}

	/* First, collect an elf_function for each GElf_Sym
	 * Where func->name is without a suffix
	 */
	functions->cnt = 0;
	elf_symtab__for_each_symbol_index(functions->symtab, core_id, sym, sym_sec_idx) {

		if (elf_sym__type(&sym) != STT_FUNC)
			continue;

		sym_name = elf_sym__name(&sym, functions->symtab);
		if (!sym_name)
			continue;

		suffix = strchr(sym_name, '.');
		if (str_contains_non_fn_suffix(sym_name))
			continue;

		func = &functions->entries[functions->cnt];
		if (suffix)
			func->name = strndup(sym_name, suffix - sym_name);
		else
			func->name = strdup(sym_name);

		if (!func->name) {
			err = -ENOMEM;
			goto out_free;
		}

		func_sym.name = sym_name;
		func_sym.addr = sym.st_value;

		err = elf_function__push_sym(func, &func_sym);
		if (err)
			goto out_free;

		functions->cnt++;
	}

	/* At this point functions->entries is an unordered array of elf_function
	 * each having a name (without a suffix) and a single elf_function_sym (maybe with suffix)
	 * Now let's sort this table by name.
	 */
	if (functions->cnt) {
		qsort(functions->entries, functions->cnt, sizeof(*functions->entries), elf_function__name_cmp);
	} else {
		err = 0;
		goto out_free;
	}

	/* Finally dedup by name, transforming { name -> syms[1] } entries into { name -> syms[n] } */
	i = 0;
	j = 1;
	for (j = 1; j < functions->cnt; j++) {
		struct elf_function *a = &functions->entries[i];
		struct elf_function *b = &functions->entries[j];

		if (!strcmp(a->name, b->name)) {
			elf_function__push_sym(a, &b->syms[0]);
			elf_function__clear(b);
		} else {
			// at this point all syms for `a` have been collected
			// check for ambiguous addresses before moving on
			a->ambiguous_addr = elf_function__has_ambiguous_address(a);
			i++;
			if (i != j)
				functions->entries[i] = functions->entries[j];
		}
	}

	functions->cnt = i + 1;

	/* Reallocate to the exact size */
	tmp = realloc(functions->entries, functions->cnt * sizeof(struct elf_function));
	if (tmp) {
		functions->entries = tmp;
	} else {
		fprintf(stderr, "could not reallocate memory for elf_functions table\n");
		err = -ENOMEM;
		goto out_free;
	}

	return 0;

out_free:
	free(functions->entries);
	functions->entries = NULL;
	functions->cnt = 0;
	return err;
}

static bool ftype__has_arg_names(const struct ftype *ftype)
{
	struct parameter *param;

	ftype__for_each_parameter(ftype, param) {
		if (parameter__name(param) == NULL)
			return false;
	}
	return true;
}

static size_t get_elf_section(struct btf_encoder *encoder, uint64_t addr)
{
	/* Start at index 1 to ignore initial SHT_NULL section */
	for (size_t i = 1; i < encoder->seccnt; i++) {
		/* Variables are only present in PROGBITS or NOBITS (.bss) */
		if (!(encoder->secinfo[i].type == SHT_PROGBITS ||
		     encoder->secinfo[i].type == SHT_NOBITS))
			continue;
		/* Variables are only present in runtime allocated sections. */
		if (!(encoder->secinfo[i].flags & SHF_ALLOC))
			continue;

		if (encoder->secinfo[i].addr <= addr &&
		    (addr - encoder->secinfo[i].addr) < encoder->secinfo[i].sz)
			return i;
	}
	return 0;
}

/*
 * Filter out variables / symbol names with common prefixes and no useful
 * values. Prefixes should be added sparingly, and it should be objectively
 * obvious that they are not useful.
 */
static bool filter_name(const char *name)
{
	static const struct { char *s; size_t len; } skip[] = {
		#define X(str) {str, sizeof(str) - 1}
		X("__UNIQUE_ID"),
		X("__tpstrtab_"),
		X("__exitcall_"),
		X("__gendwarfksyms_ptr_"),
		X("__func_stack_frame_non_standard_")
		#undef X
	};

	if (*name != '_')
		return false;

	for (size_t i = 0; i < ARRAY_SIZE(skip); i++) {
		if (strncmp(name, skip[i].s, skip[i].len) == 0)
			return true;
	}
	return false;
}

bool variable_in_sec(struct btf_encoder *encoder, const char *name, size_t shndx)
{
	uint32_t sym_sec_idx;
	uint32_t core_id;
	GElf_Sym sym;

	elf_symtab__for_each_symbol_index(encoder->symtab, core_id, sym, sym_sec_idx) {
		const char *sym_name;

		if (sym_sec_idx != shndx || elf_sym__type(&sym) != STT_OBJECT)
			continue;
		sym_name = elf_sym__name(&sym, encoder->symtab);
		if (!sym_name)
			continue;
		if (strcmp(name, sym_name) == 0)
			return true;
	}
	return false;
}

static bool variable_has_composite_location(const struct variable *var)
{
	const struct location *loc = &var->location;

	for (size_t i = 0; i < loc->exprlen; i++) {
		if (loc->expr[i].atom == DW_OP_piece ||
		    loc->expr[i].atom == DW_OP_bit_piece)
			return true;
	}

	return false;
}

static int btf_encoder__encode_cu_variables(struct btf_encoder *encoder)
{
	struct cu *cu = encoder->cu;
	uint32_t core_id;
	struct tag *pos;
	int err = -1;

	if (!encoder->symtab)
		return 0;

	if (encoder->verbose)
		printf("search cu '%s' for percpu global variables.\n", cu->name);

	cu__for_each_variable(cu, core_id, pos) {
		struct variable *var = tag__variable(pos);
		uint32_t type, linkage;
		const char *name;
		struct llvm_annotation *annot;
		const struct tag *tag;
		size_t shndx, size;
		uint64_t addr;
		int id;

		/* Skip incomplete (non-defining) declarations */
		if (var->declaration && !var->spec)
			continue;

		/*
		 * top_level: indicates that the variable is declared at the top
		 *   level of the CU, and thus it is globally scoped.
		 * artificial: indicates that the variable is a compiler-generated
		 *   "fake" variable that doesn't appear in the source.
		 * scope: set by pahole to indicate the type of storage the
		 *   variable has. GLOBAL indicates it is stored in static
		 *   memory (as opposed to a stack variable or register)
		 *
		 * Some variables are "top_level" but not GLOBAL:
		 *   e.g. current_stack_pointer, which is a register variable,
		 *   despite having global CU-declarations. We don't want that,
		 *   since no code could actually find this variable.
		 * Some variables are GLOBAL but not top_level:
		 *   e.g. function static variables
		 */
		if (!var->top_level || var->artificial || var->scope != VSCOPE_GLOBAL)
			continue;

		/* BTF cannot describe composite variable locations */
		if (variable_has_composite_location(var))
			continue;

		/* addr has to be recorded before we follow spec */
		addr = var->ip.addr;

		/* Get the ELF section info for the variable */
		shndx = get_elf_section(encoder, addr);
		if (!shndx || shndx >= encoder->seccnt || !encoder->secinfo[shndx].include)
			continue;

		/* Convert addr to section relative */
		addr -= encoder->secinfo[shndx].addr;

		/* DWARF specification reference should be followed, because
		 * information like the name & type may not be present on var */
		if (var->spec)
			var = var->spec;

		name = variable__name(var);
		if (!name)
			continue;

		if (filter_name(name))
			continue;

		/* A 0 address may be in a "discard" section; DWARF provides
		 * location information with address 0 for such variables.
		 * Ensure the variable really is in this section by checking
		 * the ELF symtab.
		 */
		if (addr == 0 && !variable_in_sec(encoder, name, shndx))
			continue;
		/* Check for invalid BTF names */
		if (!btf_name_valid(name)) {
			dump_invalid_symbol("Found invalid variable name when encoding btf",
					    name, encoder->verbose, encoder->force);
			if (encoder->force)
				continue;
			else
				return -1;
		}

		if (var->ip.tag.type == 0) {
			fprintf(stderr, "error: found variable '%s' in CU '%s' that has void type\n",
				name, cu->name);
			if (encoder->force)
				continue;
			err = -1;
			break;
		}

		tag = cu__type(cu, var->ip.tag.type);
		size = tag__size(tag, cu);
		if (size == 0 || size > UINT32_MAX) {
			if (encoder->verbose)
				fprintf(stderr, "Ignoring %s-sized variable '%s'...\n",
					size == 0 ? "zero" : "over", name);
			continue;
		}
		if (addr > UINT32_MAX) {
			if (encoder->verbose)
				fprintf(stderr, "Ignoring variable '%s' - its offset %" PRIu64 " doesn't fit in a u32\n",
					name, addr);
			continue;
		}

		type = btf_encoder__tag_type(encoder, var->ip.tag.type);
		linkage = var->external ? BTF_VAR_GLOBAL_ALLOCATED : BTF_VAR_STATIC;

		if (encoder->verbose) {
			printf("Variable '%s' from CU '%s' at address 0x%" PRIx64 " encoded\n",
			       name, cu->name, addr);
		}

		/* add a BTF_KIND_VAR in encoder->types */
		id = btf_encoder__add_var(encoder, type, name, linkage);
		if (id < 0) {
			fprintf(stderr, "error: failed to encode variable '%s' at addr 0x%" PRIx64 "\n",
			        name, addr);
			goto out;
		}

		list_for_each_entry(annot, &var->annots, node) {
			int tag_type_id = btf_encoder__add_decl_tag(encoder, annot->value, id, annot->component_idx);
			if (tag_type_id < 0) {
				fprintf(stderr, "error: failed to encode tag '%s' to variable '%s' with component_idx %d\n",
					annot->value, name, annot->component_idx);
				goto out;
			}
		}

		/*
		 * Add the variable to the secinfo for the section it appears in.
		 * Later we will generate a BTF_VAR_DATASEC for all any section with
		 * an encoded variable.
		 */
		id = btf_encoder__add_var_secinfo(encoder, shndx, id, (uint32_t)addr, (uint32_t)size);
		if (id < 0) {
			fprintf(stderr, "error: failed to encode section info for variable '%s' at addr 0x%" PRIx64 "\n",
				name, addr);
			goto out;
		}
	}

	err = 0;
out:
	return err;
}

/* Needed for older libbpf to support weak declaration of btf__new_empty_opts() */
#ifndef btf_new_opts__last_field
struct btf_new_opts {
	size_t sz;
	struct btf *base_btf;
	bool add_layout;
	size_t:0;
};
#endif

struct btf_encoder *btf_encoder__new(struct cu *cu, const char *detached_filename, struct btf *base_btf, bool verbose, struct conf_load *conf_load)
{
	struct btf_encoder *encoder = zalloc(sizeof(*encoder));
	struct elf_functions *funcs = NULL;

	if (encoder) {
		INIT_LIST_HEAD(&encoder->elf_functions_list);
		encoder->cu = cu;
		encoder->raw_output = detached_filename != NULL;
		encoder->source_filename = strdup(cu->filename);
		encoder->filename = strdup(encoder->raw_output ? detached_filename : cu->filename);
		if (encoder->source_filename == NULL || encoder->filename == NULL)
			goto out_delete;

		if (btf__new_empty_opts) {
			LIBBPF_OPTS(btf_new_opts, opts);

			/* only add layout to base BTF; no need to repeat for split. */
			opts.add_layout = !base_btf && conf_load->btf_gen_layout;
			opts.base_btf = base_btf;
			encoder->btf = btf__new_empty_opts(&opts);
		} else {
			encoder->btf = btf__new_empty_split(base_btf);
		}
		if (encoder->btf == NULL)
			goto out_delete;

		encoder->force		 = conf_load->btf_encode_force;
		encoder->gen_floats	 = conf_load->btf_gen_floats;
		encoder->skip_encoding_decl_tag	 = conf_load->skip_encoding_btf_decl_tag;
		encoder->tag_kfuncs	 = conf_load->btf_decl_tag_kfuncs;
		encoder->gen_distilled_base = conf_load->btf_gen_distilled_base;
		encoder->encode_attributes = conf_load->btf_attributes;
		encoder->true_signature = conf_load->true_signature && cu->param_loc_supported;
		encoder->verbose	 = verbose;
		encoder->has_index_type  = false;
		encoder->need_index_type = false;
		encoder->array_index_id  = 0;
		encoder->encode_vars = 0;

		if (!conf_load->skip_encoding_btf_vars)
			encoder->encode_vars |= BTF_VAR_PERCPU;
		if (conf_load->encode_btf_global_vars)
			encoder->encode_vars |= BTF_VAR_GLOBAL;

		funcs = btf_encoder__elf_functions(encoder);
		if (!funcs)
			goto out_delete;

		encoder->symtab = funcs->symtab;

		/* Start with funcs->cnt. The array may grow in btf_encoder__alloc_func_state() */
		encoder->func_states.array = zalloc(sizeof(*encoder->func_states.array) * funcs->cnt);
		if (encoder->func_states.array == NULL && funcs->cnt > 0)
			goto out_delete;
		encoder->func_states.cap = funcs->cnt;
		encoder->func_states.cnt = 0;

		GElf_Ehdr ehdr;

		if (gelf_getehdr(cu->elf, &ehdr) == NULL) {
			if (encoder->verbose)
				elf_error("cannot get ELF header");
			goto out_delete;
		}

		switch (ehdr.e_ident[EI_DATA]) {
		case ELFDATA2LSB:
			btf__set_endianness(encoder->btf, BTF_LITTLE_ENDIAN);
			break;
		case ELFDATA2MSB:
			btf__set_endianness(encoder->btf, BTF_BIG_ENDIAN);
			break;
		default:
			fprintf(stderr, "%s: unknown ELF endianness.\n", __func__);
			goto out_delete;
		}

		/* index the ELF sections for later lookup */

		GElf_Shdr shdr;
		size_t shndx;
		if (elf_getshdrnum(cu->elf, &encoder->seccnt))
			goto out_delete;
		encoder->secinfo = calloc(encoder->seccnt, sizeof(*encoder->secinfo));
		if (!encoder->secinfo) {
			fprintf(stderr, "%s: error allocating memory for %zu ELF sections\n",
				__func__, encoder->seccnt);
			goto out_delete;
		}

		bool found_percpu = false;
		uint64_t addr_base = UINT64_MAX;
		for (shndx = 0; shndx < encoder->seccnt; shndx++) {
			const char *secname = NULL;
			Elf_Scn *sec = elf_section_by_idx(cu->elf, &shdr, shndx, &secname);
			if (!sec)
				goto out_delete;
			encoder->secinfo[shndx].addr = shdr.sh_addr;
			encoder->secinfo[shndx].sz = shdr.sh_size;
			encoder->secinfo[shndx].flags = shdr.sh_flags;
			encoder->secinfo[shndx].name = secname;
			encoder->secinfo[shndx].type = shdr.sh_type;
			if ((shdr.sh_flags & SHF_ALLOC) && shdr.sh_addr < addr_base)
				addr_base = shdr.sh_addr;

			if (encoder->encode_vars & BTF_VAR_GLOBAL)
				encoder->secinfo[shndx].include = true;

			if (secname != NULL && strcmp(secname, PERCPU_SECTION) == 0) {
				found_percpu = true;
				if (encoder->encode_vars & BTF_VAR_PERCPU)
					encoder->secinfo[shndx].include = true;
			}
		}

		encoder->addr_base = addr_base == UINT64_MAX ? 0 : addr_base;
		encoder->is_rel = ehdr.e_type == ET_REL;

		if (!found_percpu && encoder->verbose)
			printf("%s: '%s' doesn't have '%s' section\n", __func__, cu->filename, PERCPU_SECTION);

		/*
		 * Mark kfuncs before any function state is saved, so
		 * btf_encoder__save_func() keeps their source prototypes.
		 * Needed even without decl_tag_kfuncs, which only controls
		 * the decl tags.
		 */
		if (btf_encoder__collect_kfuncs(encoder))
			goto out_delete;

		if (encoder->verbose)
			printf("File %s:\n", cu->filename);
	}

	return encoder;

out_delete:
	btf_encoder__delete(encoder);
	return NULL;
}

void btf_encoder__delete(struct btf_encoder *encoder)
{
	size_t shndx;

	if (encoder == NULL)
		return;

	if (encoder->secinfo) {
		for (shndx = 0; shndx < encoder->seccnt; shndx++)
			__gobuffer__delete(&encoder->secinfo[shndx].secinfo);
		free(encoder->secinfo);
	}
	zfree(&encoder->filename);
	zfree(&encoder->source_filename);
	btf__free(encoder->btf);
	encoder->btf = NULL;

	elf_functions_list__clear(&encoder->elf_functions_list);

	btf_encoder__delete_func_states(&encoder->func_states);
	btf_encoder__delete_func_states(&encoder->loc_states);

	free(encoder);
}

static bool ftype__has_uncertain_arg_loc(struct cu *cu, struct ftype *ftype)
{
	struct parameter *param;
	int param_idx = 0;

	if (ftype->nr_parms < cu->nr_register_params)
		return false;

	ftype__for_each_parameter(ftype, param) {
		if (param_idx++ < cu->nr_register_params)
			continue;

		struct tag *type = cu__type(cu, param->tag.type);

		if (type == NULL || !tag__is_struct(type))
			continue;

		struct type *ctype = tag__type(type);
		if (ctype->namespace.name == 0)
			continue;

		struct class *class = tag__class(type);

		class__infer_packed_attributes(class, cu);

		if (class->is_packed)
			return true;
	}

	return false;
}

#define BTF_LOC_PARAM_FBREG	0xffffffff

static int btf_encoder__add_loc_param(struct btf_encoder *encoder,
				      struct parameter *param,
				      struct loc_param *lp)
{
	uint8_t size = param->loc_size ?: sizeof(uint64_t);
	uint64_t base = encoder->addr_base;
	uint64_t value;

	memset(lp, 0, sizeof(*lp));
	if ((param->loc_const_value || param->has_const_value) && param->loc_size) {
		/* The loader currently retains at most one 64-bit constant value. */
		if (size > sizeof(value))
			return 0;
		value = param->loc_value;
		lp->size = size;
		lp->flags = BTF_LOC_PARAM_CONST;
		if (param->loc_addr) {
			uint32_t section_idx, section_offset;

			/*
			 * The address is encoded as an offset from the image
			 * base. A relocatable object has no image base, its
			 * sections are loaded separately, so the address is
			 * encoded as an offset in its section and the section
			 * name is stored in the LOC_PARAM name.
			 */
			if (encoder->is_rel) {
				if (!btf_encoder__addr_to_section(encoder, value, SHF_ALLOC,
								  &section_idx,
								  &section_offset)) {
					memset(lp, 0, sizeof(*lp));
					return 0;
				}
				lp->section_idx = section_idx;
				value = section_offset;
			} else {
				if (value < base) {
					memset(lp, 0, sizeof(*lp));
					return 0;
				}
				value -= base;
			}
			lp->flags |= BTF_LOC_PARAM_ADDR;
		}
		if (param->loc_signed)
			lp->flags |= BTF_LOC_PARAM_SIGNED;
		lp->values[lp->nvalues++] = value;
		if (lp->size > sizeof(uint32_t))
			lp->values[lp->nvalues++] = value >> 32;
		return 1;
	}
	if (param->loc_reg >= DW_OP_reg0 && param->loc_reg2 >= DW_OP_reg0) {
		lp->size = size;
		lp->flags = BTF_LOC_PARAM_REG;
		lp->values[lp->nvalues++] = param->loc_reg - DW_OP_reg0;
		lp->values[lp->nvalues++] = param->loc_reg2 - DW_OP_reg0;
		return 1;
	}
	if (param->loc_reg >= DW_OP_reg0) {
		lp->size = size;
		lp->flags = BTF_LOC_PARAM_REG;
		if (param->loc_deref)
			lp->flags |= BTF_LOC_PARAM_DEREF;
		lp->values[lp->nvalues++] = param->loc_reg - DW_OP_reg0;
		if (param->loc_offset) {
			lp->flags |= BTF_LOC_PARAM_OFFSET | BTF_LOC_PARAM_SIGNED;
			lp->values[lp->nvalues++] = param->loc_offset;
		}
		return 1;
	}
	if (param->loc_stack) {
		lp->size = size;
		lp->flags = BTF_LOC_PARAM_REG;
		if (param->loc_deref)
			lp->flags |= BTF_LOC_PARAM_DEREF;
		lp->values[lp->nvalues++] = BTF_LOC_PARAM_FBREG;
		if (param->loc_offset) {
			lp->flags |= BTF_LOC_PARAM_OFFSET | BTF_LOC_PARAM_SIGNED;
			lp->values[lp->nvalues++] = param->loc_offset;
		}
		return 1;
	}
	return 0;
}

/*
 * Find the section with all the @flags set that @addr belongs to and
 * the offset of @addr in that section.
 */
static bool btf_encoder__addr_to_section(struct btf_encoder *encoder,
					 Dwarf_Addr addr, uint64_t flags,
					 uint32_t *section_idx,
					 uint32_t *section_offset)
{
	Dwarf_Addr offset, bias;
	Elf_Scn *section;
	GElf_Ehdr ehdr;
	size_t idx;

	/*
	 * DWFL accounts for ET_REL relocations and identifies the actual
	 * section for ET_EXEC inputs.
	 */
	offset = addr;
	section = dwfl_module_address_section(encoder->cu->dwfl, &offset, &bias);
	idx = section ? elf_ndxscn(section) : 0;
	if (idx && idx < encoder->seccnt &&
	    (encoder->secinfo[idx].flags & flags) == flags &&
	    offset <= UINT32_MAX)
		goto found;

	/*
	 * DWARF PCs in ET_DYN files are link-time addresses, whereas DWFL
	 * expects runtime addresses. Match PIE and shared-object addresses
	 * directly against their ELF sections instead.
	 */
	if (gelf_getehdr(encoder->cu->elf, &ehdr) == NULL ||
	    ehdr.e_type != ET_DYN)
		return false;

	idx = get_elf_section(encoder, addr);
	if (!idx || (encoder->secinfo[idx].flags & flags) != flags)
		return false;

	offset = addr - encoder->secinfo[idx].addr;
	if (offset > UINT32_MAX)
		return false;
found:
	*section_idx = idx;
	*section_offset = offset;
	return true;
}

/* Inlined instances are located in executable sections. */
static bool btf_encoder__inline_addr_to_section(struct btf_encoder *encoder,
						Dwarf_Addr addr,
						uint32_t *section_idx,
						uint32_t *section_offset)
{
	return btf_encoder__addr_to_section(encoder, addr, SHF_EXECINSTR,
					    section_idx, section_offset);
}

static int btf_encoder__add_inline_expansion(struct btf_encoder *encoder,
					     struct inline_expansion *ie)
{
	struct ftype *ftype;
	struct loc *loc;
	struct parameter *param;
	uint32_t section_idx, section_offset;
	int err;

	if (!ie->function || !ie->name ||
	    !btf_encoder__inline_addr_to_section(encoder, ie->ip.addr,
						 &section_idx, &section_offset))
		return 0;
	ftype = &ie->function->proto;
	loc = calloc(1, sizeof(*loc));
	if (!loc)
		return -ENOMEM;
	loc->name = strdup(ie->name);
	if (!loc->name) {
		err = -ENOMEM;
		goto out;
	}
	loc->section_idx = section_idx;
	loc->section_offset = section_offset;
	loc->nparams = ftype->nr_parms + (ftype->unspec_parms ? 1 : 0);
	loc->params = calloc(loc->nparams ? loc->nparams : 1, sizeof(*loc->params));
	if (!loc->params) {
		err = -ENOMEM;
		goto out;
	}
	inline_expansion__for_each_parameter(ie, param) {
		if (param->idx < loc->nparams)
			btf_encoder__add_loc_param(encoder, param,
						   &loc->params[param->idx]);
	}
	err = btf_encoder__save_func(encoder, ie->function, NULL, loc);
	loc = NULL; /* save_func owns loc after this point, including on error */
	if (!err)
		return 0;
out:
	loc__delete(loc);
	return err;
}

static int btf_encoder__loc_state_cmp(const void *a, const void *b)
{
	const struct btf_encoder_func_state *sa = a;
	const struct btf_encoder_func_state *sb = b;
	const struct loc *la = sa->loc;
	const struct loc *lb = sb->loc;

	if (la->section_idx != lb->section_idx)
		return la->section_idx < lb->section_idx ? -1 : 1;
	if (la->section_offset != lb->section_offset)
		return la->section_offset < lb->section_offset ? -1 : 1;
	return 0;
}

static int btf_encoder__add_locsec(struct btf_encoder *encoder)
{
	struct btf_encoder_func_state *states = encoder->loc_states.array;
	uint32_t section_idx = UINT32_MAX;
	int err, id;

	if (!encoder->loc_states.cnt)
		return 0;
	if (!btf__add_loc_param || !btf__add_loc_param_value || !btf__add_loc_proto ||
	    !btf__add_loc_proto_param || !btf__add_locsec || !btf__add_locsec_loc)
		return -ENOTSUP;
	qsort(states, encoder->loc_states.cnt, sizeof(*states), btf_encoder__loc_state_cmp);
	for (int i = 0; i < encoder->loc_states.cnt; i++) {
		struct loc *loc = states[i].loc;
		int *param_ids = calloc(loc->nparams ? loc->nparams : 1, sizeof(*param_ids));
		int proto;

		if (!param_ids)
			return -ENOMEM;
		proto = btf_encoder__add_func_proto_for_state(encoder, &states[i]);
		if (proto < 0) {
			free(param_ids);
			return proto;
		}
		loc->func_id = btf__add_func(encoder->btf, loc->name, BTF_FUNC_STATIC, proto);
		if (loc->func_id < 0) {
			free(param_ids);
			return loc->func_id;
		}
		for (uint16_t j = 0; j < loc->nparams; j++) {
			struct loc_param *p = &loc->params[j];
			int name_off = 0;

			/* A zero id in LOC_PROTO represents unavailable location data. */
			if (!p->size)
				continue;
			/* Add the string first, new type must stay the last one. */
			if (p->section_idx) {
				name_off = btf__add_str(encoder->btf,
							encoder->secinfo[p->section_idx].name);
				if (name_off < 0) {
					free(param_ids);
					return name_off;
				}
			}
			param_ids[j] = btf__add_loc_param(encoder->btf, p->size, p->flags);
			if (param_ids[j] < 0) {
				err = param_ids[j];
				free(param_ids);
				return err;
			}
			/*
			 * The address is relative to the section stored in
			 * the name, there's no libbpf API to set it.
			 */
			if (name_off) {
				struct btf_type *t;

				t = (struct btf_type *)btf__type_by_id(encoder->btf, param_ids[j]);
				t->name_off = name_off;
			}
			for (uint8_t k = 0; k < p->nvalues; k++) {
				err = btf__add_loc_param_value(encoder->btf, p->values[k]);
				if (err < 0) {
					free(param_ids);
					return err;
				}
			}
		}
		loc->loc_proto_id = btf__add_loc_proto(encoder->btf);
		if (loc->loc_proto_id < 0) {
			free(param_ids);
			return loc->loc_proto_id;
		}
		for (uint16_t j = 0; j < loc->nparams; j++) {
			err = btf__add_loc_proto_param(encoder->btf, param_ids[j]);
			if (err < 0) {
				free(param_ids);
				return err;
			}
		}
		free(param_ids);
	}
	for (int i = 0; i < encoder->loc_states.cnt; i++) {
		struct loc *loc = states[i].loc;

		if (loc->section_idx != section_idx) {
			char *name;

			section_idx = loc->section_idx;
			if (asprintf(&name, "inline%s", encoder->secinfo[section_idx].name) < 0)
				return -ENOMEM;
			id = btf__add_locsec(encoder->btf, name);
			free(name);
			if (id < 0)
				return id;
		}
		err = btf__add_locsec_loc(encoder->btf, loc->func_id,
					  loc->loc_proto_id, loc->section_offset);
		if (err < 0)
			return err;
	}
	btf_encoder__delete_func_states(&encoder->loc_states);
	return 0;
}

/*
 * Pre-compute the actual BTF type id for every DWARF core_id.
 *
 * The linear formula   type_id_off + core_id - null_adj   holds only for a
 * strict 1-to-1 DWARF→BTF mapping.  Two things break it:
 *
 *  • Skipped types (DW_TAG_unspecified_type → encode_tag returns 0): each
 *    skipped entry shifts all subsequent BTF ids down by 1.
 *
 *  • Multi-dimensional arrays: one BTF_KIND_ARRAY is emitted per dimension,
 *    so a D-dimensional array occupies D consecutive BTF ids.  The "name" of
 *    the type (the outermost array) lands at base + D - 1, and each inner
 *    array consumed an extra slot, shifting all later ids up.
 *
 * By scanning the types table once before encoding we can fill btf_id_map[]
 * with the correct expected id for every core_id.  btf_encoder__tag_type()
 * then reads the map so that any type reference (struct member, pointer base,
 * typedef chain, …) resolves to the right BTF id even when the referenced
 * type hasn't been encoded yet.
 *
 * Assumes every non-skipped tag appends exactly nr_ids fresh BTF types;
 * no in-CU dedup occurs (dedup is a separate libbpf btf__dedup() pass).
 */
static int btf_encoder__precompute_btf_ids(struct btf_encoder *encoder, struct cu *cu)
{
	uint32_t nr = cu->types_table.nr_entries;
	uint32_t cid, extra = 0, skipped = 0;

	if (!nr)
		return 0;

	encoder->btf_id_map = calloc(nr, sizeof(*encoder->btf_id_map));
	if (!encoder->btf_id_map) {
		fprintf(stderr, "btf_encoder: out of memory for btf_id_map (%u entries)\n", nr);
		return -ENOMEM;
	}
	encoder->btf_id_map_sz = nr;

	/* Mirror cu__for_each_type: valid core_ids are 1 .. nr-1 */
	for (cid = 1; cid < nr; cid++) {
		struct tag *t = cu->types_table.entries[cid];
		uint32_t adj, base;
		int nr_ids;

		if (!t)
			continue;

		nr_ids = tag__nr_btf_ids(t);
		if (nr_ids == 0) {
			skipped++;
			continue;
		}

		adj  = encoder->type_id_null_adj ? encoder->type_id_null_adj[cid] : 0;
		base = encoder->type_id_off + cid - adj - skipped + extra;

		/*
		 * Multi-dim arrays consume nr_ids consecutive BTF slots;
		 * the outermost (the type other entries reference) is the
		 * last one emitted: base + nr_ids - 1.
		 */
		encoder->btf_id_map[cid] = base + (nr_ids - 1);
		extra += nr_ids - 1;
	}

	encoder->btf_id_extra   = extra;
	encoder->btf_id_skipped = skipped;
	return 0;
}

int btf_encoder__encode_cu(struct btf_encoder *encoder, struct cu *cu, struct conf_load *conf_load)
{
	struct llvm_annotation *annot;
	int btf_type_id, tag_type_id;
	struct elf_functions *funcs;
	uint32_t core_id;
	struct function *fn;
	struct inline_expansion *ie;
	struct tag *pos;
	int err = 0;

	encoder->cu = cu;
	funcs = btf_encoder__elf_functions(encoder);
	if (!funcs) {
		err = -1;
		goto out;
	}
	encoder->symtab = funcs->symtab;

	encoder->type_id_off = btf__type_cnt(encoder->btf) - 1;

	/*
	 * NULL holes in types_table occur only with dwz alternate debug
	 * files: dwarf_cu__prune_unreferenced_alt_pus() NULLs entries for
	 * imported partial unit types not referenced by this CU.  This
	 * does not happen in the common kernel BTF case.
	 *
	 * Build a prefix-sum so btf_encoder__tag_type() can translate
	 * types_table indices (small_ids) to dense BTF type IDs.
	 */
	encoder->type_id_null_adj = NULL;
	if (cu->types_table.nr_entries > 0) {
		uint32_t nr = cu->types_table.nr_entries;
		uint32_t *adj = calloc(nr + 1, sizeof(*adj));

		if (adj) {
			uint32_t nulls = 0;

			for (uint32_t i = 1; i < nr; i++) {
				if (cu->types_table.entries[i] == NULL)
					nulls++;
				adj[i] = nulls;
			}
			adj[nr] = nulls;
			if (nulls > 0)
				encoder->type_id_null_adj = adj;
			else
				free(adj);
		} else {
			/* Without the adjustment table, NULL holes would cause
			 * wrong BTF type IDs — fail rather than silently corrupt */
			for (uint32_t i = 1; i < nr; i++) {
				if (cu->types_table.entries[i] == NULL) {
					fprintf(stderr, "btf_encoder: out of memory for type_id_null_adj (%u entries)\n", nr);
					err = -ENOMEM;
					goto out;
				}
			}
		}
	}

	err = btf_encoder__precompute_btf_ids(encoder, cu);
	if (err)
		goto out;

	if (!encoder->has_index_type) {
		/* cu__find_base_type_by_name() takes "type_id_t *id" */
		type_id_t id;
		if (cu__find_base_type_by_name(cu, "int", &id)) {
			encoder->has_index_type = true;
			encoder->array_index_id = btf_encoder__tag_type(encoder, id);
		} else {
			uint32_t nr = cu->types_table.nr_entries;
			uint32_t adj = encoder->type_id_null_adj ? encoder->type_id_null_adj[nr] : 0;

			encoder->has_index_type = false;
			/*
			 * Point past all encoded CU types.  Must account for
			 * NULL holes (adj), skipped DW_TAG_unspecified_type
			 * entries, and extra BTF slots from multi-dim arrays.
			 */
			encoder->array_index_id = encoder->type_id_off + nr - adj
						  - encoder->btf_id_skipped
						  + encoder->btf_id_extra;
		}
	}

	cu__for_each_type(cu, core_id, pos) {
		btf_type_id = btf_encoder__encode_tag(encoder, pos, cu, conf_load);

		if (btf_type_id == 0)
			continue;

		/* Verify actual BTF id matches the pre-computed map entry. */
		if (btf_type_id < 0) {
			fprintf(stderr,
				"%s: error encoding %s (core_id %u): %d\n",
				__func__, dwarf_tag_name(pos->tag), core_id,
				btf_type_id);
			err = -1;
			goto out;
		}
		if (encoder->btf_id_map && core_id < encoder->btf_id_map_sz) {
			uint32_t expected = encoder->btf_id_map[core_id];

			/* Inverse check: precompute expected skip but encode emitted */
			if (!expected) {
				fprintf(stderr,
					"%s: %s unexpected emit, core_id: %u, btf_type_id: %u "
					"(precompute predicted skip)\n",
					__func__, dwarf_tag_name(pos->tag), core_id,
					(uint32_t)btf_type_id);
				err = -1;
				goto out;
			}
			if ((uint32_t)btf_type_id != expected) {
				fprintf(stderr,
					"%s: %s id drift, core_id: %u, expected: %u, got: %u\n",
					__func__, dwarf_tag_name(pos->tag), core_id,
					expected, (uint32_t)btf_type_id);
				err = -1;
				goto out;
			}
		}
	}

	if (encoder->need_index_type && !encoder->has_index_type) {
		struct base_type bt = {};

		bt.name = 0;
		bt.bit_size = 32;
		bt.is_signed = true;
		btf_encoder__add_base_type(encoder, &bt, "int");
		encoder->has_index_type = true;
	}

	cu__for_each_type(cu, core_id, pos) {
		struct namespace *ns;
		const char *tag_name;

		switch (pos->tag) {
		case DW_TAG_structure_type:
			tag_name = "struct";
			break;
		case DW_TAG_union_type:
			tag_name = "union";
			break;
		case DW_TAG_typedef:
			tag_name = "typedef";
			break;
		default:
			continue;
		}

		if (!encoder->btf_id_map ||
		    core_id >= encoder->btf_id_map_sz ||
		    !encoder->btf_id_map[core_id]) {
			if (encoder->verbose)
				fprintf(stderr, "BTF: skipping annotations on unmapped %s (core_id %u)\n",
					tag_name, core_id);
			continue;
		}
		btf_type_id = (int)encoder->btf_id_map[core_id];
		ns = tag__namespace(pos);
		list_for_each_entry(annot, &ns->annots, node) {
			tag_type_id = btf_encoder__add_decl_tag(encoder, annot->value, btf_type_id, annot->component_idx);
			if (tag_type_id < 0) {
				fprintf(stderr, "error: failed to encode tag '%s' to %s '%s' with component_idx %d\n",
					annot->value, tag_name, namespace__name(ns), annot->component_idx);
				goto out;
			}
		}
	}

	cu__for_each_function(cu, core_id, fn) {
		struct elf_function *func = NULL;

		/*
		 * Skip functions that:
		 *   - are marked as declarations
		 *   - do not have full argument names
		 *   - have arguments with uncertain locations, e.g packed
		 *   structs passed by value on stack
		 *   - are not in ftrace list (if it's available)
		 *   - are not external (in case ftrace filter is not available)
		 */
		if (fn->declaration)
			continue;
		if (!ftype__has_arg_names(&fn->proto))
			continue;
		if (funcs->cnt) {
			const char *name;

			name = function__name(fn);
			if (!name)
				continue;

			func = btf_encoder__find_function(encoder, name);
			if (!func) {
				if (encoder->verbose)
					printf("could not find function '%s' in the ELF functions table\n", name);
				continue;
			}
		} else {
			if (!fn->external)
				continue;
		}
		if (!func)
			continue;

		if (ftype__has_uncertain_arg_loc(cu, &fn->proto))
			fn->proto.uncertain_parm_loc = 1;

		err = btf_encoder__save_func(encoder, fn, func, NULL);
		if (err)
			goto out;
	}

	if (conf_load->btf_gen_inlines) {
		cu__for_each_inline_expansion(cu, core_id, ie) {
			if (!ie->name || !ie->function || filter_name(ie->name))
				continue;
			err = btf_encoder__add_inline_expansion(encoder, ie);
			if (err)
				goto out;
		}
	}

	if (encoder->encode_vars)
		err = btf_encoder__encode_cu_variables(encoder);

	if (!err)
		err = LSK__DELETE;
out:
	/*
	 * Safe to free here: btf_encoder__save_func() stores
	 * already-translated BTF type IDs, so the deferred
	 * btf_encoder__add_saved_funcs() path never calls
	 * btf_encoder__tag_type() after this point.
	 */
	zfree(&encoder->type_id_null_adj);
	zfree(&encoder->btf_id_map);
	encoder->btf_id_map_sz = 0;
	encoder->btf_id_extra = 0;
	encoder->btf_id_skipped = 0;
	encoder->cu = NULL;
	return err;
}
