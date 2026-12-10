#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only

script_dir=$(dirname "$0")
source "$script_dir/test_lib.sh"

outdir=$(make_tmpdir)
trap cleanup EXIT

title_log "Validation of additive inline BTF encoding."

CC=${CC:-gcc}
if ! command -v "$CC" >/dev/null 2>&1; then
	info_log "skip: gcc not available"
	test_skip
fi

if ! pahole --supported_btf_features | tr ',' '\n' | grep -Fxq inline; then
	info_log "skip: pahole was built without BTF location support"
	test_skip
fi

src=${outdir}/btf_inline.c

cat > "$src" <<'EOF'
/* Keep the inline functions small enough to guarantee inlining at -O2. */
static inline int scale(int value, int factor)
{
	return value * factor;
}

static inline int add_bias(int value, int bias)
{
	return scale(value, 2) + bias;
}

static volatile int inline_bias;

static inline int add_global(void)
{
	return inline_bias;
}

static inline int combine(int value, int bias)
{
	return add_bias(value, bias) + add_global();
}

__attribute__((noinline)) int wrapper_once(int value, int bias)
{
	return combine(value, bias);
}

__attribute__((noinline)) int wrapper_twice(int value, int bias)
{
	return combine(value, bias) + combine(bias, value);
}

int main(void)
{
	return wrapper_once(1, 3) + wrapper_twice(2, 4);
}
EOF

run_inline_btf_test()
{
	local mode=$1

	shift
	obj=${outdir}/btf_inline-${mode}
	btf=${obj}.btf
	"$CC" -g -O2 "$@" -o "$obj" "$src"
if [[ $? -ne 0 ]]; then
	error_log "Could not compile $src"
	test_fail
fi

if ! pahole --btf_features=default,inline --btf_encode_detached="$btf" "$obj"; then
	error_log "Could not encode inline BTF for $obj"
	test_fail
fi

# Inline location BTF augments the ordinary BTF_KIND_FUNC records for the
# non-inline wrappers. It must cover nested calls, a constant parameter, a
# no-argument inline function, and multiple call sites of the same inline.
if ! pfunct --all --format_path=btf "$btf" 2>/dev/null | grep -Fq "int wrapper_once(int value, int bias);"; then
	error_log "wrapper_once() is missing from inline BTF"
	test_fail
fi

if ! pfunct --all --format_path=btf "$btf" 2>/dev/null | grep -Fq "int wrapper_twice(int value, int bias);"; then
	error_log "wrapper_twice() is missing from inline BTF"
	test_fail
fi

if ! pfunct --all --format_path=btf "$btf" 2>/dev/null | grep -Fq "inline int scale(int value, int factor);"; then
	error_log "scale() inline location is missing from BTF"
	test_fail
fi

if ! pfunct --all --format_path=btf "$btf" 2>/dev/null | grep -Fq "inline int add_bias(int value, int bias);"; then
	error_log "add_bias() inline location is missing from BTF"
	test_fail
fi

if ! pfunct --all --format_path=btf "$btf" 2>/dev/null | grep -Fq "inline int add_global(void);"; then
	error_log "add_global() inline location is missing from BTF"
	test_fail
fi

if ! pfunct --all --format_path=btf "$btf" 2>/dev/null | grep -Fq "inline int combine(int value, int bias);"; then
	error_log "combine() inline location is missing from BTF"
	test_fail
fi

if ! inline_sites=$(pfunct --inline_sites "$btf" 2>/dev/null) ||
	   ! grep -Eq 'scale\(int value \[reg[0-9]+\], int factor \[const 0x2\]\)' <<<"$inline_sites"; then
	error_log "pfunct did not render a fallback register name for an inline parameter"
	test_fail
fi

if ! inline_sites=$(pfunct --inline_sites --elf "$obj" "$btf" 2>/dev/null) ||
	   ! grep -Eq 'scale\(int value \[[^][,[:space:]]+\], int factor \[const 0x2\]\)' <<<"$inline_sites" ||
	   grep -Eq 'scale\(int value \[reg[0-9]+\], int factor \[const 0x2\]\)' <<<"$inline_sites" ||
	   ! grep -Eq '\[wrapper_once\+0x[0-9a-f]+, ' <<<"$inline_sites"; then
	error_log "pfunct did not resolve inline-site registers and containing functions through ELF"
	test_fail
fi

if command -v bpftool >/dev/null 2>&1; then
	if ! dump=$(bpftool btf dump file "$btf" format raw 2>/dev/null) ||
	   [ -z "$dump" ]; then
		info_log "skip: bpftool cannot parse inline BTF (too old or missing features)"
		test_skip
	fi
	locsec_vlen=$(sed -n 's/.*LOCSEC .*vlen=\([0-9][0-9]*\).*/\1/p' <<<"$dump")
	if [[ -z "$locsec_vlen" || "$locsec_vlen" -lt 2 ]]; then
		error_log "multiple inline call sites are missing from LOCSEC"
		test_fail
	fi
fi

if ! pahole -J --btf_features=default,inline "$obj"; then
	error_log "Could not encode embedded inline BTF for $obj"
	test_fail
fi

if ! inline_sites=$(pfunct --inline_sites "$obj" 2>/dev/null) ||
	   ! grep -Eq 'scale\(int value \[[^][,[:space:]]+\], int factor \[const 0x2\]\)' <<<"$inline_sites" ||
	   grep -Eq 'scale\(int value \[reg[0-9]+\], int factor \[const 0x2\]\)' <<<"$inline_sites" ||
	   ! grep -Eq '\[wrapper_once\+0x[0-9a-f]+, ' <<<"$inline_sites"; then
	error_log "pfunct did not resolve inline-site registers and containing functions from embedded ELF BTF"
	test_fail
fi
}

# The address argument of an inline site in a relocatable object (like kernel
# module) can't be relative to the object base, the sections are loaded
# separately. It must be encoded as an offset in its section, with the
# section stored in the LOC_PARAM name.
run_inline_btf_rel_test()
{
	local src=${outdir}/btf_inline_rel.c
	local obj=${outdir}/btf_inline_rel.o
	local btf=${obj}.btf
	local inline_sites

cat > "$src" <<'EOF'
struct obj { int a; int b; };
struct obj global_obj = { 1, 2 };
int global_bss[16];

__attribute__((noinline)) int consume(struct obj *obj, int *arr)
{
	__asm__ volatile("");
	return obj->a + arr[3];
}

static inline __attribute__((always_inline)) int use_ptr(struct obj *obj, int *arr)
{
	return consume(obj, arr) + 1;
}

__attribute__((noinline)) int wrapper_ptr(int value)
{
	return use_ptr(&global_obj, global_bss) + value;
}
EOF

"$CC" -g -O2 -c -o "$obj" "$src"
if [[ $? -ne 0 ]]; then
	error_log "Could not compile $src"
	test_fail
fi

if ! pahole --btf_features=default,inline --btf_encode_detached="$btf" "$obj"; then
	error_log "Could not encode inline BTF for $obj"
	test_fail
fi

if ! inline_sites=$(pfunct --inline_sites "$btf" 2>/dev/null) ||
	   ! grep -Fq 'use_ptr(' <<<"$inline_sites"; then
	error_log "use_ptr() inline site is missing for relocatable object"
	test_fail
fi

# The compiler might not describe the arguments with an address.
if ! grep -Fq '[addr ' <<<"$inline_sites"; then
	info_log "skip: no address argument for use_ptr() inline site"
	return
fi

if ! grep -Eq 'struct obj \* obj \[addr \.data[^]+]*\+0\]' <<<"$inline_sites" ||
	   ! grep -Eq 'int \* arr \[addr \.bss[^]+]*\+0(x[0-9a-f]+)?\]' <<<"$inline_sites"; then
	error_log "address arguments are not relative to their sections: $inline_sites"
	test_fail
fi
}

run_inline_btf_test nonpie -fno-PIE -no-pie
run_inline_btf_test pie -fPIE -pie
run_inline_btf_rel_test
test_pass
