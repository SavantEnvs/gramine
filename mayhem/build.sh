#!/usr/bin/env bash
#
# mayhem/build.sh — Gramine fuzz harnesses + functional oracle.
#
# Gramine's LibOS/PAL are freestanding (-nostdlib, own libc, own loader), so the meson build cannot
# produce a hosted libFuzzer binary. Instead the self-contained parsers in common/, pal/src/host/
# linux-common/ and tools/sgx/common/ are compiled as hosted objects, instrumented with
# $SANITIZER_FLAGS, and linked into libFuzzer harnesses (mayhem/harnesses/). tomlc99 and uthash
# (meson wraps upstream) come pre-fetched from /opt/toolchains/deps; Gramine's own patches from
# subprojects/packagefiles/ are applied here, so the fuzzed TOML parser is the one Gramine ships.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${TOMLC99_DIR:=/opt/toolchains/deps/tomlc99-208203af46bd/src}"
: "${UTHASH_DIR:=/opt/toolchains/deps/uthash-2.1.0/src}"
: "${MBEDTLS_DIR:=/opt/toolchains/deps/mbedtls-3.6.3/src}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

SRC="${SRC:-/mayhem}"
cd "$SRC"

# build/ is covered by upstream's .gitignore ("/build"), so `git clean -ffdX` removes it.
B="$SRC/build/mayhem"
GEN="$B/gen"
rm -rf "$B"
mkdir -p "$GEN" "$B/fuzz" "$B/test"

# Gramine-patched third-party sources (same patch step as subprojects/packagefiles/*/meson.build)
cp "$TOMLC99_DIR/toml.c" "$TOMLC99_DIR/toml.h" "$UTHASH_DIR/src/uthash.h" "$GEN/"
chmod u+w "$GEN"/*
patch --quiet -d "$GEN" -p1 -i "$SRC/subprojects/packagefiles/tomlc99/toml.c.patch"
patch --quiet -d "$GEN" -p1 -i "$SRC/subprojects/packagefiles/tomlc99/toml.h.patch"
patch --quiet -d "$GEN" -p1 -i "$SRC/subprojects/packagefiles/uthash/src/uthash.h.patch"

INC=(-I"$GEN"
     -Icommon/include -Icommon/include/arch/x86_64 -Icommon/include/arch/x86_64/linux
     -Ipal/include -Ipal/include/pal -Ipal/include/arch/x86_64 -Ipal/include/arch/x86_64/linux
     -Ipal/include/host/linux-common -Ipal/src/host/linux-common -Icommon/src/protected_files
     -Itools/common -Itools/sgx/common -Ipal/src/host/linux-sgx -Ipal/include/host/linux-sgx)
BASEF=(-std=gnu11 -DDEBUG -D_GNU_SOURCE -Wno-everything)

# Project sources, one hosted translation unit each. tools/common/util.c also defines the _log()
# and abort() callbacks for the CLI tools; its abort() is `_Exit(ENOTRECOVERABLE)`, which would turn
# every failed Gramine assert() into a silent exit, so util.c is compiled with those two callbacks
# renamed: the asserts then reach libc abort() (a real crash) and logging goes to fuzz_stubs.c.
declare -A EXTRA=( [tools/common/util.c]="-Dabort=gramine_tools_abort -D_log=gramine_tools_log" )
LIBSRC=(common/src/path_utils.c common/src/string_utils.c
        common/src/string/toml_utils.c "$GEN/toml.c"
        pal/src/host/linux-common/etc_host_info.c
        common/src/protected_files/protected_files.c common/src/protected_files/lru_cache.c
        tools/sgx/common/quote.c tools/common/util.c
        common/src/printf.c common/src/string/atoi.c common/src/string/strchr.c
        common/src/string/strcmp.c common/src/string/strlen.c common/src/string/strspn.c
        common/src/string/strstr.c common/src/string/memcmp.c
        mayhem/harnesses/fuzz_stubs.c)
# Gramine's own libc pieces, renamed gr_* so they don't collide with glibc (gramine_libc_rename.h)
RENAME=(-fno-builtin -include mayhem/harnesses/gramine_libc_rename.h)
for s in common/src/printf.c common/src/string/{atoi,strchr,strcmp,strlen,strspn,strstr,memcmp}.c; do
  EXTRA[$s]="${RENAME[*]}"
done
obj() { echo "$1/$(basename "$2" .c).o"; }

# which project objects each harness links
declare -A DEPS=(
  [fuzz_norm_path]="path_utils"
  [fuzz_toml_manifest]="toml toml_utils string_utils"
  [fuzz_resolv_conf]="etc_host_info"
  [fuzz_protected_files]="protected_files lru_cache"
  [fuzz_quote_view]="quote util"
  [fuzz_sgx_untrusted_ptr]="enclave_framework"
  [fuzz_gramine_libc]="string_utils printf atoi strchr strcmp strlen strspn strstr memcmp"
)
deps_objs() {  # <dir> <harness>
  local o=("$1/fuzz_stubs.o")
  for d in ${DEPS[$2]}; do o+=("$1/$d.o"); done
  echo "${o[@]}"
}

compile_set() {  # <outdir> <flags...>
  local out="$1"; shift
  for s in "${LIBSRC[@]}"; do
    $CC "${BASEF[@]}" "$@" ${EXTRA[$s]:-} "${INC[@]}" -c "$s" -o "$(obj "$out" "$s")"
  done
  # printf.c #undefs vsnprintf/snprintf (api_fortified.h), so rename those on the object instead
  objcopy --redefine-sym vsnprintf=gr_vsnprintf --redefine-sym snprintf=gr_snprintf \
          --redefine-sym __vsnprintf_chk=gr___vsnprintf_chk --redefine-sym __snprintf_chk=gr___snprintf_chk \
          "$out/printf.o"
}

# 1) the project, instrumented: sanitizers + libFuzzer coverage (SanCov) on every project object
: "${FUZZ_CFLAGS:=-fsanitize=fuzzer-no-link}"
compile_set "$B/fuzz" $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_CFLAGS
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$B/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/fuzz/standalone_main.o"

# SGX enclave boundary code (pal/src/host/linux-sgx/enclave_framework.c) is compiled the way the
# enclave PAL is (meson: -DIN_PAL -DIN_ENCLAVE -ffreestanding, mbedtls headers for crypto.h), with
# kernel uapi headers after the freestanding set. -ffunction-sections + --gc-sections keep only the
# boundary helpers the harness calls, so the enclave-only rest (EREPORT/EGETKEY, local attestation)
# need not link.
R="$($CC -print-resource-dir)"
SGXF=(-std=gnu11 -DDEBUG -Wno-everything -ffreestanding -nostdinc -isystem "$R/include"
      -idirafter /usr/include/x86_64-linux-gnu -idirafter /usr/include
      -ffunction-sections -fdata-sections -DIN_PAL -DIN_ENCLAVE -DHOST_TYPE=Linux-SGX
      -DCRYPTO_USE_MBEDTLS '-DMBEDTLS_CONFIG_FILE="mbedtls/config-pal.h"'
      -Isubprojects/packagefiles/mbedtls/include -I"$MBEDTLS_DIR/include" -Ipal/src)
$CC "${SGXF[@]}" $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_CFLAGS "${INC[@]}" \
    -c pal/src/host/linux-sgx/enclave_framework.c -o "$B/fuzz/enclave_framework.o"
# lld (by name) because GNU ld keeps the sanitizer metadata sections alive and so never GCs them
GC_LDFLAGS=(-fuse-ld=lld -Wl,--gc-sections)

# 2) the harnesses: libFuzzer binary + standalone reproducer each
for h in "${!DEPS[@]}"; do
  $CC "${BASEF[@]}" $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_CFLAGS "${INC[@]}" -ffunction-sections -c "mayhem/harnesses/$h.c" -o "$B/fuzz/h_$h.o"
  objs=($(deps_objs "$B/fuzz" "$h"))
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/fuzz/h_$h.o" "${objs[@]}" \
      "$B/fuzz/lsan_off.o" "${GC_LDFLAGS[@]}" -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/fuzz/standalone_main.o" "$B/fuzz/h_$h.o" "${objs[@]}" \
      "$B/fuzz/lsan_off.o" "${GC_LDFLAGS[@]}" -o "$SRC/$h-standalone"
done

# 3) functional oracle: upstream's own pal/regression unit programs for the same code, built with
#    normal flags as hosted executables (regression_shim.c supplies pal_printf/PalProcessExit).
compile_set "$B/test" -O1 $COVERAGE_FLAGS
$CC "${BASEF[@]}" -O1 $COVERAGE_FLAGS -c mayhem/harnesses/regression_shim.c -o "$B/test/shim.o"
# upstream builds the IP parsers for pal/regression the same way (pal/regression/meson.build)
$CC "${BASEF[@]}" -O1 $COVERAGE_FLAGS -DPARSERS_ONLY "${INC[@]}" -c pal/src/host/linux-common/etc_host_info.c \
    -o "$B/test/etc_host_info_parsers.o"
for t in normalize_path ipv4_parser ipv6_parser; do
  $CC "${BASEF[@]}" -O1 $COVERAGE_FLAGS "${INC[@]}" -Ipal/regression -c "pal/regression/$t.c" -o "$B/test/$t.o"
  $CC $COVERAGE_FLAGS "$B/test/$t.o" "$B/test/shim.o" "$B/test/fuzz_stubs.o" "$B/test/path_utils.o" \
      "$B/test/etc_host_info_parsers.o" -o "$B/test/$t"
done
# printf_test.c / strtoll_test.c test Gramine's snprintf/strtoll: compiled with the same gr_ rename
for t in printf_test strtoll_test; do
  $CC "${BASEF[@]}" -O1 $COVERAGE_FLAGS "${RENAME[@]}" "${INC[@]}" -Ipal/regression -c "pal/regression/$t.c" -o "$B/test/$t.o"
  $CC $COVERAGE_FLAGS "$B/test/$t.o" "$B/test/shim.o" "$B/test/fuzz_stubs.o" "$B/test/string_utils.o" \
      "$B/test/printf.o" "$B/test/atoi.o" "$B/test/strlen.o" "$B/test/strcmp.o" "$B/test/strchr.o" -o "$B/test/$t"
done
echo "build.sh: done"
