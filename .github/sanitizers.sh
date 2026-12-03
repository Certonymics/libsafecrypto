#!/bin/sh
# Build libsafecrypto with AddressSanitizer and UndefinedBehaviorSanitizer and
# run DLP IBE key generation, extraction and round trips, the malformed-input
# test and the ChaCha20 CSPRNG known-answer test. Any sanitizer report fails.
#
# Configured as the Certonymics threshold IBE library builds it. NTT=runtime
# also builds with --enable-runtime-ntt, as the iOS, Android and WASM builds
# do; NTT=static uses the generated tables, as native builds do.
#
# Run from a clean checkout: .github/sanitizers.sh   (CC, CXX and NTT optional)
set -eu

CC=${CC:-clang}
# The C++ binding links with LDFLAGS too, so it needs the same compiler
# family: g++ rejects -rtlib=compiler-rt and has no clang sanitizer runtime.
CXX=${CXX:-clang++}
NTT=${NTT:-static}
JOBS=$(nproc 2>/dev/null || sysctl -n hw.ncpu)
SAN="-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1"
case "$(uname -m)" in
    # aes_ni.c always compiles AES-NI intrinsics on x86_64 and picks them at
    # run time; configure only adds -maes when its CPU probe passes
    x86_64|amd64) SAN="$SAN -maes" ;;
esac

CONFIGURE_ARGS="--disable-encryption --disable-signatures --disable-kem --disable-gmp --disable-mpfr --disable-shared"
if [ "$NTT" = runtime ]; then
    CONFIGURE_ARGS="$CONFIGURE_ARGS --enable-runtime-ntt"
fi

SAN_LDFLAGS="-fsanitize=address,undefined"
if [ "$(uname -s)" = Linux ]; then
    # UBSan checks 128-bit multiplies for overflow through __muloti4, which
    # is in compiler-rt's builtins but not in libgcc
    SAN_LDFLAGS="$SAN_LDFLAGS -rtlib=compiler-rt"
fi

./autogen.sh
# shellcheck disable=SC2086
./configure CC="$CC" CXX="$CXX" $CONFIGURE_ARGS CFLAGS="${EXTRA_CFLAGS:-} $SAN" LDFLAGS="${EXTRA_LDFLAGS:-} $SAN_LDFLAGS"

# UBSan stays in recover mode while building, because the build runs the NTT
# table generator; any report it prints fails the job here instead.
if [ "$NTT" = runtime ]; then
    # The unit tests do not build with runtime NTT tables (unit_ntt includes
    # the generated tables), so build only the library.
    make -j"$JOBS" setup_version > build.log 2>&1
    make -j"$JOBS" -C src/schemes >> build.log 2>&1
    make -j"$JOBS" -C src/utils >> build.log 2>&1
    make -j"$JOBS" -C src ../libs/libsafecrypto.la >> build.log 2>&1
else
    make -j"$JOBS" > build.log 2>&1
fi || { tail -50 build.log; exit 1; }
if grep -n "runtime error" build.log; then
    echo "UndefinedBehaviorSanitizer reported during the build" >&2
    exit 1
fi

make -C test/kat kat_chacha20_csprng
make -C test/functional func_dlp_ibe_robust func_alg_dlp_ibe func_alg_dlp_ibe_huffman

# Leak checking needs LeakSanitizer, which Linux has and Apple's toolchain lacks
case "$(uname -s)" in
    Linux) LEAKS=1 ;;
    *)     LEAKS=0 ;;
esac
ASAN_OPTIONS="detect_leaks=$LEAKS:abort_on_error=1:strict_string_checks=1"
UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1"
export ASAN_OPTIONS UBSAN_OPTIONS

for t in test/kat/kat_chacha20_csprng \
         test/functional/func_dlp_ibe_robust \
         test/functional/func_alg_dlp_ibe \
         test/functional/func_alg_dlp_ibe_huffman; do
    echo "== $t"
    "$t" > "$t.out" 2>&1 || { tail -40 "$t.out"; echo "FAILED: $t" >&2; exit 1; }
    tail -1 "$t.out"
done
echo "All sanitizer tests passed (NTT=$NTT)"
