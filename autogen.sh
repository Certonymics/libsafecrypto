#!/bin/bash

autoreconf -fvi

# The NTT sources are generated with the C preprocessor. clang's and gcc's
# produce identical files; use clang where it is installed, as before, and
# the C compiler otherwise (a gcc-only Linux host has no clang).
if command -v clang > /dev/null 2>&1; then
    NTT_CPP="clang -E -x c"
else
    NTT_CPP="${CC:-cc} -E -x c"
fi
cd src/utils/arith; sh gen_ntt.sh "$NTT_CPP"
