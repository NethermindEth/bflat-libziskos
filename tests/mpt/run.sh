#!/bin/bash
# The tries of src/mpt on the host, with the address and undefined-behaviour sanitizers, their ZisK operations in
# portable C (host_ops.h):
#   - mpt_test.py compares the reads, writes and roots of the tries, over witnesses keyed from SSZ lists freed as
#     soon as they are attached, with a trie built from scratch (after the test of bflat-airbender's src/mpt.c);
#   - fuzz.c checks the checks and the decoding of witness nodes against mpt_rlp.c and plain loops.
# Usage: tests/mpt/run.sh [rounds] [seed] [fuzz iterations]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"
SRC="$(cd "${HERE}/../../src/mpt" && pwd -P)"
OUT="${HERE}/out"
CC="${CC:-cc}"
mkdir -p "${OUT}"

sanitize=(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
# Python is not built with the sanitizers, so the address sanitizer's runtime has to go in first; macOS does not let
# it into its Python, whose library then has the undefined-behaviour sanitizer alone.
case "$(uname -s)" in
    Darwin)
        lib_sanitize=(-fsanitize=undefined -fno-sanitize-recover=undefined)
        preload=(env) ;;
    *)
        lib_sanitize=("${sanitize[@]}")
        preload=(env LD_PRELOAD="$("${CC}" -print-file-name=libasan.so)") ;;
esac
"${CC}" -O1 -g -shared -fPIC "${lib_sanitize[@]}" -Wall -I "${SRC}" -I "${HERE}" -o "${OUT}/libmpt.so" "${HERE}/mpt_host.c"
"${CC}" -O1 -g "${sanitize[@]}" -Wall -I "${SRC}" -I "${HERE}" -o "${OUT}/fuzz" "${HERE}/fuzz.c"

"${preload[@]}" ASAN_OPTIONS=detect_leaks=0 python3 -B "${HERE}/mpt_test.py" "${OUT}/libmpt.so" "${1:-200}" "${2:-1}"
ASAN_OPTIONS=detect_leaks=0 "${OUT}/fuzz" "${3:-200000}" "${2:-1}"
