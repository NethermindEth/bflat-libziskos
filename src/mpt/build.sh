#!/bin/bash
# Builds the state and storage tries (platform_zisk.c, which includes mpt.c and mpt_rlp.c) into zisk_mpt.o in the
# output directory (the first argument; default: output/ in the repository), and adds the object to the libziskos.a
# there when there is one. build/build.sh runs it in the builder image.
#
# The object is compiled for what the Rust library of libziskos is (build/riscv64ima-zisk-zkvm-elf.json): rv64im
# with Zba, Zbb and Zbs, the soft-float ABI, the medium code model (the ROM is at 0x90000000, out of reach of
# absolute 32-bit addresses) and scalar accesses at any alignment, which ZisK makes in one step. Only the zkvm_mpt_
# calls stay global: the guest links the library with musl, uGC and its own native code.
#
# Needs clang with the riscv64 target and the binutils for riscv64 (nm, objcopy, ar, ranlib).
set -euo pipefail

fail() { echo "$@" >&2; exit 1; }

MPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${1:-$(cd "${MPT_DIR}/../.." && pwd)/output}"
CLANG="${CLANG:-clang}"
BINUTILS="${BINUTILS:-riscv64-linux-gnu-}"
OBJ="${OUTPUT_DIR}/zisk_mpt.o"

command -v "${CLANG}" >/dev/null 2>&1 || fail "${CLANG} not found (apt install clang)"
command -v "${BINUTILS}objcopy" >/dev/null 2>&1 || fail "${BINUTILS}objcopy not found (apt install binutils-riscv64-linux-gnu)"
mkdir -p "${OUTPUT_DIR}"

"${CLANG}" --target=riscv64-unknown-elf -march=rv64im_zba_zbb_zbs -mabi=lp64 -mcmodel=medany -mno-relax \
    -mno-strict-align -O2 -ffunction-sections -fdata-sections -fno-stack-protector -Wall -Wextra -Werror \
    -c "${MPT_DIR}/platform_zisk.c" -o "${OBJ}" || fail "failed to compile the tries"

calls=(zkvm_mpt_attach zkvm_mpt_open zkvm_mpt_clear zkvm_mpt_has_root zkvm_mpt_root zkvm_mpt_get_account
    zkvm_mpt_set_account zkvm_mpt_get_account_fields zkvm_mpt_set_account_fields zkvm_mpt_open_storage
    zkvm_mpt_get_slot zkvm_mpt_set_slot zkvm_mpt_get_raw zkvm_mpt_set_raw)
exports="$(mktemp)"
trap 'rm -f "${exports}"' EXIT
printf '%s\n' "${calls[@]}" > "${exports}"
"${BINUTILS}objcopy" --keep-global-symbols="${exports}" "${OBJ}"

globals=$("${BINUTILS}nm" --defined-only -g --format=just-symbols "${OBJ}" | sort)
[ "${globals}" = "$(printf '%s\n' "${calls[@]}" | sort)" ] \
    || fail "zisk_mpt.o defines other globals than the zkvm_mpt_ calls:" ${globals}
# What the object calls: the guest's allocator and memory functions, and the ROM's keccak of libziskos.
unexpected=$("${BINUTILS}nm" -u --format=just-symbols "${OBJ}" | grep -vxE 'malloc|memcpy|memmove|memset|memcmp|zisklib_keccak256' || true)
[ -z "${unexpected}" ] || fail "zisk_mpt.o needs what the guest does not provide:" ${unexpected}

if [ -f "${OUTPUT_DIR}/libziskos.a" ]; then
    "${BINUTILS}ar" r "${OUTPUT_DIR}/libziskos.a" "${OBJ}" || fail "failed to add zisk_mpt.o to libziskos.a"
    "${BINUTILS}ranlib" "${OUTPUT_DIR}/libziskos.a"
    echo "Tries: zisk_mpt.o added to ${OUTPUT_DIR}/libziskos.a"
else
    echo "Tries: ${OBJ}"
fi
