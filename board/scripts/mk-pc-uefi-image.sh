#!/usr/bin/env bash
# board/scripts/mk-pc-uefi-image.sh — 兼容入口:等价于
#   mk-uefi-image.sh --efi <bzImage> --efi-name BOOTX64.EFI --arch x86_64
# 旧的位置参数(<内核> <输出镜像>)与环境变量(PC_UEFI_EXTRA_CMDLINE / PC_UEFI_SEED_KEY_FILE)不变;
# 其余参数原样透传给 mk-uefi-image.sh。
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BZIMAGE="${1:-build-pc/bzImage}"
OUT_IMG="${2:-build-pc/rongos-pc-x86_64-uefi.img}"
shift $(( $# < 2 ? $# : 2 ))
exec "$HERE/mk-uefi-image.sh" --efi "$BZIMAGE" --efi-name BOOTX64.EFI --arch x86_64 --out "$OUT_IMG" "$@"
