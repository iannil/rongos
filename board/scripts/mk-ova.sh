#!/usr/bin/env bash
# board/scripts/mk-ova.sh — 由 qcow2 生成 OVA(VMDK streamOptimized + 手写 OVF + .mf)。OVA 只做 x86_64。
# 用法: mk-ova.sh <输入 qcow2> <输出 ova> <版本>
# tar 内顺序固定:OVF 在最前,随后 .mf 与 .vmdk。不依赖任何打包工具。
set -euo pipefail

IN_QCOW2="${1:?用法: mk-ova.sh <输入 qcow2> <输出 ova> <版本>}"
OUT_OVA="${2:?用法: mk-ova.sh <输入 qcow2> <输出 ova> <版本>}"
VERSION="${3:?用法: mk-ova.sh <输入 qcow2> <输出 ova> <版本>}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$HERE/../configs/rongos.ovf.template"
[ -f "$IN_QCOW2" ] || { echo "error: 找不到 $IN_QCOW2" >&2; exit 1; }
[ -f "$TEMPLATE" ] || { echo "error: 找不到 $TEMPLATE" >&2; exit 1; }
command -v qemu-img >/dev/null 2>&1 || { echo "error: 需要 qemu-img" >&2; exit 1; }

BASE="rongos-${VERSION}-vm-x86_64"
OUT_DIR="$(cd "$(dirname "$OUT_OVA")" 2>/dev/null && pwd || (mkdir -p "$(dirname "$OUT_OVA")" && cd "$(dirname "$OUT_OVA")" && pwd))"
OUT_BASE="$(basename "$OUT_OVA")"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/rongos-ova.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

qemu-img convert -f qcow2 -O vmdk -o subformat=streamOptimized "$IN_QCOW2" "$STAGE/$BASE.vmdk"

VMDK_SIZE=$(stat -f %z "$STAGE/$BASE.vmdk" 2>/dev/null || stat -c %s "$STAGE/$BASE.vmdk")
# qemu-img 的 JSON 里 children[0].info 的 "virtual-size"(= qcow2 文件长度)排在顶层 "virtual-size" 之前,
# 不锚定缩进会取到文件长度写进 ovf:capacity。顶层键缩进 4 格;取不到就报错,不会写出错的 OVF。
VIRTUAL_SIZE=$(qemu-img info --output=json "$IN_QCOW2" | sed -n 's/^    "virtual-size": *\([0-9]*\).*/\1/p' | head -1)
[ -n "$VIRTUAL_SIZE" ] || { echo "error: 读不到虚拟磁盘大小" >&2; exit 1; }

sed -e "s/@VERSION@/$VERSION/g" -e "s/@VMDK_FILE@/$BASE.vmdk/g" \
    -e "s/@VMDK_SIZE@/$VMDK_SIZE/g" -e "s/@DISK_CAPACITY@/$VIRTUAL_SIZE/g" \
    "$TEMPLATE" > "$STAGE/$BASE.ovf"

(
  cd "$STAGE"
  if command -v sha256sum >/dev/null 2>&1; then SHA=sha256sum; else SHA="shasum -a 256"; fi
  {
    echo "SHA256($BASE.ovf)= $($SHA "$BASE.ovf" | cut -d' ' -f1)"
    echo "SHA256($BASE.vmdk)= $($SHA "$BASE.vmdk" | cut -d' ' -f1)"
  } > "$BASE.mf"
  COPYFILE_DISABLE=1 tar --format=ustar -cf "$OUT_DIR/$OUT_BASE" "$BASE.ovf" "$BASE.mf" "$BASE.vmdk"
)
tar -tvf "$OUT_DIR/$OUT_BASE"
echo "OVA-OK: $OUT_OVA"
