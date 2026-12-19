#!/usr/bin/env bash
# 生成 vda_gpt / vda_gpt_nolabel 场景的测试盘:64 MiB GPT 整盘,p1 内含 ext4 文件系统与标记文件。
# 用法: mk-vda-gpt-disk.sh <输出镜像> [GPT 分区名,默认 RONGOS_DATA] [ext4 卷标,默认同分区名]
set -euo pipefail
OUT="${1:?用法: mk-vda-gpt-disk.sh <输出镜像> [GPT 分区名] [ext4 卷标]}"
PART_NAME="${2:-RONGOS_DATA}"
FS_LABEL="${3:-$PART_NAME}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ALPINE="alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc"
OUT_DIR="$(cd "$(dirname "$OUT")" && pwd)"
OUT_BASE="$(basename "$OUT")"
# docker run -e VAR 只从客户端环境取值:不 export,容器里就是空的。
export PART_NAME FS_LABEL
docker run --rm --platform linux/amd64 -v "$OUT_DIR":/out -e PART_NAME -e FS_LABEL "$ALPINE" sh -c '
set -eu
apk add --no-cache sfdisk e2fsprogs >/dev/null 2>&1
rm -rf /tmp/part-fs && mkdir -p /tmp/part-fs
echo keep-me > /tmp/part-fs/marker
dd if=/dev/zero of=/tmp/part.img bs=1M count=62 status=none
mke2fs -q -t ext4 -O ^64bit,^metadata_csum -d /tmp/part-fs -L "$FS_LABEL" /tmp/part.img
dd if=/dev/zero of=/tmp/disk.img bs=1M count=64 status=none
sfdisk --quiet /tmp/disk.img <<EOF
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=126976, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="$PART_NAME"
EOF
dd if=/tmp/part.img of=/tmp/disk.img bs=512 seek=2048 conv=notrunc status=none
cp /tmp/disk.img "/out/'"$OUT_BASE"'"
echo VDA-GPT-DISK-OK
'
