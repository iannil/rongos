#!/usr/bin/env bash
# board/scripts/mk-board-image.sh — 生成 aarch64 板卡 GPT 四分区镜像(零 sudo、零 loop)
#
# 分区布局(总大小 1680 MiB):
#   p1 BOOT   128 MiB FAT32        -> \Image、\extlinux\extlinux.conf、空 \dtbs\、\rongos\{gateway.env,README-SETUP.txt}
#   p2 ROOT_A 256 MiB              -> 裸 squashfs(内核按 root=PARTLABEL=ROOT_A 直接挂)
#   p3 ROOT_B 256 MiB ext4(空)     -> 留给线 4 的 A/B 升级
#   p4 DATA   剩余(约 1038 MiB) ext4 -> /var/lib/rongos(agents/gateway/workspaces/secrets/models)
#
# 用法:
#   mk-board-image.sh --kernel <Image> --rootfs <rootfs.squashfs> --out <镜像>
#                     [--model-gguf <文件> --llama-server <文件>]
# 与 mk-uefi-image.sh 同法:分区内容在 Alpine 容器里分别做好,再 dd 拼进 GPT 磁盘。
set -euo pipefail

KERNEL=""; ROOTFS=""; OUT_IMG=""; MODEL_GGUF=""; LLAMA_SERVER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --kernel) KERNEL="$2"; shift 2 ;;
    --rootfs) ROOTFS="$2"; shift 2 ;;
    --out) OUT_IMG="$2"; shift 2 ;;
    --model-gguf) MODEL_GGUF="$2"; shift 2 ;;
    --llama-server) LLAMA_SERVER="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
for f in "$KERNEL" "$ROOTFS"; do
  if [ -z "$f" ] || [ ! -f "$f" ]; then
    echo "error: 缺少 --kernel 或 --rootfs(或文件不存在)" >&2; exit 1
  fi
done
[ -n "$OUT_IMG" ] || { echo "error: 缺少 --out" >&2; exit 2; }
if [ -n "$MODEL_GGUF" ] || [ -n "$LLAMA_SERVER" ]; then
  if [ ! -f "$MODEL_GGUF" ] || [ ! -f "$LLAMA_SERVER" ]; then
    echo "error: --model-gguf 与 --llama-server 必须成对给出且文件存在" >&2; exit 1
  fi
fi

ALPINE="${ALPINE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMPLATE="$HERE/../configs/extlinux.conf.template"
[ -f "$TEMPLATE" ] || { echo "error: 找不到 $TEMPLATE" >&2; exit 1; }

DISK_MB=1680; BOOT_MB=128; ROOT_MB=256
DISK_SECTORS=$((DISK_MB * 2048))
P1_START=2048;                    P1_SIZE=$((BOOT_MB * 2048))
P2_START=$((P1_START + P1_SIZE)); P2_SIZE=$((ROOT_MB * 2048))
P3_START=$((P2_START + P2_SIZE)); P3_SIZE=$((ROOT_MB * 2048))
P4_START=$((P3_START + P3_SIZE)); P4_SIZE=$((DISK_SECTORS - P4_START - 2048))
# docker run -e VAR 只从客户端环境取值:不 export,容器里就是空的。
export DISK_SECTORS P1_START P1_SIZE P2_START P2_SIZE P3_START P3_SIZE P4_START P4_SIZE

OUT_DIR="$(cd "$(dirname "$OUT_IMG")" 2>/dev/null && pwd || (mkdir -p "$(dirname "$OUT_IMG")" && cd "$(dirname "$OUT_IMG")" && pwd))"
OUT_BASE="$(basename "$OUT_IMG")"
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/rongos-board.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

cp "$KERNEL" "$STAGE/Image"
cp "$ROOTFS" "$STAGE/rootfs.squashfs"
cp "$TEMPLATE" "$STAGE/extlinux.conf"

cat > "$STAGE/gateway.env" <<'ENV'
# rongos 板卡独立 OS 推理网关配置 (导入至 /var/lib/rongos/gateway.env)
# 默认配置为 DeepSeek OpenAI 兼容协议; 如需 Qwen/OpenRouter/Anthropic/Ollama 按需修改。
RONGOS_LLM_PROVIDER=openai
RONGOS_LLM_UPSTREAM=https://api.deepseek.com/v1/chat/completions
RONGOS_LLM_MODEL=deepseek-chat
RONGOS_LLM_KEY_FILE=/var/lib/rongos/secrets/llm_key
ENV

cat > "$STAGE/README-SETUP.txt" <<'TXT'
rongos 1.0 板卡镜像(aarch64)
===========================

1. 整盘直刷:四个分区已写好,直接 dd 到 SD 卡 / NVMe;没有「live 装到内置盘」的步骤。

2. 引导:BOOT 分区是通用 extlinux 布局(\extlinux\extlinux.conf + \Image)。
   RPi5 固件直引导与 RK3588 U-Boot 的板级文件不在 1.0 镜像里,实机阶段再补。

3. 配置模型(可选):
   - 编辑本分区 rongos/gateway.env(默认 DeepSeek,OpenAI 兼容)。
   - 把 API Key 存成本分区 rongos/llm_key;首次开机导入 /var/lib/rongos/secrets/llm_key (0600)
     并删除本分区上的明文种子文件。
   - 标准镜像的 DATA 分区已内置小模型与 llama-server,断网也能开机。

4. 只读根:根文件系统是 squashfs,不可写;/etc、/var/log、/tmp 开机时换成 tmpfs(里面的配置不持久)。
   持久数据只在 DATA 分区(/var/lib/rongos);标准镜像的模型也在 DATA 上,/models 是它的绑定挂载。
TXT

if [ -n "$MODEL_GGUF" ]; then
  cp "$MODEL_GGUF" "$STAGE/model.gguf"
  cp "$LLAMA_SERVER" "$STAGE/llama-server"
fi

docker run --rm --platform linux/arm64 \
  -v "$STAGE":/stage:ro -v "$OUT_DIR":/out \
  -e DISK_SECTORS -e P1_START -e P1_SIZE -e P2_START -e P2_SIZE -e P3_START -e P3_SIZE -e P4_START -e P4_SIZE \
  "$ALPINE" sh -c '
set -eu
apk add --no-cache sfdisk dosfstools mtools e2fsprogs >/dev/null 2>&1

# 1. BOOT(FAT32)
dd if=/dev/zero of=/tmp/boot.img bs=1M count=$((P1_SIZE / 2048)) status=none
mkfs.vfat -F 32 -n BOOT /tmp/boot.img >/dev/null
mmd -i /tmp/boot.img ::/extlinux ::/dtbs ::/rongos
mcopy -i /tmp/boot.img /stage/Image ::/Image
mcopy -i /tmp/boot.img /stage/extlinux.conf ::/extlinux/extlinux.conf
mcopy -i /tmp/boot.img /stage/gateway.env ::/rongos/gateway.env
mcopy -i /tmp/boot.img /stage/README-SETUP.txt ::/rongos/README-SETUP.txt

# 2. ROOT_A(裸 squashfs,必须放得进分区)
ROOTFS_BYTES=$(stat -c %s /stage/rootfs.squashfs)
if [ "$ROOTFS_BYTES" -gt $((P2_SIZE * 512)) ]; then
  echo "error: rootfs.squashfs ($ROOTFS_BYTES 字节) 超过 ROOT_A 分区 ($((P2_SIZE * 512)) 字节)" >&2
  exit 1
fi

# 3. ROOT_B(空 ext4)
dd if=/dev/zero of=/tmp/rootb.img bs=1M count=$((P3_SIZE / 2048)) status=none
mke2fs -q -t ext4 -O ^64bit,^metadata_csum -L ROOT_B /tmp/rootb.img

# 4. DATA(ext4)
rm -rf /tmp/data-fs
mkdir -p /tmp/data-fs/agents /tmp/data-fs/gateway /tmp/data-fs/workspaces /tmp/data-fs/secrets /tmp/data-fs/models
chmod 700 /tmp/data-fs/secrets
if [ -f /stage/model.gguf ]; then
  mkdir -p /tmp/data-fs/models/bin
  cp /stage/model.gguf /tmp/data-fs/models/model.gguf
  cp /stage/llama-server /tmp/data-fs/models/bin/llama-server
fi
dd if=/dev/zero of=/tmp/data.img bs=1M count=$((P4_SIZE / 2048)) status=none
mke2fs -q -t ext4 -O ^64bit,^metadata_csum -d /tmp/data-fs -L DATA /tmp/data.img

# 5. 组装 GPT 磁盘
dd if=/dev/zero of=/tmp/disk.img bs=1M count=$((DISK_SECTORS / 2048)) status=none
sfdisk --quiet /tmp/disk.img <<EOF
label: gpt
unit: sectors
first-lba: 2048

start=$P1_START, size=$P1_SIZE, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="BOOT"
start=$P2_START, size=$P2_SIZE, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="ROOT_A"
start=$P3_START, size=$P3_SIZE, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="ROOT_B"
start=$P4_START, size=$P4_SIZE, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="DATA"
EOF
dd if=/tmp/boot.img         of=/tmp/disk.img bs=512 seek=$P1_START conv=notrunc status=none
dd if=/stage/rootfs.squashfs of=/tmp/disk.img bs=512 seek=$P2_START conv=notrunc status=none
dd if=/tmp/rootb.img        of=/tmp/disk.img bs=512 seek=$P3_START conv=notrunc status=none
dd if=/tmp/data.img         of=/tmp/disk.img bs=512 seek=$P4_START conv=notrunc status=none
cp /tmp/disk.img "/out/'"$OUT_BASE"'"
sfdisk -l "/out/'"$OUT_BASE"'"
'
echo "BOARD-IMAGE-OK: $OUT_IMG (${DISK_MB} MiB)"
echo "Flash to SD/NVMe: sudo dd if=$OUT_IMG of=/dev/<target> bs=4M status=progress conv=fsync"
