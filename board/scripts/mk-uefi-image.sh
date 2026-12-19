#!/usr/bin/env bash
# board/scripts/mk-uefi-image.sh — 生成 UEFI 可启动的 rongos 磁盘镜像(x86_64 PC / aarch64 虚拟机)
# 零 sudo、零 loop:在 Alpine 容器内分别做 FAT32 ESP 与 ext4 DATA,再 dd 拼进 GPT 磁盘。
#
# 分区布局(默认 384 MiB 最小镜像;--disk-mb 2048 为标准镜像):
#   p1: RONGOS_BOOT (128 MiB FAT32 ESP)  -> \EFI\BOOT\<efi-name> + \rongos\{gateway.env,README-SETUP.txt,cmdline.extra?,llm_key?}
#   p2: RONGOS_DATA (剩余 ext4)          -> /var/lib/rongos(agents/gateway/workspaces/secrets/models)
#
# 用法:
#   mk-uefi-image.sh --efi <内核文件> --out <镜像> [--efi-name BOOTX64.EFI] [--arch x86_64|aarch64]
#                    [--disk-mb 384] [--boot-mb 128] [--model-gguf <文件> --llama-server <文件>]
#                    [--gateway-env <文件>]   # 线 2:用给定文件覆盖 ESP 上的 rongos/gateway.env 种子
# 环境变量(沿用旧名):PC_UEFI_EXTRA_CMDLINE / PC_UEFI_SEED_KEY_FILE
set -euo pipefail

EFI=""; EFI_NAME="BOOTX64.EFI"; OUT_IMG=""; ARCH="x86_64"; DISK_MB=384; BOOT_MB=128
GATEWAY_ENV=""
MODEL_GGUF=""; LLAMA_SERVER=""
while [ $# -gt 0 ]; do
  case "$1" in
    --efi) EFI="$2"; shift 2 ;;
    --efi-name) EFI_NAME="$2"; shift 2 ;;
    --out) OUT_IMG="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --disk-mb) DISK_MB="$2"; shift 2 ;;
    --boot-mb) BOOT_MB="$2"; shift 2 ;;
    --model-gguf) MODEL_GGUF="$2"; shift 2 ;;
    --llama-server) LLAMA_SERVER="$2"; shift 2 ;;
    --gateway-env) GATEWAY_ENV="$2"; shift 2 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$EFI" ] || [ ! -f "$EFI" ]; then
  echo "error: --efi 指向的文件不存在: ${EFI:-<未给>}" >&2; exit 1
fi
[ -n "$OUT_IMG" ] || { echo "error: 缺少 --out" >&2; exit 2; }
case "$ARCH" in
  x86_64) PLATFORM=linux/amd64 ;;
  aarch64) PLATFORM=linux/arm64 ;;
  *) echo "error: --arch 只能是 x86_64 或 aarch64" >&2; exit 2 ;;
esac
if [ -n "$MODEL_GGUF" ] || [ -n "$LLAMA_SERVER" ]; then
  if [ ! -f "$MODEL_GGUF" ] || [ ! -f "$LLAMA_SERVER" ]; then
    echo "error: --model-gguf 与 --llama-server 必须成对给出且文件存在" >&2; exit 1
  fi
fi
if [ $((DISK_MB * 2048 - 2048 - BOOT_MB * 2048 - 2048)) -lt 2048 ]; then
  echo "error: --disk-mb 太小,放不下 BOOT 与 DATA" >&2; exit 1
fi

ALPINE="${ALPINE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
EXTRA_CMDLINE="${PC_UEFI_EXTRA_CMDLINE:-}"
SEED_KEY_FILE="${PC_UEFI_SEED_KEY_FILE:-}"

# 扇区几何:首分区起于 1 MiB,末尾留 1 MiB 给备份 GPT
DISK_SECTORS=$((DISK_MB * 2048))
P1_START=2048
P1_SIZE=$((BOOT_MB * 2048))
P2_START=$((P1_START + P1_SIZE))
P2_SIZE=$((DISK_SECTORS - P2_START - 2048))
# docker run -e VAR 只从客户端环境取值:不 export,容器里就是空的。
export EFI_NAME DISK_SECTORS P1_START P1_SIZE P2_START P2_SIZE

OUT_DIR="$(cd "$(dirname "$OUT_IMG")" 2>/dev/null && pwd || (mkdir -p "$(dirname "$OUT_IMG")" && cd "$(dirname "$OUT_IMG")" && pwd))"
OUT_BASE="$(basename "$OUT_IMG")"
EFI_ABS="$(cd "$(dirname "$EFI")" && pwd)/$(basename "$EFI")"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/rongos-uefi.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

cp "$EFI_ABS" "$STAGE/$EFI_NAME"

cat > "$STAGE/gateway.env" <<'ENV'
# rongos 裸机独立 OS 推理网关配置 (导入至 /var/lib/rongos/gateway.env)
# 默认配置为 DeepSeek OpenAI 兼容协议; 如需 Qwen/OpenRouter/Anthropic/Ollama 按需修改。
RONGOS_LLM_PROVIDER=openai
RONGOS_LLM_UPSTREAM=https://api.deepseek.com/v1/chat/completions
RONGOS_LLM_MODEL=deepseek-chat
RONGOS_LLM_KEY_FILE=/var/lib/rongos/secrets/llm_key
ENV
# 线 2 门禁:用给定的 gateway.env 覆盖缺省种子。
if [ -n "$GATEWAY_ENV" ]; then
  [ -f "$GATEWAY_ENV" ] || { echo "error: --gateway-env 指向的文件不存在: $GATEWAY_ENV" >&2; exit 1; }
  cp "$GATEWAY_ENV" "$STAGE/gateway.env"
fi

cat > "$STAGE/README-SETUP.txt" <<'TXT'
rongos 1.0 UEFI 启动盘(x86_64 PC / aarch64 虚拟机)
===================================================

1. 关闭 Secure Boot:rongos 1.0 不做签名引导,BIOS 里必须关掉 Secure Boot。

2. 配置模型(可选):
   - 编辑本分区 rongos/gateway.env(默认 DeepSeek,OpenAI 兼容)。
   - 把 API Key 存成本分区 rongos/llm_key(不要带尾随空格)。
   - 首次开机时 rongos 把密钥导入 /var/lib/rongos/secrets/llm_key (0600),
     并删除本分区上的明文种子文件。
   - 镜像内置小模型,断网也能开机;不配密钥时只是没有外网大模型。

3. 启动:插入网线,开机按 F12 选本盘,直接进入 rongos> 控制台。

4. 装到内置盘:在 rongos> 里执行
     rongos-install status              # 看哪块盘可以装
     rongos-install install /dev/nvme0n1   # 整盘覆盖,键入设备名确认
   完成后关机、拔掉本盘,再从内置盘开机。
TXT

if [ -n "$EXTRA_CMDLINE" ]; then
  printf '%s\n' "$EXTRA_CMDLINE" > "$STAGE/cmdline.extra"
fi
if [ -n "$SEED_KEY_FILE" ] && [ -s "$SEED_KEY_FILE" ]; then
  ( umask 077 && cp "$SEED_KEY_FILE" "$STAGE/llm_key" )
fi
if [ -n "$MODEL_GGUF" ]; then
  cp "$MODEL_GGUF" "$STAGE/model.gguf"
  cp "$LLAMA_SERVER" "$STAGE/llama-server"
fi

docker run --rm --platform "$PLATFORM" \
  -v "$STAGE":/stage:ro -v "$OUT_DIR":/out \
  -e EFI_NAME -e DISK_SECTORS -e P1_START -e P1_SIZE -e P2_START -e P2_SIZE \
  "$ALPINE" sh -c '
set -eu
apk add --no-cache sfdisk dosfstools mtools e2fsprogs coreutils >/dev/null 2>&1

# 1. FAT32 ESP
truncate -s $((P1_SIZE / 2048))M /tmp/esp.img
mkfs.vfat -F 32 -n RONGOS_BOOT /tmp/esp.img >/dev/null
mmd -i /tmp/esp.img ::/EFI ::/EFI/BOOT ::/rongos ::/rongos/boot
mcopy -i /tmp/esp.img "/stage/$EFI_NAME" "::/EFI/BOOT/$EFI_NAME"
mcopy -i /tmp/esp.img /stage/gateway.env ::/rongos/gateway.env
mcopy -i /tmp/esp.img /stage/README-SETUP.txt ::/rongos/README-SETUP.txt
if [ -f /stage/cmdline.extra ]; then mcopy -i /tmp/esp.img /stage/cmdline.extra ::/rongos/cmdline.extra; fi
if [ -f /stage/llm_key ]; then mcopy -i /tmp/esp.img /stage/llm_key ::/rongos/llm_key; fi

# 2. ext4 DATA
rm -rf /tmp/data-fs
mkdir -p /tmp/data-fs/agents /tmp/data-fs/gateway /tmp/data-fs/workspaces /tmp/data-fs/secrets /tmp/data-fs/models
chmod 700 /tmp/data-fs/secrets
if [ -f /stage/model.gguf ]; then
  mkdir -p /tmp/data-fs/models/bin
  cp /stage/model.gguf /tmp/data-fs/models/model.gguf
  cp /stage/llama-server /tmp/data-fs/models/bin/llama-server
fi
truncate -s $((P2_SIZE / 2048))M /tmp/data.img
mke2fs -q -t ext4 -O ^64bit,^metadata_csum -d /tmp/data-fs -L RONGOS_DATA /tmp/data.img

# 3. 组装 GPT 磁盘:直接落在 /out,保持稀疏(线 2 L2-2)。零块由 GNU dd 的 conv=sparse 跳过。
rm -f "/out/'"$OUT_BASE"'"
truncate -s $((DISK_SECTORS / 2048))M "/out/'"$OUT_BASE"'"
sfdisk --quiet "/out/'"$OUT_BASE"'" <<EOF
label: gpt
unit: sectors
first-lba: 2048

start=$P1_START, size=$P1_SIZE, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="RONGOS_BOOT"
start=$P2_START, size=$P2_SIZE, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="RONGOS_DATA"
EOF
dd if=/tmp/esp.img  of="/out/'"$OUT_BASE"'" bs=512 seek=$P1_START conv=notrunc,sparse status=none
dd if=/tmp/data.img of="/out/'"$OUT_BASE"'" bs=512 seek=$P2_START conv=notrunc,sparse status=none
sfdisk -l "/out/'"$OUT_BASE"'"
'
echo "UEFI-IMAGE-OK: $OUT_IMG (${DISK_MB} MiB, boot ${BOOT_MB} MiB, efi $EFI_NAME)"
echo "Flash to USB stick (macOS): sudo dd if=$OUT_IMG of=/dev/rdiskN bs=4m status=progress"
echo "Flash to USB stick (Linux): sudo dd if=$OUT_IMG of=/dev/sdX bs=4M status=progress conv=fsync"
