#!/usr/bin/env bash
# board/scripts/mk-pc-uefi-image.sh — M13 构建 ThinkPad / 通用 x86_64 UEFI 可启动 U 盘/SSD 镜像
# 零 sudo、零 loop 挂载(在 Alpine 容器内完成 FAT32 ESP + ext4 DATA + GPT 组装),macOS/Linux 通用。
#
# 分区布局 (256 MiB raw GPT, 可直接 dd 写进 U 盘或 NVMe/SATA 盘):
#   p1: RONGOS_BOOT (64 MiB FAT32 ESP, EF00) -> \EFI\BOOT\BOOTX64.EFI + \rongos\gateway.env + \rongos\README-SETUP.txt
#   p2: RONGOS_DATA (190 MiB ext4, 8300)     -> /var/lib/rongos (agents/gateway/workspaces/secrets)
set -euo pipefail

BZIMAGE="${1:-build-pc/bzImage}"
OUT_IMG="${2:-build-pc/rongos-pc-x86_64-uefi.img}"
ALPINE="${ALPINE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
EXTRA_CMDLINE="${PC_UEFI_EXTRA_CMDLINE:-}"
SEED_KEY_FILE="${PC_UEFI_SEED_KEY_FILE:-}"

if [ ! -f "$BZIMAGE" ]; then
  echo "error: UEFI kernel not found: $BZIMAGE (run 'make pc-image' first)" >&2
  exit 1
fi

OUT_DIR="$(cd "$(dirname "$OUT_IMG")" 2>/dev/null && pwd || (mkdir -p "$(dirname "$OUT_IMG")" && cd "$(dirname "$OUT_IMG")" && pwd))"
OUT_BASE="$(basename "$OUT_IMG")"
BZ_ABS="$(cd "$(dirname "$BZIMAGE")" && pwd)/$(basename "$BZIMAGE")"

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/rongos-uefi.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

cp "$BZ_ABS" "$STAGE/BOOTX64.EFI"

cat > "$STAGE/gateway.env" <<'ENV'
# rongos 裸机独立 OS 推理网关配置 (导入至 /var/lib/rongos/gateway.env)
# 默认配置为 DeepSeek OpenAI 兼容协议; 如需 Qwen/OpenRouter/Anthropic/Ollama 按需修改。
RONGOS_LLM_PROVIDER=openai
RONGOS_LLM_UPSTREAM=https://api.deepseek.com/v1/chat/completions
RONGOS_LLM_MODEL=deepseek-chat
RONGOS_LLM_KEY_FILE=/var/lib/rongos/secrets/llm_key
ENV

cat > "$STAGE/README-SETUP.txt" <<'TXT'
rongos x86_64 UEFI Standalone AI OS (ThinkPad / PC)
===================================================

1. Configure your model API key BEFORE booting (optional):
   - Edit rongos/gateway.env on this FAT32 drive (default: DeepSeek).
   - Save your API key (no trailing spaces) to rongos/llm_key on this drive.
   - On first boot, rongos imports llm_key into /var/lib/rongos/secrets/llm_key (0600)
     on the ext4 RONGOS_DATA partition and deletes the plaintext seed file from FAT32.

2. Boot ThinkPad / PC:
   - Enter BIOS (F1 on ThinkPad) -> disable Secure Boot (UEFI-only or Both).
   - Plug in Ethernet cable (Intel e1000e/igc, Realtek r8169, or USB-C Ethernet).
   - Press F12 at boot -> select this USB drive -> boots straight into rongos> shell.

3. Run your first OS-as-Agent task:
   do tokens=15000 allow_exec=true -- Inspect the workspace and write hello.md
TXT

if [ -n "$EXTRA_CMDLINE" ]; then
  printf '%s\n' "$EXTRA_CMDLINE" > "$STAGE/cmdline.extra"
fi

if [ -n "$SEED_KEY_FILE" ] && [ -s "$SEED_KEY_FILE" ]; then
  (umask 077 && cp "$SEED_KEY_FILE" "$STAGE/llm_key")
fi

docker run --rm --platform linux/amd64 \
  -v "$STAGE":/stage:ro \
  -v "$OUT_DIR":/out \
  "$ALPINE" sh -c '
set -eu
apk add --no-cache sfdisk dosfstools mtools e2fsprogs >/dev/null 2>&1

# 1. 构建 64 MiB FAT32 ESP 分区镜像 (131072 sectors * 512B)
dd if=/dev/zero of=/tmp/esp.img bs=1M count=64 status=none
mkfs.vfat -F 32 -n RONGOS_BOOT /tmp/esp.img >/dev/null
mmd -i /tmp/esp.img ::/EFI ::/EFI/BOOT ::/rongos
mcopy -i /tmp/esp.img /stage/BOOTX64.EFI ::/EFI/BOOT/BOOTX64.EFI
mcopy -i /tmp/esp.img /stage/gateway.env ::/rongos/gateway.env
mcopy -i /tmp/esp.img /stage/README-SETUP.txt ::/rongos/README-SETUP.txt
[ -f /stage/cmdline.extra ] && mcopy -i /tmp/esp.img /stage/cmdline.extra ::/rongos/cmdline.extra
[ -f /stage/llm_key ] && mcopy -i /tmp/esp.img /stage/llm_key ::/rongos/llm_key

# 2. 构建 190 MiB ext4 RONGOS_DATA 分区镜像 (389120 sectors * 512B)
rm -rf /tmp/data-fs
mkdir -p /tmp/data-fs/agents /tmp/data-fs/gateway /tmp/data-fs/workspaces /tmp/data-fs/secrets
chmod 700 /tmp/data-fs/secrets
mke2fs -q -t ext4 -O ^64bit,^metadata_csum -d /tmp/data-fs -L RONGOS_DATA /tmp/data.img 190M

# 3. 组装 256 MiB GPT 磁盘镜像:
#    p1: start=2048,   size=131072 (64 MiB),  type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B (EFI System)
#    p2: start=133120, size=389120 (190 MiB), type=0FC63DAF-8483-4772-8E79-3D69D8477DE4 (Linux fs)
dd if=/dev/zero of=/tmp/disk.img bs=1M count=256 status=none
sfdisk --quiet /tmp/disk.img <<EOF
label: gpt
unit: sectors
first-lba: 2048

start=2048, size=131072, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="RONGOS_BOOT"
start=133120, size=389120, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="RONGOS_DATA"
EOF

dd if=/tmp/esp.img  of=/tmp/disk.img bs=512 seek=2048   conv=notrunc status=none
dd if=/tmp/data.img of=/tmp/disk.img bs=512 seek=133120 conv=notrunc status=none
cp /tmp/disk.img "/out/'"$OUT_BASE"'"
sfdisk -l "/out/'"$OUT_BASE"'"
'

echo "UEFI_IMAGE_READY: $OUT_IMG"
echo "Flash to USB stick (macOS): sudo dd if=$OUT_IMG of=/dev/rdiskN bs=4m status=progress"
echo "Flash to USB stick (Linux): sudo dd if=$OUT_IMG of=/dev/sdX bs=4M status=progress conv=fsync"
