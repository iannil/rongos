#!/bin/sh
# 在 Alpine 容器内运行:把分区/文件系统工具及其动态库闭包拷进镜像文件树。
# 用法: fetch-tools.sh /out
# 产物布局(与 busybox --install 的 /bin 隔离,避免同名 applet 覆盖):
#   /out/lib/ld-musl-<arch>.so.1            ELF 解释器(必须是这个绝对路径)
#   /out/opt/rongos/tools/bin/<tool>        工具本体
#   /out/opt/rongos/tools/lib/*.so*         依赖库
set -eu
OUT="$1"
# 注:alpine 3.20 的 gptfdisk 只含 cgdisk/fixparts/gdisk,sgdisk 是独立包(实测 apk info -L)。
apk add --no-cache gptfdisk sgdisk dosfstools e2fsprogs >/dev/null
ARCH="$(uname -m)"
mkdir -p "$OUT/lib" "$OUT/opt/rongos/tools/bin" "$OUT/opt/rongos/tools/lib"
LOADER="$(readlink -f "/lib/ld-musl-$ARCH.so.1")"
cp "$LOADER" "$OUT/lib/ld-musl-$ARCH.so.1"
for t in sgdisk mkfs.vfat mkfs.ext4 e2fsck; do
  p="$(command -v "$t")" || { echo "fetch-tools: 找不到 $t" >&2; exit 1; }
  r="$(readlink -f "$p")"
  cp "$r" "$OUT/opt/rongos/tools/bin/$t"
  ldd "$r" | awk '{ if ($3 ~ /^\//) print $3; else if ($1 ~ /^\//) print $1 }' | while read -r lib; do
    cp "$(readlink -f "$lib")" "$OUT/opt/rongos/tools/lib/$(basename "$lib")"
  done
done
echo "FETCH-TOOLS-OK $ARCH"
