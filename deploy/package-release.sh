#!/usr/bin/env bash
# deploy/package-release.sh — 构建“一核多发”发布归档与 SHA256SUMS
# 形态 1 (Beta): Linux 单机 Agent 运行时 (x86_64 / aarch64)
# 形态 2 (Preview): 独立 AI OS aarch64 镜像与板卡 A/B 固件工具链
# 形态 3 (M13): ThinkPad / 通用 x86_64 PC UEFI 裸机启动盘镜像
set -euo pipefail

VERSION="${1:-v0.3.0}"
OUT_DIR="${2:-dist}"
AGENTS="echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker"

mkdir -p "$OUT_DIR"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rongos-pkg.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

make_tar() {
  local out="$1"
  local src_dir="$2"
  local pkg="$3"
  if tar --no-xattrs -cf /dev/null /dev/null 2>/dev/null; then
    COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out" -C "$src_dir" "$pkg"
  else
    COPYFILE_DISABLE=1 tar -czf "$out" -C "$src_dir" "$pkg"
  fi
}

assert_no_secrets() {
  local dir="$1"
  if find "$dir" -name '.anthropic_key' -o -name '*.key' | grep -q .; then
    echo "FAIL: 发现残留密钥文件于 $dir" >&2
    exit 1
  fi
  if grep -rn "sk-ant-" "$dir" 2>/dev/null | grep -v "sk-ant-\.\.\." | grep -q .; then
    echo "FAIL: 发现疑似明文 API Key 于 $dir" >&2
    exit 1
  fi
}

package_runtime() {
  local arch="$1"
  local rel_dir="target/${arch}-unknown-linux-musl/release"
  if [ ! -f "$rel_dir/agentd" ] || [ ! -f "$rel_dir/gateway" ] || [ ! -f "$rel_dir/agsh" ] || [ ! -f "$rel_dir/rongos-toolsvc" ]; then
    echo "error: 缺少 $rel_dir 编译产物，请先编译 ${arch}-unknown-linux-musl --release" >&2
    exit 1
  fi
  local pkg="rongos-${VERSION}-linux-${arch}"
  local stage="$WORK/$pkg"
  mkdir -p "$stage/bin" "$stage/agents" "$stage/deploy/systemd" "$stage/deploy/config" "$stage/deploy/tools.d"

  cp "$rel_dir/agentd" "$rel_dir/gateway" "$rel_dir/agsh" "$rel_dir/mock-upstream" "$rel_dir/rongos-toolsvc" "$stage/bin/"
  chmod 755 "$stage/bin/"*

  for a in $AGENTS; do
    mkdir -p "$stage/agents/$a"
    cp "$rel_dir/$a" "$stage/agents/$a/agent"
    chmod 755 "$stage/agents/$a/agent"
    cp "agents/$a/manifest.toml" "$stage/agents/$a/manifest.toml"
  done

  cp deploy/install-host.sh "$stage/deploy/install-host.sh"
  chmod 755 "$stage/deploy/install-host.sh"
  cp deploy/install-toolsvc.sh "$stage/deploy/install-toolsvc.sh"
  chmod 755 "$stage/deploy/install-toolsvc.sh"
  cp deploy/tools.d/*.toml "$stage/deploy/tools.d/"
  cp deploy/systemd/*.service "$stage/deploy/systemd/"
  cp deploy/config/*.env.example "$stage/deploy/config/"
  cp README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE THIRD_PARTY_NOTICES.md "$stage/"
  printf '%s\n' "$VERSION" > "$stage/VERSION"

  assert_no_secrets "$stage"
  make_tar "$OUT_DIR/${pkg}.tar.gz" "$WORK" "$pkg"
  echo "PACKAGED: $OUT_DIR/${pkg}.tar.gz"
}

package_os_preview() {
  if [ ! -f "build-aarch64/Image" ] || [ ! -f "build-aarch64/initramfs.cpio.gz" ]; then
    echo "error: 缺少 build-aarch64/{Image,initramfs.cpio.gz}，请先构建 aarch64 镜像" >&2
    exit 1
  fi
  if gzip -dc build-aarch64/initramfs.cpio.gz | cpio -t --quiet 2>/dev/null | grep -q '\.anthropic_key'; then
    echo "FAIL: build-aarch64/initramfs.cpio.gz 内含 .anthropic_key，严禁打包发布" >&2
    exit 1
  fi
  local pkg="rongos-${VERSION}-os-aarch64-preview"
  local stage="$WORK/$pkg"
  mkdir -p "$stage/boot"
  cp build-aarch64/Image build-aarch64/initramfs.cpio.gz "$stage/boot/"
  cp -R board "$stage/board"
  cp README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE THIRD_PARTY_NOTICES.md "$stage/"
  printf '%s\n' "$VERSION" > "$stage/VERSION"

  assert_no_secrets "$stage"
  make_tar "$OUT_DIR/${pkg}.tar.gz" "$WORK" "$pkg"
  echo "PACKAGED: $OUT_DIR/${pkg}.tar.gz"
}

package_pc_uefi() {
  if [ ! -f "build-pc/rongos-pc-x86_64-uefi.img" ]; then
    echo "error: 缺少 build-pc/rongos-pc-x86_64-uefi.img，请先运行 make pc-image" >&2
    exit 1
  fi
  local pkg="rongos-${VERSION}-pc-x86_64-uefi"
  local stage="$WORK/$pkg"
  mkdir -p "$stage"
  cp build-pc/rongos-pc-x86_64-uefi.img "$stage/rongos-pc-x86_64-uefi.img"
  cp board/README.md "$stage/BOARD-GUIDE.md"
  cp README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE THIRD_PARTY_NOTICES.md "$stage/"
  printf '%s\n' "$VERSION" > "$stage/VERSION"

  assert_no_secrets "$stage"
  make_tar "$OUT_DIR/${pkg}.tar.gz" "$WORK" "$pkg"
  echo "PACKAGED: $OUT_DIR/${pkg}.tar.gz"
}

package_runtime aarch64
package_runtime x86_64
package_os_preview
package_pc_uefi

(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum rongos-${VERSION}-*.tar.gz > SHA256SUMS
  else
    shasum -a 256 rongos-${VERSION}-*.tar.gz > SHA256SUMS
  fi
)
echo "CHECKSUMS: $OUT_DIR/SHA256SUMS"
cat "$OUT_DIR/SHA256SUMS"
