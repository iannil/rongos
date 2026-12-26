#!/usr/bin/env bash
# deploy/package-release.sh — rongos 1.0 发布汇总:19 个产物 + SHA256SUMS,以及 --check 校验。
#
# 用法:
#   package-release.sh <version> <dist_dir>            # 汇总(各 build-* 目录 -> dist_dir),完成后自动校验
#   package-release.sh <version> <dist_dir> --check    # 只校验 dist_dir
#
# 汇总不改写任何产物内容,只拷贝并改成规格第 3 节的文件名。
# --check 的判据(门禁 D1-5):
#   1. 目录里恰好 20 个文件(19 个产物 + SHA256SUMS)
#   2. SHA256SUMS 恰好 19 行、覆盖这 19 个名字、逐个校验通过
#   3. 四个原始镜像的字节数与 GPT 分区布局;两个 qcow2 的虚拟大小(线 2:32 GiB)
#   4. OVA 的三个条目与顺序、.mf 里的两个 SHA-256、OVF 钉的外设与固件
#   5. deb 的 Architecture/Depends、rpm 的 ARCH/Requires
#   6. tarball 里没有 mock-upstream 与密钥文件,底座带 11 个 Agent 与模型供给三件,应用层带门户与安装脚本
#   7. 线 2:两个 qcow2 与 OVF 的 ovf:capacity 都是 32 GiB;deb / rpm / tarball 带 rongos-model、llama-server 与 rongos-llama.service;任何产物里都没有 mock-openai-upstream
set -euo pipefail

VERSION="${1:?用法: package-release.sh <version> <dist_dir> [--check]}"
DIST="${2:?用法: package-release.sh <version> <dist_dir> [--check]}"
MODE="${3:-}"
case "$MODE" in ""|--check) ;; *) echo "error: 第三个参数只能是 --check" >&2; exit 2 ;; esac

ALPINE="${ALPINE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
. "$ROOT/packaging/containers.env"

PACKAGES="rongos_${VERSION}_amd64.deb
rongos_${VERSION}_arm64.deb
rongos-factory_${VERSION}_amd64.deb
rongos-factory_${VERSION}_arm64.deb
rongos-${VERSION}-1.x86_64.rpm
rongos-${VERSION}-1.aarch64.rpm
rongos-factory-${VERSION}-1.x86_64.rpm
rongos-factory-${VERSION}-1.aarch64.rpm
rongos-${VERSION}-linux-x86_64.tar.gz
rongos-${VERSION}-linux-aarch64.tar.gz
rongos-factory-${VERSION}-linux-x86_64.tar.gz
rongos-factory-${VERSION}-linux-aarch64.tar.gz"
ALL="rongos-${VERSION}-pc-x86_64-uefi.img
rongos-${VERSION}-pc-x86_64-uefi-min.img
rongos-${VERSION}-board-aarch64.img
rongos-${VERSION}-board-aarch64-min.img
rongos-${VERSION}-vm-x86_64.qcow2
rongos-${VERSION}-vm-aarch64.qcow2
rongos-${VERSION}-vm-x86_64.ova
$PACKAGES"

# 源路径:发布名
SOURCES="build-pc/rongos-pc-x86_64-uefi.img:rongos-${VERSION}-pc-x86_64-uefi.img
build-pc/rongos-pc-x86_64-uefi-min.img:rongos-${VERSION}-pc-x86_64-uefi-min.img
build-aarch64/rongos-board-aarch64.img:rongos-${VERSION}-board-aarch64.img
build-aarch64/rongos-board-aarch64-min.img:rongos-${VERSION}-board-aarch64-min.img
build-pc/rongos-vm-x86_64.qcow2:rongos-${VERSION}-vm-x86_64.qcow2
build-arm64-uefi/rongos-vm-aarch64.qcow2:rongos-${VERSION}-vm-aarch64.qcow2
build-pc/rongos-vm-x86_64.ova:rongos-${VERSION}-vm-x86_64.ova"
for p in $PACKAGES; do SOURCES="$SOURCES
build-pkgs/$p:$p"; done

fail() { echo "RELEASE-CHECK FAIL: $*" >&2; exit 1; }
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
size_of() { stat -f %z "$1" 2>/dev/null || stat -c %s "$1"; }

LAYOUT_CHECK='
set -eu
apk add --no-cache sfdisk >/dev/null 2>&1
got() { sfdisk -d "/dist/$1" | sed -n "s/.*start= *\([0-9]*\), size= *\([0-9]*\),.*name=\"\([^\"]*\)\".*/\1:\2:\3/p"; }
chk() {
  img="$1"; shift
  want=$(printf "%s\n" "$@")
  have=$(got "$img")
  [ "$have" = "$want" ] || { echo "布局不符: $img" >&2; echo "期望:" >&2; echo "$want" >&2; echo "实际:" >&2; echo "$have" >&2; exit 1; }
}
chk "rongos-'"$VERSION"'-pc-x86_64-uefi.img"     "2048:262144:RONGOS_BOOT" "264192:3928064:RONGOS_DATA"
chk "rongos-'"$VERSION"'-pc-x86_64-uefi-min.img" "2048:262144:RONGOS_BOOT" "264192:520192:RONGOS_DATA"
chk "rongos-'"$VERSION"'-board-aarch64.img"      "2048:262144:BOOT" "264192:524288:ROOT_A" "788480:524288:ROOT_B" "1312768:2125824:DATA"
chk "rongos-'"$VERSION"'-board-aarch64-min.img"  "2048:262144:BOOT" "264192:524288:ROOT_A" "788480:524288:ROOT_B" "1312768:2125824:DATA"
echo LAYOUT-OK
'
DEB_CHECK='
set -eu
chk() {
  a=$(dpkg-deb -f "/dist/$1" Architecture); [ "$a" = "$2" ] || { echo "$1 架构 $a,应为 $2" >&2; exit 1; }
  d=$(dpkg-deb -f "/dist/$1" Depends)
  case "$d" in *"$3"*) ;; *) echo "$1 的 Depends 里没有 $3: $d" >&2; exit 1 ;; esac
  case "$(dpkg-deb -c "/dist/$1")" in *mock-openai-upstream*) echo "$1 里含 mock-openai-upstream" >&2; exit 1 ;; esac
}
need() {
  f="$1"; shift
  l=$(dpkg-deb -c "/dist/$f")
  for p in "$@"; do
    case "$l" in *"$p"*) ;; *) echo "$f 里没有 $p" >&2; exit 1 ;; esac
  done
}
chk "rongos_'"$VERSION"'_amd64.deb"         amd64 "systemd"
chk "rongos_'"$VERSION"'_arm64.deb"         arm64 "systemd"
chk "rongos-factory_'"$VERSION"'_amd64.deb" amd64 "rongos (= '"$VERSION"')"
chk "rongos-factory_'"$VERSION"'_arm64.deb" arm64 "rongos (= '"$VERSION"')"
need "rongos_'"$VERSION"'_amd64.deb" /usr/bin/rongos-model /usr/lib/rongos/llama-server /usr/lib/systemd/system/rongos-llama.service
need "rongos_'"$VERSION"'_arm64.deb" /usr/bin/rongos-model /usr/lib/rongos/llama-server /usr/lib/systemd/system/rongos-llama.service
echo DEB-OK
'
RPM_CHECK='
set -eu
chk() {
  a=$(rpm -qp --qf "%{ARCH}\n" "/dist/$1"); [ "$a" = "$2" ] || { echo "$1 架构 $a,应为 $2" >&2; exit 1; }
  rpm -qp --requires "/dist/$1" | grep -q -F "$3" || { echo "$1 的 Requires 里没有 $3" >&2; exit 1; }
  case "$(rpm -qlp "/dist/$1")" in *mock-openai-upstream*) echo "$1 里含 mock-openai-upstream" >&2; exit 1 ;; esac
}
need() {
  f="$1"; shift
  l=$(rpm -qlp "/dist/$f")
  for p in "$@"; do
    case "$l" in *"$p"*) ;; *) echo "$f 里没有 $p" >&2; exit 1 ;; esac
  done
}
chk "rongos-'"$VERSION"'-1.x86_64.rpm"          x86_64  "systemd"
chk "rongos-'"$VERSION"'-1.aarch64.rpm"         aarch64 "systemd"
chk "rongos-factory-'"$VERSION"'-1.x86_64.rpm"  x86_64  "rongos = '"$VERSION"'"
chk "rongos-factory-'"$VERSION"'-1.aarch64.rpm" aarch64 "rongos = '"$VERSION"'"
need "rongos-'"$VERSION"'-1.x86_64.rpm" /usr/bin/rongos-model /usr/lib/rongos/llama-server /usr/lib/systemd/system/rongos-llama.service
need "rongos-'"$VERSION"'-1.aarch64.rpm" /usr/bin/rongos-model /usr/lib/rongos/llama-server /usr/lib/systemd/system/rongos-llama.service
echo RPM-OK
'

check() {
  [ -d "$DIST" ] || fail "$DIST 不存在"
  DIST_ABS="$(cd "$DIST" && pwd)"

  # 1. 恰好 20 个文件
  expected=$(printf '%s\nSHA256SUMS\n' "$ALL" | LC_ALL=C sort)
  actual=$(cd "$DIST" && ls -1 | LC_ALL=C sort)
  [ "$actual" = "$expected" ] || fail "目录内容与规格不符(多出的文件请手工移走,本脚本不删任何东西)
期望:
$expected
实际:
$actual"

  # 2. SHA256SUMS
  [ "$(wc -l < "$DIST/SHA256SUMS" | tr -d ' ')" = 19 ] || fail "SHA256SUMS 不是 19 行"
  [ "$(cut -c 67- "$DIST/SHA256SUMS" | LC_ALL=C sort)" = "$(printf '%s\n' $ALL | LC_ALL=C sort)" ] \
    || fail "SHA256SUMS 覆盖的文件名不是这 19 个"
  ( cd "$DIST" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS >/dev/null; else shasum -a 256 -c SHA256SUMS >/dev/null; fi ) \
    || fail "SHA256SUMS 校验未通过"

  # 3. 原始镜像的字节数与布局;qcow2 的虚拟大小
  for pair in "pc-x86_64-uefi.img:2147483648" "pc-x86_64-uefi-min.img:402653184" \
              "board-aarch64.img:1761607680" "board-aarch64-min.img:1761607680"; do
    f="rongos-${VERSION}-${pair%%:*}"; want="${pair##*:}"
    got=$(size_of "$DIST/$f")
    [ "$got" = "$want" ] || fail "$f 大小 $got 字节,应为 $want"
  done
  docker run --rm --platform linux/amd64 -v "$DIST_ABS":/dist:ro "$ALPINE" sh -c "$LAYOUT_CHECK" \
    || fail "镜像分区布局不对"
  for q in vm-x86_64.qcow2 vm-aarch64.qcow2; do
    # qemu-img 的 JSON 里 children[0].info 的 "virtual-size"(= 文件长度)排在顶层 "virtual-size" 之前,不锚定缩进会取错
    vs=$(qemu-img info --output=json "$DIST/rongos-${VERSION}-$q" | sed -n 's/^    "virtual-size": *\([0-9]*\).*/\1/p' | head -1)
    [ "$vs" = 34359738368 ] || fail "rongos-${VERSION}-$q 虚拟大小 $vs,应为 34359738368"
  done

  # 4. OVA
  ova="$DIST/rongos-${VERSION}-vm-x86_64.ova"
  base="rongos-${VERSION}-vm-x86_64"
  want_entries="$base.ovf
$base.mf
$base.vmdk"
  entries=$(tar -tf "$ova")
  [ "$entries" = "$want_entries" ] || fail "OVA 条目或顺序不对:
$entries"
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/rongos-relcheck.XXXXXX")"
  trap 'rm -rf "$tmp"' EXIT
  tar -xf "$ova" -C "$tmp"
  [ "$(sed -n "s/^SHA256($base\.ovf)= //p" "$tmp/$base.mf")" = "$(sha256_of "$tmp/$base.ovf")" ] \
    || fail "OVA .mf 里 OVF 的 SHA-256 不对"
  [ "$(sed -n "s/^SHA256($base\.vmdk)= //p" "$tmp/$base.mf")" = "$(sha256_of "$tmp/$base.vmdk")" ] \
    || fail "OVA .mf 里 VMDK 的 SHA-256 不对"
  grep -q '<rasd:ResourceSubType>E1000e</rasd:ResourceSubType>' "$tmp/$base.ovf" || fail "OVF 网卡不是 e1000e"
  grep -q '<rasd:ResourceSubType>AHCI</rasd:ResourceSubType>' "$tmp/$base.ovf" || fail "OVF 磁盘控制器不是 AHCI"
  grep -q 'vmw:key="firmware" vmw:value="efi"' "$tmp/$base.ovf" || fail "OVF 未声明 UEFI"
  # OVF 声明的磁盘容量与文件大小必须与实际一致(Task 5 首轮把 qcow2 文件长度写进过 ovf:capacity,当时没有自动门禁能发现)
  [ "$(sed -n 's/.*ovf:capacity="\([0-9]*\)".*/\1/p' "$tmp/$base.ovf" | head -1)" = 34359738368 ] \
    || fail "OVF 的 ovf:capacity 不是 34359738368"
  [ "$(sed -n "s/.*ovf:href=\"$base\.vmdk\"[^>]*ovf:size=\"\([0-9]*\)\".*/\1/p" "$tmp/$base.ovf" | head -1)" = "$(size_of "$tmp/$base.vmdk")" ] \
    || fail "OVF 的 ovf:size 与 VMDK 实际字节数不一致"

  # 5. deb / rpm 的架构与依赖声明
  docker run --rm --platform linux/amd64 -v "$DIST_ABS":/dist:ro "$DEBIAN_IMAGE" sh -c "$DEB_CHECK" \
    || fail "deb 的架构或依赖声明不对"
  docker run --rm --platform linux/amd64 -v "$DIST_ABS":/dist:ro "$ROCKY_IMAGE" sh -c "$RPM_CHECK" \
    || fail "rpm 的架构或依赖声明不对"

  # 6. tarball:四个 tarball 同一套判据;先读条目(读不出即失败),再判负例与正向内容
  for t in $PACKAGES; do
    case "$t" in *.tar.gz) ;; *) continue ;; esac
    list="$tmp/$t.list"
    tar -tzf "$DIST/$t" > "$list" || fail "$t 读不出条目"
    if grep -q 'mock-upstream' "$list"; then fail "$t 里含 mock-upstream"; fi
    if grep -q 'mock-openai-upstream' "$list"; then fail "$t 里含 mock-openai-upstream"; fi
    if grep -Eq '(^|/)\.anthropic_key$|\.key$' "$list"; then fail "$t 里含疑似密钥文件"; fi
    case "$t" in
      rongos-factory-*)
        grep -q "deploy/install-factory.sh" "$list" || fail "$t 缺 deploy/install-factory.sh"
        grep -q "factory/web/index.html" "$list" || fail "$t 缺 factory/web/index.html" ;;
      rongos-*)
        grep -q "deploy/install-host.sh" "$list" || fail "$t 缺 deploy/install-host.sh"
        grep -q "/bin/rongos-model$" "$list" || fail "$t 缺 bin/rongos-model"
        grep -q "/bin/llama-server$" "$list" || fail "$t 缺 bin/llama-server"
        grep -q "deploy/systemd/rongos-llama.service$" "$list" || fail "$t 缺 deploy/systemd/rongos-llama.service"
        for a in echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker preview; do
          grep -q "/agents/$a/agent$" "$list" || fail "$t 缺 Agent $a"
        done ;;
    esac
  done

  # 7. 线 2:门禁用的 mock-openai-upstream 不得进任何产物(镜像按字节 grep;deb / rpm / tarball 已在上面按条目名拦过)
  # 盲区:字节 grep 对裸 img / initramfs 有效,但看不进 qcow2 的压缩簇与 OVA 里 tar 包着的 VMDK;
  # 那两类靠 collect() 的正向守卫(build*/fs 暂存树 + initramfs 条目清单)与构建配方不暂存 mock 来保证。
  for f in $ALL; do
    case "$f" in *.deb|*.rpm|*.tar.gz) continue ;; esac
    if LC_ALL=C grep -qa 'mock-openai-upstream' "$DIST/$f"; then fail "$f 里含 mock-openai-upstream"; fi
  done

  echo "RELEASE-CHECK-OK: $DIST (19 个产物 + SHA256SUMS)"
}

collect() {
  # 宿主的 API Key 不得进任何镜像:fs_recipe 在宿主导出 ANTHROPIC_API_KEY 时会写 build*/fs/.anthropic_key,
  # 随 initramfs 进内核与镜像(旧版脚本对 aarch64 initramfs 的那条硬拦在 1.0 的整文件重写里丢了)。
  for k in build*/fs/.anthropic_key; do
    [ -e "$k" ] || continue
    echo "error: $k 存在(宿主 ANTHROPIC_API_KEY 被打进了镜像),拒绝汇总;请删掉它与 build*/initramfs.cpio.gz(以及依赖它们的内核/镜像产物),在不带 ANTHROPIC_API_KEY 的环境下重跑 make release-1.0" >&2
    exit 1
  done
  # 线 2(T7-6):门禁用的 mock-openai-upstream 不得进任何镜像暂存树——check() 的字节 grep 看不进
  # qcow2 的压缩簇与 OVA 里 tar 包着的 VMDK,所以在汇总前按文件名正向拦一次。
  for d in build*/fs; do
    [ -d "$d" ] || continue
    hit=$(find "$d" -name '*mock-openai-upstream*' -print -quit 2>/dev/null || true)
    if [ -n "$hit" ]; then
      echo "error: $hit 出现在镜像暂存树里,严禁打包发布" >&2
      exit 1
    fi
  done
  for f in build*/initramfs.cpio.gz; do
    [ -f "$f" ] || continue
    list="$(mktemp "${TMPDIR:-/tmp}/rongos-initramfs.XXXXXX")"
    if ! gzip -dc "$f" | cpio -t --quiet > "$list" 2>/dev/null; then
      rm -f "$list"
      echo "error: $f 读不出条目清单(需要 gzip 与 cpio),拒绝汇总" >&2
      exit 1
    fi
    if grep -q '\.anthropic_key' "$list"; then
      rm -f "$list"
      echo "error: $f 内含 .anthropic_key,严禁打包发布" >&2
      exit 1
    fi
    if grep -q 'mock-openai-upstream' "$list"; then
      rm -f "$list"
      echo "error: $f 内含 mock-openai-upstream,严禁打包发布" >&2
      exit 1
    fi
    rm -f "$list"
  done
  mkdir -p "$DIST"
  while IFS=: read -r src dst; do
    [ -n "$src" ] || continue
    [ -f "$src" ] || { echo "error: 缺少 $src(先跑 make release-1.0 依赖的各构建目标)" >&2; exit 1; }
    cp "$src" "$DIST/$dst"
  done <<EOF
$SOURCES
EOF
  ( cd "$DIST" && if command -v sha256sum >/dev/null 2>&1; then sha256sum $ALL > SHA256SUMS; else shasum -a 256 $ALL > SHA256SUMS; fi )
  check
}

if [ "$MODE" = --check ]; then check; else collect; fi
