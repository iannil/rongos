#!/usr/bin/env bash
# packaging/make-tarballs.sh — 构建 rongos 与 rongos-factory 的用户态 tarball。
# 用法: make-tarballs.sh <version> <arch:x86_64|aarch64> <outdir>
# 底座:   bin/{agentd,gateway,agsh,rongos-app,rongos-model,llama-server} agents/<name>/{agent,manifest.toml} deploy/{install-host.sh,systemd,config} 文档 VERSION
# 应用层: bin/{rongos-app,factoryd,factoryctl,rongos-toolsvc} apps/{factory,toolsvc,portal} packaging/build-rongos-app.sh
#         deploy/{install-app.sh,uninstall-app.sh,install-factory.sh,systemd,config,tools.d} 文档 VERSION
# mock-upstream 不进任何 tarball(全局约束)。安装脚本按当前目录找 agents/ 与 deploy/,解压后 cd 进去再执行。
set -euo pipefail
VERSION="${1:?version}"; ARCH="${2:?arch}"; OUT="${3:?outdir}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
case "$ARCH" in x86_64|aarch64) ;; *) echo "error: arch 只能是 x86_64 或 aarch64" >&2; exit 2 ;; esac
REL="$ROOT/target/${ARCH}-unknown-linux-musl/release"
AGENTS="echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker preview"
DOCS="README.md CHANGELOG.md LICENSE-MIT LICENSE-APACHE THIRD_PARTY_NOTICES.md"

assert_no_secrets() {
  local dir="$1"
  if find "$dir" -name '.anthropic_key' -o -name '*.key' | grep -q .; then
    echo "FAIL: 发现残留密钥文件于 $dir" >&2; exit 1
  fi
  if grep -rn "sk-ant-" "$dir" 2>/dev/null | grep -v "sk-ant-\.\.\." | grep -q .; then
    echo "FAIL: 发现疑似明文 API Key 于 $dir" >&2; exit 1
  fi
}
make_tar() {
  local out="$1" src_dir="$2" pkg="$3"
  if tar --no-xattrs -cf /dev/null /dev/null 2>/dev/null; then
    COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out" -C "$src_dir" "$pkg"
  else
    COPYFILE_DISABLE=1 tar -czf "$out" -C "$src_dir" "$pkg"
  fi
}

for b in agentd gateway agsh factoryd factoryctl rongos-toolsvc rongos-model rongos-app; do
  [ -f "$REL/$b" ] || { echo "error: 缺少 $REL/$b,请先 cargo build --release --target ${ARCH}-unknown-linux-musl" >&2; exit 1; }
done
case "$ARCH" in x86_64) LLAMA_SRC="$ROOT/build/llama-server-amd64" ;; *) LLAMA_SRC="$ROOT/build/llama-server-aarch64" ;; esac
[ -f "$LLAMA_SRC" ] || { echo "error: 缺少 $LLAMA_SRC,请先 make build/llama-server-$( [ "$ARCH" = x86_64 ] && echo amd64 || echo aarch64 )" >&2; exit 1; }
for d in $DOCS; do [ -f "$ROOT/$d" ] || { echo "error: 缺少 $d" >&2; exit 1; }; done

mkdir -p "$OUT"; OUT_ABS="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rongos-tar.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# 底座
base="rongos-${VERSION}-linux-${ARCH}"
stage="$WORK/$base"
mkdir -p "$stage/bin" "$stage/deploy/systemd" "$stage/deploy/config" "$stage/packaging"
install -m755 "$REL/agentd" "$stage/bin/agentd"
install -m755 "$REL/gateway" "$stage/bin/gateway"
install -m755 "$REL/agsh" "$stage/bin/agsh"
install -m755 "$REL/rongos-model" "$stage/bin/rongos-model"
install -m755 "$REL/rongos-app" "$stage/bin/rongos-app"
install -m755 "$LLAMA_SRC" "$stage/bin/llama-server"
for a in $AGENTS; do
  install -d "$stage/agents/$a"
  install -m755 "$REL/$a" "$stage/agents/$a/agent"
  install -m644 "$ROOT/agents/$a/manifest.toml" "$stage/agents/$a/manifest.toml"
done
install -m755 "$ROOT/build/preview-busybox-$ARCH" "$stage/agents/preview/busybox"
python3 -I "$ROOT/packaging/preview-digest.py" "$stage/agents/preview"
install -m755 "$ROOT/deploy/install-host.sh" "$ROOT/deploy/install-app.sh" "$ROOT/deploy/uninstall-app.sh" "$stage/deploy/"
install -m644 "$ROOT/deploy/app-common.sh" "$ROOT/deploy/publish-units.py" "$ROOT/deploy/install-rapp.py" "$stage/deploy/"
install -m755 "$ROOT/packaging/build-rongos-app.sh" "$stage/packaging/build-rongos-app.sh"
install -m644 "$ROOT/deploy/systemd/rongos-agentd.service" "$ROOT/deploy/systemd/rongos-gateway.service" "$ROOT/deploy/systemd/rongos-llama.service" "$ROOT/deploy/systemd/rongos-app@.service" "$stage/deploy/systemd/"
install -m644 "$ROOT/deploy/config/agentd.env.example" "$ROOT/deploy/config/gateway.env.example" "$stage/deploy/config/"
for d in $DOCS; do install -m644 "$ROOT/$d" "$stage/"; done
printf '%s\n' "$VERSION" > "$stage/VERSION"
assert_no_secrets "$stage"
make_tar "$OUT_ABS/$base.tar.gz" "$WORK" "$base"

# 应用层
fac="rongos-factory-${VERSION}-linux-${ARCH}"
stage="$WORK/$fac"
mkdir -p "$stage/bin" "$stage/factory/web" "$stage/deploy/systemd" "$stage/deploy/config" "$stage/deploy/tools.d" "$stage/packaging" "$stage/apps"
install -m755 "$REL/rongos-app" "$stage/bin/rongos-app"
install -m755 "$REL/factoryd" "$stage/bin/factoryd"
install -m755 "$REL/factoryctl" "$stage/bin/factoryctl"
install -m755 "$REL/rongos-toolsvc" "$stage/bin/rongos-toolsvc"
install -m644 "$ROOT/factory/web/index.html" "$stage/factory/web/index.html"
for app in factory toolsvc portal; do
  install -d "$stage/apps/$app/Contents"
  install -m644 "$ROOT/apps/$app/Contents/Info.plist" "$stage/apps/$app/Contents/"
  install -m644 "$ROOT/apps/$app/README.md" "$stage/apps/$app/"
done
install -m644 "$ROOT/deploy/migrate-factory.py" "$stage/deploy/"
install -m755 "$ROOT/deploy/install-factory.sh" "$ROOT/deploy/install-app.sh" "$ROOT/deploy/uninstall-app.sh" "$stage/deploy/"
install -m644 "$ROOT/deploy/app-common.sh" "$ROOT/deploy/publish-units.py" "$ROOT/deploy/install-rapp.py" "$stage/deploy/"
install -m755 "$ROOT/packaging/build-rongos-app.sh" "$stage/packaging/build-rongos-app.sh"
install -m644 "$ROOT/deploy/systemd/rongos-factoryd.service" "$ROOT/deploy/systemd/rongos-toolsvc.service" "$ROOT/deploy/systemd/rongos-app@.service" "$stage/deploy/systemd/"
install -m644 "$ROOT/deploy/config/factoryd.env.example" "$stage/deploy/config/"
install -m644 "$ROOT"/deploy/tools.d/*.toml "$stage/deploy/tools.d/"
for d in $DOCS; do install -m644 "$ROOT/$d" "$stage/"; done
printf '%s\n' "$VERSION" > "$stage/VERSION"
assert_no_secrets "$stage"
make_tar "$OUT_ABS/$fac.tar.gz" "$WORK" "$fac"

ls -l "$OUT_ABS/$base.tar.gz" "$OUT_ABS/$fac.tar.gz"
echo "TARBALLS-OK $VERSION $ARCH"
