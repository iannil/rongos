#!/usr/bin/env bash
# packaging/build-packages.sh — 构建 rongos 与 rongos-factory 的 deb / rpm。
# 用法: build-packages.sh <version> <arch:x86_64|aarch64> <outdir>
# 二进制取自 target/<arch>-unknown-linux-musl/release;deb 用 dpkg-deb、rpm 用 rpmbuild,
# 都在按 digest 钉住的容器里执行。unit 文件来自 deploy/systemd/*.service,只替换 ExecStart 的前缀。
set -euo pipefail
VERSION="${1:?version}"; ARCH="${2:?arch}"; OUT="${3:?outdir}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
. "$ROOT/packaging/containers.env"
case "$ARCH" in
  x86_64) DEB_ARCH=amd64; PLATFORM=linux/amd64; RPM_TARGET=x86_64; LLAMA_SRC="$ROOT/build/llama-server-amd64" ;;
  aarch64) DEB_ARCH=arm64; PLATFORM=linux/arm64; RPM_TARGET=aarch64; LLAMA_SRC="$ROOT/build/llama-server-aarch64" ;;
  *) echo "error: arch 只能是 x86_64 或 aarch64" >&2; exit 2 ;;
esac
REL="$ROOT/target/${ARCH}-unknown-linux-musl/release"
AGENTS="echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker preview"
for b in agentd gateway agsh factoryd factoryctl rongos-toolsvc rongos-model rongos-app; do
  [ -f "$REL/$b" ] || { echo "error: 缺少 $REL/$b,请先 cargo build --release --target ${ARCH}-unknown-linux-musl" >&2; exit 1; }
done
[ -f "$LLAMA_SRC" ] || { echo "error: 缺少 $LLAMA_SRC,请先 make build/llama-server-$( [ "$ARCH" = x86_64 ] && echo amd64 || echo aarch64 )" >&2; exit 1; }
mkdir -p "$OUT"; OUT_ABS="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rongos-pkg.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

unit_subst() { sed 's#/usr/local/bin/#/usr/bin/#g' "$1"; }

stage_base() {
  local r="$1"
  install -d "$r/usr/bin" "$r/usr/lib/rongos" "$r/opt/rongos/agents" "$r/etc/rongos" "$r/usr/lib/systemd/system"
  install -m755 "$REL/agentd" "$r/usr/bin/rongos-agentd"
  install -m755 "$REL/gateway" "$r/usr/bin/rongos-gateway"
  install -m755 "$REL/agsh" "$r/usr/bin/agsh"
  install -m755 "$REL/rongos-app" "$r/usr/bin/rongos-app"
  install -m755 "$REL/rongos-model" "$r/usr/bin/rongos-model"
  install -m755 "$LLAMA_SRC" "$r/usr/lib/rongos/llama-server"
  for a in $AGENTS; do
    install -d "$r/opt/rongos/agents/$a"
    install -m755 "$REL/$a" "$r/opt/rongos/agents/$a/agent"
    install -m644 "$ROOT/agents/$a/manifest.toml" "$r/opt/rongos/agents/$a/manifest.toml"
  done
  install -m755 "$ROOT/build/preview-busybox-$ARCH" "$r/opt/rongos/agents/preview/busybox"
  python3 -I "$ROOT/packaging/preview-digest.py" "$r/opt/rongos/agents/preview"
  install -m640 "$ROOT/deploy/config/agentd.env.example" "$r/etc/rongos/agentd.env"
  install -m640 "$ROOT/deploy/config/gateway.env.example" "$r/etc/rongos/gateway.env"
  unit_subst "$ROOT/deploy/systemd/rongos-agentd.service" > "$r/usr/lib/systemd/system/rongos-agentd.service"
  unit_subst "$ROOT/deploy/systemd/rongos-gateway.service" > "$r/usr/lib/systemd/system/rongos-gateway.service"
  unit_subst "$ROOT/deploy/systemd/rongos-llama.service" > "$r/usr/lib/systemd/system/rongos-llama.service"
  grep -q '^ExecStart=/usr/bin/rongos-model serve$' "$r/usr/lib/systemd/system/rongos-llama.service" \
    || { echo "error: rongos-llama.service 的 ExecStart 不是 /usr/bin/rongos-model serve" >&2; exit 1; }
  grep -q '^Environment=RONGOS_LLAMA_BIN=/usr/lib/rongos/llama-server$' "$r/usr/lib/systemd/system/rongos-llama.service" \
    || { echo "error: rongos-llama.service 的 RONGOS_LLAMA_BIN 不是 /usr/lib/rongos/llama-server" >&2; exit 1; }
}

stage_factory() {
  local r="$1"
  install -d "$r/usr/share/rongos/bin" "$r/usr/share/rongos/apps" "$r/usr/share/rongos/packaging" "$r/usr/share/rongos/deploy/systemd" "$r/usr/share/rongos/deploy/config" "$r/usr/share/rongos/deploy/tools.d"
  install -m755 "$REL/rongos-app" "$r/usr/share/rongos/bin/rongos-app"
  install -m755 "$REL/factoryd" "$r/usr/share/rongos/bin/factoryd"
  install -m755 "$REL/factoryctl" "$r/usr/share/rongos/bin/factoryctl"
  install -m755 "$REL/rongos-toolsvc" "$r/usr/share/rongos/bin/rongos-toolsvc"
  install -d "$r/usr/share/rongos/factory/web"
  install -m644 "$ROOT/factory/web/index.html" "$r/usr/share/rongos/factory/web/index.html"
  install -m644 "$ROOT/deploy/app-common.sh" "$ROOT/deploy/publish-units.py" "$ROOT/deploy/install-rapp.py" "$ROOT/deploy/migrate-factory.py" "$r/usr/share/rongos/deploy/"
  install -m755 "$ROOT/deploy/install-factory.sh" "$ROOT/deploy/install-app.sh" "$ROOT/deploy/uninstall-app.sh" "$r/usr/share/rongos/deploy/"
  install -m755 "$ROOT/packaging/build-rongos-app.sh" "$r/usr/share/rongos/packaging/"
  install -m644 "$ROOT/deploy/systemd/rongos-factoryd.service" "$ROOT/deploy/systemd/rongos-toolsvc.service" "$ROOT/deploy/systemd/rongos-app@.service" "$r/usr/share/rongos/deploy/systemd/"
  install -m644 "$ROOT/deploy/config/factoryd.env.example" "$r/usr/share/rongos/deploy/config/"
  install -m644 "$ROOT"/deploy/tools.d/*.toml "$r/usr/share/rongos/deploy/tools.d/"
  for app in factory toolsvc portal; do
    install -d "$r/usr/share/rongos/apps/$app/Contents"
    install -m644 "$ROOT/apps/$app/Contents/Info.plist" "$r/usr/share/rongos/apps/$app/Contents/"
    install -m644 "$ROOT/apps/$app/README.md" "$r/usr/share/rongos/apps/$app/"
  done
}

stage_deb() {
  local pkg="$1" r="$WORK/deb/$1"
  install -d "$r/DEBIAN"
  if [ "$pkg" = rongos ]; then stage_base "$r"; else stage_factory "$r"; fi
  sed -e "s/@VERSION@/$VERSION/g" -e "s/@ARCH@/$DEB_ARCH/g" \
    "$ROOT/packaging/deb/$pkg/DEBIAN/control" > "$r/DEBIAN/control"
  cp "$ROOT/packaging/deb/$pkg/DEBIAN/conffiles" "$r/DEBIAN/conffiles"
  for s in preinst postinst prerm postrm; do
    install -m755 "$ROOT/packaging/deb/$pkg/DEBIAN/$s" "$r/DEBIAN/$s"
  done
  if [ "$pkg" = rongos-factory ]; then
    sed "s/@VERSION@/$VERSION/g" "$ROOT/packaging/deb/$pkg/DEBIAN/postinst" > "$r/DEBIAN/postinst"
  fi
}
stage_deb rongos
stage_deb rongos-factory

# rpm 的 staging 树不带 DEBIAN/
mkdir -p "$WORK/rpm/SOURCES" "$WORK/rpm/SPECS" "$WORK/rpm/out-rongos" "$WORK/rpm/out-rongos-factory"
stage_base "$WORK/rpm/SOURCES/rootfs-rongos"
stage_factory "$WORK/rpm/SOURCES/rootfs-rongos-factory"
for p in rongos rongos-factory; do
  sed -e "s/^Version:.*/Version:        $VERSION/" -e "s/@VERSION@/$VERSION/g" "$ROOT/packaging/rpm/$p.spec" > "$WORK/rpm/SPECS/$p.spec"
done

# deb:dpkg-deb --root-owner-group 让包内文件属 root:root
docker run --rm --platform "$PLATFORM" -v "$WORK":/work -v "$OUT_ABS":/out "$DEBIAN_IMAGE" sh -c '
set -eu
dpkg-deb --root-owner-group --build /work/deb/rongos "/out/rongos_'"$VERSION"'_'"$DEB_ARCH"'.deb" >/dev/null
dpkg-deb --root-owner-group --build /work/deb/rongos-factory "/out/rongos-factory_'"$VERSION"'_'"$DEB_ARCH"'.deb" >/dev/null
'

# rpm:staging 树挂成 SOURCES/rootfs-<包>,spec 的 %install 把它拷进 buildroot
docker run --rm --platform "$PLATFORM" -v "$WORK":/work -v "$OUT_ABS":/out "$ROCKY_IMAGE" sh -c '
set -eu
dnf install -y rpm-build >/dev/null 2>&1
for p in rongos rongos-factory; do
  if ! rpmbuild -bb --target '"$RPM_TARGET"' \
       --define "_topdir /work/rpm" --define "__os_install_post %{nil}" \
       --buildroot "/work/rpm/out-$p" "/work/rpm/SPECS/$p.spec" >"/tmp/rpmbuild-$p.log" 2>&1; then
    cat "/tmp/rpmbuild-$p.log"
    exit 1
  fi
  cp "/work/rpm/RPMS/'"$RPM_TARGET"'/$p-'"$VERSION"'-1.'"$RPM_TARGET"'.rpm" "/out/$p-'"$VERSION"'-1.'"$RPM_TARGET"'.rpm"
done
'
ls -l "$OUT_ABS"
echo "PACKAGES-OK $VERSION $ARCH"
