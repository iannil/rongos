#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rongos-app-distribution.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARCH=aarch64 ;;
  x86_64|amd64) ARCH=x86_64 ;;
  *) printf 'unsupported test architecture: %s\n' "$ARCH" >&2; exit 1 ;;
esac
REL="$ROOT/target/${ARCH}-unknown-linux-musl/release"
mkdir -p "$REL" "$ROOT/build"
for binary in agentd gateway agsh factoryd factoryctl rongos-toolsvc rongos-model rongos-app \
  echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker; do
  printf '#!/bin/sh\nexit 0\n' > "$REL/$binary"
  chmod 0755 "$REL/$binary"
done
LLAMA="build/llama-server-amd64"
[ "$ARCH" = aarch64 ] && LLAMA="build/llama-server-aarch64"
printf '#!/bin/sh\nexit 0\n' > "$ROOT/$LLAMA"
chmod 0755 "$ROOT/$LLAMA"

bash -n "$ROOT/packaging/make-tarballs.sh" "$ROOT/packaging/build-packages.sh"
bash -n "$ROOT/deploy/install-factory.sh" "$ROOT/deploy/install-app.sh" "$ROOT/deploy/uninstall-app.sh"

bash "$ROOT/packaging/make-tarballs.sh" 1.0.0 "$ARCH" "$WORK/out" >/dev/null
factory_tar="$WORK/out/rongos-factory-1.0.0-linux-$ARCH.tar.gz"
test -f "$factory_tar"
entries="$(tar -tzf "$factory_tar")"
for required in \
  "rongos-factory-1.0.0-linux-$ARCH/bin/rongos-app" \
  "rongos-factory-1.0.0-linux-$ARCH/deploy/install-app.sh" \
  "rongos-factory-1.0.0-linux-$ARCH/deploy/uninstall-app.sh" \
  "rongos-factory-1.0.0-linux-$ARCH/packaging/build-rongos-app.sh" \
  "rongos-factory-1.0.0-linux-$ARCH/apps/factory/Contents/Info.plist" \
  "rongos-factory-1.0.0-linux-$ARCH/apps/toolsvc/Contents/Info.plist" \
  "rongos-factory-1.0.0-linux-$ARCH/apps/portal/Contents/Info.plist" \
  "rongos-factory-1.0.0-linux-$ARCH/apps/factory/README.md" \
  "rongos-factory-1.0.0-linux-$ARCH/apps/toolsvc/README.md" \
  "rongos-factory-1.0.0-linux-$ARCH/apps/portal/README.md"; do
  printf '%s\n' "$entries" | grep -Fxq "$required" || {
    printf 'missing tarball asset: %s\n' "$required" >&2
    exit 1
  }
done

if grep -Eq 'uninstall-app\.sh[^\n]*\|\| true' "$ROOT/deploy/install-factory.sh"; then
  printf 'install-factory must propagate uninstall-app failures\n' >&2
  exit 1
fi
grep -q 'usr/share/rongos/bin' "$ROOT/packaging/build-packages.sh"
grep -q 'usr/share/rongos/apps' "$ROOT/packaging/build-packages.sh"
grep -q 'usr/share/rongos/packaging' "$ROOT/packaging/build-packages.sh"
grep -q 'install-factory.sh' "$ROOT/packaging/deb/rongos-factory/DEBIAN/postinst"
grep -q 'install-factory.sh' "$ROOT/packaging/rpm/rongos-factory.spec"
printf 'app distribution assets passed\n'
