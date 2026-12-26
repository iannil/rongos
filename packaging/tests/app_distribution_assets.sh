#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rongos-app-distribution.XXXXXX")"
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT

# Keep fixture binaries out of the caller's release and build directories.
source_root=$ROOT
ROOT=$WORK/source
mkdir -p "$ROOT/factory" "$WORK/bin"
cp -R "$source_root"/{deploy,packaging,apps,agents,README.md,CHANGELOG.md,LICENSE-MIT,LICENSE-APACHE,THIRD_PARTY_NOTICES.md} "$ROOT/"
cp -R "$source_root/factory/web" "$ROOT/factory/"
ARCH="$(uname -m)"
case "$ARCH" in
  arm64|aarch64) ARCH=aarch64 ;;
  x86_64|amd64) ARCH=x86_64 ;;
  *) printf 'unsupported test architecture: %s\n' "$ARCH" >&2; exit 1 ;;
esac
REL="$ROOT/target/${ARCH}-unknown-linux-musl/release"
mkdir -p "$REL" "$ROOT/build"
printf "fixture" > "$ROOT/build/preview-busybox-$ARCH"
for binary in agentd gateway agsh factoryd factoryctl rongos-toolsvc rongos-model rongos-app \
  echo counter longrun memhog spin parent ckpt llm-demo llm-loop health worker preview; do
  printf '#!/bin/sh\nexit 0\n' > "$REL/$binary"
  chmod 0755 "$REL/$binary"
done
if [[ -n ${RONGOS_PACKAGE_TEST_MANAGER:-} ]]; then
  cp "$RONGOS_PACKAGE_TEST_MANAGER" "$REL/rongos-app"
  for b in agentd gateway agsh; do cp /bin/false "$REL/$b"; done
fi
LLAMA="build/llama-server-amd64"
[ "$ARCH" = aarch64 ] && LLAMA="build/llama-server-aarch64"
printf '#!/bin/sh\nexit 0\n' > "$ROOT/$LLAMA"
chmod 0755 "$ROOT/$LLAMA"

bash -n "$ROOT/packaging/make-tarballs.sh" "$ROOT/packaging/build-packages.sh"
bash -n "$ROOT/deploy/install-factory.sh" "$ROOT/deploy/install-app.sh" "$ROOT/deploy/uninstall-app.sh"

bash "$ROOT/packaging/make-tarballs.sh" 1.0.0 "$ARCH" "$WORK/out" >/dev/null
base_tar="$WORK/out/rongos-1.0.0-linux-$ARCH.tar.gz"
for asset in agent manifest.toml busybox; do
  tar -tzf "$base_tar" | grep "/agents/preview/$asset$" >/dev/null || { printf 'missing preview %s\n' "$asset"; exit 1; }
done
factory_tar="$WORK/out/rongos-factory-1.0.0-linux-$ARCH.tar.gz"
test -f "$factory_tar"
entries="$(tar -tzf "$factory_tar")"
for required in \
  "rongos-factory-1.0.0-linux-$ARCH/bin/rongos-app" \
  "rongos-factory-1.0.0-linux-$ARCH/deploy/app-common.sh" \
  "rongos-factory-1.0.0-linux-$ARCH/deploy/install-rapp.py" \
  "rongos-factory-1.0.0-linux-$ARCH/deploy/publish-units.py" \
  "rongos-factory-1.0.0-linux-$ARCH/deploy/migrate-factory.py" \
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

# Capture both staging trees at the container boundary without building host packages.
cat > "$WORK/bin/docker" <<'EOF'
#!/usr/bin/env bash
set -eu
for arg in "$@"; do
  case "$arg" in
    *:/work) stage=${arg%:/work}; break ;;
  esac
done
if [ ! -d "$CAPTURE" ]; then cp -R "$stage" "$CAPTURE"; fi
EOF
chmod +x "$WORK/bin/docker"
export CAPTURE=$WORK/staged
PATH="$WORK/bin:$PATH" bash "$ROOT/packaging/build-packages.sh" 2.3.4 "$ARCH" "$WORK/out" >/dev/null
for prefix in "$CAPTURE/deb/" "$CAPTURE/rpm/SOURCES/rootfs-"; do
  test -x "${prefix}rongos/usr/bin/rongos-app"
  grep -Fxq 'Environment=RONGOS_ISOLATED_ROOT=/var/lib/rongos/apps/org.rongos.factory/shared' "${prefix}rongos/usr/lib/systemd/system/rongos-agentd.service"
  test -x "${prefix}rongos/opt/rongos/agents/preview/agent"
  test -x "${prefix}rongos/opt/rongos/agents/preview/busybox"
  grep -q '^entry_sha256 =' "${prefix}rongos/opt/rongos/agents/preview/manifest.toml"
  app=${prefix}rongos-factory/usr/share/rongos
  for asset in bin/rongos-app bin/factoryd bin/factoryctl bin/rongos-toolsvc packaging/build-rongos-app.sh deploy/{install-app,uninstall-app,install-factory}.sh; do
    test -x "$app/$asset"
  done
  for name in factory toolsvc portal; do
    test -s "$app/apps/$name/Contents/Info.plist"
    test -s "$app/apps/$name/README.md"
  done
  test -s "$app/factory/web/index.html"
  test -s "$app/deploy/migrate-factory.py"
  test -s "$app/deploy/app-common.sh"
  test -s "$app/deploy/publish-units.py"
  test -s "$app/deploy/install-rapp.py"
done
# Exercise only the staged directory operations under a temporary root. A later
# chmod cannot undo a transient 0755 during an upgrade with a live gateway.
python3 -I - "$CAPTURE" "$WORK" <<'PY'
import shlex, stat, subprocess, sys, unittest
from pathlib import Path
stage, work = map(Path, sys.argv[1:])
postinst = (stage / 'deb/rongos/DEBIAN/postinst').read_text()
post = (stage / 'rpm/SPECS/rongos.spec').read_text().split('\n%post\n', 1)[1].split('\n%', 1)[0]
gateway = '/var/lib/rongos/gateway'

class GatewayDirectory(unittest.TestCase):
    def test_install_and_upgrade(self):
        for package, script in [('deb', postinst), ('rpm', post)]:
            with self.subTest(package=package):
                commands = [shlex.split(line) for line in script.replace('\\\n', ' ').splitlines()
                            if line.lstrip().startswith('install ')]
                actions = [cmd for cmd in commands if gateway in cmd]
                self.assertEqual(len(actions), 1)
                cmd, = actions
                self.assertIn('-d', cmd)
                self.assertEqual([arg for arg in cmd if arg.startswith('/')], [gateway])
                for flag in ('-o', '-g'):
                    self.assertEqual(cmd[cmd.index(flag) + 1], 'root')
                path = work / package / 'gateway'
                for initial in (None, 0o700, 0o755):
                    if initial is not None:
                        path.chmod(initial)
                    subprocess.run(['install', '-d', '-m', cmd[cmd.index('-m') + 1], path], check=True)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)

unittest.main(argv=['gateway-directory'])
PY
grep -Fxq /usr/bin/rongos-app "$CAPTURE/rpm/SPECS/rongos.spec"
grep -q python3 "$CAPTURE/deb/rongos-factory/DEBIAN/control"
grep -q python3 "$CAPTURE/rpm/SPECS/rongos-factory.spec"
for script in "$CAPTURE/deb/rongos-factory/DEBIAN/postinst" "$CAPTURE/rpm/SPECS/rongos-factory.spec"; do
  grep -Fq 'RONGOS_APP_VERSION=2.3.4' "$script"
  grep -Fq '/usr/share/rongos/deploy/install-factory.sh /usr/share/rongos/bin' "$script"
done
if command -v dpkg-deb >/dev/null; then
  dpkg-deb --root-owner-group --build "$CAPTURE/deb/rongos-factory" "$WORK/factory.deb" >/dev/null
  dpkg-deb --info "$WORK/factory.deb" >/dev/null
fi

# Optional Linux check with a provisioned service identity in a disposable container.
if [[ -n ${RONGOS_PACKAGE_TEST_MANAGER:-} ]]; then
  # No factory archive, manager override or host writes. The base installs
  # its own manager before independently registering a service-free Bundle.
  mkdir -p "$WORK/base" "$WORK/base-root"
  tar -xzf "$WORK/out/rongos-1.0.0-linux-$ARCH.tar.gz" -C "$WORK/base"
  base=$WORK/base/rongos-1.0.0-linux-$ARCH
  test ! -e "$base/bin/factoryd"
  test -s "$base/deploy/install-rapp.py"
  DESTDIR="$WORK/base-root" "$base/deploy/install-host.sh" "$base/bin"
  test -x "$WORK/base-root/usr/local/bin/rongos-app"
  "$base/packaging/build-rongos-app.sh" --app portal --manifest "$ROOT/apps/portal/Contents/Info.plist" \
    --output "$WORK/portal.app" --binary "$ROOT/factory/web/index.html" --binary-name portal \
    --resource "$ROOT/factory/web/index.html" --architecture "$ARCH" --version 1.0.0
  RONGOS_APP_ROOT="$WORK/base-root" SKIP_SYSTEMD=1 "$base/deploy/install-app.sh" "$WORK/portal.app"
  "$WORK/base-root/usr/local/bin/rongos-app" --root "$WORK/base-root" list | grep -q 'enabled=false service_state=installed'
  DESTDIR="$WORK/base-root" "$base/deploy/install-host.sh" --uninstall
  test ! -e "$WORK/base-root/usr/local/bin/rongos-app"
  export RONGOS_APP_ROOT=$WORK/root SKIP_SYSTEMD=1 RONGOS_APP_BIN=$RONGOS_PACKAGE_TEST_MANAGER
  mkdir -p "$RONGOS_APP_ROOT"
  # Run the packaged preinst with a missing but still-active legacy unit before unpack.
  cat > "$WORK/bin/cat" <<'EOF'
#!/bin/sh
if [ "$1" = /proc/1/comm ]; then printf 'systemd\n'; else /bin/cat "$@"; fi
EOF
  cat > "$WORK/bin/systemctl" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$PRETRACE"
case $1 in
  show) if [ -n "${MIGRATED:-}" ]; then
          for unit in "$@"; do :; done
          printf 'LoadState=loaded\nActiveState=active\nFragmentPath=%s/%s\n' "$MIGRATED" "$unit"
          exit 0
        fi
        printf 'LoadState=not-found\nActiveState=%s\n' "${ACTIVE:-inactive}" ;;
  stop) exit 0 ;;
  disable) exit 1 ;;
  *) exit 9 ;;
esac
EOF
  chmod +x "$WORK/bin/cat" "$WORK/bin/systemctl"
  export PRETRACE=$WORK/pretrace DISABLED=$WORK/disabled DPKG_MAINTSCRIPT_ARCH=$(dpkg --print-architecture)
  preinst=$CAPTURE/deb/rongos-factory/DEBIAN/preinst
  if ACTIVE=active PATH="$WORK/bin:$PATH" "$preinst" upgrade 1.0.0; then exit 1; fi
  grep -Fq 'stop rongos-factoryd.service' "$PRETRACE"
  PATH="$WORK/bin:$PATH" "$preinst" upgrade 1.0.0
  grep -Fq 'rongos-toolsvc.service' "$PRETRACE"
  legacy="$WORK/legacy"
  mkdir -p "$legacy"
  for legacy_unit in "$source_root"/deploy/tests/legacy/*.service; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "$legacy_unit" > "$legacy/$(basename "$legacy_unit")"
  done
  cat > "$WORK/bin/systemctl-legacy" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "$PRETRACE"
case $1 in
  show)
    unit=
    for arg do unit=$arg; done
    active=active
    test -e "$DISABLED" && active=inactive
    printf 'LoadState=loaded\nActiveState=%s\nFragmentPath=%s/%s\n' "$active" "$MIGRATED" "$unit" ;;
  disable|stop) : > "$DISABLED"; exit 0 ;;
  *) exit 9 ;;
esac
EOF
  chmod +x "$WORK/bin/systemctl-legacy"
  cp "$WORK/bin/systemctl-legacy" "$WORK/bin/systemctl"
  MIGRATED="$legacy" PATH="$WORK/bin:$PATH" "$preinst" upgrade 1.0.0
  grep -Fq 'disable --now rongos-factoryd.service' "$PRETRACE"
  grep -Fq 'disable --now rongos-toolsvc.service' "$PRETRACE"
  mkdir -p "$RONGOS_APP_ROOT/etc/rongos/factory" "$RONGOS_APP_ROOT/var/lib/rongos/factory"
  printf protected > "$RONGOS_APP_ROOT/etc/rongos/factory/actors.toml"
  printf protected > "$RONGOS_APP_ROOT/etc/rongos/factory/tokens.toml"
  printf protected > "$RONGOS_APP_ROOT/var/lib/rongos/factory/factory.state.json"
  printf protected > "$RONGOS_APP_ROOT/var/lib/rongos/factory/factory.state.wal.jsonl"
  export SKIP_SYSTEMD=0 SYSTEMD_DIR=$RONGOS_APP_ROOT/etc/systemd/system RONGOS_SYSTEMD_RUNTIME_DIR=$RONGOS_APP_ROOT/run/systemd/system
  mkdir -p "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR"
  mkdir -p "$WORK/preinst-bin"
  cp "$WORK/bin/systemctl" "$WORK/preinst-bin/systemctl"
  cat > "$WORK/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  show) if [[ -L $SYSTEMD_DIR/${@: -1} ]]; then printf 'LoadState=masked\nActiveState=inactive\n'
        elif [[ -f $SYSTEMD_DIR/${@: -1} ]]; then printf 'LoadState=loaded\nActiveState=inactive\nUnitFileState=disabled\nFragmentPath=%s\n' "$SYSTEMD_DIR/${@: -1}"
        else printf 'LoadState=not-found\nActiveState=inactive\n'; fi ;;
  disable) exit 0 ;;
  daemon-reload) [[ -z ${FAIL_COMPAT_RELOAD:-} || -e $SYSTEMD_DIR/rongos-toolsvc.service ]] ;;
  *) exit 9 ;;
esac
EOF
  export RONGOS_APP_SYSTEMCTL="$WORK/bin/systemctl"
  export PATH="$WORK/bin:$PATH"
  for bin in factoryd factoryctl rongos-toolsvc; do cp /bin/false "$app/bin/$bin"; done
  fac=org.rongos.factory
  tool=org.rongos.toolsvc
  config=$RONGOS_APP_ROOT/etc/rongos/apps/$fac/service.env
  data=$RONGOS_APP_ROOT/var/lib/rongos/apps/$fac
  units=$RONGOS_APP_ROOT/etc/systemd/system
  "$app/deploy/install-factory.sh" --migrate-legacy
  test -f "$data/.legacy-imported"
  # Simulate interruption after the credential copy but before the import marker.
  mv "$data/.legacy-imported" "$WORK/interrupted-marker"
  printf '1\n' > "$RONGOS_APP_ROOT/etc/rongos/apps/$fac/.importing-state"
  ln -s /dev/null "$units/admin-mask.tmp"
  mv -f "$units/admin-mask.tmp" "$units/rongos-factoryd.service"
  RONGOS_APP_VERSION=2.3.3 "$app/deploy/install-factory.sh" "$app/bin"
  chmod 755 "$WORK" "$RONGOS_APP_ROOT"
  worker=$(grep -oE '^getent passwd [^ ]+' "$ROOT/packaging/deb/rongos/DEBIAN/postinst" | cut -d' ' -f3)
  for secret in "$data"/{actors.toml,tokens.toml,factory.state.json,factory.state.wal.jsonl,toolsvc.token} "$RONGOS_APP_ROOT/var/lib/rongos/apps/$tool/toolsvc.token"; do
    test -s "$secret"
    test "$(stat -c %u "$secret")" != "$(id -u "$worker")"
    runuser -u "$worker" -- test ! -r "$secret"
    account=rongos-factory
    if [[ $secret != "$data/"* ]]; then account=rongos-toolsvc; fi
    runuser -u "$account" -- test -r "$secret"
    runuser -u "$account" -- /bin/cat "$secret" >/dev/null
  done
  test -L "$units/rongos-factoryd.service"
  mv "$units/rongos-factoryd.service" "$WORK/admin-mask"
  RONGOS_APP_VERSION=2.3.3 "$app/deploy/install-factory.sh" "$app/bin"
  : > "$PRETRACE"
  MIGRATED="$units" PATH="$WORK/preinst-bin:$PATH" /bin/sh "$preinst" upgrade 2.3.3
  if grep -Eq '^(disable|stop) ' "$PRETRACE"; then exit 1; fi
  printf 'ADMIN_SETTING=keep\n' >> "$config"
  printf kept > "$data/custom"
  RONGOS_APP_VERSION=2.3.4 "$app/deploy/install-factory.sh" "$app/bin"
  RONGOS_APP_VERSION=2.3.4 "$app/deploy/install-factory.sh" "$app/bin"
  grep -Fxq ADMIN_SETTING=keep "$config"
  test "$(<"$data/custom")" = kept
  grep -Fq "RONGOS_FACTORY_SOCK=/run/rongos/apps/$fac/factoryd.sock" "$config"
  for id in "$fac" "$tool"; do
    "$RONGOS_APP_BIN" info "$id" | grep -Fq '2.3.4 ok enabled=false'
    service=toolsvc
    if [[ $id == "$fac" ]]; then service=factoryd; fi
    unit=$units/rongos-app-$id-$service.service
    if [[ $id == "$fac" ]]; then grep -Fq 'PartOf=rongos-factoryd.service' "$unit"; else grep -Fq 'PartOf=rongos-toolsvc.service' "$unit"; fi
    grep -Fq "ExecStartPre=+$RONGOS_APP_BIN --root / check-service $id $service " "$unit"
    grep -Fq 'RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6' "$unit"
    grep -Fq "is-enabled $id" "$units/rongos-$service.service"
  done
  if "$RONGOS_APP_BIN" enable "$tool" 2>/dev/null; then exit 1; fi
  approvals=$RONGOS_APP_ROOT/etc/rongos/app-approvals
  mkdir -p "$approvals"
  printf '["network.external"]' > "$approvals/$tool.json"
  chmod 600 "$approvals/$tool.json"
  printf '["network.external","agent.spawn","agent.observe","deployment.apply","deployment.plan"]' > "$approvals/$fac.json"
  chmod 600 "$approvals/$fac.json"
  if "$RONGOS_APP_BIN" enable "$fac" 2>"$WORK/refusal"; then exit 1; fi
  grep -q 'agentd' "$WORK/refusal"
  "$RONGOS_APP_BIN" enable "$tool"
  "$RONGOS_APP_BIN" is-enabled "$tool"
  rm "$approvals/$tool.json"
  if "$RONGOS_APP_BIN" is-enabled "$tool" 2>/dev/null; then exit 1; fi
  cp "$units/rongos-app-$tool-toolsvc.service" "$WORK/old.service"
  if RONGOS_APP_VERSION=2.3.5 "$app/deploy/install-factory.sh" "$app/bin" >"$WORK/upgrade.log" 2>&1; then exit 1; fi
  "$RONGOS_APP_BIN" info "$tool" | grep -Fq '2.3.4 ok enabled=true'
  cmp "$WORK/old.service" "$units/rongos-app-$tool-toolsvc.service"
  grep -Fxq ADMIN_SETTING=keep "$config"
  test "$(<"$data/custom")" = kept
  printf '["network.external"]' > "$approvals/$tool.json"
  chmod 600 "$approvals/$tool.json"
  RONGOS_APP_VERSION=2.3.5 "$app/deploy/install-factory.sh" "$app/bin"
  for id in "$fac" "$tool"; do "$RONGOS_APP_BIN" info "$id" | grep -Fq '2.3.5 ok'; done
  inventory=$RONGOS_APP_ROOT/var/lib/rongos/apps/.compatibility-units
  mv "$inventory" "$WORK/saved-inventory"
  if "$app/deploy/install-factory.sh" --uninstall; then exit 1; fi
  test -d "$RONGOS_APP_ROOT/Applications/$fac.app"
  test -d "$RONGOS_APP_ROOT/Applications/$tool.app"
  mv "$WORK/saved-inventory" "$inventory"
  # An administrator mask survives reinstall. An edited wrapper remains
  # administrator-owned through reload failure and uninstall replay.
  rm "$units/rongos-factoryd.service"
  ln -s /dev/null "$units/rongos-factoryd.service"
  RONGOS_APP_VERSION=2.3.5 "$app/deploy/install-factory.sh" "$app/bin"
  test -L "$units/rongos-factoryd.service"
  rm "$units/rongos-factoryd.service"
  printf edited > "$units/rongos-factoryd.service"
  if RONGOS_APP_VERSION=2.3.5 "$app/deploy/install-factory.sh" "$app/bin"; then exit 1; fi
  test "$(<"$units/rongos-factoryd.service")" = edited
  if FAIL_COMPAT_RELOAD=1 "$app/deploy/install-factory.sh" --uninstall; then exit 1; fi
  test -s "$RONGOS_APP_ROOT/var/lib/rongos/apps/.compatibility-units"
  test ! -e "$units/rongos-toolsvc.service"
  "$app/deploy/install-factory.sh" --uninstall
  "$app/deploy/install-factory.sh" --uninstall
  test ! -e "$RONGOS_APP_ROOT/var/lib/rongos/apps/.compatibility-units"
  test "$(<"$units/rongos-factoryd.service")" = edited
  test ! -e "$units/rongos-app-$fac-factoryd.service"
  test ! -e "$units/rongos-app-$tool-toolsvc.service"
  test "$(<"$data/custom")" = kept
fi
printf 'app distribution assets passed\n'
