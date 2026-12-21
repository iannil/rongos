#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/rongos-install.XXXXXX")
trap 'chmod -R u+rwX "$work"; rm -rf "$work"' EXIT
umask 022
unset RONGOS_APP_ROOT SKIP_SYSTEMD RONGOS_APP_VERSION
root=$work/root
export ETC=$root/etc/rongos VAR=$root/var/lib/rongos PREFIX=$root/usr/local/bin OPT=$root/opt/rongos
export SYSTEMD_DIR=$root/etc/systemd/system RONGOS_SYSTEMD_RUNTIME_DIR=$root/run/systemd/system
export TRACE=$work/control.log PATH=$work/bin:$PATH
mkdir -p "$work/bin" "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR" "$PREFIX"
cat > "$work/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TRACE"
case "$1" in
  daemon-reload) exit 0 ;;
  disable) [[ ${FAIL:-} != disable ]] ;;
  show)
    [[ ${FAIL:-} != bus ]] || exit 1
    printf 'LoadState=loaded\nActiveState=%s\nUnitFileState=%s\n' "${ACTIVE:-inactive}" "${ENABLED:-disabled}" ;;
  *) exit 99 ;;
esac
EOF
chmod +x "$work/bin/systemctl"
cargo build --manifest-path "$repo/Cargo.toml" -p rongos-app --offline --quiet
export RONGOS_APP_BIN=${CARGO_TARGET_DIR:-$repo/target}/debug/rongos-app
manager() { "$RONGOS_APP_BIN" --root "$root" "$@"; }
factory=$repo/deploy/install-factory.sh
fac=$VAR/apps/org.rongos.factory
tool=$VAR/apps/org.rongos.toolsvc
config=$ETC/apps/org.rongos.factory/service.env
mkdir -p "$ETC/tools.d" "$ETC/factory" "$VAR/shared/kb" "$VAR/factory" "$VAR/spaces" "$VAR/workspaces" "$VAR/gateway" "$fac/tools.d"
printf legacy-token > "$ETC/toolsvc.token"
printf legacy-kb > "$VAR/shared/kb/legacy.md"
printf legacy-actors > "$ETC/factory/actors.toml"
printf legacy-tokens > "$ETC/factory/tokens.toml"
printf legacy-state > "$VAR/factory/factory.state.json"
printf legacy-audit > "$VAR/factory/audit.jsonl"
printf legacy-space > "$VAR/spaces/space.json"
printf legacy-workspace > "$VAR/workspaces/workspace.json"
printf legacy-ledger > "$VAR/gateway/ledger.json"
printf 'RONGOS_FACTORY_METRICS_ADDR=127.0.0.1:9110\nRONGOS_FACTORY_SOCK=/old\n' > "$ETC/factoryd.env"
printf 'auth_token_file = "/etc/rongos/toolsvc.token"\nlegacy = true\n' > "$ETC/tools.d/stage1-kb-docs.toml"
printf managed-state > "$fac/factory.state.json"
cp "$repo/deploy/tools.d/stage1-kb-docs.toml" "$fac/tools.d/"
"$factory" --migrate-legacy
for pair in actors.toml:actors tokens.toml:tokens spaces/space.json:space workspaces/workspace.json:workspace gateway-ledger.json:ledger audit.jsonl:audit shared/kb/legacy.md:kb; do
  test "$(<"$fac/${pair%:*}")" = "legacy-${pair#*:}"
done
cmp "$ETC/toolsvc.token" "$tool/toolsvc.token"
cmp "$VAR/shared/kb/legacy.md" "$tool/knowledge/legacy.md"
test "$(<"$fac/factory.state.json")" = managed-state
grep -q 'legacy = true' "$fac/tools.d/stage1-kb-docs.toml"
grep -q '/var/lib/rongos/apps/org.rongos.factory/toolsvc.token' "$fac/tools.d/stage1-kb-docs.toml"
cmp "$fac/toolsvc.token" "$tool/toolsvc.token"
cmp "$VAR/factory/factory.state.json" "$fac/legacy-backups/"*/legacy/factory/factory.state.json
cmp "$repo/deploy/tools.d/stage1-kb-docs.toml" "$fac/legacy-backups/"*/managed/tools.d/stage1-kb-docs.toml
grep -Fxq 'RONGOS_FACTORY_SOCK=/run/rongos/apps/org.rongos.factory/factoryd.sock' "$config"
grep -Fxq 'RONGOS_GATEWAY_LEDGER=/var/lib/rongos/apps/org.rongos.factory/gateway-ledger.json' "$config"
grep -Fxq 'RONGOS_FACTORY_METRICS_ADDR=127.0.0.1:9110' "$config"
printf 'KEEP=local\n' >> "$config"
printf edited > "$fac/tools.d/stage1-kb-docs.toml"
"$factory" --migrate-legacy
grep -Fxq KEEP=local "$config"
test "$(<"$fac/tools.d/stage1-kb-docs.toml")" = edited

# Use real declarations when Linux can provision a distinct service owner.
id=org.example.factory-migration
bundle=$work/fixture.app
mkdir -p "$bundle/Contents/MacOS"
printf '#!/bin/sh\ntouch "%s"\n' "$work/executed" > "$bundle/Contents/MacOS/worker"
chmod +x "$bundle/Contents/MacOS/worker"
manifest() {
  python3 -I - "$bundle/Contents/Info.plist" "$id" "$1" "$2" <<'PY'
import os, sys, platform, plistlib
services = []
if sys.platform == 'linux' and os.geteuid() == 0 and sys.argv[4] != 'service_declared':
    services = [dict(Name='worker', User='daemon',Executable='Contents/MacOS/worker')]
with open(sys.argv[1], 'wb') as f:
    plistlib.dump(dict(CFBundleIdentifier=sys.argv[2],CFBundleName='Fixture',CFBundleVersion=sys.argv[3],
        CFBundlePackageType='APPL',RongOSMainExecutable='Contents/MacOS/worker',RongOSCapabilities=[],
        RongOSArchitectures=[platform.machine()],RongOSHealthCheck=sys.argv[4],RongOSServices=services), f)
PY
}
install_fixture() { SKIP_SYSTEMD=1 "$repo/deploy/install-app.sh" "$bundle"; }
manifest 1.0.0 bundle_integrity
install_fixture
manager info "$id" | grep -Fq '1.0.0 ok enabled=false service_state=installed'
printf 'CUSTOM=keep\n' > "$ETC/apps/$id/service.env"
printf keep > "$VAR/apps/$id/keep"
manifest 1.1.0 bundle_integrity
install_fixture
manifest 1.2.0 service_declared
if install_fixture 2>"$work/error"; then exit 1; fi
manager info "$id" | grep -Fq '1.1.0 ok enabled=false'
grep -Fxq 'CUSTOM=keep' "$ETC/apps/$id/service.env"
test "$(<"$VAR/apps/$id/keep")" = keep
test ! -e "$work/executed"
test ! -e "$TRACE"
generated=$ETC/apps/$id/.generated
exact=$SYSTEMD_DIR/rongos-app-$id-worker.service
collision=$SYSTEMD_DIR/rongos-app-$id-worker-extra.service
if [[ $(uname -s) == Linux && $EUID == 0 ]]; then
  test -s "$exact"
  grep -Fq "is-enabled $id" "$exact"
  test ! -e "$SYSTEMD_DIR/multi-user.target.wants/${exact##*/}"
else
  printf '[Service]\n' > "$generated/worker.service"
  cp "$generated/worker.service" "$exact"
fi
printf other > "$collision"
reject_uninstall() {
  if env "$@" "$repo/deploy/uninstall-app.sh" "$id" >"$work/log" 2>&1; then exit 1; fi
  test -e "$exact"
  test -e "$collision"
  test -d "$root/Applications/$id.app"
}
reject_uninstall FAIL=disable
grep -q 'disable --now' "$TRACE"
reject_uninstall SKIP_SYSTEMD=1
reject_uninstall RONGOS_SYSTEMD_RUNTIME_DIR="$work/absent"
reject_uninstall FAIL=bus
reject_uninstall ACTIVE=active
reject_uninstall ENABLED=enabled
reject_uninstall ACTIVE=deactivating
"$repo/deploy/uninstall-app.sh" "$id"
test ! -e "$exact"
test -e "$collision"
test ! -e "$root/Applications/$id.app"
test "$(<"$VAR/apps/$id/keep")" = keep
test -z "$(manager list)"

# Reach remove in the real wrapper, without touching host systemd or accounts.
for app in factory toolsvc; do mkdir -p "$ETC/apps/org.rongos.$app/.generated"; done
printf compat > "$SYSTEMD_DIR/rongos-toolsvc.service"
printf compat > "$SYSTEMD_DIR/rongos-factoryd.service"
cat > "$work/fake-manager" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TRACE"
case "$*" in
  *' remove '*) exit 43 ;;
  *' info '*) printf '{"app_id":"%s","status":"ok"}\n' "${@: -1}" ;;
esac
EOF
chmod +x "$work/fake-manager"
if RONGOS_APP_BIN="$work/fake-manager" "$factory" --uninstall >"$work/log" 2>&1; then exit 1; fi
grep -q 'remove org.rongos' "$TRACE"
test -e "$SYSTEMD_DIR/rongos-factoryd.service"
test -e "$SYSTEMD_DIR/rongos-toolsvc.service"
if grep -q 'were uninstalled' "$work/log"; then exit 1; fi
printf 'app install migration passed\n'
