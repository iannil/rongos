#!/usr/bin/env bash
# Isolated F01 checks only. A zero exit confirms the expected refusals and
# read-only diagnostic. G and service activation remain blocked.
set -euo pipefail
cd "$(dirname "$0")/../.."
export CARGO_BUILD_JOBS=2
image=rust:slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37
case $(uname -m) in
    arm64|aarch64) platform=linux/arm64; arch=aarch64 ;;
    x86_64) platform=linux/amd64; arch=x86_64 ;;
    *) printf 'unsupported build architecture\n' >&2; exit 2 ;;
esac
registry=${CARGO_HOME:-$HOME/.cargo}/registry
[[ -d $registry ]] || { printf 'offline Cargo registry required\n' >&2; exit 2; }
run=(docker run --rm --pull never --platform "$platform" --network none --security-opt=no-new-privileges -e CARGO_BUILD_JOBS)
mkdir -p target/linux
stage=$(mktemp -d "$PWD/target/factory-preflight.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
build=${PWD}/target/linux
"${run[@]}" -v "$PWD:/w:ro" -v "$build:/build" -v "$registry:/usr/local/cargo/registry:ro" \
    -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_TARGET_DIR=/build -w /w "$image" sh -ec '
    cargo build --locked --offline -p factoryd -p rongos-app --bins
    cargo test --locked --offline -p agentd --test factory_scoped --no-run --message-format=json
' >"$stage/build.jsonl"
python3 -I - "$stage" "$build" <<'PY'
import json, pathlib, shutil, sys
stage, build = map(pathlib.Path, sys.argv[1:])
with (stage/'build.jsonl').open() as lines:
    rows = [json.loads(line) for line in lines]
[test] = [r['executable'] for r in rows if r.get('executable') and r['target']['name'] == 'factory_scoped']
shutil.copy(build/pathlib.Path(test).relative_to('/build'), stage/'check')
for tool in ('agentd', 'rongos-app'):
    shutil.copy(build/'debug'/tool, stage/tool)
(stage/'build.jsonl').unlink()
PY
bash packaging/build-rongos-app.sh --app factory --output "$stage/factory.app" \
    --manifest apps/factory/Contents/Info.plist --version 1.0.0 --architecture "$arch" \
    --binary "$build/debug/factoryd" --binary "$build/debug/factoryctl" --resource apps/factory/README.md
# Only the staged bundle and check binaries enter the runtime container.
# Expose the real cgroup path in /proc, mask the controller tree entirely.
"${run[@]}" --cgroupns=host --tmpfs /sys/fs/cgroup:ro -v "$stage:/input:ro" -i "$image" bash -seu <<'CONTAINER'
test -f /.dockerenv
app=org.rongos.factory
root=/run/f01-root
mkdir -m 755 "$root"
groupadd -g 43102 rongos-factory
useradd -u 43101 -g 43102 -M -s /usr/sbin/nologin rongos-factory
manager() { /input/rongos-app --root "$root" "$@"; }
manager install /input/factory.app
manager verify "$app"
before=$(manager --jsonl info "$app")
printf '%s\n' "$before" | grep -F '"enabled":false'
refuse() {
    if manager enable "$app" > /run/decision 2>&1; then exit 1; fi
    grep -F "$1" /run/decision
    test "$(manager --jsonl info "$app")" = "$before"
    if manager is-enabled "$app" >/dev/null 2>&1; then exit 1; fi
}
refuse 'requires admin_approval'
# Local fixture policy inside the disposable root only. No system unit is installed.
policy="$root/etc/rongos/app-approvals"
mkdir -m 700 "$policy"
(umask 077; printf '%s\n' '["agent.spawn","agent.observe","network.external","deployment.plan","deployment.apply"]' > "$policy/$app.json")
refuse 'factory activation blocked: scoped agentd control is unavailable'
mkdir -p /build/debug
install -m 0755 /input/agentd /build/debug/agentd
installed="$root/Applications/$app.app/Contents/MacOS/factoryd"
cmp /input/factory.app/Contents/MacOS/factoryd "$installed"
ln -s "$installed" /build/debug/factoryd
sha256sum "$installed"
/input/check --list --ignored | grep -Fx 'factory_scoped: test'
RONGOS_TEST_SCOPED_CONTAINER=1 timeout 35 /input/check --ignored --exact factory_scoped --nocapture
refuse 'factory activation blocked: scoped agentd control is unavailable'
manager remove "$app"
printf 'F01 diagnostic checked. Factory activation blocked. G and 8.22 unverified.\n'
CONTAINER
