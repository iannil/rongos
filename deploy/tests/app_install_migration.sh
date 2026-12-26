#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/rongos-install.XXXXXX")
trap 'chmod -R u+rwX "$work"; rm -rf "$work"' EXIT
umask 022
unset RONGOS_APP_ROOT SKIP_SYSTEMD RONGOS_APP_VERSION RONGOS_APP_SYSTEMCTL
root=${RONGOS_TEST_SPLIT_ROOT:-$work/root}
if [[ -n ${RONGOS_TEST_SPLIT_ROOT:-} ]]; then
  [[ $root == /test-app-root && ! -e $root/Applications ]]
  test "$(stat -c %d "$root/run")" != "$(stat -c %d "$root")"
  test "$(stat -c %d "$root/var")" != "$(stat -c %d "$root")"
fi
export ETC=$root/etc/rongos VAR=$root/var/lib/rongos PREFIX=$root/usr/local/bin OPT=$root/opt/rongos
export SYSTEMD_DIR=$root/etc/systemd/system RONGOS_SYSTEMD_RUNTIME_DIR=$root/run/systemd/system
export TRACE=$work/control.log PATH=$work/bin:$PATH RONGOS_APP_SYSTEMCTL=$work/bin/systemctl
mkdir -p "$work/bin" "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR" "$PREFIX"
cat > "$work/bin/systemctl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$TRACE"
case "$1" in
  daemon-reload) [[ ${FAIL:-} != reload ]] ;;
  disable) [[ ${FAIL:-} != disable ]] ;;
  show)
    [[ ${FAIL:-} != bus ]] || exit 1
    if [[ -n ${FOREIGN_UNIT:-} ]]; then
      printf 'LoadState=loaded\nActiveState=active\nUnitFileState=enabled\nFragmentPath=/run/systemd/system/%s\n' "${@: -1}"
      exit 0
    fi
    if [[ -n ${CONTROL_LINK_ACTIVE:-} && -L $SYSTEMD_DIR/${@: -1} ]]; then printf "LoadState=masked\nActiveState=inactive\nUnitFileState=masked\n"; exit; fi
    if [[ ! -e $SYSTEMD_DIR/${@: -1} ]]; then printf 'LoadState=not-found\nActiveState=%s\nUnitFileState=\n' "${MISSING_ACTIVE:-inactive}"; exit; fi
    if [[ -L $SYSTEMD_DIR/${@: -1} ]]; then printf 'LoadState=masked\nActiveState=%s\nUnitFileState=masked\n' "${MASK_ACTIVE:-inactive}"; exit; fi
    printf 'LoadState=loaded\nActiveState=%s\nUnitFileState=%s\nFragmentPath=%s\n' "${ACTIVE:-inactive}" "${ENABLED:-disabled}" "$SYSTEMD_DIR/${@: -1}" ;;
  *) exit 99 ;;
esac
EOF
chmod +x "$work/bin/systemctl"
# A runtime directory does not make an alternate root the running host.
export HOST_TRACE=$work/host-called
cp "$work/bin/systemctl" "$work/isolated-control"
printf '#!/bin/sh\ntouch "$HOST_TRACE"\nexit 70\n' > "$work/bin/systemctl"
cargo build --manifest-path "$repo/Cargo.toml" -p rongos-app -p factory-core --offline --quiet
export RONGOS_APP_BIN=${CARGO_TARGET_DIR:-$repo/target}/debug/rongos-app
# Recompute with the same V2 implementation used to verify originals at assembly.
rustc --edition=2021 --extern factory_core="${RONGOS_APP_BIN%/*}/libfactory_core.rlib" \
  -L "dependency=${RONGOS_APP_BIN%/*}/deps" -o "$work/component-digest" - <<'RS'
use factory_core::assets::{AssetKind, AssetRecord};
use factory_core::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp};
fn main() {
    let dir = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    if std::env::args_os().nth(2).as_deref() == Some(std::ffi::OsStr::new("--register")) {
        // Compact the first four records into both snapshot maps. Leave two only in the WAL.
        let mut state = FactoryStateSnapshot::default();
        let mut wal = FactoryWal::new(dir.join("factory.state.json"), 4);
        for (id, version, path, kind) in [
            ("uart", "1", "drivers/uart", AssetKind::Component),
            ("uart", "2", "devices/uart2", AssetKind::Component),
            ("notes", "1", "drivers/uart-data", AssetKind::Dataset),
            ("docs", "1", "components/docs", AssetKind::Knowledge),
            ("adc", "1", "sensors/adc", AssetKind::Component),
            ("aux", "1", "kb/aux", AssetKind::Component),
        ] {
            let op = FactoryWalOp::AssetRegister(AssetRecord {
                id: id.into(), name: id.into(), version: version.into(), kind, rel_path: path.into(),
                source_line: "embedded".into(), space_id: "lab".into(), shared_verified: false, tags: vec![],
            });
            state.apply(&op).unwrap();
            wal.append(&state, &op).unwrap();
        }
        assert_eq!(wal.load().unwrap().assets, state.assets);
        return;
    }
    println!("{}", factory_core::assembler::component_digest(&dir).unwrap());
}
RS
python3 -I - "$repo" "$work" <<'PY'
import json, os, stat, subprocess, sys, unittest
from pathlib import Path
repo, work = map(Path, sys.argv[1:])
fixtures = work / 'migration-cases'
os.environ.pop('RONGOS_USAGE_CONFIG', None)

def migrate(root):
    result = subprocess.run([sys.executable, '-I', repo / 'deploy/migrate-factory.py', root,
                             repo / 'deploy/tools.d'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if result.returncode:
        raise AssertionError(result.stdout.decode(errors='replace'))
    return result.stdout

class Migration(unittest.TestCase):
    def test_private_or_unrecognized_ledger_stays_with_gateway(self):
        old = {'accounts': {'1': {'parent': 0, 'remaining': 23, 'used_tokens': 7,
                                 'labels': {'rongos.space': 'project'}, 'upstream': 'local'}},
               'space_tokens': {'project': 7}}
        usage = {'gateway_uid': 0, 'reader_uid': 62001, 'generation': 1, 'scope': 'factory',
                 'spaces': ['project'], 'epoch': 1, 'period': '2026-12', 'registrar_uid': 0,
                 'seq': 3, 'committed_ms': 1000, 'in_flight': {}, 'closing': [], 'resolved': {},
                 'proofs': {'1': {'space': 'project', 'instance': 1, 'limit': 30,
                                  'used': 7, 'pending': 3, 'settled_seq': None}},
                 'exit_nonces': {'1': list(range(16))}, 'tickets': {'1': [1, 1]}}
        pending = [{'id': 1, 'aid': 1, 'held': 3, 'upstream': 'embedding',
                    'model': 'fixture', 'reason': 'pending'}]
        cases = {
            'managed': json.dumps(dict(old, usage=usage, reconciliations=pending,
                                       reconciliation_high_water=1)),
            'usage-only': json.dumps(dict(old, usage=usage)),
            'pending': json.dumps(dict(old, reconciliations=pending)),
            'watermark': json.dumps(dict(old, reconciliation_high_water=1)),
            'receipt': json.dumps(old), 'lock': json.dumps(old),
            'text': 'legacy-ledger', 'truncated': '{"accounts":{},"usage":{"proofs":',
            'unknown': '{"accounts":{},"future_private":true}',
            'duplicate': '{"accounts":{"1":{"proofs":{}}},"accounts":{}}',
            'nested': '{"accounts":{"1":{"exit_nonces":[1]}}}',
            'wrong-type': '{"space_tokens":{"project":false}}',
        }
        for name, text in cases.items():
            for conflict in (False, True):
                with self.subTest(case=name, conflict=conflict):
                    root = fixtures / f'{name}-{conflict}'
                    var = root / 'var/lib/rongos'
                    source = var / 'gateway/ledger.json'
                    target = var / 'apps/org.rongos.factory/gateway-ledger.json'
                    source.parent.mkdir(parents=True)
                    source.write_text(text)
                    if name in ('receipt', 'lock'):
                        source.with_suffix('.usage' if name == 'receipt' else '.usage-lock').touch()
                    if conflict:
                        target.parent.mkdir(parents=True)
                        target.write_bytes(b'local history')
                    self.assertNotIn(text.encode(), migrate(root))
                    self.assertTrue((target.parent / '.legacy-imported').is_file())
                    self.assertEqual(source.read_text(), text)
                    for path in (var / 'apps').rglob('*'):
                        if path.is_file():
                            self.assertNotIn(text.encode(), path.read_bytes(), path)
                    self.assertFalse((target.parent / 'legacy-backups').exists())
                    self.assertEqual(target.read_bytes() if target.exists() else None,
                                     b'local history' if conflict else None)

    def test_legacy_history_conflict(self):
        root = fixtures / 'history-conflict'
        var = root / 'var/lib/rongos'
        source = var / 'gateway/ledger.json'
        source.parent.mkdir(parents=True)
        source.write_bytes(b'{"space_tokens":{"project":42}}\n')
        target = var / 'apps/org.rongos.factory/gateway-ledger.json'
        target.parent.mkdir(parents=True)
        target.write_bytes(b'local history')
        migrate(root)
        self.assertEqual(target.read_bytes(), b'local history')
        backup, = target.parent.glob('legacy-backups/*/legacy/gateway/ledger.json')
        self.assertEqual(backup.read_bytes(), source.read_bytes())

    def test_registered_component_paths(self):
        root = fixtures / 'asset-catalog'
        var = root / 'var/lib/rongos'
        data = var / 'apps/org.rongos.factory'
        helper = work / 'component-digest'
        subprocess.run([helper, var / 'factory', '--register'], check=True)
        originals = {'drivers/uart': (0o755, 0o711), 'devices/uart2': (0o654, 0o610),
                     'sensors/adc': (0o645, 0o601), 'kb/aux': (0o654, 0o610)}
        expected = {}
        for relative, (mode, _) in originals.items():
            directory = var / 'shared' / relative
            directory.mkdir(parents=True)
            hook = directory / 'hook.sh'
            hook.write_bytes(b'#!/bin/sh\nexit 0\n')
            hook.chmod(mode)
            expected[relative] = subprocess.check_output([helper, directory])
        private = ['shared/drivers/uart-data/notes', 'shared/components/docs/notes']
        for name in private:
            path = var / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b'private data')
            path.chmod(0o654)
        migrate(root)
        for relative, (_, mode) in originals.items():
            with self.subTest(component=relative):
                target = data / 'shared' / relative
                self.assertEqual(subprocess.check_output([helper, target]), expected[relative])
                self.assertEqual(stat.S_IMODE((target / 'hook.sh').stat().st_mode), mode)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        copies = [data / name for name in private] + [var / 'apps/org.rongos.toolsvc/knowledge/aux/hook.sh']
        for path in copies:
            with self.subTest(private=path.relative_to(var)):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        # A completed import never repairs or overwrites a user's later changes.
        edited = data / 'shared/drivers/uart/hook.sh'
        edited.write_bytes(b'local edits')
        edited.chmod(0o600)
        migrate(root)
        self.assertEqual(edited.read_bytes(), b'local edits')
        self.assertEqual(stat.S_IMODE(edited.stat().st_mode), 0o600)
        self.assertFalse((data / 'legacy-backups').exists())

    def test_component_original(self):
        root = fixtures / 'original'
        var = root / 'var/lib/rongos'
        data = var / 'apps/org.rongos.factory'
        component = Path('shared/components/driver')
        source, target = var / component, data / component
        (source / 'bin').mkdir(parents=True)
        for mode in (0o755, 0o654, 0o645, 0o644):
            entry = source / 'bin' / f'{mode:o}'
            entry.write_bytes(b'component original')
            entry.chmod(mode)
        kb = var / 'shared/kb/doc'
        kb.parent.mkdir()
        kb.write_bytes(b'private')
        kb.chmod(0o654)
        def digest(path):
            return subprocess.check_output([work / 'component-digest', path])
        expected = digest(source)
        migrate(root)
        self.assertEqual(digest(target), expected)
        for path in (data / 'shared', target.parent, target, target / 'bin'):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        for entry in (target / 'bin').iterdir():
            self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o600 | (int(entry.name, 8) & 0o111))
        for path in (data / 'shared/kb/doc', var / 'apps/org.rongos.toolsvc/knowledge/doc'):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

unittest.main(argv=['migration'])
PY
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
# The pre-usage gateway serialized accounts, space totals and an empty reconciliation list.
printf '%s\n' '{"accounts":{"1":{"parent":0,"remaining":93,"labels":{"rongos.space":"project"},"used_tokens":7,"upstream":"local"}},"space_tokens":{"project":7},"reconciliations":[]}' > "$work/legacy-ledger.json"
cp "$work/legacy-ledger.json" "$VAR/gateway/ledger.json"
printf 'RONGOS_FACTORY_METRICS_ADDR=127.0.0.1:9110\nRONGOS_FACTORY_SOCK=/old\n' > "$ETC/factoryd.env"
printf 'auth_token_file = "/etc/rongos/toolsvc.token"\nlegacy = true\n' > "$ETC/tools.d/stage1-kb-docs.toml"
printf managed-state > "$fac/factory.state.json"
cp "$repo/deploy/tools.d/stage1-kb-docs.toml" "$fac/tools.d/"
cp "$repo"/deploy/tests/legacy/*.service "$SYSTEMD_DIR/"
printf 'legacy-wal' > "$VAR/factory/factory.state.wal.jsonl"
if RONGOS_APP_ROOT="$root" SKIP_SYSTEMD=1 "$factory" --migrate-legacy 2>"$work/error"; then exit 1; fi
test ! -e "$HOST_TRACE"
export RONGOS_APP_SYSTEMCTL=$work/isolated-control
# A foreign fragment must not be disabled even when the local path is absent.
(
  export RONGOS_APP_ROOT=$work/foreign TRACE=$work/foreign.log
  export ETC=$RONGOS_APP_ROOT/etc/rongos VAR=$RONGOS_APP_ROOT/var/lib/rongos
  export SYSTEMD_DIR=$RONGOS_APP_ROOT/etc/systemd/system RONGOS_SYSTEMD_RUNTIME_DIR=$RONGOS_APP_ROOT/run/systemd/system
  mkdir -p "$VAR/factory" "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR"
  if FOREIGN_UNIT=1 "$factory" --migrate-legacy 2>"$work/foreign-error"; then exit 1; fi
  grep -q FragmentPath "$TRACE"
  if grep -Eq '^(stop|disable) ' "$TRACE"; then exit 1; fi
)
if FAIL=disable "$factory" --migrate-legacy 2>"$work/error"; then exit 1; fi
test ! -e "$fac/audit.jsonl"
if ACTIVE=active "$factory" --migrate-legacy 2>"$work/error"; then exit 1; fi
test ! -e "$fac/audit.jsonl"
"$factory" --migrate-legacy
grep -Fq 'disable --now rongos-factoryd.service' "$TRACE"
grep -Fq 'disable --now rongos-toolsvc.service' "$TRACE"
test ! -e "$fac/factory.state.wal.jsonl"
cmp "$VAR/factory/factory.state.wal.jsonl" "$fac/legacy-backups/"*/legacy/factory/factory.state.wal.jsonl
mv "$TRACE" "$work/migration.log"
cmp "$work/legacy-ledger.json" "$VAR/gateway/ledger.json"
cmp "$work/legacy-ledger.json" "$fac/gateway-ledger.json"
for pair in actors.toml:actors tokens.toml:tokens spaces/space.json:space workspaces/workspace.json:workspace audit.jsonl:audit shared/kb/legacy.md:kb; do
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
grep -Fxq 'RONGOS_FACTORY_USAGE_CONFIG=/etc/rongos-factory-usage/client.json' "$config"
if grep -q '^RONGOS_GATEWAY_LEDGER=' "$config"; then exit 1; fi
grep -Fxq 'RONGOS_MEMORY_ROOT=/var/lib/rongos/apps/org.rongos.factory/memory' "$config"
grep -Fxq 'RONGOS_FACTORY_METRICS_ADDR=127.0.0.1:9110' "$config"
grep -Fxq 'RONGOS_MANAGED_KB=1' "$config"
test -f "$fac/.legacy-imported"
# Simulate an older, already imported installation with no managed KB setting.
grep -v '^RONGOS_MANAGED_KB=' "$config" > "$work/previous.env"
cp "$work/previous.env" "$config"
printf 'KEEP=local\n' >> "$config"
printf edited > "$fac/tools.d/stage1-kb-docs.toml"
"$factory" --migrate-legacy
grep -Fxq KEEP=local "$config"
test "$(grep '^RONGOS_MANAGED_KB=' "$config")" = RONGOS_MANAGED_KB=1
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
manager register "$bundle"
mkdir -p "$VAR/apps/$id"
printf saved > "$VAR/apps/$id/legacy"
SKIP_SYSTEMD=1 "$repo/deploy/uninstall-app.sh" "$id"
test ! -e "$root/Applications/$id.app"
test "$(<"$VAR/apps/$id/legacy")" = saved
manager register "$bundle"
install_fixture
RONGOS_APP_SYSTEMCTL= RONGOS_APP_ROOT="$root" "$repo/deploy/install-app.sh" "$bundle"
test ! -e "$HOST_TRACE"
install_fixture
cp "$bundle/Contents/MacOS/worker" "$work/original"
printf changed >> "$bundle/Contents/MacOS/worker"
if install_fixture 2>"$work/error"; then exit 1; fi
cp "$work/original" "$bundle/Contents/MacOS/worker"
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
exact=$SYSTEMD_DIR/rongos-app-$id-worker.service
collision=$SYSTEMD_DIR/rongos-app-$id-worker-extra.service
if [[ $(uname -s) == Linux && $EUID == 0 ]]; then
  manifest 1.1.0 bundle_integrity
  test -s "$exact"
  inventory=$VAR/apps/.published-units/$id
  journal=$VAR/apps/.publication-transactions/$id.jsonl
  # Interrupt after linking the journaled inode and before recording publication.
  digest=$(manager --jsonl info "$id" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["digest"])')
  status=0
  python3 -I - "$repo/deploy/publish-units.py" "$root" "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR" \
      0 "$RONGOS_APP_SYSTEMCTL" "$RONGOS_APP_BIN" publish "$id" "$digest" <<'PY' || status=$?
import os, runpy, sys
from pathlib import Path
units = Path(sys.argv[3])
link = os.link
def interrupt(source, destination, *args, **kwargs):
    link(source, destination, *args, **kwargs)
    if Path(destination).parent == units and Path(destination).name.endswith('.service'):
        os._exit(75)
os.link = interrupt
sys.argv.pop(0)
runpy.run_path(sys.argv[0])
PY
  test "$status" = 75
  test -s "$journal"
  test -s "$exact"
  "$repo/deploy/install-app.sh" "$bundle"
  test ! -e "$journal"
  if FAIL=reload "$repo/deploy/install-app.sh" "$bundle"; then exit 1; fi
  printf edited > "$exact"
  rm "$exact"
  "$repo/deploy/install-app.sh" "$bundle"
  grep -q ExecStartPre "$exact"
  test ! -e "$journal"
  cp "$inventory" "$work/before"
  if FAIL=reload "$repo/deploy/install-app.sh" "$bundle"; then exit 1; fi
  cmp "$inventory" "$work/before"
  test -s "$journal"
  # Even with an unrelated Bundle basename, an offline retry cannot dismiss a live reload.
  if install_fixture; then exit 1; fi
  "$repo/deploy/install-app.sh" "$bundle"
  test ! -e "$journal"
  # Neither an identical replacement inode nor a metadata edit grants ownership.
  mv "$exact" "$work/owned"
  cp -p "$work/owned" "$exact"
  if install_fixture; then exit 1; fi
  cmp "$exact" "$work/owned"
  mv -f "$work/owned" "$exact"
  chmod 600 "$exact"
  if install_fixture; then exit 1; fi
  test "$(stat -c %a "$exact")" = 600
  chmod 644 "$exact"
  mv "$exact" "$work/original-unit"
  ln -s /dev/null "$exact"
  install_fixture
  test -L "$exact"
  cut -f1 "$inventory" | grep -Fxq "${exact##*/}"
  mv "$exact" "$work/preserved-mask"
  install_fixture
  grep -Fq "check-service $id worker" "$exact"
  if grep -q '^PartOf=' "$exact"; then exit 1; fi
  manager enable "$id"
  read -r _ _ _ command app service digest declaration < <(grep '^ExecStartPre=' "$exact")
  manager "$command" "$app" "$service" "$digest" "$declaration"
  test ! -e "$SYSTEMD_DIR/multi-user.target.wants/${exact##*/}"
  manifest 1.3.0 bundle_integrity
  python3 -I - "$bundle/Contents/Info.plist" <<'PY'
import sys, plistlib
from pathlib import Path
p=Path(sys.argv[1])
m=plistlib.loads(p.read_bytes())
m['RongOSServices']=[]
p.write_bytes(plistlib.dumps(m))
PY
  if FAIL=disable "$repo/deploy/install-app.sh" "$bundle"; then exit 1; fi
  # The isolated controller refused to stop the old service.
  test -s "$exact"
  if manager "$command" "$app" "$service" "$digest" "$declaration"; then exit 1; fi
  "$repo/deploy/install-app.sh" "$bundle"
  test ! -e "$exact"
  manager disable "$id"
  manifest 1.4.0 bundle_integrity
  install_fixture
  mv "$inventory" "$work/lost-inventory"
  mv "$exact" "$work/lost-fragment"
  for setting in MISSING_ACTIVE=active FAIL=bus SKIP_SYSTEMD=1; do
    if env "$setting" "$repo/deploy/uninstall-app.sh" "$id"; then exit 1; fi
    test -d "$root/Applications/$id.app"
    test ! -e "$inventory"
  done
  mv "$work/lost-fragment" "$exact"
  mv "$work/lost-inventory" "$inventory"
  cp "$inventory" "$work/inventory-backup"
  : > "$inventory"
  manifest 1.5.0 bundle_integrity
  if install_fixture; then exit 1; fi
  manager info "$id" | grep -Fq '1.4.0 ok'
  cp "$work/inventory-backup" "$inventory"
  manifest 1.4.0 bundle_integrity
  install_fixture
  export ACTIVE=active ENABLED=enabled
  : > "$inventory"
  if "$repo/deploy/uninstall-app.sh" "$id"; then exit 1; fi
  test -e "$root/Applications/$id.app"
  test -s "$exact"
  cp "$work/inventory-backup" "$inventory"
  unset ACTIVE ENABLED
  printf other > "$collision"
  if RONGOS_APP_SYSTEMCTL= RONGOS_APP_ROOT="$root" "$repo/deploy/uninstall-app.sh" "$id"; then exit 1; fi
  test ! -e "$HOST_TRACE"
  test -s "$exact"
  test -d "$root/Applications/$id.app"
  mv "$exact" "$work/pre-upgrade-unit"
  printf admin > "$exact"
  manifest 1.5.0 bundle_integrity
  if install_fixture; then exit 1; fi
  manager info "$id" | grep -Fq '1.4.0 ok'
  test "$(<"$exact")" = admin
  rm "$exact"
  manifest 1.4.0 bundle_integrity
  install_fixture
  mkdir -p "$root/run/rongos/apps/$id"
  ln -s "$VAR/apps/$id/keep" "$root/run/rongos/apps/$id/linked"
  if FAIL=reload "$repo/deploy/uninstall-app.sh" "$id"; then exit 1; fi
  test ! -e "$root/Applications/$id.app"
  test ! -e "$exact"
  test ! -L "$exact"
  test -s "$inventory"
  test -s "$journal"
  "$repo/deploy/uninstall-app.sh" "$id"
  test ! -e "$inventory"
  test ! -e "$journal"
  test "$(<"$collision")" = other
  test "$(<"$VAR/apps/$id/keep")" = keep
  printf admin > "$exact"
  if install_fixture; then exit 1; fi
  test "$(<"$exact")" = admin
  RONGOS_APP_SYSTEMCTL= RONGOS_APP_ROOT="$root" "$repo/deploy/uninstall-app.sh" "$id"
  test "$(<"$exact")" = admin
  test ! -e "$root/Applications/$id.app"
  rm "$exact"
  # Simulate power loss after lifecycle commit, before any unit was staged.
  bash -c 'source "$1/deploy/app-common.sh"; publication prepare "$2" "$3"' _ "$repo" "$id" "$bundle"
  manager register "$bundle"
  manager install "$id"
  test -s "$journal"
  test ! -e "$inventory"
  "$repo/deploy/uninstall-app.sh" "$id"
  test ! -e "$root/Applications/$id.app"
  test ! -e "$journal"
  test ! -e "$exact"
  # Commit a different service set and stop before publication. Uninstall
  # must recover both the outgoing worker and the never-published service.
  install_fixture
  manifest 1.5.0 bundle_integrity
  python3 -I - "$bundle/Contents/Info.plist" <<'PY'
import plistlib, sys
from pathlib import Path
path = Path(sys.argv[1])
manifest = plistlib.loads(path.read_bytes())
manifest['RongOSServices'][0]['Name'] = 'replacement'
path.write_bytes(plistlib.dumps(manifest))
PY
  bash -c 'source "$1/deploy/app-common.sh"; publication prepare "$2" "$3"' _ "$repo" "$id" "$bundle"
  manager upgrade "$bundle"
  test -s "$journal"
  test -s "$exact"
  replacement=$SYSTEMD_DIR/rongos-app-$id-replacement.service
  test ! -e "$replacement"
  "$repo/deploy/uninstall-app.sh" "$id"
  test ! -e "$journal"
  test ! -e "$exact"
  test ! -e "$replacement"
  test ! -e "$root/Applications/$id.app"
  manifest 1.4.0 bundle_integrity
  if FAIL=reload "$repo/deploy/install-app.sh" "$bundle"; then exit 1; fi
  test -s "$journal"
  # Uninstall must first replay an interrupted first publication.
  "$repo/deploy/uninstall-app.sh" "$id"
  test ! -e "$exact"
  install_fixture
  printf replacement > "$exact"
  "$repo/deploy/uninstall-app.sh" "$id"
  test "$(<"$exact")" = replacement
else
  printf admin > "$exact"
  RONGOS_APP_SYSTEMCTL= RONGOS_APP_ROOT="$root" "$repo/deploy/uninstall-app.sh" "$id"
  test "$(<"$exact")" = admin
fi
test ! -e "$HOST_TRACE"
test -e "$exact"
# The generic admin collision was never owned, so no control backend is called.
mkdir -p "$root/run/rongos/apps/$id"
ln -s "$VAR/apps/$id/keep" "$root/run/rongos/apps/$id/linked"
manager register "$bundle"
printf '%s\t0\t0\t0\t0\t600\tdeadbeef\n' "${exact##*/}" > "$VAR/apps/.published-units/$id"
if FAIL=reload "$repo/deploy/uninstall-app.sh" "$id"; then exit 1; fi
test -e "$root/Applications/$id.app"
test "$(<"$VAR/apps/$id/keep")" = keep
rm "$VAR/apps/.published-units/$id"
manager remove "$id"

# A failed archive retry in another process must never reuse a diagnostic directory.
manifest 2.0.0 bundle_integrity
manager register "$bundle"
manager install "$id"
manifest 2.1.0 bundle_integrity
versions=$root/Applications/.rongos-versions/$id
mkdir -p "$versions"
for attempt in one two; do
  cp -R "$bundle" "$versions/2.1.0.app"
  printf '%s' "$attempt" > "$versions/2.1.0.failed"
  # Force the switch to fail after quarantine but before version activation.
  mkdir "$ETC/apps/$id/.generated.previous"
  if manager upgrade "$bundle"; then exit 1; fi
  rmdir "$ETC/apps/$id/.generated.previous"
  test ! -e "$versions/2.1.0.failed"
  test ! -e "$versions/2.1.0.app"
  grep -Fxq "$attempt" "$versions"/.2.1.0.retry-*/failed
done
manager upgrade "$bundle"
manager info "$id" | grep -Fq '2.1.0 ok'
# Individual removal must leave the sibling mask and its original TSV record intact.
(
  export RONGOS_APP_ROOT=$work/single
  export ETC=$RONGOS_APP_ROOT/etc/rongos VAR=$RONGOS_APP_ROOT/var/lib/rongos
  export SYSTEMD_DIR=$RONGOS_APP_ROOT/etc/systemd/system RONGOS_SYSTEMD_RUNTIME_DIR=$RONGOS_APP_ROOT/run/systemd/system
  mkdir -p "$VAR/factory" "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR"
  "$factory" --migrate-legacy
  # A pin without its inventory record cannot grant deletion authority.
  inventory=$VAR/apps/.compatibility-units
  cp "$inventory" "$work/mask-inventory"
  for mode in absent empty partial; do
    case $mode in
      absent) rm "$inventory" ;;
      empty) : > "$inventory" ;;
      partial) grep '^rongos-toolsvc.service' "$work/mask-inventory" > "$inventory" ;;
    esac
    if "$factory" --uninstall 2>"$work/mask-error"; then exit 1; fi
    grep -q 'incomplete compatibility inventory' "$work/mask-error"
    for name in rongos-toolsvc.service rongos-factoryd.service; do
      test -L "$SYSTEMD_DIR/$name"
      test -L "$SYSTEMD_DIR/$name.rongos-mask"
    done
  done
  cp "$work/mask-inventory" "$inventory"
  grep '^rongos-toolsvc.service' "$VAR/apps/.compatibility-units" > "$work/sibling"
  "$repo/deploy/uninstall-app.sh" org.rongos.factory
  cmp "$work/sibling" "$VAR/apps/.compatibility-units"
  test -L "$SYSTEMD_DIR/rongos-toolsvc.service.rongos-mask"
  test -L "$SYSTEMD_DIR/rongos-toolsvc.service"
  test ! -L "$SYSTEMD_DIR/rongos-factoryd.service"
  "$repo/deploy/uninstall-app.sh" org.rongos.toolsvc
  test ! -e "$VAR/apps/.compatibility-units"
  test ! -L "$SYSTEMD_DIR/rongos-factoryd.service"
)
# Only the migration masks are owned. A new administrator mask must survive.
compat=$VAR/apps/.compatibility-units
rm "$SYSTEMD_DIR/rongos-factoryd.service"
ln -s /dev/null "$SYSTEMD_DIR/rongos-factoryd.service"
if FAIL=reload "$factory" --uninstall; then exit 1; fi
test -s "$compat"
test -L "$SYSTEMD_DIR/rongos-toolsvc.service.rongos-mask"
"$factory" --uninstall
test ! -L "$SYSTEMD_DIR/rongos-toolsvc.service.rongos-mask"
test ! -L "$SYSTEMD_DIR/rongos-factoryd.service.rongos-mask"
test ! -L "$SYSTEMD_DIR/rongos-toolsvc.service"
test -L "$SYSTEMD_DIR/rongos-factoryd.service"
test ! -e "$compat"
test "$(<"$fac/factory.state.json")" = managed-state
replay_id=org.example.shell-replay
mkdir -p "$ETC/apps/$replay_id/.generated"
printf '[Service]\n' > "$ETC/apps/$replay_id/.generated/worker.service"
replay_journal=$VAR/apps/.publication-transactions/$replay_id.jsonl
if RONGOS_APP_ROOT="$root" RONGOS_APP_SYSTEMCTL="$RONGOS_APP_SYSTEMCTL" RONGOS_APP_BIN="$RONGOS_APP_BIN" FAIL=reload \
    bash -c 'source "$1/deploy/app-common.sh"; publication publish "$2" deadbeef' _ "$repo" "$replay_id"; then exit 1; fi
test -s "$replay_journal"
RONGOS_APP_ROOT="$root" RONGOS_APP_SYSTEMCTL="$RONGOS_APP_SYSTEMCTL" RONGOS_APP_BIN="$RONGOS_APP_BIN" \
  bash -c 'source "$1/deploy/app-common.sh"; publication_replay "$2"' _ "$repo" "$replay_id"
test ! -e "$replay_journal"
stale_id=org.example.stale-publication
mkdir -p "$ETC/apps/$stale_id/.generated"
printf '[Service]\n' > "$ETC/apps/$stale_id/.generated/worker.service"
stale_journal=$VAR/apps/.publication-transactions/$stale_id.jsonl
stale_inventory=$VAR/apps/.published-units/$stale_id
if RONGOS_APP_ROOT="$root" RONGOS_APP_SYSTEMCTL="$RONGOS_APP_SYSTEMCTL" RONGOS_APP_BIN="$RONGOS_APP_BIN" FAIL=reload \
    bash -c 'source "$1/deploy/app-common.sh"; publication publish "$2" deadbeef' _ "$repo" "$stale_id"; then exit 1; fi
stale_unit=$SYSTEMD_DIR/rongos-app-$stale_id-worker.service
printf edited > "$stale_unit"
RONGOS_APP_ROOT="$root" RONGOS_APP_SYSTEMCTL="$RONGOS_APP_SYSTEMCTL" RONGOS_APP_BIN="$RONGOS_APP_BIN" \
  bash -c 'source "$1/deploy/app-common.sh"; publication_replay "$2"' _ "$repo" "$stale_id"
test ! -e "$stale_journal"
test -s "$stale_inventory"
# Missing files alone do not show whether PID 1 still has a live service.
# Exercise both states on hosts without a provisioned service-owner fixture.
missing_id=org.example.missing-inventory
mkdir -p "$ETC/apps/$missing_id/.generated" "$root/Applications/$missing_id.app/Contents"
python3 -I - "$root/Applications/$missing_id.app/Contents/Info.plist" "$missing_id" <<'PLIST'
import plistlib, sys
with open(sys.argv[1], 'wb') as stream:
    plistlib.dump(dict(CFBundleIdentifier=sys.argv[2], CFBundleVersion='1.0.0',
                       RongOSServices=[dict(Name='worker')]), stream)
PLIST
printf '[Service]\n' > "$ETC/apps/$missing_id/.generated/worker.service"
missing_manager=$work/missing-manager
cat > "$missing_manager" <<'STUB'
#!/bin/sh
case "$*" in
  *--jsonl*info*) printf '{"service_state":"installed"}\n' ;;
  *) printf '%s\n' "$*" >> "$MANAGER_TRACE" ;;
esac
STUB
chmod +x "$missing_manager"
export MANAGER_TRACE=$work/manager-called
missing_remove() {
  python3 -I "$repo/deploy/publish-units.py" "$root" "$SYSTEMD_DIR" "$RONGOS_SYSTEMD_RUNTIME_DIR" \
    0 "$RONGOS_APP_SYSTEMCTL" "$missing_manager" remove "$missing_id"
}
if MISSING_ACTIVE=active missing_remove 2>"$work/missing-error"; then exit 1; fi
grep -Fq "unit still active: rongos-app-$missing_id-worker.service" "$work/missing-error"
test ! -e "$MANAGER_TRACE"
test ! -e "$VAR/apps/.publication-transactions/$missing_id.jsonl"
missing_remove
grep -Fq "remove $missing_id" "$MANAGER_TRACE"
printf 'app install migration passed\n'
