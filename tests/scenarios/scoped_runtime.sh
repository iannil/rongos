#!/usr/bin/env bash
# A6.2 archiver: run the two-service Linux guest acceptance and keep raw logs
# and reviewable evidence apart. The guest is disposable (QEMU, no host
# mounts, no network); the pinned container builds the guest binaries.
#
# Required environment:
#   EVIDENCE_ROOT        fresh, empty, absolute, mode 0700 directory owned by
#                        the invoking user (one-shot test root)
#   REVISION             tested revision stamped into every A6ROW row
#   RONGOS_A6_AUTHORIZE  explicit platform authorization: must be `linux-guest`
#   KERNEL_IMAGE         arm64 Linux Image with tmpfs xattr support (the plain
#                        system Image fails provision_probe with ENOSYS; the
#                        SDD guest kernel vm/check.Image is the verified one)
#   BUSYBOX              static aarch64 BusyBox
#
# Outputs under EVIDENCE_ROOT:
#   raw/control.log      unmodified guest serial output (original log)
#   raw/build.log        pinned container build transcript
#   raw/commands.log     command, exit code, kernel/arch and artifact digests
#   raw/system-regression.log   ordinary system-layer regression transcript
#   raw/workspace-regression.log  workspace test transcript
#   results.jsonl        review rows extracted from raw/control.log
#   meta.json            kernel/arch, code and template digests, category map
set -euo pipefail
umask 077

die() { printf 'scoped_runtime: %s\n' "$*" >&2; exit 2; }

: "${EVIDENCE_ROOT:?required isolated evidence directory}"
: "${REVISION:?required tested revision}"
: "${RONGOS_A6_AUTHORIZE:?required platform authorization; set RONGOS_A6_AUTHORIZE=linux-guest}"
: "${KERNEL_IMAGE:?required xattr-capable arm64 Linux Image}"
: "${BUSYBOX:?required static aarch64 BusyBox}"
[ "$RONGOS_A6_AUTHORIZE" = linux-guest ] || die 'platform authorization must be RONGOS_A6_AUTHORIZE=linux-guest'
[[ "$REVISION" =~ ^[0-9A-Za-z._-]+$ ]] || die 'revision may only contain [0-9A-Za-z._-]'

repo=$(cd "$(dirname "$0")/../.." && pwd)
case "$EVIDENCE_ROOT" in
  /*) ;;
  *) die 'EVIDENCE_ROOT must be an absolute path' ;;
esac
[ -d "$EVIDENCE_ROOT" ] || die 'EVIDENCE_ROOT must already be a directory'
root_state=$(python3 -I -c 'import os,stat,sys; m=os.stat(sys.argv[1]); print(format(stat.S_IMODE(m.st_mode), "04o"), m.st_uid)' "$EVIDENCE_ROOT")
read -r root_mode root_uid <<<"$root_state"
[ "$root_mode" = 0700 ] || die "EVIDENCE_ROOT must be mode 0700, got $root_mode"
[ "$root_uid" = "$(id -u)" ] || die 'EVIDENCE_ROOT must be owned by the invoking user'
[ -z "$(ls -A "$EVIDENCE_ROOT")" ] || die 'EVIDENCE_ROOT must be an empty one-shot directory'

A6_IMAGE=sha256:70cbffc6ce17d2430298887934a85868d96664d2eb8d402003b0b5b2a32161a3
registry=${CARGO_HOME:-$HOME/.cargo}/registry

# ---- environment and real capability checks --------------------------------
command -v cargo >/dev/null 2>&1 || die 'cargo not found'
command -v python3 >/dev/null 2>&1 || die 'python3 not found'
command -v docker >/dev/null 2>&1 || die 'docker not found'
command -v qemu-system-aarch64 >/dev/null 2>&1 || die 'qemu-system-aarch64 not found'
[ -d "$registry" ] || die "cargo registry not found at $registry"
[ -f "$KERNEL_IMAGE" ] || die "kernel Image not found: $KERNEL_IMAGE"
[ -f "$BUSYBOX" ] || die "static aarch64 BusyBox not found: $BUSYBOX"
docker image inspect "$A6_IMAGE" >/dev/null 2>&1 || die "pinned container image not present locally: $A6_IMAGE"
python3 -I - "$KERNEL_IMAGE" "$BUSYBOX" <<'PY'
import struct, sys
image = open(sys.argv[1], 'rb').read(64)
if len(image) < 64 or image[0x38:0x3c] != b'ARMd':
    raise SystemExit('kernel image is not an arm64 Linux Image')
busybox = open(sys.argv[2], 'rb').read(20)
if len(busybox) < 20 or busybox[:4] != b'\x7fELF' or busybox[4] != 2 or busybox[5] != 1:
    raise SystemExit('busybox is not a 64-bit little-endian ELF')
if struct.unpack('<H', busybox[18:20])[0] != 183:
    raise SystemExit('busybox is not an aarch64 ELF')
PY

mkdir "$EVIDENCE_ROOT/raw"
work=$(mktemp -d "${TMPDIR:-/tmp}/rongos-a6.XXXXXX")
printf '%s\n' "$$" > "$work/.owner"
cleanup() {
  rc=$?
  trap - EXIT
  # Remove only the directory this invocation created and still owns.
  if [ -n "${work:-}" ] && [ -f "$work/.owner" ] && [ "$(cat "$work/.owner" 2>/dev/null)" = "$$" ]; then
    rm -rf -- "$work"
  fi
  exit "$rc"
}
trap cleanup EXIT

record() { printf '%s\texit=%s\t%s\n' "$1" "$2" "$3" >> "$EVIDENCE_ROOT/raw/commands.log"; }

# ---- negative controls (the gates must reject before anything runs) --------
expect_fail() {
  local label=$1; shift
  local rc=0
  "$@" >/dev/null 2>&1 || rc=$?
  if [ "$rc" = 0 ]; then
    printf 'negative control %s unexpectedly succeeded\n' "$label" >&2
    exit 1
  fi
  record "negative-control $label" "$rc" "rejected as expected"
}

expect_fail missing-authorization env -u RONGOS_A6_AUTHORIZE EVIDENCE_ROOT="$EVIDENCE_ROOT" REVISION="$REVISION" bash "$0"
expect_fail wrong-authorization env EVIDENCE_ROOT="$EVIDENCE_ROOT" REVISION="$REVISION" RONGOS_A6_AUTHORIZE=yes bash "$0"
nonempty="$work/nonempty"
mkdir -m 0700 "$nonempty"
printf 'x' > "$nonempty/old"
expect_fail non-empty-root env EVIDENCE_ROOT="$nonempty" REVISION="$REVISION" RONGOS_A6_AUTHORIZE=linux-guest bash "$0"
loose="$work/loose"
mkdir -m 0755 "$loose"
expect_fail loose-root env EVIDENCE_ROOT="$loose" REVISION="$REVISION" RONGOS_A6_AUTHORIZE=linux-guest bash "$0"

cat > "$work/validate.py" <<'PY'
import json, sys
from pathlib import Path

required = {
    'own_a', 'own_b', 'foreign_a', 'foreign_b', 'revoke', 'restart',
    'pid_reuse', 'ambiguous', 'retry', 'audit_failure', 'isolation', 'cleanup',
}
fields = {'case', 'revision', 'principal', 'instance_id', 'expected', 'observed', 'audit_id'}
path, revision = Path(sys.argv[1]), sys.argv[2]
lines = path.read_text().splitlines()
rows = [json.loads(line) for line in lines if line.strip()]
cases = [row.get('case') for row in rows]
missing = required - set(cases)
if missing:
    raise SystemExit('missing evidence: ' + ','.join(sorted(missing)))
if len(cases) != len(set(cases)):
    raise SystemExit('duplicate evidence rows')
if set(cases) != required:
    raise SystemExit('unexpected evidence rows')
for row in rows:
    if set(row) != fields:
        raise SystemExit('row fields do not match the evidence contract')
    if row['revision'] != revision:
        raise SystemExit('revision mismatch')
    if row['expected'] != row['observed']:
        raise SystemExit('expected/observed mismatch')
    if any(not isinstance(row[k], str) or not row[k]
           for k in ('principal', 'instance_id', 'audit_id')):
        raise SystemExit('missing correlation')
print(f'A6-EVIDENCE-OK cases={len(rows)}')
PY

mkdir "$work/fixtures"
python3 -I - "$work/fixtures" <<'PY'
import json, sys
from pathlib import Path

out = Path(sys.argv[1])
cases = ['own_a', 'own_b', 'foreign_a', 'foreign_b', 'revoke', 'restart',
         'pid_reuse', 'ambiguous', 'retry', 'audit_failure', 'isolation', 'cleanup']
def rows(revision='sample-rev', observed='ok'):
    return [{'case': c, 'revision': revision, 'principal': 'alpha',
             'instance_id': 'sample-instance', 'expected': 'ok',
             'observed': observed, 'audit_id': 'alpha:1:x:list:allowed=true'}
            for c in cases]
def write(name, data):
    (out / name).write_text(''.join(json.dumps(row) + '\n' for row in data))
write('ok.jsonl', rows())
write('empty.jsonl', [])
write('missing.jsonl', rows()[:-1])
write('mismatch.jsonl', rows(observed='denied'))
write('wrongrev.jsonl', rows(revision='other-rev'))
bad = rows(); bad[0]['audit_id'] = ''
write('noaudit.jsonl', bad)
bad = rows(); bad[0]['instance_id'] = ''
write('noinstance.jsonl', bad)
PY

expect_fail absent-results python3 -I "$work/validate.py" "$work/fixtures/absent.jsonl" sample-rev
expect_fail empty-results python3 -I "$work/validate.py" "$work/fixtures/empty.jsonl" sample-rev
expect_fail missing-entry python3 -I "$work/validate.py" "$work/fixtures/missing.jsonl" sample-rev
expect_fail observed-mismatch python3 -I "$work/validate.py" "$work/fixtures/mismatch.jsonl" sample-rev
expect_fail revision-mismatch python3 -I "$work/validate.py" "$work/fixtures/wrongrev.jsonl" sample-rev
expect_fail empty-audit-id python3 -I "$work/validate.py" "$work/fixtures/noaudit.jsonl" sample-rev
expect_fail empty-instance-id python3 -I "$work/validate.py" "$work/fixtures/noinstance.jsonl" sample-rev
python3 -I "$work/validate.py" "$work/fixtures/ok.jsonl" sample-rev >/dev/null
record 'positive-control sample-rows' 0 'validator accepts exactly the contract'

# ---- build the guest binaries in the pinned container ----------------------
cat > "$work/build-in-container.sh" <<'CONTAINER'
set -e
t=aarch64-unknown-linux-musl
rustc --edition=2021 --target $t -C relocation-model=static -C strip=symbols agentd/tests/fixtures/scoped_probe.rs -o /tmp/scoped-probe
cargo test --no-run --locked --offline --target $t -p agentd --lib --message-format=json-render-diagnostics >/tmp/results
python3 -I -c 'import json,shutil; [p]=[m["executable"] for m in map(json.loads,open("/tmp/results")) if m.get("executable") and m["target"]["name"]=="agentd"];shutil.copyfile(p,"/tmp/guest-test")'
cargo test --no-run --locked --offline --target $t -p agentd --test scoped_control --message-format=json-render-diagnostics >/tmp/results2
python3 -I -c 'import json,shutil; [p]=[m["executable"] for m in map(json.loads,open("/tmp/results2")) if m.get("executable") and m["target"]["name"]=="scoped_control"];shutil.copyfile(p,"/tmp/scoped-control")'
tar -C /tmp -cf - guest-test scoped-probe scoped-control
CONTAINER

build_rc=0
docker run --rm --pull=never --platform linux/arm64 --network none -i \
  -v "$repo:/src:ro" -v "$registry:/usr/local/cargo/registry:ro" \
  -w /src -e CARGO_TARGET_DIR=/tmp/build \
  -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_PROFILE_DEV_DEBUG=0 \
  "$A6_IMAGE" sh -s < "$work/build-in-container.sh" > "$work/artifacts.tar" 2> "$EVIDENCE_ROOT/raw/build.log" || build_rc=$?
record build "$build_rc" "docker run --rm --pull=never --platform linux/arm64 --network none ... $A6_IMAGE sh -s < build-in-container.sh"
[ "$build_rc" = 0 ] || die "pinned container build failed, see raw/build.log"
members=$(tar -tf "$work/artifacts.tar")
[ "$members" = "$(printf 'guest-test\nscoped-probe\nscoped-control')" ] || die "unexpected build archive members: $members"
tar -xf "$work/artifacts.tar" -C "$work" guest-test scoped-probe scoped-control

# ---- run the two-service guest acceptance ----------------------------------
control_rc=0
python3 -I "$repo/agentd/tests/fixtures/scoped_guest.py" --control --revision "$REVISION" \
  "$KERNEL_IMAGE" "$BUSYBOX" "$work/guest-test" "$work/scoped-probe" "$work/scoped-control" \
  > "$EVIDENCE_ROOT/raw/control.log" 2>&1 || control_rc=$?
record control-round "$control_rc" "python3 -I agentd/tests/fixtures/scoped_guest.py --control --revision $REVISION <kernel> <busybox> <guest-test> <scoped-probe> <scoped-control>"
[ "$control_rc" = 0 ] || die "guest acceptance failed, see raw/control.log"
grep -q 'A6-CONTROL-PASS cases=12' "$EVIDENCE_ROOT/raw/control.log" || die 'missing A6-CONTROL-PASS cases=12 in raw/control.log'
grep -q 'A43-GUEST-DONE' "$EVIDENCE_ROOT/raw/control.log" || die 'missing A43-GUEST-DONE in raw/control.log'
grep -q 'test result: ok' "$EVIDENCE_ROOT/raw/control.log" || die 'guest test harness did not report success'

rows_rc=0
grep '^A6ROW ' "$EVIDENCE_ROOT/raw/control.log" | sed 's/^A6ROW //' > "$EVIDENCE_ROOT/results.jsonl" || rows_rc=$?
record extract-rows "$rows_rc" "grep '^A6ROW ' raw/control.log | sed 's/^A6ROW //' > results.jsonl"
[ "$rows_rc" = 0 ] || die 'no A6ROW lines extracted'
validate_rc=0
python3 -I "$work/validate.py" "$EVIDENCE_ROOT/results.jsonl" "$REVISION" > "$work/validate.out" 2>&1 || validate_rc=$?
record validate-results "$validate_rc" "python3 -I validate.py results.jsonl $REVISION"
[ "$validate_rc" = 0 ] || { cat "$work/validate.out" >&2; exit 1; }
cat "$work/validate.out"

# ---- ordinary system regression, recorded separately -----------------------
regression_rc=0
make -C "$repo" test-system-layer-without-apps test-app-bundle-lifecycle > "$EVIDENCE_ROOT/raw/system-regression.log" 2>&1 || regression_rc=$?
record system-regression "$regression_rc" "make test-system-layer-without-apps test-app-bundle-lifecycle"
[ "$regression_rc" = 0 ] || die "system regression failed, see raw/system-regression.log"

workspace_rc=0
cargo test --workspace --locked --offline --no-fail-fast > "$EVIDENCE_ROOT/raw/workspace-regression.log" 2>&1 || workspace_rc=$?
record workspace-regression "$workspace_rc" "cargo test --workspace --locked --offline --no-fail-fast"
[ "$workspace_rc" = 0 ] || die "workspace regression failed, see raw/workspace-regression.log"

# ---- metadata: kernel/arch, code and template digests ----------------------
python3 -I - "$EVIDENCE_ROOT" "$REVISION" "$repo" "$KERNEL_IMAGE" "$BUSYBOX" \
  "$work/guest-test" "$work/scoped-probe" "$work/scoped-control" <<'PY'
import hashlib, json, platform, subprocess, sys, time
from pathlib import Path

root, revision, repo, kernel, busybox, guest_test, probe, control = (
    Path(p) if i in (0, 3, 4, 5, 6, 7) else p for i, p in enumerate(sys.argv[1:]))
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def git(*args):
    return subprocess.check_output(['git', '-C', repo, *args], text=True).strip()
def count(name):
    return len([l for l in (root / 'raw' / name).read_text(errors='replace').splitlines()])

probe_sha = sha(probe)
manifest = json.dumps({
    'entry': {'name': 'scoped-probe', 'sha256': probe_sha},
    'kind': 'probe',
    'limits': {'cpu_ms': 800, 'mem_bytes': 67108864, 'pids_max': 1, 'wall_ms': 600000},
    'template_id': 'probe',
    'version': 1,
    'workspace_id': 'ws',
}, separators=(',', ':'), sort_keys=True)
meta = {
    'revision': revision,
    'git_head': git('rev-parse', 'HEAD'),
    'git_status': git('status', '--porcelain').splitlines(),
    'arch': platform.machine(),
    'host_kernel': platform.release(),
    'guest_kernel': {'path': str(kernel), 'sha256': sha(kernel)},
    'busybox': {'path': str(busybox), 'sha256': sha(busybox)},
    'code': {
        'guest-test': sha(guest_test),
        'scoped-probe': sha(probe),
        'scoped-control': sha(control),
    },
    'template': {'template_id': 'probe', 'manifest_sha256': hashlib.sha256(manifest.encode()).hexdigest()},
    'raw': {'control_lines': count('control.log'), 'build_lines': count('build.log'),
            'commands': count('commands.log'), 'system_regression_lines': count('system-regression.log'),
            'workspace_regression_lines': count('workspace-regression.log')},
    'recorded_at_ms': int(time.time() * 1000),
}
(root / 'meta.json').write_text(json.dumps(meta, indent=2) + '\n')
print('A6-META-OK', meta['arch'], meta['code']['scoped-control'])
PY
record meta 0 "meta.json kernel/arch, code and template digests written"
printf 'scoped_runtime: evidence complete under %s\n' "$EVIDENCE_ROOT"
