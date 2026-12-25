"""Import legacy state once. Never source an environment file or execute a payload."""
import filecmp
import fcntl
import os
import pwd
from pathlib import Path
import re
import secrets
import shutil
import stat
import sys
import tempfile

root, defaults = map(Path, sys.argv[1:])
etc = root / 'etc/rongos'
var = root / 'var/lib/rongos'
factory = var / 'apps/org.rongos.factory'
tools = var / 'apps/org.rongos.toolsvc'
config = etc / 'apps/org.rongos.factory'
marker = factory / '.legacy-imported'
backup = None
os.umask(0o077)


def check(path):
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        if current.is_symlink():
            raise SystemExit(f'refusing symlink in migration path {current}')


# Never derive access to credentials or imported state from the owner of a
# pre-existing data directory. Standalone offline imports stay manager-owned.
identities = {}
for data, account in ((factory, 'rongos-factory'), (tools, 'rongos-toolsvc')):
    check(data)
    if not data.exists() or data.stat().st_uid == os.geteuid():
        identities[data] = (os.geteuid(), os.getegid())
        continue
    service = pwd.getpwnam(account)
    worker = pwd.getpwnam('rongos-agent')
    if service.pw_uid in (0, worker.pw_uid) or data.stat().st_uid != service.pw_uid:
        raise SystemExit('untrusted application data owner')
    identities[data] = (service.pw_uid, service.pw_gid)


def owner(path):
    for app in (factory, tools):
        if app in path.parents:
            return identities[app]
    return os.geteuid(), os.getegid()


def directory(path):
    check(path)
    if not path.exists():
        if path == root:
            raise SystemExit('missing installation root')
        directory(path.parent)
        path.mkdir(mode=0o700)
        if path not in (factory, tools, config) and factory not in path.parents and tools not in path.parents:
            path.chmod(0o755)
        os.chown(path, *owner(path))
    elif not path.is_dir():
        raise SystemExit(f'expected directory at {path}')


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, contents):
    check(path)
    directory(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            if isinstance(contents, Path):
                with contents.open('rb') as source:
                    shutil.copyfileobj(source, tmp)
                if contents.stat().st_mode & 0o100:
                    os.fchmod(tmp.fileno(), 0o700)
            else:
                tmp.write(contents)
            tmp.flush()
            os.fchown(tmp.fileno(), *owner(path))
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
            sync_directory(path.parent)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def preserve(source, relative):
    global backup
    if backup is None:
        directory(factory / 'legacy-backups')
        backup = Path(tempfile.mkdtemp(dir=factory / 'legacy-backups'))
        print(f'Legacy migration conflicts saved under {backup}', file=sys.stderr)
    publish(backup / relative, source)


def migrate(src, dst, legacy_tools=False):
    check(src)
    check(dst)
    if not src.exists():
        return
    if src.is_dir():
        directory(dst)
        for child in sorted(src.iterdir()):
            migrate(child, dst / child.name, legacy_tools)
        return
    if not src.is_file() or (dst.exists() and not dst.is_file()):
        raise SystemExit(f'unsupported migration entry {src}')
    if dst.exists():
        if filecmp.cmp(src, dst, shallow=False):
            return
        if legacy_tools and not marker.exists():
            preserve(dst, Path('managed') / dst.relative_to(factory))
        else:
            preserve(src, Path('legacy') / src.relative_to(etc if etc in src.parents else var))
            return
    publish(dst, src)


def import_factory_state():
    # The snapshot and WAL form ONE history. Never append the legacy WAL to
    # an unrelated managed snapshot. Replay an interrupted copy only when the
    # already written files match the quiesced source byte for byte.
    source = var / 'factory'
    check(source)
    pair = ('factory.state.json', 'factory.state.wal.jsonl')
    # Keep the recovery marker in persistent App data. The Bundle removal path
    # intentionally deletes config, so a config-side marker would be lost before
    # the next migration attempt could replay the state pair.
    pending = factory / '.importing-state'
    legacy_pending = config / '.importing-state'
    check(pending)
    check(legacy_pending)
    if not source.is_dir():
        if pending.exists() or legacy_pending.exists():
            raise SystemExit('state import is pending but legacy source is unavailable')
        return
    if legacy_pending.exists() and not pending.exists():
        publish(pending, legacy_pending.read_bytes())
        legacy_pending.unlink()
        sync_directory(config)
    for name in pair:
        for path in (source / name, factory / name):
            check(path)
            if path.exists() and not path.is_file():
                raise SystemExit('invalid state or WAL file')
    existing = [name for name in pair if (factory / name).exists()]
    if existing and not pending.exists():
        if any(not (factory / name).exists() or not (source / name).exists() or
               not filecmp.cmp(factory / name, source / name, shallow=False)
               for name in pair if (factory / name).exists() or (source / name).exists()):
            for name in pair:
                if (source / name).exists():
                    preserve(source / name, Path('legacy/factory') / name)
    else:
        if not pending.exists():
            publish(pending, b'1')
        for name in existing:
            if not (source / name).exists() or not filecmp.cmp(factory / name, source / name, shallow=False):
                raise SystemExit('state changed during interrupted import')
        for name in pair:
            migrate(source / name, factory / name)
        sync_directory(factory)
        pending.unlink()
        sync_directory(factory)
    for child in sorted(source.iterdir()):
        if child.name not in pair:
            migrate(child, factory / child.name)


for path in (factory, tools, config, factory / 'tools.d', factory / 'workspaces',
             factory / 'spaces', factory / 'shared/kb', tools / 'knowledge'):
    directory(path)
# Serialize concurrent installers through the manager-owned configuration directory.
lock = os.open(config, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
fcntl.flock(lock, fcntl.LOCK_EX)


def reconcile_import(data):
    # A standalone migration may predate account provisioning. Only transfer
    # manager-owned entries, using pinned directories and no-follow descriptors.
    identity = identities[data]
    if identity[0] == os.geteuid():
        return
    for _, dirs, files, fd in os.fwalk(data, topdown=False, follow_symlinks=False):
        for name in dirs + files:
            metadata = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if metadata.st_uid != os.geteuid():
                continue
            if not (stat.S_ISDIR(metadata.st_mode) or
                    (stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1)):
                raise SystemExit('unsafe entry in standalone migration')
            child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                if not os.path.samestat(metadata, os.fstat(child)):
                    raise SystemExit('migration entry changed during ownership transfer')
                os.fchown(child, *identity)
                os.fsync(child)
            finally:
                os.close(child)


check(marker)
if not marker.exists():
    migrate(etc / 'factory/actors.toml', factory / 'actors.toml')
    migrate(etc / 'factory/tokens.toml', factory / 'tokens.toml')
    migrate(etc / 'factoryd.env', factory / 'legacy-factoryd.env')
    import_factory_state()
    migrate(var / 'spaces', factory / 'spaces')
    migrate(var / 'workspaces', factory / 'workspaces')
    migrate(var / 'shared', factory / 'shared')
    migrate(var / 'shared/kb', tools / 'knowledge')
    migrate(var / 'gateway/ledger.json', factory / 'gateway-ledger.json')
    migrate(etc / 'tools.d', factory / 'tools.d', legacy_tools=True)
    migrate(etc / 'toolsvc.token', tools / 'toolsvc.token')
    for src in defaults.glob('*.toml'):
        dst = factory / 'tools.d' / src.name
        if not dst.exists():
            publish(dst, src)
    # Each sandbox sees only its own data root.
    token = tools / 'toolsvc.token'
    check(token)
    if not token.exists() or not token.stat().st_size:
        publish(token, secrets.token_hex(32).encode())
    local = factory / 'toolsvc.token'
    check(local)
    if local.exists() and not filecmp.cmp(local, token, shallow=False):
        preserve(local, 'managed/toolsvc.token')
    publish(local, token)
    for path in (factory / 'tools.d').glob('*.toml'):
        check(path)
        before = path.read_bytes()
        after = before.replace(b'/etc/rongos/toolsvc.token', b'/var/lib/rongos/apps/org.rongos.factory/toolsvc.token')
        after = after.replace(b'/var/lib/rongos/apps/org.rongos.toolsvc/toolsvc.token', b'/var/lib/rongos/apps/org.rongos.factory/toolsvc.token')
        if before != after:
            publish(path, after)

# Preserve administrator settings. Only import known non-path legacy keys.
env = config / 'service.env'
check(env)
old = env.read_text() if env.exists() else ''
base = '/var/lib/rongos/apps/org.rongos.factory'
settings = {
    'RONGOS_FACTORY_SOCK': '/run/rongos/apps/org.rongos.factory/factoryd.sock',
    'RONGOS_FACTORY_STATE': base + '/factory.state.json',
    'RONGOS_FACTORY_ACTORS': base + '/actors.toml',
    'RONGOS_FACTORY_TOKENS': base + '/tokens.toml',
    'RONGOS_TOOLS_DIR': base + '/tools.d',
    'RONGOS_MANAGED_KB': '1',
    'RONGOS_GATEWAY_LEDGER': base + '/gateway-ledger.json',
    'RONGOS_SHARED_ROOT': base + '/shared',
    'RONGOS_WORKSPACES_ROOT': base + '/workspaces',
    'RONGOS_MEMORY_ROOT': base + '/memory',
}
lines = [line for line in old.splitlines() if line.partition('=')[0].strip() not in settings]
legacy = etc / 'factoryd.env'
check(legacy)
if not marker.exists() and legacy.is_file():
    for line in legacy.read_text().splitlines():
        match = re.fullmatch(r'\s*(RONGOS_FACTORY_METRICS_ADDR|RONGOS_FACTORY_HTTP_PUBLIC)\s*=(.*)', line)
        if match and not any(x.startswith(match[1] + '=') for x in lines):
            lines.append(match[1] + '=' + match[2])
lines.extend(f'{key}={value}' for key, value in settings.items())
new = '\n'.join(lines) + '\n'
if old != new:
    if old:
        preserve(env, 'managed/service.env')
    publish(env, new.encode())
# A previous attempt may have copied only some files, with either marker
# missing or stale. Reconcile before declaring either phase complete.
if all(identity[0] != os.geteuid() for identity in identities.values()):
    owners = config / '.service-owners'
    check(owners)
    owners.unlink(missing_ok=True)
    sync_directory(config)
    for data in (factory, tools):
        reconcile_import(data)
    for path in (factory / 'actors.toml', factory / 'tokens.toml',
                 factory / 'factory.state.json', factory / 'factory.state.wal.jsonl',
                 factory / 'toolsvc.token', tools / 'toolsvc.token'):
        check(path)
        if not path.exists() and path.name != 'toolsvc.token':
            continue
        metadata = path.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1 or
                (metadata.st_uid, metadata.st_gid) != owner(path) or
                metadata.st_mode & 0o077 or not metadata.st_mode & 0o400):
            raise SystemExit(f'invalid imported credential or state ownership: {path}')
    publish(owners, b'1\n')
if not marker.exists():
    publish(marker, b'1\n')
