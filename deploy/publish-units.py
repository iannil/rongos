"""Publish service units while app-common.sh holds the deployment lock."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

root, units, runtime = map(Path, sys.argv[1:4])
skip, controller, manager, command, app, *args = sys.argv[4:]
apps = root / 'var/lib/rongos/apps'
compat = app == '.compatibility'
inventory = apps / '.compatibility-units' if compat else apps / '.published-units' / app
preserved = apps / '.compatibility-preserved.json'
journal = apps / '.publication-transactions' / (app + '.jsonl')
wrappers = {'org.rongos.factory': 'rongos-factoryd.service',
            'org.rongos.toolsvc': 'rongos-toolsvc.service'}
# Exact pre-Bundle tarball templates. Never migrate an edited local unit.
legacy = {'rongos-factoryd.service': '5961ed44e7f55f9edcd7622a1b48dbd9b61a7f609e788660b8104cbcacfca06e',
          'rongos-toolsvc.service': '208d77f37d74b7c34fb9259903bb5604f193fabaaa2923641d7b2f0ac6b9e075'}


def require(ok, message):
    if not ok:
        raise SystemExit('error: ' + message)


def sync(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def ensure_dir(path, private=False):
    require(path.is_absolute() and '..' not in path.parts, 'unsafe directory')
    current = root
    for part in path.relative_to(root).parts:
        current /= part
        if not os.path.lexists(current):
            current.mkdir(mode=0o700 if private and current == path else 0o755)
            sync(current.parent)
        st = current.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid in (0, os.geteuid()) and not st.st_mode & 0o022,
                f'untrusted directory {current}')


def atomic(path, content, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(content.encode())
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)
    sync(path.parent)


def state_file(path):
    if not os.path.lexists(path):
        return None
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o022,
            f'untrusted publication state {path}')
    return path.read_text()


def identity(path):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        digest = 'mask' if os.readlink(path) == '/dev/null' else 'link'
    else:
        require(stat.S_ISREG(st.st_mode), f'unexpected unit type {path}')
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), 'rb') as f:
            require(os.path.samestat(st, os.fstat(f.fileno())), 'unit changed while reading')
            digest = hashlib.sha256(f.read()).hexdigest()
    return [str(st.st_dev), str(st.st_ino), str(st.st_uid), str(st.st_gid),
            f'{stat.S_IMODE(st.st_mode):o}', digest]


def validate_name(name):
    valid = name in wrappers.values() if compat else re.fullmatch(
        'rongos-app-' + re.escape(app) + r'-[A-Za-z0-9._:]+\.service', name)
    require(valid, 'invalid publication unit name')


def read_inventory():
    records = {}
    for line in (state_file(inventory) or '').splitlines():
        name, *fields = line.split('\t')
        validate_name(name)
        require(name not in records and len(fields) == 6 and all(x.isdecimal() for x in fields[:5])
                and (re.fullmatch('[a-f0-9]{64}', fields[5]) or fields[5] == 'mask'),
                'missing or invalid ownership evidence for ' + name)
        records[name] = fields
    return records


def control(*argv):
    require(skip == '0' and controller and runtime.is_dir(), 'cannot verify service state without systemd')
    return subprocess.run([controller, *argv], env=dict(os.environ, RONGOS_APP_ROOT=str(root)),
                          stdout=subprocess.PIPE, text=True, check=True).stdout.splitlines()


def inspect(name):
    return control('show', '-p', 'LoadState', '-p', 'ActiveState', '-p', 'UnitFileState', '-p', 'FragmentPath', name)


def check_fragment(name, state):
    fragment = next((line.partition('=')[2] for line in state if line.startswith('FragmentPath=')), '')
    require('LoadState=loaded' in state and fragment and Path(fragment) == units / name,
            'unowned effective fragment: ' + name)


def check_legacy(entry):
    name = entry['unit']
    current = identity(units / name)
    require(current == entry['old'], 'legacy unit changed: ' + name)
    state = inspect(name)
    if 'LoadState=not-found' in state:
        require(current is None and 'ActiveState=inactive' in state, 'unconfirmed legacy unit: ' + name)
        return
    check_fragment(name, state)
    require(current and (current == entry['proof'] or current[-1] == legacy[name]),
            'unowned legacy fragment: ' + name)


def stop(name, proof):
    path = units / name
    if proof and proof[-1] != 'mask' and identity(path) == proof:
        check_fragment(name, inspect(name))
        require(identity(path) == proof, 'unit changed before disable: ' + name)
        control('disable', '--now', name)
    verify_stopped(name)


def verify_stopped(name):
    path = units / name
    state = inspect(name)
    require('ActiveState=inactive' in state, 'unit still active: ' + name)
    if not os.path.lexists(path):
        require('UnitFileState=disabled' in state or
                ('LoadState=not-found' in state and not any(
                    line.startswith('UnitFileState=') and line != 'UnitFileState=' for line in state)),
                'unconfirmed missing unit: ' + name)
    elif path.is_symlink() and os.readlink(path) == '/dev/null':
        require('LoadState=masked' in state, 'unconfirmed mask: ' + name)
    else:
        require('UnitFileState=disabled' in state, 'unit still enabled: ' + name)


def manifest_names(bundle):
    manifest = bundle / 'Contents' / 'Info.plist'
    require(manifest.is_file() and not manifest.is_symlink(), 'missing application manifest')
    import plistlib
    try:
        data = plistlib.loads(manifest.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException) as error:
        raise SystemExit(f'invalid installed manifest: {error}')
    require(data['CFBundleIdentifier'] == app, 'unexpected bundle ID')
    names = set()
    for service in data.get('RongOSServices', []):
        name = service.get('Name', service.get('name'))
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9._-]+', name),
                'invalid installed service declaration')
        names.add('rongos-app-' + app + '-' + name.replace('-', ':') + '.service')
    return data['CFBundleVersion'], names


def generated_names():
    _, expected = manifest_names(root / 'Applications' / (app + '.app'))
    generated = root / 'etc/rongos/apps' / app / '.generated'
    if not generated.is_dir() or generated.is_symlink():
        require(not expected, 'missing generated service declarations')
        return set()
    names = set()
    for path in generated.glob('*.service'):
        require(re.fullmatch(r'[A-Za-z0-9._-]+\.service', path.name) and path.is_file()
                and not path.is_symlink(), 'invalid generated declaration')
        names.add('rongos-app-' + app + '-' + path.name.replace('-', ':'))
    require(names == expected, 'generated declarations do not match installed manifest')
    return names


def app_info():
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', manager), 'invalid manager path')
    result = subprocess.run([manager, '--root', str(root), '--jsonl', 'info', app], stdout=subprocess.PIPE)
    event = json.loads(result.stdout)
    if result.returncode:
        require(event.get('error_code') == 'unknown_app', 'cannot query application')
        return None
    return event


def check_missing(previous):
    missing = generated_names() - previous.keys()
    for name in missing:
        require(not os.path.lexists(units / name), 'missing or incomplete service inventory')
        verify_stopped(name)
    return missing


def prepare(bundle):
    version, incoming = manifest_names(bundle)
    info = app_info()
    previous = read_inventory()
    if info and info['service_state'] != 'registered':
        check_missing(previous)
    else:
        require(not previous, 'unclaimed service inventory')
    for name in incoming:
        validate_name(name)
        current = identity(units / name)
        if current and current != previous.get(name):
            require(current[-1] == 'mask' and app not in wrappers, 'unowned unit collision: ' + name)
    retiring = previous.keys() - incoming
    if retiring or (incoming and skip == '0'):
        require(skip == '0' and controller and runtime.is_dir(), 'publication requires systemd')
    for name in retiring:
        current = identity(units / name)
        if not current or current != previous[name] or current[-1] == 'mask':
            verify_stopped(name)
        else:
            check_fragment(name, inspect(name))
    persist(dict(phase='prepared', app_id=app, version=version, names=sorted(incoming),
                 previous=previous, online=skip == '0'))


def recover_prepared(tx):
    # The lifecycle registry decides whether the switch committed. The
    # publication journal replaces this intent atomically under the same lock.
    require(not compat and tx['app_id'] == app, 'invalid deployment intent')
    info = app_info()
    if not info or info['service_state'] == 'registered' or info['version'] != tx['version']:
        journal.unlink()
        sync(journal.parent)
        return
    require(read_inventory() == tx['previous'], 'service inventory changed during deployment')
    require(sorted(generated_names()) == tx['names'], 'service set changed during deployment')
    require(not tx['online'] or skip == '0' or not tx['names'], 'pending deployment needs systemd')
    subprocess.run([manager, '--root', str(root), 'doctor', app], check=True, stdout=subprocess.DEVNULL)
    publication = plan('publish', info['digest'])
    persist(publication)
    finish(publication)


def compatibility_declarations():
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', manager), 'invalid manager path')
    templates = Path(__file__).parent / 'systemd'
    return {name: (templates / name).read_bytes().replace(b'@RONGOS_APP_MANAGER@', manager.encode())
            for name in wrappers.values()}


def declarations(command, digest):
    if command in ('remove', 'remove-wrapper'):
        return {}
    if command == 'mask':
        return dict.fromkeys(wrappers.values())
    if compat:
        return compatibility_declarations()
    generated = root / 'etc/rongos/apps' / app / '.generated'
    require(generated.is_dir() and not generated.is_symlink(), 'missing generated declarations')
    wrapper = wrappers.get(app)
    part = f'PartOf={wrapper}\n' if wrapper else ''
    result = {}
    for path in generated.glob('*.service'):
        require(re.fullmatch(r'[a-zA-Z0-9._-]+\.service', path.name) and path.is_file()
                and not path.is_symlink(), 'invalid generated declaration')
        unit = path.read_bytes()
        header = (f'[Unit]\n{part}\n[Service]\nExecStartPre=+{manager} --root / check-service '
                  f'{app} {path.stem} {digest} {hashlib.sha256(unit).hexdigest()}\n'
                  f'RuntimeDirectory=rongos/apps/{app}\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n')
        result[f'rongos-app-{app}-' + path.name.replace('-', ':')] = header.encode() + unit
    return result


def plan(command, digest=None):
    all_previous = read_inventory()
    previous = dict(all_previous)
    carry = []
    if command == 'remove-wrapper' and compat:
        target = wrappers[args[0]]
        previous = {target: all_previous[target]} if target in all_previous else {}
        carry = ['\t'.join([name] + fields) + '\n'
                 for name, fields in all_previous.items() if name != target]
    if command in ('remove', 'remove-wrapper'):
        if compat:
            names = wrappers.values() if command == 'remove' else [target]
            # Receipts document an earlier preservation decision only. They
            # can never authorize a disable, unlink, or ownership transfer.
            receipts = json.loads(state_file(preserved) or '{}')
            for name in names:
                current = identity(units / name)
                proof = previous.get(name)
                if not proof:
                    # A migration pin is evidence of unfinished cleanup, never
                    # sufficient proof to unlink a mask without the inventory.
                    pin = identity(units / (name + '.rongos-mask'))
                    require(not pin or pin[-1] != 'mask', 'missing or incomplete compatibility inventory')
                    if current and current[-1] != 'mask':
                        require(receipts.get(name) == current, 'missing or incomplete compatibility inventory')
                if not proof or current != proof or proof[-1] == 'mask':
                    verify_stopped(name)
                previous.setdefault(name, None)
        else:
            info = app_info()
            if info and info['service_state'] != 'registered':
                for name in check_missing(previous):
                    previous[name] = None
    desired = declarations(command, digest)
    entries = []
    for name in sorted(previous.keys() | desired.keys()):
        validate_name(name)
        dest = units / name
        old = identity(dest)
        proof = previous.get(name)
        # Keep the mask inode allocated even after an administrator unlinks
        # the service name. A new /dev/null symlink must never inherit ownership.
        pin = units / (name + '.rongos-mask')
        if proof and proof[-1] == 'mask' and identity(pin) != proof:
            proof = None
        owned = old is not None and old == proof
        action = 'retire'
        if proof and proof[-1] == 'mask' and old == proof and not compat:
            action = 'preserve'
        if name in desired and action != 'preserve':
            action = 'publish'
            if old and old[-1] in ('link', 'mask') and not owned:
                require(app not in wrappers and old[-1] == 'mask',
                        'administrator link blocks publication: ' + name)
                action = 'preserve'
            elif command == 'mask' and old and old[-1] == 'mask':
                action = 'preserve'
            elif old and not owned:
                require(command == 'mask' and proof is None and old[-1] == legacy[name]
                        and old[2:5] == [str(os.geteuid()), str(os.getegid()), '644'],
                        'unowned unit collision: ' + name)
                require(not os.path.lexists(str(dest) + '.legacy'), 'legacy backup exists')
        if action == 'publish' and command == 'mask':
            require(not os.path.lexists(pin), 'mask pin already exists: ' + name)
        entries.append(dict(unit=name, destination=str(dest), old=old, proof=proof,
                            action=action, phase='intended', source=None, staged=None))
    reload = bool(entries) and (skip == '0' or command == 'mask' or any(
        e['action'] == 'retire' for e in entries))
    require(not reload or (skip == '0' and runtime.is_dir()), 'publication requires systemd')
    if command == 'mask':
        for entry in entries:
            if entry['action'] == 'publish':
                check_legacy(entry)
    stage = Path(tempfile.mkdtemp(prefix='.rongos-', dir=units))
    for entry in entries:
        if entry['action'] != 'publish':
            continue
        source = stage / entry['unit']
        if command == 'mask':
            source.symlink_to('/dev/null')
        else:
            # Keep the original bytes independent of the public hard link.
            entry['content'] = desired[source.name].decode('utf-8')
            atomic(source, entry['content'], 0o644)
        entry.update(source=str(source), staged=identity(source))
    sync(stage)
    sync(units)
    return dict(app_id=app, operation=command, stage=str(stage), entries=entries,
                carry=carry, reload=reload, phase='intended')


def persist(tx):
    atomic(journal, json.dumps(tx, sort_keys=True) + '\n')


def remove_bundle():
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', manager), 'invalid manager path')
    cli = [manager, '--root', str(root)]
    info = subprocess.run(cli + ['--jsonl', 'info', app], stdout=subprocess.PIPE)
    event = json.loads(info.stdout)
    if info.returncode:
        require(event.get('error_code') == 'unknown_app', 'cannot query application')
        return
    if event['service_state'] != 'registered':
        check_missing(read_inventory())
        subprocess.run(cli + ['disable', app], stdout=subprocess.DEVNULL, check=True)
    subprocess.run(cli + ['remove', app], stdout=subprocess.DEVNULL, check=True)


def apply_entry(entry, stage, masking):
    name = entry['unit']
    dest, source, saved = units / name, stage / name, stage / (name + '.old')
    old, new, proof = entry['old'], entry['staged'], entry['proof']
    current = identity(dest)
    if entry['action'] == 'preserve':
        return proof or old
    if entry['action'] == 'retire':
        verify_stopped(name)
        if current is not None and current == proof:
            require(identity(dest) == current, 'unit changed while retiring: ' + name)
            dest.unlink()
        sync(units)
        return None
    if current is not None and current != old and current != new:
        return None  # administrator replacement after the journal was written
    # Move the old inode aside and verify it before disposal. link() publishes
    # exclusively, so a concurrent administrator creation can never be clobbered.
    if current != new:
        if current is not None:
            require(current == old and not os.path.lexists(saved), 'unit changed: ' + name)
            os.rename(dest, saved)
            if identity(saved) != old:
                os.link(saved, dest, follow_symlinks=False)
                raise SystemExit('unit changed during retirement: ' + name)
            sync(stage)
            sync(units)
        if new:
            require(identity(source) == new, 'staged source changed: ' + name)
            if masking and old and old != proof:
                backup = Path(str(dest) + '.legacy')
                if not os.path.lexists(backup):
                    os.link(saved, backup)
                require(identity(backup) == old, 'legacy backup changed')
            os.link(source, dest, follow_symlinks=False)
    actual = identity(dest)
    require(actual == new, 'unexpected publication destination: ' + name)
    if masking:
        pin = units / (name + '.rongos-mask')
        if not os.path.lexists(pin):
            os.link(source, pin, follow_symlinks=False)
        require(identity(pin) == new, 'mask pin changed: ' + name)
    sync(stage)
    sync(units)
    return actual


def commit_inventory(tx):
    records = list(tx.get('carry', []))
    receipts = json.loads(state_file(preserved) or '{}') if compat else {}
    for entry in tx['entries']:
        name = entry['unit']
        if entry['action'] == 'retire':
            verify_stopped(name)
            current = identity(units / name)
            require(current is None or current != entry['proof'], 'managed unit reappeared: ' + name)
            if compat and current and current[-1] != 'mask':
                receipts[name] = current
            else:
                receipts.pop(name, None)
            entry['result'] = None
        else:
            receipts.pop(name, None)
            require(entry['result'], 'missing publication evidence: ' + name)
            records.append('\t'.join([name] + entry['result']) + '\n')
    if compat:
        atomic(preserved, json.dumps(receipts, sort_keys=True))
    if tx['operation'] == 'remove' or (compat and not records):
        inventory.unlink(missing_ok=True)
        sync(inventory.parent)
    else:
        atomic(inventory, ''.join(records))


def finish(tx):
    require(tx['app_id'] == app and tx['operation'] in ('mask', 'publish', 'remove', 'remove-wrapper'), 'invalid journal')
    stage = Path(tx['stage'])
    require(stage.parent == units and re.fullmatch(r'\.rongos-[a-z0-9_]+', stage.name)
            and not stage.is_symlink(), 'invalid publication stage')
    entries = tx['entries']
    masking = tx['operation'] == 'mask'
    for e in entries:
        name = e['unit']
        validate_name(name)
        require(e['destination'] == str(units / name) and e['source'] in (None, str(stage / name)),
                'publication path mismatch')
    if tx['phase'] == 'intended':
        if tx['reload']:
            require(skip == '0' and runtime.is_dir(), 'pending publication needs systemd')
        for e in entries:
            name = e['unit']
            if masking and e['action'] == 'publish':
                check_legacy(e)
                if e['old']:
                    stop(name, e['old'])
            elif e['action'] == 'retire':
                stop(name, e['proof'])
        if tx['operation'] == 'remove' and not compat:
            remove_bundle()
        tx['phase'] = 'publishing'
        persist(tx)
    if tx['phase'] == 'publishing':
        for e in entries:
            name = e['unit']
            if e['action'] == 'retire':
                # Same checks for intended and retired entries, including an
                # unlink interrupted before its phase update was persisted.
                apply_entry(e, stage, masking)
                e.update(phase='retired', result=None)
            elif e['phase'] == 'intended' or not os.path.lexists(units / name):
                if e['action'] == 'publish' and not masking and not os.path.lexists(units / name):
                    source = stage / name
                    if identity(source) != e['staged']:
                        content = e.get('content')
                        require(content and hashlib.sha256(content.encode()).hexdigest() == e['staged'][-1],
                                'invalid staged content: ' + name)
                        atomic(source, content, 0o644)
                        e['staged'] = identity(source)
                        persist(tx)
                result = apply_entry(e, stage, masking)
                e.update(phase='published', result=result or e['proof'] or e['staged'])
            persist(tx)
        if tx['reload']:
            control('daemon-reload')
        if masking:
            for name in wrappers.values():
                state = inspect(name)
                require('LoadState=masked' in state and 'ActiveState=inactive' in state,
                        'legacy service not quiescent: ' + name)
        commit_inventory(tx)
        tx['phase'] = 'committed'
        persist(tx)
    require(tx['phase'] == 'committed', 'invalid publication phase')
    if stage.exists():
        for e in entries:
            proof = e['proof']
            if proof and proof[-1] == 'mask' and e['result'] != proof:
                pin = units / (e['unit'] + '.rongos-mask')
                if identity(pin) == proof:
                    pin.unlink()
            for suffix, expected in [('', e['staged']), ('.old', e['old'])]:
                path = stage / (e['unit'] + suffix)
                if os.path.lexists(path):
                    actual = identity(path)
                    # The staged file can still alias a published unit edited
                    # during a failed reload. Release only our private link.
                    alias = not suffix and expected and actual[:2] == expected[:2]
                    require(actual == expected or alias, 'changed publication artifact')
                    path.unlink()
        stage.rmdir()
    sync(units)
    journal.unlink()
    sync(journal.parent)


def main():
    require(compat or re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9._-]*', app), 'invalid App ID')
    ensure_dir(journal.parent, private=True)
    ensure_dir(inventory.parent, private=not compat)
    ensure_dir(units)
    pending = state_file(journal)
    if pending is not None:
        tx = json.loads(pending)
        if tx['phase'] == 'prepared':
            recover_prepared(tx)
        else:
            finish(tx)
    if command == 'prepare':
        prepare(Path(args[0]))
    elif command != 'replay':
        require(command in ('remove', 'remove-wrapper', 'publish', 'mask'), 'invalid publication command')
        tx = plan(command, args[0] if args else None)
        persist(tx)
        finish(tx)


try:
    main()
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    raise SystemExit(f'publication failed: {error}')
