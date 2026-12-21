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


def atomic(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(content.encode())
        tmp.flush()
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


def stop(name, owned):
    # Never follow or disable an administrator's replacement. Missing fragments
    # can still be active in PID 1. Confirm inactivity even for a mask.
    path = units / name
    if owned and not path.is_symlink():
        try:
            control('disable', '--now', name)
        except subprocess.CalledProcessError:
            if os.path.lexists(path):
                raise
    state = inspect(name)
    require('ActiveState=inactive' in state, 'unit still active: ' + name)
    if not os.path.lexists(path):
        require('LoadState=not-found' in state or 'UnitFileState=disabled' in state, 'unconfirmed missing unit')
    elif path.is_symlink() and os.readlink(path) == '/dev/null':
        require('LoadState=masked' in state, 'unconfirmed mask: ' + name)
    else:
        require('UnitFileState=disabled' in state, 'unit still enabled: ' + name)


def manifest_names():
    manifest = root / 'Applications' / (app + '.app') / 'Contents' / 'Info.plist'
    if not manifest.is_file() or manifest.is_symlink():
        return set()
    import plistlib
    try:
        data = plistlib.loads(manifest.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException) as error:
        raise SystemExit(f'invalid installed manifest: {error}')
    names = set()
    for service in data.get('RongOSServices', []):
        name = service.get('Name', service.get('name'))
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9._-]+', name),
                'invalid installed service declaration')
        names.add('rongos-app-' + app + '-' + name.replace('-', ':') + '.service')
    return names


def generated_names():
    expected = manifest_names()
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


def registered_only():
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', manager), 'invalid manager path')
    result = subprocess.run([manager, '--root', str(root), '--jsonl', 'info', app],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if result.returncode:
        return False
    try:
        return json.loads(result.stdout).get('service_state') == 'registered'
    except (TypeError, ValueError):
        return False


def preflight_current():
    previous = read_inventory()
    require(generated_names() <= previous.keys(), 'missing or incomplete service inventory')
    return previous


def preflight_fresh():
    for service in args:
        require(re.fullmatch(r'[A-Za-z0-9._-]+', service), 'invalid incoming service name')
        name = 'rongos-app-' + app + '-' + service.replace('-', ':') + '.service'
        validate_name(name)
        current = identity(units / name)
        if current is not None and current[-1] != 'mask':
            raise SystemExit('unowned unit collision: ' + name)


def preflight_incoming():
    previous = preflight_current()
    incoming = set()
    for service in args:
        require(re.fullmatch(r'[A-Za-z0-9._-]+', service), 'invalid incoming service name')
        name = 'rongos-app-' + app + '-' + service.replace('-', ':') + '.service'
        validate_name(name)
        incoming.add(name)
        current = identity(units / name)
        if current is None:
            continue
        proof = previous.get(name)
        if current != proof and not (current[-1] == 'mask' and app not in wrappers):
            raise SystemExit('unowned unit collision: ' + name)
    retiring = set(previous) - incoming
    require((skip != '0' or runtime.is_dir()), 'publication requires systemd')
    for name in retiring:
        current = identity(units / name)
        proof = previous.get(name)
        if current is not None and current != proof:
            state = inspect(name)
            if current[-1] == 'mask':
                require('ActiveState=inactive' in state and 'LoadState=masked' in state,
                        'active administrator mask: ' + name)
            else:
                require('ActiveState=inactive' in state and 'UnitFileState=disabled' in state,
                        'active or enabled administrator replacement: ' + name)
    require(not retiring or (skip == '0' and runtime.is_dir()),
            'service retirement requires systemd')


def compatibility_declarations():
    require(re.fullmatch(r'/[a-zA-Z0-9_./-]+', manager), 'invalid manager path')
    templates = Path(__file__).parent / 'systemd'
    return {name: (templates / name).read_bytes().replace(b'@RONGOS_APP_MANAGER@', manager.encode())
            for name in wrappers.values()}


def declarations():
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
                  f'{app} {path.stem} {args[0]} {hashlib.sha256(unit).hexdigest()}\n'
                  f'RuntimeDirectory=rongos/apps/{app}\nRuntimeDirectoryMode=0700\nRuntimeDirectoryPreserve=yes\n')
        result[f'rongos-app-{app}-' + path.name.replace('-', ':')] = header.encode() + unit
    return result


def plan():
    all_previous = read_inventory()
    previous = dict(all_previous)
    carry = []
    if command == 'remove-wrapper' and compat:
        target = wrappers[args[0]]
        previous = {target: all_previous[target]} if target in all_previous else {}
        carry = ['\t'.join([name] + fields) + '\n'
                 for name, fields in all_previous.items() if name != target]
    if command in ('remove', 'remove-wrapper') and compat:
        pin_names = wrappers.values() if command == 'remove' else [wrappers[args[0]]]
        for name in pin_names:
            pin = identity(units / (name + '.rongos-mask'))
            if pin and pin[-1] == 'mask' and name not in previous:
                previous[name] = pin
    if command in ('remove', 'remove-wrapper'):
        if compat:
            require(skip == '0' and runtime.is_dir(), 'cannot verify compatibility service state')
            names = wrappers.values() if command == 'remove' else [wrappers[args[0]]]
            for name in names:
                path = units / name
                current = identity(path)
                proof = all_previous.get(name)
                if current is not None and current == proof:
                    continue
                state = inspect(name)
                require('ActiveState=inactive' in state,
                        'compatibility service is active: ' + name)
                if current is not None and current[-1:] != ['mask']:
                    require('UnitFileState=disabled' in state,
                            'compatibility service is enabled: ' + name)
            observed_names = wrappers.values() if command == 'remove' else [wrappers[args[0]]]
            observed = {name for name in observed_names
                        if os.path.lexists(units / name)
                        and not (identity(units / name) or [])[-1:] == ['mask']}
            require(observed <= previous.keys(), 'missing or incomplete compatibility inventory')
        else:
            if not registered_only():
                expected = generated_names()
                if not expected <= previous.keys():
                    require(not previous and all(not os.path.lexists(units / name) for name in expected),
                            'missing or incomplete service inventory')
    desired = declarations()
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
    stage = Path(tempfile.mkdtemp(prefix='.rongos-', dir=units))
    for entry in entries:
        if entry['action'] != 'publish':
            continue
        source = stage / entry['unit']
        if command == 'mask':
            source.symlink_to('/dev/null')
        else:
            with source.open('xb') as f:
                f.write(desired[source.name])
                f.flush()
                os.fchmod(f.fileno(), 0o644)
                os.fsync(f.fileno())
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
        expected = generated_names()
        if inventory.is_file():
            records = read_inventory()
            if not expected <= records.keys():
                require(not records and all(not os.path.lexists(units / name) for name in expected),
                        'missing or incomplete service inventory')
        else:
            require(not expected or all(not os.path.lexists(units / name) for name in expected),
                    'missing service inventory')
        subprocess.run(cli + ['disable', app], stdout=subprocess.DEVNULL, check=True)
    subprocess.run(cli + ['remove', app], stdout=subprocess.DEVNULL, check=True)


def apply_entry(entry, stage, masking):
    name = entry['unit']
    dest, source, saved = units / name, stage / name, stage / (name + '.old')
    old, new, proof = entry['old'], entry['staged'], entry['proof']
    current = identity(dest)
    if entry['action'] == 'preserve':
        return proof or old
    if entry['action'] == 'retire' and current is None and proof is not None:
        state = inspect(name)
        require('ActiveState=inactive' in state and
                ('LoadState=not-found' in state or 'UnitFileState=disabled' in state),
                'missing retired unit remains active: ' + name)
        sync(units)
        return None
    if entry['action'] == 'retire' and current is None:
        state = inspect(name)
        require('ActiveState=inactive' in state and
                ('LoadState=not-found' in state or 'UnitFileState=disabled' in state),
                'missing retired unit remains active: ' + name)
        sync(units)
        return None
    if entry['action'] == 'retire' and proof is not None and current == proof:
        stop(name, True)
        require(identity(dest) == current, 'unit changed while replaying retirement: ' + name)
        dest.unlink()
        sync(units)
        return None
    if current is not None and current != old and current != new:
        return None  # administrator replacement after the journal was written
    if entry['action'] == 'retire' and old != proof:
        return None  # administrator replacement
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
            if masking and old:
                backup = Path(str(dest) + '.legacy')
                if not os.path.lexists(backup):
                    os.link(saved, backup)
                require(identity(backup) == old, 'legacy backup changed')
            os.link(source, dest, follow_symlinks=False)
    actual = identity(dest)
    require(actual is not None and actual[2:] == new[2:], 'unexpected publication destination: ' + name)
    if masking:
        pin = units / (name + '.rongos-mask')
        if not os.path.lexists(pin):
            os.link(source, pin, follow_symlinks=False)
        require(identity(pin) == new, 'mask pin changed: ' + name)
    sync(stage)
    sync(units)
    return actual


def reconcile_replay_entries(tx, stage):
    changed = False
    for entry in tx['entries']:
        name = entry['unit']
        destination = units / name
        if entry['action'] == 'retire' and entry['phase'] == 'intended':
            current = identity(destination)
            state = inspect(name)
            if current is None:
                require('ActiveState=inactive' in state and
                        ('LoadState=not-found' in state or 'UnitFileState=disabled' in state),
                        'missing retirement unit remains active: ' + name)
            elif current[-1] == 'mask':
                require('ActiveState=inactive' in state and 'LoadState=masked' in state,
                        'retirement mask became active: ' + name)
            else:
                require('ActiveState=inactive' in state and 'UnitFileState=disabled' in state,
                        'retirement unit became active or enabled: ' + name)
        if entry['phase'] == 'published':
            expected = entry.get('result')
            current = identity(destination)
            if entry['action'] == 'publish' and expected and current is None:
                entry['result'] = apply_entry(entry, stage, tx['operation'] == 'mask')
                changed = True
            elif expected and current != expected:
                # Keep the pre-publication identity as evidence that this name
                # was published. A later uninstall will verify the live unit is
                # inactive and disabled, then preserve the administrator's
                # replacement instead of losing the ownership record entirely.
                entry['result'] = entry.get('proof') or expected
                changed = True
        elif entry['phase'] == 'retired' and entry['action'] == 'retire':
            current = identity(destination)
            proof = entry.get('proof')
            if current is None:
                state = inspect(name)
                require('ActiveState=inactive' in state and
                        ('LoadState=not-found' in state or 'UnitFileState=disabled' in state),
                        'missing retired unit remains active: ' + name)
                changed = True
                continue
            state = inspect(name)
            if current[-1] == 'mask':
                require('ActiveState=inactive' in state and 'LoadState=masked' in state,
                        'retired mask became active: ' + name)
            else:
                require('ActiveState=inactive' in state and 'UnitFileState=disabled' in state,
                        'retired unit became active or enabled: ' + name)
            if proof is not None and current == proof:
                stop(name, True)
                require(identity(destination) == current, 'unit changed while replaying retirement: ' + name)
                destination.unlink()
                sync(units)
                changed = True
            else:
                # Preserve the original ownership evidence for completeness,
                # while the identity mismatch keeps the replacement protected
                # from later removal.
                entry['result'] = proof
                entry['preserved'] = True
                changed = True
    return changed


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
                require(identity(units / name) == e['old'], 'legacy unit changed: ' + name)
                state = inspect(name)
                if 'LoadState=not-found' not in state:
                    fragment = next((line.split('=', 1)[1] for line in state if line.startswith('FragmentPath=')), '')
                    require(fragment == str(units / name) or identity(units / name) == e['old'],
                            'unowned effective fragment blocks masking: ' + name)
                    stop(name, True)
                elif 'ActiveState=inactive' not in state:
                    control('stop', name)
                    require('ActiveState=inactive' in inspect(name), 'legacy service still active')
            elif e['action'] == 'retire':
                stop(name, identity(units / name) == e['proof'])
        if tx['operation'] == 'remove' and not compat:
            remove_bundle()
        tx['phase'] = 'publishing'
        persist(tx)
    if tx['phase'] == 'publishing':
        if reconcile_replay_entries(tx, stage):
            persist(tx)
        for e in entries:
            if e['phase'] == 'intended':
                e['result'] = apply_entry(e, stage, masking)
                if e['result'] is not None and e['action'] == 'publish':
                    e['result'] = identity(units / e['unit'])
                if e['result'] is None and e['action'] == 'publish':
                    # Keep a durable ownership record when an administrator
                    # replaced the destination during the interruption. The
                    # next retirement verifies the live replacement state and
                    # preserves it without losing inventory completeness.
                    e['result'] = e.get('proof') or e.get('staged')
                if e['action'] == 'retire' and e['result'] is None and identity(units / e['unit']) is not None:
                    e['result'] = e.get('proof')
                    e['preserved'] = True
                e['phase'] = 'retired' if e['action'] == 'retire' else 'published'
                persist(tx)
        if tx['reload']:
            control('daemon-reload')
        if masking:
            for name in wrappers.values():
                state = inspect(name)
                require('LoadState=masked' in state and 'ActiveState=inactive' in state,
                        'legacy service not quiescent: ' + name)
        records = list(tx.get('carry', []))
        records += ['\t'.join([e['unit']] + e['result']) + '\n' for e in entries if e['result']]
        preserve = compat and any(e.get('preserved') for e in entries)
        if tx['operation'] == 'remove' and not preserve:
            inventory.unlink(missing_ok=True)
            sync(inventory.parent)
        else:
            atomic(inventory, ''.join(records))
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
                    live = identity(units / e['unit'])
                    alias = (not suffix and live is not None and
                             actual is not None and actual[:2] == live[:2])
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
        finish(json.loads(pending))
    if command == 'recover':
        if not os.path.lexists(inventory) and not compat:
            generated = root / 'etc/rongos/apps' / app / '.generated'
            expected = generated_names() if generated.is_dir() else set()
            if all(not os.path.lexists(units / name) for name in expected):
                atomic(inventory, '')
        return
    if command == 'preflight':
        preflight_current()
        return
    if command == 'preflight-incoming':
        preflight_incoming()
        return
    if command == 'preflight-fresh':
        preflight_fresh()
        return
    if command == 'remove' and compat and not os.path.lexists(inventory):
        require(skip == '0' and runtime.is_dir(), 'cannot verify compatibility service state')
        if not any(os.path.lexists(units / name) or os.path.lexists(units / (name + '.rongos-mask'))
                   for name in wrappers.values()):
            for name in wrappers.values():
                state = inspect(name)
                require('ActiveState=inactive' in state,
                        'compatibility service is active: ' + name)
            return
    if command != 'replay':
        tx = plan()
        persist(tx)
        finish(tx)


try:
    main()
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    raise SystemExit(f'publication failed: {error}')
