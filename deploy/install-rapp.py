"""Validate a local v1 distribution in a private directory before installing any Bundle."""
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile


def require(condition, message):
    if not condition:
        raise SystemExit('invalid RAPP: ' + message)


def unpack(archive, root):
    # Only the packager's explicit directories and ordinary files are accepted.
    # Exclusive creation also rejects case-folding aliases on macOS.
    with tarfile.open(archive, 'r|gz') as tar:
        first = tar.next()
        require(first and first.name == 'manifest.json' and first.isfile() and
                0 < first.size <= 1024 * 1024, 'expected manifest.json')
        manifest = json.load(tar.extractfile(first))
        require(manifest['format'] == 'rongos-rapp' and manifest['version'] == 1, 'unknown format')
        bundles = {}
        for item in manifest['bundles']:
            ident = item['id']
            require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9._-]*', ident), 'invalid App ID')
            name = ident + '.app'
            require(name not in bundles and item['path'] == 'Bundles/'+name, 'duplicate or invalid Bundle path')
            bundles[name] = item
        require(bundles, 'empty image')
        (root/'Bundles').mkdir()
        member_count = 0
        total = 0
        while (member := tar.next()) is not None:
            parts = member.name.split('/')
            require(len(parts) >= 2 and parts[0] == 'Bundles' and parts[1] in bundles and
                    all(p not in ('', '.', '..') and '\\' not in p for p in parts), 'invalid member path')
            member_count += 1
            total += member.size
            require(member_count <= 100000 and 0 <= member.size and total <= 4 * 1024**3, 'image exceeds limits')
            dest = root.joinpath(*parts)
            if member.isdir():
                dest.mkdir(mode=0o755)
            else:
                require(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and not member.sparse,
                        'links and special entries are forbidden')
                with dest.open('xb') as out:
                    shutil.copyfileobj(tar.extractfile(member), out)
                    os.fchmod(out.fileno(), member.mode & 0o777)
    return [(root/'Bundles'/name, item) for name, item in bundles.items()]


def verify(bundle, item):
    info = plistlib.loads((bundle/'Contents/Info.plist').read_bytes())
    require(info['CFBundleIdentifier'] == item['id'] and info['CFBundleVersion'] == item['version'] and
            sorted(info['RongOSArchitectures']) == item['architectures'], 'Bundle metadata mismatch')
    digest = hashlib.sha256()
    for path in sorted(bundle.rglob('*'), key=lambda p: p.relative_to(bundle).as_posix().encode()):
        if path.is_file():
            digest.update(path.relative_to(bundle).as_posix().encode() + b'\0')
            with path.open('rb') as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b''):
                    digest.update(chunk)
            digest.update(b'\0')
    require('sha256:' + digest.hexdigest() == item['digest'], 'Bundle digest mismatch')


def main(archive, manager, app_root, operation=None, output=None):
    require(archive.is_file() and not archive.is_symlink(), 'expected a regular archive')
    with tempfile.TemporaryDirectory(prefix='rongos-rapp-') as tmp:
        bundles = unpack(archive, Path(tmp))
        for bundle, item in bundles:
            verify(bundle, item)
            subprocess.run([manager, '--root', app_root, 'verify', bundle], check=True, stdout=subprocess.DEVNULL)
        for bundle, _ in bundles:
            if operation is None:
                # Retain the deployment lock across the whole image.
                subprocess.run([Path(__file__).with_name('install-app.sh'), bundle], check=True, pass_fds=(9,))
            else:
                cli = [manager, '--root', app_root]
                if output == 'jsonl':
                    cli.append('--jsonl')
                result = subprocess.run([*cli, operation, bundle])
                if result.returncode:
                    raise SystemExit(result.returncode)


try:
    main(Path(sys.argv[1]), *sys.argv[2:])
except (OSError, ValueError, TypeError, KeyError, EOFError, plistlib.InvalidFileException,
        tarfile.TarError, subprocess.CalledProcessError) as error:
    raise SystemExit(f'RAPP installation failed: {error}')
