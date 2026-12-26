"""Archive a redacted log for independent review. Never run commands."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import sys

if __name__ == '__main__':
    # -I excludes the script directory. Only import from beside this trusted script.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import blueprint_evidence as evidence


# Defense in depth for already-redacted text. Reject the whole input, never edit it.
SENSITIVE = re.compile(
    r'''(?ix)
    (?:authorization|cookie|api[-_]?key|access[-_]?key|token|secret(?:[-_]?key)?|
       passw(?:or)?d|pwd|private[-_]?key|session(?:[-_]?id)?|credential)["']?\s*[:=]
    | (?:^|\s)(?:-u|--(?:password|(?:access-|auth-)?token|api-key|secret|cookie|user))\s
    | \b(?:bearer|basic)\s+\S+ | ://[^/\s@]+@ | -----BEGIN\ [^-]*PRIVATE\ KEY-----
    | \b(?:sk-|gh[pousr]_|github_pat_|AKIA)[A-Za-z0-9_-]{12,}
    | \beyJ[\w-]+\.[\w-]+\.[\w-]+''')
LINE_LIMIT = 1024 * 1024


def _redacted(text):
    if '\x00' in text or SENSITIVE.search(text):
        raise ValueError('possible credentials or binary input, redact before collection')


def _scan(stream, output=None):
    digest = hashlib.sha256()
    content = False
    while line := stream.readline(LINE_LIMIT + 1):
        if len(line) > LINE_LIMIT:
            raise ValueError('log line exceeds 1 MiB')
        text = line.decode('utf-8')
        _redacted(text)
        content = content or not text.isspace()
        digest.update(line)
        if output is not None:
            output.write(line)
    if not content:
        raise ValueError('empty log')
    return digest.hexdigest()


@contextmanager
def _input(path):
    if not path.name or path.name == '..':
        raise ValueError('expected file path')
    with evidence._directory(path.parent, outside_repo=True) as parent:
        with evidence._entry(path, parent) as stream:
            yield stream


def _load(path, keys):
    with _input(path) as stream:
        obj = evidence._metadata(stream, path)
    if set(obj) != set(keys.split()):
        raise ValueError(f'expected only these fields: {keys}')
    for key, value in obj.items():
        if key == 'actor':
            evidence._identity_key(value, key, path)
        elif not isinstance(value, str) or not value.strip() or '\x00' in value:
            raise ValueError(f'invalid {key}')
        _redacted(value)
    return obj


def _encode(meta):
    data = (json.dumps(meta, ensure_ascii=False, indent=2) + '\n').encode()
    if len(data) > evidence.METADATA_LIMIT:
        raise ValueError('combined metadata too large')
    return data


@contextmanager
def _destination(root, flow, module):
    with ExitStack() as stack:
        fd = stack.enter_context(evidence._directory(root, outside_repo=True))
        for name in (flow, module):
            try:
                os.mkdir(name, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            root = root / name
            fd = stack.enter_context(evidence._entry(root, fd, directory=True))
            if evidence._exists(fd, '.git'):
                raise ValueError('archive folder is a repository')
        yield fd


@contextmanager
def _new(parent, name):
    flags = os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY
    fd = os.open(name, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, 'wb', closefd=False) as stream:
            yield stream
    except BaseException:
        # Roll back only our own new file, never an item found on entry.
        if os.path.samestat(os.fstat(fd), os.stat(name, dir_fd=parent, follow_symlinks=False)):
            os.unlink(name, dir_fd=parent)
        raise
    finally:
        os.close(fd)


def collect(args, site):
    root = Path(site['root'])
    if (args.flow not in evidence.ROUTES or args.module not in evidence.ROUTES[args.flow]
            or args.case not in evidence.CASES[args.module]):
        raise ValueError('unknown flow/module/case')
    if args.log.parts[-3:] != (args.flow, args.module, args.case + '.log'):
        raise ValueError('expected source ending in FLOW/MODULE/CASE.log')
    fields = _load(args.fields, 'flow module case revision command trace expected observed')
    identity = dict(flow=args.flow, module=args.module, case=args.case, revision=site['revision'])
    for key, value in identity.items():
        if fields[key] != value:
            raise ValueError(f'mismatched {key}')
    folder = root / args.flow / args.module
    log = folder / (args.case + '.log')
    pending = log.with_suffix('.pending.json')
    with _input(args.log) as source:
        digest = _scan(source)
        data = _encode(dict(fields, actor=site['actor'], environment=site['environment'],
                            sha256=digest, reviewer='', verdict='pending'))
        source.seek(0)
        with _destination(root, args.flow, args.module) as fd:
            final = log.with_suffix('.json').name
            for name in (log.name, pending.name, final):
                if evidence._exists(fd, name):
                    raise ValueError(f'{name} already exists')
            with _new(fd, log.name) as output, _new(fd, pending.name) as draft:
                if _scan(source, output) != digest:
                    raise ValueError('log changed during collection')
                output.flush()
                if evidence._exists(fd, final):
                    raise ValueError('review appeared during collection')
                draft.write(data)
    print('pending', log.relative_to(root))


def _item(root_fd, flow, module, case, revision):
    folder = Path(flow) / module
    stem = folder / case
    files = [stem.with_suffix(ext) for ext in ('.log', '.json')]
    row = dict(path=str(stem), state='missing', missing=[])
    try:
        with evidence._entry(folder.parent, root_fd, directory=True) as route_fd, \
                evidence._entry(folder, route_fd, directory=True) as fd:
            row['missing'] = [str(p) for p in files if not evidence._exists(fd, p.name)]
            if row['missing'] == [str(files[1])]:
                # A missing review must not mask a link or FIFO in the log slot.
                with evidence._entry(files[0], fd):
                    pass
            evidence._check_pair(fd, folder, case, revision)
            row['state'] = 'complete'
    except evidence.PendingReview:
        row['state'] = 'pending'
    except FileNotFoundError:
        if not row['missing']:
            row['missing'] = [str(p) for p in files]
    except (ValueError, OSError) as exc:
        row.update(state='invalid', error=str(exc))
    return row


def status(root, flows, revision, missing_only):
    items = []
    summary = {}
    with evidence._directory(root, outside_repo=True) as fd:
        for flow in flows:
            counts = dict(complete=0, pending=0, missing=0, invalid=0)
            for module in evidence.ROUTES[flow]:
                for case in evidence.CASES[module]:
                    row = _item(fd, flow, module, case, revision)
                    counts[row['state']] += 1
                    if not missing_only or row['state'] != 'complete':
                        items.append(row)
            summary[flow] = counts
    print(json.dumps(dict(summary=summary, items=items), indent=2))
    return int(any(row['state'] != 'complete' for row in items))


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes unrecognized input verbatim.
        super().error('invalid arguments, use --help')


def main():
    parser = _Parser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    add = commands.add_parser('collect')
    add.add_argument('config', type=Path)
    add.add_argument('flow')
    add.add_argument('module')
    add.add_argument('case')
    add.add_argument('log', type=Path)
    add.add_argument('fields', type=Path)
    report = commands.add_parser('status', allow_abbrev=False)
    report.add_argument('config', type=Path)
    report.add_argument('flow', nargs='?', default='ALL')
    report.add_argument('--missing', action='store_true', help='only list incomplete items')
    args = parser.parse_args()
    site = _load(args.config, 'root revision actor environment')
    root = Path(site['root'])
    if not root.is_absolute():
        raise ValueError('expected absolute root')
    flows = evidence._selection(root, args.flow, site['revision'])
    if args.action == 'status':
        return status(root, flows, site['revision'], args.missing)
    collect(args, site)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except UnicodeError:
        sys.exit('collection failed: expected UTF-8 text')
    except (ValueError, OSError) as exc:
        sys.exit(f'collection failed: {exc}')
