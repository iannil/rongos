"""Check the archive inventory, without interpreting business outcomes."""

import codecs
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import unicodedata

ROUTES = {
    'A': ['05', '06', '07', '09', '12'],
    'B': ['03', '05', '07', '08', '09', '12', '14'],
    'C': ['01', '03', '07', '08', '09', '11', '13'],
    'D': ['01', '03', '05', '07', '09', '10', '13'],
    'E': ['04', '05', '07', '09', '12', '13'],
    'F': ['01', '05', '07', '14', '15'],
    'G': ['01', '02', '03', '04', '05', '12', '15'],
    'H': ['04', '05', '06', '07', '10', '13', '16'],
}

CASES = {
    '01': ('alice-1', 'other-owner', 'expired-revoked'),
    '02': ('kb-search', 'disabled', 'rollback'),
    '03': ('four-methods', 'cross-line', 'retry-with-version'),
    '04': ('settled', 'stale', 'reconciled'),
    '05': ('independent-qa', 'self-or-foreign', 'revoked'),
    '06': ('three-reports', 'open-conflict', 'revised'),
    '07': ('join', 'digest-conflict', 'replayed'),
    '08': ('covered', 'missing-report', 'rebuilt'),
    '09': ('evidence', 'expired', 'reviewed'),
    '10': ('preview', 'cycle', 'reopened'),
    '11': ('hil', 'wrong-target', 'boot-reverted'),
    '12': ('retrieved', 'revoked', 'reindexed'),
    '13': ('canary', 'offline', 'rollback'),
    '14': ('accepted', 'stale', 'reconnected'),
    '15': ('approved', 'changed-schema', 'reapproved'),
    '16': ('traceable', 'unavailable', 'recomputed'),
}

METADATA_LIMIT = 64 * 1024


@contextmanager
def _entry(path, parent=None, *, directory=False):
    # Pin each directory. Only the caller-supplied root may have multiple components.
    name = path if parent is None else path.name
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    if directory:
        flags |= os.O_DIRECTORY
    try:
        mode = os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode
        if directory and not stat.S_ISDIR(mode):
            raise ValueError(f'{path}: expected a directory, no symlinks')
        if not directory and not stat.S_ISREG(mode):
            raise ValueError(f'{path}: expected a regular file, no symlinks')
        fd = os.open(name, flags, dir_fd=parent)
    except FileNotFoundError:
        raise FileNotFoundError(f'{path}: missing') from None
    except OSError as exc:
        raise ValueError(f'{path}: cannot open ({exc.strerror})') from None
    try:
        if directory:
            yield fd
        else:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError(f'{path}: expected a regular file without hard links')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                yield stream
    finally:
        os.close(fd)


def _exists(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


@contextmanager
def _directory(path, *, outside_repo=False):
    if '..' in path.parts:
        raise ValueError('parent traversal is not allowed')
    path = path.absolute()
    # macOS mktemp and tempfile commonly return these two system aliases.
    # Use their fixed physical parents, never follow an arbitrary link target.
    if (sys.platform == 'darwin' and not outside_repo and len(path.parts) > 2
            and path.parts[1] in ('var', 'tmp')):
        path = Path('/private', *path.parts[1:])
    with ExitStack() as stack:
        fd = None
        current = Path(path.anchor)
        for part in path.parts:
            current = current / part
            fd = stack.enter_context(_entry(current, fd, directory=True))
            if outside_repo and _exists(fd, '.git'):
                raise ValueError('use a directory outside version control')
        yield fd


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate key')
    return obj


def _reject_constant(value):
    raise ValueError('invalid JSON number')


def _read(stream, path, size):
    try:
        return stream.read(size)
    except OSError as exc:
        raise ValueError(f'{path}: cannot read ({exc.strerror or "I/O error"})') from None


def _metadata(stream, path):
    raw = _read(stream, path, METADATA_LIMIT + 1)
    if len(raw) > METADATA_LIMIT:
        raise ValueError(f'{path}: metadata exceeds {METADATA_LIMIT} bytes')
    try:
        meta = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        raise ValueError(f'{path}: invalid UTF-8 JSON or duplicate key') from None
    if not isinstance(meta, dict):
        raise ValueError(f'{path}: expected a JSON object')
    return meta


# Default-ignorable marks, fillers and variation selectors that str.isprintable() admits.
_INVISIBLE = re.compile(r'[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f'
                         r'\u3164\ufe00-\ufe0f\uffa0\U000E0100-\U000E01EF]')


def _identity_key(value, field, path):
    # Spaces and nonspacing or enclosing marks alone do not identify anyone.
    if (not isinstance(value, str) or not value.isprintable() or _INVISIBLE.search(value)
            or all(unicodedata.category(c) in ('Zs', 'Mn', 'Me') for c in value)):
        raise ValueError(f'{path}: invalid {field}')
    # Keep the original spelling in the evidence. Compare only normalized identities.
    folded = unicodedata.normalize('NFKC', value).casefold()
    return unicodedata.normalize('NFC', ''.join(folded.split()))


def _validate(meta, path, flow, module, case, revision, *, draft=False):
    required = dict(flow=flow, module=module, case=case, revision=revision,
                    verdict='pending' if draft else 'pass')
    if draft:
        required['reviewer'] = ''
    for field, value in required.items():
        if meta.get(field) != value:
            raise ValueError(f'{path}: missing or mismatched {field}')
    for field in ('environment', 'command', 'trace', 'expected', 'observed', 'sha256'):
        if not isinstance(meta.get(field), str) or not meta[field].strip():
            raise ValueError(f'{path}: {field} must be a nonempty string')
    actor = _identity_key(meta.get('actor'), 'actor', path)
    if not draft and actor == _identity_key(meta.get('reviewer'), 'reviewer', path):
        raise ValueError(f'{path}: reviewer must differ from actor')


def _check_log(log, path, expected):
    digest = hashlib.sha256()
    # Decode only for whitespace detection. Preserve non-UTF-8 legacy bytes as
    # content, including a partial sequence buffered at the end of the log.
    decoder = codecs.getincrementaldecoder('utf-8')(errors='surrogateescape')
    has_content = False
    while chunk := _read(log, path, 65536):
        digest.update(chunk)
        if not has_content:
            has_content = bool(decoder.decode(chunk).strip())
    if not has_content and not decoder.decode(b'', final=True).strip():
        raise ValueError(f'{path}: empty log')
    if digest.hexdigest() != expected:
        raise ValueError(f'{path}: sha256 mismatch')


class PendingReview(FileNotFoundError):
    """A valid draft and log still lack the independent review record."""


def _check_pair(folder_fd, folder, case, revision):
    identity = (folder.parent.name, folder.name, case, revision)
    path = folder / f'{case}.json'
    pending = folder / f'{case}.pending.json'
    draft = None
    if _exists(folder_fd, pending.name):
        with _entry(pending, folder_fd) as stream:
            draft = _metadata(stream, pending)
        _validate(draft, pending, *identity, draft=True)
    awaiting = draft is not None and not _exists(folder_fd, path.name)
    if awaiting:
        meta = draft
    else:
        with _entry(path, folder_fd) as stream:
            meta = _metadata(stream, path)
        _validate(meta, path, *identity)
        if draft is not None and dict(meta, reviewer='', verdict='pending') != draft:
            raise ValueError(f'{path}: review differs from pending evidence')
    log_path = folder / f'{case}.log'
    with _entry(log_path, folder_fd) as log:
        _check_log(log, log_path, meta['sha256'])
    if awaiting:
        raise PendingReview(f'{path}: independent review missing')


def _check_route(root_fd, route, revision):
    count = 0
    with _entry(route, root_fd, directory=True) as route_fd:
        for module in ROUTES[route.name]:
            folder = route / module
            with _entry(folder, route_fd, directory=True) as folder_fd:
                for case in CASES[module]:
                    _check_pair(folder_fd, folder, case, revision)
                    count += 1
    return count


def _selection(root, flow, revision):
    if not isinstance(root, Path) or '..' in root.parts:
        raise ValueError('root must be a Path without parent traversal')
    if not isinstance(revision, str) or not re.fullmatch('[0-9a-f]{40}', revision):
        raise ValueError('revision must be 40 lowercase hexadecimal digits')
    if not isinstance(flow, str) or (flow != 'ALL' and flow not in ROUTES):
        raise ValueError('flow must be A-H or ALL')
    return ROUTES if flow == 'ALL' else (flow,)


def check(root: Path, flow: str, revision: str) -> int:
    """Count complete pairs, stopping at the first missing or invalid entry."""
    flows = _selection(root, flow, revision)
    with _directory(root) as root_fd:
        return sum(_check_route(root_fd, root / name, revision) for name in flows)


if __name__ == '__main__':
    if len(sys.argv) != 4 or not sys.argv[1].strip():
        sys.exit('usage: blueprint_evidence.py ROOT {A-H|ALL} REVISION')
    try:
        count = check(Path(sys.argv[1]), sys.argv[2], sys.argv[3])
    except (OSError, ValueError) as exc:
        sys.exit(f'inventory failed: {exc}')
    print('inventory checked', count)
