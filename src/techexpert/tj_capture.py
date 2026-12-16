"""Repeated fixed-prefix observation for one explicitly selected native TJ file.

This is not an atomic filesystem or multi-file snapshot. In-place/ABA writes
that evade both observations cannot be excluded. No writer is paused and no
appended suffix is chased or retried.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import time
from datetime import datetime, timezone

from .inputs import InputError, SnapshotReadError, MAX_FILE_BYTES, MAX_EVENTS, MAX_RECORD_BYTES
from .input_files import chain
from .native_tj_stream import summarize_frames
from . import reader_scope


def _open(path):
    if os.name == 'nt':
        from .windows_native import open_shared_read
        opened = open_shared_read(path)
        try:
            # Keep the consenting native handle, but disable buffered read-ahead
            # beyond N. The caller owns and closes the detached raw FileIO.
            return opened.detach()
        except BaseException:
            opened.close()
            raise
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
    return os.fdopen(os.open(path, flags), 'rb', buffering=0)


def _identity(info):
    if not stat.S_ISREG(info.st_mode) or not info.st_ino:
        raise InputError('TJ prefix requires a regular file with an observable identity')
    # Windows file IDs can exceed both signed64 and JavaScript's exact range.
    value = dict(device=str(info.st_dev), inode=str(info.st_ino))
    if hasattr(info, 'st_birthtime_ns'):
        value['birthtime_ns'] = str(info.st_birthtime_ns)
    return value


def _checked(stream, expected, boundary):
    info = os.fstat(stream.fileno())
    if _identity(info) != expected:
        raise SnapshotReadError('TJ prefix handle identity changed', 'source_replaced')
    if info.st_size < boundary:
        raise SnapshotReadError('TJ source was truncated during prefix observation', 'source_truncated')
    return info


def _read(stream, boundary, *, keep):
    remaining = boundary
    checksum = hashlib.sha256()
    parts = []
    while remaining:
        requested = min(65536, remaining)
        block = stream.read(requested)
        if not isinstance(block, bytes) or len(block) > requested:
            raise InputError('invalid bounded TJ prefix stream')
        if not block:
            raise SnapshotReadError('TJ prefix became shorter than its fixed boundary', 'source_truncated')
        remaining -= len(block)
        checksum.update(block)
        if keep:
            parts.append(block)
    return b''.join(parts) if keep else None, checksum.hexdigest()


def _framing(data, max_records, max_record_bytes, *, json_lines):
    result = summarize_frames(io.BytesIO(data), size=len(data), max_records=max_records,
                              max_record_bytes=max_record_bytes, json_lines=json_lines)
    tail = result['incomplete_tail']
    if tail is not None:
        tail['sha256'] = hashlib.sha256(memoryview(data)[tail['byte_start']:tail['byte_end']]).hexdigest()
    return result


def read_prefix(path, max_bytes=MAX_FILE_BYTES, *, max_records=MAX_EVENTS, max_record_bytes=MAX_RECORD_BYTES, json_lines=False):
    for value, lower, upper in ((max_bytes, 0, MAX_FILE_BYTES), (max_records, 0, MAX_EVENTS), (max_record_bytes, 1, MAX_RECORD_BYTES)):
        if type(value) is not int or not lower <= value <= upper:
            raise InputError('TJ prefix budget outside supported bounds')
    path = Path(path).absolute()
    if '..' in path.parts:
        raise InputError('parent traversal in TJ prefix path')
    started = datetime.now(timezone.utc).isoformat()
    started_monotonic = str(time.monotonic_ns())
    scope = reader_scope.observe()
    before_chain = chain(path)
    path_identity = _identity(path.lstat())
    with _open(path) as stream:
        first = os.fstat(stream.fileno())
        identity = _identity(first)
        if identity != path_identity:
            raise SnapshotReadError('TJ prefix path changed before opening', 'source_replaced')
        boundary = first.st_size
        if boundary > max_bytes:
            raise SnapshotReadError('TJ prefix exceeds byte limit', 'byte_limit')
        data, checksum = _read(stream, boundary, keep=True)
        sizes = [first.st_size, _checked(stream, identity, boundary).st_size]
        stream.seek(0)
        sizes.append(_checked(stream, identity, boundary).st_size)
        _, repeated = _read(stream, boundary, keep=False)
        sizes.append(_checked(stream, identity, boundary).st_size)
        if checksum != repeated:
            raise SnapshotReadError('TJ prefix bytes changed between observations', 'prefix_changed')
        try:
            final = path.lstat()
            if chain(path) != before_chain or _identity(final) != identity:
                raise InputError('TJ original path no longer names the opened file')
            sizes.append(final.st_size)
        except (OSError, InputError) as exc:
            raise SnapshotReadError('TJ prefix path was replaced or rotated during observation', 'source_replaced') from exc
        if min(sizes) < boundary or any(after < before for before, after in zip(sizes, sizes[1:])):
            raise SnapshotReadError('TJ source was truncated during prefix observation', 'source_truncated')
    if reader_scope.observe() != scope:
        scope = dict(profile=reader_scope.PROFILE, status='unknown', platform=scope['platform'], id=None)
    fingerprint = dict(method='tj-prefix-v1', file_identity=identity, reader_scope=scope, byte_start=0, byte_end=boundary, sha256=checksum)
    acquisition = dict(fingerprint, snapshot_id=hashlib.sha256(json.dumps(fingerprint, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
        started_at=started, finished_at=datetime.now(timezone.utc).isoformat(), observed_sizes=sizes,
        started_monotonic_ns=started_monotonic, finished_monotonic_ns=str(time.monotonic_ns()),
        append_observed=max(sizes)>boundary, excluded_appended_bytes=max(sizes)-boundary,
        atomic_snapshot=False, coherence='two_equal_fixed_prefix_reads_same_observed_file_identity',
        collection_coverage='unknown', writer_protocol='not_verified_against_running_platform',
        limitations=['Appended suffix is outside this snapshot.', 'Repeated byte equality cannot exclude an unobserved in-place rewrite/ABA, later writes, dropped events or a missing node.',
                     'Each file is observed separately; no atomic multi-file snapshot or database/run ownership is established.'],
        framing=_framing(data, max_records, max_record_bytes, json_lines=json_lines))
    return data, acquisition


GROWTH_ANCHOR_BYTES = 4096


def read_appended(path, previous, max_bytes):
    """Observe a bounded addition twice, anchoring a resumed read to its saved position."""
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FILE_BYTES:
        raise InputError('TJ growth budget outside supported bounds')
    path = Path(path).absolute()
    if '..' in path.parts:
        raise InputError('parent traversal in TJ growth path')
    started = datetime.now(timezone.utc).isoformat()
    scope = reader_scope.observe()
    before_chain = chain(path)
    visible = _identity(path.lstat())
    offset, change, anchor = 0, None, b''
    with _open(path) as stream:
        first = os.fstat(stream.fileno())
        identity = _identity(first)
        if identity != visible:
            raise SnapshotReadError('TJ input changed before it was opened', 'source_replaced')
        if previous is not None:
            if previous['file_identity'] != identity:
                change = 'new_file_identity'
            elif first.st_size < previous['offset']:
                change = 'source_truncated'
            else:
                offset = previous['offset']
                stream.seek(offset - previous['anchor_bytes'])
                anchor, digest = _read(stream, previous['anchor_bytes'], keep=True)
                if digest != previous['anchor_sha256']:
                    offset, anchor, change = 0, b'', 'prefix_anchor_changed'
                elif previous['reader_scope'] != scope:
                    change = 'reader_domain_changed'
        boundary = min(first.st_size, offset + max_bytes)
        stream.seek(offset)
        data, digest = _read(stream, boundary - offset, keep=True)
        sizes = [first.st_size, _checked(stream, identity, boundary).st_size]
        if anchor:
            stream.seek(offset - len(anchor))
            _, repeated_anchor = _read(stream, len(anchor), keep=False)
            if repeated_anchor != hashlib.sha256(anchor).hexdigest():
                raise SnapshotReadError('TJ cursor anchor changed during this read', 'prefix_changed')
        stream.seek(offset)
        _, repeated = _read(stream, boundary - offset, keep=False)
        sizes.append(_checked(stream, identity, boundary).st_size)
        if digest != repeated:
            raise SnapshotReadError('TJ growth bytes changed between observations', 'prefix_changed')
        final = path.lstat()
        if chain(path) != before_chain or _identity(final) != identity:
            raise SnapshotReadError('TJ input rotated during the growth read', 'source_replaced')
        sizes.append(final.st_size)
        if min(sizes) < boundary or any(after < before for before, after in zip(sizes, sizes[1:])):
            raise SnapshotReadError('TJ input was truncated during observation', 'source_truncated')
    if reader_scope.observe() != scope:
        raise SnapshotReadError('TJ reader scope changed during observation', 'reader_scope_changed')
    anchor = (anchor + data)[-GROWTH_ANCHOR_BYTES:]
    position = dict(file_identity=identity, reader_scope=scope, offset=boundary,
                    anchor_bytes=len(anchor), anchor_sha256=hashlib.sha256(anchor).hexdigest())
    return data, dict(position=position, change=change, byte_start=offset, byte_end=boundary, sha256=digest,
                      observed_sizes=sizes, started_at=started, finished_at=datetime.now(timezone.utc).isoformat(),
                      unread_observed_bytes=max(sizes)-boundary, coherence='two_equal_bounded_range_reads',
                      collection_coverage='unknown')
