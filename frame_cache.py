"""Disk-quota composite frame cache for a renderer checkpoint node.

The cache is content addressed: every unique ``(sha256 digest, length)``
body occupies exactly one blob file underneath the frame directory and any
number of frame keys may point at it.  Capacity is reserved *before* an
``Expect: 100-continue`` upload is allowed to send its bytes, so the sum of
all ordinary files in the frame directory (plus reservations for bytes that
have been permitted but not yet received) can never exceed the configured
budget.

Registrations share the node's main SQLite database (which lives outside
the frame directory).  A frame is only visible after its blob has been
fsynced and renamed into place and the registration has committed, so a
forcibly killed node reopens with every acknowledged frame readable and
every interrupted upload purged.

All state changes are guarded by a single condition; network IO (streaming
request and response bodies) never holds it, so an upload or download paused
by a slow peer cannot stall other cache operations or checkpoint traffic.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from threading import Condition
from urllib.parse import urlsplit
from uuid import uuid4

from checkpoint import JOB, MAX_BODY, MAX_FRAME

MAX_FRAME_KEYS = 4096
MIN_BUDGET = 1
MAX_BUDGET = 16 << 20          # 16 MiB
MAX_FRAME_BYTES = MAX_BODY     # 1 MiB
_DIGEST_RE = re.compile(r'[0-9a-f]{64}')
_FRAME_RE = re.compile(r'0|[1-9][0-9]*')
_CHUNK = 64 << 10


class FrameError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


class PendingUpload:
    __slots__ = ('key', 'digest', 'size', 'token', 'idempotent')

    def __init__(self, key, digest, size, token, idempotent):
        self.key = key
        self.digest = digest
        self.size = size
        # staging token when bytes must be spooled to disk, None for a
        # digest that is already stored (body is only checksummed).
        self.token = token
        # True when the frame key was already registered with this digest.
        self.idempotent = idempotent


def parse_frame_path(path):
    parts = urlsplit(path)
    match = re.fullmatch(r'/frames/([^/]+)/([^/]+)', parts.path)
    if not match or not JOB.fullmatch(match.group(1)) \
            or not _FRAME_RE.fullmatch(match.group(2)):
        raise FrameError(400, 'invalid frame path')
    job, frame_text = match.groups()
    frame = int(frame_text)
    if frame > MAX_FRAME:
        raise FrameError(400, 'invalid frame number')
    return job, frame


class FrameCache:
    def __init__(self, frame_dir, budget, checkpoint_lookup, db_path):
        if not MIN_BUDGET <= budget <= MAX_BUDGET:
            raise FrameError(400, 'frame budget out of range')
        # The frame directory holds only blob payloads and in-flight staging
        # bytes, so the sum of the ordinary files inside it is exactly the
        # charged capacity.  Registration metadata shares the node's main
        # SQLite database, which lives outside this directory.
        self.dir = Path(frame_dir)
        self.budget = budget
        # Callable mapping a job id to its current checkpoint frame or None.
        self.checkpoint_lookup = checkpoint_lookup
        self.db_path = str(db_path)
        self.blob_dir = self.dir / 'blobs'
        self.stage_dir = self.dir / 'staging'
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self.stage_dir.mkdir(parents=True, exist_ok=True)
        self._cond = Condition()
        self._blobs = {}                       # digest -> size
        self._frames = {}                      # (job, frame) -> digest
        self._uploads = {}                     # key -> PendingUpload
        self._readers = {}                     # digest -> open downloads
        self._approved = {}                    # digest -> pinning uploads
        self._staging = {}                     # token -> (digest, size, path)
        # Optional callable invoked from a streaming response after each
        # write, mainly so tests can hold a download deterministically.
        self.stream_gate = None
        self._init_db()
        self._recover()

    # ------------------------------------------------------------------ store

    def _connect(self):
        return sqlite3.connect(self.db_path, timeout=5)

    def _init_db(self):
        with closing(self._connect()) as conn, conn:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('CREATE TABLE IF NOT EXISTS blobs ('
                         'digest TEXT PRIMARY KEY, size INTEGER NOT NULL)')
            conn.execute('CREATE TABLE IF NOT EXISTS frames ('
                         'job TEXT NOT NULL, frame INTEGER NOT NULL, '
                         'digest TEXT NOT NULL, PRIMARY KEY (job, frame))')

    def _recover(self):
        """Purge interrupted uploads and reconcile the blob directory."""
        for entry in self.stage_dir.iterdir():
            if entry.is_file():
                entry.unlink()
        with closing(self._connect()) as conn, conn:
            blobs = dict(conn.execute('SELECT digest, size FROM blobs'))
            registered = {(job, frame): digest
                          for job, frame, digest in
                          conn.execute('SELECT job, frame, digest FROM frames')}
        on_disk = {entry.name: entry for entry in self.blob_dir.iterdir()
                   if entry.is_file()}
        for digest, entry in on_disk.items():
            # Renamed but never committed (or otherwise unknown): reclaim it.
            if digest not in blobs:
                entry.unlink()
        missing = [digest for digest in blobs if digest not in on_disk]
        if missing:
            with closing(self._connect()) as conn, conn:
                conn.executemany('DELETE FROM frames WHERE digest=?',
                                 ((digest,) for digest in missing))
                conn.executemany('DELETE FROM blobs WHERE digest=?',
                                 ((digest,) for digest in missing))
            blobs = {digest: size for digest, size in blobs.items()
                     if digest in on_disk}
            registered = {key: digest for key, digest in registered.items()
                          if digest in blobs}
        self._blobs = blobs
        self._frames = registered
        for directory in (self.blob_dir, self.stage_dir):
            descriptor = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)

    def _used_locked(self):
        return sum(self._blobs.values()) + \
            sum(item[1] for item in self._staging.values())

    def _drop_approval_locked(self, digest):
        remaining = self._approved.get(digest, 0) - 1
        if remaining <= 0:
            self._approved.pop(digest, None)
        else:
            self._approved[digest] = remaining

    def _gc_locked(self, digest):
        """Drop a blob once nothing references it anymore."""
        if digest not in self._blobs:
            return
        if self._readers.get(digest, 0) or self._approved.get(digest, 0):
            return
        if digest in self._frames.values():
            return
        try:
            (self.blob_dir / digest).unlink()
        except FileNotFoundError:
            pass
        del self._blobs[digest]
        with closing(self._connect()) as conn, conn:
            conn.execute('DELETE FROM blobs WHERE digest=?', (digest,))

    # ------------------------------------------------------------- admission

    def _check_checkpoint(self, job, frame):
        current = self.checkpoint_lookup(job)
        if current is None or frame > current:
            raise FrameError(404, 'frame_unavailable')

    def begin_put(self, job, frame, digest, length):
        self._check_checkpoint(job, frame)
        key = (job, frame)
        with self._cond:
            if key in self._uploads:
                raise FrameError(409, 'frame_busy')
            current = self._frames.get(key)
            if current is not None:
                if current != digest:
                    raise FrameError(409, 'frame_conflict')
                # Same key, same content: success without extra capacity.
                self._approved[digest] = self._approved.get(digest, 0) + 1
                pending = PendingUpload(key, digest, length, None, True)
                self._uploads[key] = pending
                return pending
            # Distinct frame keys: a registered key with an idempotent
            # re-upload in flight is present in both maps but counts once.
            distinct_keys = len(self._frames.keys() | self._uploads.keys())
            if distinct_keys >= MAX_FRAME_KEYS:
                raise FrameError(507, 'frame_capacity')
            token = None
            if digest not in self._blobs:
                # Reserve the full body length before a single byte arrives.
                if self._used_locked() + length > self.budget:
                    raise FrameError(507, 'frame_capacity')
                token = uuid4().hex
                stage_path = self.stage_dir / token
                descriptor = os.open(stage_path,
                                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(descriptor)
                self._staging[token] = (digest, length, stage_path)
            self._approved[digest] = self._approved.get(digest, 0) + 1
            pending = PendingUpload(key, digest, length, token, False)
            self._uploads[key] = pending
            return pending

    def abort_put(self, pending, stage_file=None):
        if stage_file is not None and not stage_file.closed:
            stage_file.close()
        with self._cond:
            self._uploads.pop(pending.key, None)
            self._drop_approval_locked(pending.digest)
            if pending.token is not None:
                _, _, stage_path = self._staging.pop(pending.token)
                try:
                    stage_path.unlink()
                except FileNotFoundError:
                    pass
                self._cond.notify_all()

    def commit_put(self, pending, stage_file):
        if stage_file is not None:
            stage_file.flush()
            os.fsync(stage_file.fileno())
            stage_file.close()
        job, frame = pending.key
        with self._cond:
            if self._uploads.get(pending.key) is not pending:
                raise FrameError(500, 'upload state lost')
            new_blob = False
            if pending.token is not None:
                _, size, stage_path = self._staging.pop(pending.token)
                if pending.digest in self._blobs:
                    # A concurrent upload of the same content won the race.
                    stage_path.unlink()
                else:
                    blob_path = self.blob_dir / pending.digest
                    os.replace(stage_path, blob_path)
                    descriptor = os.open(self.blob_dir, os.O_RDONLY)
                    try:
                        os.fsync(descriptor)
                    finally:
                        os.close(descriptor)
                    self._blobs[pending.digest] = size
                    new_blob = True
            self._uploads.pop(pending.key, None)
            self._drop_approval_locked(pending.digest)
            with closing(self._connect()) as conn, conn:
                if new_blob:
                    conn.execute('INSERT INTO blobs VALUES (?, ?)',
                                 (pending.digest, pending.size))
                if not pending.idempotent:
                    conn.execute('INSERT INTO frames VALUES (?, ?, ?)',
                                 (job, frame, pending.digest))
                    self._frames[pending.key] = pending.digest
            self._cond.notify_all()

    # ------------------------------------------------------------- HTTP glue

    def _send_json(self, handler, status, error):
        data = json.dumps({'error': error}, separators=(',', ':')).encode()
        handler.send_response(status)
        handler.send_header('Content-Type', 'application/json')
        handler.send_header('Content-Length', str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    def _send_continue(self, handler):
        handler.wfile.write(b'HTTP/1.1 100 Continue\r\n\r\n')
        handler.wfile.flush()

    def serve_put(self, handler):
        pending = None
        stage_file = None
        try:
            job, frame = parse_frame_path(handler.path)
            if handler.headers.get('Transfer-Encoding'):
                raise FrameError(400, 'transfer encoding unavailable')
            length_text = handler.headers.get('Content-Length')
            if length_text is None or not length_text.isascii() \
                    or not length_text.isdigit() or len(length_text) > 10:
                raise FrameError(400, 'invalid body length')
            length = int(length_text)
            if not 1 <= length <= MAX_FRAME_BYTES:
                raise FrameError(400, 'invalid body length')
            digest = handler.headers.get('X-Frame-SHA256')
            if digest is None or not _DIGEST_RE.fullmatch(digest):
                raise FrameError(400, 'invalid frame digest')
            pending = self.begin_put(job, frame, digest, length)
            if handler.headers.get('Expect', '').lower().strip() == '100-continue':
                self._send_continue(handler)
            hasher = hashlib.sha256()
            if pending.token is not None:
                stage_file = open(self.stage_dir / pending.token, 'r+b')
            remaining = length
            while remaining:
                chunk = handler.rfile.read(min(_CHUNK, remaining))
                if not chunk:
                    raise FrameError(400, 'truncated body')
                hasher.update(chunk)
                if stage_file is not None:
                    stage_file.write(chunk)
                remaining -= len(chunk)
            if hasher.hexdigest() != digest:
                self.abort_put(pending, stage_file)
                stage_file = None
                pending = None
                raise FrameError(422, 'frame_digest_mismatch')
            self.commit_put(pending, stage_file)
            stage_file = None
            pending = None
            data = json.dumps({'sha256': digest},
                              separators=(',', ':')).encode()
            handler.send_response(200)
            handler.send_header('Content-Type', 'application/json')
            handler.send_header('Content-Length', str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)
        except FrameError as exc:
            if pending is not None:
                self.abort_put(pending, stage_file)
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except (OSError, sqlite3.Error):
            if pending is not None:
                self.abort_put(pending, stage_file)
            handler.close_connection = True

    def serve_get(self, handler):
        download = None
        try:
            job, frame = parse_frame_path(handler.path)
            self._check_checkpoint(job, frame)
            with self._cond:
                digest = self._frames.get((job, frame))
                if digest is None:
                    raise FrameError(404, 'frame_unavailable')
                blob_path = self.blob_dir / digest
                download = open(blob_path, 'rb')
                self._readers[digest] = self._readers.get(digest, 0) + 1
                size = self._blobs[digest]
            try:
                handler.send_response(200)
                handler.send_header('Content-Type', 'application/octet-stream')
                handler.send_header('Content-Length', str(size))
                handler.send_header('X-Frame-SHA256', digest)
                handler.end_headers()
                sent = 0
                while True:
                    chunk = download.read(_CHUNK)
                    if not chunk:
                        break
                    handler.wfile.write(chunk)
                    sent += len(chunk)
                    if self.stream_gate is not None:
                        self.stream_gate(digest, sent, size)
                handler.wfile.flush()
            finally:
                download.close()
                with self._cond:
                    remaining = self._readers[digest] - 1
                    if remaining:
                        self._readers[digest] = remaining
                    else:
                        self._readers.pop(digest, None)
                        # A delete may have raced this download and left the
                        # blob pinned; re-run GC now that no reader remains.
                        self._gc_locked(digest)
                    self._cond.notify_all()
        except FrameError as exc:
            if download is not None and not download.closed:
                download.close()
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except OSError:
            if download is not None and not download.closed:
                download.close()
            handler.close_connection = True

    def serve_delete(self, handler):
        try:
            job, frame = parse_frame_path(handler.path)
            key = (job, frame)
            with self._cond:
                if key in self._uploads:
                    raise FrameError(409, 'frame_busy')
                digest = self._frames.get(key)
                if digest is None:
                    raise FrameError(404, 'frame_unavailable')
                del self._frames[key]
                with closing(self._connect()) as conn, conn:
                    conn.execute('DELETE FROM frames WHERE job=? AND frame=?',
                                 (job, frame))
                self._gc_locked(digest)
            handler.send_response(204)
            handler.send_header('Content-Length', '0')
            handler.end_headers()
        except FrameError as exc:
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except (OSError, sqlite3.Error):
            handler.close_connection = True
