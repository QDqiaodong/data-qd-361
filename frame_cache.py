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
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
from threading import Condition
from urllib.parse import urlsplit
from uuid import uuid4

from checkpoint import JOB, MAX_BODY, MAX_FRAME, MAX_ROWS, MAX_EPOCH
import shot_bundle
from shot_bundle import BundleError, BundleReader, encode_header, encode_record_header, \
    HEADER_SIZE, RECORD_HEADER_SIZE, MAX_BUNDLE_BYTES, MAX_RECORDS

MAX_FRAME_KEYS = 4096
MIN_BUDGET = 1
MAX_BUDGET = 16 << 20          # 16 MiB
MAX_FRAME_BYTES = MAX_BODY     # 1 MiB
# A PATCH replaces one in-frame interval; the decoded segment is between
# 1 byte and 64 KiB.  Its JSON envelope (standard Base64 plus the five
# fields) stays well below this bounded request size.
MAX_PATCH_SEGMENT = 64 << 10
MAX_PATCH_JSON_BYTES = 256 << 10
_DIGEST_RE = re.compile(r'[0-9a-f]{64}')
_FRAME_RE = re.compile(r'0|[1-9][0-9]*')
_BUNDLE_RE = re.compile(r'/shot-bundles/([^/]+)')
_CHUNK = 64 << 10


class FrameError(Exception):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


class PendingUpload:
    __slots__ = ('key', 'digest', 'size', 'token', 'idempotent',
                 'stage_path', 'repair')

    def __init__(self, key, digest, size, token, idempotent,
                 stage_path=None, repair=False):
        self.key = key
        self.digest = digest
        self.size = size
        # staging token when bytes must be spooled to disk, None for a
        # digest that is already stored (body is only checksummed).
        self.token = token
        # True when the frame key was already registered with this digest.
        self.idempotent = idempotent
        # Absolute path of this upload's spool file (on whichever medium the
        # reservation was made), so a volume cutover after 100 Continue does
        # not make the handler look in the new active staging directory.
        self.stage_path = stage_path
        # True when this upload is the single in-flight repair of a damaged
        # blob: its spool replaces the damaged payload instead of adding new
        # content, so the damaged blob's charge moves onto the spool.
        self.repair = repair


class PendingPatch:
    """One in-flight ``PATCH /frames/<job>/<frame>`` local revision.

    The worker uploads only the decoded replacement segment (at most 64
    KiB).  The request handler rebuilds the complete target frame's digest
    by streaming the base bytes with the segment substituted (without ever
    storing the full frame while the revision is a delta), verifies the
    declared whole-frame digest and commits the segment as a small
    content-addressed blob plus a ``frame_patches`` record.  The target key
    occupies ``_uploads`` for the whole operation so concurrent
    PUT/DELETE/PATCH on the same key follow the ordinary ``frame_busy``
    rule.  A delta patch is later transparently promoted to an
    independent full blob when its base medium is reclaimed.
    """

    __slots__ = ('key', 'base_key', 'base_digest', 'base_size', 'offset',
                 'segment', 'seg_digest', 'seg_size', 'new_digest',
                 'token', 'stage_path')

    def __init__(self, key, base_key, base_digest, base_size, offset,
                 segment, seg_digest, new_digest, token, stage_path):
        self.key = key
        self.base_key = base_key
        self.base_digest = base_digest
        self.base_size = base_size
        self.offset = offset
        self.segment = segment
        self.seg_digest = seg_digest
        self.seg_size = len(segment)
        self.new_digest = new_digest
        self.token = token
        self.stage_path = stage_path


def parse_patch_body(body):
    """Validate the PATCH JSON document and return its typed fields.

    Returns ``(base_frame, base_sha256, offset, segment, new_sha256)``.
    Every malformed document is a 400 ``invalid_patch``; semantic range
    checks that depend on the resolved base size happen in the cache.
    """
    if type(body) is not dict or set(body) != {
            'base_frame', 'base_sha256', 'offset', 'data', 'sha256'}:
        raise FrameError(400, 'invalid_patch')
    base_frame = body['base_frame']
    if type(base_frame) is not int or not 0 <= base_frame <= MAX_FRAME:
        raise FrameError(400, 'invalid_patch')
    base_sha = body['base_sha256']
    if type(base_sha) is not str or not _DIGEST_RE.fullmatch(base_sha):
        raise FrameError(400, 'invalid_patch')
    offset = body['offset']
    if type(offset) is not int or offset < 0:
        raise FrameError(400, 'invalid_patch')
    encoded = body['data']
    if type(encoded) is not str or not encoded:
        raise FrameError(400, 'invalid_patch')
    try:
        segment = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise FrameError(400, 'invalid_patch') from exc
    # Re-encode canonically so url-safe alphabets, whitespace and missing
    # padding are rejected: the contract is standard Base64.
    if base64.b64encode(segment).decode('ascii') != encoded:
        raise FrameError(400, 'invalid_patch')
    if not 1 <= len(segment) <= MAX_PATCH_SEGMENT:
        raise FrameError(400, 'invalid_patch')
    new_sha = body['sha256']
    if type(new_sha) is not str or not _DIGEST_RE.fullmatch(new_sha):
        raise FrameError(400, 'invalid_patch')
    return base_frame, base_sha, offset, segment, new_sha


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


def parse_bundle_path(path):
    parts = urlsplit(path)
    match = _BUNDLE_RE.fullmatch(parts.path)
    if not match or not JOB.fullmatch(match.group(1)):
        raise FrameError(400, 'invalid bundle path')
    return match.group(1)


class FrameCache:
    def __init__(self, frame_dir, budget, checkpoint_lookup, db_path,
                 next_dir=None):
        if not MIN_BUDGET <= budget <= MAX_BUDGET:
            raise FrameError(400, 'frame budget out of range')
        # The frame directory holds only blob payloads and in-flight staging
        # bytes, so the sum of the ordinary files inside it is exactly the
        # charged capacity.  Registration metadata shares the node's main
        # SQLite database, which lives outside this directory.
        #
        # ``dir`` is the original/current medium (``--frame-dir``).  When
        # ``next_dir`` is configured the node can move every confirmed blob
        # onto that initially-empty replacement medium; the SQLite database
        # stays at ``db_path`` and records which medium is active, so a
        # forced restart resumes the same volume decision.
        self.dir = Path(frame_dir)
        self.next_dir = Path(next_dir) if next_dir is not None else None
        self.budget = budget
        # Callable mapping a job id to its current checkpoint frame or None.
        self.checkpoint_lookup = checkpoint_lookup
        self.db_path = str(db_path)
        self.current_blob_dir = self.dir / 'blobs'
        self.current_stage_dir = self.dir / 'staging'
        self.current_blob_dir.mkdir(parents=True, exist_ok=True)
        self.current_stage_dir.mkdir(parents=True, exist_ok=True)
        if self.next_dir is not None:
            # The replacement medium may be absent/unwritable at startup; the
            # node keeps serving the original medium and reports the failure
            # (503 volume_unavailable) when a migration is attempted.
            try:
                (self.next_dir / 'blobs').mkdir(parents=True, exist_ok=True)
                (self.next_dir / 'staging').mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
        self._cond = Condition()
        self._blobs = {}                       # digest -> size
        self._frames = {}                      # (job, frame) -> digest
        self._uploads = {}                     # key -> PendingUpload
        self._readers = {}                     # digest -> open downloads
        self._approved = {}                    # digest -> pinning uploads
        self._staging = {}                     # token -> (digest, size, path)
        # Digests whose registered payload is damaged (missing, wrong length
        # or content that no longer matches the recorded digest).  The rows,
        # frame keys, recorded size and quota charge are all retained until a
        # repair restores the bytes or the last registration is deleted.
        self._damaged = set()
        # Single-flight repairs keyed by damaged digest.  An ordinary PUT
        # repair and a bundle import that restores the same damaged content
        # both claim the digest here; any competing repair, a bundle import
        # touching it or a delete of one of its registrations gets frame_busy.
        self._repairs = set()
        # One bundle import at a time; None when no PUT /shot-bundles is
        # active.  Bundle GETs are not serialized with anything.
        self._bundle_busy = False
        # Blobs pinned while a received bundle is spooled/published, so the
        # GC cannot reclaim content the import still needs.
        self._bundle_pins = {}                 # digest -> import reference count
        # Bundle staging spool files: token -> (digest, size, path).
        self._bundle_staging = {}
        # Confirmed PATCH revisions.  ``_patch_keys`` is the set of target
        # keys created by a revision (they may never serve as a PATCH base);
        # ``_patches`` maps each such key to its reconstruction record
        # (base digest/key, interval, segment blob digest, new whole digest
        # and total length).  Both are rebuilt from frame_patches on reopen so
        # the restriction and delta reads survive a forced restart.  A
        # revision whose ``new_digest`` already has a blob row has been
        # promoted to an independent full frame and reads through the normal
        # blob path.
        self._patch_keys = set()
        self._patches = {}
        # Optional callable invoked from a streaming response after each
        # write, mainly so tests can hold a download deterministically.
        self.stream_gate = None
        # Online volume cutover state.  ``_volume_active`` is the medium that
        # serves new reads and writes: 'current' (the original --frame-dir)
        # or 'next' (--frame-next-dir after a committed migration).
        self._volume_active = 'current'
        self._volume_migrating = False
        # Optional test hook invoked inside a migration copy round; a gate
        # can block the migrating POST deterministically.
        self.volume_gate = None
        self._init_db()
        self._load_volume_state()
        self._recover()

    @property
    def blob_dir(self):
        """Blob directory of the currently active medium."""
        if self._volume_active == 'next' and self.next_dir is not None:
            return self.next_dir / 'blobs'
        return self.current_blob_dir

    @property
    def stage_dir(self):
        """Staging directory of the currently active medium."""
        if self._volume_active == 'next' and self.next_dir is not None:
            return self.next_dir / 'staging'
        return self.current_stage_dir

    @property
    def next_blob_dir(self):
        return (self.next_dir or self.dir) / 'blobs'

    @property
    def next_stage_dir(self):
        return (self.next_dir or self.dir) / 'staging'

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
            # Payloads whose on-disk bytes no longer match their registration
            # (missing file, wrong length or wrong digest).  The blob and
            # frame rows are kept so the registrations, recorded size and
            # quota charge survive a restart while the content is repaired.
            conn.execute('CREATE TABLE IF NOT EXISTS frame_damage ('
                         'digest TEXT PRIMARY KEY)')
            # Confirmed PATCH revisions.  A row marks the target key as
            # patch-origin, so a revision can never itself be used as a
            # base; the target still owns a normal independent blob.  The
            # base binding is recorded for diagnostics and publish-time
            # revalidation.
            conn.execute('CREATE TABLE IF NOT EXISTS frame_patches ('
                         'job TEXT NOT NULL, frame INTEGER NOT NULL, '
                         'base_job TEXT NOT NULL, base_frame INTEGER NOT NULL, '
                         'base_sha256 TEXT NOT NULL, offset INTEGER NOT NULL, '
                         'segment_digest TEXT NOT NULL, length INTEGER NOT NULL, '
                         'new_sha256 TEXT NOT NULL, total_size INTEGER NOT NULL, '
                         'PRIMARY KEY (job, frame))')
            # Single-row table recording which medium is authoritative.  It
            # lives in the node database that is never moved, so a restart
            # carrying only the replacement medium still reports ``next``.
            conn.execute('CREATE TABLE IF NOT EXISTS frame_volume ('
                         'id INTEGER PRIMARY KEY CHECK (id = 1), '
                         "active TEXT NOT NULL CHECK (active IN "
                         "('current', 'next')))")

    def _load_volume_state(self):
        with closing(self._connect()) as conn:
            row = conn.execute(
                'SELECT active FROM frame_volume WHERE id=1').fetchone()
        if row is not None and row[0] == 'next':
            self._volume_active = 'next'
        else:
            self._volume_active = 'current'

    @staticmethod
    def _fsync_dir(directory):
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _purge_staging(self, directory):
        if not directory.exists():
            return
        for entry in directory.iterdir():
            if entry.is_file() or entry.is_symlink():
                try:
                    entry.unlink()
                except FileNotFoundError:
                    pass

    def _recover(self):
        """Purge interrupted uploads and reconcile the active blob directory.

        Every registered blob is verified against its recorded size and
        digest.  A missing file, a length mismatch or different content means
        the node stopped after an equal-length (or other) corruption: the
        blob and frame rows, the recorded size and the quota charge are all
        retained and the digest is marked damaged, so reads answer
        ``frame_damaged`` instead of silently delivering wrong bytes and a
        repair can restore every registration sharing that content.  Unknown
        files (renamed but never committed) are still reclaimed.
        """
        # Every spool directory may hold bytes from transfers interrupted by
        # the kill: pre-cutover uploads spooled on the original medium and
        # post-cutover ones on the active medium.  Reopening purges all of
        # them so their capacity is reusable under the original semantics.
        self._purge_staging(self.current_stage_dir)
        if self.next_dir is not None:
            self._purge_staging(self.next_stage_dir)
        with closing(self._connect()) as conn, conn:
            blobs = dict(conn.execute('SELECT digest, size FROM blobs'))
            registered = {(job, frame): digest
                          for job, frame, digest in
                          conn.execute('SELECT job, frame, digest FROM frames')}
            patch_rows = conn.execute(
                'SELECT job, frame, base_job, base_frame, base_sha256, '
                'offset, segment_digest, length, new_sha256, total_size '
                'FROM frame_patches').fetchall()
            patch_records = {}
            for (pjob, pframe, bjob, bframe, bdigest, poffset,
                 seg_digest, seg_len, new_digest, total_size) in patch_rows:
                key = (pjob, pframe)
                patch_records[key] = {
                    'base_key': (bjob, bframe),
                    'base_digest': bdigest,
                    'offset': poffset,
                    'seg_digest': seg_digest,
                    'seg_size': seg_len,
                    'new_digest': new_digest,
                    'total_size': total_size,
                }
        active_blob_dir = self.blob_dir
        try:
            on_disk = {entry.name: entry
                       for entry in active_blob_dir.iterdir()
                       if entry.is_file()}
        except FileNotFoundError:
            active_blob_dir.mkdir(parents=True, exist_ok=True)
            on_disk = {}
        for digest, entry in on_disk.items():
            # Renamed but never committed (or otherwise unknown): reclaim it.
            if digest not in blobs:
                entry.unlink()
        damaged = set()
        for digest, size in blobs.items():
            if not self._blob_matches_locked(active_blob_dir / digest,
                                             digest, size):
                damaged.add(digest)
        with closing(self._connect()) as conn, conn:
            # The damage table is rebuilt from what the medium actually
            # contains: a successful repair committed before the kill healed
            # the digest, while a new corruption is recorded durably.
            conn.execute('DELETE FROM frame_damage')
            conn.executemany('INSERT INTO frame_damage VALUES (?)',
                             ((digest,) for digest in damaged))
        self._blobs = blobs
        self._frames = registered
        self._damaged = damaged
        self._patches = patch_records
        self._patch_keys = set(patch_records)
        for directory in (self.blob_dir, self.stage_dir):
            try:
                self._fsync_dir(directory)
            except OSError:
                pass

    def patch_enabled(self):
        """True when this single-medium node serves ``PATCH /frames/...``.

        The local-revision contract is scoped to a cache node without an
        online replacement medium: a node started with ``--frame-next-dir``
        (and every gateway / non-cache node) keeps its original contract and
        answers the new method through the ordinary JSON router (404 for a
        ``/frames`` path there).
        """
        with self._cond:
            return self.next_dir is None

    @staticmethod
    def _blob_matches_locked(path, digest, size):
        """True when the blob file exists, has the recorded length and digest."""
        try:
            if path.stat().st_size != size:
                return False
            hasher = hashlib.sha256()
            with open(path, 'rb') as handle:
                while True:
                    chunk = handle.read(_CHUNK)
                    if not chunk:
                        break
                    hasher.update(chunk)
            return hasher.hexdigest() == digest
        except OSError:
            return False

    def _used_locked(self):
        # A repair moves the damaged blob's charge onto its spool for the
        # duration of the repair, so the damaged blob itself is not counted
        # while the repair spool is: the total charge stays exactly the
        # recorded one and repairing a cache-filling damaged body needs no
        # second quota for the same content.
        return sum(size for digest, size in self._blobs.items()
                   if digest not in self._repairs) + \
            sum(item[1] for item in self._staging.values()) + \
            sum(item[1] for item in self._bundle_staging.values())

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
        if self._bundle_pins.get(digest, 0):
            return
        if digest in self._repairs:
            # The in-flight repair still owns the charge and the spool.
            return
        if digest in self._frames.values():
            return
        # A segment blob of a still-delta PATCH revision is referenced by the
        # patch record even though no frame row names it.
        if any(rec['seg_digest'] == digest
               and rec['new_digest'] not in self._blobs
               for rec in self._patches.values()):
            return
        # This blob may be the base of delta PATCH revisions whose target
        # frames are still reconstructed from it.  Promote those revisions to
        # independent full blobs before reclaiming the base; if promotion
        # cannot fit the budget, keep the base so the revisions stay valid.
        if any(rec['base_digest'] == digest
               and rec['new_digest'] not in self._blobs
               for rec in self._patches.values()):
            if not self._promote_patches_for_base_locked(digest):
                return
        try:
            (self.blob_dir / digest).unlink()
        except FileNotFoundError:
            pass
        del self._blobs[digest]
        self._damaged.discard(digest)
        with closing(self._connect()) as conn, conn:
            conn.execute('DELETE FROM blobs WHERE digest=?', (digest,))
            conn.execute('DELETE FROM frame_damage WHERE digest=?',
                         (digest,))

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
                    # A different body may never overwrite an existing
                    # registration, including a damaged one: the original
                    # digest is the only accepted repair address.
                    raise FrameError(409, 'frame_conflict')
                if digest in self._damaged:
                    # Repairing the damaged content this key points at.  The
                    # declared length must match the recorded body; everything
                    # else (including the 100 Continue) follows the normal
                    # upload rules.
                    recorded = self._blobs[digest]
                    if length != recorded:
                        raise FrameError(400, 'invalid body length')
                    if digest in self._repairs:
                        raise FrameError(409, 'frame_busy')
                    return self._begin_repair_locked(key, digest, length)
                # Same key, same content: success without extra capacity.
                self._approved[digest] = self._approved.get(digest, 0) + 1
                pending = PendingUpload(key, digest, length, None, True)
                self._uploads[key] = pending
                return pending
            # An unregistered key may never point at damaged content: the
            # body cannot be verified from a healthy blob and the damaged
            # registrations must be repaired through their own keys first.
            # This stays 503 even while a repair of that content runs: the
            # frame_busy contract only covers competing repairs, repairing
            # bundles and deletes of the damaged registrations.
            if digest in self._damaged:
                raise FrameError(503, 'frame_damaged')
            # Distinct frame keys: a registered key with an idempotent
            # re-upload in flight is present in both maps but counts once.
            distinct_keys = len(self._frames.keys() | self._uploads.keys())
            if distinct_keys >= MAX_FRAME_KEYS:
                raise FrameError(507, 'frame_capacity')
            token = None
            stage_path = None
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
            pending = PendingUpload(key, digest, length, token, False,
                                    stage_path)
            self._uploads[key] = pending
            return pending

    def _begin_repair_locked(self, key, digest, length):
        """Reserve the single in-flight repair slot for a damaged digest.

        The repair spool takes over the damaged blob's recorded charge (see
        :meth:`_used_locked`), so repairing content that fills the whole
        cache needs no additional quota.  No approval pin is created: the
        repair claim itself keeps the damaged blob from being reclaimed and
        serializes competing repairs and deletes.
        """
        token = uuid4().hex
        stage_path = self.stage_dir / token
        descriptor = os.open(stage_path,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(descriptor)
        self._staging[token] = (digest, length, stage_path)
        self._repairs.add(digest)
        pending = PendingUpload(key, digest, length, token, False,
                                stage_path, repair=True)
        self._uploads[key] = pending
        self._cond.notify_all()
        return pending

    def abort_put(self, pending, stage_file=None):
        if stage_file is not None and not stage_file.closed:
            stage_file.close()
        with self._cond:
            self._uploads.pop(pending.key, None)
            if pending.repair:
                # A failed or interrupted repair changes nothing: the damaged
                # registrations stay damaged and their recorded charge moves
                # back from the spool onto the retained blob entry.
                self._repairs.discard(pending.digest)
            else:
                self._drop_approval_locked(pending.digest)
            if pending.token is not None:
                entry = self._staging.pop(pending.token, None)
                if entry is not None:
                    _digest, _size, stage_path = entry
                else:
                    # A failed commit already removed the map entry: the
                    # spool path on the pending upload still names the orphan.
                    stage_path = pending.stage_path
                self._best_effort_unlink(stage_path)
                self._cond.notify_all()

    def commit_put(self, pending, stage_file):
        if stage_file is not None:
            stage_file.flush()
            os.fsync(stage_file.fileno())
        job, frame = pending.key
        try:
            with self._cond:
                if self._uploads.get(pending.key) is not pending:
                    raise FrameError(500, 'upload state lost')
                if pending.repair:
                    self._commit_repair_locked(pending, stage_file)
                    self._cond.notify_all()
                    return
                new_blob = False
                if pending.token is not None:
                    _digest, size, stage_path = \
                        self._staging.pop(pending.token)
                    # Medium-aware publication: a cutover may have switched
                    # the active directory after this upload's 100 Continue.
                    new_blob = self._publish_stage_file(
                        pending.digest, size, stage_path, stage_file)
                    if new_blob:
                        self._blobs[pending.digest] = size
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
        finally:
            if stage_file is not None and not stage_file.closed:
                stage_file.close()

    def _commit_repair_locked(self, pending, stage_file):
        """Atomically replace one damaged blob and heal every registration.

        All frame keys sharing the digest keep their rows: clearing the
        damage marker makes each of them readable again, and the repair spool
        becomes the content-addressed blob while keeping the same recorded
        size and quota charge.
        """
        digest = pending.digest
        _d, size, stage_path = self._staging.pop(pending.token)
        self._replace_blob_locked(digest, size, stage_path, stage_file)
        with closing(self._connect()) as conn, conn:
            conn.execute('DELETE FROM frame_damage WHERE digest=?',
                         (digest,))
        self._damaged.discard(digest)
        self._repairs.discard(digest)
        self._uploads.pop(pending.key, None)

    def _replace_blob_locked(self, digest, size, stage_path, handle=None):
        """Overwrite the active medium's blob for ``digest`` from a repair.

        Unlike :meth:`_publish_stage_file`, the digest already owns a
        (damaged) blob row, so this always replaces the payload instead of
        treating the stored content as a concurrent winner.  When the spool
        lives on another medium (or the original one is detached) the bytes
        are copied through the still-open handle via a temp file and an
        atomic rename on the active medium.
        """
        target = self.blob_dir / digest
        if handle is not None and not handle.closed:
            try:
                handle.flush()
                os.fsync(handle.fileno())
            except OSError:
                pass
        try:
            os.replace(stage_path, target)
            self._fsync_dir(self.blob_dir)
            return
        except OSError:
            pass
        temporary = self.stage_dir / ('.rep-' + uuid4().hex)
        close_source = False
        try:
            if handle is not None and not handle.closed:
                handle.flush()
                handle.seek(0)
                source = handle
            else:
                source = open(stage_path, 'rb')
                close_source = True
            try:
                with open(temporary, 'wb') as output:
                    while True:
                        chunk = source.read(_CHUNK)
                        if not chunk:
                            break
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                if close_source:
                    source.close()
            if temporary.stat().st_size != size:
                raise OSError('repair blob length mismatch')
            os.replace(temporary, target)
            self._fsync_dir(self.blob_dir)
        except OSError:
            self._best_effort_unlink(temporary)
            raise
        self._best_effort_unlink(stage_path)

    # ---------------------------------------------------------------- patches

    def begin_patch(self, job, frame, base_frame, base_sha, offset,
                    segment, new_digest):
        """Validate and reserve a ``PATCH`` local revision.

        The target key must be free (a registration is ``frame_conflict``;
        an in-flight operation on it is ``frame_busy``).  The base key must
        be a registration made by an ordinary PUT or bundle import whose
        digest still equals ``base_sha256``; a patch-origin key is never a
        valid base (``patch_base_conflict``), a missing base is
        ``frame_unavailable`` and a damaged base is ``frame_damaged``.

        Only the decoded replacement segment (1..64 KiB) is spooled and
        charged as new persistent content; the complete target frame is
        reconstructed on read and is later promoted to an independent blob
        when its base medium is reclaimed.  The whole-frame digest is
        verified by the handler before commit.
        """
        self._check_checkpoint(job, frame)
        key = (job, frame)
        base_key = (job, base_frame)
        segment_len = len(segment)
        seg_digest = hashlib.sha256(segment).hexdigest()
        with self._cond:
            if key in self._uploads:
                raise FrameError(409, 'frame_busy')
            if key in self._frames:
                raise FrameError(409, 'frame_conflict')
            base_digest = self._frames.get(base_key)
            if base_digest is None:
                raise FrameError(404, 'frame_unavailable')
            if base_digest != base_sha:
                raise FrameError(409, 'patch_base_conflict')
            if base_key in self._patch_keys:
                raise FrameError(409, 'patch_base_conflict')
            if base_digest in self._damaged:
                raise FrameError(503, 'frame_damaged')
            base_size = self._blobs.get(base_digest)
            if base_size is None:
                raise FrameError(503, 'frame_damaged')
            if offset + segment_len > base_size:
                raise FrameError(400, 'invalid_patch')
            if new_digest in self._damaged:
                raise FrameError(503, 'frame_damaged')
            # Same key-count ceiling as ordinary frames: the new target key
            # joins the registered/in-flight key set.
            distinct_keys = len(self._frames.keys() | self._uploads.keys())
            if distinct_keys >= MAX_FRAME_KEYS:
                raise FrameError(507, 'frame_capacity')
            # Reserve only the segment's length before its bytes are spooled;
            # the reconstructed full frame never becomes a quota-bypassing
            # persistent body at commit time.
            if self._used_locked() + segment_len > self.budget:
                raise FrameError(507, 'frame_capacity')
            token = uuid4().hex
            stage_path = self.stage_dir / token
            descriptor = os.open(stage_path,
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
            self._staging[token] = (seg_digest, segment_len, stage_path)
            pending = PendingPatch(key, base_key, base_digest, base_size,
                                   offset, segment, seg_digest, new_digest,
                                   token, stage_path)
            self._uploads[key] = pending
            self._cond.notify_all()
            return pending

    def abort_patch(self, pending, stage_file=None):
        if stage_file is not None and not stage_file.closed:
            stage_file.close()
        with self._cond:
            self._uploads.pop(pending.key, None)
            entry = self._staging.pop(pending.token, None)
            if entry is not None:
                _digest, _size, stage_path = entry
            else:
                stage_path = pending.stage_path
            self._best_effort_unlink(stage_path)
            self._cond.notify_all()

    @staticmethod
    def _copy_range(handle, start, end, hasher, sink):
        handle.seek(start)
        remaining = end - start
        while remaining > 0:
            chunk = handle.read(min(_CHUNK, remaining))
            if not chunk:
                raise OSError('frame payload truncated')
            hasher.update(chunk)
            sink(chunk)
            remaining -= len(chunk)

    def _rebuild_patch(self, base_digest, offset, seg_digest, seg_size,
                       total_size, sink, segment_handle=None,
                       segment_data=None):
        """Emit the complete patched frame through ``sink(chunk)``.

        The base interval before/after the replacement is copied from the
        base blob; the replacement interval comes from ``segment_data`` (the
        just-decoded upload), an already-open ``segment_handle`` (a pinned
        segment blob) or the segment blob file.  Returns the sha256 of the
        rebuilt frame.  File IO runs without the cache condition for the
        request-time verification; promotion calls it under the condition
        with small frames.
        """
        hasher = hashlib.sha256()
        segment_end = offset + seg_size
        with open(self.blob_dir / base_digest, 'rb') as base:
            self._copy_range(base, 0, offset, hasher, sink)
            if segment_data is not None:
                hasher.update(segment_data)
                sink(segment_data)
            else:
                if segment_handle is not None and not segment_handle.closed:
                    seg = segment_handle
                    seg.seek(0)
                    close_seg = False
                else:
                    seg = open(self.blob_dir / seg_digest, 'rb')
                    close_seg = True
                try:
                    remaining = seg_size
                    while remaining > 0:
                        chunk = seg.read(min(_CHUNK, remaining))
                        if not chunk:
                            raise OSError('patch segment truncated')
                        hasher.update(chunk)
                        sink(chunk)
                        remaining -= len(chunk)
                finally:
                    if close_seg:
                        seg.close()
            self._copy_range(base, segment_end, total_size, hasher, sink)
        return hasher.hexdigest()

    def verify_patch_digest(self, pending):
        """Hash the frame that the committed base+segment would produce.

        The segment is still only in the request/spool, so it is fed from
        the decoded bytes rather than the not-yet-published segment blob.
        """
        return self._rebuild_patch(
            pending.base_digest, pending.offset, pending.seg_digest,
            pending.seg_size, pending.base_size, lambda _chunk: None,
            segment_data=pending.segment)

    def commit_patch(self, pending, stage_file):
        if stage_file is not None:
            stage_file.flush()
            os.fsync(stage_file.fileno())
        job, frame = pending.key
        try:
            with self._cond:
                if self._uploads.get(pending.key) is not pending:
                    raise FrameError(500, 'patch state lost')
                # At publish instant the base key must still be registered
                # to exactly the digest the revision was computed against:
                # a delete or a re-registration with another body aborts the
                # revision with patch_base_conflict and leaves no target.
                if self._frames.get(pending.base_key) != pending.base_digest:
                    raise FrameError(409, 'patch_base_conflict')
                _digest, seg_size, stage_path = \
                    self._staging.pop(pending.token)
                # The segment becomes a small content-addressed blob.  A
                # identical segment already stored is reused at zero cost.
                new_seg_blob = self._publish_stage_file(
                    pending.seg_digest, seg_size, stage_path, stage_file)
                if new_seg_blob:
                    self._blobs[pending.seg_digest] = seg_size
                self._uploads.pop(pending.key, None)
                record = {
                    'base_key': pending.base_key,
                    'base_digest': pending.base_digest,
                    'offset': pending.offset,
                    'seg_digest': pending.seg_digest,
                    'seg_size': seg_size,
                    'new_digest': pending.new_digest,
                    'total_size': pending.base_size,
                }
                with closing(self._connect()) as conn, conn:
                    if new_seg_blob:
                        conn.execute('INSERT INTO blobs VALUES (?, ?)',
                                     (pending.seg_digest, seg_size))
                    conn.execute('INSERT INTO frames VALUES (?, ?, ?)',
                                 (job, frame, pending.new_digest))
                    conn.execute(
                        'INSERT INTO frame_patches '
                        '(job, frame, base_job, base_frame, base_sha256, '
                        'offset, segment_digest, length, new_sha256, '
                        'total_size) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                        (job, frame, job, pending.base_key[1],
                         pending.base_digest, pending.offset,
                         pending.seg_digest, seg_size,
                         pending.new_digest, pending.base_size))
                self._frames[pending.key] = pending.new_digest
                self._patch_keys.add(pending.key)
                self._patches[pending.key] = record
                self._cond.notify_all()
        finally:
            if stage_file is not None and not stage_file.closed:
                stage_file.close()

    def _reclaim_segment_locked(self, seg_digest):
        """Drop a patch segment blob once no delta revision needs it."""
        if seg_digest in self._frames.values() or \
                self._readers.get(seg_digest, 0) or \
                self._bundle_pins.get(seg_digest, 0):
            return
        for rec in self._patches.values():
            if rec['seg_digest'] == seg_digest and \
                    rec['new_digest'] not in self._blobs:
                return
        if seg_digest not in self._blobs:
            return
        try:
            (self.blob_dir / seg_digest).unlink()
        except FileNotFoundError:
            pass
        del self._blobs[seg_digest]
        self._damaged.discard(seg_digest)
        with closing(self._connect()) as conn, conn:
            conn.execute('DELETE FROM blobs WHERE digest=?', (seg_digest,))
            conn.execute('DELETE FROM frame_damage WHERE digest=?',
                         (seg_digest,))

    def _promote_patches_for_base_locked(self, base_digest):
        """Materialize every delta patch reconstructed from ``base_digest``.

        This runs inside GC when the base blob is about to be reclaimed.
        Each dependent revision is rebuilt into its declared whole-frame
        blob (its full length is reserved as a spool), verified by digest
        and published as an independent content-addressed blob; its segment
        blob is then reclaimed if nothing else uses it.  Returns False when
        the promotion cannot fit the budget: the caller must retain the
        base so the delta revisions keep delivering correct bytes.
        """
        dependents = [(key, rec) for key, rec in self._patches.items()
                      if rec['base_digest'] == base_digest
                      and rec['new_digest'] not in self._blobs]
        if not dependents:
            return True
        for _key, rec in dependents:
            total = rec['total_size']
            new_digest = rec['new_digest']
            if new_digest not in self._blobs and \
                    self._used_locked() + total > self.budget:
                return False
            token = uuid4().hex
            stage_path = self.stage_dir / token
            try:
                descriptor = os.open(
                    stage_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                os.close(descriptor)
            except OSError:
                return False
            self._staging[token] = (new_digest, total, stage_path)
            handle = None
            try:
                handle = open(stage_path, 'r+b')
                actual = self._rebuild_patch(
                    base_digest, rec['offset'], rec['seg_digest'],
                    rec['seg_size'], total, handle.write)
                if actual != new_digest:
                    raise OSError('promoted patch digest mismatch')
                handle.flush()
                os.fsync(handle.fileno())
                _d, _s, sp = self._staging.pop(token)
                published = self._publish_stage_file(
                    new_digest, total, sp, handle)
                if published:
                    self._blobs[new_digest] = total
                with closing(self._connect()) as conn, conn:
                    if published:
                        conn.execute('INSERT INTO blobs VALUES (?, ?)',
                                     (new_digest, total))
            except OSError:
                self._staging.pop(token, None)
                self._best_effort_unlink(stage_path)
                if handle is not None and not handle.closed:
                    handle.close()
                return False
            finally:
                if handle is not None and not handle.closed:
                    handle.close()
            self._reclaim_segment_locked(rec['seg_digest'])
        return True

    def _reconcile_patch_promotions_locked(self):
        """Promote delta revisions to full blobs once quota allows.

        A promotion attempted while unrelated large content still fills the
        budget is deferred (the base is retained so reconstruction keeps
        working).  Every later capacity release (a frame delete, a bundle
        release) calls this so a deferred revision is materialized promptly
        and its base charge can be reclaimed -- this is what hands the freed
        space back to other uploads without waiting for another event on the
        base download.
        """
        for _ in range(len(self._patches) + 1):
            progressed = False
            for rec in list(self._patches.values()):
                new_digest = rec['new_digest']
                if new_digest in self._blobs:
                    continue
                total = rec['total_size']
                if self._used_locked() + total > self.budget:
                    continue
                base_digest = rec['base_digest']
                if self._promote_patches_for_base_locked(base_digest):
                    progressed = True
                    if base_digest in self._blobs and \
                            base_digest not in self._frames.values() and \
                            not self._readers.get(base_digest) and \
                            not self._bundle_pins.get(base_digest):
                        self._gc_locked(base_digest)
            if not progressed:
                break

    def serve_patch(self, handler):
        pending = None
        stage_file = None
        try:
            job, frame = parse_frame_path(handler.path)
            if handler.headers.get('Transfer-Encoding'):
                raise FrameError(400, 'invalid_patch')
            length_text = handler.headers.get('Content-Length')
            if length_text is None or not length_text.isascii() \
                    or not length_text.isdigit() or len(length_text) > 10:
                raise FrameError(400, 'invalid_patch')
            body_length = int(length_text)
            if not 1 <= body_length <= MAX_PATCH_JSON_BYTES:
                raise FrameError(400, 'invalid_patch')
            raw = handler.rfile.read(body_length)
            if len(raw) != body_length:
                raise FrameError(400, 'invalid_patch')
            try:
                body = json.loads(raw.decode('utf-8'))
            except (ValueError, UnicodeDecodeError) as exc:
                raise FrameError(400, 'invalid_patch') from exc
            base_frame, base_sha, offset, segment, new_digest = \
                parse_patch_body(body)
            if base_frame == frame:
                raise FrameError(400, 'invalid_patch')
            pending = self.begin_patch(
                job, frame, base_frame, base_sha, offset, segment,
                new_digest)
            stage_file = open(pending.stage_path, 'r+b')
            try:
                stage_file.write(pending.segment)
                stage_file.flush()
                os.fsync(stage_file.fileno())
                actual_digest = self.verify_patch_digest(pending)
            except OSError as exc:
                raise FrameError(503, 'frame_damaged') from exc
            if actual_digest != new_digest:
                self.abort_patch(pending, stage_file)
                stage_file = None
                pending = None
                raise FrameError(422, 'frame_digest_mismatch')
            self.commit_patch(pending, stage_file)
            stage_file = None
            pending = None
            data = json.dumps({'sha256': new_digest},
                              separators=(',', ':')).encode()
            handler.send_response(200)
            handler.send_header('Content-Type', 'application/json')
            handler.send_header('Content-Length', str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)
        except FrameError as exc:
            if pending is not None:
                self.abort_patch(pending, stage_file)
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except (OSError, sqlite3.Error):
            if pending is not None:
                self.abort_patch(pending, stage_file)
            handler.close_connection = True

    # ------------------------------------------------------------ shot bundles

    def build_bundle_snapshot(self, job):
        """Capture one consistent (checkpoint, epoch, frames) instant.

        A single ``BEGIN IMMEDIATE`` transaction reads both the authoritative
        checkpoint and the frame registrations (plus PATCH records), so the
        two cannot interleave with a checkpoint write; frame deletions
        additionally serialize on the cache condition.  The transaction ends
        before any byte is streamed, while every blob needed by the export
        (including the base and segment of a still-delta revision) stays
        pinned for the response.

        Returns ``(frame, epoch, records, pins)`` where each record is
        ``(frame_no, digest, size, plan)``; ``plan`` is None for a normal
        blob or a reconstruction descriptor for a delta PATCH frame.
        """
        with self._cond:
            with closing(self._connect()) as conn:
                conn.execute('BEGIN IMMEDIATE')
                row = conn.execute(
                    'SELECT frame, epoch FROM state WHERE job=?',
                    (job,)).fetchone()
                if row is None:
                    conn.rollback()
                    raise FrameError(404, 'unknown job')
                frame, epoch = row
                frame_rows = conn.execute(
                    'SELECT f.frame, f.digest, b.size FROM frames AS f '
                    'LEFT JOIN blobs AS b ON b.digest = f.digest '
                    'WHERE f.job=? ORDER BY f.frame', (job,)).fetchall()
                patch_rows = {
                    pframe: (base_digest, offset, seg_digest, seg_len,
                             total_size)
                    for pframe, base_digest, offset, seg_digest, seg_len,
                    total_size in conn.execute(
                        'SELECT frame, base_sha256, offset, '
                        'segment_digest, length, total_size '
                        'FROM frame_patches WHERE job=?', (job,))}
                records = []
                pin_digests = []
                damaged = False
                for frame_no, digest, blob_size in frame_rows:
                    patch = patch_rows.get(frame_no)
                    if patch is not None and digest not in self._blobs:
                        # Confirmed revision still stored as a delta: the
                        # record digest is the whole-frame digest and the
                        # payload is reconstructed from base + segment.
                        base_digest, offset, seg_digest, seg_len, total_size = \
                            patch
                        plan = {'base_digest': base_digest,
                                'seg_digest': seg_digest,
                                'offset': offset, 'seg_size': seg_len}
                        records.append((frame_no, digest, total_size, plan))
                        pin_digests.extend((base_digest, seg_digest))
                        if base_digest in self._damaged or \
                                seg_digest in self._damaged:
                            damaged = True
                    else:
                        records.append((frame_no, digest, blob_size, None))
                        pin_digests.append(digest)
                        if digest in self._damaged:
                            damaged = True
                # A job whose export would include a damaged registration can
                # never answer 200 with a partial bundle: refuse the whole
                # snapshot before any response byte is sent.
                if damaged:
                    conn.rollback()
                    raise FrameError(503, 'frame_damaged')
                # Pin every distinct blob for the lifetime of the streaming
                # response: a delete racing the export must keep delivering
                # the original bytes and keep charging the held content.
                pins = {}
                open_files = []
                try:
                    for digest in dict.fromkeys(pin_digests):
                        if digest in pins:
                            continue
                        pins[digest] = open(self.blob_dir / digest, 'rb')
                        open_files.append(pins[digest])
                        self._readers[digest] = self._readers.get(digest, 0) + 1
                    conn.commit()
                except OSError:
                    conn.rollback()
                    for handle in open_files:
                        handle.close()
                    for digest in pins:
                        remaining = self._readers.get(digest, 0) - 1
                        if remaining:
                            self._readers[digest] = remaining
                        else:
                            self._readers.pop(digest, None)
                    raise FrameError(503, 'frame cache unavailable')
            digest_set = set(pins)
            total = HEADER_SIZE + sum(
                RECORD_HEADER_SIZE + size for _f, _d, size, _p in records)
            if total > MAX_BUNDLE_BYTES:
                for handle in open_files:
                    handle.close()
                for digest in digest_set:
                    remaining = self._readers.get(digest, 0) - 1
                    if remaining:
                        self._readers[digest] = remaining
                    else:
                        self._readers.pop(digest, None)
                        self._gc_locked(digest)
                raise FrameError(507, 'bundle_capacity')
            return frame, epoch, records, pins

    def release_bundle_snapshot(self, pins):
        """Release the blob pins taken by :meth:`build_bundle_snapshot`."""
        with self._cond:
            for digest, handle in pins.items():
                handle.close()
                remaining = self._readers.get(digest, 0) - 1
                if remaining:
                    self._readers[digest] = remaining
                else:
                    self._readers.pop(digest, None)
                    # A delete during the export may have left this blob
                    # unreferenced; reclaim it now that the stream ended.
                    self._gc_locked(digest)
            # Released pins may make a deferred patch promotion fit.
            self._reconcile_patch_promotions_locked()
            self._cond.notify_all()

    def begin_bundle(self):
        """Claim the single in-flight bundle import slot."""
        with self._cond:
            if self._bundle_busy:
                raise FrameError(409, 'bundle_busy')
            self._bundle_busy = True
            return _BundleImport(self)

    def end_bundle(self):
        with self._cond:
            self._bundle_busy = False
            self._cond.notify_all()

    # ------------------------------------------------------- volume cutover

    def volume_enabled(self):
        """True when /frame-volume is part of this node's contract.

        A node started with ``--frame-next-dir`` always serves the route.
        A node started without one still reports a completed cutover when the
        shared database remembers ``active=next`` (the reopen that carries
        only the replacement medium and the original database).
        """
        with self._cond:
            return self.next_dir is not None or self._volume_active == 'next'

    def volume_active(self):
        with self._cond:
            return self._volume_active

    def serve_volume_get(self, handler):
        try:
            if not self.volume_enabled():
                raise FrameError(404, 'unknown endpoint')
            active = self.volume_active()
            self._send_json_object(handler, 200, {'active': active})
        except FrameError as exc:
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))

    def serve_volume_post(self, handler):
        # The contract is a body-less trigger; never read a request body so
        # a client that sent none cannot block the handler.
        try:
            if not self.volume_enabled():
                raise FrameError(404, 'unknown endpoint')
            active = self.request_volume_cutover()
            self._send_json_object(handler, 200, {'active': active})
        except FrameError as exc:
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except (OSError, sqlite3.Error):
            handler.close_connection = True
            self._send_json(handler, 503, 'volume_unavailable')

    def request_volume_cutover(self):
        """Run (or join the decision for) the online media migration.

        Returns the active volume name once the replacement is authoritative.
        A concurrent trigger while a migration is running gets 409
        ``volume_busy``; a completed cutover is idempotent and returns
        ``next`` again.  A failure to use the new medium raises 503
        ``volume_unavailable`` and leaves the original medium active, so
        ordinary traffic keeps working and the operator may retry.
        """
        with self._cond:
            if self._volume_active == 'next':
                return 'next'
            if self.next_dir is None:
                raise FrameError(404, 'unknown endpoint')
            if self._volume_migrating:
                raise FrameError(409, 'volume_busy')
            self._volume_migrating = True
        try:
            self._migrate_to_next()
        except BaseException:
            # Always release the single-flight slot; the HTTP handler maps
            # medium/IO failures to 503 volume_unavailable and the operator
            # may retry after the replacement medium recovers.
            with self._cond:
                self._volume_migrating = False
                self._cond.notify_all()
            raise
        with self._cond:
            self._volume_migrating = False
            self._cond.notify_all()
            return self._volume_active

    def _migrate_to_next(self):
        """Copy every authoritative blob onto the next medium and cut over.

        The copy never holds the cache condition during file IO, so normal
        reads/writes and checkpoint progress continue.  Rounds converge with
        concurrent traffic: each round snapshots the blob map, reconciles the
        target (pruning copies whose source content vanished) and copies
        missing blobs; the final round verifies every registered frame's blob
        and only then persists the ``next`` phase and flips the active
        directory.  Migration copies are never entered into the quota maps,
        so they cannot consume ordinary traffic's reservation.
        """
        next_blob = self.next_dir / 'blobs'
        next_stage = self.next_dir / 'staging'
        next_blob.mkdir(parents=True, exist_ok=True)
        next_stage.mkdir(parents=True, exist_ok=True)
        round_no = 0
        while True:
            round_no += 1
            with self._cond:
                if self._volume_active == 'next':
                    return
                # Snapshot the authoritative content set.  Every key is a
                # content-addressed immutable blob whose size is known.
                snapshot = dict(self._blobs)
            if self.volume_gate is not None:
                self.volume_gate('round', round_no, len(snapshot))
            # Keep the target a strict mirror of the wanted set: a copy made
            # in an earlier round whose source was since deleted must not
            # keep charging the replacement medium's budget.
            self._prune_next_blobs(next_blob, set(snapshot))
            for digest, size in snapshot.items():
                with self._cond:
                    # The round may have been parked (test gate or slow copy)
                    # and this content could have been deleted and GC'd in the
                    # meantime; a later convergence round prunes any target
                    # copy, so simply skip the vanished source.
                    still_wanted = self._blobs.get(digest) == size
                    # Damaged payloads (possibly missing on the medium) are
                    # not copied: the cutover only moves readable content and
                    # the damage marker travels in the shared database, so a
                    # later repair writes straight onto the active medium.
                    skip_damaged = digest in self._damaged
                if not still_wanted or skip_damaged:
                    continue
                try:
                    self._copy_blob_to_next(digest, size, next_blob,
                                            next_stage)
                except FileNotFoundError:
                    continue
                if self.volume_gate is not None:
                    self.volume_gate('copied', digest, size, round_no)
            with self._cond:
                if self._volume_active == 'next':
                    return
                # Convergence check: the blob map must be exactly the set we
                # copied and every registered frame must have a correctly
                # sized file on the replacement medium.  Damaged frames are
                # excluded: their rows and charge survive via the database.
                if dict(self._blobs) != snapshot:
                    continue
                ready = True
                for (_job, _frame), digest in self._frames.items():
                    if digest in self._damaged:
                        continue
                    size = self._blobs.get(digest)
                    if size is None or not self._next_blob_ok(
                            next_blob, digest, size):
                        ready = False
                        break
                if not ready:
                    continue
                # Durably record the cutover in the shared database before the
                # in-memory active medium switches; a kill between the two is
                # recovered as ``next`` on reopen because the files are already
                # verified and fsynced.
                with closing(self._connect()) as conn, conn:
                    conn.execute(
                        'INSERT INTO frame_volume (id, active) VALUES (1, '
                        "'next') ON CONFLICT(id) DO UPDATE SET "
                        'active=excluded.active')
                self._fsync_dir(next_blob)
                self._volume_active = 'next'
                self._cond.notify_all()
                return

    def _prune_next_blobs(self, next_blob, wanted):
        try:
            entries = list(next_blob.iterdir())
        except FileNotFoundError:
            next_blob.mkdir(parents=True, exist_ok=True)
            return
        for entry in entries:
            try:
                if entry.is_file() and entry.name not in wanted:
                    entry.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _next_blob_ok(next_blob, digest, size):
        try:
            return (next_blob / digest).stat().st_size == size
        except OSError:
            return False

    def _copy_blob_to_next(self, digest, size, next_blob, next_stage):
        destination = next_blob / digest
        if self._next_blob_ok(next_blob, digest, size):
            return
        source = self.current_blob_dir / digest
        # Temp file inside the replacement staging directory so a kill leaves
        # only a purgable staging entry; the final rename is atomic within the
        # replacement medium.  Sequential copies keep the target's total file
        # length at or below the budget because the wanted set's total is the
        # cache's own charged blob sum (<= the configured budget).
        temporary = next_stage / ('.mig-' + uuid4().hex)
        try:
            with open(source, 'rb') as src, open(temporary, 'wb') as dst:
                while True:
                    chunk = src.read(_CHUNK)
                    if not chunk:
                        break
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            if temporary.stat().st_size != size:
                raise OSError('migrated blob length mismatch')
            os.replace(temporary, destination)
            self._fsync_dir(next_blob)
        except BaseException:
            try:
                temporary.unlink()
            except OSError:
                pass
            raise

    def _publish_stage_file(self, digest, size, stage_path, handle=None):
        """Publish a spooled payload as the active medium's ``<digest>`` blob.

        Called with ``self._cond`` held.  The normal case is an atomic
        rename inside the active medium.  When the spool lives on the
        original medium and a volume cutover already switched the active
        directory (or the original medium was detached), the bytes are copied
        from the still-open spool handle (or the path) into the active
        medium via a temp file and atomic rename, so an upload that had
        already received ``100 Continue`` and part of its body can finish and
        publish after the original medium is gone.
        """
        target = self.blob_dir / digest
        if digest in self._blobs:
            # A concurrent upload/import of the same content won the race.
            self._best_effort_unlink(stage_path)
            return False
        if handle is not None and not handle.closed:
            # The caller may still have buffered spool writes; push them to
            # the spool inode before either renaming or copying it.
            try:
                handle.flush()
                os.fsync(handle.fileno())
            except OSError:
                pass
        try:
            os.replace(stage_path, target)
            self._fsync_dir(self.blob_dir)
            return True
        except OSError:
            pass
        temporary = self.stage_dir / ('.pub-' + uuid4().hex)
        close_source = False
        try:
            if handle is not None and not handle.closed:
                handle.flush()
                handle.seek(0)
                source = handle
            else:
                source = open(stage_path, 'rb')
                close_source = True
            try:
                with open(temporary, 'wb') as output:
                    while True:
                        chunk = source.read(_CHUNK)
                        if not chunk:
                            break
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
            finally:
                if close_source:
                    source.close()
            if temporary.stat().st_size != size:
                raise OSError('published blob length mismatch')
            os.replace(temporary, target)
            self._fsync_dir(self.blob_dir)
        except OSError:
            self._best_effort_unlink(temporary)
            raise
        self._best_effort_unlink(stage_path)
        return True

    @staticmethod
    def _best_effort_unlink(path):
        try:
            Path(path).unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass

    def _send_json_object(self, handler, status, obj):
        data = json.dumps(obj, separators=(',', ':')).encode()
        handler.send_response(status)
        handler.send_header('Content-Type', 'application/json')
        handler.send_header('Content-Length', str(len(data)))
        handler.end_headers()
        handler.wfile.write(data)

    def _send_json(self, handler, status, error):
        self._send_json_object(handler, status, {'error': error})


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
                stage_file = open(pending.stage_path, 'r+b')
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

    def _stream_patch_payload(self, handler, rec, base_handle,
                             segment_handle, gate_digest, total_size):
        """Stream the complete reconstructed bytes of a delta PATCH frame."""
        out = handler.wfile
        offset = rec['offset']
        seg_size = rec['seg_size']
        segment_end = offset + seg_size
        sent = 0

        def emit(handle, start, end):
            nonlocal sent
            handle.seek(start)
            remaining = end - start
            while remaining > 0:
                chunk = handle.read(min(_CHUNK, remaining))
                if not chunk:
                    raise OSError('patch frame content truncated')
                out.write(chunk)
                sent += len(chunk)
                if self.stream_gate is not None:
                    self.stream_gate(gate_digest, sent, total_size)
                remaining -= len(chunk)

        emit(base_handle, 0, offset)
        segment_handle.seek(0)
        remaining = seg_size
        while remaining > 0:
            chunk = segment_handle.read(min(_CHUNK, remaining))
            if not chunk:
                raise OSError('patch segment truncated')
            out.write(chunk)
            sent += len(chunk)
            if self.stream_gate is not None:
                self.stream_gate(gate_digest, sent, total_size)
            remaining -= len(chunk)
        emit(base_handle, segment_end, total_size)
        out.flush()

    def serve_get(self, handler):
        download = None
        patch_handles = None
        reader_digest = None
        try:
            job, frame = parse_frame_path(handler.path)
            self._check_checkpoint(job, frame)
            key = (job, frame)
            with self._cond:
                digest = self._frames.get(key)
                if digest is None:
                    raise FrameError(404, 'frame_unavailable')
                if digest in self._damaged:
                    raise FrameError(503, 'frame_damaged')
                record = self._patches.get(key)
                delta = record is not None and digest not in self._blobs
                if delta:
                    # A still-delta revision is reconstructed from its base
                    # blob and its segment blob.  The handles stay open for
                    # the whole response; no ``_readers`` pin is taken on the
                    # base so reclaiming the base (which promotes the
                    # revision to a full blob) can proceed from a finishing
                    # base download's GC.
                    if record['base_digest'] in self._damaged or \
                            record['seg_digest'] in self._damaged:
                        raise FrameError(503, 'frame_damaged')
                    try:
                        base_handle = open(
                            self.blob_dir / record['base_digest'], 'rb')
                        segment_handle = open(
                            self.blob_dir / record['seg_digest'], 'rb')
                    except OSError as exc:
                        raise FrameError(503, 'frame_damaged') from exc
                    patch_handles = (base_handle, segment_handle)
                    size = record['total_size']
                else:
                    blob_path = self.blob_dir / digest
                    download = open(blob_path, 'rb')
                    self._readers[digest] = \
                        self._readers.get(digest, 0) + 1
                    reader_digest = digest
                    size = self._blobs[digest]
            try:
                handler.send_response(200)
                handler.send_header('Content-Type', 'application/octet-stream')
                handler.send_header('Content-Length', str(size))
                handler.send_header('X-Frame-SHA256', digest)
                handler.end_headers()
                if delta:
                    self._stream_patch_payload(
                        handler, record, patch_handles[0], patch_handles[1],
                        digest, size)
                else:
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
                if download is not None:
                    download.close()
                if patch_handles is not None:
                    for handle in patch_handles:
                        handle.close()
                if reader_digest is not None:
                    with self._cond:
                        remaining = self._readers[reader_digest] - 1
                        if remaining:
                            self._readers[reader_digest] = remaining
                        else:
                            self._readers.pop(reader_digest, None)
                            # A delete may have raced this download and left
                            # the blob pinned; re-run GC now that no reader
                            # remains (this may promote delta patches).
                            self._gc_locked(reader_digest)
                        self._cond.notify_all()
        except FrameError as exc:
            if download is not None and not download.closed:
                download.close()
            if patch_handles is not None:
                for handle in patch_handles:
                    if not handle.closed:
                        handle.close()
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except OSError:
            if download is not None and not download.closed:
                download.close()
            if patch_handles is not None:
                for handle in patch_handles:
                    if not handle.closed:
                        handle.close()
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
                if digest in self._repairs:
                    # The single in-flight repair owns this content: deleting
                    # one of its registrations would change what the repair
                    # must heal, so the caller has to wait for it to finish.
                    raise FrameError(409, 'frame_busy')
                del self._frames[key]
                record = self._patches.pop(key, None)
                self._patch_keys.discard(key)
                with closing(self._connect()) as conn, conn:
                    conn.execute('DELETE FROM frames WHERE job=? AND frame=?',
                                 (job, frame))
                    conn.execute(
                        'DELETE FROM frame_patches WHERE job=? AND frame=?',
                        (job, frame))
                self._gc_locked(digest)
                if record is not None and digest not in self._blobs:
                    # The target was still a delta (no full blob of its own):
                    # release its segment if no other revision shares it.
                    self._reclaim_segment_locked(record['seg_digest'])
                # Freed capacity may now let deferred delta revisions promote
                # to independent full blobs and release their bases.
                self._reconcile_patch_promotions_locked()
            handler.send_response(204)
            handler.send_header('Content-Length', '0')
            handler.end_headers()
        except FrameError as exc:
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except (OSError, sqlite3.Error):
            handler.close_connection = True

    # ---------------------------------------------------- shot-bundle endpoints

    def serve_bundle_get(self, handler):
        pins = None
        try:
            job = parse_bundle_path(handler.path)
            frame, epoch, records, pins = self.build_bundle_snapshot(job)
            total = HEADER_SIZE + sum(
                RECORD_HEADER_SIZE + size for _f, _d, size, _p in records)
            handler.send_response(200)
            handler.send_header('Content-Type', 'application/octet-stream')
            handler.send_header('Content-Length', str(total))
            handler.end_headers()
            out = handler.wfile
            out.write(encode_header(frame, epoch, len(records)))
            for frame_no, digest, size, plan in records:
                out.write(encode_record_header(frame_no, size,
                                               bytes.fromhex(digest)))
                if plan is not None:
                    # Delta PATCH record: reconstruct the complete payload
                    # from the pinned base and segment blobs.
                    self._stream_patch_payload(
                        handler, plan, pins[plan['base_digest']],
                        pins[plan['seg_digest']], digest, size)
                    continue
                handle = pins[digest]
                sent = 0
                while sent < size:
                    chunk = handle.read(min(_CHUNK, size - sent))
                    if not chunk:
                        raise FrameError(500, 'bundle content lost')
                    out.write(chunk)
                    sent += len(chunk)
                    if self.stream_gate is not None:
                        self.stream_gate(digest, sent, size)
            out.flush()
        except FrameError as exc:
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except OSError:
            # A slow or vanished peer simply ends the transfer; the pinned
            # bytes stay charged until released below.
            handler.close_connection = True
        finally:
            if pins is not None:
                self.release_bundle_snapshot(pins)

    def serve_bundle_put(self, handler):
        bundle = None
        try:
            job = parse_bundle_path(handler.path)
            if handler.headers.get('Transfer-Encoding'):
                raise FrameError(400, 'invalid_bundle')
            length_text = handler.headers.get('Content-Length')
            if length_text is None or not length_text.isascii() \
                    or not length_text.isdigit() or len(length_text) > 10:
                raise FrameError(400, 'invalid_bundle')
            content_length = int(length_text)
            if not HEADER_SIZE <= content_length <= MAX_BUNDLE_BYTES:
                raise FrameError(400, 'invalid_bundle')
            # Claim the single import slot before the 100-continue handshake;
            # a second concurrent bundle PUT is refused with bundle_busy.
            bundle = self.begin_bundle()
            completed = False
            try:
                if handler.headers.get('Expect', '').lower().strip() == '100-continue':
                    self._send_continue(handler)
                reader = BundleReader(handler.rfile, content_length)
                try:
                    frame, epoch, count = reader.read_header()
                    if not 0 <= frame <= MAX_FRAME or not 0 <= epoch <= MAX_EPOCH:
                        raise FrameError(400, 'invalid_bundle')
                    if count > MAX_RECORDS or \
                            content_length < HEADER_SIZE + count * RECORD_HEADER_SIZE:
                        raise FrameError(400, 'invalid_bundle')
                    for _index in range(count):
                        rec_frame, length, digest_raw = reader.read_record_header()
                        digest = digest_raw.hex()
                        token = bundle.reserve_record(rec_frame, length, digest)
                        hasher = shot_bundle.new_hasher()
                        if token is not None:
                            # The spool handle stays open until publish (or
                            # abort): a volume cutover can move the active
                            # medium while this import is still streaming, and
                            # publication may need to copy through the handle.
                            stage_file = bundle.open_stage(token)
                            # Frames sharing one damaged body reuse one repair
                            # spool: overwrite it from the start instead of
                            # appending the identical payload a second time.
                            stage_file.seek(0)
                            reader.stream_payload(length, hasher, stage_file)
                        else:
                            reader.stream_payload(
                                length, hasher, _NullSink())
                        if hasher.hexdigest() != digest:
                            raise FrameError(400, 'invalid_bundle')
                    reader.expect_end()
                    if len(bundle.records) != count:
                        raise FrameError(400, 'invalid_bundle')
                    frames = bundle.publish(job, frame, epoch)
                    completed = True
                except BundleError as exc:
                    raise FrameError(400, str(exc)) from exc
            finally:
                if not completed:
                    bundle.abort()
                    self.end_bundle()
            data = json.dumps(
                {'frame': frame, 'epoch': epoch, 'frames': frames},
                separators=(',', ':')).encode()
            handler.send_response(201)
            handler.send_header('Content-Type', 'application/json')
            handler.send_header('Content-Length', str(len(data)))
            handler.end_headers()
            handler.wfile.write(data)
        except FrameError as exc:
            handler.close_connection = True
            self._send_json(handler, exc.status, str(exc))
        except (OSError, sqlite3.Error):
            handler.close_connection = True


class _NullSink:
    def write(self, _chunk):
        pass


class _BundleImport:
    """Receiver-side bookkeeping for one spooling bundle import.

    Capacity is reserved record by record *before* each payload is read, so
    the frame directory never exceeds its budget even mid-import.  Nothing
    becomes visible until :meth:`publish` commits one atomic database
    transaction; :meth:`abort` releases every reservation and spool file.
    """

    def __init__(self, cache):
        self.cache = cache
        # (frame, length, digest, staging token or None), in wire order.
        self.records = []
        self.frame_numbers = set()
        self.spooled = {}        # token -> (digest, length, path)
        self.pins = {}           # digest -> pin count held by this import
        # Damaged digests this import is restoring (one repair slot each),
        # mapped to the spool token carrying the replacement bytes.
        self.repairs = {}        # digest -> token
        self.total = HEADER_SIZE
        self.stage_files = {}    # token -> open handle

    # ---------------------------------------------------------------- helpers

    def _pin_locked(self, digest):
        self.pins[digest] = self.pins.get(digest, 0) + 1
        self.cache._bundle_pins[digest] = \
            self.cache._bundle_pins.get(digest, 0) + 1

    # ----------------------------------------------------------------- intake

    def reserve_record(self, frame, length, digest):
        """Validate a record header and reserve its payload capacity."""
        with self.cache._cond:
            if not 0 <= frame <= MAX_FRAME or not 1 <= length <= MAX_FRAME_BYTES:
                raise FrameError(400, 'invalid_bundle')
            if frame in self.frame_numbers:
                raise FrameError(400, 'invalid_bundle')
            self.total += RECORD_HEADER_SIZE + length
            if self.total > MAX_BUNDLE_BYTES:
                raise FrameError(400, 'invalid_bundle')
            if len(self.records) >= MAX_RECORDS:
                raise FrameError(400, 'invalid_bundle')
            token = None
            if digest in self.cache._damaged:
                # The bundle restores a damaged body already charged on this
                # node.  Only one repair per damaged content may run, and the
                # declared length must match the recorded body; its charge
                # moves onto this import's spool, so no second quota is taken.
                if digest in self.repairs:
                    # A second record of the same bundle shares the content:
                    # reuse the repair spool the first record already opened.
                    token = self.repairs[digest]
                elif digest in self.cache._repairs:
                    raise FrameError(409, 'frame_busy')
                else:
                    if self.cache._blobs[digest] != length:
                        raise FrameError(400, 'invalid_bundle')
                    token = self._open_repair_spool(digest, length)
                    self.repairs[digest] = token
            elif digest in self.cache._blobs:
                # Content already stored on this node: zero extra capacity.
                self._pin_locked(digest)
            else:
                if self.cache._used_locked() + length > self.cache.budget:
                    raise FrameError(507, 'bundle_capacity')
                token = uuid4().hex
                stage_path = self.cache.stage_dir / token
                try:
                    descriptor = os.open(
                        stage_path,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    os.close(descriptor)
                except OSError as exc:
                    raise FrameError(503, 'frame cache unavailable') from exc
                self.cache._bundle_staging[token] = (digest, length, stage_path)
                self.spooled[token] = (digest, length, stage_path)
            self.frame_numbers.add(frame)
            self.records.append((frame, length, digest, token))
            return token

    def _open_repair_spool(self, digest, length):
        """Claim a damaged digest's repair slot and open its spool file."""
        token = uuid4().hex
        stage_path = self.cache.stage_dir / token
        try:
            descriptor = os.open(
                stage_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
        except OSError as exc:
            raise FrameError(503, 'frame cache unavailable') from exc
        self.cache._repairs.add(digest)
        self.cache._bundle_staging[token] = (digest, length, stage_path)
        self.spooled[token] = (digest, length, stage_path)
        return token

    def open_stage(self, token):
        # Two records may share a repair spool (frames sharing one damaged
        # body): hand back the already-open handle instead of leaking it.
        handle = self.stage_files.get(token)
        if handle is not None and not handle.closed:
            return handle
        _digest, _size, stage_path = self.spooled[token]
        handle = open(stage_path, 'r+b')
        self.stage_files[token] = handle
        return handle

    def close_stage(self, token):
        handle = self.stage_files.pop(token, None)
        if handle is not None and not handle.closed:
            handle.close()

    # ---------------------------------------------------------------- cleanup

    def abort(self):
        with self.cache._cond:
            for handle in self.stage_files.values():
                if not handle.closed:
                    handle.close()
            self.stage_files.clear()
            for token, (_digest, _size, stage_path) in self.spooled.items():
                self.cache._bundle_staging.pop(token, None)
                try:
                    stage_path.unlink()
                except FileNotFoundError:
                    pass
            for digest, count in self.pins.items():
                global_remaining = \
                    self.cache._bundle_pins.get(digest, 0) - count
                if global_remaining > 0:
                    self.cache._bundle_pins[digest] = global_remaining
                else:
                    self.cache._bundle_pins.pop(digest, None)
            # A rejected or interrupted import changes no damaged content:
            # release every repair claim so ordinary PUTs can retry it.
            for digest in self.repairs:
                self.cache._repairs.discard(digest)
            self.cache._cond.notify_all()

    # ---------------------------------------------------------------- publish

    def publish(self, job, frame, epoch):
        """Atomically create the job with all frames and blobs."""
        cache = self.cache
        with cache._cond:
            if frame > MAX_FRAME or not 0 <= epoch <= MAX_EPOCH:
                raise FrameError(400, 'invalid_bundle')
            # Frames cannot sit beyond the imported checkpoint.
            if any(frame_no > frame for frame_no, *_ in self.records):
                raise FrameError(400, 'invalid_bundle')
            # Re-check every limit at the publish instant against the node's
            # current state; ordinary traffic may have raced the import.
            if job in {j for (j, _f) in cache._frames} or \
                    cache.checkpoint_lookup(job) is not None:
                raise FrameError(409, 'job_exists')
            distinct_keys = len(cache._frames.keys() | cache._uploads.keys())
            if distinct_keys + len(self.records) > MAX_FRAME_KEYS:
                raise FrameError(507, 'bundle_capacity')
            with closing(cache._connect()) as conn:
                try:
                    conn.execute('BEGIN IMMEDIATE')
                    job_count = conn.execute(
                        'SELECT count(*) FROM state').fetchone()[0]
                    if job_count + 1 > MAX_ROWS:
                        raise FrameError(507, 'bundle_capacity')
                    # The ordinary write that wins the name race is visible in
                    # the authoritative table inside this same transaction.
                    if conn.execute(
                            'SELECT 1 FROM state WHERE job=?',
                            (job,)).fetchone() is not None:
                        raise FrameError(409, 'job_exists')
                    new_blobs = []
                    healed = set()       # damaged digests already replaced
                    replaced = []        # (blob path, spool path) for rollback
                    for _frame_no, length, digest, token in self.records:
                        if digest in self.repairs and \
                                self.repairs[digest] == token:
                            if digest in healed:
                                # Another record of the same shared body: its
                                # blob was already replaced above; only its
                                # frame row is still inserted below.
                                continue
                            # First record restoring a damaged body: replace
                            # the damaged payload while keeping its blob row,
                            # size and charge.  The damage marker is cleared in
                            # the same transaction that creates the new job,
                            # so the heal and the import take effect together.
                            _d, _s, stage_path = self.spooled[token]
                            handle = self.stage_files.get(token)
                            cache._replace_blob_locked(
                                digest, length, stage_path, handle)
                            replaced.append((cache.blob_dir / digest,
                                             stage_path))
                            conn.execute(
                                'DELETE FROM frame_damage WHERE digest=?',
                                (digest,))
                            healed.add(digest)
                            continue
                        if digest in cache._blobs or \
                                conn.execute(
                                    'SELECT 1 FROM blobs WHERE digest=?',
                                    (digest,)).fetchone() is not None:
                            # Content already stored (or a duplicate record of
                            # a digest this same import just handled): discard
                            # the duplicate spool instead of orphaning bytes.
                            if token is not None and \
                                    token not in self.repairs.values():
                                _d, _s, stage_path = self.spooled[token]
                                cache._best_effort_unlink(stage_path)
                            continue
                        _d, _size, stage_path = self.spooled[token]
                        handle = self.stage_files.get(token)
                        # Medium-aware publication: a cutover may have moved
                        # the active medium while this bundle was streaming.
                        published = cache._publish_stage_file(
                            digest, length, stage_path, handle)
                        if published:
                            blob_path = cache.blob_dir / digest
                            replaced.append((blob_path, stage_path))
                            cache._blobs[digest] = length
                            new_blobs.append((digest, length))
                    cache._fsync_dir(cache.blob_dir)
                    conn.execute('INSERT INTO state VALUES (?, ?, ?)',
                                 (job, frame, epoch))
                    conn.executemany('INSERT INTO blobs VALUES (?, ?)',
                                     new_blobs)
                    conn.executemany(
                        'INSERT INTO frames VALUES (?, ?, ?)',
                        ((job, frame_no, digest)
                         for frame_no, _length, digest, _token in self.records))
                    conn.commit()
                except Exception:
                    conn.rollback()
                    # Undo every rename so a failed publish leaves no blob
                    # outside the staging area and no uncharged payload.
                    replaced_digests = set()
                    for blob_path, stage_path in reversed(replaced):
                        try:
                            os.replace(blob_path, stage_path)
                        except OSError:
                            replaced_digests.add(blob_path.name)
                    for digest in replaced_digests:
                        # New blobs never made it into the database; a repaired
                        # blob's row still exists, so only pop the former.
                        if digest not in self.repairs:
                            cache._blobs.pop(digest, None)
                    raise
            # Commit succeeded: publish the in-memory view and drop all
            # import-only state.  Pins on now-registered content are no
            # longer needed because the registration itself keeps it alive.
            for token, (_digest, _size, stage_path) in self.spooled.items():
                cache._bundle_staging.pop(token, None)
            for handle in list(self.stage_files.values()):
                if not handle.closed:
                    handle.close()
            self.stage_files.clear()
            cache._bundle_pins.clear()
            # The healed bodies become healthy at the same instant as the
            # new job's frames become visible (same committed transaction).
            for digest in self.repairs:
                cache._damaged.discard(digest)
                cache._repairs.discard(digest)
            cache._frames.update(
                {(job, frame_no): digest
                 for frame_no, _length, digest, _token in self.records})
            cache._bundle_busy = False
            cache._cond.notify_all()
            self.spooled = {}
            self.pins = {}
            self.repairs = {}
            return len(self.records)
