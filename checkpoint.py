"""Monotonic renderer checkpoints and an online store cutover gateway.

Each job carries a generation (epoch).  Epoch 0 is the original
generation: ``PUT /jobs/<id>`` may still submit ``{"frame": n}`` or
``{"frame": n, "epoch": 0}``.  A successful ``POST /handoff/<id>`` with the
current epoch advances the job to the next epoch (0..255) and returns the
checkpoint that was authoritative at the handoff instant.  Afterwards every
write must name the current epoch; writes with a missing or stale epoch are
rejected with HTTP 409 ``stale_epoch`` so a late old-worker write can never
cover the handoff successor's progress.

The gateway keeps its routing lock only for control-plane transitions
(mirror/promote/handoff).  Job reads and writes run on independent worker
threads without that lock, so a storage node that pauses one write cannot
block reads or handoffs for other jobs.
"""
import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
from tempfile import NamedTemporaryFile
from threading import Condition, Lock

# Allow launching the script by absolute path (including ``python -I`` from a
# test harness) so the lazy ``frame_cache`` / ``shot_bundle`` imports resolve
# next to this file.  When imported as a module this is already on the path.
sys.path.insert(0, str(Path(__file__).resolve().parent))

JOB = re.compile(r'[a-zA-Z0-9_-]{1,64}')
MAX_ROWS = 4096
MAX_BODY = 1 << 20
MAX_FRAME = (1 << 63) - 1
MAX_EPOCH = 255

# Upstream calls bound a truly dead node, but the acceptance harness may hold
# a gated write's reply for the duration of a handoff interleaving.  The
# paused call must never serialize other traffic (the gateway does not hold
# its routing lock across data-plane calls); a generous timeout lets an
# already-committed old write deliver its original success when its gate is
# released.
try:
    UPSTREAM_TIMEOUT = float(os.environ.get('CHECKPOINT_UPSTREAM_TIMEOUT', '120'))
except ValueError:
    UPSTREAM_TIMEOUT = 120.0


class Rejected(ValueError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def progress(value):
    if type(value) is not int or not 0 <= value <= MAX_FRAME:
        raise Rejected(400, 'invalid frame number')
    return value


def epoch(value):
    if type(value) is not int or not 0 <= value <= MAX_EPOCH:
        raise Rejected(400, 'invalid epoch')
    return value


def parse_job_body(body):
    """Validate a ``PUT /jobs/<job>`` body.

    Returns ``(frame, submitted_epoch)`` where ``submitted_epoch`` is ``None``
    when the legacy frame-only form was used.
    """
    if type(body) is not dict or 'frame' not in body or not set(body) <= {'frame', 'epoch'}:
        raise Rejected(400, 'expected a frame field')
    frame = progress(body['frame'])
    submitted = epoch(body['epoch']) if 'epoch' in body else None
    return frame, submitted


def parse_handoff_body(body):
    if type(body) is not dict or 'epoch' not in body:
        raise Rejected(400, 'invalid epoch')
    return epoch(body['epoch'])


def snapshot_value(value):
    """A snapshot cell is either a bare frame (epoch 0) or a full state."""
    if type(value) is int:
        return progress(value), 0
    if type(value) is dict and 'frame' in value and set(value) <= {'frame', 'epoch'}:
        frame = progress(value['frame'])
        generation = epoch(value['epoch']) if 'epoch' in value else 0
        return frame, generation
    raise Rejected(400, 'invalid snapshot')


def job_path(path):
    prefix = '/jobs/'
    if not path.startswith(prefix) or not JOB.fullmatch(path[len(prefix):]):
        raise Rejected(404, 'unknown endpoint')
    return path[len(prefix):]


def handoff_path(path):
    prefix = '/handoff/'
    if not path.startswith(prefix) or not JOB.fullmatch(path[len(prefix):]):
        raise Rejected(404, 'unknown endpoint')
    return path[len(prefix):]


def lookup_state(conn, job):
    row = conn.execute('SELECT frame, epoch FROM state WHERE job=?', (job,)).fetchone()
    return (row[0], row[1]) if row else None


class Node:
    def __init__(self, path, frame_dir=None, frame_budget=None,
                 frame_next_dir=None):
        self.path = path
        self.frame_cache = None
        with closing(self.connect()) as conn, conn:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('CREATE TABLE IF NOT EXISTS state ('
                         'job TEXT PRIMARY KEY, frame INTEGER NOT NULL, '
                         'epoch INTEGER NOT NULL DEFAULT 0)')
            columns = {row[1] for row in conn.execute('PRAGMA table_info(state)')}
            if 'epoch' not in columns:
                # Database files created by the pre-handoff schema.
                conn.execute('ALTER TABLE state ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0')
        if frame_dir is not None:
            from frame_cache import FrameCache
            self.frame_cache = FrameCache(frame_dir, frame_budget,
                                          self.checkpoint_frame, self.path,
                                          next_dir=frame_next_dir)

    def checkpoint_frame(self, job):
        """Current checkpoint for a job, or None when the job is unknown."""
        with closing(self.connect()) as conn:
            row = conn.execute('SELECT frame FROM state WHERE job=?',
                               (job,)).fetchone()
            return row[0] if row else None

    def connect(self):
        return sqlite3.connect(self.path, timeout=3)

    def dispatch(self, method, path, body):
        with closing(self.connect()) as conn, conn:
            if path == '/snapshot' and method == 'GET':
                return dict(conn.execute('SELECT job, frame FROM state'))
            if path == '/snapshot-state' and method == 'GET':
                return {job: {'frame': frame, 'epoch': generation}
                        for job, frame, generation in conn.execute(
                            'SELECT job, frame, epoch FROM state')}
            if path == '/snapshot' and method == 'PUT':
                if (type(body) is not dict or len(body) > MAX_ROWS
                        or any(not JOB.fullmatch(key) for key in body)):
                    raise Rejected(400, 'invalid snapshot')
                rows = []
                for key, value in body.items():
                    frame, generation = snapshot_value(value)
                    rows.append((key, frame, generation))
                conn.execute('DELETE FROM state')
                conn.executemany('INSERT INTO state VALUES (?, ?, ?)', rows)
                return {'jobs': len(rows)}
            if path.startswith('/handoff/'):
                job = handoff_path(path)
                if method == 'GET':
                    state = lookup_state(conn, job)
                    if state is None:
                        raise Rejected(404, 'unknown job')
                    frame, generation = state
                    return {'epoch': generation, 'frame': frame}
                if method != 'POST':
                    raise Rejected(405, 'method unavailable')
                requested = parse_handoff_body(body)
                conn.execute('BEGIN IMMEDIATE')
                state = lookup_state(conn, job)
                if state is None:
                    raise Rejected(404, 'unknown job')
                frame, current = state
                if requested != current:
                    raise Rejected(409, 'stale_epoch')
                if current >= MAX_EPOCH:
                    raise Rejected(409, 'epoch_limit')
                next_epoch = current + 1
                conn.execute('UPDATE state SET epoch=? WHERE job=?', (next_epoch, job))
                return {'epoch': next_epoch, 'frame': frame}
            job = job_path(path)
            if method == 'GET':
                state = lookup_state(conn, job)
                if state is None:
                    raise Rejected(404, 'unknown job')
                return {'frame': state[0]}
            if method != 'PUT':
                raise Rejected(405, 'method unavailable')
            frame, submitted = parse_job_body(body)
            conn.execute('BEGIN IMMEDIATE')
            state = lookup_state(conn, job)
            if state is None:
                if conn.execute('SELECT count(*) FROM state').fetchone()[0] >= MAX_ROWS:
                    raise Rejected(507, 'job capacity reached')
                if submitted is not None and submitted != 0:
                    # A generation that never existed cannot create a job.
                    raise Rejected(409, 'stale_epoch')
                conn.execute('INSERT INTO state VALUES (?, ?, ?)',
                             (job, frame, submitted if submitted is not None else 0))
                return {'frame': frame}
            before, current_epoch = state
            if submitted is None:
                # Legacy frame-only writes are only valid for epoch-0 jobs.
                if current_epoch != 0:
                    raise Rejected(409, 'stale_epoch')
            elif submitted != current_epoch:
                raise Rejected(409, 'stale_epoch')
            if frame < before:
                raise Rejected(409, 'checkpoint would move backwards')
            conn.execute('UPDATE state SET frame=? WHERE job=?', (frame, job))
            return {'frame': frame}


def request(endpoint, method, path, body=None, timeout=UPSTREAM_TIMEOUT):
    conn = HTTPConnection(endpoint, timeout=timeout)
    try:
        data = json.dumps(body).encode() if body is not None else None
        conn.request(method, path, data, {'Content-Type': 'application/json'})
        response = conn.getresponse()
        result = response.read(MAX_BODY + 1)
        if len(result) > MAX_BODY:
            raise Rejected(503, 'checkpoint node response exceeds limit')
        return response.status, json.loads(result)
    finally:
        conn.close()


def upstream(endpoint, method, path, body=None):
    try:
        status, result = request(endpoint, method, path, body)
    except (OSError, HTTPException, ValueError) as exc:
        raise Rejected(503, 'checkpoint node unavailable') from exc
    if status != 200:
        raise Rejected(status, result['error'])
    return result


class PhaseGate:
    """Reader/writer gate around routing phases.

    Data-plane requests hold a *shared* lease for their whole upstream call,
    so many writes/reads run concurrently and one request paused on a slow
    node does not block anyone else.  Routing transitions (mirror/promote)
    take the *exclusive* lease: they wait for in-flight data calls to drain
    and then block new ones while the phase is compared and atomically
    replaced.  This makes the phase flip linearizable with respect to job
    writes without serializing the data plane.
    """

    def __init__(self):
        self._cond = Condition(Lock())
        self._readers = 0
        self._writer = False

    @contextmanager
    def shared(self):
        with self._cond:
            while self._writer:
                self._cond.wait()
            self._readers += 1
        try:
            yield
        finally:
            with self._cond:
                self._readers -= 1
                if self._readers == 0:
                    self._cond.notify_all()

    @contextmanager
    def exclusive(self):
        with self._cond:
            while self._writer or self._readers:
                self._cond.wait()
            self._writer = True
        try:
            yield
        finally:
            with self._cond:
                self._writer = False
                self._cond.notify_all()


class Gateway:
    def __init__(self, old, new, phase_path):
        self.old, self.new, self.phase_path = old, new, phase_path
        # Serializes control-plane decisions only.  Data-plane requests never
        # take this lock, so a paused upstream write cannot stall reads or
        # handoffs for unrelated jobs.
        self.control_lock = Lock()
        # Coordinates data-plane leases with mirror/promote phase switches.
        self.phase_gate = PhaseGate()
        try:
            self.phase = phase_path.read_text().strip()
        except FileNotFoundError:
            self.phase = 'source'
        if self.phase not in ('source', 'dual', 'target'):
            raise ValueError('invalid persisted phase')

    def record_phase(self, phase):
        with NamedTemporaryFile(mode='w', dir=self.phase_path.parent, delete=False) as marker:
            pending = Path(marker.name)
            try:
                marker.write(phase + '\n')
                marker.close()
                os.replace(pending, self.phase_path)
            finally:
                pending.unlink(missing_ok=True)
        self.phase = phase

    def canonical_endpoint(self, phase=None):
        phase = self.phase if phase is None else phase
        return self.new if phase == 'target' else self.old

    def mirror(self):
        with self.phase_gate.exclusive():
            if self.phase == 'target':
                raise Rejected(409, 'target is already authoritative')
            snapshot = upstream(self.old, 'GET', '/snapshot-state')
            upstream(self.new, 'PUT', '/snapshot', snapshot)
            self.record_phase('dual')
            return {'phase': self.phase, 'jobs': len(snapshot)}

    def promote(self):
        with self.phase_gate.exclusive():
            if self.phase != 'dual':
                raise Rejected(409, 'mirroring is required')
            source = upstream(self.old, 'GET', '/snapshot-state')
            if source != upstream(self.new, 'GET', '/snapshot-state'):
                raise Rejected(409, 'checkpoint snapshots diverged')
            self.record_phase('target')
            return {'phase': self.phase, 'jobs': len(source)}

    def handoff(self, method, path, body):
        handoff_path(path)  # validate job id / path shape -> 404
        if method == 'GET':
            return upstream(self.canonical_endpoint(), 'GET', path)
        if method != 'POST':
            raise Rejected(405, 'method unavailable')
        # Format validation precedes the phase gate: a malformed epoch is 400
        # even while mirroring is in progress.
        requested = parse_handoff_body(body)
        with self.control_lock:
            if self.phase == 'dual':
                raise Rejected(409, 'handoff_during_mirror')
            endpoint = self.canonical_endpoint()
            return upstream(endpoint, 'POST', path, {'epoch': requested})

    def dispatch(self, method, path, body):
        if method == 'GET' and path == '/phase':
            return {'phase': self.phase}
        if method == 'POST' and path == '/mirror':
            with self.control_lock:
                return self.mirror()
        if method == 'POST' and path == '/promote':
            with self.control_lock:
                return self.promote()
        if path.startswith('/handoff/'):
            if method == 'GET':
                with self.phase_gate.shared():
                    return self.handoff(method, path, body)
            # POST handoff is a control-plane transition check and takes the
            # control lock inside handoff(); it must not take a shared lease
            # that an exclusive mirror/promote could wait on while holding
            # that same control lock.
            return self.handoff(method, path, body)

        job = job_path(path)
        if method not in ('GET', 'PUT'):
            raise Rejected(405, 'method unavailable')
        if method == 'PUT':
            parse_job_body(body)  # local format validation -> 400
        with self.phase_gate.shared():
            phase = self.phase
            canonical = self.canonical_endpoint(phase)
            result = upstream(canonical, method, path, body)
            if phase == 'dual' and method == 'PUT':
                try:
                    mirrored = upstream(self.new, method, path, body)
                    if mirrored != result:
                        raise Rejected(409, 'mirror disagreed')
                except Rejected as exc:
                    raise Rejected(503, 'source advanced; target confirmation unavailable') from exc
            return result


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.1 requires keep-alive responses to carry framing headers; every
    # response here sets Content-Length, so persistent connections (including
    # the 100-continue handshake) are safe.
    protocol_version = 'HTTP/1.1'

    def setup(self):
        # Frame uploads/downloads may deliberately stay paused by a slow
        # peer; the cache never does synchronous network IO while holding its
        # state lock, so an open-ended socket timeout cannot stall others.
        self.request.settimeout(None)
        super().setup()

    def is_frame_path(self):
        path = self.path.split('?', 1)[0]
        return path.startswith('/frames/')

    def is_bundle_path(self):
        path = self.path.split('?', 1)[0]
        return path.startswith('/shot-bundles/')

    def is_volume_path(self):
        path = self.path.split('?', 1)[0]
        return path == '/frame-volume'

    def handle_expect_100(self):
        # Frame and shot-bundle PUTs send their own 100 Continue only after
        # the cache has reserved the requested capacity (and answer an error
        # without one when it cannot).  Every other endpoint keeps the
        # standard automatic 100.
        if self.is_frame_path() or self.is_bundle_path():
            return True
        return super().handle_expect_100()

    def do_GET(self):
        cache = getattr(self.server.app, 'frame_cache', None)
        if cache is not None:
            if self.is_volume_path():
                return cache.serve_volume_get(self)
            if self.is_frame_path():
                return cache.serve_get(self)
            if self.is_bundle_path():
                return cache.serve_bundle_get(self)
        self.exchange()

    def do_PUT(self):
        cache = getattr(self.server.app, 'frame_cache', None)
        if cache is not None:
            if self.is_frame_path():
                return cache.serve_put(self)
            if self.is_bundle_path():
                return cache.serve_bundle_put(self)
        self.exchange()

    def do_PATCH(self):
        cache = getattr(self.server.app, 'frame_cache', None)
        # Local revisions exist only on a single-medium frame cache node;
        # nodes without a cache, nodes carrying a replacement medium and
        # gateways keep their original contract and route the method through
        # the ordinary JSON dispatcher (a /frames path there is 404).
        if cache is not None and self.is_frame_path() and cache.patch_enabled():
            return cache.serve_patch(self)
        self.exchange()

    def do_DELETE(self):
        cache = getattr(self.server.app, 'frame_cache', None)
        if cache is not None and self.is_frame_path():
            return cache.serve_delete(self)
        self.exchange()

    def do_POST(self):
        cache = getattr(self.server.app, 'frame_cache', None)
        if cache is not None and self.is_volume_path():
            return cache.serve_volume_post(self)
        self.exchange()

    def exchange(self):
        try:
            if self.headers.get('Transfer-Encoding'):
                raise Rejected(400, 'transfer encoding unavailable')
            length = self.headers.get('Content-Length', '0')
            if not length.isascii() or not length.isdigit() or len(length) > 8:
                raise Rejected(400, 'invalid body length')
            size = int(length)
            if size > MAX_BODY:
                raise Rejected(413, 'body exceeds limit')
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise Rejected(400, 'truncated body')
            body = json.loads(raw) if size else None
            code, response = 200, self.server.app.dispatch(self.command, self.path, body)
        except Rejected as exc:
            code, response = exc.status, {'error': str(exc)}
        except (ValueError, RecursionError):
            code, response = 400, {'error': 'invalid JSON'}
        except (OSError, sqlite3.Error):
            code, response = 503, {'error': 'checkpoint service unavailable'}
        data = json.dumps(response, separators=(',', ':')).encode()
        try:
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except OSError:
            return

    def log_message(self, _format, *args):
        pass


class FrameHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        # A slow or abandoned peer resetting a paused frame transfer is
        # expected; swallow that traceback but keep reporting other faults.
        import sys
        if isinstance(sys.exc_info()[1],
                      (ConnectionResetError, BrokenPipeError)):
            return
        super().handle_error(request, client_address)


def server(app, host, port):
    http = FrameHTTPServer((host, port), Handler)
    http.app = app
    return http


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='mode', required=True)
    node = commands.add_parser('node')
    node.add_argument('db')
    node.add_argument('--frame-dir', help='directory holding the frame cache')
    node.add_argument('--frame-budget', type=int,
                      help='frame cache disk quota in bytes (1..16 MiB)')
    node.add_argument('--frame-next-dir',
                      help='initially empty replacement medium for an online '
                           'frame-volume migration')
    gateway = commands.add_parser('gateway')
    gateway.add_argument('old')
    gateway.add_argument('new')
    gateway.add_argument('phase', type=Path)
    for command in (node, gateway):
        command.add_argument('--host', default='127.0.0.1')
        command.add_argument('--port', type=int, default=8080)
    args = parser.parse_args()
    if args.mode == 'node':
        if (args.frame_dir is None) != (args.frame_budget is None):
            parser.error('--frame-dir and --frame-budget must be given together')
        if args.frame_budget is not None and not (
                1 <= args.frame_budget <= 16 << 20):
            parser.error('--frame-budget must be between 1 byte and 16 MiB')
        if args.frame_next_dir is not None and args.frame_dir is None:
            parser.error('--frame-next-dir requires --frame-dir and '
                         '--frame-budget (an enabled frame cache)')
        if args.frame_next_dir is not None and \
                Path(args.frame_next_dir).resolve() == \
                Path(args.frame_dir).resolve():
            parser.error('--frame-next-dir must name a different directory '
                         'from --frame-dir')
        app = Node(args.db, frame_dir=args.frame_dir,
                   frame_budget=args.frame_budget,
                   frame_next_dir=args.frame_next_dir)
    else:
        app = Gateway(args.old, args.new, args.phase)
    with server(app, args.host, args.port) as http:
        http.serve_forever()


if __name__ == '__main__':
    main()
