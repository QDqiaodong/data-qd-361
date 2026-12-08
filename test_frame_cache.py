"""Tests for the disk-quota composite frame cache."""
from contextlib import contextmanager
from http.client import HTTPConnection
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread, Event
import time
import unittest

from checkpoint import Node, server

KIB = 1024
MIB = KIB * KIB


def digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def serving(app):
    with server(app, '127.0.0.1', 0) as http:
        thread = Thread(target=http.serve_forever, kwargs={'poll_interval': 0.02})
        thread.start()
        try:
            yield f'127.0.0.1:{http.server_port}'
        finally:
            http.shutdown()
            thread.join(timeout=3)


def raw_request(endpoint, method, path, headers, body=b'', slow=False):
    """Low-level request: returns (status, headers, socket) with socket open.

    With ``slow`` only the response headers are consumed; a stream gate on
    the cache then holds the server mid-download deterministically.
    """
    host, port = endpoint.split(':')
    sock = socket.create_connection((host, int(port)))
    lines = [f'{method} {path} HTTP/1.1', f'Host: {endpoint}',
             f'Content-Length: {len(body)}']
    lines.extend(f'{key}: {value}' for key, value in headers.items())
    sock.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode())
    if body:
        sock.sendall(body)
    response = b''
    limit = 256 if slow else 4096
    while b'\r\n\r\n' not in response:
        chunk = sock.recv(limit)
        if not chunk:
            break
        response += chunk
    head, _, _ = response.partition(b'\r\n\r\n')
    status = int(head.split(b'\r\n', 1)[0].split()[1])
    header_lines = head.split(b'\r\n')[1:]
    parsed = {}
    for line in header_lines:
        key, _, value = line.partition(b':')
        parsed[key.decode().lower()] = value.strip().decode()
    return status, parsed, sock


def http_call(endpoint, method, path, data=None, headers=None):
    conn = HTTPConnection(endpoint, timeout=10)
    try:
        conn.request(method, path, data, headers or {})
        response = conn.getresponse()
        payload = response.read()
        return response.status, dict(response.getheaders()), payload
    finally:
        conn.close()


def put_frame(endpoint, job, frame, data, expect=False):
    headers = {'X-Frame-SHA256': digest(data)}
    if expect:
        headers['Expect'] = '100-continue'
    return http_call(endpoint, 'PUT', f'/frames/{job}/{frame}', data, headers)


def make_node(root, budget=None):
    root = Path(root)
    if budget is None:
        budget = 16 * MIB
    return Node(root / 'checkpoints.sqlite',
                frame_dir=root / 'frames', frame_budget=budget)


def disk_usage(directory):
    """Best-effort sum of ordinary-file sizes under ``directory``.

    Files can vanish between the directory walk and the stat because the
    cache concurrently garbage-collects unreferenced blobs; a missing entry
    is simply skipped (its bytes are already released).
    """
    total = 0
    for root, _dirs, files in os.walk(directory):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except FileNotFoundError:
                continue
    return total


class StreamGate:
    """Holds a server-side download thread inside its streaming loop."""

    def __init__(self, cache):
        self.entered = Event()
        self.release = Event()
        cache.stream_gate = self

    def __call__(self, _digest, _sent, _total):
        self.entered.set()
        self.release.wait()

    def close(self, cache):
        cache.stream_gate = None


class FrameCacheTestBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node = make_node(self.root)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 10})

    def put_ok(self, job, frame, data, expect=False):
        status, _headers, payload = put_frame(self.endpoint, job, frame, data,
                                              expect=expect)
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload), {'sha256': digest(data)})

    def get_ok(self, job, frame, data):
        status, headers, payload = http_call(
            self.endpoint, 'GET', f'/frames/{job}/{frame}')
        self.assertEqual(status, 200)
        self.assertEqual(payload, data)
        self.assertEqual(headers.get('X-Frame-SHA256'), digest(data))


class FrameCacheBasicTests(FrameCacheTestBase):
    def test_put_get_delete_roundtrip(self):
        data = b'frame-8-bytes'
        self.put_ok('shot', 8, data, expect=True)
        self.get_ok('shot', 8, data)
        status, _h, body = http_call(self.endpoint, 'DELETE',
                                     '/frames/shot/8')
        self.assertEqual((status, body), (204, b''))
        status, _h, payload = http_call(self.endpoint, 'GET',
                                        '/frames/shot/8')
        self.assertEqual(status, 404)
        self.assertIn(b'frame_unavailable', payload)

    def test_put_and_get_require_checkpoint_and_job(self):
        data = b'x'
        for path in ('/frames/missing/0', '/frames/shot/11'):
            status, _h, payload = http_call(
                self.endpoint, 'PUT', path, data,
                {'X-Frame-SHA256': digest(data)})
            self.assertEqual(status, 404, path)
            self.assertIn(b'frame_unavailable', payload)
            status, _h, payload = http_call(self.endpoint, 'GET', path)
            self.assertEqual(status, 404, path)
        # Advancing the checkpoint makes the frame admissible.
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 11})
        self.put_ok('shot', 11, data)
        self.get_ok('shot', 11, data)

    def test_frame_zero_and_non_padded_paths(self):
        self.put_ok('shot', 0, b'zero')
        self.get_ok('shot', 0, b'zero')
        # Leading zeros are not the canonical spelling and are rejected.
        status, _h, _p = http_call(
            self.endpoint, 'GET', '/frames/shot/08')
        self.assertEqual(status, 400)

    def test_invalid_inputs_are_400(self):
        data = b'x' * 4
        good = {'X-Frame-SHA256': digest(data)}
        bad_digest = dict(good, **{'X-Frame-SHA256': 'ABC' + '0' * 61})
        status, _h, _p = http_call(self.endpoint, 'PUT', '/frames/shot/1',
                                   data, bad_digest)
        self.assertEqual(status, 400)
        # No digest header at all.
        status, _h, _p = http_call(self.endpoint, 'PUT', '/frames/shot/1',
                                   data)
        self.assertEqual(status, 400)
        for path in ('/frames/shot', '/frames/shot/',
                     '/frames/shot/1/2', '/frames/bad.job/1',
                     '/frames/shot/-1', '/frames/shot/1x'):
            status, _h, _p = http_call(
                self.endpoint, 'PUT', path, data, good)
            self.assertEqual(status, 400, path)

    def test_body_limits(self):
        tiny = b''
        conn = HTTPConnection(self.endpoint, timeout=10)
        conn.request('PUT', '/frames/shot/1', tiny,
                     {'X-Frame-SHA256': digest(tiny),
                      'Content-Length': '0'})
        self.assertEqual(conn.getresponse().status, 400)
        conn.close()
        oversized = b'y' * (MIB + 1)
        conn = HTTPConnection(self.endpoint, timeout=10)
        conn.request('PUT', '/frames/shot/1', oversized,
                     {'X-Frame-SHA256': digest(oversized)})
        self.assertEqual(conn.getresponse().status, 400)
        conn.close()

    def test_digest_mismatch_conflict_and_busy(self):
        first = b'first content'
        second = b'second content'
        self.put_ok('shot', 1, first)
        # Wrong digest for the same bytes.
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/frames/shot/2', first,
            {'X-Frame-SHA256': digest(second)})
        self.assertEqual(status, 422)
        self.assertIn(b'frame_digest_mismatch', payload)
        # Different content under an existing key.
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/frames/shot/1', second,
            {'X-Frame-SHA256': digest(second)})
        self.assertEqual(status, 409)
        self.assertIn(b'frame_conflict', payload)
        # Same content under the same key still succeeds.
        self.put_ok('shot', 1, first)
        # A second PUT while one is in flight gets frame_busy.
        host, port = self.endpoint.split(':')
        holder = socket.create_connection((host, int(port)))
        holder.sendall(
            (f'PUT /frames/shot/3 HTTP/1.1\r\nHost: {self.endpoint}\r\n'
             f'Content-Length: {len(second)}\r\n'
             f'X-Frame-SHA256: {digest(second)}\r\n'
             f'Expect: 100-continue\r\n\r\n').encode())
        self.assertIn(b'100 Continue', holder.recv(1024))
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/frames/shot/3', second,
            {'X-Frame-SHA256': digest(second)})
        self.assertEqual(status, 409)
        self.assertIn(b'frame_busy', payload)
        status, _h, payload = http_call(self.endpoint, 'DELETE',
                                        '/frames/shot/3')
        self.assertEqual(status, 409)
        self.assertIn(b'frame_busy', payload)
        holder.sendall(second)
        holder.recv(4096)
        holder.close()
        self.get_ok('shot', 3, second)

    def test_100_continue_ordering_and_507_before_body(self):
        # A dedicated node with a 1 MiB budget: the first MiB-sized upload
        # fills it completely.
        tight_root = Path(self.enterContext(TemporaryDirectory()))
        tight_node = make_node(tight_root, budget=MIB)
        with serving(tight_node) as endpoint:
            tight_node.dispatch('PUT', '/jobs/shot', {'frame': 10})
            full = MIB
            data = b'q' * full
            host, port = endpoint.split(':')
            sock = socket.create_connection((host, int(port)))
            sock.sendall(
                (f'PUT /frames/shot/4 HTTP/1.1\r\nHost: {endpoint}\r\n'
                 f'Content-Length: {full}\r\n'
                 f'X-Frame-SHA256: {digest(data)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = sock.recv(1024)
            self.assertIn(b'100 Continue', reply)
            sock.sendall(data)
            final = b''
            while b'\r\n\r\n' not in final:
                final += sock.recv(4096)
            self.assertIn(b' 200 ', final)
            sock.close()
            # The budget is exhausted: the next upload is refused with 507
            # before any 100 Continue and without reading its body.
            other = b'r' * full
            sock = socket.create_connection((host, int(port)))
            sock.sendall(
                (f'PUT /frames/shot/5 HTTP/1.1\r\nHost: {endpoint}\r\n'
                 f'Content-Length: {full}\r\n'
                 f'X-Frame-SHA256: {digest(other)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = b''
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and \
                    b'frame_capacity' not in reply:
                reply += sock.recv(4096)
            self.assertIn(b' 507 ', reply)
            self.assertIn(b'frame_capacity', reply)
            self.assertNotIn(b'100 Continue', reply)
            sock.close()


class FrameCacheQuotaTests(FrameCacheTestBase):
    def setUp(self):
        super().setUp()
        # Recreate the node with the tight budget used by these tests.
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node = make_node(self.root, budget=1536 * KIB)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 10})

    def test_dedup_counts_once_and_reuses_freed_space(self):
        size = 512 * KIB
        contents = [bytes([i]) * size for i in (1, 2, 3)]
        for index, data in enumerate(contents):
            self.put_ok('shot', index + 1, data)
        self.assertEqual(disk_usage(self.root / 'frames'), 3 * size)
        # Identical content under another key occupies no extra capacity.
        self.put_ok('shot', 4, contents[0])
        self.assertEqual(disk_usage(self.root / 'frames'), 3 * size)
        # A fourth distinct content cannot fit.
        extra = b'z' * size
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/frames/shot/5', extra,
            {'X-Frame-SHA256': digest(extra)})
        self.assertEqual(status, 507)
        self.assertIn(b'frame_capacity', payload)
        # Freeing non-adjacent frames makes room for content that fits.
        for frame in (1, 4):
            http_call(self.endpoint, 'DELETE', f'/frames/shot/{frame}')
        self.put_ok('shot', 5, contents[0])
        self.assertEqual(disk_usage(self.root / 'frames'), 3 * size)

    def test_acceptance_scenario_paused_download_pins_bytes(self):
        size = 512 * KIB
        first, middle, third = (bytes([i]) * size for i in (1, 2, 3))
        self.put_ok('shot', 1, first)
        self.put_ok('shot', 2, middle)
        self.put_ok('shot', 3, third)
        # Start a download of the first content and keep it paused via a
        # deterministic gate inside the server's streaming loop.
        gate = StreamGate(self.node.frame_cache)
        _status, _headers, paused = raw_request(
            self.endpoint, 'GET', '/frames/shot/1', {}, slow=True)
        try:
            self.assertTrue(gate.entered.wait(5))
            self.assertTrue(self.node.frame_cache._readers)
            # Delete the registration: new readers see 404 immediately.
            status, _h, _p = http_call(self.endpoint, 'DELETE',
                                       '/frames/shot/1')
            self.assertEqual(status, 204)
            status, _h, payload = http_call(self.endpoint, 'GET',
                                            '/frames/shot/1')
            self.assertEqual((status,), (404,))
            self.assertIn(b'frame_unavailable', payload)
            # Another key may register the same content while the old download
            # is still open, because the deduplicated blob stays in place.
            self.put_ok('shot', 4, first)
            # Delete the third content and the duplicate registration; the
            # first content stays pinned by the paused download, so 768 KiB
            # still cannot be admitted.
            http_call(self.endpoint, 'DELETE', '/frames/shot/3')
            http_call(self.endpoint, 'DELETE', '/frames/shot/4')
            big = b'w' * (768 * KIB)
            status, _h, payload = http_call(
                self.endpoint, 'PUT', '/frames/shot/5', big,
                {'X-Frame-SHA256': digest(big)})
            self.assertEqual(status, 507)
            self.assertIn(b'frame_capacity', payload)
            # Release the server-side gate, then drain the original bytes.
            gate.release.set()
            received = b''
            while len(received) < size:
                chunk = paused.recv(64 * KIB)
                self.assertTrue(chunk)
                received += chunk
            self.assertEqual(received, first)
        finally:
            paused.close()
            gate.close(self.node.frame_cache)
        # Now 768 KiB fits (first content reclaimed), and the middle frame is
        # still fully readable.
        self.put_ok('shot', 5, big)
        self.get_ok('shot', 2, middle)
        self.assertEqual(disk_usage(self.root / 'frames'), size + len(big))

    def test_approved_upload_holds_reservation(self):
        data = b'a' * (1000 * KIB)
        host, port = self.endpoint.split(':')
        holder = socket.create_connection((host, int(port)))
        holder.sendall(
            (f'PUT /frames/shot/7 HTTP/1.1\r\nHost: {self.endpoint}\r\n'
             f'Content-Length: {len(data)}\r\n'
             f'X-Frame-SHA256: {digest(data)}\r\n'
             f'Expect: 100-continue\r\n\r\n').encode())
        self.assertIn(b'100 Continue', holder.recv(1024))
        holder.sendall(data[:512 * KIB])  # upload stays open
        # The reservation makes anything too big fail before its body.
        other = b'b' * (700 * KIB)
        status, _h, _p = http_call(
            self.endpoint, 'PUT', '/frames/shot/8', other,
            {'X-Frame-SHA256': digest(other)})
        self.assertEqual(status, 507)
        holder.sendall(data[512 * KIB:])
        self.assertIn(b' 200 ', holder.recv(4096))
        holder.close()
        self.get_ok('shot', 7, data)

    def test_frame_key_cap(self):
        self.node.dispatch('PUT', '/jobs/bulk', {'frame': 5000})
        data = b'k'
        cap = 4096
        for frame in range(cap):
            self.put_ok('bulk', frame, data)
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/frames/bulk/4096', data,
            {'X-Frame-SHA256': digest(data)})
        self.assertEqual(status, 507)
        self.assertIn(b'frame_capacity', payload)
        # A deleted key frees a slot.
        http_call(self.endpoint, 'DELETE', '/frames/bulk/0')
        self.put_ok('bulk', 4096, data)


class FrameCacheStressTests(FrameCacheTestBase):
    def setUp(self):
        super().setUp()
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node = make_node(self.root, budget=256 * KIB)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/j', {'frame': 1000})

    def test_concurrent_mix_never_exceeds_budget(self):
        from concurrent.futures import ThreadPoolExecutor
        budget = 256 * KIB
        frame_dir = self.root / 'frames'
        # A handful of distinct payloads, all small, with heavy duplication.
        payloads = [bytes([i]) * (16 * KIB) for i in range(8)]
        allowed = {200, 204, 404, 409, 507}
        errors = []

        def worker(worker_id):
            for step in range(60):
                frame = (worker_id * 7 + step) % 200
                data = payloads[(worker_id + step) % len(payloads)]
                action = (worker_id + step) % 4
                try:
                    if action == 0:
                        status, _h, _p = put_frame(self.endpoint, 'j', frame,
                                                   data)
                    elif action == 1:
                        status, _h, _p = http_call(
                            self.endpoint, 'GET', f'/frames/j/{frame}')
                    elif action == 2:
                        status, _h, _p = http_call(
                            self.endpoint, 'DELETE', f'/frames/j/{frame}')
                    else:
                        status, _h, _p = put_frame(
                            self.endpoint, 'j', frame, data, expect=True)
                    if status not in allowed:
                        errors.append((worker_id, step, status))
                    # The hard quota invariant on ordinary files, including
                    # open staging files.
                    if disk_usage(frame_dir) > budget:
                        errors.append(('quota', worker_id, step))
                except OSError as exc:
                    errors.append((worker_id, step, repr(exc)))

        with ThreadPoolExecutor(max_workers=12) as pool:
            list(pool.map(worker, range(12)))
        self.assertEqual(errors, [])
        # Every still-registered frame returns exactly its stored bytes.
        for (job, frame), frame_digest in \
                list(self.node.frame_cache._frames.items()):
            status, _h, payload = http_call(
                self.endpoint, 'GET', f'/frames/{job}/{frame}')
            self.assertEqual(status, 200)
            self.assertEqual(digest(payload), frame_digest)
        self.assertLessEqual(disk_usage(frame_dir), budget)

    def test_reservation_accounting_always_within_budget(self):
        cache = self.node.frame_cache
        # Directly exercise the internal invariant under the state lock.
        with cache._cond:
            self.assertLessEqual(cache._used_locked(), cache.budget)
        data = b'm' * (64 * KIB)
        for frame in range(4):
            self.assertEqual(
                put_frame(self.endpoint, 'j', frame, data)[0], 200)
        with cache._cond:
            self.assertLessEqual(cache._used_locked(), cache.budget)
            # Identical content is charged exactly once.
            self.assertEqual(len(cache._blobs), 1)
            self.assertEqual(cache._used_locked(), 64 * KIB)



class FrameCachePauseTests(FrameCacheTestBase):
    def test_paused_upload_does_not_block_other_operations(self):
        data = b'paused-bytes'
        host, port = self.endpoint.split(':')
        holder = socket.create_connection((host, int(port)))
        holder.sendall(
            (f'PUT /frames/shot/9 HTTP/1.1\r\nHost: {self.endpoint}\r\n'
             f'Content-Length: {len(data)}\r\n'
             f'X-Frame-SHA256: {digest(data)}\r\n\r\n').encode())
        try:
            ready = Event()

            def checkpoint_traffic():
                ready.set()
                result = self.node.dispatch('PUT', '/jobs/shot',
                                            {'frame': 11})
                return result

            thread = Thread(target=checkpoint_traffic)
            thread.start()
            self.assertTrue(ready.wait(2))
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
            self.put_ok('shot', 10, b'other')
            self.get_ok('shot', 10, b'other')
        finally:
            holder.sendall(data)
            holder.recv(4096)
            holder.close()

    def test_paused_download_does_not_block_other_operations(self):
        data = b'download-me' * 100
        self.put_ok('shot', 6, data)
        gate = StreamGate(self.node.frame_cache)
        _status, _headers, paused = raw_request(
            self.endpoint, 'GET', '/frames/shot/6', {}, slow=True)
        try:
            self.assertTrue(gate.entered.wait(5))
            self.put_ok('shot', 7, b'parallel')
            self.get_ok('shot', 7, b'parallel')
            self.assertEqual(
                self.node.dispatch('GET', '/jobs/shot', None),
                {'frame': 10})
        finally:
            gate.release.set()
            paused.close()
            gate.close(self.node.frame_cache)


class FrameCacheRecoveryTests(FrameCacheTestBase):
    def test_reopen_keeps_committed_frames_and_drops_staging(self):
        first = b'persisted content'
        second = b'another persisted'
        self.put_ok('shot', 1, first)
        self.put_ok('shot', 2, second)
        # Simulate an interrupted first upload: leave a staging file behind.
        stage_dir = self.root / 'frames' / 'staging'
        (stage_dir / 'orphan.tmp').write_bytes(b'partial' * 10)
        reopened = make_node(self.root)
        with serving(reopened) as endpoint:
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frames/shot/1')
            self.assertEqual((status, payload), (200, first))
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frames/shot/2')
            self.assertEqual((status, payload), (200, second))
            self.assertEqual(list(stage_dir.iterdir()), [])
            # Reclaimed staging capacity is reusable.
            status, _h, _p = put_frame(endpoint, 'shot', 3,
                                       b'x' * (512 * KIB))
            self.assertEqual(status, 200)
        # The frame directory holds only payloads and stays inside budget.
        self.assertLessEqual(disk_usage(self.root / 'frames'), 16 * MIB)

    def _start_kill_node(self, root, port):
        # The child is deliberately SIGKILLed mid-upload, so its open blob
        # files never close; keep its stderr off a parent-owned pipe (its GC
        # warnings would otherwise surface here) while still capturing
        # startup failures in a file we can read.
        error_log = root / 'server.err'
        err = open(error_log, 'wb')
        process = subprocess.Popen(
            [sys.executable, '-B', '-I',
             '-W', 'ignore::ResourceWarning',
             str(Path.cwd() / 'frame_server.py'),
             str(root / 'checkpoints.sqlite'), str(root / 'frames'),
             str(1536 * KIB), str(port)],
            cwd=Path.cwd(), stdout=subprocess.PIPE, stderr=err,
            close_fds=True)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            line = process.stdout.readline()
            if line.startswith(b'ready '):
                return process, err
            if process.poll() is not None:
                err.close()
                raise AssertionError(error_log.read_text())
            time.sleep(0.02)
        process.kill()
        err.close()
        raise TimeoutError('frame server did not start')

    def test_forced_kill_mid_upload_recovers_capacity_and_frames(self):
        root = self.root / 'kill'
        root.mkdir()
        port = 0
        # Pick a free ephemeral port ourselves.
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        process, err = self._start_kill_node(root, port)
        endpoint = f'127.0.0.1:{port}'
        sock = None
        try:
            from checkpoint import request
            self.assertEqual(request(endpoint, 'PUT', '/jobs/shot',
                                     {'frame': 20})[0], 200)
            done_a = b'A' * (512 * KIB)
            done_b = b'B' * (512 * KIB)
            self.assertEqual(put_frame(endpoint, 'shot', 1, done_a)[0], 200)
            self.assertEqual(put_frame(endpoint, 'shot', 2, done_b)[0], 200)
            # A third upload gets its 100 Continue, sends only part, then the
            # node is forcibly killed.
            partial = b'C' * (512 * KIB)
            host, tcp_port = endpoint.split(':')
            sock = socket.create_connection((host, int(tcp_port)))
            sock.sendall(
                (f'PUT /frames/shot/3 HTTP/1.1\r\nHost: {endpoint}\r\n'
                 f'Content-Length: {len(partial)}\r\n'
                 f'X-Frame-SHA256: {digest(partial)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            self.assertIn(b'100 Continue', sock.recv(1024))
            sock.sendall(partial[:128 * KIB])
            sock.close()
            sock = None
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if sock is not None:
                sock.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()
        # Reopen with the same database and frame directory.
        reopened, reopened_err = self._start_kill_node(root, port)
        try:
            status, _h, payload = http_call(
                f'127.0.0.1:{port}', 'GET', '/frames/shot/1')
            self.assertEqual((status, payload), (200, done_a))
            status, _h, payload = http_call(
                f'127.0.0.1:{port}', 'GET', '/frames/shot/2')
            self.assertEqual((status, payload), (200, done_b))
            status, _h, payload = http_call(
                f'127.0.0.1:{port}', 'GET', '/frames/shot/3')
            self.assertEqual(status, 404)
            # The interrupted upload left no readable frame and its capacity
            # is reusable: 512 KiB of new content fits exactly.
            status, _h, _p = put_frame(f'127.0.0.1:{port}', 'shot', 4,
                                       b'D' * (512 * KIB))
            self.assertEqual(status, 200)
            self.assertEqual(list((root / 'frames' / 'staging').iterdir()), [])
        finally:
            reopened.send_signal(signal.SIGTERM)
            reopened.wait(timeout=10)
            reopened_err.close()


if __name__ == '__main__':
    unittest.main()
