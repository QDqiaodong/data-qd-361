"""Tests for online frame-volume (medium) migration.

A cache node configured with ``--frame-next-dir DIR`` can move every
confirmed frame blob from the original medium onto an initially empty
replacement medium while the node keeps serving traffic.  ``GET
/frame-volume`` reports ``current`` until the cutover is durably committed
and ``next`` afterwards; ``POST /frame-volume`` runs the migration and is
idempotent once complete, answers 409 ``volume_busy`` for a concurrent
trigger and 503 ``volume_unavailable`` when the replacement medium cannot be
used.

These tests also exercise the hard transfer invariants from the acceptance
scenario: slow frame/bundle downloads and approved-but-partial uploads that
cross the cutover and survive the original medium being detached, the
per-medium budget cap during migration, and forced-kill recovery with the
original options and with only the new medium plus the shared database.
"""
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
from threading import Event, Thread, Lock
import time
import unittest

from checkpoint import Node, Gateway, server

PROJECT = Path(__file__).resolve().parent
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
            thread.join(timeout=5)


def http_call(endpoint, method, path, data=None, headers=None, timeout=15):
    conn = HTTPConnection(endpoint, timeout=timeout)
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


def make_volume_node(root, budget=2 * MIB, next_name='next/frames',
                     cur_name='cur/frames'):
    root = Path(root)
    cur_dir = root / cur_name
    next_dir = root / next_name
    cur_dir.mkdir(parents=True, exist_ok=True)
    next_dir.mkdir(parents=True, exist_ok=True)
    node = Node(root / 'checkpoints.sqlite',
                frame_dir=cur_dir, frame_budget=budget,
                frame_next_dir=next_dir)
    return node, cur_dir, next_dir


def disk_usage(directory):
    total = 0
    for root_dir, _dirs, files in os.walk(directory):
        for name in files:
            try:
                total += (Path(root_dir) / name).stat().st_size
            except FileNotFoundError:
                continue
    return total


def free_port():
    probe = socket.socket()
    probe.bind(('127.0.0.1', 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def raw_request_socket(endpoint, method, path, headers=None, body=b'',
                       content_length=None):
    host, port = endpoint.split(':')
    sock = socket.create_connection((host, int(port)))
    if content_length is None:
        content_length = len(body)
    lines = [f'{method} {path} HTTP/1.1', f'Host: {endpoint}',
             f'Content-Length: {content_length}']
    lines.extend(f'{key}: {value}' for key, value in (headers or {}).items())
    sock.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode())
    if body:
        sock.sendall(body)
    return sock


def read_headers(sock):
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b'\r\n\r\n')
    status = int(head.split(b'\r\n', 1)[0].split()[1])
    headers = {}
    for line in head.split(b'\r\n')[1:]:
        key, _, value = line.partition(b':')
        headers[key.decode().lower()] = value.strip().decode()
    return status, headers, rest


def read_full_response(sock, timeout=20):
    sock.settimeout(timeout)
    buf = b''
    while b'\r\n\r\n' not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b'\r\n\r\n')
    status = int(head.split(b'\r\n', 1)[0].split()[1])
    headers = {}
    for line in head.split(b'\r\n')[1:]:
        key, _, value = line.partition(b':')
        headers[key.decode().lower()] = value.strip().decode()
    length = int(headers.get('content-length', '0'))
    body = rest
    while len(body) < length:
        chunk = sock.recv(64 * KIB)
        if not chunk:
            break
        body += chunk
    return status, headers, body[:length]


def read_100(sock):
    sock.settimeout(10)
    reply = b''
    while b'\r\n\r\n' not in reply:
        chunk = sock.recv(1024)
        if not chunk:
            break
        reply += chunk
    return b'100 Continue' in reply, reply


def drain_until(sock, prefix, length):
    data = prefix
    sock.settimeout(20)
    while len(data) < length:
        chunk = sock.recv(min(64 * KIB, length - len(data)))
        if not chunk:
            break
        data += chunk
    return data


def encode_bundle(frame, epoch, records):
    from struct import Struct
    header = Struct('>4sBQBHI')
    record = Struct('>QQ32s')
    out = bytearray(header.pack(b'SHOT', 1, frame, epoch, 0, len(records)))
    for frame_no, payload in records:
        out += record.pack(frame_no, len(payload),
                           hashlib.sha256(payload).digest())
        out += payload
    return bytes(out)


def parse_bundle(blob):
    from struct import unpack
    _magic, _version, frame, epoch, _reserved, count = unpack(
        '>4sBQBHI', blob[:20])
    offset = 20
    records = {}
    for _ in range(count):
        rec_frame, length, digest_raw = unpack(
            '>QQ32s', blob[offset:offset + 48])
        offset += 48
        payload = blob[offset:offset + length]
        offset += length
        assert hashlib.sha256(payload).digest() == digest_raw
        records[rec_frame] = payload
    assert offset == len(blob)
    return frame, epoch, records


class ParkingStreamGate:
    """Holds every streaming download call until release is set."""

    def __init__(self, cache, expected_calls=2):
        self.reached = [Event() for _ in range(expected_calls)]
        self.release = Event()
        self._lock = Lock()
        self.count = 0
        cache.stream_gate = self

    def __call__(self, _digest, _sent, _total):
        with self._lock:
            index = self.count
            self.count += 1
            if index < len(self.reached):
                self.reached[index].set()
        self.release.wait()

    def close(self, cache):
        cache.stream_gate = None


class RoundGate:
    """Parks a migration at its round hook until ``release`` is set."""

    def __init__(self, cache):
        self.round_entered = Event()
        self.copied = []
        self._lock = Lock()
        self.release = Event()
        cache.volume_gate = self

    def __call__(self, event, *args):
        if event == 'round':
            self.round_entered.set()
            self.release.wait()
        elif event == 'copied':
            with self._lock:
                self.copied.append(args[0])

    def close(self, cache):
        cache.volume_gate = None


class VolumeRouteContractTests(unittest.TestCase):
    def test_unconfigured_cache_node_and_plain_node_keep_404_contract(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        node = Node(root / 'cache.sqlite', frame_dir=root / 'frames',
                    frame_budget=MIB)
        with serving(node) as endpoint:
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frame-volume')
            self.assertEqual(status, 404)
            self.assertIn(b'unknown endpoint', payload)
            status, _h, payload = http_call(endpoint, 'POST',
                                            '/frame-volume')
            self.assertEqual(status, 404)
            self.assertIn(b'unknown endpoint', payload)
            # Normal cache traffic still works.
            node.dispatch('PUT', '/jobs/shot', {'frame': 3})
            self.assertEqual(put_frame(endpoint, 'shot', 1, b'x')[0], 200)

        plain_root = Path(self.enterContext(TemporaryDirectory()))
        plain = Node(plain_root / 'state.sqlite')
        with serving(plain) as endpoint:
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frame-volume')
            self.assertEqual(status, 404)
            self.assertIn(b'unknown endpoint', payload)
            status, _h, _p = http_call(endpoint, 'POST', '/frame-volume')
            self.assertEqual(status, 404)

    def test_gateway_keeps_original_contract(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        old = Node(root / 'old.sqlite')
        new = Node(root / 'new.sqlite')
        with serving(old) as old_ep, serving(new) as new_ep:
            phase = root / 'route.phase'
            gateway = Gateway(old_ep, new_ep, phase)
            with serving(gateway) as gw_ep:
                status, _h, payload = http_call(gw_ep, 'GET', '/phase')
                self.assertEqual((status, json.loads(payload)),
                                 (200, {'phase': 'source'}))
                status, _h, payload = http_call(gw_ep, 'GET',
                                                '/frame-volume')
                self.assertEqual(status, 404)
                self.assertIn(b'unknown endpoint', payload)
                status, _h, payload = http_call(gw_ep, 'POST',
                                                '/frame-volume')
                self.assertEqual(status, 404)
                self.assertIn(b'unknown endpoint', payload)


class VolumeMigrationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node, self.cur, self.nxt = make_volume_node(self.root)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 10})

    def test_get_reports_current_before_migration(self):
        status, _h, payload = http_call(self.endpoint, 'GET',
                                        '/frame-volume')
        self.assertEqual((status, json.loads(payload)),
                         (200, {'active': 'current'}))

    def test_migration_copies_confirmed_frames_and_cutover_is_idempotent(self):
        frames = {1: b'frame-one' * 10000,
                  2: b'frame-two' * 20000,
                  7: b'seven'}
        for frame_no, data in frames.items():
            self.assertEqual(put_frame(self.endpoint, 'shot', frame_no,
                                      data)[0], 200)
        status, _h, payload = http_call(self.endpoint, 'POST',
                                        '/frame-volume')
        self.assertEqual((status, json.loads(payload)),
                         (200, {'active': 'next'}), payload)
        status, _h, payload = http_call(self.endpoint, 'GET',
                                       '/frame-volume')
        self.assertEqual((status, json.loads(payload)),
                         (200, {'active': 'next'}))
        # Repeated triggers return the same success without 409.
        for _ in range(3):
            status, _h, payload = http_call(self.endpoint, 'POST',
                                            '/frame-volume')
            self.assertEqual((status, json.loads(payload)),
                             (200, {'active': 'next'}))
        # Every confirmed frame is readable from the new medium.
        for frame_no, data in frames.items():
            status, _h, got = http_call(
                self.endpoint, 'GET', f'/frames/shot/{frame_no}')
            self.assertEqual(status, 200)
            self.assertEqual(got, data)
        cur_blobs = {p.name for p in (self.cur / 'blobs').iterdir()
                     if p.is_file()}
        next_blobs = {p.name for p in (self.nxt / 'blobs').iterdir()
                      if p.is_file()}
        self.assertEqual(cur_blobs, {digest(d) for d in frames.values()})
        self.assertEqual(next_blobs, cur_blobs)
        # The original medium is left in place (migration is a copy).
        self.assertGreater(disk_usage(self.cur), 0)

    def test_reads_survive_original_medium_rename_after_cutover(self):
        data = b'persisted-bytes' * 1000
        self.assertEqual(put_frame(self.endpoint, 'shot', 3, data)[0], 200)
        status, _h, _p = http_call(self.endpoint, 'POST', '/frame-volume')
        self.assertEqual(status, 200)
        # Simulate unplugging the original medium by moving it away.
        detached = self.root / 'cur-detached'
        os.rename(self.cur, detached)
        try:
            status, _h, got = http_call(self.endpoint, 'GET',
                                        '/frames/shot/3')
            self.assertEqual((status, got), (200, data))
            status, _h, payload = http_call(self.endpoint, 'GET',
                                            '/frame-volume')
            self.assertEqual(json.loads(payload), {'active': 'next'})
            # New writes land on the replacement medium.
            newer = b'after-detach' * 100
            self.assertEqual(put_frame(self.endpoint, 'shot', 4, newer)[0],
                             200)
            status, _h, got = http_call(self.endpoint, 'GET',
                                        '/frames/shot/4')
            self.assertEqual(got, newer)
            self.assertTrue((self.nxt / 'blobs' / digest(newer)).exists())
        finally:
            os.rename(detached, self.cur)


class VolumeBusyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node, self.cur, self.nxt = make_volume_node(
            self.root, budget=4 * MIB)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 10})
        self.data = b'x' * (256 * KIB)
        self.assertEqual(put_frame(self.endpoint, 'shot', 1, self.data)[0],
                         200)

    def test_concurrent_trigger_gets_volume_busy_then_succeeds(self):
        gate = RoundGate(self.node.frame_cache)
        sock = raw_request_socket(self.endpoint, 'POST', '/frame-volume')
        try:
            self.assertTrue(gate.round_entered.wait(5))
            # The migration is still running: a second trigger is 409.
            status, _h, payload = http_call(self.endpoint, 'POST',
                                            '/frame-volume')
            self.assertEqual(status, 409)
            self.assertIn(b'volume_busy', payload)
            # Status still reports the original medium.
            status, _h, payload = http_call(self.endpoint, 'GET',
                                            '/frame-volume')
            self.assertEqual(json.loads(payload), {'active': 'current'})
            gate.release.set()
            status, _headers, body = read_full_response(sock)
            self.assertEqual((status, json.loads(body)),
                             (200, {'active': 'next'}))
        finally:
            sock.close()
            gate.close(self.node.frame_cache)
        status, _h, payload = http_call(self.endpoint, 'POST',
                                        '/frame-volume')
        self.assertEqual((status, json.loads(payload)),
                         (200, {'active': 'next'}))


class VolumeUnavailableTests(unittest.TestCase):
    def test_blocked_next_medium_returns_503_and_retry_succeeds(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        cur = root / 'cur' / 'frames'
        # A regular file where the replacement medium root must live makes
        # every mkdir/open fail with ENOTDIR for both root and non-root.
        blocker = root / 'blocker'
        blocker.write_bytes(b'not a directory')
        next_dir = blocker / 'next-frames'
        node = Node(root / 'db.sqlite', frame_dir=cur, frame_budget=MIB,
                    frame_next_dir=next_dir)
        cur.mkdir(parents=True, exist_ok=True)
        with serving(node) as endpoint:
            node.dispatch('PUT', '/jobs/shot', {'frame': 5})
            data = b'k' * 1000
            self.assertEqual(put_frame(endpoint, 'shot', 1, data)[0], 200)
            status, _h, payload = http_call(endpoint, 'POST',
                                            '/frame-volume')
            self.assertEqual(status, 503)
            self.assertIn(b'volume_unavailable', payload)
            # The original medium keeps serving reads and writes.
            status, _h, got = http_call(endpoint, 'GET',
                                        '/frames/shot/1')
            self.assertEqual((status, got), (200, data))
            self.assertEqual(put_frame(endpoint, 'shot', 2, b'other')[0],
                             200)
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frame-volume')
            self.assertEqual(json.loads(payload), {'active': 'current'})
            # Replace the blocked path with a real medium and retry.
            blocker.unlink()
            next_dir.mkdir(parents=True, exist_ok=True)
            status, _h, payload = http_call(endpoint, 'POST',
                                            '/frame-volume')
            self.assertEqual((status, json.loads(payload)),
                             (200, {'active': 'next'}), payload)
            status, _h, got = http_call(endpoint, 'GET',
                                        '/frames/shot/1')
            self.assertEqual((status, got), (200, data))


class VolumeQuotaAndAcceptanceTests(unittest.TestCase):
    def test_acceptance_slow_transfers_cross_disconnect_with_quota(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        budget = 2 * MIB
        node, cur, nxt = make_volume_node(root, budget=budget)
        endpoint = self.enterContext(serving(node))
        node.dispatch('PUT', '/jobs/shot', {'frame': 10})

        shared = b'S' * (512 * KIB)              # frame 1 shared by downloads
        middle = b'M' * (512 * KIB)              # frame 2 stays registered
        during_write = b'W' * (64 * KIB)        # written while migrating
        big = b'Z' * (768 * KIB)                # too big while pins live
        old_frame_upload = b'U' * (256 * KIB)  # paused frame PUT
        old_bundle_payload = b'B' * (256 * KIB)  # paused bundle PUT

        self.assertEqual(put_frame(endpoint, 'shot', 1, shared)[0], 200)
        self.assertEqual(put_frame(endpoint, 'shot', 2, middle)[0], 200)

        # Pause a frame download and a bundle download on the shared frame;
        # both are held inside their streaming loops after the first chunk.
        gate = ParkingStreamGate(node.frame_cache, expected_calls=2)
        frame_sock = raw_request_socket(endpoint, 'GET', '/frames/shot/1', {})
        f_status, f_headers, f_prefix = read_headers(frame_sock)
        self.assertEqual(f_status, 200)
        self.assertEqual(int(f_headers['content-length']), len(shared))
        bundle = encode_bundle(10, 0, [(1, shared), (2, middle)])
        bundle_sock = raw_request_socket(
            endpoint, 'GET', '/shot-bundles/shot', {})
        b_status, b_headers, b_prefix = read_headers(bundle_sock)
        self.assertEqual(b_status, 200)
        self.assertEqual(int(b_headers['content-length']), len(bundle))

        # Pause a frame upload after 100 Continue and a partial body.
        fu_sock = raw_request_socket(
            endpoint, 'PUT', '/frames/shot/5',
            {'X-Frame-SHA256': digest(old_frame_upload),
             'Expect': '100-continue'},
            content_length=len(old_frame_upload))
        self.assertTrue(read_100(fu_sock)[0])
        fu_prefix_len = 64 * KIB
        fu_sock.sendall(old_frame_upload[:fu_prefix_len])

        # Pause a bundle upload (fresh job) after 100 + partial body.
        imp_bundle = encode_bundle(0, 0, [(0, old_bundle_payload)])
        bu_sock = raw_request_socket(
            endpoint, 'PUT', '/shot-bundles/imp',
            {'Expect': '100-continue'},
            content_length=len(imp_bundle))
        self.assertTrue(read_100(bu_sock)[0])
        bu_prefix_len = 20 + 48 + 100 * KIB
        bu_sock.sendall(imp_bundle[:bu_prefix_len])

        # Delete the shared frame while both downloads are parked: new readers
        # see 404 immediately; the blob stays pinned and charged.
        status, _h, _p = http_call(endpoint, 'DELETE', '/frames/shot/1')
        self.assertEqual(status, 204)
        status, _h, payload = http_call(endpoint, 'GET',
                                        '/frames/shot/1')
        self.assertEqual(status, 404)
        self.assertIn(b'frame_unavailable', payload)

        # Start migration and park it at its round hook for determinism.
        mig_gate = RoundGate(node.frame_cache)
        mig_sock = raw_request_socket(endpoint, 'POST', '/frame-volume')
        self.assertTrue(mig_gate.round_entered.wait(5))
        self.assertTrue(gate.reached[0].wait(5))
        self.assertTrue(gate.reached[1].wait(5))

        violations = []
        sampling = Event()

        def sample():
            while not sampling.is_set():
                try:
                    if disk_usage(cur) > budget or disk_usage(nxt) > budget:
                        violations.append((disk_usage(cur), disk_usage(nxt)))
                except OSError:
                    pass
                time.sleep(0.005)

        sampler = Thread(target=sample, daemon=True)
        sampler.start()
        sockets = [frame_sock, bundle_sock, fu_sock, bu_sock, mig_sock]
        try:
            # Normal traffic and checkpoint progress continue mid-migration.
            self.assertEqual(put_frame(endpoint, 'shot', 3,
                                        during_write)[0], 200)
            status, _h, reply = http_call(
                endpoint, 'PUT', '/jobs/shot', json.dumps({'frame': 20}),
                {'Content-Type': 'application/json'})
            self.assertEqual(status, 200, reply)
            status, _h, payload = http_call(endpoint, 'GET', '/jobs/shot')
            self.assertEqual((status, json.loads(payload)),
                             (200, {'frame': 20}))

            # The genuinely over-capacity frame is refused 507.
            status, _h, payload = http_call(
                endpoint, 'PUT', '/frames/shot/4', big,
                {'X-Frame-SHA256': digest(big)})
            self.assertEqual(status, 507)
            self.assertIn(b'frame_capacity', payload)

            # Let the migration converge and commit the cutover while the
            # slow downloads and uploads are still parked.
            mig_gate.release.set()
            status, _h, body = read_full_response(mig_sock)
            self.assertEqual((status, json.loads(body)),
                             (200, {'active': 'next'}), body)
            mig_gate.close(node.frame_cache)
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frame-volume')
            self.assertEqual(json.loads(payload), {'active': 'next'})

            sampling.set()
            sampler.join(timeout=3)
            self.assertEqual(violations, [])
            self.assertLessEqual(disk_usage(cur), budget)
            self.assertLessEqual(disk_usage(nxt), budget)

            # Detach the original medium immediately after active=next.
            detached = root / 'cur-detached'
            os.rename(cur, detached)

            # Release the parked downloads AFTER the detach: their open handles
            # on the original inodes must still deliver every promised byte.
            gate.release.set()
            frame_bytes = drain_until(frame_sock, f_prefix, len(shared))
            self.assertEqual(frame_bytes, shared)
            bundle_bytes = drain_until(bundle_sock, b_prefix, len(bundle))
            parsed_frame, parsed_epoch, records = parse_bundle(bundle_bytes)
            self.assertEqual((parsed_frame, parsed_epoch), (10, 0))
            self.assertEqual(records, {1: shared, 2: middle})
            frame_sock.close()
            bundle_sock.close()
            gate.close(node.frame_cache)

            # The deleted shared frame remains hidden.
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frames/shot/1')
            self.assertEqual(status, 404)
            self.assertIn(b'frame_unavailable', payload)

            # Reading the pinned downloads released the shared blob; the
            # frame that previously got 507 now fits and is written to next.
            self.assertEqual(put_frame(endpoint, 'shot', 4, big)[0], 200)

            # The approved-but-partial uploads finish through their open spool
            # handles even though the original path is gone, then publish.
            fu_sock.sendall(old_frame_upload[fu_prefix_len:])
            status, _h, body = read_full_response(fu_sock)
            self.assertEqual(status, 200, body)
            self.assertEqual(json.loads(body),
                             {'sha256': digest(old_frame_upload)})
            fu_sock.close()
            status, _h, got = http_call(endpoint, 'GET', '/frames/shot/5')
            self.assertEqual((status, got), (200, old_frame_upload))

            bu_sock.sendall(imp_bundle[bu_prefix_len:])
            status, _h, body = read_full_response(bu_sock)
            self.assertEqual(status, 201, body)
            self.assertEqual(json.loads(body),
                             {'frame': 0, 'epoch': 0, 'frames': 1})
            bu_sock.close()
            status, _h, got = http_call(endpoint, 'GET', '/frames/imp/0')
            self.assertEqual((status, got), (200, old_bundle_payload))
            status, _h, payload = http_call(endpoint, 'GET', '/jobs/imp')
            self.assertEqual((status, json.loads(payload)),
                             (200, {'frame': 0}))

            # Every frame written before/during/after migration is intact.
            for frame_no, data in ((2, middle), (3, during_write),
                                   (4, big), (5, old_frame_upload)):
                status, _h, got = http_call(
                    endpoint, 'GET', f'/frames/shot/{frame_no}')
                self.assertEqual((status, got), (200, data), frame_no)
            status, _h, blob = http_call(endpoint, 'GET',
                                         '/shot-bundles/shot')
            self.assertEqual(status, 200)
            _f, _e, records = parse_bundle(blob)
            self.assertEqual(records[2], middle)
            self.assertEqual(records[3], during_write)
            self.assertEqual(records[4], big)
            self.assertEqual(records[5], old_frame_upload)
            self.assertNotIn(1, records)
            self.assertLessEqual(disk_usage(nxt), budget)
        finally:
            sampling.set()
            sampler.join(timeout=3)
            for sock in sockets:
                try:
                    sock.close()
                except OSError:
                    pass


class VolumeRecoverySubprocessTests(unittest.TestCase):
    def _start(self, root, port, budget=2 * MIB, next_dir=None,
               gate_file=None):
        error_log = root / 'server.err'
        err = open(error_log, 'wb')
        args = [sys.executable, '-B', '-I',
                '-W', 'ignore::ResourceWarning',
                str(PROJECT / 'frame_server.py'),
                str(root / 'checkpoints.sqlite'),
                str(root / 'cur' / 'frames'), str(budget), str(port)]
        if next_dir is not None:
            args.append(str(next_dir))
        env = os.environ.copy()
        if gate_file is not None:
            env['FRAME_VOLUME_GATE_FILE'] = str(gate_file)
        process = subprocess.Popen(
            args, cwd=str(PROJECT), stdout=subprocess.PIPE, stderr=err,
            close_fds=True, env=env)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            line = process.stdout.readline()
            if line.startswith(b'ready '):
                return process, err
            if process.poll() is not None:
                err.close()
                raise AssertionError(error_log.read_text().decode(
                    'utf-8', 'replace'))
            time.sleep(0.02)
        process.kill()
        err.close()
        raise TimeoutError('volume frame server did not start')

    def _stop(self, process, err):
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        err.close()

    def test_kill_after_completion_reopens_with_original_options(self):
        root = Path(self.enterContext(TemporaryDirectory())) / 'kill-done'
        root.mkdir()
        next_dir = root / 'nxt' / 'frames'
        port = free_port()
        process, err = self._start(root, port, next_dir=next_dir)
        endpoint = f'127.0.0.1:{port}'
        payloads = {i: bytes([i + 1]) * (200 * KIB) for i in range(1, 6)}
        try:
            self.assertEqual(
                http_call(endpoint, 'PUT', '/jobs/shot',
                          json.dumps({'frame': 20}),
                          {'Content-Type': 'application/json'})[0], 200)
            for frame_no, data in payloads.items():
                self.assertEqual(put_frame(endpoint, 'shot', frame_no,
                                           data)[0], 200)
            status, _h, body = http_call(endpoint, 'POST',
                                         '/frame-volume')
            self.assertEqual((status, json.loads(body)),
                             (200, {'active': 'next'}), body)
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()
        # Reopen with the original options: both media present, same DB.
        reopened, reopened_err = self._start(root, port, next_dir=next_dir)
        try:
            status, _h, body = http_call(endpoint, 'GET',
                                         '/frame-volume')
            self.assertEqual((status, json.loads(body)),
                             (200, {'active': 'next'}), body)
            for frame_no, data in payloads.items():
                status, _h, got = http_call(
                    endpoint, 'GET', f'/frames/shot/{frame_no}')
                self.assertEqual((status, got), (200, data), frame_no)
            # Idempotent trigger after restart.
            status, _h, body = http_call(endpoint, 'POST',
                                         '/frame-volume')
            self.assertEqual(json.loads(body), {'active': 'next'})
        finally:
            self._stop(reopened, reopened_err)

    def test_reopen_with_only_new_medium_and_database_keeps_next(self):
        root = Path(self.enterContext(TemporaryDirectory())) / 'only-next'
        root.mkdir()
        next_dir = root / 'nxt' / 'frames'
        port = free_port()
        process, err = self._start(root, port, next_dir=next_dir)
        endpoint = f'127.0.0.1:{port}'
        data = b'new-medium-only' * 20000
        try:
            http_call(endpoint, 'PUT', '/jobs/shot',
                      json.dumps({'frame': 5}),
                      {'Content-Type': 'application/json'})
            self.assertEqual(put_frame(endpoint, 'shot', 1, data)[0], 200)
            status, _h, body = http_call(endpoint, 'POST',
                                         '/frame-volume')
            self.assertEqual(json.loads(body), {'active': 'next'})
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()
        # Restart pointing --frame-dir at the surviving new medium, with no
        # --frame-next-dir: the database remembers active=next.
        error_log = root / 'server2.err'
        err2 = open(error_log, 'wb')
        args = [sys.executable, '-B', '-I',
                '-W', 'ignore::ResourceWarning',
                str(PROJECT / 'frame_server.py'),
                str(root / 'checkpoints.sqlite'), str(next_dir),
                str(2 * MIB), str(port)]
        reopened = subprocess.Popen(
            args, cwd=str(PROJECT), stdout=subprocess.PIPE, stderr=err2,
            close_fds=True)
        try:
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                line = reopened.stdout.readline()
                if line.startswith(b'ready '):
                    break
                if reopened.poll() is not None:
                    raise AssertionError(error_log.read_text())
                time.sleep(0.02)
            status, _h, body = http_call(endpoint, 'GET',
                                         '/frame-volume')
            self.assertEqual((status, json.loads(body)),
                             (200, {'active': 'next'}), body)
            status, _h, got = http_call(endpoint, 'GET',
                                        '/frames/shot/1')
            self.assertEqual((status, got), (200, data))
            # Writes continue on the sole surviving medium.
            self.assertEqual(put_frame(endpoint, 'shot', 2,
                                        b'after-reopen')[0], 200)
            status, _h, got = http_call(endpoint, 'GET',
                                        '/frames/shot/2')
            self.assertEqual(got, b'after-reopen')
        finally:
            self._stop(reopened, err2)

    def test_kill_during_migration_allows_resume_with_original_options(self):
        root = Path(self.enterContext(TemporaryDirectory())) / 'kill-mid'
        root.mkdir()
        next_dir = root / 'nxt' / 'frames'
        hold = root / 'volume-hold'
        entered_marker = Path(str(hold) + '.entered')
        hold.write_bytes(b'hold')
        port = free_port()
        process, err = self._start(root, port, next_dir=next_dir,
                                   gate_file=hold)
        endpoint = f'127.0.0.1:{port}'
        payloads = {i: bytes([i + 7]) * (128 * KIB) for i in range(1, 7)}
        post_sock = None
        try:
            http_call(endpoint, 'PUT', '/jobs/shot',
                      json.dumps({'frame': 30}),
                      {'Content-Type': 'application/json'})
            for frame_no, data in payloads.items():
                self.assertEqual(put_frame(endpoint, 'shot', frame_no,
                                           data)[0], 200)
            # Trigger migration; the server-side gate parks inside the round.
            post_sock = raw_request_socket(endpoint, 'POST',
                                           '/frame-volume')
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline and not entered_marker.exists():
                if process.poll() is not None:
                    raise AssertionError(err.read().decode('utf-8', 'replace'))
                time.sleep(0.02)
            self.assertTrue(entered_marker.exists())
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if post_sock is not None:
                post_sock.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()
        hold.unlink(missing_ok=True)
        entered_marker.unlink(missing_ok=True)
        # Reopen with the original options and no gate: original medium is
        # authoritative because the cutover never committed.
        reopened, reopened_err = self._start(root, port, next_dir=next_dir)
        try:
            status, _h, body = http_call(endpoint, 'GET',
                                         '/frame-volume')
            self.assertEqual(status, 200)
            self.assertIn(json.loads(body)['active'], ('current', 'next'))
            for frame_no, data in payloads.items():
                status, _h, got = http_call(
                    endpoint, 'GET', f'/frames/shot/{frame_no}')
                self.assertEqual((status, got), (200, data), frame_no)
            # Re-triggering migration completes the cutover (resume/restart).
            status, _h, body = http_call(endpoint, 'POST',
                                         '/frame-volume')
            self.assertEqual((status, json.loads(body)),
                             (200, {'active': 'next'}), body)
            for frame_no, data in payloads.items():
                status, _h, got = http_call(
                    endpoint, 'GET', f'/frames/shot/{frame_no}')
                self.assertEqual((status, got), (200, data), frame_no)
        finally:
            self._stop(reopened, reopened_err)


class VolumeCliTests(unittest.TestCase):
    def test_next_dir_requires_cache_and_distinct_directory(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        proc = subprocess.run(
            [sys.executable, '-B', '-I', str(PROJECT / 'checkpoint.py'),
             'node', str(root / 'db.sqlite'), '--frame-next-dir',
             str(root / 'next'), '--port', '0'],
            cwd=str(PROJECT), capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b'--frame-next-dir requires', proc.stderr)

        proc = subprocess.run(
            [sys.executable, '-B', '-I', str(PROJECT / 'checkpoint.py'),
             'node', str(root / 'db.sqlite'),
             '--frame-dir', str(root / 'frames'), '--frame-budget',
             str(MIB), '--frame-next-dir', str(root / 'frames'),
             '--port', '0'],
            cwd=str(PROJECT), capture_output=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertIn(b'must name a different directory', proc.stderr)


if __name__ == '__main__':
    unittest.main()
