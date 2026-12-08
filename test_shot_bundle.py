"""Tests for offline shot bundle export and import."""
from contextlib import contextmanager
from http.client import HTTPConnection
import hashlib
import json
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread, Event
import time
import unittest

from checkpoint import Node, request, server
import shot_bundle
from shot_bundle import (encode_header, encode_record_header,
                         HEADER_SIZE, RECORD_HEADER_SIZE, MAX_BUNDLE_BYTES)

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


def make_node(root, budget=None):
    root = Path(root)
    if budget is None:
        budget = 16 * MIB
    return Node(root / 'checkpoints.sqlite',
                frame_dir=root / 'frames', frame_budget=budget)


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


def build_bundle(frame, epoch, frames):
    """Encode an in-memory bundle; ``frames`` maps frame number -> bytes."""
    out = bytearray(encode_header(frame, epoch, len(frames)))
    for frame_no in sorted(frames):
        payload = frames[frame_no]
        out += encode_record_header(frame_no, len(payload),
                                    hashlib.sha256(payload).digest())
        out += payload
    return bytes(out)


def parse_bundle(blob):
    from struct import unpack
    magic, version, frame, epoch, reserved, count = unpack(
        '>4sBQBHI', blob[:HEADER_SIZE])
    assert magic == b'SHOT' and version == 1 and reserved == 0
    offset = HEADER_SIZE
    records = {}
    for _ in range(count):
        rec_frame, length, digest_raw = unpack(
            '>QQ32s', blob[offset:offset + RECORD_HEADER_SIZE])
        offset += RECORD_HEADER_SIZE
        payload = blob[offset:offset + length]
        offset += length
        assert hashlib.sha256(payload).digest() == digest_raw
        records[rec_frame] = payload
    assert offset == len(blob)
    return frame, epoch, records


def raw_headers(endpoint, method, path, headers, body=b''):
    """Open a raw socket, send request line and headers (and maybe body)."""
    host, port = endpoint.split(':')
    sock = socket.create_connection((host, int(port)))
    lines = [f'{method} {path} HTTP/1.1', f'Host: {endpoint}',
             f'Content-Length: {len(body)}']
    lines.extend(f'{key}: {value}' for key, value in headers.items())
    sock.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode())
    if body:
        sock.sendall(body)
    return sock


def recv_head(sock):
    response = b''
    while b'\r\n\r\n' not in response:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    head, _, rest = response.partition(b'\r\n\r\n')
    status = int(head.split(b'\r\n', 1)[0].split()[1])
    return status, head, rest


def raw_put_status(endpoint, path, body):
    """Send a PUT over a raw socket, tolerating an early server close.

    Error responses are allowed to close the connection without draining the
    request body, so a ``BrokenPipeError`` while sending is expected.
    Returns ``(status, full_response_bytes)`` including the JSON payload.
    """
    host, port = endpoint.split(':')
    sock = socket.create_connection((host, int(port)))
    try:
        sock.sendall(
            (f'PUT {path} HTTP/1.1\r\nHost: {endpoint}\r\n'
             f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n')
            .encode())
        try:
            sock.sendall(body)
        except OSError:
            pass
        response = b''
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            chunk = sock.recv(4096)
            if not chunk:
                break
            response += chunk
            if b'\r\n\r\n' in response:
                headers, _, payload = response.partition(b'\r\n\r\n')
                length_match = re.search(
                    rb'Content-Length: (\d+)', headers, re.IGNORECASE)
                if length_match and \
                        len(payload) >= int(length_match.group(1)):
                    break
        return int(response.split(b'\r\n', 1)[0].split()[1]), response
    finally:
        sock.close()


class StreamGate:
    """Holds a server-side bundle/frame download inside its streaming loop."""

    def __init__(self, cache):
        self.entered = Event()
        self.release = Event()
        cache.stream_gate = self

    def __call__(self, _digest, _sent, _total):
        self.entered.set()
        self.release.wait()

    def close(self, cache):
        cache.stream_gate = None


class BundleTestBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node = make_node(self.root)
        self.endpoint = self.enterContext(serving(self.node))

    def seed_job(self, job='shot', frame=10, epoch=0):
        body = {'frame': frame}
        if epoch:
            body['epoch'] = epoch
        status, _ = request(self.endpoint, 'PUT', f'/jobs/{job}', body)
        self.assertEqual(status, 200)

    def put_ok(self, job, frame, data):
        status, _headers, payload = put_frame(self.endpoint, job, frame, data)
        self.assertEqual(status, 200, payload)


class BundleExportImportTests(BundleTestBase):
    def test_roundtrip_restores_checkpoint_epoch_and_bytes(self):
        self.seed_job('shot', frame=10)
        contents = {1: b'first frame bytes', 3: b'third frame bytes',
                    7: b'seventh frame'}
        for frame_no, data in contents.items():
            self.put_ok('shot', frame_no, data)
        # Advance the generation so the epoch must travel with the bundle.
        status, _ = request(self.endpoint, 'POST', '/handoff/shot',
                            {'epoch': 0})
        self.assertEqual(status, 200)
        status, _headers, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        frame, epoch, records = parse_bundle(blob)
        self.assertEqual((frame, epoch), (10, 1))
        self.assertEqual(records, contents)
        # Import under a fresh job name on a brand-new node.
        target_root = Path(self.enterContext(TemporaryDirectory()))
        target = make_node(target_root)
        with serving(target) as target_endpoint:
            status, _h, payload = http_call(
                target_endpoint, 'PUT', '/shot-bundles/restored', blob)
            self.assertEqual(status, 201, payload)
            self.assertEqual(json.loads(payload),
                             {'frame': 10, 'epoch': 1, 'frames': 3})
            status, state = request(
                target_endpoint, 'GET', '/handoff/restored')
            self.assertEqual(status, 200)
            self.assertEqual(state, {'epoch': 1, 'frame': 10})
            for frame_no, data in contents.items():
                status, _h, got = http_call(
                    target_endpoint, 'GET',
                    f'/frames/restored/{frame_no}')
                self.assertEqual(status, 200)
                self.assertEqual(got, data)
            # Same-generation write is accepted, an older generation refused.
            status, _ = request(target_endpoint, 'PUT',
                                '/jobs/restored',
                                {'frame': 11, 'epoch': 1})
            self.assertEqual(status, 200)
            status, reply = request(target_endpoint, 'PUT',
                                    '/jobs/restored',
                                    {'frame': 12, 'epoch': 0})
            self.assertEqual(status, 409)
            self.assertEqual(reply['error'], 'stale_epoch')

    def test_zero_frame_bundle_creates_bare_job(self):
        self.seed_job('empty', frame=4)
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/empty')
        self.assertEqual(status, 200)
        self.assertEqual(parse_bundle(blob), (4, 0, {}))
        target_root = Path(self.enterContext(TemporaryDirectory()))
        with serving(make_node(target_root)) as target_endpoint:
            status, _h, payload = http_call(
                target_endpoint, 'PUT', '/shot-bundles/empty-copy', blob)
            self.assertEqual(status, 201)
            self.assertEqual(json.loads(payload),
                             {'frame': 4, 'epoch': 0, 'frames': 0})
            status, reply = request(target_endpoint, 'GET',
                                    '/jobs/empty-copy')
            self.assertEqual((status, reply), (200, {'frame': 4}))

    def test_get_unknown_job_404_and_bad_path_400(self):
        status, _h, payload = http_call(
            self.endpoint, 'GET', '/shot-bundles/missing')
        self.assertEqual(status, 404)
        self.assertIn(b'unknown job', payload)
        # A present but malformed job segment is a 400 from the bundle route.
        for path in ('/shot-bundles/bad.job', '/shot-bundles/'):
            status, _h, _p = http_call(self.endpoint, 'GET', path)
            self.assertEqual(status, 400, path)
        # The bare collection path does not match the bundle route and keeps
        # the node's generic unknown-endpoint contract.
        status, _h, payload = http_call(
            self.endpoint, 'GET', '/shot-bundles')
        self.assertEqual(status, 404)
        self.assertIn(b'unknown endpoint', payload)

    def test_exported_bundle_is_independent_of_later_source_changes(self):
        self.seed_job('shot', frame=5)
        self.put_ok('shot', 1, b'alpha')
        self.put_ok('shot', 2, b'beta')
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        # Mutate the source after the export completed.
        http_call(self.endpoint, 'DELETE', '/frames/shot/1')
        request(self.endpoint, 'PUT', '/jobs/shot', {'frame': 99})
        target_root = Path(self.enterContext(TemporaryDirectory()))
        with serving(make_node(target_root)) as target_endpoint:
            status, _h, payload = http_call(
                target_endpoint, 'PUT', '/shot-bundles/elsewhere', blob)
            self.assertEqual(status, 201, payload)
            status, _h, got = http_call(
                target_endpoint, 'GET', '/frames/elsewhere/1')
            self.assertEqual((status, got), (200, b'alpha'))
            status, _ = request(target_endpoint, 'GET', '/jobs/elsewhere')
            self.assertEqual(status, 200)
            self.assertEqual(
                request(target_endpoint, 'GET', '/jobs/elsewhere')[1],
                {'frame': 5})


class BundleConsistencyTests(BundleTestBase):
    def test_paused_export_pins_snapshot_while_source_advances(self):
        # A tight, fully used budget so any genuinely freed byte is visible.
        tight_root = Path(self.enterContext(TemporaryDirectory()))
        tight = make_node(tight_root, budget=1024 * KIB)
        with serving(tight) as endpoint:
            cache = tight.frame_cache
            request(endpoint, 'PUT', '/jobs/shot', {'frame': 10})
            first = b'A' * (256 * KIB)
            second = b'B' * (256 * KIB)
            third = b'C' * (256 * KIB)
            fourth = b'D' * (256 * KIB)
            put_frame(endpoint, 'shot', 1, first)
            put_frame(endpoint, 'shot', 2, second)
            put_frame(endpoint, 'shot', 3, third)
            put_frame(endpoint, 'shot', 4, fourth)
            gate = StreamGate(cache)
            sock = raw_headers(endpoint, 'GET', '/shot-bundles/shot', {})
            try:
                self.assertTrue(gate.entered.wait(5))
                head = b''
                while b'\r\n\r\n' not in head:
                    head += sock.recv(4096)
                self.assertIn(b' 200 ', head)
                # The export is paused mid-stream.  Advance the checkpoint
                # and delete a frame that the bundle still owes.
                status, _ = request(endpoint, 'PUT', '/jobs/shot',
                                    {'frame': 20})
                self.assertEqual(status, 200)
                status, _h, _p = http_call(
                    endpoint, 'DELETE', '/frames/shot/2')
                self.assertEqual(status, 204)
                # The delete is visible to ordinary reads immediately.
                status, _h, payload = http_call(
                    endpoint, 'GET', '/frames/shot/2')
                self.assertEqual(status, 404)
                # Filling the freed capacity must fail: the paused export
                # still pins the deleted blob, so the budget is exhausted.
                replacement = b'E' * (256 * KIB)
                status, _h, payload = put_frame(
                    endpoint, 'shot', 5, replacement)
                self.assertEqual(status, 507)
                self.assertIn(b'frame_capacity', payload)
                # Checkpoint and other cache traffic still complete.
                self.assertEqual(
                    request(endpoint, 'GET', '/jobs/shot')[1],
                    {'frame': 20})
                # Finish the export: it must carry the OLD snapshot.
                gate.release.set()
                blob = head.split(b'\r\n\r\n', 1)[1]
                while len(blob) < int(head.split(b'Content-Length: ')[1]
                                      .split(b'\r')[0]):
                    chunk = sock.recv(64 * KIB)
                    self.assertTrue(chunk)
                    blob += chunk
            finally:
                sock.close()
                gate.close(cache)
            frame, epoch, records = parse_bundle(blob)
            self.assertEqual((frame, epoch), (10, 0))
            self.assertEqual(
                records, {1: first, 2: second, 3: third, 4: fourth})
        # Once the export ended, the deleted blob's capacity is reclaimed and
        # the replacement upload now fits.
        with serving(tight) as endpoint2:
            status, _h, _p = put_frame(
                endpoint2, 'shot', 5, replacement)
            self.assertEqual(status, 200)


class BundleImportValidationTests(BundleTestBase):
    def setUp(self):
        super().setUp()
        self.seed_job('shot', frame=10)
        self.put_ok('shot', 1, b'one')
        self.put_ok('shot', 2, b'two')
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        self.bundle = blob

    def import_bundle(self, data, name='restored', expect=False):
        headers = {}
        if expect:
            headers['Expect'] = '100-continue'
        return http_call(self.endpoint, 'PUT',
                         f'/shot-bundles/{name}', data, headers)

    def test_valid_bundle_publishes_201(self):
        status, _h, payload = self.import_bundle(self.bundle)
        self.assertEqual(status, 201)
        self.assertEqual(json.loads(payload),
                         {'frame': 10, 'epoch': 0, 'frames': 2})

    def test_job_exists_conflict_leaves_original_untouched(self):
        # Create the target name first with ordinary checkpoint traffic.
        status, _ = request(self.endpoint, 'PUT', '/jobs/taken',
                            {'frame': 3})
        self.assertEqual(status, 200)
        status, _h, payload = self.import_bundle(self.bundle, name='taken')
        self.assertEqual(status, 409)
        self.assertIn(b'job_exists', payload)
        # The pre-existing job is unchanged and the imported frames never
        # became readable.
        self.assertEqual(
            request(self.endpoint, 'GET', '/jobs/taken')[1],
            {'frame': 3})
        status, _h, _p = http_call(
            self.endpoint, 'GET', '/frames/taken/1')
        self.assertEqual(status, 404)

    def test_invalid_bundles_are_400_without_partial_publish(self):
        good = self.bundle
        cases = {
            'truncated': good[:-1],
            'short-header': good[:10],
            'bad-magic': b'XXXX' + good[4:],
            'bad-version': good[:4] + bytes([9]) + good[5:],
            'corrupt-payload': good[:-2] + b'zz',
            'empty': b'',
        }
        for label, data in cases.items():
            status, _h, payload = self.import_bundle(
                data, name=f'bad-{label}')
            self.assertEqual(status, 400, label)
            self.assertIn(b'invalid_bundle', payload, label)
        # A frame number beyond the checkpoint is outside the legal range.
        illegal = build_bundle(1, 0, {5: b'future frame'})
        status, _h, payload = self.import_bundle(illegal, name='bad-range')
        self.assertEqual(status, 400)
        self.assertIn(b'invalid_bundle', payload)
        # None of the rejected imports left a job behind.
        snapshot = request(self.endpoint, 'GET', '/snapshot-state')[1]
        for label in cases:
            self.assertNotIn(f'bad-{label}', snapshot)
        self.assertNotIn('bad-range', snapshot)
        self.assertEqual(
            request(self.endpoint, 'GET', '/snapshot')[1].get('shot'), 10)

    def test_duplicate_frame_number_rejected(self):
        from struct import pack
        data = b'same'
        blob = encode_header(5, 0, 2)
        blob += pack('>QQ32s', 1, len(data), hashlib.sha256(data).digest())
        blob += data
        blob += pack('>QQ32s', 1, len(data), hashlib.sha256(data).digest())
        blob += data
        status, _h, payload = self.import_bundle(blob, name='dup-frame')
        self.assertEqual(status, 400)
        self.assertIn(b'invalid_bundle', payload)

    def test_declared_count_does_not_match_records(self):
        from struct import pack
        # Header claims two records but the body only contains one.
        data = b'only-one'
        blob = encode_header(5, 0, 2)
        blob += pack('>QQ32s', 1, len(data),
                     hashlib.sha256(data).digest()) + data
        status, payload = raw_put_status(
            self.endpoint, '/shot-bundles/bad-count', blob)
        self.assertEqual(status, 400)
        self.assertIn(b'invalid_bundle', payload)
        # The rejected import neither published nor held the busy slot.
        status, _h, payload = self.import_bundle(self.bundle, name='after')
        self.assertEqual(status, 201, payload)

    def test_disconnect_mid_spool_leaves_nothing_and_frees_slot(self):
        # Reserve the import slot, send only part of the body, then vanish.
        host, port = self.endpoint.split(':')
        sock = socket.create_connection((host, int(port)))
        try:
            sock.sendall(
                (f'PUT /shot-bundles/half HTTP/1.1\r\n'
                 f'Host: {self.endpoint}\r\n'
                 f'Content-Length: {len(self.bundle)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = b''
            while b'\r\n\r\n' not in reply:
                reply += sock.recv(4096)
            self.assertIn(b'100 Continue', reply)
            sock.sendall(self.bundle[:len(self.bundle) // 2])
        finally:
            sock.close()
        # The slot must be released quickly so another import can proceed.
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status, _h, payload = http_call(
                self.endpoint, 'PUT', '/shot-bundles/retry', self.bundle)
            if status == 201:
                break
            time.sleep(0.05)
        self.assertEqual(status, 201, payload)
        # The half-received job never became readable and its staging bytes
        # were reclaimed.
        self.assertEqual(
            request(self.endpoint, 'GET', '/snapshot-state')[1].get('half'),
            None)
        self.assertEqual(
            list((self.root / 'frames' / 'staging').iterdir()), [])

    def test_100_continue_handshake(self):
        host, port = self.endpoint.split(':')
        sock = socket.create_connection((host, int(port)))
        try:
            sock.sendall(
                (f'PUT /shot-bundles/handshake HTTP/1.1\r\n'
                 f'Host: {self.endpoint}\r\n'
                 f'Content-Length: {len(self.bundle)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = b''
            while b'\r\n\r\n' not in reply:
                reply += sock.recv(4096)
            self.assertIn(b'100 Continue', reply)
            sock.sendall(self.bundle)
            status, _head, rest = recv_head(sock)
            while b'{' not in rest or not rest.endswith(b'}'):
                rest += sock.recv(4096)
            self.assertEqual(status, 201)
            self.assertEqual(json.loads(rest),
                             {'frame': 10, 'epoch': 0, 'frames': 2})
        finally:
            sock.close()

    def test_bundle_size_limit_enforced(self):
        # The wire format hard-caps bundles at 20 MiB even when a receiver is
        # handed a fabricated header claiming more.
        oversized = b'x' * (MAX_BUNDLE_BYTES + 1)
        status, payload = raw_put_status(
            self.endpoint, '/shot-bundles/too-big', oversized)
        self.assertEqual(status, 400)
        self.assertIn(b'invalid_bundle', payload)
        # A well-formed bundle with an over-large declared length is likewise
        # refused without consuming the body.
        status, payload = raw_put_status(
            self.endpoint, '/shot-bundles/too-big-2', b'y' * HEADER_SIZE)
        self.assertEqual(status, 400)


class BundleConcurrencyTests(BundleTestBase):
    def test_second_concurrent_import_gets_bundle_busy(self):
        self.seed_job('shot', frame=10)
        self.put_ok('shot', 1, b'busy bytes')
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        # Hold the first import open after its 100 Continue, before bytes.
        host, port = self.endpoint.split(':')
        holder = socket.create_connection((host, int(port)))
        try:
            holder.sendall(
                (f'PUT /shot-bundles/first HTTP/1.1\r\n'
                 f'Host: {self.endpoint}\r\n'
                 f'Content-Length: {len(blob)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = b''
            while b'\r\n\r\n' not in reply:
                reply += holder.recv(4096)
            self.assertIn(b'100 Continue', reply)
            status, _h, payload = http_call(
                self.endpoint, 'PUT', '/shot-bundles/second', blob)
            self.assertEqual(status, 409)
            self.assertIn(b'bundle_busy', payload)
            # Completing the first import frees the slot again.
            holder.sendall(blob)
            status, head, rest = recv_head(holder)
            while not rest.endswith(b'}'):
                rest += holder.recv(4096)
            self.assertEqual(status, 201)
        finally:
            holder.close()
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/shot-bundles/second', blob)
        self.assertEqual(status, 201, payload)

    def test_ordinary_write_wins_name_race_during_spool(self):
        self.seed_job('shot', frame=10)
        data = b'race frame payload'
        self.put_ok('shot', 1, data)
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        host, port = self.endpoint.split(':')
        holder = socket.create_connection((host, int(port)))
        try:
            holder.sendall(
                (f'PUT /shot-bundles/raced HTTP/1.1\r\n'
                 f'Host: {self.endpoint}\r\n'
                 f'Content-Length: {len(blob)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = b''
            while b'\r\n\r\n' not in reply:
                reply += holder.recv(4096)
            self.assertIn(b'100 Continue', reply)
            # Ordinary traffic creates the same job name while the bundle is
            # still spooling.
            status, _ = request(self.endpoint, 'PUT', '/jobs/raced',
                                {'frame': 2})
            self.assertEqual(status, 200)
            holder.sendall(blob)
            status, _head, rest = recv_head(holder)
            while b'}' not in rest:
                rest += holder.recv(4096)
            self.assertEqual(status, 409)
            self.assertIn(b'job_exists', rest)
        finally:
            holder.close()
        # The ordinary job is still intact and no partial frames appeared.
        self.assertEqual(
            request(self.endpoint, 'GET', '/jobs/raced')[1],
            {'frame': 2})
        status, _h, _p = http_call(
            self.endpoint, 'GET', '/frames/raced/1')
        self.assertEqual(status, 404)
        # The slot was released: another import can proceed.
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/shot-bundles/after-race', blob)
        self.assertEqual(status, 201, payload)


class BundleCapacityTests(BundleTestBase):
    def setUp(self):
        super().setUp()
        self.tight_root = Path(self.enterContext(TemporaryDirectory()))
        # 384 KiB: one 256 KiB blob fits, a second distinct one does not.
        self.tight = make_node(self.tight_root, budget=384 * KIB)

    def test_dedup_reuses_stored_bytes_and_oversize_bundle_507(self):
        with serving(self.tight) as endpoint:
            request(endpoint, 'PUT', '/jobs/seed', {'frame': 10})
            shared = b'S' * (256 * KIB)
            extra = b'E' * (256 * KIB)
            put_frame(endpoint, 'seed', 1, shared)
            # Single-frame bundle whose content is already stored on the
            # target: it imports with zero additional capacity.
            single = build_bundle(10, 0, {1: shared})
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/one', single)
            self.assertEqual(status, 201, payload)
            # A two-frame bundle needs another 256 KiB of distinct content;
            # only 128 KiB remains, so the whole import must be refused.
            two = build_bundle(10, 0, {1: shared, 2: extra})
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/two', two)
            self.assertEqual(status, 507)
            self.assertIn(b'bundle_capacity', payload)
            # No partial publish: the job and its frames do not exist.
            self.assertEqual(
                request(endpoint, 'GET', '/snapshot-state')[1].get('two'),
                None)
            status, _h, _p = http_call(
                endpoint, 'GET', '/frames/two/2')
            self.assertEqual(status, 404)

    def test_rejected_import_releases_capacity_for_reuse(self):
        with serving(self.tight) as endpoint:
            request(endpoint, 'PUT', '/jobs/seed', {'frame': 10})
            put_frame(endpoint, 'seed', 1, b'R' * (256 * KIB))
            blob = build_bundle(10, 0, {1: b'N' * (256 * KIB)})
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/nope', blob)
            self.assertEqual(status, 507)
            self.assertIn(b'bundle_capacity', payload)
            # After the rejection the reserved staging bytes are gone and a
            # fitting ordinary upload still works.
            self.assertEqual(
                list((self.tight_root / 'frames' / 'staging').iterdir()),
                [])
            status, _h, _p = put_frame(
                endpoint, 'seed', 2, b'Q' * (128 * KIB))
            self.assertEqual(status, 200)

    def test_frame_key_and_job_limits_at_publish(self):
        with serving(self.tight) as endpoint:
            request(endpoint, 'PUT', '/jobs/seed', {'frame': 4096})
            # Fill every frame key slot with one tiny shared body.
            tiny = b't'
            for frame_no in range(shot_bundle.MAX_RECORDS):
                status, _h, _p = put_frame(
                    endpoint, 'seed', frame_no, tiny)
                self.assertEqual(status, 200)
            blob = build_bundle(4096, 0, {0: tiny})
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/over-keys', blob)
            self.assertEqual(status, 507)
            self.assertIn(b'bundle_capacity', payload)


class BundleRecoveryTests(BundleTestBase):
    def _start_kill_node(self, root, port, budget=1536 * KIB):
        error_log = root / 'server.err'
        err = open(error_log, 'wb')
        process = subprocess.Popen(
            [sys.executable, '-B', '-I',
             '-W', 'ignore::ResourceWarning',
             str(Path.cwd() / 'frame_server.py'),
             str(root / 'checkpoints.sqlite'), str(root / 'frames'),
             str(budget), str(port)],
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

    def _free_port(self):
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_kill_before_completion_leaves_nothing(self):
        # Build a multi-frame bundle on the source node.
        self.seed_job('shot', frame=10)
        payloads = {i: bytes([i + 1]) * (200 * KIB) for i in range(1, 5)}
        for frame_no, data in payloads.items():
            self.put_ok('shot', frame_no, data)
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        root = self.root / 'kill-incomplete'
        root.mkdir()
        port = self._free_port()
        process, err = self._start_kill_node(root, port)
        endpoint = f'127.0.0.1:{port}'
        sock = None
        try:
            sock = socket.create_connection(('127.0.0.1', port))
            sock.sendall(
                (f'PUT /shot-bundles/imported HTTP/1.1\r\nHost: {endpoint}\r\n'
                 f'Content-Length: {len(blob)}\r\n'
                 f'Expect: 100-continue\r\n\r\n').encode())
            reply = b''
            while b'\r\n\r\n' not in reply:
                reply += sock.recv(4096)
            self.assertIn(b'100 Continue', reply)
            sock.sendall(blob[:len(blob) // 2])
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
        # Reopen: no job, no frames, staging purged and capacity reusable.
        reopened, reopened_err = self._start_kill_node(root, port)
        try:
            status, reply = request(endpoint, 'GET', '/jobs/imported')
            self.assertEqual(status, 404)
            self.assertEqual(
                list((root / 'frames' / 'staging').iterdir()), [])
            # A full-budget ordinary upload now succeeds once the job exists.
            request(endpoint, 'PUT', '/jobs/fresh', {'frame': 5})
            status, _h, _p = put_frame(
                endpoint, 'fresh', 0, b'z' * (512 * KIB))
            self.assertEqual(status, 200)
        finally:
            reopened.send_signal(signal.SIGTERM)
            reopened.wait(timeout=10)
            reopened_err.close()

    def test_kill_after_201_preserves_full_job(self):
        self.seed_job('shot', frame=10)
        status, _ = request(self.endpoint, 'POST', '/handoff/shot',
                            {'epoch': 0})
        self.assertEqual(status, 200)
        payloads = {1: b'one-' + b'x' * 100, 2: b'two-' + b'y' * 100,
                    3: b'three-' + b'z' * 100}
        for frame_no, data in payloads.items():
            self.put_ok('shot', frame_no, data)
        status, _h, blob = http_call(
            self.endpoint, 'GET', '/shot-bundles/shot')
        self.assertEqual(status, 200)
        root = self.root / 'kill-complete'
        root.mkdir()
        port = self._free_port()
        process, err = self._start_kill_node(root, port)
        endpoint = f'127.0.0.1:{port}'
        try:
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/imported', blob)
            self.assertEqual(status, 201, payload)
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()
        reopened, reopened_err = self._start_kill_node(root, port)
        try:
            status, state = request(endpoint, 'GET',
                                    '/handoff/imported')
            self.assertEqual(status, 200)
            self.assertEqual(state, {'epoch': 1, 'frame': 10})
            for frame_no, data in payloads.items():
                status, _h, got = http_call(
                    endpoint, 'GET', f'/frames/imported/{frame_no}')
                self.assertEqual((status, got), (200, data))
            # Old-generation writes are still refused after reopen.
            status, reply = request(endpoint, 'PUT', '/jobs/imported',
                                    {'frame': 11, 'epoch': 0})
            self.assertEqual(status, 409)
            self.assertEqual(reply['error'], 'stale_epoch')
        finally:
            reopened.send_signal(signal.SIGTERM)
            reopened.wait(timeout=10)
            reopened_err.close()


class BundleRouteTests(BundleTestBase):
    def test_nodes_without_frame_cache_keep_original_contract(self):
        plain_root = Path(self.enterContext(TemporaryDirectory()))
        plain = Node(plain_root / 'state.sqlite')
        with serving(plain) as endpoint:
            request(endpoint, 'PUT', '/jobs/shot', {'frame': 3})
            # No bundle endpoint exists on a node without the frame cache:
            # a body-less GET falls through to the generic unknown-endpoint
            # 404, while a non-JSON PUT is rejected as malformed input.
            status, _h, payload = http_call(
                endpoint, 'GET', '/shot-bundles/shot')
            self.assertEqual(status, 404)
            self.assertIn(b'unknown endpoint', payload)
            status, _h, _payload = http_call(
                endpoint, 'PUT', '/shot-bundles/shot', b'data')
            self.assertEqual(status, 400)
            # Ordinary checkpoint traffic is unaffected.
            status, reply = request(endpoint, 'GET', '/jobs/shot')
            self.assertEqual((status, reply), (200, {'frame': 3}))


if __name__ == '__main__':
    unittest.main()
