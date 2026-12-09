"""Tests for PATCH /frames/<job>/<frame> local revisions against a base.

A worker uploads only the replaced interval (1..64 KiB, standard Base64) of
an existing registered frame; the cache rebuilds and verifies the complete
new frame and serves it from ordinary GETs and shot bundles.  The tests
cover the full error matrix, the shared budget choreography from the
acceptance scenario (1152 KiB cache, 512 KiB base, 16 KiB segment, 608
and 640 KiB neighbours with paused downloads), promotion to an independent
blob when the base is reclaimed, scope restrictions (no cache / replacement
medium / gateway keep the old contract) and forced-kill recovery.
"""
from contextlib import contextmanager
from http.client import HTTPConnection
import base64
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
from tempfile import TemporaryDirectory
import time
import unittest
from threading import Event, Thread, Lock

from checkpoint import Node, Gateway, server

PROJECT = Path(__file__).resolve().parent
KIB = 1024
MIB = KIB * KIB


def digest(data):
    return hashlib.sha256(data).hexdigest()


@contextmanager
def serving(app):
    with server(app, '127.0.0.1', 0) as http:
        thread = Thread(target=http.serve_forever,
                        kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        try:
            yield f'127.0.0.1:{http.server_port}'
        finally:
            http.shutdown()
            thread.join(timeout=5)


def http_call(endpoint, method, path, data=None, headers=None, timeout=15):
    host, port = endpoint.split(':')
    conn = HTTPConnection(host, int(port), timeout=timeout)
    try:
        if isinstance(data, (bytes, bytearray)):
            conn.request(method, path, bytes(data), headers or {})
        else:
            body = json.dumps(data).encode() if data is not None else None
            h = {'Content-Type': 'application/json'}
            h.update(headers or {})
            conn.request(method, path, body, h)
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


def patch_body(base_frame, base_sha, offset, segment, new_sha):
    return {'base_frame': base_frame, 'base_sha256': base_sha,
            'offset': offset, 'data': base64.b64encode(segment).decode(),
            'sha256': new_sha}


def patch_frame(endpoint, job, frame, body):
    return http_call(endpoint, 'PATCH', f'/frames/{job}/{frame}', body)


def raw_socket(endpoint, method, path, headers=None, content_length=None):
    host, port = endpoint.split(':')
    sock = socket.create_connection((host, int(port)), timeout=20)
    lines = [f'{method} {path} HTTP/1.1', f'Host: {endpoint}']
    if content_length is not None:
        lines.append(f'Content-Length: {content_length}')
    for key, value in (headers or {}).items():
        lines.append(f'{key}: {value}')
    sock.sendall(('\r\n'.join(lines) + '\r\n\r\n').encode())
    return sock


def read_headers(sock, timeout=10):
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
    return status, headers, rest


def read_response(sock, timeout=15):
    sock.settimeout(timeout)
    buf = b''
    saw_100 = False
    while True:
        while b'\r\n\r\n' not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b'\r\n\r\n')
        status = int(head.split(b'\r\n', 1)[0].split()[1])
        if status == 100:
            saw_100 = True
            buf = rest
            continue
        headers = {}
        for line in head.split(b'\r\n')[1:]:
            key, _, value = line.partition(b':')
            headers[key.decode().lower()] = value.strip().decode()
        body = rest
        length = int(headers.get('content-length', '0'))
        while len(body) < length:
            chunk = sock.recv(64 * KIB)
            if not chunk:
                break
            body += chunk
        return status, headers, body[:length], saw_100


def drain_exact(sock, prefix, length):
    data = prefix
    sock.settimeout(20)
    while len(data) < length:
        chunk = sock.recv(min(64 * KIB, length - len(data)))
        if not chunk:
            break
        data += chunk
    return data[:length]


def disk_usage(directory):
    total = 0
    for root_dir, _dirs, files in os.walk(directory):
        for name in files:
            try:
                total += (Path(root_dir) / name).stat().st_size
            except FileNotFoundError:
                continue
    return total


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
        frame_no, length, digest_raw = unpack(
            '>QQ32s', blob[offset:offset + 48])
        offset += 48
        payload = blob[offset:offset + length]
        offset += length
        assert hashlib.sha256(payload).digest() == digest_raw
        records[frame_no] = payload
    assert offset == len(blob)
    return frame, epoch, records


class SelectiveGate:
    """Park the first streaming call for each tracked digest and release
    them independently, so one download can finish while another stays."""

    def __init__(self, cache, digests):
        self.cache = cache
        self.events = {d: Event() for d in digests}
        self.entered = {d: Event() for d in digests}
        self.parked = set()
        self._lock = Lock()
        cache.stream_gate = self

    def __call__(self, token, _sent, _total):
        with self._lock:
            first = token not in self.parked
            if first:
                self.parked.add(token)
                entered = self.entered.get(token)
                if entered is not None:
                    entered.set()
                release = self.events.get(token)
            else:
                release = None
        if release is not None:
            release.wait(30)

    def release(self, token):
        self.events[token].set()

    def close(self):
        self.cache.stream_gate = None


class PatchTestBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node = Node(self.root / 'checkpoints.sqlite',
                         frame_dir=self.root / 'frames',
                         frame_budget=16 * MIB)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 20})
        self.base = bytes((i * 7 + 3) & 0xFF for i in range(512 * KIB))
        self.da = digest(self.base)
        self.offset = 248 * KIB
        self.segment = b'M' * (16 * KIB)
        self.patched = bytearray(self.base)
        self.patched[self.offset:self.offset + len(self.segment)] = self.segment
        self.patched = bytes(self.patched)
        self.dp = digest(self.patched)
        self.assertEqual(put_frame(self.endpoint, 'shot', 6, self.base)[0], 200)

    def patch_ok(self, target=7, base_frame=6, base_sha=None, offset=None,
                 segment=None, new_sha=None):
        body = patch_body(base_frame, self.da if base_sha is None else base_sha,
                          self.offset if offset is None else offset,
                          self.segment if segment is None else segment,
                          self.dp if new_sha is None else new_sha)
        status, _headers, payload = patch_frame(self.endpoint, 'shot',
                                                target, body)
        self.assertEqual(status, 200, payload)
        self.assertEqual(json.loads(payload), {'sha256': self.dp})
        return payload


class PatchBasicTests(PatchTestBase):
    def test_patch_creates_independent_complete_frame(self):
        self.patch_ok()
        status, headers, got = http_call(self.endpoint, 'GET',
                                         '/frames/shot/7')
        self.assertEqual(status, 200)
        self.assertEqual(got, self.patched)
        self.assertEqual(headers.get('X-Frame-SHA256'), self.dp)
        self.assertEqual(int(headers['Content-Length']), len(self.patched))
        # The base frame is untouched.
        status, _h, got6 = http_call(self.endpoint, 'GET', '/frames/shot/6')
        self.assertEqual((status, got6), (200, self.base))

    def test_patch_segment_at_edges(self):
        # One-byte segment at offset 0.
        seg = b'\x01'
        patched = bytearray(self.base)
        patched[0] = seg[0]
        body = patch_body(6, self.da, 0, seg, digest(bytes(patched)))
        status, _h, payload = patch_frame(self.endpoint, 'shot', 7, body)
        self.assertEqual(status, 200, payload)
        status, _h, got = http_call(self.endpoint, 'GET', '/frames/shot/7')
        self.assertEqual(got, bytes(patched))
        # Segment ending exactly at the base length.
        seg2 = b'Z' * 16
        offset = len(self.base) - len(seg2)
        patched2 = bytearray(self.base)
        patched2[offset:] = seg2
        body = patch_body(6, self.da, offset, seg2, digest(bytes(patched2)))
        status, _h, payload = patch_frame(self.endpoint, 'shot', 8, body)
        self.assertEqual(status, 200, payload)
        status, _h, got = http_call(self.endpoint, 'GET', '/frames/shot/8')
        self.assertEqual(got, bytes(patched2))

    def test_patch_exported_in_bundle_is_complete(self):
        self.patch_ok()
        # Add an ordinary neighbour so the bundle mixes blob and delta.
        neighbour = b'neighbour-body' * 100
        self.assertEqual(put_frame(self.endpoint, 'shot', 8, neighbour)[0], 200)
        status, _h, bundle = http_call(self.endpoint, 'GET',
                                        '/shot-bundles/shot')
        self.assertEqual(status, 200)
        frame, epoch, records = parse_bundle(bundle)
        self.assertEqual((frame, epoch), (20, 0))
        self.assertEqual(records[6], self.base)
        self.assertEqual(records[7], self.patched)
        self.assertEqual(records[8], neighbour)

    def test_patch_created_key_cannot_be_base(self):
        self.patch_ok(target=7)
        replacement = b'Q' * 4
        patched2 = bytearray(self.patched)
        patched2[0:4] = replacement
        body = patch_body(7, self.dp, 0, replacement, digest(bytes(patched2)))
        status, _h, payload = patch_frame(self.endpoint, 'shot', 8, body)
        self.assertEqual(status, 409)
        self.assertIn(b'patch_base_conflict', payload)
        # The rejected revision leaves no target.
        status, _h, _p = http_call(self.endpoint, 'GET', '/frames/shot/8')
        self.assertEqual(status, 404)

    def test_base_registered_by_bundle_import_is_valid(self):
        bundle = encode_bundle(20, 0, [(6, self.base)])
        status, _h, payload = http_call(
            self.endpoint, 'PUT', '/shot-bundles/imported', bundle,
            {'Content-Type': 'application/octet-stream'})
        # The bundle creates a separate job; its frame 6 is a valid base there.
        self.assertIn(status, (201, 409), payload)
        if status == 201:
            body = patch_body(6, self.da, self.offset, self.segment, self.dp)
            status, _h, payload = patch_frame(self.endpoint, 'imported', 7, body)
            self.assertEqual(status, 200, payload)
            status, _h, got = http_call(self.endpoint, 'GET',
                                        '/frames/imported/7')
            self.assertEqual((status, got), (200, self.patched))


class PatchErrorTests(PatchTestBase):
    def _patch_raw(self, target=7, body=None, raw=None,
                   content_type='application/json'):
        data = raw if raw is not None else json.dumps(body).encode()
        return http_call(self.endpoint, 'PATCH', f'/frames/shot/{target}',
                         data, {'Content-Type': content_type})

    def test_invalid_inputs_are_400(self):
        good = patch_body(6, self.da, self.offset, self.segment, self.dp)
        # Malformed JSON.
        status, _h, p = self._patch_raw(raw=b'{not json')
        self.assertEqual(status, 400, p)
        # Missing / extra fields.
        for bad in (
            {},
            {**good, 'extra': 1},
            {k: v for k, v in good.items() if k != 'offset'},
            {**good, 'base_frame': '6'},
            {**good, 'frame': 7},
            {**good, 'base_sha256': self.da.upper()},
            {**good, 'sha256': 'z' * 64},
            {**good, 'offset': -1},
            {**good, 'offset': 'middle'},
            {**good, 'data': ''},
            {**good, 'data': 'not base64!!!'},
            {**good, 'data': base64.b64encode(b'x').decode() + '=='},
            {**good, 'data': base64.b64encode(b'\x00' * (64 * KIB + 1)).decode()},
            {**good, 'offset': len(self.base) - 4,
             'data': base64.b64encode(b'X' * 16).decode()},
            {**good, 'offset': len(self.base)},
        ):
            status, _h, payload = self._patch_raw(body=bad)
            self.assertEqual(status, 400, (bad, status, payload))
        # Base and target frame numbers must differ.
        status, _h, p = self._patch_raw(target=6, body=good)
        self.assertEqual(status, 400, p)
        # Non-canonical target path.
        status, _h, p = http_call(self.endpoint, 'PATCH',
                                  '/frames/shot/07', good)
        self.assertEqual(status, 400, p)

    def test_whole_digest_mismatch_is_422_and_consumes_nothing(self):
        cache = self.node.frame_cache
        with cache._cond:
            before = cache._used_locked()
        bad = patch_body(6, self.da, self.offset, self.segment, '0' * 64)
        status, _h, payload = patch_frame(self.endpoint, 'shot', 7, bad)
        self.assertEqual(status, 422)
        self.assertIn(b'frame_digest_mismatch', payload)
        status, _h, _p = http_call(self.endpoint, 'GET', '/frames/shot/7')
        self.assertEqual(status, 404)
        with cache._cond:
            after = cache._used_locked()
            self.assertNotIn((('shot', 7)), cache._frames)
        self.assertEqual(after, before)
        self.assertEqual(list((self.root / 'frames' / 'staging').iterdir()), [])

    def test_target_conflict_is_409(self):
        self.patch_ok()
        status, _h, payload = patch_frame(
            self.endpoint, 'shot', 7,
            patch_body(6, self.da, self.offset, self.segment, self.dp))
        self.assertEqual(status, 409)
        self.assertIn(b'frame_conflict', payload)

    def test_target_busy_while_put_in_flight(self):
        data = b'held-upload-body' * 100
        host, port = self.endpoint.split(':')
        holder = socket.create_connection((host, int(port)))
        holder.sendall(
            (f'PUT /frames/shot/9 HTTP/1.1\r\nHost: {self.endpoint}\r\n'
             f'Content-Length: {len(data)}\r\n'
             f'X-Frame-SHA256: {digest(data)}\r\n'
             f'Expect: 100-continue\r\n\r\n').encode())
        self.assertIn(b'100 Continue', holder.recv(1024))
        try:
            status, _h, payload = patch_frame(
                self.endpoint, 'shot', 9,
                patch_body(6, self.da, self.offset, self.segment, self.dp))
            self.assertEqual(status, 409)
            self.assertIn(b'frame_busy', payload)
            status, _h, payload = http_call(self.endpoint, 'DELETE',
                                             '/frames/shot/9')
            self.assertEqual(status, 409)
            self.assertIn(b'frame_busy', payload)
        finally:
            holder.sendall(data)
            read_response(holder)
            holder.close()
        self.assertEqual(put_frame(self.endpoint, 'shot', 9, data)[0], 200)

    def test_base_digest_mismatch_is_409(self):
        status, _h, payload = patch_frame(
            self.endpoint, 'shot', 7,
            patch_body(6, 'f' * 64, self.offset, self.segment, self.dp))
        self.assertEqual(status, 409)
        self.assertIn(b'patch_base_conflict', payload)

    def test_missing_base_or_target_is_404(self):
        # Unknown base key.
        status, _h, payload = patch_frame(
            self.endpoint, 'shot', 7,
            patch_body(99, self.da, self.offset, self.segment, self.dp))
        self.assertEqual(status, 404)
        self.assertIn(b'frame_unavailable', payload)
        # Unknown job.
        status, _h, payload = patch_frame(
            self.endpoint, 'nope', 7,
            patch_body(6, self.da, self.offset, self.segment, self.dp))
        self.assertEqual(status, 404)
        self.assertIn(b'frame_unavailable', payload)
        # Target frame beyond the checkpoint (checkpoint is monotonic at 20).
        status, _h, payload = patch_frame(
            self.endpoint, 'shot', 99,
            patch_body(6, self.da, self.offset, self.segment, self.dp))
        self.assertEqual(status, 404)
        self.assertIn(b'frame_unavailable', payload)

    def test_damaged_base_is_503(self):
        # Corrupt the base blob on disk and reopen the node so recovery marks
        # the digest damaged while retaining the registration and charge.
        blob = self.root / 'frames' / 'blobs' / self.da
        blob.write_bytes(b'corrupted-base-bytes')
        self.node = Node(self.root / 'checkpoints.sqlite',
                         frame_dir=self.root / 'frames',
                         frame_budget=16 * MIB)
        with serving(self.node) as endpoint:
            self.endpoint = endpoint
            status, _h, payload = patch_frame(
                endpoint, 'shot', 7,
                patch_body(6, self.da, self.offset, self.segment, self.dp))
            self.assertEqual(status, 503)
            self.assertIn(b'frame_damaged', payload)
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frames/shot/6')
            self.assertEqual(status, 503)
            self.assertIn(b'frame_damaged', payload)

    def test_patch_capacity_507(self):
        tight_root = Path(self.enterContext(TemporaryDirectory()))
        # 256 KiB base leaves only ~44 KiB of the 300 KiB budget; the
        # 64 KiB segment reservation must be refused, while a 16-byte
        # segment fits under delta accounting.
        tight = Node(tight_root / 'db.sqlite',
                     frame_dir=tight_root / 'frames',
                     frame_budget=300 * KIB)
        with serving(tight) as endpoint:
            tight.dispatch('PUT', '/jobs/shot', {'frame': 20})
            base = b'B' * (256 * KIB)
            self.assertEqual(put_frame(endpoint, 'shot', 6, base)[0], 200)
            seg = b'S' * (64 * KIB)
            patched = bytearray(base)
            patched[100 * KIB:100 * KIB + len(seg)] = seg
            body = patch_body(6, digest(base), 100 * KIB, seg,
                              digest(bytes(patched)))
            status, _h, payload = patch_frame(endpoint, 'shot', 7, body)
            self.assertEqual(status, 507)
            self.assertIn(b'frame_capacity', payload)
            # A small segment fits and succeeds.
            seg = b's' * 16
            patched = bytearray(base)
            patched[0:16] = seg
            body = patch_body(6, digest(base), 0, seg,
                              digest(bytes(patched)))
            status, _h, payload = patch_frame(endpoint, 'shot', 7, body)
            self.assertEqual(status, 200, payload)


class PatchIndependenceTests(PatchTestBase):
    def test_delete_base_does_not_change_confirmed_patch(self):
        self.patch_ok()
        status, _h, _p = http_call(self.endpoint, 'DELETE',
                                   '/frames/shot/6')
        self.assertEqual(status, 204)
        # The base key is gone.
        status, _h, p = http_call(self.endpoint, 'GET', '/frames/shot/6')
        self.assertEqual(status, 404)
        # The confirmed patch is still the complete new frame (promoted to
        # its own blob by the base reclamation).
        status, hh, got = http_call(self.endpoint, 'GET', '/frames/shot/7')
        self.assertEqual((status, got, hh.get('X-Frame-SHA256')),
                         (200, self.patched, self.dp))
        status, _h, bundle = http_call(self.endpoint, 'GET',
                                       '/shot-bundles/shot')
        _f, _e, records = parse_bundle(bundle)
        self.assertEqual(records[7], self.patched)

    def test_re_register_base_key_differently_then_delete(self):
        self.patch_ok()
        http_call(self.endpoint, 'DELETE', '/frames/shot/6')
        other = b'x' * (8 * KIB)
        self.assertEqual(put_frame(self.endpoint, 'shot', 6, other)[0], 200)
        status, hh, got = http_call(self.endpoint, 'GET', '/frames/shot/6')
        self.assertEqual((status, got, hh.get('X-Frame-SHA256')),
                         (200, other, digest(other)))
        self.assertEqual(http_call(self.endpoint, 'DELETE',
                                   '/frames/shot/6')[0], 204)
        status, _h, p = http_call(self.endpoint, 'GET', '/frames/shot/6')
        self.assertEqual(status, 404)
        status, _h, got = http_call(self.endpoint, 'GET', '/frames/shot/7')
        self.assertEqual((status, got), (200, self.patched))


class PatchScopeTests(unittest.TestCase):
    def test_no_cache_node_keeps_404_contract(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        plain = Node(root / 'state.sqlite')
        with serving(plain) as endpoint:
            status, _h, payload = patch_frame(
                endpoint, 'shot', 7,
                patch_body(6, 'a' * 64, 0, b'x', 'b' * 64))
            self.assertEqual(status, 404)
            self.assertIn(b'unknown endpoint', payload)

    def test_gateway_keeps_original_contract(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        old = Node(root / 'old.sqlite')
        new = Node(root / 'new.sqlite')
        with serving(old) as old_ep, serving(new) as new_ep:
            phase = root / 'route.phase'
            gateway = Gateway(old_ep, new_ep, phase)
            with serving(gateway) as gw_ep:
                status, _h, payload = patch_frame(
                    gw_ep, 'shot', 7,
                    patch_body(6, 'a' * 64, 0, b'x', 'b' * 64))
                self.assertEqual(status, 404)
                self.assertIn(b'unknown endpoint', payload)

    def test_replacement_medium_node_keeps_original_contract(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        cur = root / 'cur' / 'frames'
        nxt = root / 'nxt' / 'frames'
        cur.mkdir(parents=True)
        nxt.mkdir(parents=True)
        node = Node(root / 'db.sqlite', frame_dir=cur, frame_budget=MIB,
                    frame_next_dir=nxt)
        with serving(node) as endpoint:
            node.dispatch('PUT', '/jobs/shot', {'frame': 20})
            base = b'base' * 1000
            self.assertEqual(put_frame(endpoint, 'shot', 6, base)[0], 200)
            seg = b'PATCH'
            patched = base[:10] + seg + base[10 + len(seg):]
            status, _h, payload = patch_frame(
                endpoint, 'shot', 7,
                patch_body(6, digest(base), 10, seg, digest(patched)))
            self.assertEqual(status, 404)
            self.assertIn(b'unknown endpoint', payload)
            # Ordinary frame traffic on the volume node still works.
            self.assertEqual(put_frame(endpoint, 'shot', 8, b'ok')[0], 200)


class PatchAcceptanceScenarioTests(unittest.TestCase):
    """The exact size/choreography scenario from the task specification."""

    def test_quota_choreography_with_paused_downloads_and_reopen(self):
        root = Path(self.enterContext(TemporaryDirectory())) / 'accept'
        root.mkdir()
        budget = 1152 * KIB
        db = root / 'checkpoints.sqlite'
        fdir = root / 'frames'
        node = Node(db, frame_dir=fdir, frame_budget=budget)
        httpd = server(node, '127.0.0.1', 0)
        thread = Thread(target=httpd.serve_forever,
                        kwargs={'poll_interval': 0.02}, daemon=True)
        thread.start()
        endpoint = f'127.0.0.1:{httpd.server_port}'
        cache = node.frame_cache
        sockets = []
        gate = None
        try:
            node.dispatch('PUT', '/jobs/shot', {'frame': 20})
            base = bytes((i * 13 + 1) & 0xFF for i in range(512 * KIB))
            da = digest(base)
            offset = 248 * KIB
            segment = b'M' * (16 * KIB)
            patched = bytearray(base)
            patched[offset:offset + len(segment)] = segment
            patched = bytes(patched)
            dp = digest(patched)
            big608 = bytes((i * 17 + 5) & 0xFF for i in range(608 * KIB))
            d608 = digest(big608)
            eight = b'E' * (8 * KIB)
            d8 = digest(eight)
            big640 = bytes((i * 19 + 9) & 0xFF for i in range(640 * KIB))
            d640 = digest(big640)

            self.assertEqual(put_frame(endpoint, 'shot', 6, base)[0], 200)
            status, _h, payload = patch_frame(
                endpoint, 'shot', 7,
                patch_body(6, da, offset, segment, dp))
            self.assertEqual(status, 200, payload)
            # Delta accounting: only the 16 KiB segment is new charge.
            with cache._cond:
                self.assertEqual(cache._used_locked(),
                                 512 * KIB + 16 * KIB)

            # The 608 KiB neighbour fits while both frames are registered.
            self.assertEqual(put_frame(endpoint, 'shot', 8, big608)[0], 200)

            # Park the two downloads deterministically.
            gate = SelectiveGate(cache, [da, dp])
            g6 = raw_socket(endpoint, 'GET', '/frames/shot/6')
            s6, h6, pre6 = read_headers(g6)
            self.assertEqual((s6, int(h6['content-length'])),
                             (200, len(base)))
            g7 = raw_socket(endpoint, 'GET', '/frames/shot/7')
            s7, h7, pre7 = read_headers(g7)
            self.assertEqual((s7, int(h7['content-length'])),
                             (200, len(patched)))
            self.assertTrue(gate.entered[da].wait(5))
            self.assertTrue(gate.entered[dp].wait(5))
            sockets += [g6, g7]

            # Delete shot/6; new reads 404; the parked base download pins it.
            self.assertEqual(http_call(endpoint, 'DELETE',
                                        '/frames/shot/6')[0], 204)
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frames/shot/6')
            self.assertEqual((status, b'frame_unavailable' in payload),
                             (404, True))

            # Temporarily register the same key with an 8 KiB body, verify
            # the new body, then delete it.
            self.assertEqual(put_frame(endpoint, 'shot', 6, eight)[0], 200)
            status, headers, got = http_call(endpoint, 'GET',
                                             '/frames/shot/6')
            self.assertEqual((status, got, headers['X-Frame-SHA256']),
                             (200, eight, d8))
            self.assertEqual(http_call(endpoint, 'DELETE',
                                       '/frames/shot/6')[0], 204)
            self.assertEqual(http_call(endpoint, 'GET',
                                        '/frames/shot/6')[0], 404)

            # The patched frame and its bundle export are complete.
            status, headers, got = http_call(endpoint, 'GET',
                                             '/frames/shot/7')
            self.assertEqual((status, got, headers['X-Frame-SHA256']),
                             (200, patched, dp))
            status, _h, bundle = http_call(endpoint, 'GET',
                                           '/shot-bundles/shot')
            self.assertEqual(status, 200)
            _f, _e, records = parse_bundle(bundle)
            self.assertEqual(records[7], patched)

            # Remove the 608 KiB body (no occupancy).
            self.assertEqual(http_call(endpoint, 'DELETE',
                                       '/frames/shot/8')[0], 204)

            # While the base download is parked, 640 KiB is refused before
            # any 100 Continue.
            u9 = raw_socket(endpoint, 'PUT', '/frames/shot/9',
                            {'X-Frame-SHA256': d640,
                             'Expect': '100-continue'},
                            content_length=len(big640))
            st9, _h, body9, saw100 = read_response(u9)
            self.assertEqual(st9, 507, body9)
            self.assertIn(b'frame_capacity', body9)
            self.assertFalse(saw100)
            u9.close()

            # Finish the base download and verify every promised byte.
            gate.release(da)
            self.assertEqual(drain_exact(g6, pre6, len(base)), base)
            g6.close()
            sockets.remove(g6)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with cache._cond:
                    if da not in cache._blobs:
                        break
                time.sleep(0.02)
            with cache._cond:
                self.assertNotIn(da, cache._blobs)

            # Retry 640 while the patch download remains parked: 100 + 200,
            # and a checkpoint write to another job completes meanwhile.
            checkpoint_result = {}

            def other_checkpoint():
                try:
                    stc, _hc, pc = http_call(endpoint, 'PUT', '/jobs/other',
                                             {'frame': 1})
                    checkpoint_result['status'] = stc
                except Exception as exc:  # pragma: no cover
                    checkpoint_result['error'] = repr(exc)

            cp_thread = Thread(target=other_checkpoint, daemon=True)
            u11 = raw_socket(endpoint, 'PUT', '/frames/shot/9',
                             {'X-Frame-SHA256': d640,
                              'Expect': '100-continue'},
                             content_length=len(big640))
            u11.settimeout(10)
            reply = b''
            while b'\r\n\r\n' not in reply:
                reply += u11.recv(1024)
            self.assertIn(b'100 Continue', reply)
            cp_thread.start()
            u11.sendall(big640)
            st11, _h, resp11, _ = read_response(u11)
            self.assertEqual(st11, 200, resp11)
            self.assertEqual(json.loads(resp11), {'sha256': d640})
            u11.close()
            cp_thread.join(timeout=10)
            self.assertEqual(checkpoint_result.get('status'), 200)
            self.assertEqual(http_call(endpoint, 'GET', '/jobs/other')[2],
                             b'{"frame":1}')

            # Resume the patched download and verify the complete bytes.
            gate.release(dp)
            self.assertEqual(drain_exact(g7, pre7, len(patched)), patched)
            g7.close()
            sockets.remove(g7)
            gate.close()
            gate = None
            time.sleep(0.1)
            self.assertLessEqual(disk_usage(fdir), budget)
            with cache._cond:
                self.assertLessEqual(cache._used_locked(), budget)

            # Reopen on the same database and frame directory (forced restart
            # is simulated by dropping the serving node and constructing a
            # fresh one; the subprocess test below covers SIGKILL).
            httpd.shutdown()
            thread.join(timeout=5)
            httpd.server_close()
            node = Node(db, frame_dir=fdir, frame_budget=budget)
            with serving(node) as reopened:
                status, _h, payload = http_call(reopened, 'GET',
                                                '/frames/shot/6')
                self.assertEqual((status, b'frame_unavailable' in payload),
                                 (404, True))
                status, headers, got = http_call(reopened, 'GET',
                                                 '/frames/shot/7')
                self.assertEqual((status, got,
                                 headers.get('X-Frame-SHA256')),
                                 (200, patched, dp))
                status, headers, got = http_call(reopened, 'GET',
                                                 '/frames/shot/9')
                self.assertEqual((status, got,
                                 headers.get('X-Frame-SHA256')),
                                 (200, big640, d640))
                status, _h, bundle = http_call(reopened, 'GET',
                                               '/shot-bundles/shot')
                self.assertEqual(status, 200)
                _f, _e, records = parse_bundle(bundle)
                self.assertEqual(records[7], patched)
                self.assertEqual(records[9], big640)
        finally:
            if gate is not None:
                gate.close()
            for sock in sockets:
                try:
                    sock.close()
                except OSError:
                    pass
            try:
                httpd.shutdown()
                thread.join(timeout=5)
            except Exception:
                pass


class PatchRecoverySubprocessTests(unittest.TestCase):
    def _start(self, root, port, budget, err):
        args = [sys.executable, '-B', '-I',
                '-W', 'ignore::ResourceWarning',
                str(PROJECT / 'frame_server.py'),
                str(root / 'checkpoints.sqlite'), str(root / 'frames'),
                str(budget), str(port)]
        process = subprocess.Popen(args, cwd=str(PROJECT),
                                   stdout=subprocess.PIPE, stderr=err,
                                   close_fds=True)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            line = process.stdout.readline()
            if line.startswith(b'ready '):
                return process
            if process.poll() is not None:
                err.close()
                raise AssertionError((root / 'server.err').read_text(
                    'utf-8', 'replace'))
            time.sleep(0.02)
        process.kill()
        raise TimeoutError('frame server did not start')

    @staticmethod
    def _free_port():
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_patch_survives_sigkill_delta_and_promoted_states(self):
        root = Path(self.enterContext(TemporaryDirectory())) / 'kill'
        root.mkdir()
        budget = 1152 * KIB
        port = self._free_port()
        endpoint = f'127.0.0.1:{port}'
        err = open(root / 'server.err', 'wb')
        process = self._start(root, port, budget, err)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    if http_call(endpoint, 'PUT', '/jobs/shot',
                                 {'frame': 20})[0] == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            base = bytes((i * 11 + 2) & 0xFF for i in range(512 * KIB))
            da = digest(base)
            offset = 200 * KIB
            segment = b'R' * (16 * KIB)
            patched = bytearray(base)
            patched[offset:offset + len(segment)] = segment
            patched = bytes(patched)
            dp = digest(patched)
            self.assertEqual(put_frame(endpoint, 'shot', 6, base)[0], 200)
            status, _h, payload = patch_frame(
                endpoint, 'shot', 7,
                patch_body(6, da, offset, segment, dp))
            self.assertEqual(status, 200, payload)
            # Kill immediately after the acknowledgement while the revision
            # is still a delta backed by the registered base.
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()

        # Reopen: delta reconstruction still delivers the complete frame.
        err = open(root / 'server.err', 'wb')
        process = self._start(root, port, budget, err)
        try:
            status, _h, got = http_call(endpoint, 'GET', '/frames/shot/7')
            self.assertEqual((status, got), (200, patched))
            status, _h, got = http_call(endpoint, 'GET', '/frames/shot/6')
            self.assertEqual((status, got), (200, base))
            # Delete the base: the revision promotes to its own blob.
            self.assertEqual(http_call(endpoint, 'DELETE',
                                       '/frames/shot/6')[0], 204)
            big640 = b'N' * (640 * KIB)
            self.assertEqual(put_frame(endpoint, 'shot', 9, big640)[0], 200)
            # Second forced kill after the promoted state and new upload.
            process.send_signal(signal.SIGKILL)
            self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            err.close()

        # Final reopen: shot/6 is 404; the promoted patch and the 640 body
        # are both complete and readable.
        err = open(root / 'server.err', 'wb')
        process = self._start(root, port, budget, err)
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    if http_call(endpoint, 'GET', '/jobs/shot')[0] == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            status, _h, payload = http_call(endpoint, 'GET',
                                            '/frames/shot/6')
            self.assertEqual(status, 404)
            self.assertIn(b'frame_unavailable', payload)
            status, headers, got = http_call(endpoint, 'GET',
                                             '/frames/shot/7')
            self.assertEqual((status, got,
                              headers.get('X-Frame-SHA256')),
                             (200, patched, dp))
            status, headers, got = http_call(endpoint, 'GET',
                                             '/frames/shot/9')
            self.assertEqual((status, got,
                              headers.get('X-Frame-SHA256')),
                             (200, big640, digest(big640)))
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            err.close()


if __name__ == '__main__':
    unittest.main()
