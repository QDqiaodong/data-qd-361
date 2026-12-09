"""Tests for damaged frame detection, single-flight repair and bundle heal.

A node reopened on its original database and frame medium keeps every
registration whose payload is damaged (missing, wrong length or content that
no longer matches the recorded digest).  Damaged frames keep their job, frame
number, digest and quota charge, answer ``frame_damaged`` on every read, and
can be healed either through an ordinary ``PUT /frames`` repair or through a
shot bundle import that restores the shared body while publishing a new job.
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
from threading import Thread, Event
import time
import unittest

from checkpoint import Node, request, server
from shot_bundle import (encode_header, encode_record_header,
                         HEADER_SIZE, RECORD_HEADER_SIZE)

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


def put_raw(endpoint, job, frame, data, header_digest, length=None,
            expect=False):
    headers = {'X-Frame-SHA256': header_digest}
    if length is not None:
        headers['Content-Length'] = str(length)
    if expect:
        headers['Expect'] = '100-continue'
    return http_call(endpoint, 'PUT', f'/frames/{job}/{frame}', data, headers)


def build_bundle(frame, epoch, frames):
    out = bytearray(encode_header(frame, epoch, len(frames)))
    for frame_no in sorted(frames):
        payload = frames[frame_no]
        out += encode_record_header(frame_no, len(payload),
                                    hashlib.sha256(payload).digest())
        out += payload
    return bytes(out)


def put_frame_resilient(endpoint, job, frame, data, attempts=8):
    """Upload with bounded retries on the sandbox's transient connection drops.

    A fresh TCP connection is used per attempt, so a broken pipe never
    corrupts a later request; application-level statuses are returned as-is.
    """
    last = None
    for _ in range(attempts):
        try:
            return put_frame(endpoint, job, frame, data)
        except OSError as exc:
            last = exc
            time.sleep(0.1)
    raise last


def make_node(root, budget=None):
    root = Path(root)
    if budget is None:
        budget = 16 * MIB
    return Node(root / 'checkpoints.sqlite',
                frame_dir=root / 'frames', frame_budget=budget)


def disk_usage(directory):
    total = 0
    for root, _dirs, files in os.walk(directory):
        for name in files:
            try:
                total += (Path(root) / name).stat().st_size
            except FileNotFoundError:
                continue
    return total


class DamageTestBase(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.node = make_node(self.root, budget=1536 * KIB)
        self.endpoint = self.enterContext(serving(self.node))
        self.node.dispatch('PUT', '/jobs/shot', {'frame': 20})
        self.node.dispatch('PUT', '/jobs/plate', {'frame': 20})

    def put_ok(self, job, frame, data):
        status, _h, payload = put_frame(self.endpoint, job, frame, data)
        self.assertEqual(status, 200, payload)

    def reopen(self):
        node = make_node(self.root, budget=1536 * KIB)
        return node


class DamageDetectionTests(DamageTestBase):
    def _seed_shared_body(self, data):
        self.put_ok('shot', 8, data)
        self.put_ok('plate', 3, data)

    def test_equal_length_corruption_is_detected_on_reopen(self):
        data = b'shared original body'
        self._seed_shared_body(data)
        blob = self.root / 'frames' / 'blobs' / digest(data)
        # Equal-length, different-value corruption, exactly like a bad sector.
        blob.write_bytes(b'X' * len(data))
        with serving(self.reopen()) as endpoint:
            for path in ('/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(endpoint, 'GET', path)
                self.assertEqual(status, 503, path)
                self.assertIn(b'frame_damaged', payload)
            # Never-registered keys keep the original 404 contract.
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/shot/9')
            self.assertEqual(status, 404)
            self.assertIn(b'frame_unavailable', payload)
            # The registrations, digest and capacity charge are all retained
            # across yet another reopen.
            reopened = make_node(self.root, budget=1536 * KIB)
            self.assertIn(digest(data), reopened.frame_cache._damaged)
            self.assertEqual(
                reopened.frame_cache._frames.get(('shot', 8)), digest(data))
            self.assertEqual(
                reopened.frame_cache._frames.get(('plate', 3)),
                digest(data))
            self.assertEqual(
                reopened.frame_cache._blobs[digest(data)], len(data))
            self.assertGreaterEqual(
                reopened.frame_cache.budget,
                sum(reopened.frame_cache._blobs.values()))

    def test_missing_and_wrong_length_and_wrong_digest_all_damage(self):
        cases = []
        for index, data in enumerate((b'missing-body-1',
                                      b'length-mismatch-2',
                                      b'wrong-digest-body-3')):
            self.put_ok('shot', index, data)
            cases.append((index, data))
        blob_dir = self.root / 'frames' / 'blobs'
        (blob_dir / digest(cases[0][1])).unlink()
        (blob_dir / digest(cases[1][1])).write_bytes(b'short')
        (blob_dir / digest(cases[2][1])).write_bytes(
            b'Z' * len(cases[2][1]))
        reopened = self.reopen()
        with serving(reopened) as endpoint:
            for index, data in cases:
                self.assertIn(digest(data), reopened.frame_cache._damaged)
                status, _h, payload = http_call(
                    endpoint, 'GET', f'/frames/shot/{index}')
                self.assertEqual(status, 503)
                self.assertIn(b'frame_damaged', payload)

    def test_healthy_frames_and_quota_survive_corruption(self):
        # Dedicated tight budget so the retained damaged charge alone fills
        # it: 512 KiB damaged + 256 KiB healthy = 768 KiB of 768 KiB.
        root = Path(self.enterContext(TemporaryDirectory()))
        tight = make_node(root, budget=768 * KIB)
        with serving(tight) as ep:
            tight.dispatch('PUT', '/jobs/shot', {'frame': 20})
            tight.dispatch('PUT', '/jobs/plate', {'frame': 20})
            shared = b'S' * (512 * KIB)
            healthy = b'H' * (256 * KIB)
            self.assertEqual(put_frame(ep, 'shot', 8, shared)[0], 200)
            self.assertEqual(put_frame(ep, 'plate', 3, shared)[0], 200)
            self.assertEqual(put_frame(ep, 'plate', 4, healthy)[0], 200)
            (root / 'frames' / 'blobs' / digest(shared)).unlink()
        with serving(make_node(root, budget=768 * KIB)) as endpoint:
            # Healthy bytes are served exactly as recorded.
            status, headers, payload = http_call(
                endpoint, 'GET', '/frames/plate/4')
            self.assertEqual(status, 200)
            self.assertEqual(payload, healthy)
            self.assertEqual(headers.get('X-Frame-SHA256'),
                             digest(healthy))
            # The damaged charge is retained even though the file vanished:
            # any distinct new content exceeds the full budget.
            extra = b'E' * (256 * KIB)
            status, _h, payload = put_frame(
                endpoint, 'plate', 5, extra)
            self.assertEqual(status, 507)
            self.assertIn(b'frame_capacity', payload)

    def test_damage_does_not_vanish_after_a_second_reopen(self):
        data = b'persist the damage marker'
        self._seed_shared_body(data)
        (self.root / 'frames' / 'blobs' / digest(data)).write_bytes(
            b'P' * len(data))
        first = self.reopen()
        self.assertIn(digest(data), first.frame_cache._damaged)
        second = make_node(self.root, budget=1536 * KIB)
        with serving(second) as endpoint:
            status, _h, _p = http_call(
                endpoint, 'GET', '/frames/shot/8')
            self.assertEqual(status, 503)


class PutRepairTests(DamageTestBase):
    def _damage(self, data):
        self.put_ok('shot', 8, data)
        self.put_ok('plate', 3, data)
        (self.root / 'frames' / 'blobs' / digest(data)).write_bytes(
            b'!' * len(data))
        self.reopen_node = self.reopen()
        return self.reopen_node

    def test_repair_heals_every_shared_registration_without_extra_quota(self):
        data = b'original shared frame bytes'
        node = self._damage(data)
        with serving(node) as endpoint:
            # Repair through one of the registered keys with the original
            # digest, original length and complete original body.
            status, _h, payload = put_frame(
                endpoint, 'shot', 8, data, expect=True)
            self.assertEqual(status, 200, payload)
            self.assertEqual(json.loads(payload), {'sha256': digest(data)})
            # Both registrations now deliver the original bytes.
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/shot/8')
            self.assertEqual((status, payload), (200, data))
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/plate/3')
            self.assertEqual((status, payload), (200, data))
        # A forced reopen keeps the healed state: nothing is damaged anymore.
        again = make_node(self.root, budget=1536 * KIB)
        self.assertNotIn(digest(data), again.frame_cache._damaged)
        with serving(again) as endpoint:
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/plate/3')
            self.assertEqual((status, payload), (200, data))
        # The same content still occupies exactly one blob of its size.
        self.assertEqual(disk_usage(self.root / 'frames' / 'blobs'),
                         len(data))

    def test_repair_validation_status_codes(self):
        data = b'validation status codes'
        node = self._damage(data)
        with serving(node) as endpoint:
            # Body digest mismatch: 422, the frame stays damaged.
            wrong = b'w' * len(data)
            status, _h, payload = put_raw(
                endpoint, 'shot', 8, wrong, digest(data))
            self.assertEqual(status, 422)
            self.assertIn(b'frame_digest_mismatch', payload)
            # Re-declaring another digest stays a 409 conflict.
            status, _h, payload = put_raw(
                endpoint, 'shot', 8, wrong, digest(wrong))
            self.assertEqual(status, 409)
            self.assertIn(b'frame_conflict', payload)
            # A declared length that differs from the recorded body is 400.
            # The Content-Length has to be forged over a raw socket because
            # the regular client derives it from the actual body length.
            host, tcp_port = endpoint.split(':')
            sock = socket.create_connection((host, int(tcp_port)))
            try:
                sock.sendall(
                    (f'PUT /frames/shot/8 HTTP/1.1\r\nHost: {endpoint}\r\n'
                     f'Content-Length: {len(data) + 100}\r\n'
                     f'X-Frame-SHA256: {digest(data)}\r\n\r\n').encode())
                head = b''
                while b'\r\n\r\n' not in head:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    head += chunk
                self.assertIn(b' 400 ', head)
            finally:
                sock.close()
            # An unregistered key that passes the job/frame check may still
            # not point at a damaged digest: 503 frame_damaged.
            status, _h, payload = put_raw(
                endpoint, 'shot', 9, data, digest(data))
            self.assertEqual(status, 503)
            self.assertIn(b'frame_damaged', payload)
            # An unknown job is still 404 before any damage decision.
            status, _h, payload = put_raw(
                endpoint, 'ghost', 1, data, digest(data))
            self.assertEqual(status, 404)
        # Nothing healed: both frames remain damaged after a reopen.
        again = make_node(self.root, budget=1536 * KIB)
        self.assertIn(digest(data), again.frame_cache._damaged)

    def test_rejected_repair_frees_capacity_for_retry(self):
        data = b'x' * (512 * KIB)
        node = self._damage(data)
        # A second 512 KiB healthy blob fills the 1536 KiB budget together
        # with the 512 KiB damaged charge (plus existing small frames stay
        # small here, so use a fresh root for exact accounting).
        root = Path(self.enterContext(TemporaryDirectory()))
        fresh = make_node(root, budget=MIB)
        with serving(fresh) as ep:
            fresh.dispatch('PUT', '/jobs/shot', {'frame': 20})
            body = b'A' * (512 * KIB)
            self.assertEqual(put_frame(ep, 'shot', 1, body)[0], 200)
            self.assertEqual(put_frame(ep, 'shot', 2,
                                       b'B' * (512 * KIB))[0], 200)
            (root / 'frames' / 'blobs' / digest(body)).unlink()
        reopened = make_node(root, budget=MIB)
        with serving(reopened) as ep:
            bad = b'A' * (512 * KIB - 1) + b'Z'
            # Wrong digest -> 422, spool and charge released.
            status, _h, _p = put_raw(ep, 'shot', 1, bad, digest(body))
            self.assertEqual(status, 422)
            # The same-length repair can now reserve and succeed.
            status, _h, payload = put_frame(ep, 'shot', 1, body)
            self.assertEqual(status, 200, payload)
            self.assertEqual(
                http_call(ep, 'GET', '/frames/shot/1')[2], body)

    def test_single_repair_flight_returns_frame_busy(self):
        data = b'busy repair content'
        node = self._damage(data)
        cache = node.frame_cache
        host, port = self.endpoint.split(':')
        with serving(node) as endpoint:
            host, port = endpoint.split(':')
            holder = socket.create_connection((host, int(port)))
            try:
                holder.sendall(
                    (f'PUT /frames/shot/8 HTTP/1.1\r\nHost: {endpoint}\r\n'
                     f'Content-Length: {len(data)}\r\n'
                     f'X-Frame-SHA256: {digest(data)}\r\n'
                     f'Expect: 100-continue\r\n\r\n').encode())
                self.assertIn(b'100 Continue', holder.recv(1024))
                # Pause the repair mid-body.
                holder.sendall(data[:8])
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and \
                        digest(data) not in cache._repairs:
                    time.sleep(0.02)
                self.assertIn(digest(data), cache._repairs)
                # A second ordinary repair of the same damaged body: busy.
                status, _h, payload = put_frame(
                    endpoint, 'plate', 3, data)
                self.assertEqual(status, 409)
                self.assertIn(b'frame_busy', payload)
                # Deleting either damaged registration: busy too.
                for path in ('/frames/shot/8', '/frames/plate/3'):
                    status, _h, payload = http_call(
                        endpoint, 'DELETE', path)
                    self.assertEqual(status, 409)
                    self.assertIn(b'frame_busy', payload)
                # The damaged frames still answer 503 while repair is paused.
                for path in ('/frames/shot/8', '/frames/plate/3'):
                    status, _h, payload = http_call(
                        endpoint, 'GET', path)
                    self.assertEqual(status, 503)
                    self.assertIn(b'frame_damaged', payload)
                # An unregistered key stays 503, not busy.
                status, _h, payload = put_raw(
                    endpoint, 'shot', 10, data, digest(data))
                self.assertEqual(status, 503)
            finally:
                holder.sendall(data[8:])
                head = b''
                while b'\r\n\r\n' not in head:
                    head += holder.recv(4096)
                self.assertIn(b' 200 ', head)
                holder.close()
        self.assertNotIn(digest(data), cache._repairs)

    def test_paused_repair_keeps_other_traffic_moving(self):
        data = b'paused repair payload'
        healthy = b'parallel healthy frame'
        node = self._damage(data)
        cache = node.frame_cache
        with serving(node) as endpoint:
            host, port = endpoint.split(':')
            holder = socket.create_connection((host, int(port)))
            try:
                holder.sendall(
                    (f'PUT /frames/shot/8 HTTP/1.1\r\nHost: {endpoint}\r\n'
                     f'Content-Length: {len(data)}\r\n'
                     f'X-Frame-SHA256: {digest(data)}\r\n\r\n').encode())
                holder.sendall(data[:6])
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and \
                        digest(data) not in cache._repairs:
                    time.sleep(0.02)
                # An independent healthy frame read completes on the same
                # reopened server while the repair stays paused.
                self.assertEqual(
                    put_frame(endpoint, 'plate', 4, healthy)[0], 200)
                status, _h, payload = http_call(
                    endpoint, 'GET', '/frames/plate/4')
                self.assertEqual((status, payload), (200, healthy))
                # A checkpoint write for another job completes too.
                result = node.dispatch('PUT', '/jobs/other',
                                       {'frame': 7})
                self.assertEqual(result, {'frame': 7})
            finally:
                holder.sendall(data[6:])
                head = b''
                while b'\r\n\r\n' not in head:
                    head += holder.recv(4096)
                holder.close()

    def test_delete_last_damaged_registration_reclaims_capacity(self):
        data = b'delete me eventually'
        node = self._damage(data)
        with serving(node) as endpoint:
            status, _h, _p = http_call(
                endpoint, 'DELETE', '/frames/shot/8')
            self.assertEqual(status, 204)
            # One registration still references the damaged content, so the
            # charge remains and the surviving frame stays damaged.
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/plate/3')
            self.assertEqual(status, 503)
            self.assertIn(b'frame_damaged', payload)
            status, _h, _p = http_call(
                endpoint, 'DELETE', '/frames/plate/3')
            self.assertEqual(status, 204)
            # The last registration gone: blob row, marker and charge vanish.
            cache = node.frame_cache
            self.assertNotIn(digest(data), cache._blobs)
            self.assertNotIn(digest(data), cache._damaged)
            self.assertFalse(
                (self.root / 'frames' / 'blobs' / digest(data)).exists())
            # The freed capacity is immediately reusable.
            replacement = b'R' * (512 * KIB)
            status, _h, _p = put_frame(
                endpoint, 'plate', 3, replacement)
            self.assertEqual(status, 200)

    def test_repair_reuses_the_same_single_capacity_charge(self):
        data = b'Q' * (512 * KIB)
        node = self._damage(data)
        cache = node.frame_cache
        with serving(node) as endpoint:
            before = disk_usage(self.root / 'frames')
            status, _h, _p = put_frame(endpoint, 'shot', 8, data)
            self.assertEqual(status, 200)
            after = disk_usage(self.root / 'frames')
        # No second copy of the body and no staging leftovers.
        self.assertEqual(after, before)
        self.assertEqual(list((self.root / 'frames' / 'staging').iterdir()),
                         [])
        self.assertEqual(cache._used_locked(),
                         sum(cache._blobs.values()))
        self.assertEqual(cache._blobs[digest(data)], len(data))


class BundleHealTests(DamageTestBase):
    def _damaged_shared(self, data, other=b'healthy plate four body'):
        self.put_ok('shot', 8, data)
        self.put_ok('plate', 3, data)
        self.put_ok('plate', 4, other)
        (self.root / 'frames' / 'blobs' / digest(data)).write_bytes(
            b'@' * len(data))
        node = self.reopen()
        return node, data, other

    def test_bundle_get_refuses_damaged_job_with_503(self):
        node, data, other = self._damaged_shared(b'shot job damaged body')
        with serving(node) as endpoint:
            # Both jobs that own a damaged registration are refused wholesale.
            for job in ('shot', 'plate'):
                status, _h, payload = http_call(
                    endpoint, 'GET', f'/shot-bundles/{job}')
                self.assertEqual(status, 503, job)
                self.assertIn(b'frame_damaged', payload)
                # The response is an error document, never a 200 with a残包.
                self.assertNotIn(b'SHOT', payload[:4])
            # A fully healthy job still exports a normal 200 bundle.
            node.dispatch('PUT', '/jobs/clean', {'frame': 5})
            clean_body = b'a job with no damage at all'
            self.assertEqual(
                put_frame(endpoint, 'clean', 1, clean_body)[0], 200)
            status, _h, blob = http_call(
                endpoint, 'GET', '/shot-bundles/clean')
            self.assertEqual(status, 200)
            self.assertTrue(blob.startswith(b'SHOT'))

    def test_valid_bundle_heals_and_publishes_together(self):
        data = b'heal me through a bundle'
        node, _data, other = self._damaged_shared(data)
        with serving(node) as endpoint:
            bundle = build_bundle(10, 0, {3: data, 8: data})
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/restored', bundle)
            self.assertEqual(status, 201, payload)
            self.assertEqual(json.loads(payload),
                             {'frame': 10, 'epoch': 0, 'frames': 2})
            # The new job and the healed old registrations are both readable.
            for path in ('/frames/restored/3', '/frames/restored/8',
                         '/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual((status, payload), (200, data), path)
            # The damaged content was charged only once: no extra quota.
            cache = node.frame_cache
            self.assertNotIn(digest(data), cache._damaged)
            self.assertEqual(cache._blobs[digest(data)], len(data))
            self.assertEqual(disk_usage(self.root / 'frames' / 'blobs'),
                             len(data) + len(other))
        # Forced reopen keeps both the healed bodies and the imported job.
        again = make_node(self.root, budget=1536 * KIB)
        self.assertNotIn(digest(data), again.frame_cache._damaged)
        with serving(again) as endpoint:
            status, state = request(endpoint, 'GET', '/jobs/restored')
            self.assertEqual((status, state), (200, {'frame': 10}))
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/shot/8')
            self.assertEqual((status, payload), (200, data))

    def test_bundle_with_bad_last_record_leaves_damage_untouched(self):
        data = b'first good then bad record'
        node, _d, _o = self._damaged_shared(data)
        with serving(node) as endpoint:
            good = build_bundle(10, 0, {3: data})
            bad_payload = b'Z' * len(data)
            # Header says two records; the first carries the real repair
            # body, the last record declares a wrong digest for its bytes.
            blob = bytearray(encode_header(10, 0, 2))
            blob += encode_record_header(3, len(data),
                                         hashlib.sha256(data).digest())
            blob += data
            blob += encode_record_header(8, len(bad_payload),
                                         hashlib.sha256(data).digest())
            blob += bad_payload
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/rejected', bytes(blob))
            self.assertEqual(status, 400)
            self.assertIn(b'invalid_bundle', payload)
            for path in ('/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual(status, 503, path)
                self.assertIn(b'frame_damaged', payload)
            self.assertEqual(
                request(endpoint, 'GET', '/jobs/rejected')[0], 404)
            # Staging spools were cleaned and the repair slot released.
            self.assertEqual(
                list((self.root / 'frames' / 'staging').iterdir()), [])
            cache = node.frame_cache
            self.assertNotIn(digest(data), cache._repairs)
            self.assertIn(digest(data), cache._damaged)

    def test_competing_bundle_repair_gets_frame_busy(self):
        data = b'bundle versus ordinary repair'
        node, _d, _o = self._damaged_shared(data)
        cache = node.frame_cache
        with serving(node) as endpoint:
            host, port = endpoint.split(':')
            bundle = build_bundle(10, 0, {8: data})
            holder = socket.create_connection((host, int(port)))
            try:
                holder.sendall(
                    (f'PUT /shot-bundles/half HTTP/1.1\r\n'
                     f'Host: {endpoint}\r\n'
                     f'Content-Length: {len(bundle)}\r\n'
                     f'Expect: 100-continue\r\n\r\n').encode())
                reply = b''
                while b'\r\n\r\n' not in reply:
                    reply += holder.recv(4096)
                self.assertIn(b'100 Continue', reply)
                # Send past the 20-byte bundle header and the 48-byte record
                # header so the repair slot is actually claimed before the
                # connection is held open.
                holder.sendall(bundle[:HEADER_SIZE + RECORD_HEADER_SIZE + 1])
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and \
                        digest(data) not in cache._repairs:
                    time.sleep(0.02)
                self.assertIn(digest(data), cache._repairs)
                # An ordinary repair of the same body must wait: frame_busy.
                status, _h, payload = put_frame(
                    endpoint, 'shot', 8, data)
                self.assertEqual(status, 409)
                self.assertIn(b'frame_busy', payload)
                # Deletes of the damaged registrations are likewise refused.
                status, _h, payload = http_call(
                    endpoint, 'DELETE', '/frames/plate/3')
                self.assertEqual(status, 409)
                self.assertIn(b'frame_busy', payload)
            finally:
                holder.close()
            # Once the disconnected import aborts, a retry repairs normally.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and \
                    digest(data) in cache._repairs:
                time.sleep(0.02)
            status, _h, payload = put_frame(
                endpoint, 'shot', 8, data)
            self.assertEqual(status, 200, payload)

    def test_ordinary_repair_blocks_competing_bundle(self):
        data = b'ordinary repair first then bundle'
        node, _d, _o = self._damaged_shared(data)
        cache = node.frame_cache
        with serving(node) as endpoint:
            host, port = endpoint.split(':')
            holder = socket.create_connection((host, int(port)))
            try:
                holder.sendall(
                    (f'PUT /frames/shot/8 HTTP/1.1\r\nHost: {endpoint}\r\n'
                     f'Content-Length: {len(data)}\r\n'
                     f'X-Frame-SHA256: {digest(data)}\r\n\r\n').encode())
                holder.sendall(data[:5])
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and \
                        digest(data) not in cache._repairs:
                    time.sleep(0.02)
                self.assertIn(digest(data), cache._repairs)
                # A bundle that would heal the same damaged body cannot even
                # reserve its repair record: 409 frame_busy, not a later
                # failure, and nothing from it becomes visible.
                bundle = build_bundle(10, 0, {8: data})
                status, _h, payload = http_call(
                    endpoint, 'PUT', '/shot-bundles/blocked', bundle)
                self.assertEqual(status, 409)
                self.assertIn(b'frame_busy', payload)
                self.assertEqual(
                    request(endpoint, 'GET', '/jobs/blocked')[0], 404)
                # The damaged frames stay damaged while the repair is paused.
                for path in ('/frames/shot/8', '/frames/plate/3'):
                    status, _h, payload = http_call(
                        endpoint, 'GET', path)
                    self.assertEqual(status, 503)
            finally:
                holder.sendall(data[5:])
                head = b''
                while b'\r\n\r\n' not in head:
                    head += holder.recv(4096)
                self.assertIn(b' 200 ', head)
                holder.close()
            # The ordinary repair won and healed both registrations.
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/plate/3')
            self.assertEqual((status, payload), (200, data))

    def test_target_name_race_returns_409_without_healing(self):
        data = b'name race keeps the damage'
        node, _d, _o = self._damaged_shared(data)
        with serving(node) as endpoint:
            # An ordinary checkpoint request claims the target name first.
            status, _ = request(endpoint, 'PUT', '/jobs/restored',
                                {'frame': 1})
            self.assertEqual(status, 200)
            bundle = build_bundle(10, 0, {8: data})
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/restored', bundle)
            self.assertEqual(status, 409)
            self.assertIn(b'job_exists', payload)
            # The old registrations were not healed as a side effect.
            for path in ('/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual(status, 503)
                self.assertIn(b'frame_damaged', payload)
            cache = node.frame_cache
            self.assertIn(digest(data), cache._damaged)
            self.assertNotIn(digest(data), cache._repairs)

    def test_bundle_heal_takes_no_second_quota_when_cache_full(self):
        data = b'D' * (512 * KIB)
        # Fresh tight node: two 512 KiB bodies fill a 1 MiB budget.
        root = Path(self.enterContext(TemporaryDirectory()))
        tight = make_node(root, budget=MIB)
        with serving(tight) as ep:
            tight.dispatch('PUT', '/jobs/shot', {'frame': 20})
            tight.dispatch('PUT', '/jobs/plate', {'frame': 20})
            self.assertEqual(put_frame(ep, 'shot', 8, data)[0], 200)
            self.assertEqual(
                put_frame(ep, 'plate', 4, b'P' * (512 * KIB))[0], 200)
            (root / 'frames' / 'blobs' / digest(data)).unlink()
        reopened = make_node(root, budget=MIB)
        with serving(reopened) as ep:
            # An unrelated upload still fails on the full quota.
            extra = b'N' * (128 * KIB)
            status, _h, payload = put_frame(ep, 'plate', 5, extra)
            self.assertEqual(status, 507)
            self.assertIn(b'frame_capacity', payload)
            bundle = build_bundle(10, 0, {8: data})
            status, _h, payload = http_call(
                ep, 'PUT', '/shot-bundles/restored', bundle)
            self.assertEqual(status, 201, payload)
            status, _h, payload = http_call(ep, 'GET', '/frames/shot/8')
            self.assertEqual((status, payload), (200, data))
            self.assertLessEqual(disk_usage(root / 'frames'), MIB)


class BundleMemoryTests(unittest.TestCase):
    """The bundle receiver spools payloads instead of buffering them.

    RSS is measured on the *node* process (a real ``frame_server.py``
    subprocess), not on the test driver, because the requirement bounds the
    receiver's footprint while a 12 MiB damaged bundle streams in.
    """

    @staticmethod
    def _rss_kib(pid):
        status = Path(f'/proc/{pid}/status').read_text()
        for line in status.splitlines():
            if line.startswith('VmRSS:'):
                return int(line.split()[1])
        raise RuntimeError('VmRSS unavailable')

    def _start_node(self, root, port, budget):
        err = open(root / 'server.err', 'wb')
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
                # The launcher only prints the chosen port once; close the
                # read end so the pipe does not leak across the test run.
                process.stdout.close()
                return process, err
            if process.poll() is not None:
                process.stdout.close()
                err.close()
                raise AssertionError((root / 'server.err').read_text())
            time.sleep(0.02)
        process.kill()
        err.close()
        raise TimeoutError('frame server did not start')

    @staticmethod
    def _free_port():
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    def test_twelve_mib_bundle_heal_stays_under_six_mib_rss_growth(self):
        size = MIB
        count = 12
        root = Path(self.enterContext(TemporaryDirectory()))
        root.mkdir(exist_ok=True)
        port = self._free_port()
        endpoint = f'127.0.0.1:{port}'
        payloads = [bytes([(i + 1) % 256]) * size for i in range(count)]
        process, err = self._start_node(root, port, 16 * MIB)
        try:
            self.assertEqual(request(endpoint, 'PUT', '/jobs/shot',
                                     {'frame': count + 1})[0], 200)
            for index, data in enumerate(payloads):
                self.assertEqual(
                    put_frame_resilient(endpoint, 'shot', index,
                                        data)[0], 200)
        finally:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=10)
            err.close()
        # Equal-length corruption of every one of the twelve bodies.
        blob_dir = root / 'frames' / 'blobs'
        for index, data in enumerate(payloads):
            corrupted = bytes([(index * 13 + 5) % 256]) * size
            (blob_dir / digest(data)).write_bytes(corrupted)
        process, err = self._start_node(root, port, 16 * MIB)
        try:
            bundle = build_bundle(count + 1, 0,
                                  {index: data for index, data
                                   in enumerate(payloads)})
            baseline = self._rss_kib(process.pid)
            peak = {'value': baseline}
            stop = Event()

            def sample():
                while not stop.wait(0.01):
                    try:
                        peak['value'] = max(peak['value'],
                                            self._rss_kib(process.pid))
                    except (FileNotFoundError, ProcessLookupError):
                        return

            sampler = Thread(target=sample)
            sampler.start()
            try:
                status, _h, payload = http_call(
                    endpoint, 'PUT', '/shot-bundles/restored', bundle)
                self.assertEqual(status, 201, payload)
            finally:
                stop.set()
                sampler.join(timeout=3)
            growth = peak['value'] - baseline
            for index, data in enumerate(payloads):
                status, _h, payload = http_call(
                    endpoint, 'GET', f'/frames/shot/{index}')
                self.assertEqual((status, payload), (200, data))
            # Streaming to disk: peak RSS growth for the 12 MiB import must
            # stay below half its size (6 MiB).
            self.assertLess(growth * 1024, 6 * MIB,
                            f'node RSS grew {growth} KiB')
            self.assertLessEqual(disk_usage(root / 'frames'), 16 * MIB)
        finally:
            process.send_signal(signal.SIGTERM)
            process.wait(timeout=10)
            err.close()


class ForcedRestartAcceptanceTests(unittest.TestCase):
    """End-to-end acceptance run against real subprocess node restarts."""

    def _start_node(self, root, port, budget):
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

    @staticmethod
    def _free_port():
        probe = socket.socket()
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
        probe.close()
        return port

    @contextmanager
    def _node_session(self, root, port, budget):
        process, err = self._start_node(root, port, budget)
        holder = {'process': process}
        try:
            yield holder
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
                process.wait(timeout=10)
            err.close()

    def test_full_damage_repair_acceptance_flow(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        root.mkdir(exist_ok=True)
        port = self._free_port()
        endpoint = f'127.0.0.1:{port}'
        size = 256 * KIB
        budget = 3 * size
        shared = b'S' * size
        plate4 = b'P' * size
        with self._node_session(root, port, budget):
            self.assertEqual(request(endpoint, 'PUT', '/jobs/shot',
                                     {'frame': 20})[0], 200)
            self.assertEqual(request(endpoint, 'PUT', '/jobs/plate',
                                     {'frame': 20})[0], 200)
            # shot/8 and plate/3 share one body; plate/4 fills the cache.
            self.assertEqual(
                put_frame(endpoint, 'shot', 8, shared)[0], 200)
            self.assertEqual(
                put_frame(endpoint, 'plate', 3, shared)[0], 200)
            self.assertEqual(
                put_frame(endpoint, 'plate', 4, plate4)[0], 200)
        # Equal-length, different-value corruption while the node is down.
        blob = root / 'frames' / 'blobs' / digest(shared)
        blob.write_bytes(b'X' * size)

        with self._node_session(root, port, budget) as session:
            for path in ('/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual(status, 503, path)
                self.assertIn(b'frame_damaged', payload)
            # Healthy frame unchanged; new unrelated content hits 507.
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/plate/4')
            self.assertEqual((status, payload), (200, plate4))
            status, _h, payload = put_frame(
                endpoint, 'plate', 5, b'N' * (size + 1))
            self.assertEqual(status, 507)
            self.assertIn(b'frame_capacity', payload)

            # First bundle: correct repair body first, wrong final digest.
            bad_blob = bytearray(encode_header(20, 0, 2))
            bad_blob += encode_record_header(
                3, size, hashlib.sha256(shared).digest())
            bad_blob += shared
            bad_payload = b'Z' * size
            bad_blob += encode_record_header(
                8, size, hashlib.sha256(shared).digest())
            bad_blob += bad_payload
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/rejected', bytes(bad_blob))
            self.assertEqual(status, 400)
            for path in ('/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual(status, 503, path)

            # Legal bundle, sent slowly; interleave live traffic, then kill.
            good = build_bundle(20, 0, {3: shared, 8: shared})
            holder = socket.create_connection(('127.0.0.1', port))
            try:
                holder.sendall(
                    (f'PUT /shot-bundles/restored HTTP/1.1\r\n'
                     f'Host: {endpoint}\r\n'
                     f'Content-Length: {len(good)}\r\n'
                     f'Expect: 100-continue\r\n\r\n').encode())
                reply = b''
                while b'\r\n\r\n' not in reply:
                    reply += holder.recv(4096)
                self.assertIn(b'100 Continue', reply)
                holder.sendall(good[:len(good) // 2])
                # While the heal is still streaming: healthy read and an
                # unrelated checkpoint write must complete.
                status, _h, payload = http_call(
                    endpoint, 'GET', '/frames/plate/4')
                self.assertEqual((status, payload), (200, plate4))
                status, _ = request(endpoint, 'PUT', '/jobs/other',
                                    {'frame': 9})
                self.assertEqual(status, 200)
                holder.close()
                holder = None
                # Forcibly end the receiver before the import can take effect.
                process = session['process']
                process.send_signal(signal.SIGKILL)
                self.assertEqual(process.wait(timeout=10), -signal.SIGKILL)
            finally:
                if holder is not None:
                    holder.close()

        # Reopen: interrupted import published nothing; damage persists.
        with self._node_session(root, port, budget):
            for path in ('/frames/shot/8', '/frames/plate/3'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual(status, 503, path)
            self.assertEqual(
                request(endpoint, 'GET', '/jobs/restored')[0], 404)
            self.assertEqual(
                list((root / 'frames' / 'staging').iterdir()), [])

            # Retry the legal bundle to completion.
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/restored', good)
            self.assertEqual(status, 201, payload)
            for path in ('/frames/shot/8', '/frames/plate/3',
                         '/frames/restored/3', '/frames/restored/8'):
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual((status, payload), (200, shared), path)

            # Target-name race: ordinary checkpoint creates the name.
            raced = build_bundle(20, 0, {8: shared})
            self.assertEqual(
                request(endpoint, 'PUT', '/jobs/raced',
                        {'frame': 1})[0], 200)
            status, _h, payload = http_call(
                endpoint, 'PUT', '/shot-bundles/raced', raced)
            self.assertEqual(status, 409)
            self.assertIn(b'job_exists', payload)

        # Another forced reopen: every acknowledged result is consistent.
        with self._node_session(root, port, budget):
            for path in ('/frames/shot/8', '/frames/plate/3',
                         '/frames/restored/3', '/frames/restored/8',
                         '/frames/plate/4'):
                expected = plate4 if path == '/frames/plate/4' else shared
                status, _h, payload = http_call(
                    endpoint, 'GET', path)
                self.assertEqual((status, payload), (200, expected), path)
            self.assertEqual(
                request(endpoint, 'GET', '/jobs/restored')[0], 200)
            # A different missing body repaired through an ordinary PUT
            # reuses the same single capacity charge.
            solo = b'T' * size
            self.assertEqual(
                put_frame(endpoint, 'shot', 9, solo)[0], 200)
            before = disk_usage(root / 'frames')
            (root / 'frames' / 'blobs' / digest(solo)).unlink()

        with self._node_session(root, port, budget):
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/shot/9')
            self.assertEqual(status, 503)
            self.assertIn(b'frame_damaged', payload)
            status, _h, payload = put_frame(
                endpoint, 'shot', 9, solo)
            self.assertEqual(status, 200, payload)
            self.assertEqual(disk_usage(root / 'frames'), before)
            status, _h, payload = http_call(
                endpoint, 'GET', '/frames/shot/9')
            self.assertEqual((status, payload), (200, solo))


if __name__ == '__main__':
    unittest.main()
