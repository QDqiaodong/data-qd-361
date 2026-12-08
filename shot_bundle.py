"""Offline shot bundle wire format.

A shot bundle is a self-contained, offline-portable snapshot of one render
job: its checkpoint frame and generation at a single instant, plus the
registered frame numbers and the complete original bytes of every frame.
The format is a fixed big-endian length-prefixed container so a receiving
node can validate it incrementally while spooling it to disk and detect a
truncated or otherwise corrupt bundle before anything becomes readable.

Layout::

    magic        4 bytes  b'SHOT'
    version      1 byte   1
    frame        8 bytes  unsigned checkpoint frame (0..2**63-1)
    epoch        1 byte   generation (0..255)
    reserved     2 bytes  zero (rejected if non-zero)
    frame_count  4 bytes  number of records (0 is allowed)
    record * N:
        frame    8 bytes
        length   8 bytes  payload length (1..1 MiB)
        digest   32 bytes raw sha256 of the payload
        payload  ``length`` bytes, verified against ``digest``

A bundle never exceeds 20 MiB; the limit is enforced on export and on
import.  The per-record sha256 digests are the same content addresses the
frame cache already uses, so importing a bundle reuses every blob the
target node happens to store already.
"""
from __future__ import annotations

import hashlib
from struct import Struct

MAGIC = b'SHOT'
VERSION = 1
HEADER_SIZE = 20
RECORD_HEADER_SIZE = 48
MAX_BUNDLE_BYTES = 20 << 20      # 20 MiB
MAX_RECORDS = 4096


class BundleError(Exception):
    """Raised when a received bundle cannot be parsed or validated."""


_header = Struct('>4sBQBHI')         # magic, version, frame, epoch, reserved, count
_record_header = Struct('>QQ32s')     # frame, length, digest

assert _header.size == HEADER_SIZE
assert _record_header.size == RECORD_HEADER_SIZE


def encode_header(frame, epoch, frame_count):
    if frame_count > MAX_RECORDS or frame_count < 0:
        raise BundleError('invalid_bundle')
    return _header.pack(MAGIC, VERSION, frame, epoch, 0, frame_count)


def encode_record_header(frame, length, digest):
    return _record_header.pack(frame, length, digest)


class BundleReader:
    """Incremental, socket-friendly parser for an incoming bundle."""

    def __init__(self, rfile, content_length):
        self.rfile = rfile
        self.remaining = content_length

    def _read(self, size):
        if size > self.remaining:
            raise BundleError('invalid_bundle')
        data = self.rfile.read(size)
        if len(data) != size:
            raise BundleError('invalid_bundle')
        self.remaining -= size
        return data

    def read_header(self):
        if self.remaining < HEADER_SIZE:
            raise BundleError('invalid_bundle')
        raw = self._read(HEADER_SIZE)
        magic, version, frame, epoch, reserved, count = _header.unpack(raw)
        if magic != MAGIC or version != VERSION or reserved:
            raise BundleError('invalid_bundle')
        return frame, epoch, count

    def read_record_header(self):
        if self.remaining < RECORD_HEADER_SIZE:
            raise BundleError('invalid_bundle')
        frame, length, digest = _record_header.unpack(
            self._read(RECORD_HEADER_SIZE))
        return frame, length, digest

    def stream_payload(self, length, hasher, sink):
        """Stream exactly ``length`` bytes, hashing and spooling them."""
        remaining = length
        while remaining:
            chunk = self._read(min(64 << 10, remaining))
            hasher.update(chunk)
            sink.write(chunk)
            remaining -= len(chunk)

    def expect_end(self):
        """The declared Content-Length must be exhausted exactly.

        The byte count is tracked by the parser itself; probing ``rfile``
        for another byte would block on a keep-alive connection.
        """
        if self.remaining:
            raise BundleError('invalid_bundle')


def new_hasher():
    return hashlib.sha256()
