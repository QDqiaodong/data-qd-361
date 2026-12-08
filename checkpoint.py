"""Monotonic renderer checkpoints and an online store cutover gateway."""
import argparse
from contextlib import closing
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import NamedTemporaryFile
from threading import Lock

JOB = re.compile(r'[a-zA-Z0-9_-]{1,64}')
MAX_ROWS = 4096
MAX_BODY = 1 << 20
MAX_FRAME = (1 << 63) - 1


class Rejected(ValueError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def progress(value):
    if type(value) is not int or not 0 <= value <= MAX_FRAME:
        raise Rejected(400, 'invalid frame number')
    return value


def job_advance(body):
    if type(body) is not dict or body.keys() != {'frame'}:
        raise Rejected(400, 'expected a frame field')
    return progress(body['frame'])


class Node:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as conn, conn:
            conn.execute('PRAGMA journal_mode=WAL')
            conn.execute('CREATE TABLE IF NOT EXISTS state (job TEXT PRIMARY KEY, frame INTEGER NOT NULL)')

    def connect(self):
        return sqlite3.connect(self.path, timeout=3)

    def dispatch(self, method, path, body):
        with closing(self.connect()) as conn, conn:
            if path == '/snapshot' and method == 'GET':
                return dict(conn.execute('SELECT job, frame FROM state'))
            if path == '/snapshot' and method == 'PUT':
                if (type(body) is not dict or len(body) > MAX_ROWS
                        or any(not JOB.fullmatch(key) for key in body)):
                    raise Rejected(400, 'invalid snapshot')
                rows = [(key, progress(value)) for key, value in body.items()]
                conn.execute('DELETE FROM state')
                conn.executemany('INSERT INTO state VALUES (?,?)', rows)
                return {'jobs': len(rows)}
            job = job_path(path)
            if method == 'GET':
                frame = lookup(conn, job)
                if frame is None:
                    raise Rejected(404, 'unknown job')
                return {'frame': frame}
            if method != 'PUT':
                raise Rejected(405, 'method unavailable')
            frame = job_advance(body)
            conn.execute('BEGIN IMMEDIATE')
            before = lookup(conn, job)
            if before is not None and frame < before:
                raise Rejected(409, 'checkpoint would move backwards')
            if before is None and conn.execute('SELECT count(*) FROM state').fetchone()[0] >= MAX_ROWS:
                raise Rejected(507, 'job capacity reached')
            conn.execute('INSERT INTO state VALUES (?,?) ON CONFLICT(job) DO UPDATE SET frame=excluded.frame',
                         (job, frame))
            return {'frame': frame}


def lookup(conn, job):
    row = conn.execute('SELECT frame FROM state WHERE job=?', (job,)).fetchone()
    return row[0] if row else None


def job_path(path):
    prefix = '/jobs/'
    if not path.startswith(prefix) or not JOB.fullmatch(path[len(prefix):]):
        raise Rejected(404, 'unknown endpoint')
    return path[len(prefix):]


def request(endpoint, method, path, body=None):
    conn = HTTPConnection(endpoint, timeout=3)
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


class Gateway:
    def __init__(self, old, new, phase_path):
        self.old, self.new, self.phase_path = old, new, phase_path
        self.lock = Lock()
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

    def dispatch(self, method, path, body):
        with self.lock:
            if method == 'GET' and path == '/phase':
                return {'phase': self.phase}
            if method == 'POST' and path == '/mirror':
                if self.phase == 'target':
                    raise Rejected(409, 'target is already authoritative')
                snapshot = upstream(self.old, 'GET', '/snapshot')
                upstream(self.new, 'PUT', '/snapshot', snapshot)
                self.record_phase('dual')
                return {'phase': self.phase, 'jobs': len(snapshot)}
            if method == 'POST' and path == '/promote':
                if self.phase != 'dual':
                    raise Rejected(409, 'mirroring is required')
                source = upstream(self.old, 'GET', '/snapshot')
                if source != upstream(self.new, 'GET', '/snapshot'):
                    raise Rejected(409, 'checkpoint snapshots diverged')
                self.record_phase('target')
                return {'phase': self.phase, 'jobs': len(source)}
            job_path(path)
            if method not in ('GET', 'PUT'):
                raise Rejected(405, 'method unavailable')
            if method == 'PUT':
                job_advance(body)
            canonical = self.new if self.phase == 'target' else self.old
            result = upstream(canonical, method, path, body)
            if self.phase == 'dual' and method == 'PUT':
                try:
                    mirrored = upstream(self.new, method, path, body)
                    if mirrored != result:
                        raise Rejected(409, 'mirror disagreed')
                except Rejected as exc:
                    raise Rejected(503, 'source advanced; target confirmation unavailable') from exc
            return result


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(5)
        super().setup()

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

    do_GET = do_POST = do_PUT = exchange

    def log_message(self, _format, *args):
        pass


def server(app, host, port):
    http = ThreadingHTTPServer((host, port), Handler)
    http.app = app
    return http


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='mode', required=True)
    node = commands.add_parser('node')
    node.add_argument('db')
    gateway = commands.add_parser('gateway')
    gateway.add_argument('old')
    gateway.add_argument('new')
    gateway.add_argument('phase', type=Path)
    for command in (node, gateway):
        command.add_argument('--host', default='127.0.0.1')
        command.add_argument('--port', type=int, default=8080)
    args = parser.parse_args()
    app = Node(args.db) if args.mode == 'node' else Gateway(args.old, args.new, args.phase)
    with server(app, args.host, args.port) as http:
        http.serve_forever()


if __name__ == '__main__':
    main()
