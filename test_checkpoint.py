from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from checkpoint import Gateway, Node, Rejected, request, server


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


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.original = Node(self.root / 'old.sqlite')
        self.replica = Node(self.root / 'new.sqlite')
        self.old = self.enterContext(serving(self.original))
        self.new = self.enterContext(serving(self.replica))
        self.phase = self.root / 'phase'
        self.gateway = self.enterContext(serving(Gateway(self.old, self.new, self.phase)))

    def test_schema_rejects_rollback_and_invalid_frames(self):
        for value, code in ((6, 200), (6, 200), (5, 409), (True, 400), (2**63, 400)):
            self.assertEqual(request(self.gateway, 'PUT', '/jobs/renderer', {'frame': value})[0], code)
        self.assertEqual(request(self.gateway, 'GET', '/jobs/renderer'), (200, {'frame': 6}))

    def test_cutover_rejects_divergence_and_survives_restart(self):
        self.assertEqual(request(self.gateway, 'POST', '/promote')[0], 409)
        request(self.gateway, 'PUT', '/jobs/renderer', {'frame': 24})
        self.assertEqual(request(self.gateway, 'POST', '/mirror'), (200, {'phase': 'dual', 'jobs': 1}))
        request(self.new, 'PUT', '/jobs/renderer', {'frame': 25})
        self.assertEqual(request(self.gateway, 'POST', '/promote'),
                         (409, {'error': 'checkpoint snapshots diverged'}))
        self.assertEqual(request(self.gateway, 'GET', '/jobs/renderer'), (200, {'frame': 24}))
        request(self.gateway, 'POST', '/mirror')
        self.assertEqual(request(self.gateway, 'POST', '/promote'), (200, {'phase': 'target', 'jobs': 1}))
        with serving(Gateway(self.old, self.new, self.phase)) as reopened:
            self.assertEqual(request(reopened, 'PUT', '/jobs/renderer', {'frame': 32}), (200, {'frame': 32}))
            self.assertEqual(request(reopened, 'POST', '/mirror')[0], 409)
        self.assertEqual(request(self.old, 'GET', '/jobs/renderer'), (200, {'frame': 24}))
        self.assertEqual(request(self.new, 'GET', '/jobs/renderer'), (200, {'frame': 32}))

    def test_dual_write_uncertainty_and_retry(self):
        request(self.gateway, 'PUT', '/jobs/renderer', {'frame': 3})
        request(self.gateway, 'POST', '/mirror')
        request(self.new, 'PUT', '/jobs/renderer', {'frame': 5})
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/renderer', {'frame': 4}),
                         (503, {'error': 'source advanced; target confirmation unavailable'}))
        self.assertEqual(request(self.old, 'GET', '/jobs/renderer'), (200, {'frame': 4}))
        request(self.gateway, 'POST', '/mirror')
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/renderer', {'frame': 4}), (200, {'frame': 4}))
        self.assertEqual(request(self.new, 'GET', '/jobs/renderer'), (200, {'frame': 4}))

    def test_bad_snapshot_keeps_prior_rows(self):
        self.original.dispatch('PUT', '/jobs/kept', {'frame': 8})
        with self.assertRaisesRegex(Rejected, 'invalid frame'):
            self.original.dispatch('PUT', '/snapshot', {'valid': 2, 'bad': -1})
        self.assertEqual(self.original.dispatch('GET', '/snapshot', None), {'kept': 8})
