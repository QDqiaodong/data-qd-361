from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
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


class HandoffTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.original = Node(self.root / 'old.sqlite')
        self.replica = Node(self.root / 'new.sqlite')
        self.old = self.enterContext(serving(self.original))
        self.new = self.enterContext(serving(self.replica))
        self.phase = self.root / 'phase'
        self.gateway = self.enterContext(serving(Gateway(self.old, self.new, self.phase)))

    def test_handoff_lifecycle_and_unknown_job(self):
        self.assertEqual(request(self.gateway, 'GET', '/handoff/missing'),
                         (404, {'error': 'unknown job'}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/missing', {'epoch': 0})[0], 404)
        request(self.gateway, 'PUT', '/jobs/j', {'frame': 8})
        self.assertEqual(request(self.gateway, 'GET', '/handoff/j'),
                         (200, {'epoch': 0, 'frame': 8}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {'epoch': 0}),
                         (200, {'epoch': 1, 'frame': 8}))
        self.assertEqual(request(self.gateway, 'GET', '/handoff/j'),
                         (200, {'epoch': 1, 'frame': 8}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {'epoch': 0}),
                         (409, {'error': 'stale_epoch'}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {'epoch': 1}),
                         (200, {'epoch': 2, 'frame': 8}))
        self.assertEqual(request(self.gateway, 'GET', '/jobs/j'), (200, {'frame': 8}))

    def test_handoff_epoch_format(self):
        request(self.gateway, 'PUT', '/jobs/j', {'frame': 1})
        for bad in ('0', 256, -1, True, 1.0, None):
            status, body = request(self.gateway, 'POST', '/handoff/j', {'epoch': bad})
            self.assertEqual(status, 400, (bad, status, body))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {}),
                         (400, {'error': 'invalid epoch'}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', None),
                         (400, {'error': 'invalid epoch'}))

    def test_concurrent_handoff_same_epoch_has_one_winner(self):
        request(self.gateway, 'PUT', '/jobs/j', {'frame': 7})
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(request, self.gateway, 'POST', '/handoff/j',
                                   {'epoch': 0}) for _ in range(2)]
            outcomes = [future.result(timeout=10) for future in futures]
        self.assertEqual(sorted(status for status, _ in outcomes), [200, 409])
        winner = [body for status, body in outcomes if status == 200][0]
        self.assertEqual(winner, {'epoch': 1, 'frame': 7})
        loser = [body for status, body in outcomes if status == 409][0]
        self.assertEqual(loser, {'error': 'stale_epoch'})
        self.assertEqual(request(self.gateway, 'GET', '/handoff/j'),
                         (200, {'epoch': 1, 'frame': 7}))

    def test_epoch_limit(self):
        self.original.dispatch('PUT', '/snapshot',
                               {'lim': {'frame': 3, 'epoch': 255}})
        self.assertEqual(request(self.gateway, 'GET', '/handoff/lim'),
                         (200, {'epoch': 255, 'frame': 3}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/lim', {'epoch': 255}),
                         (409, {'error': 'epoch_limit'}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/lim', {'epoch': 0}),
                         (409, {'error': 'stale_epoch'}))

    def test_writes_require_current_epoch_after_handoff(self):
        request(self.gateway, 'PUT', '/jobs/j', {'frame': 8})
        request(self.gateway, 'POST', '/handoff/j', {'epoch': 0})
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 9}),
                         (409, {'error': 'stale_epoch'}))
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 9, 'epoch': 0}),
                         (409, {'error': 'stale_epoch'}))
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 9, 'epoch': 256})[0], 400)
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': '9', 'epoch': 1})[0], 400)
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 10, 'epoch': 1}),
                         (200, {'frame': 10}))
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 10, 'epoch': 1}),
                         (200, {'frame': 10}))
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 9, 'epoch': 1}),
                         (409, {'error': 'checkpoint would move backwards'}))
        self.assertEqual(request(self.gateway, 'GET', '/jobs/j'), (200, {'frame': 10}))
        self.assertEqual(request(self.gateway, 'GET', '/handoff/j'),
                         (200, {'epoch': 1, 'frame': 10}))
        # Epoch-0 jobs keep both legacy spellings.
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/legacy', {'frame': 2}),
                         (200, {'frame': 2}))
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/legacy', {'frame': 2, 'epoch': 0}),
                         (200, {'frame': 2}))

    def test_handoff_dual_phase_rules_and_epoch_mirroring(self):
        request(self.gateway, 'PUT', '/jobs/j', {'frame': 8})
        request(self.gateway, 'POST', '/handoff/j', {'epoch': 0})
        request(self.gateway, 'POST', '/mirror')
        self.assertEqual(request(self.gateway, 'GET', '/handoff/j'),
                         (200, {'epoch': 1, 'frame': 8}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {'epoch': 1}),
                         (409, {'error': 'handoff_during_mirror'}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {'epoch': 999})[0], 400)
        # A generation-bearing dual write reaches both nodes with the epoch.
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 11, 'epoch': 1}),
                         (200, {'frame': 11}))
        self.assertEqual(self.original.dispatch('GET', '/snapshot-state', None),
                         {'j': {'frame': 11, 'epoch': 1}})
        self.assertEqual(self.replica.dispatch('GET', '/snapshot-state', None),
                         {'j': {'frame': 11, 'epoch': 1}})
        self.assertEqual(request(self.gateway, 'POST', '/promote'),
                         (200, {'phase': 'target', 'jobs': 1}))
        self.assertEqual(request(self.gateway, 'GET', '/handoff/j'),
                         (200, {'epoch': 1, 'frame': 11}))
        self.assertEqual(request(self.gateway, 'POST', '/handoff/j', {'epoch': 1}),
                         (200, {'epoch': 2, 'frame': 11}))
        self.assertEqual(request(self.gateway, 'PUT', '/jobs/j', {'frame': 12, 'epoch': 2}),
                         (200, {'frame': 12}))
        self.assertEqual(self.replica.dispatch('GET', '/snapshot-state', None),
                         {'j': {'frame': 12, 'epoch': 2}})

    def test_epoch_and_checkpoint_survive_gateway_reopen(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        db = self.root / 'source.sqlite'
        node = Node(db)
        endpoint = self.enterContext(serving(node))
        phase = self.root / 'route.phase'
        gateway = self.enterContext(serving(Gateway(endpoint, endpoint, phase)))
        request(gateway, 'PUT', '/jobs/j', {'frame': 8})
        request(gateway, 'POST', '/handoff/j', {'epoch': 0})
        # Force the gateway process-equivalent to restart with the same files.
        with serving(Gateway(endpoint, endpoint, phase)) as reopened:
            self.assertEqual(request(reopened, 'GET', '/handoff/j'),
                             (200, {'epoch': 1, 'frame': 8}))
            self.assertEqual(request(reopened, 'PUT', '/jobs/j', {'frame': 9, 'epoch': 1}),
                             (200, {'frame': 9}))
            self.assertEqual(request(reopened, 'PUT', '/jobs/j', {'frame': 10, 'epoch': 0}),
                             (409, {'error': 'stale_epoch'}))
        # Reopening the SQLite node on the same file keeps the generation.
        reopened_node = Node(db)
        self.assertEqual(reopened_node.dispatch('GET', '/handoff/j', None),
                         {'epoch': 1, 'frame': 9})
