"""Verify live checkpoint cutover with independent network clients."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPException
from threading import Barrier, Event
import time

from checkpoint import request


def checked(endpoint, method, path, data=None, status=200):
    actual, result = request(endpoint, method, path, data)
    if actual != status:
        raise AssertionError(f'{method} {path}: got {actual}, wanted {status}: {result}')
    return result


def await_ready(endpoint, path):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            if request(endpoint, 'GET', path)[0] == 200:
                return
        except (OSError, HTTPException):
            time.sleep(0.05)
    raise TimeoutError(f'{endpoint} did not start')


def run(gateway, old, new):
    for endpoint, path in ((old, '/snapshot'), (new, '/snapshot'), (gateway, '/phase')):
        await_ready(endpoint, path)
    rendezvous = Barrier(5, timeout=15)
    promoted = Event()
    guard = '/jobs/switch-guard'
    checked(gateway, 'PUT', guard, {'frame': 8})

    def producer(worker):
        job = f'render-{worker}'
        path = f'/jobs/{job}'
        acknowledged = []

        def send(start, end):
            for frame in range(start, end + 1):
                observed = checked(gateway, 'PUT', path, {'frame': frame})['frame']
                if observed != frame:
                    raise AssertionError(f'{job}: wrong acknowledgement {observed} for {frame}')
                acknowledged.append(observed)

        send(0, 0)
        rendezvous.wait()
        send(1, 20)
        rendezvous.wait()
        rendezvous.wait()
        send(21, 40)
        rendezvous.wait()
        send(41, 64)
        if not promoted.wait(timeout=10):
            raise TimeoutError('gateway did not promote')
        send(65, 80)
        return job, acknowledged

    with ThreadPoolExecutor(max_workers=4) as pool:
        writers = [pool.submit(producer, worker) for worker in range(4)]
        try:
            rendezvous.wait()
            mirror = checked(gateway, 'POST', '/mirror')
            rendezvous.wait()
            assert mirror == {'phase': 'dual', 'jobs': 5}
            checked(new, 'PUT', guard, {'frame': 9})
            fail = checked(gateway, 'POST', '/promote', status=409)
            observed = checked(gateway, 'GET', guard)
            assert fail['error'] == 'checkpoint snapshots diverged' and observed == {'frame': 8}
            print(f"Diverged target rejected: HTTP 409, reader at frame {observed['frame']}")
            checked(gateway, 'POST', '/mirror')
            rendezvous.wait()
            rendezvous.wait()
            switch = checked(gateway, 'POST', '/promote')
            assert switch == {'phase': 'target', 'jobs': 5}
            frozen = checked(old, 'GET', '/snapshot')
            promoted.set()
            acknowledgements = dict(writer.result(timeout=12) for writer in writers)
        finally:
            rendezvous.abort()
            promoted.set()

    assert all(frames == list(range(81)) for frames in acknowledgements.values())
    target = checked(new, 'GET', '/snapshot')
    assert checked(old, 'GET', '/snapshot') == frozen
    for job, frames in acknowledgements.items():
        assert 40 <= frozen[job] <= 64 and target[job] == frames[-1]
        assert checked(gateway, 'GET', f'/jobs/{job}') == {'frame': frames[-1]}
        fail = checked(gateway, 'PUT', f'/jobs/{job}', {'frame': 79}, status=409)
        assert fail['error'] == 'checkpoint would move backwards'
    assert target['switch-guard'] == frozen['switch-guard'] == 8
    print(f"{len(acknowledgements)} concurrent writers, {sum(map(len, acknowledgements.values()))} "
          f"checkpoint acknowledgements, source froze at {[frozen[j] for j in sorted(acknowledgements)]}, "
          f"target reached {[target[j] for j in sorted(acknowledgements)]}; stale writes rejected")


def reopened(gateway, old, new):
    for endpoint, path in ((old, '/snapshot'), (new, '/snapshot'), (gateway, '/phase')):
        await_ready(endpoint, path)
    phase = checked(gateway, 'GET', '/phase')['phase']
    current = {f'render-{worker}': 80 for worker in range(4)}
    target = checked(new, 'GET', '/snapshot')
    source = checked(old, 'GET', '/snapshot')
    assert phase == 'target' and target == {**current, 'switch-guard': 8}
    assert all(40 <= source[job] <= 64 for job in current)
    for job, frame in current.items():
        assert checked(gateway, 'GET', f'/jobs/{job}') == {'frame': frame}
    print(f"After restarting all three services: route={phase}, target frames={list(current.values())}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reopened', action='store_true')
    parser.add_argument('gateway')
    parser.add_argument('old')
    parser.add_argument('new')
    args = parser.parse_args()
    check = reopened if args.reopened else run
    check(args.gateway, args.old, args.new)
