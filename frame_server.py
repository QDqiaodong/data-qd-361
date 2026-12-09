"""Minimal node launcher for forced-kill recovery tests.

Usage:
    frame_server.py DB FRAME_DIR BUDGET PORT [FRAME_NEXT_DIR]

The optional fifth positional argument configures the replacement medium
(``--frame-next-dir``).  ``--frame-next-dir DIR`` is also accepted after the
positional arguments.

For deterministic kill-during-migration tests, set
``FRAME_VOLUME_GATE_FILE`` to a path: the migration round hook blocks while
that file exists and writes ``<path>.entered`` once the migration is inside
the copy loop.
Prints the chosen port (the requested one here) and serves until killed.
"""
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from checkpoint import Node, server  # noqa: E402


def _parse_args(argv):
    positional = []
    next_dir = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == '--frame-next-dir':
            i += 1
            if i >= len(argv):
                raise SystemExit('--frame-next-dir requires a directory')
            next_dir = argv[i]
        elif arg.startswith('--frame-next-dir='):
            next_dir = arg.split('=', 1)[1]
        else:
            positional.append(arg)
        i += 1
    if len(positional) < 4:
        raise SystemExit('usage: frame_server.py DB FRAME_DIR BUDGET PORT '
                         '[FRAME_NEXT_DIR]')
    db, frame_dir, budget_text, port_text = positional[:4]
    if next_dir is None and len(positional) >= 5:
        next_dir = positional[4]
    return db, frame_dir, int(budget_text), int(port_text), next_dir


def _install_volume_gate(cache):
    gate_file = os.environ.get('FRAME_VOLUME_GATE_FILE')
    if not gate_file:
        return

    hold = Path(gate_file)
    entered = Path(str(gate_file) + '.entered')

    def gate(_event, *_args):
        try:
            entered.write_text('1', encoding='ascii')
        except OSError:
            pass
        while hold.exists():
            time.sleep(0.01)

    cache.volume_gate = gate


def main():
    db, frame_dir, budget, port, next_dir = _parse_args(sys.argv[1:])
    node = Node(db, frame_dir=frame_dir, frame_budget=budget,
                frame_next_dir=next_dir)
    if node.frame_cache is not None:
        _install_volume_gate(node.frame_cache)
    with server(node, '127.0.0.1', port) as http:
        print(f'ready {http.server_port}', flush=True)
        http.serve_forever()


if __name__ == '__main__':
    main()
