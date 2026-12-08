"""Minimal node launcher for forced-kill recovery tests.

Usage: frame_server.py DB FRAME_DIR BUDGET PORT
Prints the chosen port (the requested one here) and serves until killed.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from checkpoint import Node, server  # noqa: E402


def main():
    db, frame_dir, budget, port = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    node = Node(db, frame_dir=frame_dir, frame_budget=budget)
    with server(node, '127.0.0.1', port) as http:
        print(f'ready {http.server_port}', flush=True)
        http.serve_forever()


if __name__ == '__main__':
    main()
