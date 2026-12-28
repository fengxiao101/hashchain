"""How long does a node take to start on a chain it has already checked?

Builds a chain of blocks that each carry payments, then starts a node on
the stored file twice: relying on its own seals, and with --full-check.
Run: .venv/bin/python bench/restart_time.py [blocks] [payments per block]
"""

import sys
import tempfile
import time

sys.path.insert(0, ".")
from hashchain import sig                                   # noqa: E402
from hashchain.chain import Params, mine                    # noqa: E402
from hashchain.node import Node                             # noqa: E402
from tests.helpers import Clock, key                        # noqa: E402

if __name__ == "__main__":
    blocks = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    per_block = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    params = Params(name="restart-bench", difficulty_bits=4)
    payers = [key(f"bench{i}") for i in range(per_block)]
    with tempfile.TemporaryDirectory() as folder:
        node = Node(params, folder, clock=Clock())
        for k in payers:
            node.chain.add_block(mine(node.chain.build_block(k.addr), 0, 10**7))
        for _ in range(blocks):
            txs = [k.pay(bytes([9]) * 32, 5, node.chain.account(k.addr)[1], params=params)
                   for k in payers]
            node.chain.add_block(mine(node.chain.build_block(bytes([7]) * 32, txs), 0, 10**7))
        height = node.chain.height
        node.stop()
        for label, full in (("relying on seals", False), ("--full-check", True)):
            sig._verified.clear()                           # as a fresh process would be
            start = time.perf_counter()
            again = Node(params, folder, clock=Clock(), full_check=full)
            elapsed = time.perf_counter() - start
            assert again.chain.height == height
            again.stop()
            print(f"{label:>18}: {elapsed:6.2f} s for {height} blocks, "
                  f"{blocks * per_block} signatures")
