"""How much room a node saves by forgetting old signatures, and what it costs.

Usage: python3 bench/forget.py [BLOCKS] [PAYMENTS PER BLOCK]

Signatures are stood in for by random bytes of the true length, taken as
good: what is measured is the disk, and not OpenSSL."""

import os
import sys
import tempfile
import time
from dataclasses import replace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from hashchain import node as node_module  # noqa: E402
from hashchain import sig  # noqa: E402
from hashchain.chain import Params, Tx, address, mine  # noqa: E402
from hashchain.node import Node  # noqa: E402


def main() -> None:
    blocks, each = (int(a) for a in (sys.argv[1:] + ["400", "64"][len(sys.argv) - 1 :])[:2])
    p = Params(name="room", difficulty_bits=4, max_txs=each)
    now = [1_700_000_000]
    with (
        tempfile.TemporaryDirectory() as folder,
        mock.patch.object(sig, "verify", lambda *a: True),
        mock.patch.object(node_module, "KEEP_LEAST", 1),
        mock.patch.object(node_module, "PIECE_BYTES", 32 * 2**20),
    ):
        n = Node(p, folder, clock=lambda: now[0], keep_signatures=1)

        def size():
            return sum(e.stat().st_size for e in os.scandir(folder) if e.name.startswith("blocks"))

        keys = [i.to_bytes(32, "big") for i in range(2, 2 + each)]
        for i in range(blocks + each):
            now[0] += 10
            txs = (
                []
                if i < each
                else [
                    Tx(
                        p.chain_id,
                        1,
                        k,
                        i - each,
                        2000,
                        ((address(1, bytes(32)), 5),),
                        os.urandom(7856),
                    )
                    for k in keys
                ]
            )
            n.submit_block(
                mine(n.chain.build_block(address(1, keys[i % each]), txs), 0, 10**7), relay=False
            )
        before, begun = size(), time.time()
        saved = n.forget_signatures()
        took = time.time() - begun
        tip, start = n.chain.tip, time.time()
        n.stop()
        n = Node(p, folder, clock=lambda: now[0], keep_signatures=1)
        assert n.chain.tip == tip
        n.stop()
        print(
            f"{blocks} blocks of {each} payments: {before / 1e6:.0f} MB; {saved / 1e6:.0f} MB "
            f"saved in {took:.1f} s; {size() / 1e6:.1f} MB left, one file not yet touched among "
            f"them. Start-up {time.time() - start:.1f} s"
        )
        sizes = {True: [], False: []}  # full blocks only
        for h in n.chain.main[each + 1 :]:
            sizes[n._store._pieces[n._store._index[h] >> 72].slim].append(n._store.where(h)[1] + 52)
        slim, whole = (sum(sizes[kind]) / max(1, len(sizes[kind])) for kind in (True, False))
        print(
            f"a block without signatures: {slim:,.0f} bytes, with them {whole:,.0f}. A year of "
            f"these, one each ten seconds: {whole * 3.156e6 / 1e12:.2f} TB, or "
            f"{slim * 3.156e6 / 1e9:.0f} GB"
        )


if __name__ == "__main__":
    main()
