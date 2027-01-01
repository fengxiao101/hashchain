"""Measure one block of N single payments, with signatures and with one proof.

Run with the project's .venv Python:  .venv/bin/python bench/full_block.py 256
"""

import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hashchain import sig  # noqa: E402
from hashchain.chain import Chain, Params, Tx, address, mine, sign_tx  # noqa: E402


def main(count: int) -> None:
    params = Params(name="bench", difficulty_bits=4, aggregation=True, max_txs=512)
    chain = Chain(params)
    with tempfile.TemporaryDirectory() as tmp:

        def new_key(i):
            path = os.path.join(tmp, f"{i}.key")
            sig.generate_key(path, sig.LEAN_SUITE)
            return path, sig.public_key(path)[1]

        started = time.time()
        funder, funder_pub = new_key("funder")
        keys = [new_key(i) for i in range(count)]
        print(f"{count} keys made in {time.time() - started:.1f} s")
        funder_addr = address(sig.LEAN_SUITE, funder_pub)
        chain.add_block(mine(chain.build_block(funder_addr), 0, 10**7))
        addrs = [address(sig.LEAN_SUITE, pub) for _, pub in keys]
        funding = [
            sign_tx(
                Tx(
                    params.chain_id,
                    sig.LEAN_SUITE,
                    funder_pub,
                    n,
                    0,
                    tuple((a, 1000) for a in addrs[n * 32 : (n + 1) * 32]),
                ),
                funder,
            )
            for n in range((count + 31) // 32)
        ]
        chain.add_block(mine(chain.build_block(funder_addr, funding), 0, 10**7))
        started = time.time()
        payments = [
            sign_tx(Tx(params.chain_id, sig.LEAN_SUITE, pub, 0, 1, ((funder_addr, 10),)), path)
            for path, pub in keys
        ]
        print(f"{count} payments signed in {time.time() - started:.1f} s")

    full = chain.build_block(funder_addr, payments)
    started = time.time()
    merged = chain.build_block(funder_addr, payments, aggregate_min=1)
    prove_seconds = time.time() - started
    for name, block in (("signatures", full), ("one proof", merged)):
        raw = len(block.encode())
        solved = mine(block, 0, 10**7)
        check = Chain(params)
        for h in chain.main[1:]:
            check.add_block(chain.blocks[h])
        sig._verified.clear()  # (each signature was checked when the block was built)
        started = time.time()
        check.add_block(solved)
        print(
            f"{name:10s}: {len(block.txs):4d} payments  {raw:9,d} bytes  "
            f"{raw / max(1, len(block.txs)):7,.0f} bytes each  validated in "
            f"{(time.time() - started) * 1000:6.0f} ms"
        )
    print(f"proof: {len(merged.proof):,} bytes, built in {prove_seconds:.1f} s")
    print(f"note: with signatures only {len(full.txs)} of {count} payments fit in a 1 MB block")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 256)
