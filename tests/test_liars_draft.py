"""A draft that somebody else wrote, or altered on its way.

A co-signer sees what the screen says and types yes. So over thousands of
bent drafts: whatever ends up signed is what was shown, to the last coin and
the last letter of an address; nothing is signed that was refused; and no
file, however odd, ends in a crash or in control characters on the screen."""

import contextlib
import io
import json
import os
import random
import tempfile
import unittest
from collections import Counter
from unittest import mock

from hashchain import sig
from hashchain.chain import (
    DEPOSIT,
    LOCK,
    MULTI_SUITE,
    ORDER,
    TRANSFER,
    WITHDRAW,
    ZERO_HASH,
    Tx,
    address,
    encode_policy,
)
from hashchain.encoding import Reader
from hashchain.node import Node
from .helpers import cli
from tests.test_always import fast_signatures
from tests.test_liars_wallet import bend

TOKEN = bytes(range(32))


class BentDrafts(unittest.TestCase):
    def setUp(self):
        fast_signatures(self)
        patch = mock.patch.object(Node, "MIN_FEE_RATE", 100)  # (the other tests run without fees)
        patch.start()
        self.addCleanup(patch.stop)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patch = mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(folder.name, "home"))
        patch.start()
        self.addCleanup(patch.stop)
        self.path, self.folder = os.path.join(folder.name, "draft.json"), folder.name
        self.keys = [os.path.join(folder.name, name) for name in ("one", "two", "three")]
        for path in self.keys:
            open(path, "w").close()
        self.policy = encode_policy(2, [sig.public_key(k) for k in self.keys])
        self.chain_id = cli.cli_params("hashchain-dev", None, 10, memory=cli.MEMORY).chain_id

    def sign(self):
        out, stop = io.StringIO(), None
        with (
            mock.patch(
                "sys.argv",
                ["hashchain", "multisig-sign", self.keys[0], self.path, "--yes", "--again"],
            ),
            contextlib.redirect_stdout(out),
        ):
            try:
                cli.main()
            except SystemExit as error:
                stop = str(error.code)
        return out.getvalue(), stop

    def test_what_is_signed_is_what_was_shown(self):
        self.why = Counter()
        seen, to = Counter(), [address(1, bytes([i]) * 32) for i in range(4)]
        for seed in range(1500):
            rng = random.Random(seed)
            action = rng.choice(
                (
                    (),
                    (),
                    (TRANSFER, TOKEN),
                    (LOCK, rng.choice((ZERO_HASH, TOKEN)), 500, to[1], bytes(32), 900),
                    (ORDER, TOKEN, rng.random() < 0.5, 900, 800),
                    (DEPOSIT, TOKEN, 900, 900, 800),
                    (WITHDRAW, TOKEN, 50, 40, 40),
                )
            )
            pays = tuple(
                (rng.choice(to), rng.randrange(1, 10**6)) for _ in range(rng.randrange(1, 4))
            )
            tx = Tx(
                self.chain_id,
                MULTI_SUITE,
                self.policy,
                0,
                1600,
                pays if action[:1] in ((), (TRANSFER,)) else (),
                b"",
                action,
                200,
            )
            body = bytearray(tx.body())
            for _ in range(rng.choice((0, 1, 1, 1, 3))):
                body[
                    rng.randrange(
                        len(body) // 2 if rng.random() < 0.2 else len(self.policy), len(body)
                    )
                ] = rng.randrange(256)
            draft = {
                "body": body.hex(),
                "signatures": rng.choice(({}, {"1": "00" * 7856}, {"9": ""}, {"0": "zz"})),
            }
            if action[:1] == (LOCK,) and rng.random() < 0.5:
                draft["swap"] = rng.choice(({"escrow": "\x1b[2J", "network": ["x"]}, 7, "\x1b", {}))
            if rng.random() < 0.3:
                draft = bend(draft, rng)
            with open(self.path, "w") as f:
                json.dump(draft, f)
            out, stop = self.sign()
            self.assertNotIn("\x1b", out + (stop or ""), seed)
            self.assertNotRegex(
                stop or "", r"object|attribute|argument|index|NoneType", f"{seed} {stop}"
            )
            if stop is not None:
                seen["refused"] += 1
                self.why[stop[:70]] += 1
                self.assertNotIn("signed; the draft now has", out)
                continue
            with open(self.path) as f:
                written = json.load(f)
            r = Reader(bytes.fromhex(written["body"]))
            made = Tx.read(r, signed=False)
            r.done()
            self.assertTrue(
                sig.verify(
                    *sig.public_key(self.keys[0]),
                    made.signing_message(),
                    bytes.fromhex(written["signatures"][str(self.place())]),
                ),
                seed,
            )
            seen[made.kind] += 1
            self.assertEqual(written["body"], draft["body"].lower(), seed)
            for want in self.told(made):
                self.assertIn(want, out, seed)
            self.assertEqual(out.count("\n  pays "), len(made.outputs), seed)
        for kind in (None, TRANSFER, LOCK, ORDER, DEPOSIT, WITHDRAW, "refused"):
            self.assertGreater(seen[kind], 20, (seen, self.why))

    def place(self):
        return sorted(sig.public_key(k) for k in self.keys).index(sig.public_key(self.keys[0]))

    def told(self, tx) -> list:
        """What a signer has to be shown, worked out from the bytes alone."""
        full, a = cli.format_address, tx.action
        lines = [
            f"from shared account {full(tx.sender)}",
            f"payment number {tx.nonce}",
            f"fee {tx.fee} coin",
            f"up to block {tx.expires}" if tx.expires else "NEVER EXPIRES",
        ]
        unit = "coin" if tx.kind is None else f"of token {a[1].hex()}"
        lines += [f"  pays {amount} {unit} to {full(to)}\n" for to, amount in tx.outputs]
        if tx.kind == LOCK:
            what = "coin" if a[1] == ZERO_HASH else f"of token {a[1].hex()}"
            lines += [
                f"LOCKS {a[2]} {what}\n",
                full(a[3]),
                f"up to block {a[5]}",
                f"hash of the secret: {a[4].hex()}",
            ]
        elif tx.kind not in (None, TRANSFER):
            lines += [a[1].hex(), *(str(n) for n in a[2:] if type(n) is int)]
        return lines


if __name__ == "__main__":
    unittest.main()
