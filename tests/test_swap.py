"""An atomic swap across two separate networks, with real signatures.

Alice has coin on network A and wants Bob's GOLD token on network B. Neither
trusts the other. Each checks the other's escrow by proof against block
headers before acting. Either both transfers happen or neither does.
"""

import hashlib
import unittest

from hashchain.chain import (CLAIM, ISSUE, LOCK, REFUND, ZERO_HASH, Invalid, Params, entry_proof,
                             escrow_key)
from hashchain.encoding import H
from hashchain.light import LightClient
from tests.helpers import Clock, extend, key, new_chain

NET_A = Params(name="network-a", difficulty_bits=4)
NET_B = Params(name="network-b", difficulty_bits=4)
MINER = bytes([7]) * 32
COIN, GOLD = 5_000, 70


class Party:
    def __init__(self, name):
        self.key = key(name)
        self.addr = self.key.addr
        self.nonce = {}

    def tx(self, chain, action):
        n = self.nonce.get(chain.params.name, chain.account(self.addr)[1])
        self.nonce[chain.params.name] = n + 1
        return self.key.act(action, n, params=chain.params)


def serve(chain):
    return lambda height: [chain.blocks[h].header.encode() for h in chain.main[height:height + 500]]


def proven_escrow(chain, escrow):
    """What a wallet does before trusting the other side: follow the headers
    and read the escrow by proof."""
    client = LightClient(chain.params, Clock(9_000_000))
    client.sync(serve(chain))
    k = escrow_key(escrow)
    return client.entry(k, entry_proof(chain.state(), k), 0)


class AtomicSwap(unittest.TestCase):
    def setUp(self):
        self.alice, self.bob = Party("alice"), Party("bob")
        self.a, self.b = new_chain(NET_A), new_chain(NET_B)
        for chain in (self.a, self.b):                       # both need coin for fees on both
            extend(chain, self.alice.addr)
            extend(chain, self.bob.addr)
        issue = self.bob.tx(self.b, (ISSUE, b"GOLD", 1_000))
        self.gold = H(b"token", issue.txid)
        extend(self.b, MINER, [issue])
        self.secret = b"only alice knows this".ljust(32, b".")
        self.hashlock = hashlib.sha256(self.secret).digest()
        self.start = self.holdings()

    def holdings(self):
        return {"alice coin on A": self.a.account(self.alice.addr)[0],
                "bob coin on A": self.a.account(self.bob.addr)[0],
                "alice gold on B": self.b.token_balance(self.gold, self.alice.addr),
                "bob gold on B": self.b.token_balance(self.gold, self.bob.addr)}

    def mine(self, chain, action=None, who=None):
        tx = who.tx(chain, action) if action else None
        extend(chain, MINER, [tx] if tx else [])
        return tx

    def to_height(self, chain, height):
        while chain.height < height:
            extend(chain, MINER)

    def alice_locks(self, deadline=40):
        tx = self.mine(self.a, (LOCK, ZERO_HASH, COIN, self.bob.addr, self.hashlock, deadline),
                       self.alice)
        return H(b"escrow", tx.txid)

    def bob_locks(self, deadline=20):
        tx = self.mine(self.b, (LOCK, self.gold, GOLD, self.alice.addr, self.hashlock, deadline),
                       self.bob)
        return H(b"escrow", tx.txid)

    def test_both_sides_complete(self):
        on_a = self.alice_locks()
        # Bob checks Alice's escrow by proof before locking anything.
        self.assertEqual(proven_escrow(self.a, on_a),
                         (ZERO_HASH, COIN, self.alice.addr, self.bob.addr, self.hashlock, 40))
        on_b = self.bob_locks()
        # Alice checks Bob's escrow the same way, then claims, which reveals the secret.
        self.assertEqual(proven_escrow(self.b, on_b)[:2], (self.gold, GOLD))
        self.mine(self.b, (CLAIM, on_b, self.secret), self.alice)
        # Bob reads the secret from network B's chain and uses it on network A.
        revealed = [t.action[2] for h in self.b.main for t in self.b.blocks[h].txs
                    if t.kind == CLAIM and t.action[1] == on_b]
        self.assertEqual(revealed, [self.secret])
        self.mine(self.a, (CLAIM, on_a, revealed[0]), self.bob)
        end = self.holdings()
        self.assertEqual(end["alice gold on B"], GOLD)
        self.assertEqual(end["bob gold on B"], 1_000 - GOLD)
        self.assertEqual(end["alice coin on A"], self.start["alice coin on A"] - COIN - 1)
        self.assertEqual(end["bob coin on A"], self.start["bob coin on A"] + COIN - 1)
        self.assertIsNone(proven_escrow(self.a, on_a))
        self.assertIsNone(proven_escrow(self.b, on_b))

    def test_bob_never_locks_and_alice_gets_her_coin_back(self):
        on_a = self.alice_locks()
        early = self.alice.tx(self.a, (REFUND, on_a))               # too early: not mined
        self.assertEqual(self.a.build_block(MINER, [early]).txs, ())
        self.alice.nonce[NET_A.name] -= 1
        self.to_height(self.a, 40)
        self.mine(self.a, (REFUND, on_a), self.alice)               # block 41
        end = self.holdings()
        self.assertEqual(end["alice coin on A"], self.start["alice coin on A"] - 2)   # two fees
        self.assertEqual(end["bob coin on A"], self.start["bob coin on A"])
        self.assertEqual(end["bob gold on B"], 1_000)

    def test_alice_never_claims_or_claims_too_late_and_both_get_refunds(self):
        on_a, on_b = self.alice_locks(), self.bob_locks()
        self.to_height(self.b, 20)
        late = self.alice.tx(self.b, (CLAIM, on_b, self.secret))    # would be in block 21
        self.assertEqual(self.b.build_block(MINER, [late]).txs, ())
        self.mine(self.b, (REFUND, on_b), self.bob)
        self.to_height(self.a, 40)
        self.mine(self.a, (REFUND, on_a), self.alice)
        end = self.holdings()
        self.assertEqual(end["bob gold on B"], 1_000)
        self.assertEqual(end["alice gold on B"], 0)
        self.assertEqual(end["alice coin on A"], self.start["alice coin on A"] - 2)
        self.assertEqual(end["bob coin on A"], self.start["bob coin on A"])
        # The late claim never revealed the secret on chain, so Bob cannot use it on A.
        self.assertFalse([t for h in self.b.main for t in self.b.blocks[h].txs if t.kind == CLAIM])

    def test_bob_cannot_take_the_coin_without_the_secret(self):
        on_a = self.alice_locks()
        for guess in (b"", b"guess", self.hashlock):
            tx = self.bob.tx(self.a, (CLAIM, on_a, guess))
            self.assertEqual(self.a.build_block(MINER, [tx]).txs, ())
            self.bob.nonce[NET_A.name] -= 1
        self.assertIsNotNone(self.a.escrow(on_a))

    def test_alice_cannot_redirect_or_reuse_the_swap(self):
        on_a, on_b = self.alice_locks(), self.bob_locks()
        self.mine(self.b, (CLAIM, on_b, self.secret), self.alice)
        again = self.alice.tx(self.b, (CLAIM, on_b, self.secret))   # claim the gold twice
        self.assertEqual(self.b.build_block(MINER, [again]).txs, ())
        early = self.alice.tx(self.a, (REFUND, on_a))               # take the coin back too
        self.assertEqual(self.a.build_block(MINER, [early]).txs, ())
        self.mine(self.a, (CLAIM, on_a, self.secret), self.bob)
        self.assertEqual(self.holdings()["bob coin on A"], self.start["bob coin on A"] + COIN - 1)

    def test_known_risk_wrong_deadline_order_lets_the_secret_holder_take_both(self):
        """Not a bug in the chain, and the chain cannot prevent it: it knows
        nothing of the other network. If the party WITHOUT the secret sets
        the LATER deadline, the secret holder refunds first and claims
        afterwards. The wallet warns about this on every lock."""
        on_a = self.alice_locks(deadline=20)           # Alice: early
        on_b = self.bob_locks(deadline=40)             # Bob: late. This is Bob's mistake.
        self.to_height(self.a, 20)
        self.mine(self.a, (REFUND, on_a), self.alice)  # Alice takes her coin back...
        self.mine(self.b, (CLAIM, on_b, self.secret), self.alice)   # ...and then Bob's gold.
        end = self.holdings()
        self.assertEqual(end["alice gold on B"], GOLD)
        self.assertEqual(end["alice coin on A"], self.start["alice coin on A"] - 2)
        self.assertEqual(end["bob coin on A"], self.start["bob coin on A"])


if __name__ == "__main__":
    unittest.main()
