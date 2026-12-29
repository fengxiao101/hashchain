"""Shared test fixtures: a few real keys, made once, and block-building helpers."""

import atexit
import os
import shutil
import tempfile
from dataclasses import replace
from unittest import mock

from hashchain import sig
from hashchain.chain import (Block, Chain, Header, Params, Tx, address, mine,
                             sign_tx, state_root, tx_root, witness_commitment)

PARAMS = Params(name="test", difficulty_bits=4)

# The fee floor is a node policy added later. Most tests assert exact
# balances with a fee of 1, so it is off here and tested on its own.
from hashchain.node import Node  # noqa: E402
Node.MIN_FEE_RATE = 0
# So is the rule that a payment must have some blocks left to live.
from hashchain import pool  # noqa: E402
pool.MIN_LIFE = 1
_dir = tempfile.mkdtemp(prefix="hashchain-test-")
atexit.register(shutil.rmtree, _dir, ignore_errors=True)
# A wallet remembers chains in a folder of its own. Tests get a throwaway
# one: never the real one in the home folder of whoever runs them.
os.environ["HASHCHAIN_HOME"] = os.path.join(_dir, "home")


class Key:
    def __init__(self, name: str, suite_id: int = 1):
        self.file = os.path.join(_dir, name + ".pem")
        sig.generate_key(self.file, suite_id)
        self.suite, self.pub = sig.public_key(self.file)
        self.addr = address(self.suite, self.pub)

    def pay(self, to: bytes, amount: int, nonce: int, fee: int = 1, params=PARAMS) -> Tx:
        return self.pay_many([(to, amount)], nonce, fee, params)

    def act(self, action, nonce: int, fee: int = 1, params=PARAMS, outputs=(), sign=True,
            expires: int = 0) -> Tx:
        """A transaction carrying an action (see chain.Tx). Unsigned if `sign` is False."""
        tx = Tx(params.chain_id, self.suite, self.pub, nonce, fee, tuple(outputs), b"",
                tuple(action), expires)
        return sign_tx(tx, self.file) if sign else tx

    def pay_many(self, outputs, nonce: int, fee: int = 1, params=PARAMS) -> Tx:
        return sign_tx(Tx(params.chain_id, self.suite, self.pub, nonce, fee, tuple(outputs)),
                       self.file)


_keys = {}


def key(name: str) -> Key:
    if name not in _keys:
        _keys[name] = Key(name)
    return _keys[name]


def program_only():
    """OpenSSL as a program for every check, as if there were no library."""
    return mock.patch.object(sig, "_library", return_value=None)


class Clock:
    def __init__(self, now: int = 1_000_000):
        self.now = now

    def __call__(self):
        self.now += 1
        return self.now


def new_chain(params=PARAMS) -> Chain:
    return Chain(params, Clock())


def extend(chain: Chain, miner: bytes, txs=()) -> Block:
    """Mine an honest block on the tip and add it."""
    block = mine(chain.build_block(miner, txs), 0, 10**7)
    assert chain.add_block(block)
    return block


def forge(chain: Chain, txs=(), miner: bytes = bytes(32), parent: bytes = None,
          solve: bool = True, proof: bytes = b"", sig_root: bytes = None,
          **overrides) -> Block:
    """An attacker's block: whatever transactions and header fields they like,
    with correct roots and proof-of-work unless overridden."""
    parent = parent or chain.tip
    prev = chain.blocks[parent].header
    if sig_root is None:
        sig_root = bytes(32) if proof else b""
    block = Block(None, tuple(txs), proof, chain.params.aggregation, sig_root)
    header = Header(chain.params.chain_id, prev.height + 1, parent, tx_root(txs),
                    witness_commitment(block), state_root(chain.state(parent)),
                    prev.timestamp + 1, chain.next_target(parent), miner, 0, chain.params.edition_at(prev.height + 1))
    block = replace(block, header=replace(header, **overrides))
    return mine(block, 0, 10**7) if solve else block


def side_block(chain: Chain, parent: bytes, miner: bytes) -> Block:
    """A fully valid empty block on any known block, as a rival miner would make."""
    state = dict(chain.state(parent))
    reward = chain.params.reward_at(chain.blocks[parent].header.height + 1)
    state[miner] = (state.get(miner, (0, 0))[0] + reward, state.get(miner, (0, 0))[1])
    return forge(chain, miner=miner, parent=parent, state_root=state_root(state))


def fresh_wallet() -> None:
    """Forget what the wallet remembers: payments sent (kept beside each
    key) and chains seen. Tests share key files and start fresh chains."""
    for name in os.listdir(_dir):
        if name.endswith(".sent") or name.endswith(".sent.lock"):
            os.unlink(os.path.join(_dir, name))
    shutil.rmtree(os.environ["HASHCHAIN_HOME"], ignore_errors=True)
