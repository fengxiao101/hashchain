"""Transactions, blocks, account balances, proof-of-work and fork choice.

This module is pure: it reaches no network or disk, and the clock is passed
in. Every block and transaction it is given is treated as hostile.
"""

import hashlib
import heapq
import time
from collections import OrderedDict
from dataclasses import dataclass, replace
from typing import NamedTuple

from . import effort, exchange, sig
from .encoding import H, HASH_LEN, PREFIX, U64_MAX, DecodeError, Reader, merkle_root, u8, u32, u64
from .index import Column, Hashes, Path
from .shelf import Kept
from .state import (
    CannotCheck,
    TAG_ACCOUNT,
    TAG_ESCROW,
    TAG_TOKEN,
    TAG_TOKEN_BALANCE,  # noqa: F401 (re-exported)
    Invalid,
    Newer,
    State,
    StateDamaged,
    TooEarly,
    account_key,
    account_proof,
    decode_value,
    entry_proof,
    escrow_key,
    pool_key,
    share_key,
    state_root,
    token_balance_key,
    token_key,
    vault_key,
    verify_account_proof,
    verify_entry_proof,
)

TX_VERSION = 2  # 2: a payment names the last block it may be mined in
RULES_VERSION = 5  # the rules a network began with; part of its id, so never changed for one


@dataclass(frozen=True)
class Edition:
    """What one edition of the rules has of its own."""

    retired: frozenset = frozenset()  # signature suites that no longer authorise anything
    vaults: bool = (
        False  # coin kept under two keys and a waiting time (docs/history/stage28-plan.md)
    )


# Rules change at a height that every release names long before. The first
# byte of a header says which edition its block follows. A header keeps its
# shape in all of them, so that software too old for a block can still see
# that it is there and what work is in it.
FIRST_EDITION = 3
LATEST_EDITION = 4
EDITIONS = {
    FIRST_EDITION: Edition(),  # all that this release knows
    LATEST_EDITION: Edition(vaults=True),
}
CHANGES = {}  # network name -> ((height, edition), ...): from that block on, those rules


ZERO_HASH = bytes(HASH_LEN)
MAX_OUTPUTS = 32  # recipients one signature can pay
MAX_BLOCK_BYTES = 1_000_000
MAX_TARGET = (1 << 252) - 1  # the easiest difficulty ever allowed
LEAN_MAX_NONCE = 100_000  # a leanSPHINCS key is good for 130,687 signatures
AGG_MAX_SIGS = 512  # signatures a miner merges into one proof
STATE_CACHE = 320  # recent balance snapshots kept in memory (they share
# everything unchanged, so each costs only what its block changed)
STATE_BUDGET = 75_000  # and what they may have changed between them: 2 to 3.2 kB for
# each entry. (320 full blocks took 0.9 GB, for a third of a reward.)
# the last few are kept whatever they cost (260 MB at most). Wallets ask what a pool's price was up
# to 60 blocks ago, and without an answer nobody can trade
STATE_ALWAYS = 61
# entries written after which balances go from memory to the disk, if there is one
AWAY_AFTER = 2_000
# and after which, or after so many blocks, all of it is made sure of there: what came since is
# worked out again at the next start
KEEP_AFTER = 50_000
KEEP_BLOCKS = 1_000
MOST_LEFT_OUT = 10_000  # stored blocks that did not hold, beyond which there is no quick start
STATE_CHECKPOINT = 256  # plus one kept every this many blocks, fewer further back
PINNED_BUDGET = 150_000  # and what those may keep in memory that newer ones do not share:
# up to 3.2 kB for each entry


# An account that needs several signatures. Its "public key" is a policy:
# how many signatures are needed (m) and the keys that may give them. Its
# address is the hash of the policy, so the rule is fixed when the address
# is made and nobody, the owners included, can loosen it afterwards.
MULTI_SUITE = 5
MAX_SIGNERS = 8
_MEMBER_SUITES = (1, 2, 3)  # plain SLH-DSA keys only: no experimental keys, no nesting


def encode_policy(m: int, members) -> bytes:
    """`members` is a list of (suite id, public key). They are stored in one
    fixed order, so a set of keys has exactly one policy and one address."""
    members = sorted(
        ((int(suite), bytes(pk)) for suite, pk in members),
        key=lambda member: bytes([member[0]]) + member[1],
    )
    if len(set(members)) != len(members):
        raise ValueError("the same key is listed twice")
    if not 1 <= m <= len(members) <= MAX_SIGNERS or any(
        suite not in _MEMBER_SUITES or len(pk) != sig.SUITES[suite].pk_len for suite, pk in members
    ):
        raise ValueError("not a valid policy")
    return u8(m) + u8(len(members)) + b"".join(u8(suite) + pk for suite, pk in members)


def read_policy(r: Reader):
    """(m, members) from hostile bytes, or DecodeError."""
    m, n = r.u8(), r.u8()
    if not 1 <= m <= n <= MAX_SIGNERS:
        raise DecodeError("bad signature policy")
    members, last = [], b""
    for _ in range(n):
        suite_id = r.u8()
        if suite_id not in _MEMBER_SUITES:
            raise DecodeError("bad signature policy")
        pk = r.take(sig.SUITES[suite_id].pk_len)
        order = bytes([suite_id]) + pk
        if order <= last:  # one order only, and no key twice
            raise DecodeError("bad signature policy")
        members.append((suite_id, pk))
        last = order
    return m, members


def parse_policy(raw: bytes):
    """(m, members), or None if `raw` is not exactly one valid policy."""
    try:
        r = Reader(raw)
        policy = read_policy(r)
        r.done()
        return policy
    except (DecodeError, ValueError):
        return None


def _read_multi_sig(r: Reader, policy) -> bytes:
    """Exactly m signatures, each named by its member's position, in rising order."""
    m, members = policy
    out, last = b"", -1
    for _ in range(m):
        index = r.u8()
        if not last < index < len(members):
            raise DecodeError("bad signature set")
        out += u8(index) + r.take(sig.SUITES[members[index][0]].sig_len)
        last = index
    return out


def encode_multi_sig(signatures: dict) -> bytes:
    """`signatures` maps a member's position to its signature."""
    return b"".join(u8(index) + signatures[index] for index in sorted(signatures))


def tx_signature_checks(tx: "Tx"):
    """The (suite, public key, signature) triples that must all verify for
    `tx` to be authorised, or None if its signature data is malformed."""
    if tx.suite != MULTI_SUITE:
        return [(tx.suite, tx.pubkey, tx.sig)]
    policy = parse_policy(tx.pubkey)
    if policy is None:
        return None
    try:
        r = Reader(tx.sig)
        raw = _read_multi_sig(r, policy)
        r.done()
    except DecodeError:
        return None
    checks, r = [], Reader(raw)
    for _ in range(policy[0]):
        suite_id, pk = policy[1][r.u8()]
        checks.append((suite_id, pk, r.take(sig.SUITES[suite_id].sig_len)))
    return checks


def suites_used(tx: "Tx") -> set:
    """The kinds of signatures this one rests on. For a shared account only
    those of the members who signed: the others' keys may be as they are."""
    return {suite for suite, _, _ in tx_signature_checks(tx) or ()} or {tx.suite}


def verify_tx(tx: "Tx") -> bool:
    """True only if every signature the transaction needs is present and
    valid. Raises CannotCheck if that could not be found out."""
    checks = tx_signature_checks(tx)
    if not checks:
        return False
    message = tx.signing_message()
    try:
        return all(
            sig.verify(suite_id, pk, message, signature) for suite_id, pk, signature in checks
        )
    except sig.CannotCheck as error:
        raise CannotCheck(str(error)) from None


class Orphan(Exception):
    """A block's parent is not known yet."""


@dataclass(frozen=True)
class Params:
    """The rules of one network. Nodes with different rules ignore each other."""

    name: str = "hashchain-dev"
    difficulty_bits: int = 20  # zero bits a block hash needs, at the start
    block_seconds: int = 10  # the spacing that difficulty steers toward
    retarget_window: int = 17  # blocks averaged when adjusting difficulty
    reward: int = 50_000_000  # new coins per block, before any halving
    halving_interval: int = 210_000  # blocks between halvings of the reward
    max_txs: int = 64
    aggregation: bool = False  # experimental: allow leanSPHINCS and one proof per block
    min_new_account: int = 0  # least coin payment that may open a new account
    entry_cost: int = 0  # coin burned for each new account, token, token balance or escrow
    genesis_time: int = 0  # timestamp of the first block; later ones must exceed it
    memory_mb: int = 0  # memory that each try at a block needs; 0: plain SHA-256 (see effort.py)
    # accounts one payment may open, and others one gift of a token may go to; 0: any
    max_new: int = 0
    rules: int = FIRST_EDITION  # the edition that the network began with
    changes: tuple = None  # as in CHANGES. Not in the id: the network stays the same one
    # (height, hash) of a block that its user knows to be right: no chain without it is followed
    # past that height, whatever its work. Not in the id either.
    anchor: tuple = None
    # (their addresses, how many of them are needed): whom its user goes by. Not in the id.
    notaries: tuple = None
    # for a wallet: (height, hash) of the newest block that enough of them signed
    signed: tuple = None

    def __post_init__(self):
        if self.changes is None:
            object.__setattr__(self, "changes", CHANGES.get(self.name, ()))
        heights, editions = [0, *(h for h, _ in self.changes)], [
            self.rules,
            *(e for _, e in self.changes),
        ]
        if any(a >= b for row in (heights, editions) for a, b in zip(row, row[1:])) or not all(
            e in EDITIONS and e < 256 for e in editions
        ):
            raise ValueError("changes of the rules must rise, to editions that are known here")
        if not 4 <= self.difficulty_bits <= 240:
            raise ValueError("difficulty_bits out of range")
        # (Blocks are at least a second apart. Meant to be one second apart they
        # could never come too quickly, and the difficulty would never rise.)
        if not (
            2 <= self.block_seconds <= 86_400
            and 2 <= self.retarget_window <= 1000
            and 0 <= self.reward <= 2**53
            and 1 <= self.halving_interval <= 2**32
            and 0 <= self.max_txs <= 10_000
            and 0 <= self.min_new_account <= 2**53
            and 0 <= self.entry_cost <= 2**53
            and 0 <= self.genesis_time <= 2**40
            and 0 <= self.max_new <= MAX_OUTPUTS
        ):
            raise ValueError("params out of range")
        if self.anchor is not None and not (
            0 < self.anchor[0] < 2**63 and len(self.anchor[1]) == HASH_LEN
        ):
            raise ValueError("an anchor is a height above 0 and a hash")
        if self.memory_mb not in effort.SIZES:
            raise ValueError(f"memory_mb must be one of {effort.SIZES}")
        if 2 * self.reward * self.halving_interval > U64_MAX:  # all the coin there can ever be
            raise ValueError("more coin than one balance can hold")

    def edition_at(self, height: int) -> int:
        """Which edition of the rules the block at `height` must follow."""
        return next((e for h, e in reversed(self.changes) if height >= h), self.rules)

    def retiring(self, suites) -> int:
        """The height from which one of these signature suites no longer
        counts, or None if no change that is known here says so."""
        return next((h for h, e in self.changes if EDITIONS[e].retired & set(suites)), None)

    @property
    def chain_id(self) -> bytes:
        # The version of the rules is included: software with different rules
        # must see a different network, not disagree inside one.
        return self._id(RULES_VERSION)

    def _id(self, rules: int) -> bytes:
        return H(
            b"chain",
            u32(rules)
            + self.name.encode()
            + b"\x00"
            + u32(self.difficulty_bits)
            + u32(self.block_seconds)
            + u32(self.retarget_window)
            + u64(self.reward)
            + u64(self.halving_interval)
            + u32(self.max_txs)
            + (b"\x01aggregation" if self.aggregation else b"")
            + (b"\x02min-new-account" + u64(self.min_new_account) if self.min_new_account else b"")
            + (b"\x03entry-cost" + u64(self.entry_cost) if self.entry_cost else b"")
            + (b"\x04genesis-time" + u64(self.genesis_time) if self.genesis_time else b"")
            + (b"\x05memory-mb" + u64(self.memory_mb) if self.memory_mb else b"")
            + (b"\x06max-new" + u64(self.max_new) if self.max_new else b"")
            + (b"\x07rules" + u64(self.rules) if self.rules != FIRST_EDITION else b""),
        )

    def ids_by_rules(self) -> dict:
        """What this network would be called had it begun with another edition
        of the rules: id -> that edition. To say what is wrong with a setting."""
        return {replace(self, rules=e, changes=()).chain_id: e for e in EDITIONS if e != self.rules}

    def older_ids(self) -> set:
        """What earlier versions of this program called the network of this
        name: 20 bits and no memory if nothing was asked for, and no limit on
        new entries. Only to tell their folders from those of others."""
        return {
            replace(
                self, memory_mb=0, max_new=0, difficulty_bits=bits, rules=FIRST_EDITION, changes=()
            )._id(rules)
            for bits in (self.difficulty_bits, 20)
            for rules in range(1, RULES_VERSION)
        }

    @property
    def initial_target(self) -> int:
        return (1 << (256 - self.difficulty_bits)) - 1

    @property
    def easiest_target(self) -> int:
        """Difficulty never falls below 1/256 of where it started.

        Without a floor tied to the network, a private chain with widely
        spaced timestamps walks difficulty down to almost nothing and then
        makes blocks for free. The floor is loose on purpose: a tight one
        would leave the chain crawling for good if most miners left (the
        simulation in tests/test_difficulty_sim.py loses 95% of its power
        and must recover). The other defences against cheap side chains are
        the genesis time and the node's rule that a stored block must carry
        total work close to the best chain's.
        """
        return min(MAX_TARGET, ((self.initial_target + 1) << 8) - 1)

    @property
    def max_future_seconds(self) -> int:
        """How far ahead of our clock a block's timestamp may be.

        Twelve block intervals, and at least a minute. Bitcoin allows two
        hours, which is twelve of its ten-minute intervals; copying the two
        hours here would allow 720 intervals, and a simulated miner with 1%
        of the power then cut the block rate to about a third by dating
        blocks far ahead (tests/test_difficulty_sim.py). The cost is that a
        node whose clock is slow by more than this rejects new blocks until
        its clock is fixed.
        """
        return max(60, 12 * self.block_seconds)

    def reward_at(self, height: int) -> int:
        """Halves on a schedule, so total supply is under 2 * reward * interval."""
        halvings = height // self.halving_interval
        return self.reward >> halvings if halvings < 64 else 0


def address(suite_id: int, pubkey: bytes) -> bytes:
    """An address is the hash of a public key, which stays hidden until it spends."""
    return H(b"address", u8(suite_id) + pubkey)


def work_of(target: int) -> int:
    """Expected number of hashes needed to meet `target`."""
    return (1 << 256) // (target + 1)


ISSUE, TRANSFER, LOCK, CLAIM, REFUND = "issue", "transfer", "lock", "claim", "refund"
ORDER, DEPOSIT, WITHDRAW = "order", "deposit", "withdraw"
VAULT, ASK, PAY, RESCUE = "vault", "ask", "pay", "rescue"
_ACTION_CODES = {
    ISSUE: 1,
    TRANSFER: 2,
    LOCK: 3,
    CLAIM: 4,
    REFUND: 5,
    ORDER: 6,
    DEPOSIT: 7,
    WITHDRAW: 8,
    VAULT: 9,
    ASK: 10,
    PAY: 11,
    RESCUE: 12,
}
TRADES = (ORDER, DEPOSIT, WITHDRAW)  # settled together, after the last payment of the block
ON_VAULTS = (ASK, PAY, RESCUE)  # what is done with a vault that is there
MAX_TOKEN_NAME = 16
MAX_DELAY = 2**32  # blocks a vault may make its owner wait
SECRET_LEN = 32  # exactly: a longer secret on another chain could not be used here


def _encode_action(action: tuple) -> bytes:
    if not action:
        return u8(0)
    kind, code = action[0], _ACTION_CODES[action[0]]
    if kind == ISSUE:
        _, name, supply = action
        return u8(code) + u8(len(name)) + name + u64(supply)
    if kind == TRANSFER:
        return u8(code) + action[1]
    if kind == LOCK:
        _, asset, amount, recipient, hashlock, deadline = action
        return u8(code) + asset + u64(amount) + recipient + hashlock + u64(deadline)
    if kind == CLAIM:
        _, escrow, secret = action
        return u8(code) + escrow + u8(len(secret)) + secret
    if kind == ORDER:
        _, token, sells_coin, amount, least = action
        return u8(code) + token + u8(1 if sells_coin else 0) + u64(amount) + u64(least)
    if kind == VAULT:
        _, asset, amount, rescuer, delay = action
        return u8(code) + asset + u64(amount) + rescuer + u64(delay)
    if kind == ASK:
        _, vault, amount, to = action
        return u8(code) + vault + u64(amount) + to
    if kind in TRADES:
        return u8(code) + action[1] + b"".join(u64(n) for n in action[2:])
    return u8(code) + action[1]


def _read_action(r: Reader) -> tuple:
    code = r.u8()
    if code == 0:
        return ()
    if code == 1:
        length = r.u8()
        if length > MAX_TOKEN_NAME:
            raise DecodeError("token name too long")
        return (ISSUE, r.take(length), r.u64())
    if code == 2:
        return (TRANSFER, r.take(HASH_LEN))
    if code == 3:
        return (LOCK, r.take(HASH_LEN), r.u64(), r.take(HASH_LEN), r.take(HASH_LEN), r.u64())
    if code == 4:
        escrow, length = r.take(HASH_LEN), r.u8()
        if length != SECRET_LEN:
            raise DecodeError("a secret is exactly 32 bytes")
        return (CLAIM, escrow, r.take(length))
    if code == 5:
        return (REFUND, r.take(HASH_LEN))
    if code == 6:
        token, side = r.take(HASH_LEN), r.u8()
        if side > 1:
            raise DecodeError("an order sells coin or the token")
        return (ORDER, token, side == 1, r.u64(), r.u64())
    if code in (7, 8):
        return (DEPOSIT if code == 7 else WITHDRAW, r.take(HASH_LEN), r.u64(), r.u64(), r.u64())
    if code == 9:
        return (VAULT, r.take(HASH_LEN), r.u64(), r.take(HASH_LEN), r.u64())
    if code == 10:
        return (ASK, r.take(HASH_LEN), r.u64(), r.take(HASH_LEN))
    if code in (11, 12):
        return (PAY if code == 11 else RESCUE, r.take(HASH_LEN))
    raise DecodeError("unknown action")


@dataclass(frozen=True)
class Tx:
    """One signature that pays coin to recipients, or carries one action.

    Actions (see docs/history/stage5-plan.md):
      (ISSUE, name, supply)        create a token; the supply goes to the signer
      (TRANSFER, token)            the outputs are amounts of that token
      (LOCK, asset, amount, recipient, hashlock, deadline)
                                   put coin (asset all zeros) or a token in escrow
      (CLAIM, escrow, secret)      pay an escrow to its recipient
      (REFUND, escrow)             return an escrow to its sender after the deadline
    With the pool of a token (see docs/history/stage16-plan.md):
      (ORDER, token, sells_coin, amount, least)    trade, for at least `least`
      (DEPOSIT, token, coin, tokens, least)        for at least `least` shares; opens the pool
      (WITHDRAW, token, shares, least_coin, least_tokens)
    With vaults (see docs/history/stage28-plan.md), from edition 4 on:
      (VAULT, asset, amount, rescuer, delay)       put coin or a token under two keys
      (ASK, vault, amount, to)     its owner asks for some of it; 0: for nothing any more
      (PAY, vault)                 its owner has that paid, `delay` blocks later
      (RESCUE, vault)              its rescuer takes all of it, at any moment
    """

    chain_id: bytes
    suite: int
    pubkey: bytes
    nonce: int  # must equal the sender's count of earlier transactions
    fee: int  # always in coin
    outputs: tuple  # ((address, amount), ...)
    sig: bytes = b""
    action: tuple = ()
    expires: int = 0  # the last block it may be mined in; 0 means it never expires

    def body(self) -> bytes:
        return (
            u8(TX_VERSION)
            + self.chain_id
            + u8(self.suite)
            + self.pubkey
            + u64(self.nonce)
            + u64(self.fee)
            + u64(self.expires)
            + u8(len(self.outputs))
            + b"".join(to + u64(amount) for to, amount in self.outputs)
            + _encode_action(self.action)
        )

    @property
    def txid(self) -> bytes:
        """Covers the body only, so replacing signatures later keeps ids stable."""
        return H(b"tx", self.body())

    @property
    def sender(self) -> bytes:
        return address(self.suite, self.pubkey)

    @property
    def kind(self):
        return self.action[0] if self.action else None

    def signing_message(self) -> bytes:
        if self.suite == sig.LEAN_SUITE:  # leanSPHINCS signs exactly 40 bytes
            return H(b"txsig-lean", self.body()) + bytes(sig.LEAN_MESSAGE_LEN - HASH_LEN)
        return PREFIX + b"txsig\x00" + self.body()

    def encode(self) -> bytes:
        if self.suite == sig.LEAN_SUITE:
            # The signature may be absent: a block's proof can stand in for it.
            return self.body() + u8(1 if self.sig else 0) + self.sig
        return self.body() + self.sig

    @staticmethod
    def read(r: Reader, signed: bool = True) -> "Tx":
        """With `signed` false, reads a body only (a draft awaiting signatures)."""
        if r.u8() != TX_VERSION:
            raise DecodeError("unknown transaction version")
        chain_id = r.take(HASH_LEN)
        suite_id = r.u8()
        policy = None
        if suite_id == MULTI_SUITE:
            policy = read_policy(r)
            pubkey = encode_policy(*policy)
        else:
            suite = sig.SUITES.get(suite_id)
            if suite is None:
                raise DecodeError("unknown signature suite")
            pubkey = r.take(suite.pk_len)
        nonce, fee, expires, count = r.u64(), r.u64(), r.u64(), r.u8()
        if count > MAX_OUTPUTS:
            raise DecodeError("bad output count")
        outputs = tuple((r.take(HASH_LEN), r.u64()) for _ in range(count))
        action = _read_action(r)
        if not signed:
            return Tx(chain_id, suite_id, pubkey, nonce, fee, outputs, b"", action, expires)
        if policy is not None:
            return Tx(
                chain_id,
                suite_id,
                pubkey,
                nonce,
                fee,
                outputs,
                _read_multi_sig(r, policy),
                action,
                expires,
            )
        if suite_id == sig.LEAN_SUITE:
            flag = r.u8()
            if flag > 1:
                raise DecodeError("bad signature flag")
            return Tx(
                chain_id,
                suite_id,
                pubkey,
                nonce,
                fee,
                outputs,
                r.take(suite.sig_len) if flag else b"",
                action,
                expires,
            )
        return Tx(
            chain_id, suite_id, pubkey, nonce, fee, outputs, r.take(suite.sig_len), action, expires
        )

    @staticmethod
    def decode(data: bytes) -> "Tx":
        r = Reader(data)
        tx = Tx.read(r)
        r.done()
        return tx


def sign_tx(tx: Tx, keyfile: str, passphrase: str = None) -> Tx:
    return replace(tx, sig=sig.sign(keyfile, tx.signing_message(), passphrase))


@dataclass(frozen=True)
class Header:
    chain_id: bytes
    height: int
    prev: bytes
    tx_root: bytes  # commits to the transaction bodies
    wit_root: bytes  # commits to the signatures, kept apart from the bodies
    state_root: bytes  # commits to every balance after this block
    timestamp: int
    target: int  # the block hash, as a number, must not exceed this
    miner: bytes
    nonce: int
    edition: int = FIRST_EDITION

    def encode(self) -> bytes:
        if not 0 <= self.target < 1 << 256:
            raise ValueError("target out of range")
        return (
            u8(self.edition)
            + self.chain_id
            + u64(self.height)
            + self.prev
            + self.tx_root
            + self.wit_root
            + self.state_root
            + u64(self.timestamp)
            + self.target.to_bytes(32, "big")
            + self.miner
            + u64(self.nonce)
        )

    @property
    def hash(self) -> bytes:
        return H(b"block", self.encode())

    @staticmethod
    def read(r: Reader) -> "Header":
        edition = r.u8()
        if edition < FIRST_EDITION:
            raise DecodeError("unknown block version")
        return Header(
            r.take(HASH_LEN),
            r.u64(),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.u64(),
            int.from_bytes(r.take(32), "big"),
            r.take(HASH_LEN),
            r.u64(),
            edition,
        )


@dataclass(frozen=True)
class Block:
    header: Header
    txs: tuple = ()
    proof: bytes = b""  # one proof standing in for the leanSPHINCS signatures left out
    agg: bool = False  # True on networks with aggregation; their blocks carry a proof field
    sig_root: bytes = b""  # with a proof: commits to the signatures it replaced
    # From our own disk only: the hash of each signature, in a block whose
    # signatures were checked and then forgotten. It proves nothing to others.
    forgotten: tuple = ()

    @property
    def hash(self) -> bytes:
        return self.header.hash

    def encode(self) -> bytes:
        if self.forgotten:
            raise ValueError("the signatures of this block were forgotten")
        out = self.header.encode() + u32(len(self.txs)) + b"".join(t.encode() for t in self.txs)
        return out + u32(len(self.proof)) + self.proof + self.sig_root if self.agg else out

    def slim(self) -> bytes:
        """The block with the hash of each signature in its place: a
        fiftieth of the size. Both roots in the header can be checked from
        it. (Not on networks with aggregation.)"""
        if self.agg:
            raise ValueError("not for blocks with proofs")
        hashes = self.forgotten or [H(b"witness", t.sig) for t in self.txs]
        return (
            self.header.encode()
            + u32(len(self.txs))
            + b"".join(t.body() + h for t, h in zip(self.txs, hashes, strict=True))
        )

    @staticmethod
    def read_slim(data: bytes, max_txs: int) -> "Block":
        if len(data) > MAX_BLOCK_BYTES:
            raise DecodeError("block too large")
        r = Reader(data)
        header, txs, hashes = Header.read(r), [], []
        count = r.u32()
        if count > max_txs:
            raise DecodeError("too many transactions")
        for _ in range(count):
            txs.append(Tx.read(r, signed=False))
            hashes.append(r.take(HASH_LEN))
        r.done()
        return Block(header, tuple(txs), forgotten=tuple(hashes))

    @staticmethod
    def decode(data: bytes, max_txs: int, aggregation: bool = False) -> "Block":
        if len(data) > MAX_BLOCK_BYTES:
            raise DecodeError("block too large")
        r = Reader(data)
        header = Header.read(r)
        count = r.u32()
        if count > max_txs:
            raise DecodeError("too many transactions")
        txs = tuple(Tx.read(r) for _ in range(count))
        proof = b""
        if aggregation:
            length = r.u32()
            if length > sig.MAX_PROOF_BYTES:
                raise DecodeError("proof too large")
            proof = r.take(length)
        sig_root = r.take(HASH_LEN) if proof else b""
        r.done()
        return Block(header, txs, proof, aggregation, sig_root)


def tx_root(txs) -> bytes:
    return merkle_root([t.txid for t in txs])


def wit_root(txs) -> bytes:
    return merkle_root([H(b"witness", t.sig) for t in txs])


def witness_commitment(block: "Block") -> bytes:
    """What a header's wit_root must equal: the signatures and, on networks
    with aggregation, the block's proof too."""
    if block.forgotten:
        return merkle_root(block.forgotten)
    if not block.agg:
        return wit_root(block.txs)
    return H(
        b"witness-block",
        wit_root(block.txs) + H(b"aggregate", block.proof) + (block.sig_root or ZERO_HASH),
    )


def replaced_sig_root(signatures) -> bytes:
    """Commitment to the signatures a proof replaced, in block order."""
    return merkle_root([H(b"witness", s) for s in signatures])


def check_witnesses(block: "Block", signatures) -> bool:
    """True only if `signatures` are the ones this block's proof replaced:
    one per unsigned transaction, in order, each valid on its own, and
    together matching the block's commitment. This is the audit that does
    not depend on the proof system."""
    unsigned = [t for t in block.txs if t.suite == sig.LEAN_SUITE and not t.sig]
    if not unsigned or len(signatures) != len(unsigned):
        return False
    # The block's sig_root is not compared. Nothing in the rules can check
    # it, so a miner could commit to a false one beside a valid proof; if
    # auditing depended on it, that block would strand every strict node.
    # What makes a signature the right one is that it verifies.
    return all(
        sig.verify(t.suite, t.pubkey, t.signing_message(), s) for t, s in zip(unsigned, signatures)
    )


class Trade(NamedTuple):
    """What a trade took from its sender, until the block's are settled."""

    kind: str
    token: bytes
    owner: bytes
    offer: tuple
    aside: int  # coin set aside for the entries `new`, which the settlement may have to make
    new: tuple


def _escrow_release(state: dict, tx: Tx, height: int) -> tuple:
    """(asset, amount, payee) that a CLAIM or REFUND releases, or Invalid."""
    escrow = tx.action[1]
    held = state.get(escrow_key(escrow)) if len(escrow) == HASH_LEN else None
    if held is None:
        raise Invalid("unknown escrow")
    asset, amount, locker, recipient, hashlock, deadline = held
    if height is None:
        raise Invalid("escrow actions need a block height")
    if tx.kind == REFUND:
        if height <= deadline:
            raise Invalid("escrow deadline has not passed")
        return asset, amount, locker
    secret = tx.action[2]
    # Plain SHA-256, as on other chains, so one secret can settle a swap across two.
    if len(secret) != SECRET_LEN or hashlib.sha256(secret).digest() != hashlock:
        raise Invalid("wrong secret")
    if height > deadline:
        raise Invalid("escrow deadline has passed")
    return asset, amount, recipient  # whoever submits the claim, the recipient is paid


def _vault_release(state: dict, tx: Tx, height: int) -> tuple:
    """(what the vault holds, what a PAY or RESCUE takes from it, who gets
    that), or Invalid. For an ASK nothing is taken yet."""
    vault = tx.action[1]
    held = state.get(vault_key(vault)) if len(vault) == HASH_LEN else None
    if held is None:
        raise Invalid("unknown vault")
    if height is None:
        raise Invalid("vaults need a block height")
    _, amount, owner, rescuer, _, asked, to, ready = held
    if tx.sender != (rescuer if tx.kind == RESCUE else owner):
        raise Invalid("this vault is not for this key to open")
    if tx.kind == RESCUE:
        return held, amount, rescuer
    if tx.kind == PAY:
        if not asked:
            raise Invalid("nothing was asked of this vault")
        if height < ready:
            raise Invalid("the vault's waiting time is not over")
        return held, asked, to
    return held, 0, None


class _Changes:
    """What one transaction would change. Nothing of it reaches the state before every check has
    passed."""

    def __init__(self, state, tx: Tx, params: Params, height, in_block: bool):
        self.state, self.tx, self.params, self.height = state, tx, params, height
        self.sender, self.kind, self.in_block = tx.sender, tx.kind, in_block
        self.changed = {}  # key -> new value, or None to delete
        self.trade = None  # for `settle_trades`
        self.vault = None
        self.release = None  # (asset, amount, to whom): what an escrow or a vault lets go
        self.income = 0  # as much of that as is coin for the sender

    def get(self, key, default):
        return self.changed[key] if key in self.changed else self.state.get(key, default)

    def credit_coin(self, addr, amount, opening_rule=False) -> None:
        if (
            opening_rule
            and addr not in self.changed
            and addr not in self.state
            and amount < self.params.min_new_account
        ):
            raise Invalid("payment too small to open a new account")
        held, count = self.get(addr, (0, 0))
        if held + amount > U64_MAX:
            raise Invalid("recipient balance would overflow")
        self.changed[addr] = (held + amount, count)

    def move_token(self, token, holder, delta) -> None:
        if token_key(token) not in self.state:
            raise Invalid("unknown token")
        key = token_balance_key(token, holder)
        # an entry emptied earlier in this transaction is None
        held = (self.get(key, 0) or 0) + delta
        if held < 0:
            raise Invalid("insufficient token balance")
        if held > U64_MAX:
            raise Invalid("recipient balance would overflow")
        self.changed[key] = held or None

    def write(self) -> None:
        for key, value in self.changed.items():
            if value is None:
                self.state.pop(key, None)
            else:
                self.state[key] = value


def _check_form(tx: Tx, params: Params, height) -> None:
    """All that can be said of a transaction without looking at a balance."""
    if tx.chain_id != params.chain_id:
        raise Invalid("transaction is for another chain")
    kind = tx.kind
    if len(tx.outputs) > MAX_OUTPUTS:
        raise Invalid("malformed transaction")
    if tx.suite == MULTI_SUITE:
        if parse_policy(tx.pubkey) is None:
            raise Invalid("malformed transaction")
    elif tx.suite not in sig.SUITES:
        raise Invalid("malformed transaction")
    if kind in (None, TRANSFER):
        if not tx.outputs:
            raise Invalid("malformed transaction")
    elif kind not in _ACTION_CODES or tx.outputs:
        raise Invalid("malformed transaction")
    retired = EDITIONS[params.edition_at(height or 0)].retired
    if retired and retired & suites_used(tx):
        raise Invalid("this kind of key no longer counts")
    if (kind == VAULT or kind in ON_VAULTS) and not EDITIONS[params.edition_at(height or 0)].vaults:
        raise Invalid("the rules of this network know no vaults")
    if tx.suite == sig.LEAN_SUITE:
        if not params.aggregation:
            raise Invalid("signature suite not allowed on this network")
        if tx.nonce >= LEAN_MAX_NONCE:
            raise Invalid("key has reached its signature limit")
    if not all(0 <= n <= U64_MAX for n in (tx.fee, tx.nonce, tx.expires)):
        raise Invalid("fee, nonce or expiry out of range")
    # A payment that is not mined by its last block never can be. That is
    # what lets a wallet KNOW, from headers alone, that one is dead.
    if tx.expires and (height is None or height > tx.expires):
        raise Invalid("payment has expired")
    for to, amount in tx.outputs:
        if len(to) != HASH_LEN or not 0 < amount <= U64_MAX:
            raise Invalid("output address or amount out of range")


def _take_from_sender(c: _Changes) -> None:
    """The number, the fee, and the coin that leaves the sender."""
    # Coin that an escrow releases to the sender counts before the fee is
    # taken. So a person with no coin on this network can still claim what
    # was locked for them, and one who locked everything can take it back.
    if c.kind in (CLAIM, REFUND):
        c.release = _escrow_release(c.state, c.tx, c.height)
    elif c.kind in ON_VAULTS:
        c.vault, taken, payee = _vault_release(c.state, c.tx, c.height)
        c.release = c.vault[0], taken, payee
    if c.release and c.release[0] == ZERO_HASH and c.release[2] == c.sender:
        c.income = c.release[1]
    if c.sender not in c.state and not c.income:
        # nor may a zero-fee action open an account for free
        raise Invalid("insufficient balance")
    balance, nonce = c.state.get(c.sender, (0, 0))
    if c.tx.nonce != nonce:
        raise Invalid("wrong nonce (replayed or out of order)")
    coin_out = c.tx.fee + (sum(amount for _, amount in c.tx.outputs) if c.kind is None else 0)
    if c.kind in (LOCK, VAULT) and c.tx.action[1] == ZERO_HASH:
        coin_out += c.tx.action[2]
    if coin_out > balance + c.income:
        raise Invalid("insufficient balance")
    if balance + c.income > U64_MAX:
        raise Invalid("recipient balance would overflow")
    if (
        c.sender not in c.state
        and c.income - coin_out < c.params.min_new_account + c.params.entry_cost
    ):
        raise Invalid("payment too small to open a new account")
    c.changed[c.sender] = (balance + c.income - coin_out, nonce + 1)


def _check_reach(c: _Changes) -> None:
    # Nor is storage without end, whatever is paid: every node holds it for
    # ever. So one payment opens few accounts, and one gift of tokens goes to few
    # others (all other kinds add at most two entries). This asks nothing that
    # somebody else could change: accounts never vanish, but whoever is to get
    # tokens can empty their entry, and a limit on new entries would let them
    # spoil the gift. (A limit for each block could be used up to keep all out.)
    if c.params.max_new and c.kind in (None, TRANSFER):
        others = {to for to, _ in c.tx.outputs if to != c.sender and (c.kind or to not in c.state)}
        if len(others) > c.params.max_new:
            raise Invalid(
                "to more new accounts, or with a token to more others, than one payment may go"
            )


def _pay(c: _Changes) -> None:
    """Coin to others."""
    for to, amount in c.tx.outputs:
        c.credit_coin(to, amount, opening_rule=True)


def _transfer(c: _Changes) -> None:
    """Tokens to others."""
    token = c.tx.action[1]
    if len(token) != HASH_LEN:
        raise Invalid("malformed transaction")
    c.move_token(token, c.sender, -sum(amount for _, amount in c.tx.outputs))
    for to, amount in c.tx.outputs:
        c.move_token(token, to, amount)


def _issue(c: _Changes) -> None:
    """A new token, all of it the sender's."""
    _, name, supply = c.tx.action
    if len(name) > MAX_TOKEN_NAME or not 0 < supply <= U64_MAX:
        raise Invalid("token name or supply out of range")
    token = H(b"token", c.tx.txid)  # cannot be chosen, so cannot collide with an old one
    if token_key(token) in c.state:
        raise Invalid("token already exists")
    c.changed[token_key(token)] = (c.sender, supply, bytes(name))
    c.changed[token_balance_key(token, c.sender)] = supply


def _lock(c: _Changes) -> None:
    """An escrow."""
    _, asset, amount, recipient, hashlock, deadline = c.tx.action
    if not (
        len(asset) == len(recipient) == len(hashlock) == HASH_LEN
        and 0 < amount <= U64_MAX
        and 0 <= deadline <= U64_MAX
    ):
        raise Invalid("malformed transaction")
    if c.height is None or deadline <= c.height:
        raise Invalid("escrow deadline must be a later block")
    if asset != ZERO_HASH:
        c.move_token(asset, c.sender, -amount)
    elif amount < c.params.min_new_account + c.params.entry_cost and recipient not in c.state:
        # Claiming would open the recipient's account with less than a
        # payment may, or could not pay for that account. Checked here, not
        # at claim time, so that no escrow can be made that is then unclaimable.
        raise Invalid("payment too small to open a new account")
    c.changed[escrow_key(H(b"escrow", c.tx.txid))] = (
        asset,
        amount,
        c.sender,
        recipient,
        hashlock,
        deadline,
    )


def _new_vault(c: _Changes) -> None:
    """A vault."""
    _, asset, amount, rescuer, delay = c.tx.action
    if not (
        len(asset) == len(rescuer) == HASH_LEN and 0 < amount <= U64_MAX and 0 < delay <= MAX_DELAY
    ):
        raise Invalid("malformed transaction")
    if rescuer == c.sender:
        raise Invalid("a vault needs two different keys")
    if c.height is None:
        raise Invalid("vaults need a block height")
    # A rescue must be possible on the day it is needed. Coin pays for the
    # rescuer's account, should there be none. Tokens pay for nothing.
    if asset != ZERO_HASH:
        if rescuer not in c.state:
            raise Invalid("whoever is to rescue tokens needs an account")
        c.move_token(asset, c.sender, -amount)
    elif amount < c.params.min_new_account + c.params.entry_cost:
        raise Invalid("too little for a vault")
    c.changed[vault_key(H(b"vault", c.tx.txid))] = (
        asset,
        amount,
        c.sender,
        rescuer,
        delay,
        0,
        ZERO_HASH,
        0,
    )


def _ask_vault(c: _Changes) -> None:
    """Announce what a vault is to pay, or take that back (an amount of 0)."""
    _, _, amount, to = c.tx.action
    asset, holds, owner, rescuer, delay, *_ = c.vault
    if len(to) != HASH_LEN or not 0 <= amount <= holds or (amount == 0) != (to == ZERO_HASH):
        raise Invalid("not what this vault can pay")
    if amount and asset == ZERO_HASH and amount < c.params.min_new_account and to not in c.state:
        # said now, not when it is to be paid
        raise Invalid("payment too small to open a new account")
    if (
        amount
        and asset == ZERO_HASH
        and 0 < holds - amount < c.params.min_new_account + c.params.entry_cost
    ):
        raise Invalid("this would leave too little in the vault to be rescued")
    c.changed[vault_key(c.tx.action[1])] = (
        asset,
        holds,
        owner,
        rescuer,
        delay,
        amount,
        to,
        c.height + delay if amount else 0,
    )


def _empty_vault(c: _Changes) -> None:
    """What a vault pays: as it was announced, or all of it to the rescuer."""
    asset, holds, owner, rescuer, delay, *_ = c.vault
    _, taken, payee = c.release
    if asset != ZERO_HASH:
        c.move_token(asset, payee, taken)
    elif not c.income:  # else already counted above
        c.credit_coin(payee, taken)
    c.changed[vault_key(c.tx.action[1])] = (
        (asset, holds - taken, owner, rescuer, delay, 0, ZERO_HASH, 0) if holds > taken else None
    )


def _trade(c: _Changes) -> None:
    """Take what an order, a deposit or a withdrawal offers. `settle_trades` does the rest."""
    token = c.tx.action[1]
    if not c.in_block:
        raise Invalid("a trade needs a block")
    if len(token) != HASH_LEN or not all(
        type(n) is not float and 0 <= n <= U64_MAX for n in c.tx.action[2:]
    ):
        raise Invalid("malformed transaction")
    if token_key(token) not in c.state:
        raise Invalid("unknown token")
    pool, mine_of = c.state.get(pool_key(token)), token_balance_key(token, c.sender)
    # Entries that the settlement may have to make for the sender. Each
    # that is not there now costs what any other new entry does; it is
    # set aside, and comes back if none had to be made. (One that is
    # there may be used up here and made again: nothing is added.)
    wanted, coin, tokens, shares = [mine_of], 0, 0, 0
    if c.kind == ORDER:
        _, _, sells_coin, amount, least = c.tx.action
        if not (amount and least) or type(sells_coin) is not bool:
            raise Invalid("an order names what it sells and the least it takes")
        coin, tokens = (amount, 0) if sells_coin else (0, amount)
    elif c.kind == DEPOSIT:
        _, _, coin, tokens, least = c.tx.action
        if not (coin and tokens):
            raise Invalid("a deposit is of both coin and the token")
        wanted.append(share_key(token, c.sender))
    else:
        shares = c.tx.action[2]
        if not shares:
            raise Invalid("no shares named")
        wanted.append(share_key(token, c.sender))
    if pool is None:
        opened = exchange.opening(coin, tokens) if c.kind == DEPOSIT else None
        if c.kind != DEPOSIT:
            raise Invalid("this token has no pool")
        if opened is None or opened.shares - exchange.LOCKED < max(1, least):
            raise Invalid("too little to open a pool with, or fewer shares than named")
    aside = 0 if pool is None else c.params.entry_cost * sum(key not in c.state for key in wanted)
    held, count = c.changed[c.sender]
    if held < coin + aside:
        raise Invalid("insufficient balance")
    c.changed[c.sender] = (held - coin - aside, count)
    if tokens:
        c.move_token(token, c.sender, -tokens)
    if shares:
        left = (c.state.get(share_key(token, c.sender)) or 0) - shares
        if left < 0:
            raise Invalid("insufficient shares")
        c.changed[share_key(token, c.sender)] = left or None
    if pool is None:
        c.changed[pool_key(token)] = tuple(opened)
        c.changed[share_key(token, c.sender)] = opened.shares - exchange.LOCKED
    else:
        c.trade = Trade(
            c.kind,
            token,
            c.sender,
            c.tx.action[2:],
            aside,
            tuple(key for key in wanted if key not in c.state),
        )


def _settle_escrow(c: _Changes) -> None:
    """An escrow goes to its recipient, or back."""
    asset, amount, payee = c.release
    if asset != ZERO_HASH:
        c.move_token(asset, payee, amount)
    elif not c.income:  # else already counted above
        c.credit_coin(payee, amount)
    c.changed[escrow_key(c.tx.action[1])] = None


_ACTS = {
    None: _pay,
    TRANSFER: _transfer,
    ISSUE: _issue,
    LOCK: _lock,
    CLAIM: _settle_escrow,
    REFUND: _settle_escrow,
    VAULT: _new_vault,
    ASK: _ask_vault,
    PAY: _empty_vault,
    RESCUE: _empty_vault,
    **{kind: _trade for kind in TRADES},
}


def _burn_for_storage(c: _Changes) -> None:
    # Storage is not free: each new entry burns coin. It goes to nobody, so a
    # miner cannot fill the state for free either.
    created = sum(1 for key, value in c.changed.items() if value is not None and key not in c.state)
    held, count = c.changed[c.sender]
    if created * c.params.entry_cost > held:
        raise Invalid("insufficient balance for the storage cost")
    c.changed[c.sender] = (held - created * c.params.entry_cost, count)


def apply_tx(
    state: dict,
    tx: Tx,
    params: Params,
    check_sig: bool = True,
    stripped_ok: bool = False,
    height: int = None,
    later: list = None,
):
    """Check `tx` against `state` and apply it. Raises Invalid, leaving state untouched.

    `height` is the height of the block the transaction would be in. Escrow
    rules and expiry depend on it, so where they apply it must be given.

    Security: the cheap checks run first and the signature check last, so
    junk costs the attacker more than it costs us. `check_sig=False` is only
    for replaying blocks that this process already validated in full.

    A trade only takes what it offers here. What it comes to is known when
    all of the block's are: it is added to `later`, and THE CALLER must pass
    that to `settle_trades` after the last transaction.

    With `stripped_ok`, a leanSPHINCS transaction may arrive without its
    signature. It is then applied and its (public key, message) claim is
    returned: THE CALLER MUST verify a proof covering every returned claim
    before trusting the resulting state. Otherwise returns None.
    """
    _check_form(tx, params, height)
    c = _Changes(state, tx, params, height, later is not None)
    _take_from_sender(c)
    _check_reach(c)
    _ACTS[tx.kind](c)
    _burn_for_storage(c)

    claim = None
    if check_sig:
        if stripped_ok and tx.suite == sig.LEAN_SUITE and tx.sig == b"":
            claim = (tx.pubkey, tx.signing_message())
        elif not verify_tx(tx):
            raise Invalid("bad signature")
    c.write()
    if c.trade is not None:
        later.append(c.trade)
    return claim


def settle_trades(state: dict, later: list, params: Params) -> list:
    """What a block's trades come to, once its last transaction is applied.
    First the orders of each token, all at one price, then the withdrawals,
    then the deposits. Whatever the order of the senders in `later`, the state
    that comes out is the same. Returns what each got: (coin, tokens, shares), with
    what came back, and whether it was done."""
    results = [None] * len(later)
    for token in {trade.token for trade in later}:
        pool = exchange.Pool(*state[pool_key(token)])
        for kind, settle in (
            (ORDER, exchange.trade),
            (WITHDRAW, exchange.withdraw),
            (DEPOSIT, exchange.deposit),
        ):
            # (Sorted, so that the miner's order does not even decide between equals.)
            places = sorted(
                (i for i, t in enumerate(later) if t.token == token and t.kind == kind),
                key=lambda i: (later[i].owner, later[i].offer),
            )
            offers = [
                exchange.Order(*later[i].offer) if kind == ORDER else later[i].offer for i in places
            ]
            pool, got = settle(pool, offers)
            for i, offer, g in zip(places, offers, got):
                results[i] = _comes_to(kind, offer, g)
        state[pool_key(token)] = tuple(pool)
    for trade, (done, coin, tokens, shares) in zip(later, results):
        made = 0
        for key, amount in (
            (token_balance_key(trade.token, trade.owner), tokens),
            (share_key(trade.token, trade.owner), shares),
        ):
            if amount:
                made += key not in state and key in trade.new
                state[key] = (state.get(key) or 0) + amount
        balance, count = state[trade.owner]
        balance += coin + trade.aside - made * params.entry_cost
        if balance > U64_MAX:
            raise Invalid("a trade would overflow a balance")
        state[trade.owner] = (balance, count)
    return results


def _comes_to(kind, offer, got) -> tuple:
    """(done, coin, tokens, shares) that go to who offered, change included."""
    if kind == ORDER:
        used, brought = got or (0, 0)
        back = offer.amount - used  # all of it, if there was no trade; some, if it traded in part
        return got is not None, *((back, brought) if offer.sells_coin else (brought, back)), 0
    if kind == WITHDRAW:
        return (False, 0, 0, offer[0]) if got is None else (True, *got, 0)
    if got is None:
        return False, offer[0], offer[1], 0
    return True, offer[0] - got[1], offer[1] - got[2], got[0]


def trade_outcome(pool, txs, txid: bytes) -> tuple:
    """(done, coin, tokens, shares) that the trade `txid` came to, change
    included, from what its token's pool held before the block (None: it was
    not there yet) and the block's transactions. For wallets: with a proved
    pool and a checked block, no node's word is needed."""
    token = next(tx.action[1] for tx in txs if tx.txid == txid)
    trades = [tx for tx in txs if tx.kind in TRADES and tx.action[1] == token]
    if pool is None:
        first = trades.pop(0)
        pool = exchange.opening(*first.action[2:4])
        if first.txid == txid:
            return True, 0, 0, pool.shares - exchange.LOCKED
    state = State({pool_key(token): tuple(pool)})
    for tx in trades:
        state[tx.sender] = (0, 0)
    later = [Trade(tx.kind, token, tx.sender, tx.action[2:], 0, ()) for tx in trades]
    results = settle_trades(state, later, Params(name="", entry_cost=0))
    return next(got for tx, got in zip(trades, results) if tx.txid == txid)


def _apply_block(state: dict, block: Block, params: Params, check_sig: bool) -> list:
    """Apply a block's transactions and reward. Returns the claims of
    transactions that carried no signature, which the block's proof must cover."""
    fees, claims, later = 0, [], []
    for tx in block.txs:
        claim = apply_tx(
            state,
            tx,
            params,
            check_sig,
            stripped_ok=block.agg,
            height=block.header.height,
            later=later,
        )
        if claim is not None:
            claims.append(claim)
        fees += tx.fee
    settle_trades(state, later, params)
    _credit_miner(state, block.header.miner, params.reward_at(block.header.height) + fees)
    return claims


def _credit_miner(state: dict, miner: bytes, amount: int) -> None:
    balance, nonce = state.get(miner, (0, 0))
    if balance + amount > U64_MAX:
        raise Invalid("miner balance would overflow")
    state[miner] = (balance + amount, nonce)


def mine(block: Block, start: int = 0, tries: int = 100_000, memory_mb: int = 0, threads: int = 1):
    """Search `tries` nonces from `start`. Returns the solved block or None.
    `memory_mb` as the network's rules say; only then do `threads` help."""
    encoded = block.header.encode()
    if memory_mb:
        nonce = effort.search(
            encoded[:-8],
            lambda whole: H(b"block", whole),
            block.header.target,
            start,
            min(tries, U64_MAX + 1 - start),
            memory_mb,
            threads,
        )
        if nonce is None:
            return None
        solved = replace(block, header=replace(block.header, nonce=nonce))
        effort.remember(solved.hash, memory_mb)
        return solved
    base = hashlib.sha256(PREFIX + b"block\x00" + encoded[:-8])
    target = block.header.target
    for nonce in range(start, min(start + tries, U64_MAX + 1)):
        h = base.copy()
        h.update(nonce.to_bytes(8, "big"))
        if int.from_bytes(h.digest(), "big") <= target:
            return replace(block, header=replace(block.header, nonce=nonce))
    return None


def compute_next_target(params: Params, parent: Header, get_header) -> int:
    """The target a child of `parent` must carry.

    Averages the targets of the last `retarget_window` blocks and scales by
    how long they really took, damped and clamped so that one burst of luck
    or lying timestamps moves difficulty only a little. This is the shape of
    the rule Zcash uses. `get_header` maps a block hash to its header.
    """
    window = params.retarget_window
    if parent.height <= window:
        return params.initial_target
    total, cursor = 0, parent
    for _ in range(window):
        total += cursor.target
        cursor = get_header(cursor.prev)
    expected = window * params.block_seconds
    actual = parent.timestamp - cursor.timestamp
    damped = expected + (actual - expected) // 4
    damped = max(expected // 2, min(expected * 2, damped))
    return max(1, min(params.easiest_target, (total // window) * damped // expected))


NO_WORK = "not enough proof-of-work"


def check_header(
    params: Params, header: Header, get_header, now: int, work_done: bool = False
) -> None:
    """Every rule a header must meet on its own and against its ancestors.
    With `work_done` the caller vouches for its work, if that needs memory
    (some milliseconds for each header; all else is done before it).

    Raises Invalid, or Orphan if the parent is unknown. Used by full nodes
    and by light clients, so both judge headers identically. Newer comes
    last: such a header has kept every rule here, and done its work.
    """
    if header.chain_id != params.chain_id:
        raise Invalid("block is for another chain")
    if not 0 < header.target <= MAX_TARGET or not params.memory_mb and not effort.enough(header, 0):
        raise Invalid(NO_WORK)
    parent = get_header(header.prev)
    if parent is None:
        raise Orphan("unknown parent")
    if header.height != parent.height + 1:
        raise Invalid("wrong height")
    if params.anchor and header.height == params.anchor[0] and header.hash != params.anchor[1]:
        raise Invalid("this chain is not the one that was named with --anchor")
    if params.signed and header.height == params.signed[0] and header.hash != params.signed[1]:
        raise Invalid("this chain is not the one that your notaries signed")
    if header.target != compute_next_target(params, parent, get_header):
        raise Invalid("wrong difficulty target")
    if header.timestamp <= parent.timestamp:
        raise Invalid("timestamp not after parent")
    if params.memory_mb and not work_done and not effort.enough(header, params.memory_mb):
        raise Invalid(NO_WORK)
    if header.timestamp > now + params.max_future_seconds:
        raise TooEarly("timestamp too far in the future")
    if header.edition != params.edition_at(header.height):
        # than the last one known for this network
        if header.edition > params.edition_at(header.height + 2**63):
            raise Newer("block follows later rules than this software knows")
        raise Invalid("block does not follow the rules of its height")


def in_a_row(headers: list, last: bytes) -> list:
    """Those at the front that follow one another, the first of them `last`."""
    for i, header in enumerate(headers):
        if header.prev != last:
            return headers[:i]
        last = header.hash
    return headers


def sound_but_for_work(params: Params, lookup):
    """For `effort.ahead`: asks of headers that follow one another whether
    each keeps all the rules except that its work is done."""
    before = {}

    def sound(header) -> bool:
        try:
            check_header(
                params, header, lambda h: before.get(h) or lookup(h), 2**64, work_done=True
            )
        except Newer:
            pass  # what can be judged of it is as it should be
        except (Invalid, Orphan):
            return False
        before[header.hash] = header
        return True

    return sound


def aggregate_block(block: Block, cache=None) -> Block:
    """Replace a block's leanSPHINCS signatures with one proof.

    Reads only the block (and `cache`, a sig.ProofCache of earlier chunk
    proofs). The transaction ids, transaction root and state root are
    unchanged, because none of them covers signatures; only the witness
    commitment in the header changes. The block also commits to the
    signatures it drops, so anyone who kept them can show they are the ones.
    """
    lean = [t for t in block.txs if t.suite == sig.LEAN_SUITE and t.sig]
    if not block.agg or not lean:
        return block
    proof = sig.aggregate([(t.pubkey, t.signing_message(), t.sig) for t in lean], cache)
    txs = tuple(replace(t, sig=b"") if t.suite == sig.LEAN_SUITE else t for t in block.txs)
    merged = replace(block, txs=txs, proof=proof, sig_root=replaced_sig_root([t.sig for t in lean]))
    return replace(merged, header=replace(block.header, wit_root=witness_commitment(merged)))


def replaced_signatures(block: Block) -> list:
    """The signatures `aggregate_block` would drop from this block, in order."""
    return [t.sig for t in block.txs if t.suite == sig.LEAN_SUITE and t.sig]


class Chain:
    """Every valid block seen, and the best chain among them.

    The best chain is the one with the most total work. On a tie the first
    seen stays.
    """

    def __init__(self, params: Params, clock=time.time, blocks=None, shelf=None):
        """`blocks` is where block bodies are kept: a dictionary by default,
        or anything that behaves like one (see store.DiskBlocks). `shelf`:
        where balances go that need not be in memory (shelf.Shelf)."""
        self.params = params
        self._clock = clock
        if params.aggregation and not sig.lean_available():
            raise sig.SignatureError(
                "this network needs the leanVM bindings (py-lean-pq); run with the project's "
                ".venv Python"
            )
        empty = Block(None, (), b"", params.aggregation)
        genesis = replace(
            empty,
            header=Header(
                params.chain_id,
                0,
                ZERO_HASH,
                tx_root(()),
                witness_commitment(empty),
                State().root(),
                params.genesis_time,
                params.initial_target,
                ZERO_HASH,
                0,
                params.rules,
            ),
        )
        self.genesis = genesis
        self.blocks = {} if blocks is None else blocks
        self.blocks[genesis.hash] = genesis
        if hasattr(self.blocks, "headers"):  # on disk with the blocks
            self.headers = self.blocks.headers(
                lambda raw: Header.read(Reader(raw)), len(genesis.header.encode())
            )
        else:
            self.headers = {genesis.hash: genesis.header}
        hashes = getattr(self.blocks, "hashes", None)  # shared, if they are kept already
        hashes = Hashes() if hashes is None else hashes
        self.work = Column(hashes, 33)  # total work up to each block
        self.work[genesis.hash] = 0
        self._pinned = {genesis.hash: State()}  # snapshots kept longer, fewer the older they are
        self._pinned_at = {genesis.hash: 0}  # their heights: asking the disk could fail
        self._pinned_when = {genesis.hash: 0}  # entries written before each, in all
        self._written_ever = 0
        self._recent = OrderedDict()  # snapshots kept while recently used
        self._writes, self._written = {}, 0  # what each of those changed, and all together
        self._to_merge = set()  # drafts awaiting aggregate_block
        self.tip = genesis.hash
        self.main = Path(hashes, [genesis.hash])  # main[height] = block hash on the best chain
        self.dropped = []  # what the last change of tip took off it
        self.shelf, self.shelf_error = shelf, None
        self._to_put_away = self._to_keep = 0  # entries written since then
        self._kept_at = 0  # how many blocks there were at the last checkpoint
        # The trees of the last checkpoint, until its newest block has come
        # by: blocks before it that this node has sealed are not worked
        # through again.
        self._resume = shelf.open() if shelf else None
        # Blocks in the store that did not hold when it was last read (or have
        # not so far). They may carry our seal, from before a change of the
        # rules, and must not come in at the next start as if they had been
        # looked at.
        # (height, hash) of the newest block that is final by the user's notaries, if any
        self.signed = None
        # and of the newest one that they agreed on. That can still move to another branch
        self.agreed = None
        self.left_out = set()
        self.after_those = {}  # those that follow one of them, by which: none can come in before it

    @property
    def height(self) -> int:
        return len(self.main) - 1

    @property
    def total_work(self) -> int:
        return self.work[self.tip]

    @property
    def anchored(self) -> bool:
        """Whether the best chain has the block that was named with --anchor
        (or none was). Until then it says nothing about any balance."""
        return self.params.anchor is None or self.height >= self.params.anchor[0]

    @property
    def settled(self) -> int:
        """The height below which this chain is never left again."""
        if not self.anchored:
            return 0
        return max(
            self.params.anchor[0] if self.params.anchor else 0,
            self.signed[0] if self.has(self.signed) else 0,
        )

    @property
    def firm(self) -> int:
        """The height below which no work makes us leave this chain."""
        return max(self.settled, self.agreed[0] if self.anchored and self.has(self.agreed) else 0)

    def has(self, named) -> bool:
        """Whether that block (height, hash) is in the best chain."""
        return bool(named) and named[0] <= self.height and self.main[named[0]] == named[1]

    def settle(self, height: int, block_hash: bytes, final: bool = True) -> bool:
        """No work makes us go back behind this block, which we hold: enough
        notaries signed it. False if it is on a branch that leaves ours below
        what is settled already: then nothing changes. (Not `final`: they may
        yet agree on a later one of another branch.)"""
        self.dropped = []
        if not 0 < height or self.headers[block_hash].height != height:
            return False
        fork, _ = self._path_from_main(block_hash)
        if fork < min(self.settled, height):
            return False
        if fork < height:  # on to the best chain that has it, whatever the work of ours
            after, best, least = {block_hash: True}, block_hash, self.work[block_hash]
            for tip in sorted(
                (h for h, work in self.work.items() if work > least),
                key=self.work.get,
                reverse=True,
            ):
                path, cursor = [], tip
                while cursor not in after:
                    # (another block of that height, or below it)
                    if self.headers[cursor].height <= height:
                        after[cursor] = False
                        break
                    path.append(cursor)
                    cursor = self.headers[cursor].prev
                after.update(dict.fromkeys(path, after[cursor]))
                if after[tip]:
                    best = tip
                    break
            self.state(best)  # if one of its blocks cannot be read, nothing has changed yet
            fork, branch = self._path_from_main(best)
            self._set_tip(best, fork, branch)
        if final:
            self.signed = height, block_hash
        else:
            self.agreed = height, block_hash
        return True

    # ---- balances ------------------------------------------------------

    def state(self, block_hash: bytes = None) -> State:
        """Balances after a block. Rebuilt by replay if no longer in memory.

        The result is shared: take `.copy()` (which is free) before changing it.
        """
        block_hash = block_hash or self.tip
        if self.shelf and self.shelf.damaged:
            self._start_over()
        path, cursor = [], block_hash
        while True:
            found = self._pinned.get(cursor)
            if found is None:
                found = self._recent.get(cursor)
            if found is not None:
                break
            path.append(cursor)
            cursor = self.headers[cursor].prev
        if not path:
            if block_hash in self._recent:
                self._recent.move_to_end(block_hash)
            return found
        state = found.copy()
        for h in reversed(path):
            block = self.blocks[h]
            state = state.copy()
            _apply_block(state, block, self.params, check_sig=False)
            # Remember every step, not just the last: a request for the
            # block before this one must not replay the same blocks again.
            self._remember(h, block.header.height, state)
            self._make_room(state)
        return state.copy()

    # ---- balances on the disk --------------------------------------------

    @property
    def resuming(self) -> bool:
        """Whether the newest block of the checkpoint has not come by yet."""
        return self._resume is not None

    def _start_over(self) -> None:
        """What is on the disk about balances is damaged. The blocks say what
        they are: every one is worked through again."""
        first = self.main[0]
        self._pinned, self._pinned_at, self._pinned_when = {first: State()}, {first: 0}, {first: 0}
        self._recent.clear()
        self._writes.clear()
        self._written = self._written_ever = self._to_put_away = self._to_keep = 0
        try:
            self.shelf.renew()
        except OSError as error:  # (a disk that lets nothing be removed): then all in memory
            self.shelf, self.shelf_error = None, error

    def _make_room(self, state: State) -> None:
        """Let go in memory of what the disk can hold. Whatever goes wrong
        there, the balances in memory stay as they are."""
        self._to_put_away += state.writes
        self._to_keep += state.writes
        if self.shelf is None or self.shelf.damaged or self._to_put_away < AWAY_AFTER:
            return
        self._to_put_away = 0  # (after a failure too: a full disk is not asked at every block)
        try:
            self.shelf.tidy(
                [*self._pinned.values(), *self._recent.values()], self.shelf.put_away([state])
            )
            self.shelf_error = None
        except OSError as error:
            self.shelf_error = error

    def keep_balances(self, always: bool = False) -> None:
        """Make sure of the balances on the disk, if it is time for that. Only
        for the next start: nothing is lost without."""
        if (
            self.shelf is None
            or self._resume
            or self.shelf.damaged
            or not self.height
            or len(self.left_out) > MOST_LEFT_OUT
            or not (
                always
                or self._to_keep >= KEEP_AFTER
                or len(self.blocks) - self._kept_at >= KEEP_BLOCKS
            )
        ):
            return
        try:
            self._to_keep, self._kept_at = 0, len(self.blocks)
            if hasattr(self.blocks, "settle"):
                self.blocks.settle()  # (without its newest block the checkpoint would be of no use)
            tip = self.state()
            kept = [
                Kept(h, self._pinned_at[h], self._pinned_when[h], state)
                for h, state in self._pinned.items()
                if h != self.tip
            ]
            # And the last few of the best chain, for which wallets ask.
            first = max(1, self.height - STATE_ALWAYS + 1)
            kept += [
                Kept(h, first + i, 0, self._recent[h])
                for i, h in enumerate(self.main[first:-1])
                if h in self._recent and h not in self._pinned
            ]
            self.shelf.keep(
                kept + [Kept(self.tip, self.height, self._written_ever, tip)],
                self._written_ever,
                self.left_out.union(
                    h for h, prev in self.after_those.items() if prev in self.headers
                ),
            )
            self.shelf_error = None
        except OSError as error:
            self.shelf_error = error

    def _take_up(self) -> None:
        """The newest block of the checkpoint is here: go on from it. Its
        trees must be those that the headers name."""
        # (Every record in the store is read at every start, so `left_out` is
        # made anew on the way here.)
        (kept, self._written_ever, _), self._resume = self._resume, None
        # (Of a branch, the block may lie after this one in the store.)
        kept = [k for k in kept if k.block_hash in self.headers]
        for k in kept:
            header = self._header(k.block_hash)
            if header.height != k.height or header.state_root != k.state.root():
                raise StateDamaged("the balances on disk are not those of the blocks")
        for k in kept:
            if self._worth_pinning(k.height):
                self._pinned[k.block_hash], self._pinned_at[k.block_hash] = k.state, k.height
                self._pinned_when[k.block_hash] = k.when
        for k in sorted(kept, key=lambda k: k.height):
            if k.height > self.height - STATE_ALWAYS:
                self._recent[k.block_hash], self._writes[k.block_hash] = k.state, 0
        self._kept_at = len(self.blocks)

    def held(self, block_hash: bytes):
        """The balances after a block if they are in memory, else None. For
        whatever a stranger asks: `state` may replay hundreds of blocks."""
        found = self._pinned.get(block_hash)
        return self._recent.get(block_hash) if found is None else found

    def _worth_pinning(self, height: int) -> bool:
        """One snapshot every STATE_CHECKPOINT blocks near the tip, and half
        as many each time the distance doubles: about two for each doubling.
        (Kept for good, all of them, they would take hundreds of gigabytes
        in a busy year.) An old state is needed only for a branch from far
        below, which a node looks at only once that branch outweighs ours;
        then it is replayed from the snapshot before it, once."""
        step = STATE_CHECKPOINT
        while self.height - height > 4 * step:
            step *= 2
        return height % step == 0

    def _remember(self, block_hash: bytes, height: int, state: State) -> None:
        """Touches nothing but memory: it runs between storing a block and
        moving the tip, where nothing may fail. (Heights were once looked up
        in the block file here. One damaged old header then froze a node.)"""
        self._written_ever += state.writes
        if self._worth_pinning(height):
            if block_hash not in self._pinned:
                for h in [h for h, at in self._pinned_at.items() if not self._worth_pinning(at)]:
                    self._unpin(h)
                self._pinned_when[block_hash] = self._written_ever
            self._pinned[block_hash], self._pinned_at[block_hash] = state, height
            self._thin_out()
        # Kept here too: which old ones are let go is decided above by cost,
        # and the newest must not depend on that. (It did. One rival block
        # at such a height took the tip's own balances away, and no miner
        # that had seen it could add a block any more.)
        self._written += state.writes - self._writes.get(block_hash, 0)
        self._writes[block_hash] = state.writes
        self._recent[block_hash] = state
        self._recent.move_to_end(block_hash)
        while (
            len(self._recent) > STATE_CACHE
            or self._written > STATE_BUDGET
            and len(self._recent) > STATE_ALWAYS
        ):
            if next(iter(self._recent)) == self.tip:
                self._recent.move_to_end(self.tip)  # whatever else was looked at since
                continue
            gone, _ = self._recent.popitem(last=False)
            self._written -= self._writes.pop(gone)

    def _unpin(self, block_hash: bytes) -> None:
        del self._pinned[block_hash], self._pinned_at[block_hash], self._pinned_when[block_hash]

    def _thin_out(self) -> None:
        """Let old snapshots go while together they keep too much alive. One costs what was written
        until the next one, for that is what it alone may keep, and never more than all it holds.
        (Counting what the NEXT one holds instead charged the first block, which holds nothing, with
        the whole state: with 300,000 accounts every one but the newest went, and a long fork was
        replayed from the first block. Uncounted, each was as large as the whole state if blocks
        were full: 45 MB with 100,000 accounts.) The one to go is the one missed least: its
        neighbours are closest together for how far back it is. A branch from there is then replayed
        for longer, once, and only if it outweighs ours."""
        while True:
            # (Of two at one height, that of the best chain counts as newer.)
            pins = sorted(
                self._pinned_at,
                key=lambda h: (
                    self._pinned_at[h],
                    self.main[self._pinned_at[h] : self._pinned_at[h] + 1] == [h],
                    h,
                ),
            )
            cost = sum(
                min(abs(self._pinned_when[b] - self._pinned_when[a]), len(self._pinned[a]))
                for a, b in zip(pins, pins[1:])
            )
            if cost <= PINNED_BUDGET or len(pins) < 3:  # the first block's and the newest stay
                return
            heights = [self._pinned_at[h] for h in pins]
            self._unpin(
                pins[
                    min(
                        range(1, len(pins) - 1),
                        key=lambda i: (heights[i + 1] - heights[i - 1])
                        / (heights[-1] - heights[i] + 1),
                    )
                ]
            )

    def account(self, addr: bytes) -> tuple:
        return self.state().get(addr, (0, 0))

    def token(self, token: bytes):
        """(issuer, supply, name), or None."""
        return self.state().get(token_key(token))

    def token_balance(self, token: bytes, holder: bytes) -> int:
        return self.state().get(token_balance_key(token, holder), 0)

    def escrow(self, escrow: bytes):
        """(asset, amount, sender, recipient, hashlock, deadline), or None once settled."""
        return self.state().get(escrow_key(escrow))

    # ---- difficulty ----------------------------------------------------

    def _header(self, block_hash: bytes):
        return self.headers.get(block_hash)

    def next_target(self, parent_hash: bytes) -> int:
        """The target a child of `parent_hash` must carry."""
        return compute_next_target(self.params, self.headers[parent_hash], self._header)

    # ---- adding blocks -------------------------------------------------

    def add_block(self, block: Block, signatures_checked: bool = False) -> bool:
        """Validate and store a block. Returns False if already known.

        Raises Invalid if it breaks a rule, Orphan if its parent is unknown.

        `signatures_checked` is for a block this node itself validated in
        full before and stored under its seal (see store.DiskBlocks). Every
        rule is applied again except the signature and proof checks (and its
        work, if that needs memory: a year of it takes an hour); the
        roots still tie the stored signatures to the header.
        """
        p, h = self.params, block.header
        block_hash = block.hash
        if block_hash in self.headers:
            return False
        if h.chain_id != p.chain_id:
            raise Invalid("block is for another chain")
        if len(block.txs) > p.max_txs:
            raise Invalid("too many transactions")
        if block.agg != p.aggregation or (block.proof and not block.agg):
            raise Invalid("block format does not match this network")
        if len(block.sig_root) != (HASH_LEN if block.proof else 0):
            raise Invalid("block format does not match this network")
        check_header(p, h, self._header, int(self._clock()), work_done=signatures_checked)
        if block.forgotten:  # only as our own seal vouches for it
            if (
                not signatures_checked
                or len(block.forgotten) != len(block.txs)
                or any(t.sig for t in block.txs)
            ):
                raise Invalid("a block without its signatures")
        elif len(block.encode()) > MAX_BLOCK_BYTES:
            raise Invalid("block too large")
        if h.tx_root != tx_root(block.txs) or h.wit_root != witness_commitment(block):
            raise Invalid("transaction or signature root mismatch")
        state = claims = None
        if self._resume:
            # There are no balances yet. What was held at the checkpoint had
            # this done before; all else waits until they are there.
            if not signatures_checked or block_hash in self._resume[2]:
                raise Orphan("its turn comes after the checkpoint")
        else:
            state, claims = self.work_through(block, check_sig=not signatures_checked)
        # Transactions that came without signatures count only if the block's
        # proof covers exactly them. A proof with nothing to cover is refused,
        # so every block has one valid form of witness data.
        if signatures_checked:
            pass
        elif claims:
            if not sig.verify_aggregate(block.proof, claims):
                raise Invalid("aggregate proof does not cover the unsigned transactions")
        elif block.proof:
            raise Invalid("aggregate proof with nothing to prove")
        # Whatever can still fail (a read of the disk, the write itself) comes
        # before the first change. A block stored without the tip moving is
        # "already known" when it comes again, and the node would stay there.
        work = self.work[h.prev] + work_of(h.target)
        fork, branch = (
            self._path_from_main(h.prev)
            if work > self.total_work or not self.anchored
            else (None, None)
        )
        # Whatever its work, no chain without what is settled; and one with the anchor comes before
        # any without.
        if branch is not None and (
            fork < self.firm
            or not self.anchored
            and block_hash != p.anchor[1]
            and work <= self.total_work
        ):
            fork, branch = None, None
        self.blocks[block_hash] = block
        self.left_out.discard(block_hash)
        self.after_those.pop(block_hash, None)
        self.headers[block_hash] = h
        self.work[block_hash] = work
        if state is not None:
            self._remember(block_hash, h.height, state)
        self.dropped = []
        if branch is not None:
            self._set_tip(block_hash, fork, branch + [block_hash])
        if self._resume and block_hash == self._resume[0][-1].block_hash:
            self._take_up()
        if state is not None:
            self._make_room(state)
        self.keep_balances()
        return True

    def work_through(self, block: Block, check_sig: bool) -> tuple:
        """(balances after this block, claims) if it keeps every rule about
        them, and nothing changed. Else Invalid."""
        for again in (True, False):
            try:
                state = self.state(block.header.prev).copy()
                claims = _apply_block(state, block, self.params, check_sig)
                if block.header.state_root != state.root():
                    raise Invalid("state root mismatch")
                return state, claims
            # that says nothing about the block: they are made again, and then it is looked at
            except StateDamaged:
                if not again or self.shelf is None:
                    raise
                self.shelf.damaged = True

    def _path_from_main(self, block_hash: bytes) -> tuple:
        """Where the best chain is left to reach this block, and the blocks
        from there to it, in order."""
        branch, cursor = [], block_hash
        while True:
            header = self.headers[cursor]
            if header.height < len(self.main) and self.main[header.height] == cursor:
                return header.height, branch[::-1]
            branch.append(cursor)
            cursor = header.prev

    def _set_tip(self, block_hash: bytes, height: int, branch: list) -> None:
        self.dropped = self.main[height + 1 :]  # blocks this switch took off the best chain
        del self.main[height + 1 :]
        self.main.extend(branch)
        self.tip = block_hash
        self._to_merge.clear()  # drafts on the old tip are dead

    def _choose(self, candidates, stripped: bool):
        """The better of two ways to fill a block: by fee per byte, which is
        right when many payments compete, and by total fee, which is right
        when one long or large run is worth more than all the small ones
        that would crowd it out. (By rate alone, six small payments once
        kept a miner from 95% of what was on offer.)"""
        candidates = list(candidates)
        return max(
            (self._fill(candidates, stripped, by) for by in ("rate", "total")),
            key=lambda choice: choice[1],
        )

    def _fill(self, candidates, stripped: bool, by: str):
        """Pick candidates that are valid in order and fit. With `stripped`,
        leanSPHINCS transactions are counted without their signatures and
        room is kept for a proof.

        A sender's payments can only be mined in number order, so what
        competes for space is a RUN from the front of a queue: its total fee
        over its total size. Judging a queue by its best fee let one good
        payment carry fifteen poor ones past better-paying strangers.
        """
        p = self.params
        state = self.state().copy()
        size = len(self.headers[self.tip].encode()) + 8 + (HASH_LEN if stripped else 0)
        room = MAX_BLOCK_BYTES - (sig.MAX_PROOF_BYTES if stripped else 0) - size
        lean_sig_len = sig.SUITES[sig.LEAN_SUITE].sig_len
        lean_room = AGG_MAX_SIGS if stripped else p.max_txs
        queues = {}
        for tx in candidates:
            lean = tx.suite == sig.LEAN_SUITE
            queues.setdefault(tx.sender, []).append(
                (tx, len(tx.encode()) - (lean_sig_len if stripped and lean else 0), lean)
            )
        for queue in queues.values():
            queue.sort(key=lambda item: item[0].nonce)

        chosen, fees, lean_count, later = [], 0, 0, []

        def best_run(queue):
            """(worth, length) of the best-paying run that still fits, or None."""
            best, fee, used, lean = None, 0, 0, 0
            for length, (tx, tx_size, is_lean) in enumerate(queue, 1):
                fee, used, lean = fee + tx.fee, used + tx_size, lean + is_lean
                if used > room or len(chosen) + length > p.max_txs or lean_count + lean > lean_room:
                    break
                worth = fee / used if by == "rate" else fee
                if best is None or worth > best[0]:
                    best = (worth, length)
            return best

        heap = []
        for order, (sender, queue) in enumerate(queues.items()):
            run = best_run(queue)
            if run:
                heap.append((-run[0], order, sender))
        heapq.heapify(heap)
        while heap:
            rate, order, sender = heapq.heappop(heap)
            queue = queues[sender]
            run = best_run(queue)  # the room left may have shrunk since it was judged
            if not run:
                continue
            if -run[0] > rate and heap and -run[0] > heap[0][0]:
                heapq.heappush(heap, (-run[0], order, sender))
                continue
            for tx, tx_size, is_lean in queue[: run[1]]:
                try:
                    # signature included
                    apply_tx(state, tx, p, height=self.height + 1, later=later)
                except Invalid:
                    queue.clear()  # nothing after it can be valid either
                    break
                chosen.append(tx)
                fees += tx.fee
                room -= tx_size
                lean_count += is_lean
            else:
                del queue[: run[1]]
            run = best_run(queue) if queue else None
            if run:
                heapq.heappush(heap, (-run[0], order, sender))
        settle_trades(state, later, p)
        return chosen, fees, state, lean_count

    def build_block(
        self, miner: bytes, candidates=(), aggregate_min: int = None, defer_proof: bool = False
    ) -> Block:
        """An unmined block on the tip, holding every candidate that is valid in order.

        On a network with aggregation, if at least `aggregate_min` leanSPHINCS
        transactions are chosen, their signatures are replaced by one proof.
        Every signature is verified individually first, so the proof is only
        ever built from signatures this node has checked.

        Proving is slow. With `defer_proof` the block comes back with its
        signatures still attached and `needs_proof(block)` true; pass it to
        `aggregate_block`, which touches no chain data and so needs no lock.
        """
        p, parent_header = self.params, self.headers[self.tip]
        height = parent_header.height + 1
        candidates = list(candidates)
        merge = False
        chosen, fees, state, lean_count = self._choose(candidates, stripped=False)
        if p.aggregation and aggregate_min is not None:
            wide = self._choose(candidates, stripped=True)
            if wide[3] >= max(1, aggregate_min):
                chosen, fees, state, lean_count = wide
                merge = True
        _credit_miner(state, miner, p.reward_at(height) + fees)
        timestamp = max(int(self._clock()), parent_header.timestamp + 1)
        block = Block(None, tuple(chosen), b"", p.aggregation)
        block = replace(
            block,
            header=Header(
                p.chain_id,
                height,
                self.tip,
                tx_root(chosen),
                witness_commitment(block),
                state.root(),
                timestamp,
                self.next_target(self.tip),
                miner,
                0,
                p.edition_at(height),
            ),
        )
        if merge and defer_proof:
            self._to_merge.add(block.hash)
        elif merge:
            block = aggregate_block(block)
        return block

    def needs_proof(self, block: Block) -> bool:
        """True if `build_block` chose this block for aggregation and left it to the caller."""
        return block.hash in self._to_merge
