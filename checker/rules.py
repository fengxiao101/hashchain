"""The rules of a hashchain network, written from spec.md alone.

Plain and direct on purpose, not fast. Every place where the text leaves a
choice is marked with `# TEXT:`.

What it costs: every block keeps a whole (shallow) copy of the state as a dict,
every transaction makes one more for a moment, and every block hashes the whole
tree of entries again. Time and memory for a block thus grow with the number of
entries in the state, not only with what the block changes. (Paths and leaves
are cached.)
"""

import hashlib
from collections import namedtuple
from fractions import Fraction
from functools import lru_cache
from math import isqrt

U64_MAX = 2**64 - 1
MAX_BLOCK_BYTES = 1_000_000
ZERO32 = bytes(32)


class Bad(Exception):
    """A block or transaction that is not valid, with a short reason."""


# ---------------------------------------------------------------- 1. Notation


def u8(n):
    return _whole(n, 1)


def u32(n):
    return _whole(n, 4)


def u64(n):
    return _whole(n, 8)


def _whole(n, size):
    if n < 0:
        raise RuntimeError("a negative number was about to be written")  # a fault of ours
    if n >= 256**size:
        raise Bad("a number passes %d bits" % (8 * size))
    return n.to_bytes(size, "big")


def number(data):
    return int.from_bytes(data, "big")


def H(label, data):
    return hashlib.sha256(b"hashchain/v1/" + label.encode("ascii") + b"\x00" + data).digest()


class Reader:
    """Reads bytes from the front; too short is Bad, and so is a rest at the end."""

    def __init__(self, data):
        self.data = data
        self.at = 0

    def take(self, size):
        if len(self.data) - self.at < size:
            raise Bad("too short")
        piece = self.data[self.at : self.at + size]
        self.at += size
        return piece

    def u8(self):
        return number(self.take(1))

    def u32(self):
        return number(self.take(4))

    def u64(self):
        return number(self.take(8))

    def end(self):
        if self.at != len(self.data):
            raise Bad("bytes left over")


def merkle_root(items):
    if len(items) == 0:
        return H("merkle-empty", b"")
    if len(items) == 1:
        return H("merkle-leaf", items[0])
    k = 1
    while 2 * k < len(items):
        k *= 2
    return H("merkle-node", merkle_root(items[:k]) + merkle_root(items[k:]))


# --------------------------------------------------------------- 2. A network


class Network:
    RANGES = {
        "difficulty_bits": (4, 240),
        "block_seconds": (2, 86_400),
        "retarget_window": (2, 1000),
        "reward": (0, 2**53),
        "halving_interval": (1, 2**32),
        "max_txs": (0, 10_000),
        "min_new_account": (0, 2**53),
        "entry_cost": (0, 2**53),
        "genesis_time": (0, 2**40),
        "memory_mb": (0, 64),
        "max_new": (0, 32),
        "rules": (3, 4),
    }

    def __init__(
        self,
        name,
        difficulty_bits,
        block_seconds,
        retarget_window,
        reward,
        halving_interval,
        max_txs,
        min_new_account,
        entry_cost,
        genesis_time,
        memory_mb,
        max_new=0,
        rules=3,
    ):
        given = dict(locals())
        if type(name) is not str:
            raise ValueError("name must be text")
        try:
            encoded_name = name.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("name is not UTF-8 text") from None
        self.name = name
        for field, (low, high) in self.RANGES.items():
            value = given[field]
            if type(value) is not int or not low <= value <= high:
                raise ValueError("%s must be a whole number from %d to %d" % (field, low, high))
            setattr(self, field, value)
        if memory_mb not in (0, 1, 2, 4, 8, 16, 32, 64):
            raise ValueError("memory_mb must be 0 or a power of two up to 64")
        if not 2 * reward * halving_interval < 2**64:
            raise ValueError("2 * reward * halving_interval must be below 2^64")

        data = (
            u32(5)
            + encoded_name
            + b"\x00"
            + u32(difficulty_bits)
            + u32(block_seconds)
            + u32(retarget_window)
            + u64(reward)
            + u64(halving_interval)
            + u32(max_txs)
        )
        if min_new_account != 0:
            data += b"\x02" + b"min-new-account" + u64(min_new_account)
        if entry_cost != 0:
            data += b"\x03" + b"entry-cost" + u64(entry_cost)
        if genesis_time != 0:
            data += b"\x04" + b"genesis-time" + u64(genesis_time)
        if memory_mb != 0:
            data += b"\x05" + b"memory-mb" + u64(memory_mb)
        if max_new != 0:
            data += b"\x06" + b"max-new" + u64(max_new)
        if rules != 3:
            data += b"\x07" + b"rules" + u64(rules)
        self.chain_id = H("chain", data)

        self.initial_target = 2 ** (256 - difficulty_bits) - 1
        self.easiest_target = min(2**252 - 1, 2 ** (264 - difficulty_bits) - 1)


# ------------------------------------------------------ 3. Keys and addresses

KEY_BYTES = {1: 32, 2: 48, 3: 64}
SIGNATURE_BYTES = {1: 7_856, 2: 16_224, 3: 29_792}
POLICY = 5


def address(suite, key):
    return H("address", u8(suite) + key)


def read_policy(r):
    """-> (the policy's bytes, m, its members [(suite, public key)])"""
    start = r.at
    m, n = r.u8(), r.u8()
    if not 1 <= m <= n <= 8:
        raise Bad("policy: not 1 <= m <= n <= 8")
    members = []
    entries = []
    for _ in range(n):
        suite = r.u8()
        if suite not in KEY_BYTES:
            raise Bad("policy: unknown suite")
        key = r.take(KEY_BYTES[suite])
        members.append((suite, key))
        entries.append(u8(suite) + key)
    for a, b in zip(entries, entries[1:]):
        if not a < b:
            raise Bad("policy: entries do not rise")
    return r.data[start : r.at], m, members


# ----------------------------------------------------------- 4. A transaction

(NONE, ISSUE, TRANSFER, LOCK, CLAIM, REFUND, ORDER, DEPOSIT, WITHDRAW, VAULT, ASK, PAY, RESCUE) = (
    range(13)
)
MAX_OUTPUTS = 32
MAX_NAME = 16
COIN = ZERO32

# `action` is a dict of the action's fields; `signatures` is [(suite, key, signature)].
Tx = namedtuple(
    "Tx", "body chain_id suite key nonce fee expires outputs kind action signatures signature_data"
)


def read_transaction(r):
    start = r.at
    if r.u8() != 2:
        raise Bad("transaction: first byte is not 2")
    chain_id = r.take(32)
    suite = r.u8()
    if suite in KEY_BYTES:
        key = r.take(KEY_BYTES[suite])
    elif suite == POLICY:
        key, m, members = read_policy(r)
    else:
        raise Bad("transaction: unknown suite")
    nonce, fee, expires = r.u64(), r.u64(), r.u64()
    count = r.u8()
    if count > MAX_OUTPUTS:
        raise Bad("transaction: too many outputs")
    outputs = [(r.take(32), r.u64()) for _ in range(count)]
    kind, action = read_action(r)
    body = r.data[start : r.at]

    signature_start = r.at
    if suite == POLICY:
        signatures = []
        last = -1
        for _ in range(m):
            position = r.u8()
            if not last < position < len(members):
                raise Bad("signature data: bad position")
            last = position
            member_suite, member_key = members[position]
            signatures.append((member_suite, member_key, r.take(SIGNATURE_BYTES[member_suite])))
    else:
        signatures = [(suite, key, r.take(SIGNATURE_BYTES[suite]))]
    return Tx(
        body,
        chain_id,
        suite,
        key,
        nonce,
        fee,
        expires,
        outputs,
        kind,
        action,
        signatures,
        r.data[signature_start : r.at],
    )


def read_action(r):
    kind = r.u8()
    if kind == NONE:
        return kind, {}
    if kind == ISSUE:
        length = r.u8()
        if length > MAX_NAME:
            raise Bad("issue: name too long")
        # Any bytes, also none, make a name.
        return kind, {"name": r.take(length), "supply": r.u64()}
    if kind == TRANSFER:
        return kind, {"token": r.take(32)}
    if kind == LOCK:
        return kind, {
            "asset": r.take(32),
            "amount": r.u64(),
            "recipient": r.take(32),
            "hashlock": r.take(32),
            "deadline": r.u64(),
        }
    if kind == CLAIM:
        escrow = r.take(32)
        if r.u8() != 0x20:
            raise Bad("claim: the secret is not 32 bytes")
        return kind, {"escrow": escrow, "secret": r.take(32)}
    if kind == REFUND:
        return kind, {"escrow": r.take(32)}
    if kind == ORDER:
        token, side = r.take(32), r.u8()
        if side not in (0, 1):
            raise Bad("order: side is not 0 or 1")
        return kind, {"token": token, "side": side, "amount": r.u64(), "least": r.u64()}
    if kind == DEPOSIT:
        return kind, {"token": r.take(32), "coin": r.u64(), "tokens": r.u64(), "least": r.u64()}
    if kind == WITHDRAW:
        return kind, {
            "token": r.take(32),
            "shares": r.u64(),
            "least_coin": r.u64(),
            "least_tokens": r.u64(),
        }
    # These four are read in a network with rules 3 as well, and refused by section 8.
    if kind == VAULT:
        return kind, {
            "asset": r.take(32),
            "amount": r.u64(),
            "rescuer": r.take(32),
            "delay": r.u64(),
        }
    if kind == ASK:
        return kind, {"vault": r.take(32), "amount": r.u64(), "to": r.take(32)}
    if kind in (PAY, RESCUE):
        return kind, {"vault": r.take(32)}
    raise Bad("transaction: unknown action")


def txid(tx):
    return H("tx", tx.body)


def signed_message(tx):
    return b"hashchain/v1/txsig" + b"\x00" + tx.body


# ----------------------------------------------------------------- 5. A block

Block = namedtuple(
    "Block",
    "header chain_id height previous tx_root wit_root state_root timestamp target miner nonce txs",
)


def read_block(raw, max_txs, rules=3):
    r = Reader(raw)
    if r.u8() != rules:
        raise Bad("block: first byte is not %d" % rules)
    chain_id = r.take(32)
    height = r.u64()
    previous, tx_root, wit_root, state_root = r.take(32), r.take(32), r.take(32), r.take(32)
    timestamp = r.u64()
    target = number(r.take(32))
    miner = r.take(32)
    nonce = r.u64()
    header = raw[: r.at]
    count = r.u32()
    if count > max_txs:
        raise Bad("block: too many transactions")
    txs = [read_transaction(r) for _ in range(count)]
    r.end()
    return Block(
        header,
        chain_id,
        height,
        previous,
        tx_root,
        wit_root,
        state_root,
        timestamp,
        target,
        miner,
        nonce,
        txs,
    )


def block_hash(header):
    return H("block", header)


def tx_root(txs):
    return merkle_root([txid(tx) for tx in txs])


def wit_root(txs):
    return merkle_root([H("witness", tx.signature_data) for tx in txs])


def make_header(
    chain_id,
    height,
    previous,
    txs_root,
    witness_root,
    the_state_root,
    timestamp,
    target,
    miner,
    nonce,
    rules=3,
):
    return (
        u8(rules)
        + chain_id
        + u64(height)
        + previous
        + txs_root
        + witness_root
        + the_state_root
        + u64(timestamp)
        + target.to_bytes(32, "big")
        + miner
        + u64(nonce)
    )


# ------------------------------------------------------ 6. Work and difficulty


def scrypt(password, salt, n, r, p, size):
    """RFC 7914."""
    if hasattr(hashlib, "scrypt"):
        return hashlib.scrypt(
            password, salt=salt, n=n, r=r, p=p, dklen=size, maxmem=128 * r * (n + p + 8) + 2**20
        )
    return plain_scrypt(password, salt, n, r, p, size)


def plain_scrypt(password, salt, n, r, p, size):
    """The same from RFC 7914's text, for a Python built without it. Very slow."""
    mask = 0xFFFFFFFF

    def salsa20_8(x):
        z = list(x)

        def quarter(a, b, c, d):
            for to, one, two, turn in ((b, a, d, 7), (c, b, a, 9), (d, c, b, 13), (a, d, c, 18)):
                s = (z[one] + z[two]) & mask
                z[to] ^= ((s << turn) | (s >> (32 - turn))) & mask

        for _ in range(4):
            quarter(0, 4, 8, 12), quarter(5, 9, 13, 1)
            quarter(10, 14, 2, 6), quarter(15, 3, 7, 11)
            quarter(0, 1, 2, 3), quarter(5, 6, 7, 4)
            quarter(10, 11, 8, 9), quarter(15, 12, 13, 14)
        return [(a + b) & mask for a, b in zip(z, x)]

    def block_mix(blocks):
        x = blocks[-1]
        out = []
        for b in blocks:
            x = salsa20_8([i ^ j for i, j in zip(x, b)])
            out.append(x)
        return out[0::2] + out[1::2]

    def ro_mix(data):
        words = [int.from_bytes(data[i : i + 4], "little") for i in range(0, len(data), 4)]
        x = [words[i : i + 16] for i in range(0, len(words), 16)]
        kept = []
        for _ in range(n):
            kept.append(x)
            x = block_mix(x)
        for _ in range(n):
            j = (x[-1][0] | (x[-1][1] << 32)) % n
            x = block_mix([[a ^ b for a, b in zip(s, t)] for s, t in zip(x, kept[j])])
        return b"".join(w.to_bytes(4, "little") for s in x for w in s)

    part = 128 * r
    data = hashlib.pbkdf2_hmac("sha256", password, salt, 1, p * part)
    data = b"".join(ro_mix(data[i : i + part]) for i in range(0, len(data), part))
    return hashlib.pbkdf2_hmac("sha256", password, data, 1, size)


def work_number(net, header):
    if net.memory_mb == 0:
        return number(block_hash(header))
    mixed = scrypt(header, b"hashchain work", 1024 * net.memory_mb, 8, 1, 32)
    return number(H("work", block_hash(header) + mixed))


def next_target(net, chain):
    """The target of the block after `chain`, a list of (timestamp, target) by height."""
    parent = len(chain) - 1  # the parent's height
    W = net.retarget_window
    if parent <= W:
        return net.initial_target
    total = sum(target for _, target in chain[parent - W + 1 : parent + 1])
    actual = chain[parent][0] - chain[parent - W][0]
    expected = W * net.block_seconds
    damped = expected + (actual - expected) // 4  # // rounds toward minus infinity
    damped = max(expected // 2, min(2 * expected, damped))
    return max(1, min(net.easiest_target, (total // W) * damped // expected))


def block_work(target):
    return 2**256 // (target + 1)


# --------------------------------------------------------------- 7. The state
#
# A state is a dict of whole key (bytes) to value (bytes).


def account_key(addr):
    return b"\x00" + addr


def token_key(token):
    return b"\x01" + token


def balance_key(token, holder):
    return b"\x02" + token + holder


def escrow_key(escrow):
    return b"\x03" + escrow


def pool_key(token):
    return b"\x04" + token


def shares_key(token, holder):
    return b"\x05" + token + holder


def get_account(state, addr):
    """-> (balance, nonce), or None if there is no account."""
    value = state.get(account_key(addr))
    return None if value is None else (number(value[:8]), number(value[8:]))


def put_account(state, addr, balance, nonce):
    state[account_key(addr)] = u64(balance) + u64(nonce)


def add_coin(state, addr, amount):
    """Opens the account if there is none."""
    balance, nonce = get_account(state, addr) or (0, 0)
    put_account(state, addr, balance + amount, nonce)


def take_coin(state, addr, amount, why):
    balance, nonce = get_account(state, addr)
    if balance < amount:
        raise Bad(why)
    put_account(state, addr, balance - amount, nonce)


def get_amount(state, key):
    """Of a token balance or pool shares."""
    return number(state.get(key, b""))


def put_amount(state, key, amount):
    if amount == 0:
        state.pop(key, None)
    else:
        state[key] = u64(amount)


def add_amount(state, key, amount):
    put_amount(state, key, get_amount(state, key) + amount)


def take_amount(state, key, amount, why):
    have = get_amount(state, key)
    if have < amount:
        raise Bad(why)
    put_amount(state, key, have - amount)


Escrow = namedtuple("Escrow", "asset amount locker recipient hashlock deadline")


def get_escrow(state, escrow):
    value = state.get(escrow_key(escrow))
    if value is None:
        return None
    r = Reader(value)
    return Escrow(r.take(32), r.u64(), r.take(32), r.take(32), r.take(32), r.u64())


def vault_key(vault):
    return b"\x06" + vault


Vault = namedtuple("Vault", "asset amount owner rescuer delay asked to ready")


def get_vault(state, vault):
    value = state.get(vault_key(vault))
    if value is None:
        return None
    r = Reader(value)
    return Vault(r.take(32), r.u64(), r.take(32), r.take(32), r.u64(), r.u64(), r.take(32), r.u64())


def put_vault(state, vault, v):
    state[vault_key(vault)] = (
        v.asset
        + u64(v.amount)
        + v.owner
        + v.rescuer
        + u64(v.delay)
        + u64(v.asked)
        + v.to
        + u64(v.ready)
    )


def get_pool(state, token):
    """-> (coin, tokens, shares), or None."""
    value = state.get(pool_key(token))
    return None if value is None else tuple(number(value[i : i + 8]) for i in (0, 8, 16))


def put_pool(state, token, coin, tokens, shares):
    state[pool_key(token)] = u64(coin) + u64(tokens) + u64(shares)


@lru_cache(maxsize=2**17)
def state_path(key):
    return number(H("state-path", key))


@lru_cache(maxsize=2**17)
def state_leaf(key, value):
    return H("state-leaf", key + value)


def tree_hash(entries, depth):
    """`entries` is a list of (path, leaf hash)."""
    if len(entries) == 0:
        return ZERO32
    if len(entries) == 1:
        return entries[0][1]
    shift = 255 - depth  # bit 0 is the highest
    left = [e for e in entries if (e[0] >> shift) & 1 == 0]
    right = [e for e in entries if (e[0] >> shift) & 1 == 1]
    return H("state-node", tree_hash(left, depth + 1) + tree_hash(right, depth + 1))


def state_root(state):
    entries = [(state_path(k), state_leaf(k, v)) for k, v in state.items()]
    return H("state", u64(len(entries)) + tree_hash(entries, 0))


# ----------------------------------------------- 8. A transaction in a block

# An order, deposit or withdrawal that waits for section 9. `new` is the set of
# the keys of its new entries, for each of which entry_cost was set aside.
Trade = namedtuple("Trade", "kind sender token action new")


def apply_transaction(net, verify, state, tx, height, trades):
    """Changes `state` and `trades` (to be thrown away if this raises)."""
    there = dict(state)  # as the transactions before have left it
    kind, action = tx.kind, tx.action
    if kind in (VAULT, ASK, PAY, RESCUE) and net.rules != 4:
        raise Bad("transaction: no vaults with these rules")
    sender = address(tx.suite, tx.key)
    take_from_sender(net, there, state, tx, sender, height)
    if kind in BY_KIND:
        BY_KIND[kind](net, there, state, tx, sender, height)
    else:
        apply_trade(net, there, state, sender, kind, action, trades)

    # The cost of entries: of every kind, accounts too.
    made = [key for key in state if key not in there]
    take_coin(state, sender, len(made) * net.entry_cost, "not enough coin for new entries")

    check_how_many(net, there, tx, sender)

    # "The signature data is good": last, because it is by far the slowest.
    message = signed_message(tx)
    for suite, key, signature in tx.signatures:
        if not verify(suite, key, message, signature):
            raise Bad("transaction: bad signature")


def take_from_sender(net, there, state, tx, sender, height):
    """What is asked of every kind, and the coin that leaves the sender."""
    kind, action = tx.kind, tx.action
    if tx.chain_id != net.chain_id:
        raise Bad("transaction: other chain")
    if kind in (NONE, TRANSFER):
        if len(tx.outputs) == 0:
            raise Bad("transaction: no outputs")
    elif len(tx.outputs) != 0:
        raise Bad("transaction: outputs with this action")
    if any(amount < 1 for _, amount in tx.outputs):
        raise Bad("transaction: output of nothing")
    if tx.expires != 0 and tx.expires < height:
        raise Bad("transaction: expired")
    account = get_account(there, sender)
    balance, nonce = account or (0, 0)
    if tx.nonce != nonce:
        raise Bad("transaction: wrong nonce")

    income = 0
    if kind in (CLAIM, REFUND):
        escrow, goes_to = find_escrow(there, tx)
        if escrow.asset == COIN and goes_to == sender:
            income = escrow.amount
    elif kind in (ASK, PAY, RESCUE):
        vault, goes_to, leaves = find_vault(there, tx, sender)
        if kind != ASK and vault.asset == COIN and goes_to == sender:
            income = leaves
    if account is None and income == 0:
        raise Bad("transaction: sender has no account")

    spent = tx.fee
    if kind == NONE:
        spent += sum(amount for _, amount in tx.outputs)
    if kind in (LOCK, VAULT) and action["asset"] == COIN:
        spent += action["amount"]
    if spent > balance + income:
        raise Bad("transaction: not enough coin")
    if account is None and income - spent < net.min_new_account + net.entry_cost:
        raise Bad("transaction: too little for a new account")
    put_account(state, sender, balance + income - spent, nonce + 1)


def find_escrow(there, tx):
    """The escrow that is claimed or refunded, and to whom it goes."""
    escrow = get_escrow(there, tx.action["escrow"])
    if escrow is None:
        raise Bad("escrow is not there")
    return escrow, escrow.recipient if tx.kind == CLAIM else escrow.locker


def find_vault(there, tx, sender):
    """The vault that is meant, to whom it pays, and how much leaves it."""
    vault = get_vault(there, tx.action["vault"])
    if vault is None:
        raise Bad("vault is not there")
    if sender != (vault.rescuer if tx.kind == RESCUE else vault.owner):
        raise Bad("vault: not for this sender")
    if tx.kind == PAY:
        return vault, vault.to, vault.asked
    if tx.kind == RESCUE:
        return vault, sender, vault.amount
    return vault, None, 0


def apply_payment(net, there, state, tx, sender, height):
    """Coin for others."""
    earlier = set()
    for to, amount in tx.outputs:
        if get_account(there, to) is None and to not in earlier and amount < net.min_new_account:
            raise Bad("payment: too little for a new account")
        earlier.add(to)
        add_coin(state, to, amount)


def apply_issue(net, there, state, tx, sender, height):
    """A new token."""
    action = tx.action
    if action["supply"] < 1:
        raise Bad("issue: no supply")
    token = H("token", txid(tx))
    state[token_key(token)] = (
        sender + u64(action["supply"]) + u8(len(action["name"])) + action["name"]
    )
    put_amount(state, balance_key(token, sender), action["supply"])


def apply_transfer(net, there, state, tx, sender, height):
    """Tokens for others."""
    token = tx.action["token"]
    need_token(there, token)
    total = sum(amount for _, amount in tx.outputs)
    take_amount(state, balance_key(token, sender), total, "transfer: not enough tokens")
    for to, amount in tx.outputs:
        add_amount(state, balance_key(token, to), amount)


def apply_lock(net, there, state, tx, sender, height):
    """A new escrow."""
    action = tx.action
    if action["amount"] < 1:
        raise Bad("lock: of nothing")
    if not action["deadline"] > height:
        raise Bad("lock: deadline is not ahead")
    if action["asset"] == COIN:
        if (
            get_account(there, action["recipient"]) is None
            and action["amount"] < net.min_new_account + net.entry_cost
        ):
            raise Bad("lock: too little for a new account")
    else:
        need_token(there, action["asset"])
        take_amount(
            state, balance_key(action["asset"], sender), action["amount"], "lock: not enough tokens"
        )
    state[escrow_key(H("escrow", txid(tx)))] = (
        action["asset"]
        + u64(action["amount"])
        + sender
        + action["recipient"]
        + action["hashlock"]
        + u64(action["deadline"])
    )


def apply_claim_or_refund(net, there, state, tx, sender, height):
    """An escrow goes to its recipient, or back."""
    kind, action = tx.kind, tx.action
    escrow, goes_to = find_escrow(there, tx)
    if kind == CLAIM:
        if hashlib.sha256(action["secret"]).digest() != escrow.hashlock:
            raise Bad("claim: wrong secret")
        if height > escrow.deadline:
            raise Bad("claim: too late")
    elif not height > escrow.deadline:
        raise Bad("refund: too early")
    del state[escrow_key(action["escrow"])]
    hand_over(state, escrow.asset, sender, goes_to, escrow.amount)


def apply_vault(net, there, state, tx, sender, height):
    """A new vault."""
    action = tx.action
    if action["amount"] < 1:
        raise Bad("vault: of nothing")
    if not 1 <= action["delay"] <= 2**32:
        raise Bad("vault: delay is not from 1 to 2^32")
    if action["rescuer"] == sender:
        raise Bad("vault: the rescuer is the sender")
    if action["asset"] == COIN:
        # Also if the rescuer has an account.
        if action["amount"] < net.min_new_account + net.entry_cost:
            raise Bad("vault: too little coin")
    else:
        need_token(there, action["asset"])
        if get_account(there, action["rescuer"]) is None:
            raise Bad("vault: the rescuer of a token has no account")
        take_amount(
            state,
            balance_key(action["asset"], sender),
            action["amount"],
            "vault: not enough tokens",
        )
    put_vault(
        state,
        H("vault", txid(tx)),
        Vault(
            action["asset"],
            action["amount"],
            sender,
            action["rescuer"],
            action["delay"],
            0,
            ZERO32,
            0,
        ),
    )


def apply_ask(net, there, state, tx, sender, height):
    """What a vault is to pay, and to whom."""
    action = tx.action
    vault = find_vault(there, tx, sender)[0]
    amount, to = action["amount"], action["to"]
    if amount > vault.amount:
        raise Bad("ask: more than the vault holds")
    if (amount == 0) != (to == ZERO32):
        raise Bad("ask: an amount for nobody, or nothing for somebody")
    if vault.asset == COIN and amount != 0:
        if get_account(there, to) is None and amount < net.min_new_account:
            raise Bad("ask: too little for a new account")
        # So that a rescuer without an account can always open one with what is left.
        if 0 < vault.amount - amount < net.min_new_account + net.entry_cost:
            raise Bad("ask: leaves too little coin")
    # TEXT: a `ready` over 2^64 - 1 cannot be written, so it is Bad, though not an "amount".
    put_vault(
        state,
        action["vault"],
        vault._replace(asked=amount, to=to, ready=height + vault.delay if amount != 0 else 0),
    )


def apply_pay_or_rescue(net, there, state, tx, sender, height):
    """A vault pays what was asked, or all of it to the rescuer."""
    kind, action = tx.kind, tx.action
    vault, goes_to, leaves = find_vault(there, tx, sender)
    if kind == PAY:
        if vault.asked == 0:
            raise Bad("pay: nothing is asked")
        if height < vault.ready:
            raise Bad("pay: too early")
    hand_over(state, vault.asset, sender, goes_to, leaves)
    if vault.amount == leaves:
        del state[vault_key(action["vault"])]
    else:
        put_vault(
            state,
            action["vault"],
            vault._replace(amount=vault.amount - leaves, asked=0, to=ZERO32, ready=0),
        )


BY_KIND = {
    NONE: apply_payment,
    ISSUE: apply_issue,
    TRANSFER: apply_transfer,
    LOCK: apply_lock,
    CLAIM: apply_claim_or_refund,
    REFUND: apply_claim_or_refund,
    VAULT: apply_vault,
    ASK: apply_ask,
    PAY: apply_pay_or_rescue,
    RESCUE: apply_pay_or_rescue,
}


def check_how_many(net, there, tx, sender):
    """How many accounts, how many others."""
    if net.max_new != 0:
        if (
            tx.kind == NONE
            and len({to for to, _ in tx.outputs if get_account(there, to) is None}) > net.max_new
        ):
            raise Bad("payment: too many new accounts")
        if tx.kind == TRANSFER and len({to for to, _ in tx.outputs if to != sender}) > net.max_new:
            raise Bad("transfer: to too many others")


def hand_over(state, asset, sender, to, amount):
    """What leaves an escrow or a vault. Coin for the sender was its income already."""
    if asset != COIN:
        add_amount(state, balance_key(asset, to), amount)
    elif to != sender:
        add_coin(state, to, amount)


def need_token(there, token):
    if token_key(token) not in there:
        raise Bad("token is not there")


def apply_trade(net, there, state, sender, kind, action, trades):
    token = action["token"]
    need_token(there, token)
    if kind == ORDER and (action["amount"] < 1 or action["least"] < 1):
        raise Bad("order: amount or least is 0")
    if kind == DEPOSIT and (action["coin"] < 1 or action["tokens"] < 1):
        raise Bad("deposit: coin or tokens is 0")
    if kind == WITHDRAW and action["shares"] < 1:
        raise Bad("withdraw: no shares")
    tokens_at, shares_at = balance_key(token, sender), shares_key(token, sender)

    # If the token has no pool there (one opened earlier in this block is there).
    if pool_key(token) not in there:
        if kind != DEPOSIT:
            raise Bad("token has no pool")
        s = isqrt(action["coin"] * action["tokens"])
        if not (s > 1000 and s - 1000 >= max(1, action["least"])):
            raise Bad("deposit: too few shares")
        take_coin(state, sender, action["coin"], "deposit: not enough coin")
        take_amount(state, tokens_at, action["tokens"], "deposit: not enough tokens")
        put_pool(state, token, action["coin"], action["tokens"], s)
        add_amount(state, shares_at, s - 1000)
        return

    # Otherwise.
    if kind == ORDER:
        if action["side"] == 1:
            take_coin(state, sender, action["amount"], "order: not enough coin")
        else:
            take_amount(state, tokens_at, action["amount"], "order: not enough tokens")
        may_make = [tokens_at]
    elif kind == DEPOSIT:
        take_coin(state, sender, action["coin"], "deposit: not enough coin")
        take_amount(state, tokens_at, action["tokens"], "deposit: not enough tokens")
        may_make = [tokens_at, shares_at]
    else:
        take_amount(state, shares_at, action["shares"], "withdraw: not enough shares")
        may_make = [tokens_at, shares_at]
    new = frozenset(key for key in may_make if key not in there)
    take_coin(state, sender, len(new) * net.entry_cost, "not enough coin to set aside for entries")
    trades.append(Trade(kind, sender, token, action, new))


# ---------------------------------------------------- 9. Settling the trades


def settle_orders(C, T, orders):
    """`orders`: a list of (sender, side, amount, least).

    -> (C, T, outcome), where outcome is {index in `orders`: (given, got)} of those
    that trade. Side 1 (a buyer) gives coin and gets tokens, side 0 the reverse.
    """
    # Sort them. Two alike in all four come to the same whichever is first.
    placed = sorted(range(len(orders)), key=lambda i: orders[i])
    b, limit = {}, {}
    for i in placed:
        _, side, amount, least = orders[i]
        b[i] = amount * 997 // 1000
        if b[i] > 0:
            limit[i] = Fraction(b[i], least) if side == 1 else Fraction(least, b[i])
    inside = [i for i in placed if b[i] > 0]  # always by place

    while True:
        # 1.
        if not inside:
            return C, T, {}
        buyers = [i for i in inside if orders[i][1] == 1]
        sellers = [i for i in inside if orders[i][1] == 0]

        # 2.
        def f(x):
            return Fraction(
                C + sum(b[i] for i in buyers if limit[i] >= x),
                T + sum(b[i] for i in sellers if limit[i] <= x),
            )

        over = under = None
        for x in sorted({limit[i] for i in inside}):
            if x >= f(x):
                over = x
                break
            under = x

        # 3.
        edge = []
        whole = [i for i in buyers if over is not None and limit[i] >= over] + [
            i for i in sellers if under is not None and limit[i] <= under
        ]
        if over is not None and f(over) == over:
            price = over
            whole = [i for i in buyers if limit[i] >= over] + [
                i for i in sellers if limit[i] <= over
            ]
        # 4.
        else:
            p = Fraction(
                C + sum(b[i] for i in whole if i in buyers),
                T + sum(b[i] for i in whole if i in sellers),
            )
            if under is not None and p < under:
                price = under
                edge = [i for i in buyers if limit[i] == under]
            elif over is not None and p > over:
                price = over
                edge = [i for i in sellers if limit[i] == over]
            else:
                price = p

        # 5.
        in_part = None
        too_late = []
        outcome = {}
        if edge:
            C1 = C + sum(b[i] for i in whole if i in buyers)
            T1 = T + sum(b[i] for i in whole if i in sellers)
            if edge[0] in buyers:
                room = T1 * price.numerator // price.denominator - C1
            else:
                room = C1 * price.denominator // price.numerator - T1
            for i in sorted(edge, key=lambda i: b[i]):  # stable: then by place
                _, _, amount, least = orders[i]
                if in_part is None and b[i] <= room:
                    whole.append(i)
                    room -= b[i]
                    continue
                if in_part is None and room != 0:
                    got = room * least // b[i]
                    used = got * amount // least
                    if got >= 1 and used * least >= got * b[i]:
                        in_part = i
                        outcome[i] = (used, got)
                        continue
                too_late.append(i)

        # 6.
        for i in whole:
            if i in buyers:
                got = b[i] * price.denominator // price.numerator
            else:
                got = b[i] * price.numerator // price.denominator
            outcome[i] = (orders[i][2], got)

        # 7.
        C2, T2 = C, T
        for i, (given, got) in outcome.items():
            if i in buyers:
                C2, T2 = C2 + given, T2 - got
            else:
                C2, T2 = C2 - got, T2 + given
        if too_late:
            inside = [i for i in inside if i not in too_late]
        elif C2 >= 1 and T2 >= 1 and C2 * T2 >= C * T:
            return C2, T2, outcome
        elif in_part is not None:
            inside = [i for i in inside if i != in_part]
        else:
            # The text says that this cannot be. If it is, it is a fault, and says so loudly.
            raise RuntimeError("the pool lost, with nobody who traded in part")


def settle(net, state, trades):
    results = {}  # index in trades -> (coin, tokens, shares) back
    for token in {t.token for t in trades}:  # tokens do not touch each other
        C, T, S = get_pool(state, token)
        mine = [i for i, t in enumerate(trades) if t.token == token]

        # Orders.
        indexes = [i for i in mine if trades[i].kind == ORDER]
        C, T, outcome = settle_orders(
            C,
            T,
            [
                (
                    trades[i].sender,
                    trades[i].action["side"],
                    trades[i].action["amount"],
                    trades[i].action["least"],
                )
                for i in indexes
            ],
        )
        for at, i in enumerate(indexes):
            given, got = outcome.get(at, (0, 0))
            back = trades[i].action["amount"] - given
            results[i] = (back, got, 0) if trades[i].action["side"] == 1 else (got, back, 0)

        # Withdrawals.
        out_coin = out_tokens = out_shares = 0
        for i in mine:
            if trades[i].kind != WITHDRAW:
                continue
            a = trades[i].action
            coin, tokens = a["shares"] * C // S, a["shares"] * T // S
            if coin < a["least_coin"] or tokens < a["least_tokens"] or (coin == 0 and tokens == 0):
                results[i] = (0, 0, a["shares"])
                continue
            results[i] = (coin, tokens, 0)
            out_coin += coin
            out_tokens += tokens
            out_shares += a["shares"]
        C, T, S = C - out_coin, T - out_tokens, S - out_shares

        # Deposits.
        in_coin = in_tokens = in_shares = 0
        for i in mine:
            if trades[i].kind != DEPOSIT:
                continue
            a = trades[i].action
            m = min(a["coin"] * S // C, a["tokens"] * S // T)
            if m < max(1, a["least"]):
                results[i] = (a["coin"], a["tokens"], 0)
                continue
            coin, tokens = -(-m * C // S), -(-m * T // S)  # rounded up
            results[i] = (a["coin"] - coin, a["tokens"] - tokens, m)
            in_coin += coin
            in_tokens += tokens
            in_shares += m
        # What is written may not pass 2^64 - 1 (u64 raises Bad); sums on the way may.
        put_pool(state, token, C + in_coin, T + in_tokens, S + in_shares)

    # Paying out, in the order of the block, of whatever token. An entry that was there, was
    # emptied and is made again is not in `new`, and costs nothing.
    for i, trade in enumerate(trades):
        coin, tokens, shares = results[i]
        for key, amount in (
            (balance_key(trade.token, trade.sender), tokens),
            (shares_key(trade.token, trade.sender), shares),
        ):
            makes = amount > 0 and key not in state
            add_amount(state, key, amount)
            if key in trade.new and not makes:
                coin += net.entry_cost  # not used: given back
        add_coin(state, trade.sender, coin)


# -------------------------------------------------------------- 10. The miner


def block_reward(net, height):
    halvings = height // net.halving_interval
    return 0 if halvings >= 64 else net.reward // 2**halvings


def execute(net, verify, state, txs, height, miner):
    """Rule 6 of section 5: the state after a block's transactions. Changes nothing given."""
    state = dict(state)
    trades = []
    for tx in txs:
        apply_transaction(net, verify, state, tx, height, trades)
    settle(net, state, trades)
    add_coin(state, miner, block_reward(net, height) + sum(tx.fee for tx in txs))
    return state


# ------------------------------------------------- 5 again: the tree of blocks

Known = namedtuple("Known", "hash parent height timestamp target work state root")


class Checker:
    def __init__(self, network, verify):
        self.network = net = network
        self.verify = verify
        header = make_header(
            net.chain_id,
            0,
            ZERO32,
            merkle_root([]),
            merkle_root([]),
            state_root({}),
            net.genesis_time,
            net.initial_target,
            ZERO32,
            0,
            net.rules,
        )
        self.genesis = header + u32(0)
        self.genesis_hash = block_hash(header)
        self.blocks = {
            self.genesis_hash: Known(
                self.genesis_hash,
                None,
                0,
                net.genesis_time,
                net.initial_target,
                0,
                {},
                state_root({}),
            )
        }
        self._seen = {hashlib.sha256(self.genesis).digest(): self.genesis_hash}
        self.tip = self.genesis_hash

    def add(self, raw_block):
        raw = bytes(raw_block)
        # Only the very same bytes are a known block. Others that begin with its header are
        # no block: they are checked in full, and fail, because the roots are wrong (or, after
        # the first block's header, because the parent is unknown).
        seen = hashlib.sha256(raw).digest()
        if seen in self._seen:
            return self._seen[seen]
        net = self.network

        # 1. and 2.
        if len(raw) > MAX_BLOCK_BYTES:
            raise Bad("block: too long")
        block = read_block(raw, net.max_txs, net.rules)
        if block.chain_id != net.chain_id:
            raise Bad("block: other chain")
        # 3.
        parent = self.blocks.get(block.previous)
        if parent is None:
            raise Bad("unknown parent")
        if block.height != parent.height + 1:
            raise Bad("block: wrong height")
        if not block.timestamp > parent.timestamp:
            raise Bad("block: not later than its parent")
        # 4.
        if block.target != self.target_after(parent.hash):
            raise Bad("block: wrong target")
        if work_number(net, block.header) > block.target:
            raise Bad("block: work is not done")
        # 5.
        if block.tx_root != tx_root(block.txs):
            raise Bad("block: wrong tx_root")
        if block.wit_root != wit_root(block.txs):
            raise Bad("block: wrong wit_root")
        # 6.
        state = execute(net, self.verify, parent.state, block.txs, block.height, block.miner)
        root = state_root(state)
        if block.state_root != root:
            raise Bad("block: wrong state_root")

        the_hash = block_hash(block.header)
        work = parent.work + block_work(block.target)
        self.blocks[the_hash] = Known(
            the_hash, parent.hash, block.height, block.timestamp, block.target, work, state, root
        )
        self._seen[seen] = the_hash
        if work > self.blocks[self.tip].work:  # with the same, the first stays
            self.tip = the_hash
        return the_hash

    def target_after(self, parent_hash):
        """The target that section 6 gives to a child of this block."""
        parent = self.blocks[parent_hash]
        W = self.network.retarget_window
        if parent.height <= W:
            return self.network.initial_target
        chain = [None] * (parent.height + 1)
        at = parent
        for _ in range(W + 1):
            chain[at.height] = (at.timestamp, at.target)
            at = self.blocks[at.parent]
        return next_target(self.network, chain)

    @property
    def height(self):
        return self.blocks[self.tip].height

    def work(self, hash):
        """The work of the whole chain that ends in this block (0 for the first)."""
        return self.blocks[hash].work

    def state(self, hash=None):
        return dict(self.blocks[self.tip if hash is None else hash].state)

    def state_root(self, hash=None):
        return self.blocks[self.tip if hash is None else hash].root
