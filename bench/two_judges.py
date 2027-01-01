"""Two judges for the same blocks: the program, and `checker/`, which was
written from docs/spec.md by somebody who had not seen the program.

Random small worlds, with amounts chosen at the edges of what is allowed: one
less, exactly, one more. Every payment goes to both, and every block. They must agree on whether
it is valid and on the state root that comes of it. The signatures are a
stand-in (a hash); the real ones have tests of their own.

    python3 bench/two_judges.py [SECONDS] [FIRST SEED]
"""

import hashlib
import os
import random
import sys
import time
from collections import Counter
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from checker import rules
from checker.rules import Bad, Checker, Network
from hashchain import chain as c
from hashchain import sig
from hashchain.encoding import H, U64_MAX, DecodeError
from hashchain.exchange import LOCKED
from hashchain.state import Invalid, State

NOW = 2**65  # (how far ahead a block may be dated is each node's own rule)


def fake(suite: int, pubkey: bytes, message: bytes) -> bytes:
    seed = hashlib.sha256(bytes([suite]) + pubkey + message).digest()
    return (seed * (sig.SUITES[suite].sig_len // 32 + 1))[: sig.SUITES[suite].sig_len]


def verify(suite, pubkey, message, signature) -> bool:
    return signature == fake(suite, pubkey, message)


class Person:
    def __init__(self, rng):
        self.suite = rng.choice((1, 1, 1, 2, 3, c.MULTI_SUITE))
        if rng.random() < 0.02:  # one that this network does not have
            self.suite = 4
        if self.suite == c.MULTI_SUITE:
            many = rng.random() < 0.25  # as many as there may be, or one more
            suites = [
                rng.choice((1, 2, 3))
                for _ in range(rng.choice((8, 9)) if many else rng.randint(1, 4))
            ]
            members = [(s, rng.randbytes(sig.SUITES[s].pk_len)) for s in suites]
            self.members = sorted(members, key=lambda one: bytes([one[0]]) + one[1])
            self.need = rng.randint(1, len(members))
            if rng.random() < 0.3 and not many:  # a policy that is none
                self.members = rng.choice(
                    (
                        self.members[::-1],
                        self.members + self.members[-1:],
                        self.members * 9,
                        self.members,
                    )
                )
                self.need = rng.choice((0, self.need, len(self.members), len(self.members) + 1))
            self.pub = bytes([self.need, len(self.members)]) + b"".join(
                bytes([s]) + pk for s, pk in self.members
            )
        else:
            self.pub = rng.randbytes(sig.SUITES[self.suite].pk_len)
        self.addr = c.address(self.suite, self.pub)

    def sign(self, tx, rng):
        message = tx.signing_message()
        if self.suite != c.MULTI_SUITE:
            return replace(tx, sig=fake(self.suite, self.pub, message))
        n = len(self.members)
        who = sorted(rng.sample(range(n), min(n, self.need)))
        if who and rng.random() < 0.1:  # one twice, one too few, one too many, or in another order
            who = rng.choice(
                (who[:-1] + who[:1], [who[0]] * len(who), who[1:], who + [n - 1], who[::-1])
            )
        return replace(tx, sig=b"".join(bytes([i]) + fake(*self.members[i], message) for i in who))


class World:
    def __init__(self, seed: int):
        rng = self.rng = random.Random(seed)
        big = rng.random() < 0.15
        reward = rng.choice((0, 1, 5000, 50_000_000, 2**50 if big else 100_000))
        interval = rng.choice((1, 2, 7, 5000)) if big else rng.choice((3, 20, 210_000))
        # (dear: a scrypt for every try)
        own = dict(
            name=f"judge-{rng.randrange(3)}",
            difficulty_bits=rng.choice((4, 4, 4, 9, 12)),
            block_seconds=rng.choice((2, 10, 600)),
            retarget_window=rng.choice((2, 3, 17)),
            reward=reward,
            halving_interval=interval,
            max_txs=rng.choice((3, 12, 64)),
            min_new_account=rng.choice((0, 0, 1000)),
            entry_cost=rng.choice((0, 0, 7, 10_000)),
            genesis_time=rng.choice((0, 1_000_000)),
            max_new=rng.choice((0, 1, 2, 4, 5, 9, 31, 32)),
            rules=rng.choice((3, 4, 4, 4)),
            memory_mb=rng.choice((1, 2, 4)) if rng.random() < 0.03 else 0,
        )
        if own["memory_mb"]:
            own["difficulty_bits"] = 4
        self.slow = rng.random() < 0.3  # hardly anybody mines: down to the easiest there is
        self.crowd = rng.random() < 0.4  # many who have nothing yet
        # hardly anything but vaults
        self.vaulted = own["rules"] > 3 and random.Random(seed + 0.5).random() < 0.25
        self.params = c.Params(**own)
        self.chain = c.Chain(self.params, clock=lambda: NOW)
        self.other = Checker(Network(**own), verify)
        assert self.other.genesis_hash == self.chain.genesis.hash, "not even the same first block"
        self.people = [Person(rng) for _ in range(rng.randint(2, 6))]
        self.strangers = [rng.randbytes(32) for _ in range(2)] + [bytes(32)]
        self.secrets = [rng.randbytes(32) for _ in range(3)]
        self.last = None  # the last order
        self.made = []  # ids of tokens and escrows, also of some that never were

    # ---- what might be sent -------------------------------------------------

    def near(self, *edges) -> int:
        """A number at, just below or just above one that matters."""
        rng = self.rng
        n = (
            rng.choice(edges)
            if edges and rng.random() < 0.7
            else rng.choice(
                (
                    0,
                    1,
                    2,
                    999,
                    1000,
                    1001,
                    10_000,
                    rng.randrange(10**4),
                    rng.randrange(10**9),
                    rng.randrange(2**64),
                    U64_MAX,
                )
            )
        )
        if rng.random() < 0.3:
            n = n * rng.randrange(1, 1000) // 1000
        return max(0, min(U64_MAX, n + rng.choice((0, 0, 0, 0, -1, 1))))

    def address(self) -> bytes:
        if self.rng.random() < (0.3 if self.crowd else 0.05):
            return self.rng.randbytes(32)  # nobody has heard of it
        return self.rng.choice([p.addr for p in self.people] * 3 + self.strangers)

    def thing(self, state, tag) -> bytes:
        ids = [key[1:] for key in state.keys() if len(key) == 33 and key[0] == tag]
        return (
            self.rng.choice(ids)
            if ids and self.rng.random() < 0.95
            else self.rng.choice(self.made + self.strangers)
        )

    def tx(self, state, height: int) -> c.Tx:
        rng, p = self.rng, self.params
        funded = [q for q in self.people if state.get(q.addr, (0, 0))[0]]
        who = rng.choice(funded if funded and rng.random() < 0.95 else self.people)
        balance, nonce = state.get(who.addr, (0, 0))
        fee = rng.choice((0, 0, 1, 5, 100, self.near(balance)))
        cost, new = p.entry_cost, p.min_new_account
        spare = max(0, balance - fee)
        tokens = [key[1:] for key in state.keys() if len(key) == 33 and key[0] == 1]
        escrows = any(len(key) == 33 and key[0] == 3 for key in state.keys())
        vaults = [
            (key[1:], entry) for key, entry in state.items() if len(key) == 33 and key[0] == 6
        ]
        kind = rng.choice(
            (None, None, c.LOCK, c.CLAIM, c.REFUND)
            + (escrows and (c.CLAIM, c.CLAIM, c.REFUND) or ())
            + ((c.VAULT,) if rng.random() < 0.5 else ())
            + (vaults and 2 * c.ON_VAULTS + 3 * (c.ASK,) or ())
            + (tokens and (c.TRANSFER, c.LOCK) + 4 * c.TRADES + 2 * (c.ORDER,) or ())
            + (c.ISSUE,) * (6 if not tokens else len(tokens) < 3)
        )
        due = [v for v in vaults if v[1][5] and height >= v[1][7]]
        if due and rng.random() < 0.6:
            kind = c.PAY
        elif self.vaulted and rng.random() < 0.7:
            kind = rng.choice(
                (c.VAULT, c.ASK, c.ASK, c.PAY, c.RESCUE) if len(vaults) > 2 else (c.VAULT,)
            )
        # Mostly of a token that the sender has, and few tokens, so that several trade with one
        # pool.
        has = [t for t in tokens if c.token_balance_key(t, who.addr) in state]
        token = rng.choice(has) if has and rng.random() < 0.7 else self.thing(state, 1)
        held = state.get(c.token_balance_key(token, who.addr), 0)
        outputs, action = (), ()
        if kind in (None, c.TRANSFER):
            most = spare if kind is None else held
            for _ in range(rng.choice((1, 1, 1, 2, 3, 6, 10, 32, 33))):
                amount = self.near(new, spare // 2, most // 3, most)
                outputs += ((self.address(), amount),)
            if len(outputs) > 1 and rng.random() < 0.3:  # all to the same
                outputs = tuple((outputs[0][0], amount) for _, amount in outputs)
            if rng.random() < 0.6:  # one that can be paid
                n = len(outputs)
                outputs = tuple((to, max(1, min(amount, most // n))) for to, amount in outputs)
            action = (c.TRANSFER, token) if kind else ()
        elif kind == c.ISSUE:
            action = (
                kind,
                rng.randbytes(rng.choice((0, 3, 16, 17))),
                self.near(1, 10**6, 10**12, U64_MAX),
            )
        elif kind == c.LOCK:
            coin = rng.random() < 0.5
            if len(self.people) < 40 and rng.random() < 0.3:  # for somebody who has nothing yet
                self.people.append(Person(rng))
            action = (
                kind,
                bytes(32) if coin else token,
                (
                    self.near(new, new + cost, new + cost + 100, spare - cost, spare // 3)
                    if coin
                    else self.near(held, held // 2, 1)
                ),
                self.people[-1].addr if rng.random() < 0.3 else self.address(),
                hashlib.sha256(rng.choice(self.secrets)).digest(),
                height + rng.choice((-1, 0, 1, 1, 2, 3, 9)),
            )
            if action[5] < 0:
                action = (*action[:5], 0)
        elif kind == c.CLAIM:
            escrow = self.thing(state, 3)
            entry = state.get(c.escrow_key(escrow))
            fits = [s for s in self.secrets if entry and hashlib.sha256(s).digest() == entry[4]]
            action = (
                kind,
                escrow,
                rng.choice(fits if fits and rng.random() < 0.9 else self.secrets),
            )
        elif kind == c.REFUND:
            action = (kind, self.thing(state, 3))
        elif kind == c.VAULT:
            coin = rng.random() < 0.6
            if len(self.people) < 40 and rng.random() < 0.3:
                self.people.append(Person(rng))
            action = (
                kind,
                bytes(32) if coin else token,
                (
                    self.near(new + cost, new + cost + 100, spare - cost, spare // 3)
                    if coin
                    else self.near(held, held // 2, 1)
                ),
                self.people[-1].addr if rng.random() < 0.3 else self.address(),
                rng.choice((0, 1, 1, 1, 2, 3, 9, c.MAX_DELAY, c.MAX_DELAY + 1)),
            )
        elif kind in c.ON_VAULTS:
            action = (kind, self.thing(state, 6))
            if vaults and rng.random() < 0.9:  # by the one who may, and mostly what could go well
                name, v = rng.choice(
                    due
                    if due and kind == c.PAY and rng.random() < 0.9
                    else kind == c.ASK and [v for v in vaults if not v[1][5]] or vaults
                )
                action, whose = (kind, name), [
                    q for q in self.people if q.addr == v[3 if kind == c.RESCUE else 2]
                ]
                if whose:
                    who = whose[0]
                    balance, nonce = state.get(who.addr, (0, 0))
                    income = v[1] if kind == c.RESCUE and v[0] == bytes(32) else 0
                    fee = min(
                        U64_MAX,
                        rng.choice(
                            (
                                0,
                                0,
                                1,
                                self.near(
                                    balance, max(0, balance + income - new - cost), balance + income
                                ),
                            )
                        ),
                    )
                if kind == c.ASK:
                    action += (
                        self.near(v[1], max(0, v[1] - new - cost), v[1] // 2, new),
                        self.address(),
                    )
                    if rng.random() < 0.1:
                        action = (kind, name, 0, bytes(32))
            elif kind == c.ASK:
                action += (self.near(new), self.address())
        else:
            pool = state.get(c.pool_key(token))
            shares = state.get(c.share_key(token, who.addr), 0)
            if kind == c.ORDER:
                side = rng.random() < 0.5
                amount = (
                    self.near(spare // 5, spare - cost, 1000)
                    if side
                    else self.near(held, held // 5, 1000)
                )
                least = 1
                if pool:
                    fair = (amount * pool[1] // pool[0]) if side else (amount * pool[0] // pool[1])
                    least = max(
                        0,
                        min(
                            U64_MAX,
                            fair * rng.choice((500, 900, 980, 990, 997, 1000, 1010, 1100)) // 1000
                            + rng.choice((0, 0, 1, -1)),
                        ),
                    )
                if self.last and self.last[1] == token and rng.random() < 0.35:
                    side, amount, least = self.last[2:]  # the very same as somebody else's
                action = self.last = (kind, token, side, amount, least)
            elif kind == c.DEPOSIT:
                coin, tokens = self.near(
                    spare // 2, spare - cost, spare - 2 * cost, LOCKED
                ), self.near(held, held // 2)
                made = (
                    min(coin * pool[2] // pool[0], tokens * pool[2] // pool[1])
                    if pool
                    else (max(0, int((coin * tokens) ** 0.5) - LOCKED))
                )
                action = (kind, token, coin, tokens, self.near(made, 0, made * 99 // 100))
            else:
                n = self.near(shares, shares // 2, 1)
                gets = (n * pool[0] // pool[2], n * pool[1] // pool[2]) if pool else (0, 0)
                action = (
                    kind,
                    token,
                    n,
                    self.near(gets[0], 0, gets[0] * 99 // 100),
                    self.near(gets[1], 0, gets[1] * 99 // 100),
                )
        if kind == c.CLAIM and rng.random() < 0.3:
            # Of one that somebody can claim who has no account: what that must leave is a rule of
            # its own.
            names = {q.addr for q in self.people if q.addr not in state}
            theirs = [
                (key[1:], entry)
                for key, entry in state.items()
                if len(key) == 33 and key[0] == 3 and entry[0] == bytes(32) and entry[3] in names
            ]
            if theirs:
                escrow, entry = rng.choice(theirs)
                fits = [s for s in self.secrets if hashlib.sha256(s).digest() == entry[4]]
                action = (kind, escrow, fits[0] if fits else self.secrets[0])
        if kind in (c.CLAIM, c.REFUND) and rng.random() < 0.7:
            # By the one it goes to, who may have nothing else to pay the fee with.
            entry = state.get(c.escrow_key(action[1]))
            whose = [
                q for q in self.people if entry and q.addr == entry[3 if kind == c.CLAIM else 2]
            ]
            if whose:
                who = whose[0]
                balance, nonce = state.get(who.addr, (0, 0))
                fee = self.near(
                    balance,
                    balance + entry[1],
                    max(0, balance + entry[1] - new),
                    max(0, balance + entry[1] - new - cost),
                    0,
                )
                if who.addr not in state and entry[1] >= new + cost and rng.random() < 0.5:
                    # what is left opens an account, just
                    fee = min(U64_MAX, max(0, entry[1] - new - cost + rng.choice((-1, 0, 1, 2))))
        if rng.random() < 0.02:
            nonce = max(0, nonce + rng.choice((-1, 1)))
        expires = rng.choice((0,) * 20 + (height, height, height + 1, height - 1))
        chain_id = p.chain_id if rng.random() < 0.997 else bytes(32)
        tx = who.sign(
            c.Tx(chain_id, who.suite, who.pub, nonce, fee, outputs, b"", action, max(0, expires)),
            rng,
        )
        if tx.sig and rng.random() < 0.003:
            tx = replace(tx, sig=bytes([tx.sig[0] ^ 1]) + tx.sig[1:])
        if action and action[0] in (c.ISSUE, c.LOCK, c.VAULT) and len(self.made) < 30:
            self.made.append(
                H({c.ISSUE: b"token", c.LOCK: b"escrow", c.VAULT: b"vault"}[action[0]], tx.txid)
            )
        return tx

    # ---- one block, for both ------------------------------------------------

    def block(self, seen: Counter) -> None:
        rng, chain, p = self.rng, self.chain, self.params
        parent = chain.tip if rng.random() < 0.9 else rng.choice(list(chain.headers.keys()))
        head = chain.headers[parent]
        height, state = head.height + 1, chain.state(parent).copy()
        txs, later, trial = [], [], state.copy()
        theirs, waiting = dict(self.other.state(parent)), []  # the same, as the checker has it
        risky = rng.random() < 0.25  # with one in it that the program refuses, at a random place
        for _ in range(rng.choice((0, 1, 3, 8, 30))):
            if len(txs) >= p.max_txs + (rng.random() < 0.02):
                break
            tx = self.tx(trial, height)
            why = their_why = None
            after, queue = dict(theirs), list(waiting)
            try:
                reader = rules.Reader(tx.encode())
                read = rules.read_transaction(reader)
                reader.end()
                rules.apply_transaction(self.other.network, verify, after, read, height, queue)
                theirs, waiting = after, queue
            except Bad as error:
                their_why = str(error) or "no"
            try:
                c.apply_tx(trial, c.Tx.decode(tx.encode()), p, height=height, later=later)
                seen[f"{tx.kind or 'payment'} taken"] += 1
            except (Invalid, DecodeError) as error:
                why = str(error)
            if (why is None) != (their_why is None):
                raise Disagree(
                    f"payment: program {why or 'good'}, checker {their_why or 'good'}", tx.encode()
                )
            if why is not None:
                seen[f"refused: {why}"] += 1
                if not risky:
                    continue
                risky = False
            txs.append(tx)
        miner = self.address()
        header = c.Header(
            p.chain_id,
            height,
            parent,
            c.tx_root(txs),
            c.wit_root(txs),
            bytes(32),
            head.timestamp
            + rng.choice(
                (1, 1, p.block_seconds, 10 * p.block_seconds, 100)
                if not self.slow or rng.random() < 0.1
                else (12 * p.block_seconds,)
            ),
            chain.next_target(parent),
            miner,
            0,
            p.rules,
        )
        # The root that each of them says comes of these transactions.
        block = c.Block(header, tuple(txs))
        try:
            c._apply_block(state, block, p, check_sig=True)
            ours, why = state.root(), None
        except Invalid as error:
            ours, why = None, str(error)
        try:
            theirs, their_why = self.root_after(parent, block.encode()), None
        except Bad as error:
            theirs, their_why = None, str(error)
        if ours != theirs:
            raise Disagree(
                f"root: program {why or ours.hex()}, checker {their_why or theirs.hex()}",
                block.encode(),
            )
        header = replace(header, state_root=ours or rng.randbytes(32))
        if rng.random() < 0.06:  # something else is wrong with it
            header = replace(
                header,
                **rng.choice(
                    (
                        dict(height=height + rng.choice((-1, 1))),
                        dict(prev=rng.randbytes(32)),
                        dict(tx_root=rng.randbytes(32)),
                        dict(wit_root=rng.randbytes(32)),
                        dict(state_root=rng.randbytes(32)),
                        dict(timestamp=head.timestamp),
                        dict(target=max(1, header.target - 1)),
                        dict(target=min(c.MAX_TARGET, header.target + 1)),
                        dict(chain_id=rng.randbytes(32)),
                        dict(edition=7 - p.rules),
                        dict(miner=rng.randbytes(32)),
                    )
                ),
            )
        solved = c.mine(replace(block, header=header), 0, 10**6, p.memory_mb)
        raw = solved.encode()
        self.both(raw, seen)
        if rng.random() < 0.1:
            self.both(self.bent(raw), seen)

    def root_after(self, parent: bytes, raw: bytes) -> bytes:
        """What the checker says comes of these transactions, whatever roots
        the header names. (Else a block that only the checker takes would be
        refused by it too, for the root that the program put in.)"""
        net = self.other.network
        block = rules.read_block(raw, 10_000, net.rules)
        return rules.state_root(
            rules.execute(
                net, verify, self.other.blocks[parent].state, block.txs, block.height, block.miner
            )
        )

    def bent(self, raw: bytes) -> bytes:
        rng, out = self.rng, bytearray(raw)
        for _ in range(rng.choice((1, 1, 2, 5))):
            at = rng.randrange(min(len(out), rng.choice((400, 600, 10**9))))
            what = rng.random()
            if what < 0.5:
                out[at] ^= 1 << rng.randrange(8)
            elif what < 0.7:
                del out[at : at + rng.randint(1, 40)]
            elif what < 0.9:
                out[at:at] = rng.randbytes(rng.randint(1, 40))
            else:
                out[at] = rng.choice((0, 1, 255))
        return bytes(out)

    def both(self, raw: bytes, seen: Counter) -> None:
        why = their_why = None
        try:
            block = c.Block.decode(raw, self.params.max_txs)
            if not self.chain.add_block(block) and self.chain.blocks[block.hash] != block:
                # (the program takes no notice of them)
                raise Invalid("a known header with other transactions")
        except (Invalid, c.Orphan, DecodeError) as error:
            why = str(error) or "no"
        try:
            self.other.add(raw)
        except Bad as error:
            their_why = str(error) or "no"
        if (why is None) != (their_why is None):
            raise Disagree(
                f"verdict: program {why or 'valid'}, checker {their_why or 'valid'}", raw
            )
        seen["blocks valid" if why is None else "blocks refused"] += 1
        if (
            self.chain.total_work != self.other.work(self.other.tip)
            or self.chain.tip != self.other.tip
        ):
            raise Disagree("not the same tip", raw)


def full(seed: int, seen: Counter) -> None:
    """A block as large as one may be, one byte less, or one more."""
    rng = random.Random(seed)
    own = dict(
        name="full",
        difficulty_bits=4,
        block_seconds=10,
        retarget_window=17,
        reward=10**9,
        halving_interval=1000,
        max_txs=64,
        min_new_account=0,
        entry_cost=0,
        genesis_time=0,
        max_new=0,
        memory_mb=0,
    )
    with mock.patch.object(sig, "verify", verify):
        world = World(seed)
        world.params, world.other = c.Params(**own), Checker(Network(**own), verify)
        world.chain = c.Chain(world.params, clock=lambda: 10**6)
        who = next(p for p in iter(lambda: Person(rng), None) if p.suite == 3)
        world.both(c.mine(world.chain.build_block(who.addr), 0, 10**6).encode(), seen)

        def tx(nonce, outputs, action=()):
            return who.sign(
                c.Tx(world.params.chain_id, 3, who.pub, nonce, 0, outputs, b"", action), rng
            )

        head = world.chain.headers[world.chain.tip]
        room = (
            c.MAX_BLOCK_BYTES + rng.choice((-1, 0, 0, 1, 1, 40, 100_000)) - len(head.encode()) - 4
        )
        # Payments, and the names of three tokens; then more people paid, 40 bytes each, and longer
        # names for the rest.
        unit = (who.addr, 1)
        pay, issue = len(tx(0, (unit,)).encode()), len(tx(0, (), (c.ISSUE, b"", 1)).encode())
        count = (room - 3 * issue) // pay
        more, rest = divmod(room - 3 * issue - count * pay, len(tx(0, (unit, unit)).encode()) - pay)
        txs = []
        for n in range(count):
            here = min(more, c.MAX_OUTPUTS - 1)
            more -= here
            txs.append(tx(n, (unit,) * (1 + here)))
        for n in range(3):
            here = min(rest, c.MAX_TOKEN_NAME)
            rest -= here
            txs.append(tx(count + n, (), (c.ISSUE, bytes(here), 1)))
        state = world.chain.state().copy()
        block = c.Block(
            c.Header(
                world.params.chain_id,
                2,
                head.hash,
                c.tx_root(txs),
                c.wit_root(txs),
                bytes(32),
                head.timestamp + 10,
                world.chain.next_target(head.hash),
                who.addr,
                0,
            ),
            tuple(txs),
        )
        c._apply_block(state, block, world.params, check_sig=False)
        raw = c.mine(
            replace(block, header=replace(block.header, state_root=state.root())), 0, 10**6
        ).encode()
        room = c.MAX_BLOCK_BYTES - len(raw)
        seen["full blocks " + ("at" if room == 0 else "over" if room < 0 else "under")] += 1
        world.both(raw, seen)


class Disagree(Exception):
    pass


def judge(seed: int, seen: Counter, blocks: int = 40) -> None:
    """One world. Raises Disagree if the two do."""
    with mock.patch.object(sig, "verify", verify):
        world = World(seed)
        for n in range(blocks):
            try:
                world.block(seen)
            except Disagree as error:
                raise Disagree(f"seed {seed}, block {n}: {error.args[0]}", error.args[1]) from None


def settle(seed: int, seen: Counter) -> None:
    """Only what a block's trades with one token's pool come to: many in one
    block, in small numbers and at the same few prices, so that they meet on
    the edge, trade in part, and are left without room."""
    rng, token = random.Random(seed), bytes(32)
    most = 10 ** rng.randint(1, 6)
    pool = tuple(rng.randint(1, most) for _ in range(2))
    pool += (rng.randint(1, 2 * most),)
    cost = rng.choice((0, 7))
    people = [rng.randbytes(32) for _ in range(rng.randint(1, 5))]
    ours, theirs = State({c.pool_key(token): pool}), {}
    rules.put_pool(theirs, token, *pool)
    for who in people:
        ours[who] = (0, 1)
        rules.put_account(theirs, who, 0, 1)
        for at in (c.token_balance_key(token, who), c.share_key(token, who)):
            if rng.random() < 0.5:
                ours[at] = 5
        for at in (rules.balance_key(token, who), rules.shares_key(token, who)):
            theirs.update(
                {at: rules.u64(5)}
                if ours.get(
                    c.token_balance_key(token, who)
                    if at == rules.balance_key(token, who)
                    else c.share_key(token, who)
                )
                else {}
            )
    prices = [rng.choice((900, 990, 997, 1000, 1003, 1010, 1100)) for _ in range(2)]
    later, trades, left = [], [], pool[2]
    for _ in range(rng.choice((1, 2, 4, 9, 20))):
        who, kind = rng.choice(people), rng.choice((c.ORDER,) * 8 + (c.DEPOSIT, c.WITHDRAW))
        fair = [t.offer for t in later if t.kind == c.ORDER]
        if kind == c.ORDER:
            side, amount = rng.random() < 0.5, rng.randint(1, most)
            a, b = pool[:2] if side else pool[1::-1]
            offer = (
                side,
                amount,
                max(1, amount * b * rng.choice(prices) // (a * 1000) + rng.choice((0, 0, 0, 1))),
            )
            if fair and rng.random() < 0.5:  # at the price of another, or the very same
                _, amount, least = other = rng.choice(fair)
                times = rng.choice((0, 1, 2, 3))
                offer = (other[0], amount * times, least * times) if times else other
                # the other way round, perhaps by the same one: only the side tells them apart
                if rng.random() < 0.2:
                    offer = (not other[0], *other[1:])
                    who = rng.choice([t.owner for t in later if t.offer == other] + [who])
            action = dict(token=token, side=int(offer[0]), amount=offer[1], least=offer[2])
        elif kind == c.DEPOSIT:
            offer = (
                rng.randint(1, most),
                rng.randint(1, most),
                rng.choice((0, 1, rng.randint(1, most))),
            )
            action = dict(token=token, coin=offer[0], tokens=offer[1], least=offer[2])
        else:
            if left < 2:
                continue
            offer = (
                rng.randint(1, max(1, left // 4)),
                rng.choice((0, 1, rng.randint(1, most))),
                rng.choice((0, 0, 1, rng.randint(1, most))),
            )
            left -= offer[0]
            action = dict(token=token, shares=offer[0], least_coin=offer[1], least_tokens=offer[2])
        new = tuple(
            k
            for k in [c.token_balance_key(token, who)]
            + [c.share_key(token, who)] * (kind != c.ORDER)
            if k not in ours
        )
        their_new = frozenset(
            k
            for k in [rules.balance_key(token, who)]
            + [rules.shares_key(token, who)] * (kind != c.ORDER)
            if k not in theirs
        )
        later.append(c.Trade(kind, token, who, offer, cost * len(new), new))
        trades.append(
            rules.Trade(
                {c.ORDER: rules.ORDER, c.DEPOSIT: rules.DEPOSIT, c.WITHDRAW: rules.WITHDRAW}[kind],
                who,
                token,
                action,
                their_new,
            )
        )
    done = c.settle_trades(ours, later, SimpleNamespace(entry_cost=cost))
    rules.settle(SimpleNamespace(entry_cost=cost), theirs, trades)
    for trade, got in zip(later, done):
        part = trade.kind == c.ORDER and got[0] and got[1 if trade.offer[0] else 2]
        seen[
            f"settled: {trade.kind} {'in part' if part else 'done' if got[0] else 'not done'}"
        ] += 1
    if ours.root() != rules.state_root(theirs):
        raise Disagree(f"trades {seed}: {pool} {[t.offer for t in later]}", b"")


def main():
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 60
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    end, seen, bad, worlds = time.monotonic() + seconds, Counter(), 0, 0
    while time.monotonic() < end and bad < 5:
        try:
            for n in range(200):
                settle(seed * 200 + n, seen)
            full(seed, seen)
            judge(seed, seen)
        except Disagree as error:
            bad += 1
            print(error.args[0])
        seed, worlds = seed + 1, worlds + 1
    for what, n in sorted(seen.items(), key=lambda item: -item[1]):
        print(f"{n:9,}  {what}")
    print(f"{worlds} worlds, {bad} disagreements")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
