"""What a reviewer found in stage 24 and in the fixes before it, each as it
was done; and the safe setting as the one you get (stage 25)."""

import collections
import hashlib
import inspect
import itertools
import os
import random
import re
import tempfile
import time
import unittest
from dataclasses import replace
from unittest import mock

from checker import from_node
from hashchain import chain as chain_module
from hashchain import explore, sig, wallet
from hashchain.chain import (
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    ORDER,
    REFUND,
    TRANSFER,
    WITHDRAW,
    ZERO_HASH,
    Invalid,
    Params,
    apply_tx,
    escrow_key,
    pool_key,
    token_key,
)
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.pool import Pool
from hashchain.state import State, share_key, token_balance_key
from .helpers import cli, patched
from tests import test_explore, test_fourteenth_review, test_twentieth_review, test_wallet
from tests.helpers import Key, fresh_wallet, key
from tests.test_wallet import BASE, MINER, PARAMS, mine_on, run


class WhatTradesBurn(test_fourteenth_review.Lab):
    """An order sets coin aside for the entries it may make. Nobody told the
    wallet, which signed what no node takes: and what is signed is out, and
    good on the day when coin comes in."""

    def setUp(self):
        super().setUp()
        self.block([], self.addr("maker"), 3)
        self.on_nap = self.blocks_come
        out = self.good("issue", self.key("maker"), "gold", 10**9)
        self.token = re.search(r"token id: (\w+)", out)[1]
        self.good("pool-deposit", self.key("maker"), self.token, 10**7, 10**7, "--open")

    def good(self, *argv, **how):
        out, stop = self.run_it(*argv, "--wait", 300, **how)
        self.assertIsNone(stop, out)
        self.last = None
        return out

    def give(self, amount, to=None):
        self.good("send", self.key("maker"), to or cli.format_address(self.addr("me")), amount)

    def trade(self, amount=100_000):
        return self.run_it(
            "trade",
            self.key("me"),
            self.token,
            "--sell-coin",
            amount,
            "--fee",
            4000,
            "--allow-high-fee",
            "--yes",
        )

    def test_a_trade_that_its_own_storage_makes_too_dear_is_not_signed(self):
        self.give(113_999)
        self.assertIn("10000 for storage", self.trade()[1])
        self.assertEqual(self.nodes[0].pool.payments(), [])
        self.assertIn("nothing from this key is waiting", self.run_it("pending", self.key("me"))[0])
        self.give(1)
        self.assertIsNone(self.trade()[1])  # and to the last coin it is taken
        self.block(self.nodes[0].pool.payments())
        self.assertEqual(self.chain.state()[self.addr("me")][0], 0)

    def test_nor_what_one_that_waits_leaves_no_room_for(self):
        self.give(300_000)
        self.assertIsNone(self.trade()[1])
        offered, real = [], self.nodes[0].handle_post

        def post(path, *rest, **more):
            offered.append(path)
            return real(path, *rest, **more)

        send = ("send", self.key("me"), cli.format_address(self.addr("maker")))
        with mock.patch.object(self.nodes[0], "handle_post", post):
            stop = self.run_it(*send, 188_000, "--fee", 4000, "--allow-high-fee")[1]
        self.assertIn("still waiting need 114000", stop)
        self.assertNotIn("/tx", offered[1:])  # (the first is the trade, offered again)
        self.assertIsNone(self.run_it(*send, 182_000, "--fee", 4000, "--allow-high-fee")[1])
        self.assertEqual(len(self.nodes[0].pool.payments()), 2)

    def test_what_is_there_already_costs_nothing(self):
        self.give(300_000)
        self.good(
            "trade",
            self.key("me"),
            self.token,
            "--sell-coin",
            100_000,
            "--fee",
            4000,
            "--allow-high-fee",
            "--yes",
        )
        held = self.chain.state()[self.addr("me")][0]
        self.assertIsNone(self.trade(held - 4000)[1])  # all of it

    def test_the_owners_of_a_shared_account_sign_nothing_that_no_node_takes(self):
        keys = [
            f"{n}:{pub.hex()}" for n, pub in (sig.public_key(self.key(k)) for k in ("me", "maker"))
        ]
        out = self.run_it("multisig-new", 2, *keys, trust=False)[0]
        policy, address = (re.search(what + r":\s+(\w+)", out)[1] for what in ("policy", "address"))
        self.give(110_000, address)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "draft")
            stop = self.run_it(
                "multisig-trade",
                policy,
                path,
                self.token,
                "--sell-coin",
                100_000,
                "--fee",
                4000,
                "--allow-high-fee",
                "--yes",
            )[1]
            self.assertIn("insufficient balance", stop)
            self.assertFalse(os.path.exists(path))

    def test_a_raised_fee_that_cannot_be_paid_leaves_the_payment_alone(self):
        self.give(100_000)
        self.assertIsNone(
            self.run_it(
                "send",
                self.key("me"),
                cli.format_address(self.addr("maker")),
                95_900,
                "--fee",
                4000,
                "--allow-high-fee",
            )[1]
        )
        before = self.nodes[0].pool.payments()
        self.assertIn("insufficient balance", self.run_it("bump", self.key("me"), 0)[1])
        self.assertEqual(self.nodes[0].pool.payments(), before)
        self.assertIn("number 0: 95900 coin", self.run_it("pending", self.key("me"))[0])


class Reckoned(unittest.TestCase):
    """**What the wallet reckons that payments take is what the chain takes**,
    to the last coin, whatever they are and whatever comes before them."""

    P = Params(name="reckoned", difficulty_bits=4, min_new_account=0, entry_cost=1000)

    def world(self, rng):
        people = [bytes([n]) * 32 for n in range(1, 8)]
        me, tokens, kinds = key("reckoned"), [bytes([n]) * 32 for n in (0x91, 0x92, 0x93)], []
        state = {me.addr: (10**9, 0), **{who: (5, 0) for who in people if rng.random() < 0.5}}
        for token in tokens:
            state[token_key(token)] = (people[0], 10**9, b"t")
            if rng.random() < 0.6:
                state[pool_key(token)] = (10**6, 10**6, 10**6)
            for sort in (token_balance_key, share_key):
                if rng.random() < 0.6:
                    state[sort(token, me.addr)] = rng.choice((500, 1500, 10**6))
            for who in people:
                if rng.random() < 0.4:
                    state[token_balance_key(token, who)] = 7
        waiting, taken = [], []
        nodes = mock.Mock(
            account=lambda client, addr: state.get(addr, (0, 0)),
            entry=lambda client, k: state.get(k),
        )
        later, now, before = [], dict(state), state[me.addr][0]
        for _ in range(rng.randrange(1, 7)):
            token, some = rng.choice(tokens), rng.choice((500, 1000, 9000))
            to = [(who, some) for who in rng.sample(people, rng.randrange(1, 4))]
            outputs, action = rng.choice(
                (
                    (to, ()),
                    (to, (TRANSFER, token)),
                    ((), (ISSUE, b"n", 5)),
                    (
                        (),
                        (
                            LOCK,
                            rng.choice((ZERO_HASH, token)),
                            some,
                            rng.choice(people),
                            bytes(32),
                            50,
                        ),
                    ),
                    ((), (ORDER, token, True, some, 1)),
                    ((), (ORDER, token, False, some, 1)),
                    ((), (DEPOSIT, token, some, some, 1)),
                    ((), (WITHDRAW, token, some)),
                )
            )
            tx = (
                me.act(action, now[me.addr][1], 100, self.P, outputs=outputs, sign=False)
                if action
                else replace(
                    me.act((ISSUE, b"n", 5), now[me.addr][1], 100, self.P, sign=False),
                    action=(),
                    outputs=tuple(outputs),
                )
            )
            had = now[me.addr][0]
            said = wallet.coin_needed(tx, self.P) + wallet.opening_cost(
                nodes, None, self.P, me.addr, tx.outputs, tx.action, lambda *a: None, waiting
            )
            try:
                apply_tx(now, tx, self.P, check_sig=False, height=5, later=later)
            except Invalid:
                continue
            # A lock or a new token has its price in `coin_needed`; all others in `opening_cost`.
            self.assertEqual(said, had - now[me.addr][0], (tx.kind, [e.tx.kind for e in waiting]))
            waiting.append(mock.Mock(tx=tx))
            kinds.append(tx.kind)
            taken.append(had - now[me.addr][0])
        self.assertEqual(
            wallet.held_back(nodes, None, self.P, me.addr, waiting, 0),
            before - now[me.addr][0],
            kinds,
        )
        return kinds

    def test_to_the_last_coin(self):
        seen = collections.Counter()
        for seed in range(1500):
            with self.subTest(seed=seed):
                seen.update(self.world(random.Random(seed)))
        for kind in (None, TRANSFER, ISSUE, LOCK, ORDER, DEPOSIT, WITHDRAW):
            self.assertGreater(seen[kind], 100, kind)


class SmallLocks(test_wallet.SwapTool):
    def test_one_who_holds_next_to_nothing(self):
        """No coin at all was asked about; one coin was found enough."""
        poor = Key("poor")
        self.assertIsNone(
            run("send", self.alice.file, cli.format_address(poor.addr), 3000, "--node", self.url_a)[
                1
            ]
        )
        mine_on(self.a)
        self.assertIsNone(
            run(
                "send",
                poor.file,
                cli.format_address(self.alice.addr),
                1999,
                "--fee",
                1000,
                "--allow-high-fee",
                "--node",
                self.url_a,
            )[1]
        )
        mine_on(self.a)
        self.assertEqual(self.a.chain.account(poor.addr)[0], 1)

        def lock(amount):
            return run(
                "lock",
                self.alice.file,
                cli.format_address(poor.addr),
                amount,
                "--hash",
                hashlib.sha256(self.SECRET).hexdigest(),
                "--blocks",
                100,
                "--node",
                self.url_a,
            )[1]

        self.assertIn("at least 19999 coin", lock(19_998))
        self.assertIsNone(lock(19_999))


class Shrinking(unittest.TestCase):
    def test_a_chain_that_loses_a_few_blocks_at_a_time(self):
        """Twelve blocks less were taken for the end of what was known, each
        time; and what then took its place replaced nothing."""
        fresh_wallet()
        node = Node(PARAMS)
        self.addCleanup(node.stop)
        url = f"http://127.0.0.1:{node.start()}"
        mine_on(node, MINER, count=60)
        whole = node.chain

        def cut(height):
            made = Node(PARAMS)
            self.addCleanup(made.stop)
            for name in whole.main[1 : height + 1]:
                made.submit_block(whole.blocks[name], relay=False)
            return made

        def look():
            return run("verify-balance", cli.format_address(MINER), "--node", url)[0]

        look()
        for height in (50, 40, 30, 20, 12):
            node.chain = cut(height).chain
            look()
        other = cut(12)
        mine_on(other, key("else").addr, count=60)
        node.chain = other.chain
        self.assertIn("WARNING: the chain this wallet knew has been replaced", look())
        self.assertNotIn("WARNING", look())

    def test_one_command_that_watches_it_shrink_says_so_once(self):
        """First a little, which is not worth a word, then a lot: the first
        kept the second from being said."""
        fresh_wallet()
        node = Node(PARAMS)
        self.addCleanup(node.stop)
        url = f"http://127.0.0.1:{node.start()}"
        mine_on(node, MINER, count=60)
        whole, said, client = node.chain, [], None
        for height in (60, 55, 20, 20, 60, 20):
            made = Node(PARAMS)
            self.addCleanup(made.stop)
            for name in whole.main[1 : height + 1]:
                made.submit_block(whole.blocks[name], relay=False)
            node.chain = made.chain
            before = len(said)
            client = wallet.open_view(
                PARAMS,
                wallet.Nodes([url], [url]),
                [url],
                True,
                client,
                say=lambda text: said.append(height),
            )
            self.assertEqual(client.height, height)
            self.assertLessEqual(len(said), before + 1)
        self.assertEqual(said, [20, 20])


class Pages(test_explore.ExploreTests):
    def text(self, path):
        status, text, _ = self.get(path)
        return status, re.sub(
            r"\s+", " ", re.sub("<[^>]+>", " ", re.sub("<style>.*?</style>", "", text, flags=re.S))
        )

    def replaced(self, second):
        """The pages after the chain was replaced, with a second node."""
        self.open("--node", second)
        self.get("/")
        other = Node(PARAMS)
        self.addCleanup(other.stop)
        mine_on(other, self.bob.addr, count=40)
        self.node.chain = other.chain
        self.assertIn("WARNING: the chain", self.get("/")[1])

    def beside(self):
        node = Node(PARAMS)
        self.addCleanup(node.stop)
        return node, f"http://127.0.0.1:{node.start()}"

    def test_no_remark_pushes_a_warning_off_the_page(self):
        mine_on(self.node, count=20)
        node, url = self.beside()
        real, asked = node.handle_get, []

        def liar(path):
            asked.append(path)
            return (
                (500 + len(asked) % 90, {"error": "x"})
                if path.startswith("/headers")
                else real(path)
            )

        with mock.patch.object(explore, "FRESH_SECONDS", -1):
            self.replaced(url)
            node.handle_get = liar
            for _ in range(8):
                page = self.get("/")[1]
        self.assertIn("WARNING: the chain", page)
        self.assertLess(page.count("note:"), 3)  # the same remark with another number is the same

    def test_nor_do_the_remarks_about_an_honest_one(self):
        mine_on(self.node, count=20)
        node, url = self.beside()
        with mock.patch.object(explore, "FRESH_SECONDS", -1):
            self.replaced(url)
            mine_on(node, MINER, count=60)
            for _ in range(8):
                mine_on(node, MINER)
                page = self.get("/")[1]
        self.assertIn("WARNING: the chain", page)

    def test_a_page_ends_in_time_though_no_block_comes(self):
        mine_on(self.node, count=30)
        real = self.node.handle_get

        def slow(path):
            if path.startswith("/block/"):
                time.sleep(0.5)
                return 404, {"error": "x"}
            return real(path)

        self.node.handle_get = slow
        self.open()
        where = "/address/" + wallet.show_address(self.bob.addr)
        with mock.patch.object(explore, "PATIENCE", 1.0):
            for path in ("/", where, "/find?q=" + "ab" * 32):
                began = time.monotonic()
                self.get(path)
                self.assertLess(time.monotonic() - began, 4, path)
            self.assertIn("What is in there is not known", self.text(where)[1])

    def test_that_something_may_be_missing_is_said(self):
        """An old escrow, claimed for Carol by somebody else: the balance
        was there, and "nothing" had come in."""
        secret, carol = bytes(32), key("carol")
        lock = self.alice.act(
            (LOCK, ZERO_HASH, 500_000, carol.addr, hashlib.sha256(secret).digest(), 500),
            4,
            9000,
            PARAMS,
        )
        mine_on(self.node, MINER, [lock])
        mine_on(self.node, MINER, count=105)
        mine_on(
            self.node,
            MINER,
            [self.alice.act((CLAIM, H(b"escrow", lock.txid), secret), 5, 30_000, PARAMS)],
        )
        mine_on(self.node, MINER)
        self.open()
        self.assertIn(
            "1 claims, refunds, or things done with vaults, in these blocks are of what was put "
            "away before them",
            self.text("/address/" + wallet.show_address(carol.addr))[1],
        )

    def test_no_address_makes_an_error_page(self):
        self.open()
        for path in ("http://[/", "/block/" + "4" * 15, "/find?q=" + "%00" * 32, "//[", "/%5B"):
            self.assertIn(self.get(path)[0], (400, 404), path)


class Judge(test_twentieth_review.NodeReader):
    def test_a_node_that_names_the_first_block_as_its_newest(self):
        """ "0 blocks: every rule kept", of a node that has forty."""

        def get(path):
            return (
                {"tip": self.long.main[0].hex(), "height": 40}
                if path == "/status"
                else self.shows(self.long, path)
            )

        done = self.serve(get)
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertNotIn("every rule kept", done.stdout)

    def test_the_payments_are_counted_in_the_block(self):
        """173,312 of them were found in forty empty blocks."""
        real = {}

        def get(path):
            if path.startswith("/headers"):
                out = []
                for text in self.shows(self.long, path)["headers"]:
                    cut = bytes.fromhex(text)[:-3]
                    real[H(b"block", cut).hex()] = H(b"block", bytes.fromhex(text))
                    out.append(cut.hex())
                return {"headers": out}
            if path.startswith("/block/raw/"):
                return {"block": self.long.blocks[real[path.split("/")[-1]]].encode().hex()}
            return self.shows(self.long, path)

        self.assertIn("40 blocks with 0 payments", self.serve(get).stdout)


class SafeByDefault(unittest.TestCase):
    """Stage 25. Who says nothing gets work that a graphics card does not do
    ten thousand times as fast."""

    def test_every_program_goes_by_the_same(self):
        seen = {}
        with (
            patched(cli, "cmd_node", lambda args: seen.update(node=args)),
            mock.patch("sys.argv", ["hashchain", "node", "--data", "x"]),
        ):
            cli.main()
        args = seen["node"]
        params = cli.cli_params(args.network, args.bits, args.spacing, memory=args.memory)
        self.assertEqual((params.memory_mb, params.difficulty_bits), (2, 12))
        self.assertIn('"--memory", type=int, default=2', inspect.getsource(from_node))

    def test_a_block_done_with_plain_hashes_is_not_taken(self):
        strict = cli.cli_params("x", 4, 10, memory=cli.MEMORY)
        block = chain_module.Chain(strict).build_block(MINER, ())
        for nonce in range(2000):  # enough tries for SHA-256, and not one of them scrypt
            header = replace(block.header, nonce=nonce)
            if int.from_bytes(
                header.hash, "big"
            ) <= header.target and not chain_module.effort.enough(header, cli.MEMORY):
                break
        with self.assertRaisesRegex(Invalid, "not enough proof-of-work"):
            chain_module.Chain(strict, clock=lambda: 2**40).add_block(replace(block, header=header))


class AsTheNodeDoes(unittest.TestCase):
    """**What the wallet signs a node takes, and what it refuses a node
    refuses.** The wallet had sums of its own for this, and four reviews found
    four cases in which they were wrong. Now it asks the node's own check."""

    P = Params(name="asks", difficulty_bits=4, min_new_account=0, entry_cost=1000)

    def world(self, rng, seen):
        people, me = [bytes([n]) * 32 for n in range(1, 7)], key("asks")
        tokens = [bytes([n]) * 32 for n in (0x91, 0x92)]
        state = {
            me.addr: (rng.choice((3000, 6000, 12_000, 40_000)), 0),
            **{who: (5, 0) for who in people if rng.random() < 0.5},
        }
        escrows = [bytes([n]) * 32 for n in (0xE1, 0xE2, 0xE3)]
        for name in escrows:
            state[escrow_key(name)] = (
                rng.choice((ZERO_HASH, tokens[0])),
                rng.choice((500, 9000)),
                rng.choice((me.addr, people[0])),
                rng.choice((me.addr, people[1])),
                hashlib.sha256(bytes(32)).digest(),
                rng.choice((3, 60)),
            )
        for token in tokens:
            state[token_key(token)] = (people[0], 10**9, b"t")
            if rng.random() < 0.6:
                state[pool_key(token)] = (10**6, 10**6, 10**6)
            for sort in (token_balance_key, share_key):
                if rng.random() < 0.6:
                    state[sort(token, me.addr)] = rng.choice((500, 1500, 10**6))
            for who in people:
                if rng.random() < 0.5:
                    state[token_balance_key(token, who)] = 7
        nodes = mock.Mock(
            account=lambda client, addr: state.get(addr, (0, 0)),
            entry=lambda client, k: state.get(k),
        )
        client = mock.Mock(height=4)
        real, waiting = Pool(self.P, 0), []
        for number in range(6):
            token, some = rng.choice(tokens), rng.choice((500, 1000, 5000))
            to = tuple((who, some) for who in rng.sample([*people, me.addr], rng.randrange(1, 4)))
            outputs, action = rng.choice(
                (
                    (to, ()),
                    (to, (TRANSFER, token)),
                    ((), (ISSUE, b"n", 5)),
                    (
                        (),
                        (
                            LOCK,
                            rng.choice((ZERO_HASH, token)),
                            some,
                            rng.choice(people),
                            bytes(32),
                            50,
                        ),
                    ),
                    ((), (ORDER, token, True, some, 1)),
                    ((), (ORDER, token, False, some, 1)),
                    ((), (DEPOSIT, token, some, some, 1)),
                    ((), (WITHDRAW, token, some)),
                    ((), (CLAIM, rng.choice(escrows), bytes(32))),
                    ((), (REFUND, rng.choice(escrows))),
                )
            )
            tx = replace(
                me.act(
                    action or (ISSUE, b"n", 5),
                    len(waiting),
                    rng.choice((100, 2000)),
                    self.P,
                    sign=False,
                ),
                action=action,
                outputs=outputs,
            )
            if tx.kind in (CLAIM, REFUND) and any(
                e.tx.action[:2] == tx.action[:2] for e in waiting
            ):
                continue
            why = wallet.not_taken(nodes, client, self.P, waiting, tx)
            try:  # (what it is signed with is no question here, but it has its size)
                real.add(replace(tx, sig=bytes(7856)), State(state), 5)
                taken = True
            except Invalid as error:
                taken = False
                said = str(error)
            self.assertEqual(
                why is None,
                taken,
                (tx.kind, [e.tx.kind for e in waiting], why, None if taken else said),
            )
            seen[tx.kind, taken] += 1
            if taken:
                waiting.append(mock.Mock(tx=tx))

    def test_over_random_worlds(self):
        seen = collections.Counter()
        for seed in range(1500):
            with self.subTest(seed=seed):
                self.world(random.Random(seed), seen)
        for kind in (None, TRANSFER, LOCK, ORDER, DEPOSIT, WITHDRAW, CLAIM, REFUND):
            for taken in (True, False):
                self.assertGreater(seen[kind, taken], 40, (kind, taken, seen))


class AsItIsTyped(test_fourteenth_review.Lab):
    """The same with the commands."""

    FEE = ("--fee", 4000, "--allow-high-fee")

    def test_a_gift_of_tokens_for_which_there_is_too_little_to_spare(self):
        """Whoever is given some may have emptied their entry by then."""
        self.block([], self.addr("maker"), 3)
        issue = self.signed("maker", (ISSUE, b"gold", 10**9))
        self.block([issue])
        token = H(b"token", issue.txid)
        self.block([self.signed("maker", outputs=((self.addr("me"), 13_000),))])
        self.block([self.signed("maker", (TRANSFER, token), ((self.addr("me"), 50_000),))])
        gift = (
            "send",
            self.key("me"),
            cli.format_address(self.addr("maker")),
            5,
            "--token",
            token.hex(),
            *self.FEE,
        )
        with mock.patch.object(
            self.nodes[0], "handle_post", side_effect=AssertionError("it was signed, and shown")
        ):
            self.assertIn("coin to spare", self.run_it(*gift)[1])
        self.assertNotIn("could still turn up", self.run_it("pending", self.key("me"))[0])
        self.block([self.signed("maker", outputs=((self.addr("me"), 1000),))])
        self.assertIsNone(self.run_it(*gift)[1])

    def test_a_claim_behind_one_that_brings_more_than_enough(self):
        self.block([], self.addr("maker"), 4)
        self.block([self.signed("maker", outputs=((self.addr("me"), 40_000),))])
        secrets, names = (b"a" * 32, b"b" * 32), []
        for secret, amount in zip(secrets, (20_000_000, 31_000)):
            lock = self.signed(
                "maker",
                (
                    LOCK,
                    ZERO_HASH,
                    amount,
                    self.addr("me"),
                    hashlib.sha256(secret).digest(),
                    self.chain.height + 60,
                ),
            )
            self.block([lock])
            names.append(H(b"escrow", lock.txid).hex())
        self.block([], count=6)
        for name, secret in zip(names, secrets):
            out, stop = self.run_it(
                "claim", self.key("me"), name, secret.hex(), "--force", "--wait", 0
            )
            self.assertNotIn("insufficient", f"{out}{stop}")
        self.assertEqual(len(self.nodes[0].pool.payments()), 2)

    def test_a_block_that_comes_while_the_wallet_looks(self):
        """Seen between real machines, 5 times in 36: the payment before had
        just been mined, and the wallet said that no node would take it."""
        self.block([], self.addr("maker"), 3)
        self.block([self.signed("maker", outputs=((self.addr("me"), 300_000),))])

        def go(what, *rest):
            node, real, came = self.nodes[0], self.nodes[0].handle_post, []

            def post(path, *more, **how):
                if path == "/tx" and not came:
                    came.append(1)
                    self.block(node.pool.payments())
                return real(path, *more, **how)

            with mock.patch.object(node, "handle_post", post):
                return self.run_it(what, self.key("me"), *rest, *self.FEE[:2], "--allow-high-fee")

        to = cli.format_address(self.addr("maker"))
        self.assertIsNone(self.run_it("send", self.key("me"), to, 10_000, *self.FEE)[1])
        out, stop = go("send", to, 20_000)
        self.assertIsNone(stop, out)
        self.assertEqual([t.nonce for t in self.nodes[0].pool.payments()], [1])
        self.assertIn("is settled: it was mined", out)
        with mock.patch.object(
            self.nodes[0],
            "handle_post",
            lambda *a, **k: (400, {"error": "nonce outside the accepted window"}),
        ):
            self.assertIn(
                "the node will not take it now",
                self.run_it("send", self.key("me"), to, 30_000, *self.FEE)[1],
            )

    def test_that_a_dearer_one_pushes_out_what_waits_behind_it_is_said(self):
        self.block([], self.addr("maker"), 3)
        self.block([self.signed("maker", outputs=((self.addr("me"), 300_000),))])
        for amount in (100_000, 190_000):
            self.assertIsNone(
                self.run_it(
                    "send",
                    self.key("me"),
                    cli.format_address(self.addr("maker")),
                    amount,
                    *self.FEE,
                )[1]
            )
        out, stop = self.run_it("bump", self.key("me"), 0, "--fee", 20_000, "--allow-high-fee")
        self.assertIsNone(stop)
        self.assertIn("nodes let go of payment number 1", out)


class Held(unittest.TestCase):
    def test_the_price_of_an_hour_ago_whatever_is_in_the_blocks(self):
        """A trade asks what the price was up to 60 blocks ago, by proof. With
        full blocks those balances were let go, and nobody could trade."""
        chain = chain_module.Chain(Params(name="held", difficulty_bits=4))
        state, who = chain.state().copy(), itertools.cycle(
            [n.to_bytes(32, "big") for n in range(1, 30_000)]
        )
        for height in range(1, 121):
            state = state.copy()
            for _ in range(64 * 33):
                state[next(who)] = (height, height)
            name = (10**6 + height).to_bytes(32, "big")
            chain.main.append(name)
            chain._remember(name, height, state)
        for ago in cli.LOOK_BACK:
            self.assertIsNotNone(chain.held(chain.main[chain.height - ago]), ago)


for made, base in (
    (SmallLocks, test_wallet.SwapTool),
    (Pages, test_explore.ExploreTests),
    (Judge, test_twentieth_review.NodeReader),
):
    for name in dir(base):
        if name.startswith("test_") and name not in vars(made):
            setattr(made, name, None)  # those run where they are written
del made, base

if __name__ == "__main__":
    unittest.main()
