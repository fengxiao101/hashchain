"""The fourteenth review, played again. Each attack loses.

The wallet's half runs the real commands against real nodes in one process,
with a clock and an arrival of blocks that the test controls."""

import contextlib
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import files, light, net, sig, wallet
from hashchain import node as node_module
from hashchain.chain import (
    CLAIM,
    LOCK,
    REFUND,
    ZERO_HASH,
    CannotCheck,
    Tx,
    address,
    escrow_key,
    mine,
)
from hashchain.encoding import H
from hashchain.node import Node
from .helpers import cli, patched
from tests.helpers import Clock
from tests.test_always import fast_signatures
from tests.test_pool import MINER, Base, addr

SECRET = bytes(range(32))
AMOUNT = 1_000_000


class Lab(unittest.TestCase):
    P = cli.cli_params("lab", 4, 10)

    def setUp(self):
        fast_signatures(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.now = folder.name, [self.P.genesis_time + 1000]
        self.nodes = [Node(self.P, clock=self.clock) for _ in range(2)]
        self.mood, self.on_nap, self.shown = [None, None], None, []  # shown: (node, height) of each
        self.last = None  # of the blocks that come by themselves
        for target, name, what in (
            (wallet, "http_json", self.http),
            (files, "to_disk", lambda fd: None),
            (files, "folder_to_disk", lambda path: None),
            (wallet, "steady", lambda: self.now[0]),
            (cli, "steady", lambda: self.now[0]),
            (wallet, "time", mock.Mock(time=lambda: self.now[0], sleep=self.nap)),
            (cli, "time", mock.Mock(time=lambda: self.now[0], sleep=self.nap)),
            (light, "time", mock.Mock(time=lambda: self.now[0])),
        ):
            patch = (patched if target in (wallet, cli) else mock.patch.object)(target, name, what)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.dict(os.environ, {"HASHCHAIN_HOME": os.path.join(self.folder, "home")})
        patch.start()
        self.addCleanup(patch.stop)

    # ---- the world ----

    @property
    def chain(self):
        return self.nodes[0].chain

    def clock(self):
        self.now[0] += 0.001
        return int(self.now[0])

    def nap(self, seconds):
        self.now[0] += max(0.01, seconds)
        if self.on_nap:
            self.on_nap()

    def http(self, method, url, payload=None, limit=None, connected=None, **_):
        i, path = int(url.split("//n")[1][0]), "/" + url.split("/", 3)[3]
        if connected is not None:
            if self.mood[i]:
                self.mood[i]("CONNECT", path, payload)  # may raise: nobody is there
            connected()
        if self.mood[i]:
            reply = self.mood[i](method, path, payload)  # may raise, answer, or let it through
            if reply is not None:
                return reply
        if payload and SECRET.hex() in payload.get("tx", ""):
            self.shown.append((i, self.chain.height))
        return (
            self.nodes[i].handle_get(path)
            if method == "GET"
            else self.nodes[i].handle_post(path, payload)
        )

    def key(self, name):
        path = os.path.join(self.folder, name)
        open(path, "a").close()
        return path

    def addr(self, name):
        return address(*sig.public_key(self.key(name)))

    def block(self, txs=None, miner=MINER, count=1, wait=10):
        for _ in range(count):
            self.now[0] += wait
            block = mine(
                self.chain.build_block(
                    miner, self.nodes[0].pool.payments() if txs is None else txs
                ),
                0,
                10**7,
            )
            for n in self.nodes:
                self.assertTrue(n.submit_block(block, relay=False))
        return block

    def blocks_come(self, txs=None):
        """Every ten seconds of waiting, one more."""
        self.last = self.now[0] if self.last is None else self.last
        while self.now[0] - self.last >= 10:
            self.last += 10
            self.block(txs, wait=0)

    def signed(self, who, action=(), outputs=(), fee=900, expires=0):
        key = self.key(who)
        tx = Tx(
            self.P.chain_id,
            1,
            sig.public_key(key)[1],
            self.chain.account(self.addr(who))[1],
            fee,
            tuple(outputs),
            b"",
            tuple(action),
            expires,
        )
        return replace(tx, sig=sig.sign(key, tx.signing_message()))

    def run_it(self, *argv, stranger=False, trust=True):
        wallet._noted[:] = [0.0] * len(wallet._noted)  # each run is a program of its own
        out, stop = io.StringIO(), None
        argv = ["hashchain", "--network", "lab", "--bits", "4", "--memory", "0", *map(str, argv)]
        argv += (["--trust-node", "http://n0"] if trust else []) + (
            ["--node", "http://n1"] if stranger else []
        )
        with mock.patch("sys.argv", argv), contextlib.redirect_stdout(out):
            try:
                cli.main()
            except SystemExit as error:
                stop = str(error.code)
        return out.getvalue(), stop

    def lock(self, blocks=30):
        """An escrow of the maker's that pays `me`."""
        self.block([], self.addr("me"), 2)
        self.block([], self.addr("maker"), 2)
        lock = self.signed(
            "maker",
            (
                LOCK,
                ZERO_HASH,
                AMOUNT,
                self.addr("me"),
                hashlib.sha256(SECRET).digest(),
                self.chain.height + blocks,
            ),
        )
        self.block([lock])
        self.block([])
        self.escrow, self.deadline = H(b"escrow", lock.txid), lock.action[5]

    def there(self):
        return escrow_key(self.escrow) in self.chain.state()

    def left(self):
        return self.deadline - self.chain.height

    def claim(self, *extra, **how):
        return self.run_it("claim", self.key("me"), self.escrow.hex(), SECRET.hex(), *extra, **how)


class WhoHasTheSecret(Lab):
    """C182 again. "Signed" was taken for "shown": the margin was dropped for
    a secret that nobody had, and it went out for the first time when there
    was one block left."""

    def test_an_interruption_does_not_let_the_secret_out(self):
        """M1a. No attacker: a node that is down, and Ctrl-C."""
        for when in range(1, 12):
            with self.subTest(when):
                self.lock()
                self.shown.clear()
                naps = [0]

                def down(method, path, payload):
                    if method == "POST":
                        raise ConnectionRefusedError(61, "refused")

                def interrupt():
                    naps[0] += 1
                    if naps[0] == when:
                        raise KeyboardInterrupt

                self.mood[0], self.on_nap = down, interrupt
                self.assertIn("interrupted", self.claim()[1])
                self.mood[0] = self.on_nap = None
                self.block([], count=self.left() - 1)
                self.assertIn("NOT sent", self.claim()[1])
                self.assertEqual(self.shown, [])
                self.block([], count=3)

    def test_an_interrupted_claim_is_taken_up_again_in_time(self):
        self.lock()

        def down(method, path, payload):
            if method == "POST":
                raise ConnectionRefusedError(61, "refused")

        self.mood[0], self.on_nap = down, mock.Mock(side_effect=KeyboardInterrupt)
        self.claim()
        self.mood[0], self.on_nap = None, self.blocks_come
        out, stop = self.claim()
        self.assertIsNone(stop, out)
        self.assertFalse(self.there())

    def test_a_node_too_busy_to_look_has_not_seen_it(self):
        """M1b: whoever fills the node's places from outside chose when the
        wallet would call the secret out."""

        def silent():
            raise OSError("no answer")

        for answer in (
            lambda: (503, {}),
            lambda: (503, {"error": "cannot check signatures"}),
            silent,
        ):
            self.lock()
            self.shown.clear()

            def busy(method, path, payload):
                if method == "POST" and self.left() > 1:
                    return answer()

            self.mood[0], self.on_nap, self.last = busy, lambda: self.blocks_come([]), None
            out, stop = self.claim()
            self.assertNotIn("SECRET IS OUT", out + stop)
            self.assertEqual(self.shown, [], "shown when too little time was left")
            self.mood[0] = self.on_nap = None
            self.block([], count=3)

    def test_an_empty_503_is_an_answer(self):
        """What a full node sends has no body; it was read as silence."""
        server = net.make_server("127.0.0.1", 0, lambda path: (200, {}), lambda *a: (200, {}))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with mock.patch.object(net, "MAX_FROM_HERE", 0):
            url = f"http://127.0.0.1:{server.server_address[1]}/tx"
            self.assertEqual(net.http_json("GET", url), (503, {}))

    def test_the_users_own_node_says_no(self):
        """L1: the secret then went to strangers, who had no better use for it."""
        self.lock()
        self.mood[0] = lambda method, path, payload: (
            (400, {"error": "full"}) if method == "POST" else None
        )
        out, stop = self.claim("--wait", 0, stranger=True)
        self.assertIn("still yours alone", stop)
        self.assertEqual(self.shown, [])
        self.mood[0] = None
        out, stop = self.claim("--wait", 0, stranger=True)
        self.assertIsNone(stop, out)
        self.block()
        self.assertFalse(self.there())

    def test_the_margin_is_not_spent_on_a_node_that_hangs(self):
        """L5: three waits of twenty seconds came after the last look at
        the clock."""
        self.lock()
        self.block([], count=self.left() - 8)

        def hangs(method, path, payload):
            if method == "POST":
                self.now[0] += 19
                raise OSError("no answer")

        self.mood[0] = hangs
        out, stop = self.claim("--wait", 0, stranger=True)
        self.assertIn("asking your own node took too long", stop)
        self.assertEqual(self.shown, [])

    def test_nothing_else_gives_it_out(self):
        """Any command that sends gives out again what waits. Not this."""
        self.lock()

        def silent(method, path, payload):
            if method == "POST":
                raise OSError("no answer")

        self.mood[0] = silent
        self.assertIn("it may have it", self.claim("--wait", 0)[1])
        self.mood[0] = None
        me, shop = self.key("me"), cli.format_address(bytes([9]) * 32)
        for argv in (("send", me, shop, 5000), ("bump", me, 0)):
            self.assertIn("still yours", self.run_it(*argv)[1])
        self.assertEqual(self.shown, [])
        out, stop = self.run_it("cancel", me, 0)
        self.assertIsNone(stop, out)
        self.block()
        self.assertEqual(self.shown, [])
        out, stop = self.claim("--wait", 0)
        self.assertIsNone(stop, out)
        self.block()
        self.assertFalse(self.there())


class OnceItIsOut(Lab):
    def test_a_slow_block_does_not_end_it(self):
        """M2: "no block could take the claim", by the clock. Three could."""
        self.lock()
        old, phase = self.signed("me", outputs=((bytes([9]) * 32, 5000),), fee=9000), ["quiet"]

        def nap():
            if phase[0] == "quiet":
                self.last = self.last or self.now[0]
                if self.left() == 4:
                    for n in self.nodes:
                        n.pool.clear()
                    self.block([old], wait=0)  # takes the claim's number
                    self.now[0] += 60  # and the next is slow
                    phase[0], self.last = "slow", self.now[0]
                    return
                self.blocks_come([])
            elif self.now[0] - self.last > 20:
                self.blocks_come()

        self.on_nap = nap
        out, stop = self.claim()
        self.assertEqual(phase, ["slow"])
        self.assertIsNone(stop, out)
        self.assertFalse(self.there())

    def test_a_full_disk_or_a_key_that_will_not_sign_does_not_end_it(self):
        """M3: one local error, just as it had to be signed again."""
        for trouble in ("disk", "openssl", "view"):
            with self.subTest(trouble):
                self.lock()
                old, state = self.signed("me", outputs=((bytes([9]) * 32, 5000),), fee=9000), {
                    "left": 0,
                    "did": 0,
                }
                self.last = None

                def nap():
                    self.last = self.last or self.now[0]
                    if self.shown and not state["did"]:
                        for n in self.nodes:
                            n.pool.clear()
                        self.block([old], wait=0)
                        state.update(did=1, left=3)
                        self.last = self.now[0]
                    self.blocks_come()

                self.shown.clear()
                self.on_nap = nap
                real_save, real_sign, real_view = files.replace, sig.sign, light.LightClient.save

                def failing(real, error):
                    def call(*args, **kwargs):
                        if state["left"]:
                            state["left"] -= 1
                            raise error
                        return real(*args, **kwargs)

                    return call

                full = OSError(28, "No space left on device")
                with mock.patch.object(
                    *{
                        "disk": (files, "replace", failing(real_save, full)),
                        "openssl": (
                            sig,
                            "sign",
                            failing(real_sign, sig.SignatureError("signing failed")),
                        ),
                        "view": (light.LightClient, "save", failing(real_view, full)),
                    }[trouble]
                ):
                    out, stop = self.claim()
                self.assertEqual(state, {"left": 0, "did": 1})
                self.assertIsNone(stop, out)
                self.assertFalse(self.there())
                self.on_nap = None

    def test_a_node_back_from_a_restart_without_its_chain(self):
        """L2: "trying again while there is time" ended with 58 blocks to go."""
        for back in ("empty", "stale"):
            with self.subTest(back):
                self.lock(60)
                fresh, began, phase = Node(self.P, clock=self.clock), [None], ["down"]
                self.last = None

                def mood(method, path, payload):
                    if phase[0] == "down" and method == "POST":
                        phase[0], began[0] = "gone", self.now[0]
                    if phase[0] == "gone":
                        raise ConnectionRefusedError(61, "refused")
                    if phase[0] == "empty":
                        return (
                            fresh.handle_get(path)
                            if method == "GET"
                            else fresh.handle_post(path, payload)
                        )

                def nap():
                    if began[0] and self.now[0] - began[0] > 8 and phase[0] == "gone":
                        phase[0] = back
                        if back == "stale":  # it kept its chain, but nothing new for a while
                            self.now[0] += 320
                    if began[0] and self.now[0] - began[0] > (30 if back == "empty" else 340):
                        phase[0] = "ok"
                        self.blocks_come() if self.last else setattr(self, "last", self.now[0])

                self.mood[0], self.on_nap = mood, nap
                out, stop = self.claim()
                self.assertEqual(phase, ["ok"])
                self.assertIsNone(stop, out)
                self.assertFalse(self.there())
                self.mood[0] = self.on_nap = None

    def test_a_claim_is_given_out_for_as_long_as_it_can_be_mined(self):
        """L4: once the blocks known at the start were no longer held, it was
        never given out again, and never called over."""
        with mock.patch.object(light, "KEEP", 40):
            self.lock(150)
            self.on_nap = lambda: self.blocks_come([])
            out, stop = self.claim()
        self.assertIn("it never will be", stop)
        self.assertGreater(max(height for _, height in self.shown), self.deadline - 3)
        self.assertLess(self.chain.height, self.deadline + 14)

    def test_the_claim_comes_before_what_it_waits_behind(self):
        """L6: 280 seconds were spent on strangers first."""
        self.lock(60)
        me, shop = self.key("me"), cli.format_address(bytes([9]) * 32)
        for i in range(8):
            self.assertIsNone(self.run_it("send", me, shop, 5000 + i)[1])
        self.assertIsNone(self.claim("--wait", 0, "--force")[1])
        self.nodes[0].pool.clear()
        first = []

        def slow(method, path, payload):
            if method == "POST":
                self.now[0] += 5
                raise OSError("no answer")

        def own(method, path, payload):
            if method == "POST":
                first.append((self.now[0], SECRET.hex() in payload["tx"]))

        self.mood[:] = own, slow
        began = self.now[0]
        self.claim("--wait", 0, stranger=True)
        self.assertTrue(first[0][1], "something else was offered first")
        self.assertLess(self.now[0] - began, 60)

    def test_as_deep_as_was_asked_for(self):
        """L9: it ended well, one block deep."""
        self.lock()
        self.assertIsNone(self.claim("--wait", 0)[1])
        self.block()
        self.on_nap = self.blocks_come
        out, stop = self.claim("--wait-confirmations", 6)
        self.assertIsNone(stop, out)
        self.assertIn("6 deep", out)

    def test_a_refund_that_somebody_else_sent(self):
        """L10: "it may still be mined", of an escrow long sent back."""
        self.lock(5)
        self.block([], self.addr("carol"), 1)
        self.block([], count=6)
        theirs = self.signed("carol", (REFUND, self.escrow), fee=9000)

        def nap():
            self.last = self.last or self.now[0]
            self.blocks_come([theirs] if self.there() else [])

        self.on_nap = nap
        out, stop = self.run_it("refund", self.key("maker"), self.escrow.hex(), "--wait", 200)
        self.assertIsNone(stop, out)
        self.assertIn("sent back: another refund of this escrow", out)


class TheClock(Lab):
    def test_a_tip_dated_ahead_does_not_hide_blocks_kept_back(self):
        """L3. Its time is its miner's word, and may be two minutes off."""
        for ahead in (0, 60, 118):
            with self.subTest(ahead):
                self.lock()
                self.now[0] += 10
                draft = self.chain.build_block(MINER, [])
                dated = mine(
                    replace(
                        draft, header=replace(draft.header, timestamp=int(self.now[0]) + ahead)
                    ),
                    0,
                    10**7,
                )
                for n in self.nodes:
                    self.assertTrue(n.submit_block(dated, relay=False))
                self.now[0] += 100  # ten blocks go by, and are kept back
                client = wallet.open_view(self.P, wallet.Nodes(["http://n0"]), ["http://n0"], True)
                self.assertGreaterEqual(
                    wallet.likely_now(client, self.P), self.chain.height + 10 - 1
                )
                self.now[0] += 50  # and five more while we were busy
                self.assertGreaterEqual(
                    wallet.likely_now(client, self.P), self.chain.height + 15 - 1
                )

    def test_one_long_pause_is_not_many_blocks(self):
        self.block([], count=5)
        self.block([], wait=86_400)
        client = wallet.open_view(self.P, wallet.Nodes(["http://n0"]), ["http://n0"], True)
        self.assertLessEqual(wallet.likely_now(client, self.P), self.chain.height + 12)
        self.block([], count=3)
        client = wallet.open_view(self.P, wallet.Nodes(["http://n0"]), ["http://n0"], True)
        self.assertLessEqual(wallet.likely_now(client, self.P), self.chain.height + 1)


class OneSecretForTwo(Lab):
    def test_what_one_claim_showed_is_out_for_the_other(self):
        """Random world 1162. Two escrows open with one secret, as when a
        swap is paid in two parts; the second claim still kept it."""
        self.lock(60)
        first = self.escrow
        self.lock(60)
        self.assertIsNone(
            self.run_it("claim", self.key("me"), first.hex(), SECRET.hex(), "--wait", 0)[1]
        )
        self.block()
        self.block([], count=self.left() - 2)
        out, stop = self.claim("--wait", 0)  # two blocks left: too late for a secret, not for this
        self.assertIsNone(stop, out)
        self.block()
        self.assertFalse(self.there())

    def test_mined_though_the_answer_was_lost(self):
        """Random world 10805: "the secret was NOT sent", said the wallet,
        when the claim had been mined."""
        self.lock()

        def lost(method, path, payload):
            if method == "POST":
                self.nodes[0].handle_post(path, payload)
                raise OSError("the answer was lost")

        self.mood[0] = lost
        self.assertIn("it may have it", self.claim("--wait", 0)[1])
        self.mood[0] = None
        self.block()
        out, stop = self.claim("--wait", 0)
        self.assertIsNone(stop, out)
        self.assertIn("claimed already", out)


class TheRecord(Lab):
    def paid(self, blocks):
        self.block([], self.addr("me"), 2)
        self.shop = cli.format_address(bytes([9]) * 32)
        self.assertIsNone(self.run_it("send", self.key("me"), self.shop, 5000)[1])
        self.block()
        self.block([], count=blocks)
        self.run_it("pending", self.key("me"))
        return self.key("me") + ".sent"

    def test_a_flipped_digit_in_what_was_paid(self):
        """L8: nobody noticed, and a repeat was paid twice."""
        path = self.paid(1)
        whole = open(path).read()
        self.assertIn('"settled"', whole)
        at = whole.index('"tx": "') + 7
        for where in (
            at + 150,
            at + 400,
            whole.index('"asked": ') + 9,
            whole.index('"since": ') + 9,
        ):
            digit = "1" if whole[where] != "1" else "2"
            with open(path, "w") as f:
                f.write(whole[:where] + digit + whole[where + 1 :])
            self.assertIn("is damaged", self.run_it("send", self.key("me"), self.shop, 5000)[1])

    def test_a_busy_account_does_not_outgrow_its_record(self):
        """L7: signatures of what was paid long ago filled it, until it could
        not be read back and was called damaged."""
        path = self.paid(wallet.FAR_DEPTH - 2)
        self.assertGreater(os.path.getsize(path), 15_000)  # may still be undone: kept whole
        self.block([], count=5)
        self.run_it("pending", self.key("me"))
        self.assertLess(os.path.getsize(path), 2_000)
        self.assertIn("already on record", self.run_it("send", self.key("me"), self.shop, 5000)[1])

    def test_a_record_too_large_to_read_back_is_not_written(self):
        self.block([], self.addr("me"), 2)
        with patched(wallet, "MAX_RECORD", 10_000):
            shop = cli.format_address(bytes([9]) * 32)
            self.assertIn("grow past", self.run_it("send", self.key("me"), shop, 5000)[1])
        self.assertEqual(len(self.nodes[0].pool), 0)

    def test_a_second_lock_is_shown_whole(self):
        """L11: the co-signer saw an id where an amount should be."""
        lock = Tx(
            self.P.chain_id,
            1,
            bytes(32),
            0,
            900,
            (),
            b"",
            (LOCK, ZERO_HASH, 5555, bytes([9]) * 32, b"h" * 32, 77),
        )
        text = wallet.describe(lock)
        for part in (
            "5555 coin",
            cli.format_address(bytes([9]) * 32),
            "block 77",
            (b"h" * 32).hex(),
            "escrow id",
        ):
            self.assertIn(part, text)


class TheTip(Base):
    def rivals(self, n):
        """Two blocks on the same parent, the one with the lower hash first."""
        return sorted(
            (mine(n.chain.build_block(addr(100 + i), []), 0, 10**7) for i in range(2)),
            key=lambda b: b.hash,
        )

    def test_a_rival_block_does_not_stop_the_miners(self):
        """HIGH. The newest of two at one height was kept, by hash; the
        tip's own balances went, and with them every block on top of it."""
        for order in (1, -1):
            with (
                self.subTest(order),
                tempfile.TemporaryDirectory() as folder,
                mock.patch.object(chain_module, "STATE_CHECKPOINT", 8),
                mock.patch.object(chain_module, "PINNED_BUDGET", 1),
            ):
                n = self.node(1, folder)
                while n.chain.height % 8 != 7:
                    self.block(n)
                for block in self.rivals(n)[::order]:
                    self.assertTrue(n.submit_block(block))
                    self.assertIsNotNone(n.chain.held(n.chain.tip))
                height = n.chain.height
                self.assertTrue(n.submit_block(mine(n.chain.build_block(MINER, []), 0, 10**7)))
                self.assertEqual(n.chain.height, height + 1)
                n.stop()
                n = self.node(0, folder)
                self.assertTrue(n.submit_block(mine(n.chain.build_block(MINER, []), 0, 10**7)))
                n.stop()

    def test_a_block_on_the_tip_is_taken_whatever_is_in_memory(self):
        n = self.node(3)
        block = mine(n.chain.build_block(MINER, []), 0, 10**7)
        for h in [h for h, at in n.chain._pinned_at.items() if at > 0]:
            n.chain._unpin(h)
        n.chain._recent.clear(), n.chain._writes.clear()
        n.chain._written = 0
        self.assertIsNone(n.chain.held(n.chain.tip))
        self.assertTrue(n.submit_block(block))

    def test_looking_at_old_blocks_does_not_push_the_tip_out(self):
        n = self.node(1)
        with (
            mock.patch.object(chain_module, "STATE_CACHE", 3),
            mock.patch.object(chain_module, "STATE_ALWAYS", 2),
        ):
            for _ in range(12):
                self.block(n)
            for block_hash in n.chain.main[:-1] * 2:
                n.chain.state(block_hash)
                self.assertIsNotNone(n.chain.held(n.chain.tip))


class TheDisk(Base):
    def test_damage_that_reached_the_records_around_the_block(self):
        """2 of the review: the block was mended and not the bytes before it;
        all was called well, and the next start lost the chain from there."""
        with tempfile.TemporaryDirectory() as folder:
            n, other = self.node(1, folder), self.node(1)
            for _ in range(20):
                other.submit_block(self.block(n), relay=False)
            store, victim = n._store, n.chain.main[10]
            offset, size = store.where(victim)
            before, after = (store.where(n.chain.main[h]) for h in (9, 11))
            # into the one before and the one after
            begin, end = (before[0] + before[1] - 5, after[0] + 5)
            with open(os.path.join(folder, "blocks.dat"), "r+b") as f:
                f.seek(0, 2)
                length = f.tell()
                f.seek(begin)
                f.write(b"\xaa" * (end - begin))
            store._cache.clear()
            self.assertEqual(n.handle_get(f"/block/raw/{victim.hex()}")[0], 503)
            url = f"http://127.0.0.1:{other.start()}"
            n._sync_round(url)
            self.assertEqual(n._damaged, {n.chain.main[9], n.chain.main[11]})
            self.assertIsNotNone(n.last_disk_error, "reported as well, with two still damaged")
            n._try_disk(lambda: None)
            self.assertIsNotNone(n.last_disk_error, "something else was written, and hid it")
            n._sync_round(url)
            self.assertEqual((n._damaged, n.last_disk_error), (set(), None))
            n.stop()
            n = self.node(0, folder)
            self.assertEqual((n.chain.height, n._store.skipped), (other.chain.height, 0))
            self.assertEqual(os.path.getsize(os.path.join(folder, "blocks.dat")), length)
            n.stop()


class Peers(Base):
    def pair(self):
        clock = Clock()
        ours, theirs = self.node(0), self.node(0)
        for n in (ours, theirs):
            n.chain._clock = clock
        return ours, theirs, clock

    def test_a_peer_whose_chain_joins_nowhere_is_left_to_rest(self):
        """3 of the review: seventeen fat answers a round, for ever, and it
        was still called good."""
        n = self.node(5)
        stranger = Node(n.params)
        self.addCleanup(stranger.stop)
        junk = n.chain.headers[n.chain.tip]
        false = replace(junk, prev=b"\x99" * 32).encode().hex()
        stranger.handle_get = lambda path: (
            (200, {"headers": [false] * 5})
            if path.startswith("/headers")
            else (200, {"chain_id": n.params.chain_id.hex(), "work": str(10**30)})
        )
        url = f"http://127.0.0.1:{stranger.start()}"
        self.assertIs(n._sync_round(url), False)
        self.assertIsNone(n._sync_round(url), "asked again at once")

    def test_an_answer_with_headers_is_not_megabytes(self):
        n, big = self.node(5), self.node(0)
        big.handle_get = lambda path: (
            (200, {"headers": [], "x": "a" * 2_000_000})
            if path.startswith("/headers")
            else (200, {"chain_id": n.params.chain_id.hex(), "work": str(10**30)})
        )
        url = f"http://127.0.0.1:{big.start()}"
        with self.assertRaisesRegex(ValueError, "too large"):
            n._peer_headers(url, 1)

    def test_our_own_trouble_is_not_the_peers_fault(self):
        """4 of the review: a full disk was reported to nobody, and honest
        peers were left alone and forgotten."""
        n, other = self.node(0), self.node(6)
        url = f"http://127.0.0.1:{other.start()}"
        for error, where in (
            (OSError(28, "No space left on device"), "last_disk_error"),
            (CannotCheck("no OpenSSL here"), "last_check_error"),
        ):
            with self.subTest(where), mock.patch.object(node_module, "SYNC_FREE_HEADERS", 2):
                with mock.patch.object(n.chain, "add_block", side_effect=error):
                    self.assertIs(n._sync_round(url), True)
                self.assertRegex(getattr(n, where), "No space|no OpenSSL")
                self.assertEqual(n._rests, {})
        self.assertIs(n._sync_round(url), True)
        self.assertEqual(n.chain.tip, other.chain.tip)


if __name__ == "__main__":
    unittest.main()
