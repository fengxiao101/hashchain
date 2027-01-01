"""The address that looks right: a thief makes one that shares its ends with an
address that the user pays, and waits for it to be copied."""

import json
import os
import random
import shutil
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import net, people, sig, wallet
from hashchain.chain import (
    ASK,
    LOCK,
    MULTI_SUITE,
    TRANSFER,
    ZERO_HASH,
    Tx,
    address,
    encode_multi_sig,
    encode_policy,
    verify_tx,
)
from hashchain.node import Node
from hashchain.wallet import show_address

from .helpers import cli, key, patched
from .test_wallet import BASE, PARAMS, mine_on, run


def lookalike(addr: bytes, first: int, last: int, seed: int = 1) -> bytes:
    """As a thief makes one: a shared account of 1 of 2, with a key of the thief's and any number in
    place of the other."""
    want, rng, mine = show_address(addr), random.Random(seed), key("bob")
    head = bytes([1, 2])
    while True:
        policy = encode_policy(
            1, [(mine.suite, mine.pub), (1, rng.randbytes(sig.SUITES[1].pk_len))]
        )
        assert policy.startswith(head)
        a = address(MULTI_SUITE, policy)
        text = show_address(a)
        if text[:first] == want[:first] and text[len(text) - last :] == want[len(want) - last :]:
            return a


def changed(addr: bytes, at: int) -> bytes:
    return addr[:at] + bytes([addr[at] ^ 1]) + addr[at + 1 :]


class PeopleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shop = os.urandom(32)
        # (3 more characters at each end take the thief seconds, and this test too long)
        cls.false = lookalike(cls.shop, 2, 2)

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.home)
        for patch in (
            mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.home, "home")),
            mock.patch.object(people, "ENDS", 4),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.path = os.path.join(self.home, "home", people.FILE)
        people._told.clear()
        people._wrong.clear()
        # (a copy: its record of payments is this test's alone)
        self.alice = os.path.join(self.home, "alice.pem")
        shutil.copy(key("alice").file, self.alice)

    def say(self, *words, compared=False):
        out, stop = run(*words, base=BASE + (["--compared"] if compared else []), trust=False)
        return out + (stop or ""), stop is None

    def test_how_cheap_it_is(self):
        """For the plan: a try is one hash. (Loose, since other things run on this machine.)"""
        start = time.time()
        lookalike(self.shop, 1, 1, seed=2)
        self.assertLess(time.time() - start, 5)

    def test_what_is_alike(self):
        a = "2db671f9" + "5" * 56 + "719b5c1e"
        ends = people._ends
        with mock.patch.object(people, "ENDS", 5):
            for b, alike, much in (
                ("2db671f9" + "6" * 56 + "719b5c1e", True, True),
                ("2db67" + "0" * 67, True, False),
                ("0" * 67 + "b5c1e", True, False),
                ("2db671" + "0" * 66, True, True),
                ("0" * 66 + "9b5c1e", True, True),
                ("2db6" + "0" * 68, False, False),
                ("2db0" + "0" * 66 + "1e", True, False),
                ("2db0" + "0" * 67 + "e", False, False),
                ("2db07a5c" + "5" * 56 + "69fee71e", True, False),  # one that the reviewer made
                ("0db671f0" + "0" * 56 + "01900000", True, False),
                ("0db671f0" + "0" * 56 + "019b0000", True, True),
                ("0db671f0" + "0" * 56 + "01000000", False, False),
            ):
                for more in (0, 1):
                    self.assertEqual(
                        people.alike(ends(a), ends(b), more), much if more else alike, b
                    )
                    self.assertEqual(
                        people.alike(ends(b), ends(a), more), much if more else alike, b
                    )
            rng = random.Random(3)
            some = [rng.getrandbits(64) for _ in range(300)]
            # chance seldom does it (45,000 pairs)
            self.assertLess(sum(people.alike(x, y) for x in some for y in some if x < y), 5)

    def test_whoever_knows_many_is_not_stopped_all_the_time(self):
        """A shop that pays thousands: some of them are alike by chance. (Who paid them before
        without trouble must be able to go on.)"""
        some = [os.urandom(32) for _ in range(1000)]
        with mock.patch.object(people, "ENDS", 5):
            people.learn(some)
            # (1.2 are to be expected, and 10 or so by the rule for few)
            self.assertLess(sum(people.known(a)[2] is not None for a in some), 6)
            start = time.time()
            for a in some[:200]:
                people.who(a)
            self.assertLess(time.time() - start, 3)

    def test_names(self):
        said, good = self.say("name-add", "Bob", show_address(self.shop))
        self.assertTrue(good, said)
        self.assertIn(f"@bob  {show_address(self.shop)}", self.say("names")[0])
        self.assertEqual(people.of("bob"), people.of("BOB"))
        self.assertIn(
            "is " + show_address(self.shop) + " already",
            self.say("name-add", "@bob", show_address(os.urandom(32)))[0],
        )
        self.assertIn(
            "called @bob already", self.say("name-add", "rob", show_address(self.shop))[0]
        )
        self.assertIn(
            "called @bob already",
            self.say("name-add", "rob", show_address(self.shop), compared=True)[0],
        )
        for bad in ("", "-x", "a b", "x" * 33, "b\u043eb", "x\x1b[2J"):
            self.assertIn(
                "a name is made of", self.say("name-add", "--", bad, show_address(self.shop))[0]
            )
        said, good = self.say("name-add", "rob", show_address(self.false))
        self.assertFalse(good)
        self.assertIn("looks like @bob, and is another", said)
        self.assertTrue(self.say("name-add", "rob", show_address(self.false), compared=True)[1])
        # to correct a name is just when somebody was fooled
        said, good = self.say("name-add", "bob", show_address(self.false))
        # (@rob is the false one by now, and was compared)
        self.assertIn("is " + show_address(self.shop) + " already", said)
        self.say("name-forget", "rob")
        self.assertIn(
            "looks like @bob, and is another",
            self.say("name-add", "bob", show_address(self.false))[0],
        )
        self.assertEqual(self.say("name-forget", "@bob")[0], "forgotten\n")
        said, good = self.say("name-add", "bob", show_address(self.false))
        self.assertFalse(good)
        self.assertIn("looks like one that you have paid or used", said)
        self.assertIn("nobody is called @bob", self.say("name-forget", "bob")[0])
        self.assertIn(
            "nobody is called @bob", self.say("balance", "@bob", "--node", "http://127.0.0.1:1")[0]
        )

    def test_every_way_to_pay_stops(self):
        """Nothing is asked of a node, and nothing is written: it stops before."""
        self.say("name-add", "shop", show_address(self.shop))
        with open(self.path) as f:
            before = f.read().split('"keys"')[0]
        false, node, i = show_address(self.false), ["--node", "http://127.0.0.1:1"], "ab" * 32
        policy = encode_policy(
            1, [(key("alice").suite, key("alice").pub), (key("bob").suite, key("bob").pub)]
        ).hex()
        k = self.alice
        ways = [
            ["send", k, false, 5],
            ["send", k, false, "all"],
            ["send", k, show_address(self.shop), 5, false, 5],
            ["send", k, false, 5, "--token", i],
            ["lock", k, false, 5, "--hash", i, "--blocks", 60],
            ["vault-new", k, 5, "--rescue", false],
            ["vault-ask", k, i, 5, false],
            ["multisig-draft", policy, os.path.join(self.home, "d"), false, 5],
        ]
        with mock.patch.object(net, "http_json", side_effect=AssertionError("asked")):
            for way in ways:
                said, good = self.say(*way, *(node if way[0] != "multisig-draft" else ()))
                self.assertFalse(good)
                self.assertIn("looks like @shop, and is another", said, way)
                self.assertIn(false, said)
                self.assertIn(show_address(self.shop), said)
            there = sorted(os.listdir(os.path.dirname(self.path)))
            for show in (
                ["status"],
                ["balance", false],
                ["history", show_address(self.shop)],
                ["pool", i],
                ["token-balance", i, show_address(self.shop)],
            ):
                said, good = self.say("--notary", false, *show, *node)
                self.assertFalse(good, show)
                self.assertIn("looks like @shop, and is another", said, show)
            # (and it was not taken for a notary first)
            self.assertEqual(sorted(os.listdir(os.path.dirname(self.path))), there)
        with open(self.path) as f:
            self.assertEqual(f.read().split('"keys"')[0], before)
        with mock.patch.object(net, "http_json", side_effect=OSError("away")):
            said, _ = self.say(*ways[0], *node, compared=True)
        self.assertNotIn("looks like", said)
        self.assertIn("127.0.0.1:1", said)  # it went on

    def chain(self):
        node = Node(PARAMS)
        self.addCleanup(node.stop)
        url = f"http://127.0.0.1:{node.start()}"
        mine_on(node, key("alice").addr, count=3)
        return node, ["--node", url, "--trust-node", url]

    def test_dust_in_the_history(self):
        """The whole theft: pay the shop, receive dust from the false one, look at the history,
        copy."""
        node, ask = self.chain()
        alice = key("alice")
        said, good = self.say("send", self.alice, show_address(self.shop), 500_000, *ask)
        self.assertTrue(good, said)
        self.assertIn("has not paid this address before", said)
        # (it is on its way. When it is mined, that is kept)
        self.assertEqual(people.load(), ({}, {}))
        self.assertEqual(
            wallet.named_in(self.alice + ".sent", 10**6), {key("alice").addr, self.shop}
        )
        self.assertTrue(people.known(self.shop)[1])
        mine_on(node, alice.addr)
        said, good = self.say("send", self.alice, show_address(self.shop), 500_001, *ask)
        self.assertTrue(good, said)
        self.assertNotIn("before", said)  # it is known now
        mine_on(node, alice.addr)
        event = mock.Mock(
            what="in", other=self.false, height=2, amount=1, asset=ZERO_HASH, tx=None, escrow=None
        )
        with mock.patch("hashchain.history.read", return_value=([event], [])):
            said, good = self.say("history", show_address(alice.addr), *ask)
        self.assertIn(
            f"{show_address(self.false)} (BEWARE: it looks like one that you have paid or used, "
            "and is another)",
            said,
        )
        said, good = self.say("send", self.alice, show_address(self.false), 500_000, *ask)
        self.assertFalse(good)
        self.assertIn("STOPPED: this address looks like one that you have paid or used", said)
        os.unlink(self.path)  # as in a wallet from before there was this list
        said, good = self.say("send", self.alice, show_address(self.false), 500_000, *ask)
        self.assertFalse(good)
        self.assertIn("STOPPED: this address looks like one in the record", said)
        self.assertEqual(node.pool.payments(), [])
        self.assertTrue(self.say("name-add", "shop", show_address(self.shop))[1])
        self.assertIn(
            f"{show_address(self.shop)} (@shop)",
            self.say("history", show_address(alice.addr), *ask)[0],
        )
        self.assertTrue(self.say("send", self.alice, "@shop", 500_002, *ask)[1])
        self.assertEqual([to for tx in node.pool.payments() for to, _ in tx.outputs], [self.shop])

    def test_whoever_pays_the_user_is_not_known(self):
        """Else the thief could write in the list, and have the true one called the false."""
        node, ask = self.chain()
        self.say("history", show_address(key("alice").addr), *ask)
        self.say("balance", show_address(self.false), *ask)
        self.assertFalse(os.path.exists(self.path))

    def test_the_history_of_a_wallet_that_knows_nobody(self):
        """What the history itself shows as paid is enough to mark the other one."""
        _, ask = self.chain()
        seen = [
            mock.Mock(
                what=what, other=other, height=2, amount=1, asset=ZERO_HASH, tx=None, escrow=None
            )
            for what, other in (("in", self.false), ("out", self.shop))
        ]
        with mock.patch("hashchain.history.read", return_value=(seen, [])):
            said, _ = self.say("history", show_address(key("alice").addr), *ask)
        self.assertIn(
            f"{show_address(self.false)} (BEWARE: it looks like another one here, and is another)",
            said,
        )

    def test_who_signs_for_a_shared_account(self):
        """The draft was written by somebody else, and --yes answers no question of this kind."""
        policy = encode_policy(
            1, [(key("alice").suite, key("alice").pub), (key("bob").suite, key("bob").pub)]
        )

        def signed(to, name):
            draft = os.path.join(self.home, name)
            cli._write_draft(
                draft,
                Tx(PARAMS.chain_id, MULTI_SUITE, policy, 0, 5, ((to, 5 + len(name)),), b"", (), 90),
                {},
                None,
            )
            return self.say(
                "multisig-sign",
                self.alice,
                draft,
                "--yes",
                "--chain-height",
                1,
                "--again",
                "--allow-high-fee",
            )

        said, good = signed(self.shop, "one")
        self.assertTrue(good, said)
        self.assertTrue(people.known(self.shop)[1])
        said, good = signed(self.false, "two")
        self.assertFalse(good)
        self.assertIn("STOPPED: this address looks like one that you have paid or used", said)
        # nor does it depend on a key of one's own
        with patched(cli, "_draft", side_effect=AssertionError("drafted")):
            self.assertIn(
                "STOPPED",
                self.say(
                    "multisig-draft",
                    policy.hex(),
                    os.path.join(self.home, "d"),
                    show_address(self.false),
                    5,
                )[0],
            )

    def test_a_name_for_whom_was_just_paid(self):
        """A reviewer's: the shop was paid, and nothing was kept of that yet. The false one got the
        name, and was paid by it from then on."""
        self.record("bob.pem.sent", (self.shop, "waiting", True))
        dead = ["--node", "http://127.0.0.1:1", "--trust-node", "http://127.0.0.1:1"]
        # (so that the folder is known)
        self.say("send", self.alice, show_address(os.urandom(32)), 5, *dead)
        for state in ("waiting", "settled"):  # (by another key, which was not used since)
            self.record("bob.pem.sent", (self.shop, state, True))
            said, good = self.say("name-add", "shop", show_address(self.false))
            self.assertFalse(good, said)
            self.assertIn(
                f"looks like one in the record {os.path.realpath(self.home)}/bob.pem.sent", said
            )
        os.unlink(self.path)  # nothing is known at all, but the user is where the keys are
        was = os.getcwd()
        self.addCleanup(os.chdir, was)
        os.chdir(self.home)
        self.assertFalse(self.say("name-add", "shop", show_address(self.false))[1])
        said, good = self.say("name-add", "shop", show_address(self.shop))
        self.assertTrue(good)
        self.assertIn("No payment to it is known here", said)  # (by a key that was used, that is)

    def test_files_that_somebody_else_put_there(self):
        """A reviewer's: a key and its record can be planted, both genuine, the thief's own. Whom
        that key paid was known for good, or 2,000 of them pushed everybody else out of the list,
        and the false address was paid."""
        dead = ["--node", "http://127.0.0.1:1", "--trust-node", "http://127.0.0.1:1"]
        keys, work = os.path.join(self.home, "keys"), os.path.join(self.home, "download")
        os.mkdir(keys)
        os.mkdir(work)
        mine = shutil.move(self.alice, keys)
        was = os.getcwd()
        self.addCleanup(os.chdir, was)
        os.chdir(work)
        for file in ("bob.pem", "keys/bob.pem"):  # where the user stands, or beside their key
            self.record("bob.pem.sent", (self.false, "settled", True))
            for end in ("", ".sent"):
                shutil.move(
                    os.path.join(self.home, "bob.pem" + end),
                    os.path.join(work if "/" not in file else keys, "bob.pem" + end),
                )
            self.say("balance", show_address(self.shop), *dead)
            said, _ = self.say("send", mine, show_address(self.shop), 5, *dead)
            # that much they can do, and it says by which file
            self.assertIn("looks like one in the record", said)
            self.assertEqual(people.load(), ({}, {}))
            # so the first payment to it is still asked about
            self.assertFalse(people.known(self.false)[1])
            os.unlink(os.path.join(work if "/" not in file else keys, "bob.pem.sent"))
        self.assertNotIn("looks like", self.say("send", mine, show_address(self.shop), 5, *dead)[0])
        people.learn([self.shop])
        self.record("bob.pem.sent", *((os.urandom(32), "settled", False) for _ in range(300)))
        for end in ("", ".sent"):
            shutil.move(
                os.path.join(self.home, "bob.pem" + end), os.path.join(work, "bob.pem" + end)
            )
        with mock.patch.object(people, "MOST_USED", 3):
            self.assertIn("STOPPED", self.say("send", mine, show_address(self.false), 5, *dead)[0])
            self.assertEqual(list(people.load()[1]), [self.shop])

    def test_a_strangers_record_with_the_right_name(self):
        """A reviewer's: beside the key lay a record with that key's name, and in it one payment by
        a stranger. The false address was paid without a word, and the true one was stopped, also
        when the file was gone."""
        node, ask = self.chain()
        self.record("bob.pem.sent", (self.false, "settled", False))
        os.rename(os.path.join(self.home, "bob.pem.sent"), self.alice + ".sent")
        os.unlink(os.path.join(self.home, "bob.pem"))
        other = show_address(os.urandom(32))
        for turn in range(2):
            self.say("send", self.alice, other, 20_000 + turn, *ask)
            mine_on(node, key("alice").addr)
            self.assertFalse(people.known(self.false)[1])
        # (new, so the first payment to it is asked about)
        self.assertEqual(people.compare([self.false], False), [self.false])
        # (its own payments count)
        self.assertNotIn("before", self.say("send", self.alice, other, 30_001, *ask)[0])
        # What lies there does not stop payments to somebody who was paid.
        people.learn([self.shop])
        self.record("bob.pem.sent", (self.false, "settled", False))
        self.assertNotIn(
            "STOPPED", self.say("send", self.alice, show_address(self.shop), 40_000, *ask)[0]
        )
        self.assertIn("STOPPED", self.say("name-add", "x", show_address(self.false))[0])

    def test_a_record_made_up_in_the_users_own_name(self):
        """A reviewer's: whoever knows the public key can write what they like in that name. Only a
        signature counts."""
        node, ask = self.chain()
        alice, other = key("alice"), show_address(os.urandom(32))
        self.say("send", self.alice, other, 20_000, *ask)
        mine_on(node, alice.addr)
        for state, made_up in (
            ("settled", b""),
            ("waiting", b""),
            ("drafted", b""),
            ("settled", b"s" * len(alice.pay(self.shop, 1, 0).sig)),
        ):
            os.unlink(self.alice + ".sent")
            tx = Tx(PARAMS.chain_id, alice.suite, alice.pub, 0, 1, ((self.false, 5),), made_up)
            with open(self.alice + ".sent", "w") as f:
                json.dump(
                    {
                        "sent": [
                            {
                                "tx": tx.encode().hex() if made_up else tx.body().hex(),
                                "unsigned": not made_up,
                                "state": state,
                                "since": 0,
                                "rivals": [],
                                "at": [1, ""],
                            }
                        ]
                    },
                    f,
                )
            self.say("send", self.alice, other, 20_001, *ask)
            self.assertFalse(people.known(self.false)[1], state)
            os.unlink(self.alice + ".sent")
            people.look(self.alice)
            self.assertIsNone(people.known(self.shop)[2], state)
            self.say("pending", self.alice, *ask)
            mine_on(node, alice.addr)

    def test_a_machine_that_only_drafts_and_sends(self):
        """A reviewer's: there the key is not, and so it never learned whom the shared account had
        paid."""
        policy = encode_policy(
            1, [(key("bob").suite, key("bob").pub), (key("carol").suite, key("carol").pub)]
        )
        node, ask = self.chain()
        mine_on(node, address(MULTI_SUITE, policy), count=2)
        mine_on(node, key("alice").addr, count=2)
        homes = [os.path.join(self.home, name) for name in ("home", "offline")]
        draft, bob = os.path.join(self.home, "draft"), os.path.join(self.home, "usb", "bob.pem")
        os.mkdir(os.path.dirname(bob))
        shutil.copy(key("bob").file, bob)
        said, good = self.say(
            "multisig-draft", policy.hex(), draft, show_address(self.shop), 20_000, *ask
        )
        self.assertTrue(good, said)
        with mock.patch.dict(os.environ, HASHCHAIN_HOME=homes[1]):
            said, good = self.say("multisig-sign", bob, draft, "--yes")
            self.assertTrue(good, said)
        said, good = self.say("multisig-send", draft, *ask)
        self.assertTrue(good, said)
        mine_on(node, key("alice").addr)
        self.say("multisig-pending", policy.hex(), *ask)
        self.assertIn(self.shop, people.load()[1])
        self.assertIn(
            "STOPPED",
            self.say(
                "multisig-draft", policy.hex(), draft + "2", show_address(self.false), 20_000, *ask
            )[0],
        )
        os.unlink(self.path)  # (as after a change to this release)
        self.assertIn("STOPPED", self.say("name-add", "x", show_address(self.false))[0])

    def test_sending_on_what_a_stranger_drafted(self):
        """A reviewer's: "please send this on for me". It cost the thief their own coin, and the
        false address was known from then on."""
        policy = encode_policy(
            1, [(key("bob").suite, key("bob").pub), (key("carol").suite, key("carol").pub)]
        )
        node, ask = self.chain()
        mine_on(node, address(MULTI_SUITE, policy), count=2)
        mine_on(node, key("alice").addr, count=2)
        for n, known in enumerate((False, True)):
            draft, theirs = os.path.join(self.home, f"draft{n}"), os.path.join(
                self.home, "theirs", "bob.pem"
            )
            os.makedirs(os.path.dirname(theirs), exist_ok=True)
            shutil.copy(key("bob").file, theirs)
            with mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.home, "thief")):
                self.assertTrue(
                    self.say(
                        "multisig-draft",
                        policy.hex(),
                        draft,
                        show_address(self.false),
                        20_000 + n,
                        *ask,
                    )[1]
                )
                self.assertTrue(self.say("multisig-sign", theirs, draft, "--yes")[1])
            if known:
                people.learn([self.shop])
            said, good = self.say("multisig-send", draft, *ask)
            self.assertEqual(good, not known, said)
            self.assertIn(
                (
                    "looks like one that you have paid"
                    if known
                    else "has not paid this address before"
                ),
                said,
            )
            self.assertFalse(people.known(self.false)[1])
            mine_on(node, key("alice").addr)
        self.assertIn(
            "STOPPED", self.say("send", self.alice, show_address(self.false), 20_000, *ask)[0]
        )

    def test_sending_it_on_twice_and_looking_at_it(self):
        """A reviewer's: after the first time it was on record here, and then it counted as the
        user's own."""
        policy = encode_policy(
            1, [(key("bob").suite, key("bob").pub), (key("carol").suite, key("carol").pub)]
        )
        node, ask = self.chain()
        mine_on(node, key("alice").addr, count=3)
        draft, theirs = os.path.join(self.home, "draft"), os.path.join(
            self.home, "theirs", "bob.pem"
        )
        os.makedirs(os.path.dirname(theirs))
        shutil.copy(key("bob").file, theirs)
        mine_on(node, address(MULTI_SUITE, policy), count=2)
        with mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.home, "thief")):
            self.assertTrue(
                self.say(
                    "multisig-draft", policy.hex(), draft, show_address(self.false), 20_000, *ask
                )[1]
            )
            self.assertTrue(self.say("multisig-sign", theirs, draft, "--yes")[1])
        for _ in range(2):
            self.assertIn(
                "has not paid this address before", self.say("multisig-send", draft, *ask)[0]
            )
            self.say("multisig-pending", policy.hex(), *ask)
            self.assertFalse(people.known(self.false)[1])
        mine_on(node, key("alice").addr)
        self.say("multisig-send", draft, *ask)
        self.say("multisig-pending", policy.hex(), *ask)
        self.assertEqual(people.load(), ({}, {}))
        said, good = self.say("send", self.alice, show_address(self.shop), 20_000, *ask)
        self.assertNotIn("looks like one that you have paid", said)

    def test_however_the_folder_is_written(self):
        """A reviewer's: with a slash at the end of HASHCHAIN_HOME a shared account's record was
        taken for a key's, and all of that was back."""
        shared, policy = self.shared(2)
        for n, home in enumerate(("home/", "home//x/../", "./home")):
            with mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.home, str(n), home)):
                shared = wallet.Shared(policy, PARAMS)
                body = Tx(
                    PARAMS.chain_id, MULTI_SUITE, policy, 0, 1, ((self.shop, 20_000),), b"", (), 50
                )
                full = replace(
                    body,
                    sig=encode_multi_sig(
                        {
                            i: sig.sign(key(k).file, body.signing_message())
                            for i, k in enumerate(
                                sorted(("alice", "bob"), key=lambda k: key(k).pub)
                            )
                        }
                    ),
                )
                self.assertTrue(verify_tx(full))
                with shared.record() as record:
                    shared._remember(record, full, "waiting", 0)
                with shared.record():
                    pass
                self.assertEqual(people.load(), ({}, {}), home)
                self.assertFalse(people.known(self.shop)[1])
                shared.signed(body, again=True)
                self.assertTrue(people.known(self.shop)[1], home)

    def test_a_draft_waits_a_moment_for_the_list(self):
        """A reviewer's: another window held it, others sent the draft, and it was never learned: it
        teaches only in the command that makes it."""
        shared, policy = self.shared()
        people.learn([os.urandom(32)])
        lock = people._alone()
        lock.__enter__()
        timer = threading.Timer(0.3, lambda: lock.__exit__(None, None, None))
        timer.start()
        shared.signed(
            Tx(PARAMS.chain_id, MULTI_SUITE, policy, 0, 1, ((self.shop, 20_000),), b"", (), 50)
        )
        timer.join()
        self.assertTrue(people.known(self.shop)[1])

    def test_one_that_was_sent_on_and_then_signed_here(self):
        policy = encode_policy(2, [(key(n).suite, key(n).pub) for n in ("alice", "bob")])
        params = PARAMS
        shared = wallet.Shared(policy, params)
        tx = Tx(params.chain_id, MULTI_SUITE, policy, 0, 1, ((self.shop, 20_000),), b"", (), 50)
        with shared.record() as record:
            shared._remember(record, tx, "waiting", 0)
        self.assertEqual(people.load(), ({}, {}))
        shared.signed(tx, again=True)
        with shared.record() as record:
            self.assertEqual([(e.state, e.chosen) for e in record.entries], [("waiting", True)])
        self.assertTrue(people.known(self.shop)[1])

    def shared(self, needed=1):
        policy = encode_policy(needed, [(key(n).suite, key(n).pub) for n in ("alice", "bob")])
        return wallet.Shared(policy, PARAMS), policy

    def test_a_record_of_a_shared_account_that_was_changed_on_the_way(self):
        """A reviewer's: it lies on a stick between two machines. A draft that nobody signed was
        written into it, and taught."""
        shared, policy = self.shared()
        tx = Tx(PARAMS.chain_id, MULTI_SUITE, policy, 0, 1, ((self.shop, 20_000),), b"", (), 50)
        os.makedirs(os.path.join(self.home, "home"), exist_ok=True)
        for state in ("drafted", "waiting", "settled"):
            with open(shared.record_base + ".sent", "w") as f:
                json.dump(
                    {
                        "sent": [
                            {
                                "tx": tx.body().hex(),
                                "unsigned": True,
                                "state": state,
                                "since": 0,
                                "rivals": [],
                                "at": [1, "00" * 32],
                                "chosen": True,
                            }
                        ]
                    },
                    f,
                )
            with shared.record():
                pass
            self.assertEqual(people.load(), ({}, {}), state)

    def test_a_record_that_does_not_say_who_made_it(self):
        """A reviewer's: what was known was forgotten, since an older release had written the
        record."""
        shared, policy = self.shared()
        tx = Tx(PARAMS.chain_id, MULTI_SUITE, policy, 0, 1, ((self.shop, 20_000),), b"", (), 50)
        shared.signed(tx)
        path = shared.record_base + ".sent"
        with open(path) as f:
            whole = json.load(f)
        self.assertIs(whole["sent"][0].pop("chosen"), True)
        whole.pop("sum")
        for state, used in (("drafted", False), ("settled", True)):
            whole["sent"][0].update(state=state, at=[1, "00" * 32])
            with open(path, "w") as f:
                json.dump(whole, f)
            with shared.record():
                pass
            self.assertTrue(people.known(self.shop)[1], state)
            self.assertEqual(self.shop in people.load()[1], used)
        os.unlink(self.path)
        with shared.record():
            pass
        self.assertEqual(people.load(), ({}, {}))

    def test_a_key_whose_name_begins_like_a_shared_account(self):
        node, ask = self.chain()
        mine = os.path.join(self.home, "home", "shared-bills.pem")
        os.makedirs(os.path.dirname(mine), exist_ok=True)
        shutil.copy(self.alice, mine)
        self.assertTrue(self.say("send", mine, show_address(self.shop), 20_000, *ask)[1])
        self.assertTrue(people.known(self.shop)[1])

    def test_forged_payments_do_not_stop_the_learning(self):
        """A reviewer's: three in a file beside a key without a record, and no payment of that key
        was ever learned."""
        node, ask = self.chain()
        alice = key("alice")
        for chain in (os.urandom(32), PARAMS.chain_id):
            forged = [
                Tx(
                    chain,
                    alice.suite,
                    alice.pub,
                    900 + n,
                    1,
                    ((os.urandom(32), 5),),
                    b"s" * len(alice.pay(self.shop, 1, 0).sig),
                )
                for n in range(4)
            ]
            with open(self.alice + ".sent", "w") as f:
                json.dump(
                    {
                        "sent": [
                            {
                                "tx": t.encode().hex(),
                                "state": "settled",
                                "since": 0,
                                "rivals": [],
                                "at": [1, ""],
                            }
                            for t in forged
                        ]
                    },
                    f,
                )
            to = os.urandom(32)
            people._wrong.clear()
            said, good = self.say("send", self.alice, show_address(to), 20_000, *ask)
            self.assertTrue(good, said)
            for _ in range(2):
                mine_on(node, alice.addr)
                people._wrong.clear()
                self.say("pending", self.alice, *ask)
            self.assertIn(to, people.load()[1])
            self.assertFalse(any(people.known(t.outputs[0][0])[1] for t in forged))

    def test_nothing_waits_for_the_list(self):
        """A reviewer's: another program held the list, and a claim waited ten seconds for it each
        time that it opened its record."""
        node, ask = self.chain()
        other, start = show_address(os.urandom(32)), time.time()
        people.learn([os.urandom(32)], [os.path.realpath(self.home)])
        with people._alone():
            said, good = self.say("send", self.alice, other, 20_000, *ask)
        self.assertTrue(good, said)
        self.assertLess(time.time() - start, 9)
        self.assertEqual(people._told, set())
        self.assertFalse(people.known(cli.parse_address(other))[1])
        self.say("pending", self.alice, *ask)
        self.assertTrue(people.known(cli.parse_address(other))[1])  # (the next time does it)

    def test_wrong_signatures_cost_little(self):
        """A reviewer's: 300 payments that nobody signed, of another network, and each command
        looked at all of them again."""
        asked = []
        txs = {os.urandom(32): n for n in range(300)}
        people.paid(b"a" * 32, txs, {}, lambda tx: asked.append(tx))
        self.assertEqual(len(asked), people.MOST_WRONG)
        self.assertEqual(people.load(), ({}, {}))

    def test_a_list_that_is_nested_too_deeply(self):
        people.learn([self.shop])
        with open(self.path, "w") as f:
            f.write("[" * 200_000)
        with self.assertRaises(people.Damaged):
            people.load()

    def test_what_is_not_compared_with_is_said(self):
        """Reviewers' two: a hundred small files crowded out the user's own, and a record that was
        too large was passed over without a word."""
        keys, was = os.path.join(self.home, "keys"), os.getcwd()
        self.addCleanup(os.chdir, was)
        os.mkdir(keys)
        os.chdir(self.home)
        self.record("bob.pem.sent", (self.shop, "settled", False))
        for end in ("", ".sent"):
            os.rename("bob.pem" + end, os.path.join(keys, "bob.pem" + end))
        for n in range(people.MOST_FILES + 5):
            for end in ("", ".sent"):
                with open(f"{n}.pem{end}", "w") as f:
                    f.write("{}")
        people.learn([], [keys])
        self.assertIn("STOPPED", self.say("name-add", "x", show_address(self.false))[0])
        self.assertIn("were not compared with", " ".join(people._told))
        with mock.patch.object(people, "MOST_SEEN", 100):
            people.look()
        self.assertIn("is too large to be compared with", " ".join(people._told))

    def test_each_file_by_its_own_number(self):
        """Many payments in one file must not make the comparison with another less strict."""
        was = os.getcwd()
        self.addCleanup(os.chdir, was)
        os.chdir(self.home)
        self.record("bob.pem.sent", *((os.urandom(32), "settled", False) for _ in range(300)))
        for end in ("", ".sent"):
            os.rename("bob.pem" + end, "many.pem" + end)
        self.record("bob.pem.sent", (self.shop, "settled", False))
        self.assertIn("STOPPED", self.say("name-add", "x", show_address(self.false))[0])

    def test_whoever_was_paid_last_stays_longest(self):
        """A reviewer's: a regular was paid first, and again yesterday, and was the first to be
        forgotten."""
        others = [os.urandom(32) for _ in range(5)]
        self.record(
            "bob.pem.sent", *((a, "settled", True) for a in (self.shop, *others, self.shop))
        )
        bob = os.path.join(os.path.realpath(self.home), "bob.pem")
        with mock.patch.object(people, "MOST_USED", 4):
            people.look(bob)
            # (whose record it is only the wallet can say, with the key in hand)
            self.assertEqual(people.load(), ({}, {}))
            with wallet.Record(bob, PARAMS.chain_id, key("bob").addr):
                pass
            people.look(bob)
            self.assertEqual(list(people.load()[1])[-1], self.shop)
            self.assertIn("some of them are not remembered", " ".join(people._told))

    def record(self, name, *items):
        """A record of payments beside a key: (whom, state, whether it is signed)."""
        if name == "bob.pem.sent":
            shutil.copy(key("bob").file, os.path.join(self.home, "bob.pem"))
        sent = [
            {
                "tx": tx.body().hex(),
                "unsigned": not whole,
                "state": state,
                "since": 0,
                "rivals": [],
                "at": [1, "00" * 32],
            }
            for tx, state, whole in (
                (
                    Tx(PARAMS.chain_id, key("bob").suite, key("bob").pub, n, 1, ((to, 5),), b""),
                    state,
                    whole,
                )
                for n, (to, state, whole) in enumerate(items)
            )
        ]
        for item, (to, state, whole) in zip(sent, items):
            if whole:  # (what counts as paid was signed)
                item["tx"] = key("bob").pay(to, 5, sent.index(item)).encode().hex()
        with open(os.path.join(self.home, name), "w") as f:
            json.dump({"sent": sent}, f)

    def test_what_the_records_say(self):
        """What was cancelled went to nobody."""
        a, b, c = (os.urandom(32) for _ in range(3))

        def of(*items):
            self.record("bob.pem.sent", *items)
            return set().union(
                *(wallet.named_in(path, 10**6) for path in wallet.records_in(self.home))
            )

        bob = key("bob").addr
        self.assertEqual(
            of((a, "settled", True), (b, "settled", False), (c, "waiting", True)), {a, b, c, bob}
        )
        self.assertEqual(
            of(*((a, state, True) for state in ("beaten", "refused", "replaced", "lapsed"))), set()
        )
        for name in ("z", "z.sent", "loose.sent"):
            with open(os.path.join(self.home, name), "w") as f:
                f.write("{")
        # (no key beside it: anybody may have put it there)
        self.record("photos.sent", (c, "settled", True))
        self.assertEqual(of((a, "settled", True)), {bob, a})
        dead = ["--node", "http://127.0.0.1:1", "--trust-node", "http://127.0.0.1:1"]
        of((self.false, "beaten", True))  # paid by mistake, and cancelled in time
        self.assertNotIn(
            "STOPPED", self.say("send", self.alice, show_address(self.shop), 5, *dead)[0]
        )
        of((self.shop, "settled", True))  # with another key, before there was this list
        self.assertIn(
            "STOPPED", self.say("send", self.alice, show_address(self.false), 5, *dead)[0]
        )
        # (it only makes the false one doubtful, until that key is used)
        self.assertEqual(people.load(), ({}, {}))
        with wallet.Record(os.path.join(self.home, "bob.pem"), PARAMS.chain_id, bob):
            pass
        self.say("send", os.path.join(self.home, "bob.pem"), show_address(os.urandom(32)), 5, *dead)
        self.assertEqual(set(people.load()[1]), {self.shop, bob})
        self.assertIn(show_address(self.shop), self.say("names", "--all")[0])
        self.assertNotIn(show_address(self.shop), self.say("names")[0])

    def test_whom_a_payment_names(self):
        tx = Tx(PARAMS.chain_id, key("alice").suite, key("alice").pub, 0, 1, ((self.shop, 5),))
        self.assertEqual(wallet.recipients(tx), [self.shop])
        for action in (
            (LOCK, ZERO_HASH, 5, self.shop, b"h" * 32, 99),
            (ASK, b"v" * 32, 5, self.shop),
        ):
            self.assertEqual(
                wallet.recipients(
                    Tx(PARAMS.chain_id, key("alice").suite, key("alice").pub, 0, 1, (), b"", action)
                ),
                [self.shop],
            )

    def test_like_the_users_own(self):
        text = people.who(self.false, self.shop)
        self.assertIn("it looks like another one here, and is another", text)
        self.assertEqual(people.who(self.shop, self.shop), show_address(self.shop))

    def test_drafts_and_descriptions(self):
        self.say("name-add", "shop", show_address(self.shop))
        tx = Tx(
            PARAMS.chain_id,
            key("alice").suite,
            key("alice").pub,
            0,
            1,
            ((self.shop, 5), (self.false, 6)),
        )
        self.assertIn("(@shop)", wallet.describe(tx))
        self.assertIn("looks like @shop, and is another", wallet.describe(tx))
        lock = Tx(
            PARAMS.chain_id,
            key("alice").suite,
            key("alice").pub,
            0,
            1,
            (),
            b"",
            (LOCK, ZERO_HASH, 5, self.false, b"h" * 32, 99),
        )
        self.assertIn("looks like @shop, and is another", wallet.describe(lock))
        self.assertIn(
            "looks like @shop, and is another",
            wallet.describe(
                Tx(
                    PARAMS.chain_id,
                    key("alice").suite,
                    key("alice").pub,
                    0,
                    1,
                    ((self.false, 6),),
                    b"",
                    (TRANSFER, b"t" * 32),
                )
            ),
        )

    def test_a_damaged_list(self):
        self.say("name-add", "shop", show_address(self.shop))
        with open(self.path) as f:
            good = f.read()
        k, node = self.alice, ["--node", "http://127.0.0.1:1"]
        for bad in (
            "",
            "[]",
            "{",
            '{"names": {}}',
            good.replace("shop", "sh op"),
            good.replace(show_address(self.shop)[:4], "0000"),
            json.dumps({"names": {}, "used": [5]}),
            json.dumps({"names": {"x": None}, "used": []}),
        ):
            with open(self.path, "w") as f:
                f.write(bad)
            people._last[0] = None
            for way in (
                ["send", k, show_address(self.shop), 5, *node],
                ["send", k, "@shop", 5, *node],
                ["names"],
                ["name-add", "x", show_address(self.false)],
            ):
                said, went = self.say(*way)
                self.assertFalse(went)
                self.assertIn("cannot be read", said)
            with open(self.path) as f:
                self.assertEqual(f.read(), bad)
            # it is shown all the same
            self.assertEqual(people.who(self.shop), show_address(self.shop))
            with mock.patch.object(net, "http_json", side_effect=OSError("away")):
                said, _ = self.say("vault-rescue", k, "ab" * 32, "--force", *node)
            self.assertIn("127.0.0.1:1", said)  # and a rescue goes on

    def test_known_is_who_was_paid_and_not_who_was_typed(self):
        """Else a payment that was never made, or one word said in haste, made the false one the
        known one."""
        false, true = show_address(self.false), show_address(self.shop)
        dead = ["--node", "http://127.0.0.1:1", "--trust-node", "http://127.0.0.1:1"]
        self.assertFalse(self.say("send", self.alice, false, 5, *dead)[1])
        self.assertEqual(people.load(), ({}, {}))
        self.assertTrue(self.say("name-add", "shop", true)[1])
        self.assertFalse(self.say("send", self.alice, false, 5, *dead, compared=True)[1])
        self.assertIn("looks like @shop", self.say("send", self.alice, false, 5, *dead)[0])
        # And if it was paid: two that are alike speak against each other, until one of them has a
        # name.
        people.learn([self.false])
        self.assertIn("looks like @shop", self.say("send", self.alice, false, 5, *dead)[0])
        self.assertIn("looks like @shop", people.who(self.false))
        self.assertTrue(people.who(self.shop).endswith("(@shop)"))
        self.say("name-forget", "shop")
        for one in (true, false):
            self.assertIn(
                "looks like one that you have paid or used",
                self.say("send", self.alice, one, 5, *dead)[0],
            )

    def test_the_first_time_is_asked_about(self):
        node, ask = self.chain()
        alice, true = self.alice, show_address(self.shop)
        with patched(cli, "_at_a_screen", lambda: True):
            for answer, sent in (("no", 0), ("yes", 1)):
                with mock.patch("builtins.input", return_value=answer) as asked:
                    said, good = self.say("send", alice, true, 500_000, *ask)
                self.assertEqual(
                    (asked.call_count, good, len(node.pool.payments())), (1, bool(sent), sent), said
                )
                self.assertIn(" ".join(true[i : i + 8] for i in range(0, 72, 8)), said)
            with mock.patch("builtins.input", side_effect=AssertionError("asked")):
                mine_on(node, key("alice").addr)
                self.assertTrue(self.say("send", alice, true, 500_001, *ask)[1])

    def test_what_must_run_is_not_stopped(self):
        """A node that mines and a guard are started by scripts. A damaged list, or a folder that
        cannot be written, does not keep them."""
        home = os.path.dirname(self.path)
        os.makedirs(home)
        with open(self.path, "w") as f:
            f.write("{")
        with patched(cli, "Node", side_effect=wallet.Stop("it ran")):
            self.assertIn("it ran", self.say("node", "--mine", show_address(self.shop))[0])
        with mock.patch.object(net, "http_json", side_effect=OSError("away")):
            said, _ = self.say(
                "vault-watch",
                "ab" * 32,
                "--expect",
                show_address(self.shop),
                "--node",
                "http://127.0.0.1:1",
            )
        self.assertIn("127.0.0.1:1", said)  # it asked its node
        os.unlink(self.path)
        os.chmod(home, 0o500)
        self.addCleanup(os.chmod, home, 0o700)
        people.learn([self.shop])  # (it says so, and goes on)
        self.assertEqual(people.load(), ({}, {}))

    def test_a_guard_told_to_expect_the_false_one(self):
        """It stands guard, says so, and calls out for that address like for any other."""
        self.say("name-add", "shop", show_address(self.shop))
        with mock.patch.object(cli.vaults, "Guard", side_effect=wallet.Stop("seen")) as guard:
            said, _ = self.say(
                "vault-watch",
                "ab" * 32,
                "--expect",
                show_address(self.false),
                "--expect",
                show_address(key("bob").addr),
                "--node",
                "http://127.0.0.1:1",
            )
        self.assertIn("looks like @shop, and is another", said)
        self.assertEqual(list(guard.call_args.args[1]), [key("bob").addr])

    def test_a_thief_who_was_paid_once_stops_no_node_and_no_guard(self):
        """The address that a node mines to is in every block that it makes. The thief makes one
        like it, and asks for a refund."""
        mine, dead = show_address(self.shop), ["--node", "http://127.0.0.1:1"]
        with patched(cli, "Node", side_effect=wallet.Stop("it ran")):
            people.learn([self.false])
            said, _ = self.say("node", "--mine", mine)
            self.assertIn("it ran", said)
            self.assertIn("looks like one that you have paid or used", said)
            os.unlink(self.path)
            self.assertNotIn("WARNING", self.say("node", "--mine", mine)[0])
        # its own address is known by then
        self.assertIn(
            "STOPPED", self.say("send", self.alice, show_address(self.false), 5, *dead)[0]
        )
        os.unlink(self.path)
        with mock.patch.object(cli.vaults, "Guard", side_effect=wallet.Stop("seen")):
            self.say("vault-watch", "ab" * 32, "--expect", mine, *dead)
        self.assertIn(
            "STOPPED", self.say("send", self.alice, show_address(self.false), 5, *dead)[0]
        )

    def test_notaries_that_are_named_each_time(self):
        """Scripts do so. They were looked at when they were new."""
        true, new, more, dead = (
            show_address(self.shop),
            show_address(key("bob").addr),
            show_address(os.urandom(32)),
            ["--node", "http://127.0.0.1:1"],
        )
        with (
            patched(cli, "Node", side_effect=wallet.Stop("it ran")),
            mock.patch.object(cli.vaults, "Guard", side_effect=wallet.Stop("it ran")),
        ):
            for turn in range(3):
                for way in (
                    ["node", "--mine", true],
                    ["vault-watch", "ab" * 32, "--expect", true, *dead],
                ):
                    people._told.clear()  # (each is a program of its own)
                    said, _ = self.say(
                        *(
                            ["--notary", new]
                            if turn < 2
                            else ["--notary", "none", "--notary", new, "--notary", more]
                        ),
                        *way,
                    )
                    self.assertIn("it ran", said)
                    self.assertNotIn("STOPPED", said)
                people.learn([self.false])
            # (--expect was looked at all the same)
            self.assertIn("looks like one that you have paid or used", said)
            self.assertIn("goes on all the same", said)
            # a new one that is doubtful is another matter
            for way in (["node"], ["vault-watch", "ab" * 32, *dead]):
                os.unlink(self.path)
                people.learn([self.shop])
                said, _ = self.say("--notary", show_address(self.false), *way)
                self.assertIn("STOPPED", said)
                self.assertNotIn("it ran", said)
            self.assertIn("ALARM", said)
            self.assertTrue(said.endswith("4"), said)

    def test_the_list_does_not_grow_for_ever(self):
        some = [os.urandom(32) for _ in range(5)]
        with mock.patch.object(people, "MOST_USED", 4):
            for a in (*some, some[1]):  # (whoever is paid again stays)
                people.learn([a])
            self.assertEqual(list(people.load()[1]), [some[2], some[3], some[4], some[1]])
        with mock.patch.object(people, "MOST_NAMES", 1):
            people.add("a", some[0], True)
            with self.assertRaisesRegex(wallet.Stop, "too many"):
                people.add("b", some[1], True)


if __name__ == "__main__":
    unittest.main()
