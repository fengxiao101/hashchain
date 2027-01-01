"""A new machine: what the old wallet was told comes along, and nobody else can say it in its
place."""

import json
import os
import random
import re
import shlex
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from hashchain import files, keep, networks, people, release, sig, wallet
from hashchain.wallet import show_address

from .helpers import cli, key, patched
from .test_people import lookalike
from .test_wallet import run

SHOP = networks.fill({"bits": 4, "spacing": 2, "memory": 0})
NAME = "shop-5f0c1d9a77e2b346"
ALL = ("networks.json", "notaries.json", "anchors.json", "releases.json", "people.json")


def whole(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


class KeepTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shop, cls.friend = os.urandom(32), os.urandom(32)
        cls.false = lookalike(cls.shop, 2, 2)
        cls.params = networks.params(NAME, SHOP)
        cls.notaries = tuple(sorted(os.urandom(32) for _ in range(4))), 3
        cls.publisher = release.show_key(key("bob").suite, key("bob").pub)

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)
        patch = mock.patch.object(people, "ENDS", 4)
        patch.start()
        self.addCleanup(patch.stop)
        people._told.clear()
        self.file, self.key = os.path.join(self.folder, "copy"), key("alice").file
        self.at("old")
        self.tell()

    def at(self, home: str) -> str:
        """From here on, the machine of this name."""
        patch = mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.folder, home))
        patch.start()
        self.addCleanup(patch.stop)
        return os.path.join(self.folder, home)

    def tell(self):
        with networks.changing():
            networks.save(NAME, {NAME: SHOP, "other": networks.fill({})})
        wallet.remember_notaries(self.params, self.notaries)
        wallet.remember_anchor(self.params, (77, bytes(range(32))))
        wallet.remember_own_nodes(self.params, ["http://10.1.2.3:9000"])
        wallet.remember_secrets(["http://10.1.2.3:9000"], b"\x5a" * 32)
        people.add("shop", self.shop, False)
        people.learn([self.shop, self.friend])
        files.replace(
            os.path.join(wallet.home(), release.SEEN),
            json.dumps({"by": self.publisher, "number": 7, "list": "ab" * 32}).encode(),
        )

    def say(self, *words, base=()):
        out, stop = run(*words, base=list(base), trust=False)
        return out + (stop or ""), stop is None

    def make(self):
        out, good = self.say("keep-copy", self.file, self.key)
        self.assertTrue(good, out)
        return out

    def look(self, home):
        """Every file there, but for the locks."""
        if not os.path.isdir(home):
            return {}
        return {
            name: whole(os.path.join(home, name))
            for name in os.listdir(home)
            if not name.endswith(".lock")
        }

    def test_all_of_it_comes_along(self):
        self.make()
        before = keep.here()
        self.assertEqual(stat.S_IMODE(os.stat(self.file).st_mode), 0o600)
        new = self.at("new")
        out, good = self.say("take-copy", self.file, self.key)
        self.assertTrue(good, out)
        for shown in (
            NAME,
            "@shop",
            show_address(self.shop),
            "3 of these 4",
            *map(show_address, self.notaries[0]),
            "77:",
            self.publisher,
            "Nothing was changed",
        ):
            self.assertIn(shown, out)
        self.assertEqual(self.look(new), {})
        out, good = self.say("take-copy", self.file, self.key, "--take")
        self.assertTrue(good, out)
        self.assertEqual(keep.here(), before)
        self.assertEqual(
            (wallet.notaries_of(self.params), wallet.anchor_of(self.params)),
            (self.notaries, (77, bytes(range(32)))),
        )
        self.assertEqual(release.seen()[1], 7)
        again = self.look(new)
        out, good = self.say("take-copy", self.file, self.key, "--take")  # (twice does no harm)
        self.assertEqual((good, self.look(new)), (True, again))

    def test_commands_go_by_it(self):
        """The first command on the new machine names nothing, and is protected as on the old
        one."""
        self.make()
        self.at("new")
        self.say("take-copy", self.file, self.key, "--take")
        seen = []
        with patched(cli, "cmd_status", lambda args: seen.append(cli._params(args))):
            out, good = self.say("status")
        self.assertTrue(good, out)
        self.assertEqual(
            (seen[0].chain_id, seen[0].notaries, seen[0].anchor),
            (self.params.chain_id, self.notaries, (77, bytes(range(32)))),
        )

    def test_what_is_not_in_it(self):
        out = self.make()
        kept = whole(self.file).decode()
        for secret in ("10.1.2.3", "5a5a5a5a", "PRIVATE"):
            self.assertNotIn(secret, kept)
        self.assertIn("which nodes are your own", out)
        self.at("new")
        self.say("take-copy", self.file, self.key, "--take")
        self.assertEqual((wallet.own_nodes(self.params), wallet.node_secrets()), ([], {}))

    def test_a_thief_cannot_put_in_notaries_of_their_own(self):
        self.make()
        outer = json.loads(whole(self.file))
        mine, theirs = json.loads(outer["kept"]), key("bob")
        for part, value in (
            ("notaries", {self.params.chain_id.hex(): {"who": [theirs.addr.hex()], "needed": 1}}),
            ("anchors", {}),
            ("names", {"shop": show_address(self.false)}),
            ("used", None),
            ("made", mine["made"] + 1),
        ):
            text = json.dumps({**mine, part: value}, sort_keys=True)
            for signature in (
                outer["sig"],
                sig.sign(theirs.file, keep._message(text)).hex(),
                "",
                "00" * 7856,
            ):
                with open(self.file, "w") as f:
                    json.dump({"kept": text, "sig": signature}, f)
                new = self.at("new")
                out, good = self.say("take-copy", self.file, self.key, "--take")
                self.assertFalse(good)
                self.assertIn("NOT YOURS", out)
                self.assertEqual(self.look(new), {})

    def test_another_key_of_the_users_is_told_so(self):
        self.make()
        self.at("new")
        self.assertIn(
            "If you made it with another key of yours, name that one",
            self.say("take-copy", self.file, key("bob").file, "--take")[0],
        )

    def test_where_the_two_differ_nothing_is_taken(self):
        self.make()
        other = tuple(sorted(os.urandom(32) for _ in range(4))), 3

        def seen(**how):
            files.replace(
                os.path.join(wallet.home(), release.SEEN),
                json.dumps({"by": self.publisher, "number": 7, "list": "ab" * 32, **how}).encode(),
            )

        def settings():
            with networks.changing():
                networks.save(None, {NAME: {**SHOP, "bits": 5}})

        for i, (tell, about) in enumerate(
            (
                (settings, "the settings of the network"),
                (lambda: wallet.remember_notaries(self.params, other), "the notaries of"),
                (
                    lambda: wallet.remember_notaries(self.params, (self.notaries[0], 4)),
                    "the notaries of",
                ),
                (lambda: wallet.remember_anchor(self.params, (77, bytes(32))), "the anchors of"),
                (lambda: people.add("shop", self.friend, True), "who is called @shop"),
                (lambda: people.add("market", self.shop, True), "@shop there, @market here"),
                (lambda: seen(list="cd" * 32), "whose releases"),
                (
                    lambda: seen(by=release.show_key(key("alice").suite, key("alice").pub)),
                    "whose releases",
                ),
            )
        ):
            new = self.at(f"new{i}")
            tell()
            before = self.look(new)
            out, good = self.say("take-copy", self.file, self.key, "--take")
            self.assertFalse(good)
            self.assertIn(about, out)
            self.assertEqual(self.look(new), before)

    def test_what_was_here_stays(self):
        self.make()
        self.at("new")
        with networks.changing():
            networks.save("mine", {"mine": networks.fill({"bits": 6})})
        people.add("bob", key("bob").addr, False)
        files.replace(
            os.path.join(wallet.home(), release.SEEN),
            json.dumps({"by": self.publisher, "number": 9, "list": "cd" * 32}).encode(),
        )
        out, good = self.say("take-copy", self.file, self.key, "--take")
        self.assertTrue(good, out)
        used, kept = networks.load()
        self.assertEqual((used, set(kept)), ("mine", {"mine", NAME, "other"}))
        self.assertEqual(set(people.load()[0]), {"bob", "shop"})
        self.assertEqual(release.seen()[1:], (9, "cd" * 32))

    def test_cut_short_at_every_file(self):
        """A network that is in use without its notaries would go by work alone, and say nothing."""
        self.make()
        before, real = keep.here(), files.replace
        for cut in range(len(ALL)):
            new, count = self.at(f"new{cut}"), [0]

            def failing(path, data):
                count[0] += 1
                if count[0] > cut:
                    raise OSError(28, "No space left on device")
                real(path, data)

            with mock.patch.object(files, "replace", failing):
                out, good = self.say("take-copy", self.file, self.key, "--take")
            self.assertFalse(good)
            self.assertIn("say the same again", out)
            self.assertNotIn("networks.json", self.look(new))
            self.assertTrue(self.say("take-copy", self.file, self.key, "--take")[1])
            self.assertEqual(keep.here(), before)

    def test_a_lookalike_that_was_paid_before_the_copy_came(self):
        """On the new machine nobody could warn of it."""
        self.make()
        self.at("new")
        people.learn([self.false, key("bob").addr])
        out, good = self.say("take-copy", self.file, self.key, "--take")
        self.assertTrue(good, out)
        self.assertIn(show_address(self.false), out)
        self.assertIn("looks like one that you knew", out)
        self.assertNotIn(show_address(key("bob").addr), out)

    def test_a_lookalike_whose_payment_is_on_its_way(self):
        """A reviewer's: that is when a warning matters most, and there was none."""
        self.make()
        self.at("new")
        people.learn([], hoped={key("alice").addr: [self.false]})
        self.assertIn(
            show_address(self.false), self.say("take-copy", self.file, self.key, "--take")[0]
        )

    def test_a_payment_on_its_way_is_in_the_copy(self):
        people.learn([], hoped={key("alice").addr: [key("carol").addr]})
        self.make()
        self.at("new")
        self.say("take-copy", self.file, self.key, "--take")
        self.assertTrue(people.known(key("carol").addr)[1])

    def test_a_lookalike_that_got_a_name_before_the_copy_came(self):
        """A reviewer's: a name silences every doubt, and on an empty machine nothing spoke against
        it."""
        self.make()
        new = self.at("new")
        people.add("shopnew", self.false, False)
        before = self.look(new)
        out, good = self.say("take-copy", self.file, self.key, "--take")
        self.assertFalse(good)
        self.assertIn(f"@shopnew here {show_address(self.false)}", out)
        self.assertIn(f"{show_address(self.shop)}, @shop in the copy", out)
        self.assertEqual(self.look(new), before)
        out, stop = run(
            "take-copy", self.file, self.key, "--take", base=["--compared"], trust=False
        )
        self.assertEqual((stop, set(people.load()[0])), (None, {"shop", "shopnew"}))
        self.assertIn("was paid or named on this machine", out)
        self.assertIn(f"{show_address(self.false)} (@shopnew)", out)
        new = self.at("new2")
        people.add("shopnew", self.false, False)
        self.assertTrue(self.say("name-forget", "shopnew")[1])
        # (and what it was stays doubtful)
        out, good = self.say("take-copy", self.file, self.key, "--take")
        self.assertTrue(good, out)
        self.assertIn("STOPPED", self.say("name-add", "x", show_address(self.false))[0])

    def test_the_way_out_that_is_offered_works(self):
        self.make()
        for part, tell in (
            ("notary", lambda: wallet.remember_notaries(self.params, (self.notaries[0], 4))),
            ("anchor", lambda: wallet.remember_anchor(self.params, (76, bytes(32)))),
        ):
            for kept in (False, True):
                self.at(f"new{part}{kept}")
                if kept:
                    with networks.changing():
                        networks.save(None, {NAME: SHOP})
                tell()
                out, good = self.say("take-copy", self.file, self.key, "--take")
                self.assertFalse(good)
                words = shlex.split(re.search("-m hashchain (.*)", out)[1])
                self.assertIn(f"--{part}", words)
                out = self.say(*words[-1:], base=words[:-1])[0]
                self.assertIn("any more for the network", out)
                out, good = self.say("take-copy", self.file, self.key, "--take")
                self.assertTrue(good, out)
                self.assertEqual(
                    (wallet.notaries_of(self.params), wallet.anchor_of(self.params)),
                    (self.notaries, (77, bytes(range(32)))),
                )

    def test_a_later_anchor_is_not_a_better_one(self):
        """A reviewer's: a thief had given it to the user on the new machine, and the true one of
        the copy was dropped without a word."""
        self.make()
        for height in (5, 900):
            self.at(f"new{height}")
            wallet.remember_anchor(self.params, (height, bytes(32)))
            out, good = self.say("take-copy", self.file, self.key, "--take")
            self.assertFalse(good)
            self.assertIn("the anchors of", out)

    def test_every_lookalike_with_a_name_is_shown(self):
        false = lookalike(self.friend, 2, 2)
        people.add("friend", self.friend, False)
        self.make()
        self.at("new")
        people.add("a", self.false, False)
        people.add("b", false, False)
        self.assertTrue(
            all(
                show_address(a) in self.say("take-copy", self.file, self.key, "--take")[0]
                for a in (self.false, false)
            )
        )
        out, stop = run(
            "take-copy", self.file, self.key, "--take", base=["--compared"], trust=False
        )
        self.assertTrue(all(show_address(a) in out for a in (self.false, false)))

    def test_what_is_said_about_what_is_missing(self):
        home = os.environ["HASHCHAIN_HOME"]
        record = os.path.join(home, "shared-" + "ab" * 32 + ".sent")
        files.replace(record, b"{}")
        wallet.remember_anchor(networks.params("never-kept", SHOP), (5, bytes(32)))
        out = self.make()
        self.assertIn("name and settings are not", out)
        self.assertIn(record[:150], out)
        os.unlink(self.file)
        wallet.remember_anchor(networks.params("never-kept", SHOP), None)
        self.assertNotIn("WARNING", self.make())
        self.at("new")
        with networks.changing():
            networks.save("mine", {"mine": networks.fill({"bits": 6})})
        self.assertIn(
            f"speak of 'mine', as before, and not of '{NAME}'",
            self.say("take-copy", self.file, self.key, "--take")[0],
        )

    def test_a_long_name_hides_nothing(self):
        name = "n" * 190
        with networks.changing():
            networks.save(name, {name: SHOP})
        wallet.remember_notaries(networks.params(name, SHOP), self.notaries)
        self.make()
        out = self.say("take-copy", self.file, self.key)[0]
        self.assertIn(networks.number(name, SHOP), out)
        self.assertIn("3 of these 4", out)

    def test_another_window_that_replaces_the_notaries(self):
        """A reviewer's: they came back, since only the networks and the names had a lock."""
        self.make()
        self.at("new")
        real, said = keep._differences, []

        def between(found, now):
            with mock.patch.object(networks, "LOCK_WAIT", 0.1):
                with self.assertRaises(networks.Busy):
                    wallet.remember_notaries(networks.params("two", SHOP), self.notaries)
            said.append(1)
            return real(found, now)

        with mock.patch.object(keep, "_differences", between):
            self.assertTrue(self.say("take-copy", self.file, self.key, "--take")[1])
        self.assertEqual(said, [1])

    def test_a_copy_is_not_made_of_what_cannot_be_read(self):
        home = os.environ["HASHCHAIN_HOME"]
        for name in ALL:
            kept = whole(os.path.join(home, name))
            with open(os.path.join(home, name), "wb") as f:
                f.write(kept[:-9])
            out, good = self.say("keep-copy", self.file, self.key)
            self.assertFalse(good, name)
            self.assertIn("cannot be read", out)
            self.assertFalse(os.path.lexists(self.file))
            with open(os.path.join(home, name), "wb") as f:
                f.write(kept)

    def test_never_over_another_file(self):
        self.make()
        before = whole(self.file)
        self.assertIn("already", self.say("keep-copy", self.file, self.key)[0])
        os.symlink(os.path.join(self.folder, "nowhere"), self.file + "2")
        self.assertIn("already", self.say("keep-copy", self.file + "2", self.key)[0])
        self.assertEqual(
            (whole(self.file), os.path.lexists(os.path.join(self.folder, "nowhere"))),
            (before, False),
        )

    def test_check_reminds_of_it(self):
        """A copy that nobody makes protects nobody. And a reminder that always comes is not
        read."""

        def line(words=()):
            out = self.say("check")[0]
            found = [
                text
                for text in out.split("\n")
                if "on this machine only" in text or "changed since" in text
            ]
            self.assertLessEqual(len(found), 1, out)
            return found[0] if found else ""

        self.assertIn("LOOK  your networks, notaries and names are on this machine only", line())
        self.assertIn("on the same disk", self.make())  # (as this test's files are)
        self.assertIn("LOOK  the copy of your networks", self.say("check")[0])
        os.unlink(self.file)
        patch = mock.patch.object(keep, "same_disk", lambda path: False)
        patch.start()
        self.addCleanup(patch.stop)
        self.make()
        self.assertIn("good  a copy", line())
        people.learn([os.urandom(32)])  # (a payment is no change)
        self.assertIn("good  a copy", line())
        for change in (
            lambda: people.add("new", os.urandom(32), False),
            lambda: wallet.remember_notaries(self.params, None),
            lambda: wallet.remember_anchor(self.params, None),
        ):
            change()
            self.assertIn(
                "LOOK  your networks, notaries or names changed since the copy of", line()
            )
            os.unlink(self.file)
            self.make()
            self.assertIn("good  a copy", line())
        path = os.path.join(os.environ["HASHCHAIN_HOME"], people.FILE)
        kept = whole(path)
        with open(path, "wb") as f:
            f.write(kept[:-5])
        self.assertIn("BAD   error: " + path, self.say("check")[0])
        home = self.at("new")
        self.assertEqual(line(), "")  # (nothing told: nothing to copy)
        self.say("take-copy", self.file, self.key, "--take")
        self.assertIn("good  a copy", line())
        for data in (
            b"",
            b"[" * 9000,
            b"{}",
            b'{"made": 1e99, "told": "ab"}',
            b'{"made": "x", "told": 5}',
        ):
            with open(os.path.join(home, keep.NOTED), "wb") as f:
                f.write(data)
            self.assertIn("on this machine only", line())
        home = self.at("nameless")
        wallet.remember_anchor(networks.params("never-kept", SHOP), (5, bytes(32)))
        self.say("keep-copy", self.file + "3", self.key)
        self.assertIn(
            "LOOK  notaries or an anchor are kept for a network whose name", self.say("check")[0]
        )
        home = self.at("other")
        people.add("mine", os.urandom(32), False)
        self.say("take-copy", self.file, self.key, "--take")
        self.assertIn("on this machine only", line())  # (more is kept here than the copy holds)

    def test_no_place_for_the_note(self):
        real = files.replace

        def failing(path, data):
            if path.endswith(keep.NOTED):
                raise OSError(28, "No space left on device")
            real(path, data)

        with mock.patch.object(files, "replace", failing):
            self.make()
        self.assertTrue(os.path.exists(self.file))

    def test_any_file_at_all(self):
        self.make()
        copy, rng, new = whole(self.file), random.Random(3), self.at("new")
        inner = json.loads(json.loads(copy)["kept"])
        cases = [
            b"",
            b"{}",
            b"[]",
            b"null",
            b"[" * 100_000,
            b'{"kept": 1, "sig": ""}',
            copy[:-1],
            copy[:200],
            b"\xff" + copy,
        ]
        for _ in range(20):
            at = rng.randrange(len(copy))
            cases.append(copy[:at] + bytes([copy[at] ^ 1 << rng.randrange(7)]) + copy[at + 1 :])
        # (signed with the right key, and still nothing that can be taken: a later release's, say)
        for part in inner:
            for value in rng.sample((None, 5, "x", [1], {"x": 1}, {"x": None}), 2):
                if (part, value) in (("used", None), ("release", None), ("made", 5)):
                    continue
                text = json.dumps({**inner, part: value})
                cases.append(
                    json.dumps(
                        {"kept": text, "sig": sig.sign(self.key, keep._message(text)).hex()}
                    ).encode()
                )
        for data in cases:
            with open(self.file, "wb") as f:
                f.write(data)
            out, good = self.say("take-copy", self.file, self.key, "--take")
            if good:  # (a letter of what holds the two together: nothing that was signed)
                self.assertEqual(json.loads(json.loads(data)["kept"]), inner)
                shutil.rmtree(new)
                continue
            self.assertTrue("NOT YOURS" in out or "cannot be read" in out, out)
            self.assertEqual(self.look(new), {}, data[:300])


if __name__ == "__main__":
    unittest.main()
