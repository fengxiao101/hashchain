"""What `check` says of a setup. Whoever reads "good" relies on it."""

import dataclasses
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from hashchain import checkup, line, net, sig, wallet
from hashchain.chain import Tx, address, sign_tx
from hashchain.net import make_server
from hashchain.node import Node

from .helpers import key
from .test_wallet import BASE, MINER, PARAMS, mine_on, run


class CheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = tempfile.TemporaryDirectory()
        cls.plain, cls.locked = (
            os.path.join(cls.keys.name, name) for name in ("plain.pem", "locked.pem")
        )
        sig.generate_key(cls.plain)
        sig.generate_key(cls.locked, passphrase="a long passphrase")

    @classmethod
    def tearDownClass(cls):
        cls.keys.cleanup()

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = os.path.realpath(folder.name)
        patch = mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.folder, "home"))
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(setattr, net, "SECRETS", {})

    def check(self, *keys, base=BASE):
        out, stop = run("check", *keys, base=base, trust=False)
        self.assertEqual(stop is not None, "\nBAD " in "\n" + out)
        return out

    def key(self, which, *under):
        folder = os.path.join(self.folder, *under)
        os.makedirs(folder, exist_ok=True)
        return shutil.copy(which, folder)

    def line_with(self, text, out):
        found = [l for l in out.split("\n") if text in l]
        self.assertEqual(len(found), 1, (text, out))
        return found[0][:4].strip()

    def test_keys(self):
        good, bare = self.key(self.locked), self.key(self.plain)
        self.record(good)
        out = self.check(good, bare)
        self.assertEqual(self.line_with("locked.pem looks complete, and is locked", out), "good")
        self.assertEqual(self.line_with("record of payments is there and whole", out), "good")
        self.assertEqual(self.line_with("plain.pem has no passphrase", out), "LOOK")
        self.assertEqual(self.line_with("plain.pem has no record", out), "LOOK")
        self.assertEqual(out.count("locked.pem"), 1)  # nothing else to say of that one
        os.chmod(good, 0o640)
        open(good + ".sent", "w").write("{")
        out = self.check(
            good,
            self.key(self.locked, "Dropbox"),
            os.path.join(self.folder, "none.pem"),
            self.folder,
        )
        self.assertEqual(self.line_with("others on this machine can read", out), "BAD")
        self.assertEqual(self.line_with(good + ".sent, is damaged", out), "BAD")
        self.assertEqual(self.line_with("copied to a cloud service", out), "LOOK")
        self.assertEqual(self.line_with("none.pem cannot be used", out), "BAD")
        self.assertEqual(self.line_with("is no file", out), "BAD")

    def record(self, path):
        wallet.Record(path, b"", b"").save()

    def test_records_that_the_wallet_would_refuse(self):
        good = self.key(self.locked)
        self.record(good)
        whole = json.load(open(good + ".sent"))
        for bad in (
            {},
            [],
            5,
            None,
            {"sent": 5},
            {**whole, "sum": "00"},
            {**whole, "seen": 7},
            {"sent": [{"tx": "00"}]},
            {"sent": [5]},
        ):
            with open(good + ".sent", "w") as f:
                json.dump(bad, f)
            self.assertRaises(wallet.Stop, wallet.Record.sound, good)
            self.assertEqual(self.line_with("is damaged", self.check(good)), "BAD", bad)
        os.remove(good + ".sent")
        open(good + ".notary", "w").write("[")
        self.assertEqual(
            self.line_with("signed as a notary cannot be read", self.check(good)), "BAD"
        )

    def test_locked_and_whole(self):
        raw = open(self.locked, "rb").read()
        lines = raw.split(b"\n")
        for bad in (
            raw[:60],
            raw[:-30],
            lines[0] + b"\njunk\n" + lines[-2],
            b"\n".join(lines[:1] + lines[2:]),
            b"\n".join(lines[:2] + lines[3:]),
            raw.replace(lines[1][:4], b"AAAA"),
        ):
            path = os.path.join(self.folder, "cut.pem")
            open(path, "wb").write(bad)
            self.assertEqual(
                self.line_with("begins like a locked key", self.check(path)), "BAD", bad
            )

    def test_who_else_can_get_at_it(self):
        key = self.key(self.locked, "in", "OneDrive - Company")
        self.assertEqual(self.line_with("copied to a cloud", self.check(key)), "LOOK")
        key = self.key(self.locked, "a", "b")
        self.record(key)
        os.chmod(key + ".sent", 0o666)
        self.assertEqual(self.line_with("can change " + key + ".sent", self.check(key)), "BAD")
        os.chmod(key + ".sent", 0o600)
        self.assertNotIn("others on this machine", self.check(key))
        os.chmod(os.path.join(self.folder, "a"), 0o777)
        self.assertEqual(self.line_with("in the place of", self.check(key)), "BAD")
        # (as /tmp: only the owner moves files there)
        os.chmod(os.path.join(self.folder, "a"), 0o1777)
        self.assertNotIn("in the place of", self.check(key))
        os.link(key, os.path.join(self.folder, "second"))
        self.assertEqual(self.line_with("1 other name(s)", self.check(key)), "LOOK")

    @unittest.skipUnless(os.uname().sysname == "Darwin", "access lists of a Mac")
    def test_an_access_list(self):
        key = self.key(self.locked)
        self.addCleanup(subprocess.run, ["/bin/chmod", "-N", key, self.folder], check=True)
        me = __import__("pwd").getpwuid(os.getuid()).pw_name
        for path, entry, told in (
            (key, f"user:{me} allow read", False),
            (self.folder, "everyone allow list", False),
            (self.folder, "everyone allow add_file,delete_child", True),
        ):
            subprocess.run(["/bin/chmod", "+a", entry, path], check=True)
            self.assertEqual("others on this machine" in self.check(key), told, entry)
            subprocess.run(["/bin/chmod", "-N", path], check=True)
        subprocess.run(["/bin/chmod", "+a", "everyone deny delete", key], check=True)
        self.assertNotIn("others on this machine", self.check(key))
        subprocess.run(["/bin/chmod", "+a", "everyone allow read", key], check=True)
        self.assertEqual(self.line_with("others on this machine can read", self.check(key)), "BAD")

    def test_folders_of_a_group(self):
        """On many Linux systems each user has a group alone, and folders that it may write in."""
        key = self.key(self.locked, "a")
        os.chmod(os.path.dirname(key), 0o775)
        for others, told in ((True, True), (False, False)):
            with mock.patch.object(checkup, "_shared", lambda gid: others):
                self.assertEqual("in the place of" in self.check(key), told)
        import pwd
        import grp

        me = pwd.getpwuid(os.getuid())
        with (
            mock.patch.object(grp, "getgrgid", lambda gid: mock.Mock(gr_mem=[me.pw_name])),
            mock.patch.object(pwd, "getpwall", lambda: [me]),
        ):
            self.assertFalse(checkup._shared(me.pw_gid))
        with (
            mock.patch.object(grp, "getgrgid", lambda gid: mock.Mock(gr_mem=["eve"])),
            mock.patch.object(pwd, "getpwall", lambda: [me]),
        ):
            self.assertTrue(checkup._shared(me.pw_gid))

    def test_without_ls(self):
        key = self.key(self.locked)
        open(key + ".sent", "w").write("{")
        real = subprocess.run
        with mock.patch.object(
            checkup.subprocess,
            "run",
            lambda argv, **more: real(["/no/such"] + argv[1:] if argv[0] == "ls" else argv, **more),
        ):
            out = self.check(key)
        self.assertEqual(self.line_with("could not be looked at", out), "LOOK")
        self.assertEqual(self.line_with("is damaged", out), "BAD")  # (the rest is looked at)

    def test_a_record_that_is_not_this_keys(self):
        key_, other = self.key(self.plain), key("alice")
        entry = wallet.Entry(
            sign_tx(
                Tx(PARAMS.chain_id, *sig.public_key(other.file), 0, 1, ((MINER, 5),), b"", (), 99),
                other.file,
            ),
            "waiting",
            0,
        )
        for sender, change in ((other.addr, None), (address(*sig.public_key(key_)), None)):
            record = wallet.Record(key_, PARAMS.chain_id, sender)
            record.entries = [entry]
            record.save()
        self.assertEqual(self.line_with("is of another key", self.check(key_)), "LOOK")
        mine = sign_tx(
            Tx(PARAMS.chain_id, *sig.public_key(key_), 0, 1, ((MINER, 5),), b"", (), 99), key_
        )
        for tx, grade in (
            (mine, "whole"),
            (
                dataclasses.replace(mine, sig=mine.sig[:-1] + bytes([mine.sig[-1] ^ 1])),
                "never signed",
            ),
        ):
            record.entries = [dataclasses.replace(entry, tx=tx)]
            record.save()
            self.assertIn(grade, self.check(key_))

    def test_a_notarys_record_beside_a_link(self):
        real = self.key(self.locked, "real")
        link = os.path.join(self.folder, "link.pem")
        os.symlink(real, link)
        open(link + ".notary", "w").write("[")
        self.assertEqual(
            self.line_with("signed as a notary cannot be read", self.check(link)), "BAD"
        )

    def test_a_key_reached_by_a_link(self):
        """Its record is beside the file itself, as for the wallet."""
        key = self.key(self.locked, "real")
        link = os.path.join(self.folder, "link.pem")
        os.symlink(key, link)
        self.record(key)
        self.assertEqual(
            self.line_with("record of payments is there and whole", self.check(link)), "good"
        )
        self.record(link)
        self.assertEqual(self.line_with("beside the link", self.check(link)), "BAD")

    def test_long_names_stay_apart(self):
        keys = [self.key(self.locked, *["d" * 100] * 3, last) for last in "xy"]
        out = self.check(*keys)
        for last in "xy":
            self.assertIn(f"/{last}/locked.pem looks complete", out)

    def test_a_folder_that_others_could_write_in(self):
        self.addCleanup(setattr, wallet.told, "found_open", "")
        os.mkdir(wallet._home())
        os.chmod(wallet._home(), 0o777)
        self.assertEqual(
            self.line_with("could write in", self.check().split("WARNING", 1)[1].split("\n", 1)[1]),
            "BAD",
        )

    def test_a_key_that_git_would_publish(self):
        os.mkdir(os.path.join(self.folder, ".git"))
        self.assertEqual(
            self.line_with("under git", self.check(self.key(self.locked, "a", "b"))), "LOOK"
        )

    def test_junk_is_no_key(self):
        path = os.path.join(self.folder, "junk.pem")
        open(path, "w").write("nothing")
        self.assertEqual(self.line_with("cannot be used as a key", self.check(path)), "BAD")

    def test_an_openssl_that_is_no_good(self):
        for what, how in (
            ("verify", dict(return_value=True)),
            ("verify", dict(return_value=False)),
            ("generate_key", dict(side_effect=sig.SignatureError("none"))),
        ):
            with mock.patch.object(sig, what, **how):
                out = self.check()
            self.assertTrue(out.startswith("BAD "), out)
            self.assertIn("you have named no node", out)  # the rest is looked at all the same
        with mock.patch.object(line, "available", lambda: False):
            self.assertEqual(self.line_with("cannot close a line", self.check()), "LOOK")

    def test_the_network(self):
        out = self.check()
        self.assertEqual(self.line_with("is not kept here", out), "LOOK")
        self.assertEqual(self.line_with("could have guessed", out), "LOOK")
        self.assertEqual(self.line_with("work alone", out), "LOOK")
        shop = ["--network", "shop-5f0c1d9a77e2b346"]
        run("network-use", base=shop, trust=False)
        out = self.check(base=[*shop, "--anchor", "5:" + "ab" * 32])
        self.assertEqual(self.line_with("is kept", out), "good")
        self.assertEqual(self.line_with("held against block 5", out), "good")
        for text in ("guessed", "work alone", "need no memory"):
            self.assertNotIn(text, out)
        open(os.path.join(self.folder, "home", "networks.json"), "w").write("{")
        self.assertEqual(self.line_with("cannot be read", self.check()), "BAD")

    def node(self, **more):
        node = Node(PARAMS, **more)
        self.addCleanup(node.stop)
        return node, f"http://127.0.0.1:{node.start()}"

    def test_ones_own_node(self):
        self.assertEqual(self.line_with("named no node of yours", self.check()), "BAD")
        node, url = self.node()
        wallet.remember_own_nodes(PARAMS, [url])
        self.assertEqual(self.line_with("has no block yet", self.check()), "LOOK")
        mine_on(node, MINER, count=2)
        out = self.check()
        self.assertEqual(self.line_with("its newest block, 2, is", out), "good")
        self.assertEqual(self.line_with("has no neighbours", out), "LOOK")
        made = node.chain.headers[node.chain.tip].timestamp
        limit = wallet.STALE_INTERVALS * PARAMS.block_seconds  # (what the wallet itself goes by)
        for later, words, grade in (
            (limit - 5, "seconds old", "good"),
            (limit + 5, "nothing newer for 5 minutes", "LOOK"),
            (5 - PARAMS.max_future_seconds, "is 0 seconds old", "good"),
            (-3600, "60 minutes from now", "BAD"),
        ):
            with mock.patch.object(checkup.time, "time", lambda: made + later):
                self.assertEqual(self.line_with(words, self.check()), grade)
        with (
            mock.patch.object(type(PARAMS), "max_future_seconds", 720),
            mock.patch.object(checkup.time, "time", lambda: made - 600),
        ):
            # (slower networks allow more)
            self.assertEqual(self.line_with("is 0 seconds old", self.check()), "good")
        with mock.patch.object(node, "alone", lambda: True):
            self.assertEqual(self.line_with("hears from none", self.check()), "BAD")
        node.last_disk_error = "the disk \x1b[2J is full"
        self.assertEqual(self.line_with("says: the disk", self.check()), "LOOK")
        self.assertNotIn("\x1b", self.check())
        node.stop()
        self.assertEqual(self.line_with("does not answer", self.check()), "BAD")

    def test_a_node_elsewhere(self):
        """Its address is not of this machine, so whoever is on the line could speak for it."""
        url = "http://10.9.9.9:1"
        wallet.remember_own_nodes(PARAMS, [url])
        with mock.patch.object(net, "http_json", side_effect=OSError("away")):
            self.assertEqual(self.line_with("proves nothing", self.check()), "BAD")
            wallet.remember_secrets([url], b"\7" * 32)
            out = self.check()
        self.assertEqual(self.line_with("closed line only", out), "good")
        self.assertNotIn("proves nothing", out)

    def test_a_node_of_another_network_or_of_nonsense(self):
        answers = {}
        server = make_server(
            "127.0.0.1", 0, lambda path: (200, answers), lambda path, body: (404, {})
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        wallet.remember_own_nodes(PARAMS, [f"http://127.0.0.1:{server.server_address[1]}"])
        answers.update(chain_id="00" * 32, name="else")
        self.assertEqual(self.line_with("of another network: 'else'", self.check()), "BAD")
        other = Node(PARAMS)
        self.addCleanup(other.stop)
        mine_on(other, MINER, count=2)
        real = other.handle_get("/headers/from/1")[1]["headers"]
        for height, headers in (
            (True, real),
            (2, real),
            (10**400, real),
            (float("inf"), real),
            (1.0, real),
            (-1, real),
            (None, []),
            ("x", []),
            (1, []),
            (1, ["zz"]),
            (1, [5]),
            (1, {}),
            (1, None),
        ):
            answers.clear()
            answers.update(chain_id=PARAMS.chain_id.hex(), height=height, headers=headers)
            self.assertEqual(self.line_with("does not answer as it should", self.check()), "BAD")

    def test_two_of_ones_own_that_differ(self):
        (a, url_a), (b, url_b) = self.node(), self.node()
        wallet.remember_own_nodes(PARAMS, [url_a, url_b])
        mine_on(a, MINER, count=9)
        mine_on(b, key("alice").addr, count=8)
        self.assertEqual(self.line_with("they differ at block 2", self.check()), "BAD")

    def test_two_of_ones_own_that_agree(self):
        a, url_a = self.node()
        b, url_b = self.node(peers=[url_a])
        wallet.remember_own_nodes(PARAMS, [url_a, url_b])
        mine_on(a, MINER, count=9)
        end = time.time() + 20
        while b.chain.height < 9 and time.time() < end:
            time.sleep(0.1)
        out = self.check()
        self.assertEqual(out.count("its newest block, 9, is"), 2)
        self.assertNotIn("histories", out)

    def test_one_that_breaks_does_not_hide_the_next(self):
        _, url = self.node()
        wallet.remember_own_nodes(PARAMS, [url])
        with (
            mock.patch.object(checkup, "_whole", side_effect=OverflowError("x")),
            mock.patch.object(
                sig, "generate_key", side_effect=subprocess.TimeoutExpired("openssl", 60)
            ),
        ):
            out = self.check(self.key(self.locked), self.key(self.plain))
        self.assertEqual(self.line_with("could not be looked at to the end", out), "BAD")
        self.assertEqual(self.line_with("signatures do not work here", out), "BAD")
        self.assertEqual(self.line_with("plain.pem has no passphrase", out), "LOOK")
        self.assertEqual(self.line_with("has no block yet", out), "LOOK")

    def test_whether_it_goes_by_the_same_notaries(self):
        from hashchain.notary import Notaries

        who = [bytes([n]) * 32 for n in (1, 2, 3)]
        node, url = self.node(notaries=Notaries(PARAMS.chain_id, who, 3, PARAMS.edition_at))
        wallet.remember_own_nodes(PARAMS, [url])
        self.assertEqual(
            self.line_with("goes by notaries, and you name none", self.check()), "LOOK"
        )
        wallet.remember_notaries(PARAMS, (who, 2))
        self.assertEqual(self.line_with("other notaries than you", self.check()), "LOOK")
        wallet.remember_notaries(PARAMS, (who, 3))
        out = self.check()
        self.assertEqual(self.line_with("3 of 3 notaries", out), "good")
        self.assertNotIn("other notaries", out)

    def test_it_changes_nothing(self):
        node, url = self.node()
        wallet.remember_own_nodes(PARAMS, [url])
        key = self.key(self.plain)

        def seen():
            return {
                os.path.join(at, f): open(os.path.join(at, f), "rb").read()
                for at, _, names in os.walk(self.folder)
                for f in names
            }

        before = seen()
        with mock.patch.object(net, "http_json", wraps=net.http_json) as asked:
            self.check(key)
        self.assertEqual(seen(), before)
        self.assertEqual({call.args[0] for call in asked.call_args_list}, {"GET"})
        shutil.rmtree(wallet._home())
        self.check(key)
        self.assertFalse(os.path.lexists(wallet._home()))


if __name__ == "__main__":
    unittest.main()
