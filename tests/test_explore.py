"""The pages for a browser: they show what was checked, and nothing that a
stranger wrote on the chain becomes a part of the page."""

import html.parser
import http.client
import re
import threading
import unittest
from unittest import mock

from hashchain import explore, wallet
from hashchain.chain import ISSUE, LOCK, TRANSFER, Block
from hashchain.encoding import H
from hashchain.node import Node
from .helpers import cli
from tests.helpers import fresh_wallet, key
from tests.test_wallet import BASE, MINER, PARAMS, mine_on

EVIL = b"<svg/onload=a()>"  # 16 bytes: as long as a name may be


class Page(html.parser.HTMLParser):
    """What a browser makes of it."""

    def __init__(self, text):
        super().__init__()
        self.tags, self.links, self.attributes = set(), [], set()
        self.feed(text)

    def handle_starttag(self, name, attributes):
        self.tags.add(name)
        self.attributes |= {a for a, _ in attributes}
        self.links += [value for a, value in attributes if a == "href"]


class ExploreTests(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        self.alice, self.bob = key("alice"), key("bob")
        self.node = Node(PARAMS)
        self.addCleanup(self.node.stop)
        self.url = f"http://127.0.0.1:{self.node.start()}"
        mine_on(self.node, self.alice.addr, count=3)
        self.pay = self.alice.pay(self.bob.addr, 70_000, 0, 9000, PARAMS)
        self.issue = self.alice.act((ISSUE, EVIL, 5000), 1, 9000, PARAMS)
        self.token = H(b"token", self.issue.txid)
        self.lock = self.alice.act(
            (LOCK, bytes(32), 60_000, self.bob.addr, bytes(range(32)), 90), 2, 9000, PARAMS
        )
        self.gift = self.alice.act(
            (TRANSFER, self.token), 3, 9000, PARAMS, outputs=[(self.bob.addr, 77)]
        )
        mine_on(self.node, MINER, [self.pay, self.issue, self.lock, self.gift])
        mine_on(self.node, MINER)

    def open(self, *more, own=True):
        """The pages as the command makes them, served."""
        made = []

        def serve(explorer, port):
            made.append(explore_serve(explorer, 0))
            return mock.Mock(server_port=0)

        explore_serve = explore.serve
        argv = [
            "hashchain",
            *BASE,
            "explore",
            "--node",
            self.url,
            *(["--trust-node", self.url] if own else []),
            *more,
        ]
        with (
            mock.patch.object(explore, "serve", serve),
            mock.patch("sys.argv", argv),
            mock.patch("builtins.print"),
        ):
            cli.main()
        server = made[0]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_port

    def get(self, path, method="GET", **headers):
        line = http.client.HTTPConnection("127.0.0.1", self.port, timeout=60)
        self.addCleanup(line.close)
        given = {"Host": f"127.0.0.1:{self.port}"} | {
            k.replace("_", "-"): v for k, v in headers.items()
        }
        line.putrequest(method, path, skip_host=True)
        for name, value in given.items():
            line.putheader(name, value)
        line.endheaders()
        with mock.patch("builtins.print"):
            reply = line.getresponse()
            return reply.status, reply.read().decode(), reply.headers

    def everywhere(self):
        """Every page that can be reached from the first by its links."""
        seen, left = {}, ["/"]
        while left:
            path = left.pop()
            if path not in seen:
                status, text, headers = self.get(path)
                self.assertEqual(status, 200, path)
                seen[path] = text, headers
                left += Page(text).links
        return seen

    def test_what_strangers_wrote_stays_text_on_every_page(self):
        self.open()
        pages = self.everywhere()
        self.assertGreater(len(pages), 10)
        self.assertIn("&lt;svg/onload=a()&gt;", pages["/token/" + self.token.hex()][0])
        for path, (text, headers) in pages.items():
            page = Page(text)
            self.assertLessEqual(
                page.tags,
                {
                    "html",
                    "head",
                    "meta",
                    "title",
                    "style",
                    "body",
                    "header",
                    "b",
                    "a",
                    "form",
                    "input",
                    "button",
                    "div",
                    "h1",
                    "h2",
                    "p",
                    "table",
                    "tr",
                    "th",
                    "td",
                    "code",
                },
            )
            self.assertFalse(
                [a for a in page.attributes if a.startswith("on") or a in ("src", "style")]
            )
            self.assertTrue(
                all(
                    re.fullmatch(r"/|/(block/\d+|address/\w{72}|(token|escrow)/\w{64})", to)
                    for to in page.links
                ),
                page.links,
            )
            self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
            self.assertNotIn("unsafe", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")

    def test_what_is_typed_stays_text_too(self):
        self.open()
        for typed in (
            "%3Cscript%3Ealert(1)%3C/script%3E",
            "%22%3E%3Cb%3E",
            "%0d%0aSet-Cookie:a=b",
            "%E2%80%AE",
            "٣",
            "-1",
            "9" * 100,
            "00" * 32,
            "zz" * 32,
            "%00",
            "//evil.example",
        ):
            for path in (
                f"/find?q={typed}",
                f"/block/{typed}",
                f"/address/{typed}",
                f"/token/{typed}",
                f"/escrow/{typed}",
                f"/{typed}",
            ):
                if not path.isascii():
                    continue
                status, text, headers = self.get(path)
                self.assertIn(status, (400, 404), path)
                self.assertNotIn("Set-Cookie", headers)
                self.assertNotIn("Location", headers)
                self.assertLessEqual(Page(text).tags & {"script", "b"}, {"b"})
                self.assertNotIn("<script", text)
                self.assertNotIn("\u202e", text)

    def test_the_style_is_the_one_the_browser_is_told_of(self):
        import base64
        import hashlib

        self.open()
        _, text, headers = self.get("/")
        style = re.search("<style>(.*?)</style>", text, re.S)[1]
        self.assertIn(
            "'sha256-" + base64.b64encode(hashlib.sha256(style.encode()).digest()).decode() + "'",
            headers["Content-Security-Policy"],
        )

    def test_no_other_web_site_gets_an_answer(self):
        self.open()
        self.assertEqual(self.get("/", Host=f"localhost:{self.port}")[0], 200)
        for host in (
            f"evil.example:{self.port}",
            "127.0.0.1",
            f"127.0.0.1.evil.example:{self.port}",
            "",
        ):
            status, text, _ = self.get("/", Host=host)
            self.assertEqual((status, text), (403, "not under that name"))
        for site in ("cross-site", "same-site"):
            self.assertEqual(self.get("/", Sec_Fetch_Site=site)[0], 403)
        self.assertEqual(self.get("/", Sec_Fetch_Site="none")[0], 200)
        self.assertEqual(self.get("/", "POST")[0], 501)

    def test_only_this_machine_is_listened_to(self):
        server = explore.serve(None, 0)
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_address[0], "127.0.0.1")

    def test_what_is_found(self):
        self.open()
        bob = wallet.show_address(self.bob.addr)
        block = self.node.chain.main[4].hex()
        for typed, to in (
            ("4", "/block/4"),
            (block, "/block/" + block),
            (bob, "/address/" + bob),
            (self.token.hex(), "/token/" + self.token.hex()),
            (self.pay.txid.hex(), "/block/4"),
            (H(b"escrow", self.lock.txid).hex(), "/escrow/" + H(b"escrow", self.lock.txid).hex()),
        ):
            status, _, headers = self.get("/find?q=" + typed)
            self.assertEqual((status, headers["Location"]), (303, to))
            self.assertEqual(self.get(to)[0], 200)
        text = self.get("/address/" + bob)[1]
        for part in ("70,000", "60,000", "77"):
            self.assertIn(part, text)
        self.assertEqual(self.get("/block/6")[0], 404)
        wrong = bob[:-1] + ("0" if bob[-1] != "0" else "1")
        self.assertIn("its check does not fit", self.get("/address/" + wrong)[1])

    def test_a_node_that_lies_is_not_repeated(self):
        """It shows a block with other payments, and a balance of its own making."""
        real, header = self.node.handle_get, self.node.chain.headers[self.node.chain.main[4]]
        fake = Block(header, [self.alice.pay(MINER, 999_999, 0, 9000, PARAMS)])

        def lying(path):
            if path.startswith("/block/slim/" + header.hash.hex()):
                return 200, {"slim": fake.slim().hex()}
            if path.startswith("/block/raw/" + header.hash.hex()):
                return 200, {"block": fake.encode().hex()}
            status, reply = real(path)
            if path.startswith("/proof/") and status == 200:
                reply = {"proof": reply["proof"] | {"leaf": "11" * 48}}
            return status, reply

        self.node.handle_get = lying
        self.open()
        status, text, _ = self.get("/block/4")
        self.assertIn("No node shows what is in it", text)
        self.assertNotIn("999,999", text)
        self.assertEqual(self.get("/address/" + wallet.show_address(self.bob.addr))[0], 404)

    def test_it_says_when_nobody_vouches_and_when_no_node_answers(self):
        self.open(own=False)
        self.assertIn('<div class="unsure">NOT VOUCHED FOR', self.get("/")[1])
        self.open()
        self.assertIn('<div class="sure">Every page', self.get("/")[1])
        self.node.stop()
        with mock.patch.object(explore, "FRESH_SECONDS", -1):
            status, text, _ = self.get("/")
        self.assertEqual(status, 503)
        self.assertIn("No node to go by", text)

    def test_a_warning_of_the_wallet_stays_on_the_page(self):
        """That a chain was replaced is said once, in a terminal nobody watches."""
        mine_on(self.node, count=20)
        self.open()
        self.get("/")
        other = Node(PARAMS)
        self.addCleanup(other.stop)
        mine_on(other, self.bob.addr, count=40)
        self.node.chain = other.chain
        with mock.patch.object(explore, "FRESH_SECONDS", -1):
            self.get("/")
        for _ in range(2):
            text = self.get("/")[1]
            self.assertRegex(text, '<div class="unsure">[^<]*WARNING')

    def test_a_fault_of_ours_ends_one_page_and_no_more(self):
        self.open()
        with mock.patch.object(explore.Explorer, "first", side_effect=KeyError("a secret path")):
            status, text, _ = self.get("/")
        self.assertEqual((status, text), (500, "this page failed: KeyError"))
        self.assertEqual(self.get("/")[0], 200)

    def test_tag_escapes_whatever_is_not_from_tag(self):
        self.assertEqual(
            explore.tag("p", "<&\"'", title='"><x'),
            '<p title="&quot;&gt;&lt;x">&lt;&amp;&quot;&#x27;</p>',
        )
        self.assertEqual(
            explore.tag("p", explore.tag("b", "<"), ["<", ("<",)]), "<p><b>&lt;</b>&lt;&lt;</p>"
        )
        self.assertEqual(explore.tag("p", "a\u202eb\x00"), "<p>a\\u202eb\\u0000</p>")


if __name__ == "__main__":
    unittest.main()
