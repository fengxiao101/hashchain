"""A window on the chain: pages for a browser on this machine, and no other.

It is a program of its own, not a part of the node, so a node has nothing new
that anybody could attack. It shows what the wallet can check: headers with
their work done, blocks that fit their headers, balances and tokens by proof.
And it says at the top of each page who vouches for that chain.

What is on a chain was written by strangers, and a page is a place where text
can turn into orders. So:

- no page has a script, and the browser is told to run none;
- text gets into a page only through `tag`, which escapes it;
- only this machine is listened to, and only under its own name: a web site
  could otherwise point a name of its own here, and read along;
- it can only look. There are no keys here, and nothing is ever sent.
"""

import base64
import hashlib
import html
import re
import threading
import time
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from . import history, vaults
from .chain import (
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    ON_VAULTS,
    ORDER,
    PAY,
    REFUND,
    RESCUE,
    TRANSFER,
    VAULT,
    WITHDRAW,
    ZERO_HASH,
    Invalid,
)
from .encoding import H
from .state import escrow_key, pool_key, token_balance_key, token_key, vault_key
from .light import steady
from .wallet import Stop, show_address

LATEST = 20  # blocks on the first page
LOOK_BACK = 100  # and those searched for what an address did
FRESH_SECONDS = 3  # so long a look at the chain counts as new
PATIENCE = 15  # longest spent on one page
BLOCKS_KEPT = 400  # read ones, so that the first page does not fetch them each time
NOTES_KEPT = 5
UNSHOWN_SECONDS = 20  # so long a block that no node showed is not asked for again
MOST_AT_ONCE = 8  # pages being made

STYLE = """
:root{color-scheme:light dark}
body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:0 auto;padding:1rem}
a{color:#2563eb;text-decoration:none}a:hover{text-decoration:underline}
header{display:flex;gap:1rem;align-items:center;flex-wrap:wrap;margin-bottom:1rem}
header b{font-size:1.2rem}form{margin-left:auto;display:flex;gap:.4rem}
input{width:20rem;max-width:60vw;padding:.35rem .5rem;font:inherit}button{padding:.35rem .8rem;font:inherit}
.sure,.unsure{padding:.5rem .8rem;border-radius:.4rem;margin-bottom:1rem}
.sure{background:#16a34a22}.unsure{background:#dc262622}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #8884;vertical-align:top}
td{overflow-wrap:anywhere}td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}
code{font:13px ui-monospace,monospace}
"""
POLICY = (
    "default-src 'none'; style-src 'sha256-"
    + base64.b64encode(hashlib.sha256(STYLE.encode()).digest()).decode()
    + "'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
)


class Markup(str):
    """Text that is a piece of a page already. Only `tag` makes it."""


def tag(name: str, /, *inside, **attributes) -> Markup:
    """`tag("a", "x < y", href="/z")`. Whatever is not Markup is escaped."""

    def text(value):
        if isinstance(value, Markup):
            return value
        if isinstance(value, (list, tuple)):
            return "".join(map(text, value))
        # (Letters that nobody sees, or that turn the text around, are shown as what they are.)
        return html.escape(
            "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in str(value))
        )

    given = "".join(
        f' {key.rstrip("_")}="{html.escape(str(value))}"' for key, value in attributes.items()
    )
    if name in ("input", "meta"):
        return Markup(f"<{name}{given}>")
    return Markup(f"<{name}{given}>{text(inside)}</{name}>")


def link(path: str, text: str) -> Markup:
    return tag("a", text, href=quote(path))


def short(data: bytes) -> str:
    return data.hex()[:12] + "…"


def number(value: int) -> str:
    return f"{value:,}"


def table(heads: tuple, rows: list) -> Markup:
    """A head that begins with "#" is over a column of numbers."""

    def row(kind, cells):
        return tag(
            "tr",
            [
                tag(kind, cell, **({"class": "n"} if head[:1] == "#" else {}))
                for head, cell in zip(heads, cells)
            ],
        )

    return tag(
        "table",
        row("th", [head.lstrip("#") for head in heads]),
        [row("td", cells) for cells in rows],
    )


class Explorer:
    def __init__(self, params, nodes, view, sure, outdated=lambda client: None):
        """`view(client, deadline, say)`: the chain to go by (see
        wallet.open_view). `sure(client)`: in words, who vouches for it;
        `outdated(client)`: why nothing here is to be gone by, or None."""
        self.params, self.nodes, self._view, self.sure, self.outdated = (
            params,
            nodes,
            view,
            sure,
            outdated,
        )
        self._client, self._looked, self._lock = None, -1e9, threading.Lock()
        # What the wallet warned of: said once there, here it must stay. By its words without the
        # numbers, so that a warning is there once. Remarks about single nodes are apart, for a node
        # can cause any number of them.
        self._warned, self._notes = OrderedDict(), OrderedDict()
        self._blocks, self._unshown, self._page = OrderedDict(), {}, threading.local()
        self._places = threading.BoundedSemaphore(MOST_AT_ONCE)

    # ---- what is shown --------------------------------------------------------

    def client(self):
        with self._lock:
            if time.monotonic() - self._looked > FRESH_SECONDS:
                self._client = self._view(self._client, steady() + PATIENCE, self._hear)
                self._looked = time.monotonic()
                if not self._client.short_of:  # it has caught up
                    for name in [n for n in self._warned if n.startswith("NOTE: this chain has")]:
                        del self._warned[name]
                if self._client.anchored and not getattr(self._client, "unsure", False):
                    for name in [
                        n
                        for n in self._warned
                        if n.startswith(
                            ("NOTE: the chain shown has", "NOTE: your own node has not got")
                        )
                    ]:
                        del self._warned[name]
            return self._client

    def _hear(self, text, *_, **__) -> None:
        print(text, flush=True)
        text = str(text)
        if not text.lower().startswith(("warning", "note")):
            return  # how far it has got
        kept, name = self._notes if text.startswith("note") else self._warned, re.sub(
            r"\d+", "#", text
        )
        kept.pop(name, None)
        kept[name] = time.strftime("%H:%M:%S"), text
        while len(self._notes) > NOTES_KEPT:
            self._notes.popitem(last=False)

    def _left(self) -> float:
        """Seconds that the page being made may still take. (For each block
        by itself, a node that never answers held a page for half an hour.)"""
        return max(0.0, getattr(self._page, "end", 0.0) - time.monotonic())

    def block(self, header):
        """The block that fits a header we have checked, or None."""
        with self._lock:
            if header.hash in self._blocks:
                self._blocks.move_to_end(header.hash)
                return self._blocks[header.hash]
            if time.monotonic() < self._unshown.get(header.hash, 0):
                return None
        if not self._left():
            return None
        try:
            block = self.nodes.block(self.params, header, self._left())
        except Stop:
            with self._lock:
                if len(self._unshown) > 1000:
                    self._unshown.clear()
                self._unshown[header.hash] = time.monotonic() + UNSHOWN_SECONDS
            return None
        else:
            with self._lock:
                self._blocks[header.hash] = block
                while len(self._blocks) > BLOCKS_KEPT:
                    self._blocks.popitem(last=False)
            return block

    def address(self, addr: bytes) -> Markup:
        return link("/address/" + show_address(addr), short(addr))

    def what(self, asset: bytes):
        if asset is None:  # asked of a vault that was made before the blocks that were read
            return "(of what, these blocks do not say)"
        return (
            "coin"
            if asset == ZERO_HASH
            else ["of token ", link("/token/" + asset.hex(), short(asset))]
        )

    def does(self, tx) -> list:
        """What a payment does, in words, with links."""
        kind = tx.kind
        if kind in (None, TRANSFER):
            asset, parts = tx.action[1] if kind else ZERO_HASH, []
            for to, amount in tx.outputs:
                parts += [
                    ", " if parts else "",
                    number(amount),
                    " ",
                    self.what(asset),
                    " to ",
                    self.address(to),
                ]
            return parts
        if kind == ISSUE:
            made = H(b"token", tx.txid)
            return [
                "makes token ",
                link("/token/" + made.hex(), short(made)),
                f", {number(tx.action[2])} of it",
            ]
        if kind == LOCK:
            made = H(b"escrow", tx.txid)
            return [
                "locks ",
                number(tx.action[2]),
                " ",
                self.what(tx.action[1]),
                " for ",
                self.address(tx.action[3]),
                f" up to block {tx.action[5]} in ",
                link("/escrow/" + made.hex(), "escrow " + short(made)),
            ]
        if kind in (CLAIM, REFUND):
            return [
                "claims " if kind == CLAIM else "takes back ",
                link("/escrow/" + tx.action[1].hex(), "escrow " + short(tx.action[1])),
            ]
        if kind == VAULT or kind in ON_VAULTS:
            name = H(b"vault", tx.txid) if kind == VAULT else tx.action[1]
            words = {
                VAULT: ["puts ", number(tx.action[2]), " ", self.what(tx.action[1]), " in"],
                PAY: ["has what was asked paid by"],
                RESCUE: ["rescues all from"],
            }.get(kind) or (
                ["asks ", number(tx.action[2]), " for ", self.address(tx.action[3]), " of"]
                if tx.action[2]
                else ["takes back what was asked of"]
            )
            return [*words, " ", link("/vault/" + name.hex(), "vault " + short(name))]
        token = self.what(tx.action[1])
        if kind == ORDER:
            coin, amount, least = tx.action[2:5]
            return [
                "offers ",
                number(amount),
                " ",
                "coin" if coin else token,
                f" for at least {number(least)} ",
                token if coin else "coin",
            ]
        if kind == DEPOSIT:
            return [
                "puts up to ",
                number(tx.action[2]),
                " coin and ",
                number(tx.action[3]),
                " ",
                token,
                " into the pool",
            ]
        if kind == WITHDRAW:
            return ["takes ", number(tx.action[2]), " shares out of the pool ", token]
        return [str(kind)]

    def first(self, client) -> list:
        rows = []
        for height in range(client.height, max(client.base, client.height - LATEST + 1) - 1, -1):
            header = client.at(height)
            block = self.block(header) if height else None
            moved = (
                sum(amount for tx in block.txs if not tx.action for _, amount in tx.outputs)
                if block
                else None
            )
            rows.append(
                (
                    link(f"/block/{height}", number(height)),
                    self.ago(header.timestamp),
                    "?" if block is None and height else number(len(block.txs) if block else 0),
                    "?" if block is None and height else number(moved or 0),
                    self.address(header.miner) if height else "the first block",
                )
            )
        return [
            tag("h1", f"Network {self.params.name}"),
            table(
                ("Blocks", "#Newest", "#Seconds between blocks", "#Reward for a block"),
                [
                    (
                        number(client.height),
                        self.ago(client.tip.timestamp),
                        self.params.block_seconds,
                        number(self.params.reward_at(client.height + 1)),
                    )
                ],
            ),
            tag("h2", "Latest blocks"),
            table(("Block", "Age", "#Payments", "#Coin paid", "Mined by"), rows),
        ]

    @staticmethod
    def ago(timestamp: int) -> str:
        seconds = int(time.time()) - timestamp
        if seconds < 0:
            return "just now"
        for size, name in ((86_400, "d"), (3600, "h"), (60, "min")):
            if seconds >= size:
                return f"{seconds // size} {name} ago"
        return f"{seconds} s ago"

    def one_block(self, client, name: str) -> list:
        header = None
        if len(name) == 64:
            wanted = bytes.fromhex(name)
            header = next(
                (h for h, known in zip(client.headers, client.hashes) if known == wanted), None
            )
        elif name.isascii() and name.isdigit() and len(name) < 16 and int(name) <= client.height:
            header = self.header(client, int(name))
        if header is None:
            raise Stop(
                "error: there is no such block, or it is too old to be looked up by its hash"
            )
        height, block = header.height, self.block(header) if header.height else None
        around = [
            link(f"/block/{height - 1}", "← before") if height else "",
            " ",
            link(f"/block/{height + 1}", "after →") if height < client.height else "",
        ]
        rows = [
            ("Hash", tag("code", header.hash.hex())),
            ("Blocks on top of it", number(client.height - height)),
            ("Time", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(header.timestamp))),
            ("Mined by", self.address(header.miner) if height else "nobody"),
            ("State root", tag("code", header.state_root.hex())),
            ("Target", tag("code", f"{header.target:064x}")),
        ]
        if client.params.notaries:
            rows.insert(
                2,
                (
                    "Final",
                    (
                        "yes: enough of your notaries signed it, or a later one"
                        if height <= client.final
                        else "NOT YET: your notaries have signed up to block "
                        f"{number(client.final)}"
                    ),
                ),
            )
        page = [tag("h1", f"Block {number(height)}"), tag("p", around), table(("", ""), rows)]
        if height and block is None:
            return [*page, tag("p", "No node shows what is in it.")]
        paid = [
            (tag("code", tx.txid.hex()), self.address(tx.sender), self.does(tx), number(tx.fee))
            for tx in (block.txs if block else ())
        ]
        return [
            *page,
            tag("h2", "1 payment" if len(paid) == 1 else f"{len(paid)} payments"),
            table(("Id", "From", "What", "#Fee"), paid) if paid else "",
        ]

    def header(self, client, height: int):
        """One of ours, or an older one that links up to them."""
        if height >= client.base:
            return client.at(height)
        if client.base - height > 500:
            raise Stop(
                f"error: the page reaches back to block {max(0, client.base - 500)}. The command "
                "'history' reads older ones"
            )
        return self.nodes.headers_below(
            height, client.base - 1, client.headers[0].prev, max(1.0, self._left())
        )[height]

    def one_address(self, client, addr: bytes) -> list:
        balance, count = self.nodes.account(client, addr)
        low = max(client.base, 1, client.height - LOOK_BACK + 1)
        events, missing = history.read(client.at, self.block, self.params, addr, low, client.height)
        words = {
            "mined": "mined",
            "in": "received",
            "out": "paid",
            "locked": "locked",
            "claimed": "received from escrow",
            "given": "claimed from its escrow",
            "refunded": "came back from escrow",
            "lost": "went back to who had locked it",
            "claim?": "claim or refund",
            "trade": "trade",
            "vaulted": "put in a vault",
            "rescued": "rescued from a vault",
            "unpaid": "taken from its vault by the rescue key",
            "vault-in": "received from a vault",
            "vault-out": "paid from its vault",
        }
        rows = [
            (
                link(f"/block/{e.height}", number(e.height)),
                words.get(e.what) or (self.does(e.tx) if e.tx else ""),
                "" if e.amount is None else [number(e.amount), " ", self.what(e.asset)],
                self.address(e.other) if e.other else "",
            )
            for e in reversed(events)
            if e.what not in ("claim?", "vault?") or e.other == addr
        ]
        unsure = sum(e.what in ("claim?", "vault?") and e.other != addr for e in events)
        # (no names here: others on this machine could read them)
        return [
            tag("h1", "Address"),
            tag("p", tag("code", show_address(addr))),
            tag(
                "p",
                "Before you pay an address, get it from the person, not from here: thieves make "
                "some that look like another and send a little coin from them, to be copied by "
                "mistake.",
            ),
            table(("#Coin", "#Payments made"), [(number(balance), number(count))]),
            tag("h2", f"In the newest {client.height - low + 1} blocks"),
            table(("Block", "What", "#Amount", "With"), rows) if rows else tag("p", "Nothing."),
            (
                tag(
                    "p",
                    f"{unsure} claims, refunds, or things done with vaults, in these blocks are of "
                    "what was put away before them. If any of it was for this address, it is not "
                    "shown here; the command 'history' with --since finds it.",
                    class_="unsure",
                )
                if unsure
                else ""
            ),
            (
                tag(
                    "p",
                    f"No node showed block {history.ranges(missing)} in time. What is in there is "
                    "not known: ask again.",
                    class_="unsure",
                )
                if missing
                else ""
            ),
        ]

    def one_token(self, client, token: bytes) -> list:
        found = self.nodes.entry(client, token_key(token))
        if found is None:
            raise Stop("error: there is no such token")
        issuer, supply, name = found
        pool = self.nodes.entry(client, pool_key(token))
        rows = [
            ("Id", tag("code", token.hex())),
            ("Made by", self.address(issuer)),
            ("There are", number(supply)),
            (
                "Its pool",
                f"{number(pool[0])} coin and {number(pool[1])} of the token" if pool else "none",
            ),
        ]
        return [
            tag("h1", "Token ", name.decode("utf-8", "backslashreplace")),
            tag("p", "Anybody can give a token any name. Only its id tells it from others."),
            table(("", ""), rows),
        ]

    def one_escrow(self, client, escrow: bytes) -> list:
        found = self.nodes.entry(client, escrow_key(escrow))
        if found is None:
            raise Stop(
                "error: there is no such escrow now: it was claimed or taken back, or never was"
            )
        asset, amount, sender, recipient, hashlock, deadline = found
        return [
            tag("h1", "Escrow"),
            table(
                ("", ""),
                [
                    ("Id", tag("code", escrow.hex())),
                    ("Holds", [number(amount), " ", self.what(asset)]),
                    ("Locked by", self.address(sender)),
                    ("For", self.address(recipient)),
                    ("Opens with the secret of", tag("code", hashlock.hex())),
                    ("Goes back from", f"block {number(deadline)}"),
                ],
            ),
        ]

    def one_vault(self, client, name: bytes) -> list:
        v = vaults.look(self.nodes, client, name)
        if v is None:
            raise Stop("error: there is no such vault now: it was emptied, or never was")
        spacing = self.params.block_seconds
        return [
            tag("h1", "Vault"),
            table(
                ("", ""),
                [
                    ("Id", tag("code", name.hex())),
                    ("Holds", [number(v.amount), " ", self.what(v.asset)]),
                    ("Who may ask", self.address(v.owner)),
                    ("Who may take all of it at once", self.address(v.rescuer)),
                    (
                        "Whoever asks waits",
                        f"{number(v.delay)} blocks, {vaults.about(v.delay, spacing)}",
                    ),
                    (
                        "Asked now",
                        (
                            [
                                number(v.asked),
                                " for ",
                                self.address(v.to),
                                f", from block {number(v.ready)} on",
                            ]
                            if v.asked
                            else "nothing"
                        ),
                    ),
                ],
            ),
        ]

    def find(self, client, text: str) -> str:
        """The path of what somebody typed."""
        text = text.strip().replace(",", "")
        if text.isascii() and text.isdigit() and len(text) < 16:
            return f"/block/{int(text)}"
        data = bytes.fromhex(text) if len(text) in (64, 72) and text.isascii() else b""
        if len(data) == 36 and show_address(data[:32]) == data.hex():
            return "/address/" + data.hex()
        if len(data) == 32:
            if data in client.hashes:
                return "/block/" + data.hex()
            for key, path in (
                (token_key(data), "/token/"),
                (escrow_key(data), "/escrow/"),
                (vault_key(data), "/vault/"),
            ):
                if self.nodes.entry(client, key) is not None:
                    return path + data.hex()
            for height in range(
                client.height, max(client.base, 1, client.height - LOOK_BACK + 1) - 1, -1
            ):
                block = self.block(client.at(height))
                if block and any(tx.txid == data for tx in block.txs):
                    return f"/block/{height}"
        raise Stop(
            "error: nothing by that name. Try a block's number or hash, an address, or the id of "
            f"a token, of an escrow, of a vault, or of a payment in the newest {LOOK_BACK} blocks"
        )

    # ---- one page -------------------------------------------------------------

    def answer(self, path: str) -> tuple:
        """(status, page or None, where to go instead or None)."""
        self._page.end, steps, client = time.monotonic() + PATIENCE, None, None
        try:
            parts = urlsplit(path)
            steps = [s for s in parts.path.split("/") if s]
            client = self.client()
            if not steps:
                inside, status = self.first(client), 200
            elif steps == ["find"]:
                return 303, None, self.find(client, parse_qs(parts.query).get("q", [""])[0][:200])
            elif len(steps) == 2 and steps[0] in ("block", "address", "token", "escrow", "vault"):
                kind, name = steps
                if kind == "block":
                    inside = self.one_block(client, name)
                elif kind == "address":
                    data = bytes.fromhex(name)
                    if len(data) != 36 or show_address(data[:32]) != data.hex():
                        raise Stop("error: that is not an address: its check does not fit")
                    inside = self.one_address(client, data[:32])
                else:
                    data = bytes.fromhex(name)
                    if len(data) != 32:
                        raise Stop("error: that is not an id")
                    inside = {
                        "token": self.one_token,
                        "escrow": self.one_escrow,
                        "vault": self.one_vault,
                    }[kind](client, data)
                status = 200
            else:
                inside, status = [tag("p", "There is no such page.")], 404
        except (Stop, Invalid, ValueError, OSError) as error:
            said = (
                str(error) if isinstance(error, Stop) else "that cannot be looked up: " + str(error)
            )
            inside, status = [tag("p", said.removeprefix("error: "))], (
                404 if client or steps is None else 503
            )
        return status, self.whole(client, inside, refresh=steps == []), None

    def whole(self, client, inside: list, refresh: bool) -> Markup:
        outdated = client and self.outdated(client)
        sure = (
            tag("div", "No node to go by at the moment.", class_="unsure")
            if client is None
            else tag(
                "div",
                (
                    "Every page here rests on "
                    if client.vouched
                    else "NOT VOUCHED FOR: this rests on "
                ),
                self.sure(client),
                ".",
                class_="sure" if client.vouched and not outdated else "unsure",
            )
        )
        said = [
            tag("div", f"{when}: {text}", class_="unsure")
            for when, text in [*self._warned.values(), *self._notes.values()]
        ]
        sure = [
            sure,
            tag("div", f"Do not go by this: {outdated}", class_="unsure") if outdated else "",
            said,
        ]
        head = tag(
            "head",
            tag("meta", charset="utf-8"),
            tag("title", "hashchain"),
            tag("meta", name="viewport", content="width=device-width"),
            (
                tag(
                    "meta",
                    **{"http-equiv": "refresh", "content": str(max(5, self.params.block_seconds))},
                )
                if refresh
                else ""
            ),
            Markup(f"<style>{STYLE}</style>"),
        )
        top = tag(
            "header",
            tag("b", link("/", "hashchain")),
            tag(
                "form",
                tag(
                    "input",
                    name="q",
                    placeholder="block, address, token, escrow, vault or payment",
                    maxlength="200",
                ),
                tag("button", "Find"),
                action="/find",
            ),
        )
        return Markup(
            "<!doctype html>" + tag("html", head, tag("body", top, sure, inside), lang="en")
        )


def serve(explorer: Explorer, port: int) -> ThreadingHTTPServer:
    """A server for this machine alone, not yet running."""

    class Handler(BaseHTTPRequestHandler):
        timeout = 10
        server_version, sys_version = "hashchain", ""

        def log_message(self, *_):
            pass

        def do_GET(self):
            # A web site cannot read these pages, but it could make a browser ask for them all day.
            if self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin"):
                return self.reply(
                    403, "text/plain", b"not from another site; type the address yourself"
                )
            # Under another name it was a web site that sent the browser here (and could read the
            # answer).
            if self.headers.get("Host") not in (
                f"127.0.0.1:{self.server.server_port}",
                f"localhost:{self.server.server_port}",
            ):
                return self.reply(403, "text/plain", b"not under that name")
            if len(self.path) > 500:
                return self.reply(400, "text/plain", b"too long")
            if not explorer._places.acquire(blocking=False):
                return self.reply(503, "text/plain", b"busy; try again")
            try:
                status, page, elsewhere = explorer.answer(self.path)
            # a fault of ours: said, not hidden, and the next page still comes
            except Exception as error:
                return self.reply(
                    500, "text/plain", f"this page failed: {type(error).__name__}".encode()
                )
            finally:
                explorer._places.release()
            self.reply(
                status,
                "text/html; charset=utf-8",
                (page or "").encode("utf-8", "replace"),
                elsewhere,
            )

        def reply(self, status, kind, body, elsewhere=None):
            self.send_response(status)
            for name, value in (
                ("Content-Type", kind),
                ("Content-Length", str(len(body))),
                ("Content-Security-Policy", POLICY),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Cache-Control", "no-store"),
                ("Cross-Origin-Resource-Policy", "same-origin"),
            ):
                self.send_header(name, value)
            if elsewhere:
                self.send_header("Location", elsewhere)
            self.end_headers()
            self.wfile.write(body)

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def handle_error(self, request, client_address):
            pass  # a browser that went away

    return Server(("127.0.0.1", port), Handler)
