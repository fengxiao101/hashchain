"""One or more nodes, none of them believed. Questions are answered by whichever
gives an answer that checks out; payments go to all of them."""

import time

from .. import net, pool
from ..chain import CLAIM, Block, Invalid, Params, Tx, tx_root
from ..light import LightClient, decode_header, steady
from ..net import NotConnected, http_json
from .told import node_secrets
from .words import Stop, safe, same_url

OTHERS_SECONDS = 5  # longest spent on other nodes, in all, once the user's own has answered
OWN_TRIES = 3  # times a claim is given to the user's own node before others see its secret
SLOW = 2  # a node that took longer than this is asked last from then on
OWN_SECONDS = 20  # longest spent, in all those times, on the user's own nodes


class Nodes:
    own_said = None  # what the user's own nodes answered to the last offer, if clearly
    own_reason = ""  # and if they refused, why
    exposed = True  # whether some node has it now, or somebody else's was sent it
    asked = False  # whether a node of the user's own was sent it and gave no answer

    def __init__(self, urls: list, own: list = ()):
        self.urls = list(dict.fromkeys(same_url(u) for u in urls))
        self.own = [u for u in self.urls if u in own]
        # (here, because nobody asks a node anything without one of these)
        net.SECRETS = node_secrets()
        self._slow = set()
        self.rested()

    def rested(self) -> None:
        """Other nodes may be waited for again, OTHERS_SECONDS in all."""
        self._spare = OTHERS_SECONDS

    def _in_turn(self) -> list:
        """The user's own first, however slow they once were; then the quick
        ones: a node that answers just inside the time limit would otherwise
        cost that much again for every question."""
        return sorted(self.urls, key=lambda u: (u not in self.own, u in self._slow))

    def _http(
        self, method: str, url: str, path: str, payload=None, limit: float = None, connected=None
    ):
        began = steady()
        try:
            return (
                http_json(
                    method,
                    url + path,
                    payload,
                    limit=limit,
                    **({} if connected is None else {"connected": connected}),
                )
                if payload is not None
                else http_json(method, url + path, limit=limit)
            )
        finally:
            (self._slow.add if steady() - began > SLOW else self._slow.discard)(url)

    def ask(self, path: str, limit: float = None) -> dict:
        """The first plain answer any node gives. Its content is unchecked."""
        problem = None
        for url in self._in_turn():
            try:
                status, reply = self._http("GET", url, path, limit=limit)
            except (OSError, ValueError) as error:
                problem = (
                    problem
                    or f"error: {url} does not answer ({safe(str(error))}). Is that node running?"
                )
                continue
            if status == 200:
                return reply
            problem = f"error: node refused: {safe(reply.get('error', status))}"
        raise Stop(problem or "error: no node was named")

    def prove(self, client: LightClient, kind: str, key: bytes, confirmations: int, check):
        """`check(proof)` of the first proof, from any node, that holds
        against our own view of the chain. Anything else is ignored."""
        block_hash = client.confirmed(confirmations).hash.hex()
        problem = "no node answered"
        for url in self._in_turn():
            try:
                status, reply = self._http("GET", url, f"/proof/{kind}/{key.hex()}/{block_hash}")
                if status != 200:
                    problem = f"node refused: {safe(reply.get('error', status))}"
                    continue
                return check(reply.get("proof"))
            except (OSError, ValueError, Invalid) as error:
                problem = safe(str(error))
        raise Stop(f"error: no node gave a proof that holds: {problem}")

    def account(self, client: LightClient, addr: bytes, confirmations: int = 0) -> tuple:
        return self.prove(
            client,
            "account",
            addr,
            confirmations,
            lambda proof: client.balance(addr, proof, confirmations),
        )

    def entry(self, client: LightClient, key: bytes, confirmations: int = 0):
        return self.prove(
            client,
            "entry",
            key,
            confirmations,
            lambda proof: client.entry(key, proof, confirmations),
        )

    def offer(self, tx: Tx, limit: float = None, showing=None, sending=None) -> tuple:
        """Give a payment to every node. Returns (outcome, reason):
        "taken", "held" (it was there already), "refused" by all that
        answered, "unclear" if one that did not answer may have it, or
        "away" if none was even reached. When it was taken but some node
        refused, the reason says so. `own_said`, `exposed` and `asked` tell
        more. `showing()` is called just before anybody but the user's own
        nodes is asked, and `sending()` when such a one has answered the call
        and is about to be sent it. Both may raise to prevent it.

        The user's own nodes come first, and pass it on. A claim shows its
        secret to whoever is asked, so a busy node of the user's own is
        asked a few times before anybody else is."""
        self.exposed = self.asked = False
        self.own_said, self.own_reason = None, ""
        if tx.kind == CLAIM and self.own:
            end = steady() + (OWN_SECONDS if limit is None else min(OWN_SECONDS, limit))
            for attempt in range(OWN_TRIES):
                if attempt:
                    time.sleep(1)
                answers = self._offer_to(self.own, tx, max(0.05, end - steady()), {})
                if {"taken", "held"} & set(answers) or steady() >= end - 1:
                    break
        else:
            answers = self._offer_to(self.own, tx, limit, {})
        self.own_said = next((o for o in ("taken", "held", "refused") if o in answers), None)
        self.own_reason = safe(answers.get("refused", ""))
        others = [u for u in self._in_turn() if u not in self.own]
        if others and showing is not None:
            showing()
        self._offer_to(others, tx, limit, answers, sending)
        for outcome in ("taken", "held", "unclear", "refused", "away"):
            if outcome in answers:
                return outcome, safe(answers.get("refused", ""))
        return "unclear", ""

    def _offer_to(self, urls: list, tx: Tx, limit: float, answers: dict, sending=None) -> dict:
        """Adds to `answers`: {"taken", "held", "unclear", "refused" or
        "away": reason}."""
        payload = {"tx": tx.encode().hex()}
        for url in urls:
            own = url in self.own
            extra = not own and (
                self.own_said is not None or bool({"taken", "held"} & set(answers))
            )
            if extra:  # no long waits for these, however many
                if self._spare < 0.2:
                    break
                limit = self._spare if limit is None else min(limit, self._spare)
            began, before, reached = steady(), (self.exposed, self.asked), []

            def connected():
                """It has answered the call and is about to be sent it: from
                here on it may have it, if this is interrupted at any moment.
                (Not before: a call that nobody answers shows nothing.)"""
                if sending is not None and not own:
                    sending()
                reached.append(url)
                if own:
                    self.asked = True
                else:
                    self.exposed = True

            try:
                status, reply = self._http(
                    "POST", url, "/tx", payload, limit=limit, connected=connected
                )
                if status == 429 and tx.kind == CLAIM:
                    status = 503  # too busy to look at it is not a no
            except Stop:  # from `sending`: it was not sent
                self.exposed, self.asked = before
                raise
            except (NotConnected, ConnectionRefusedError):
                self.exposed, self.asked = before
                answers["away"] = ""
                continue
            except (OSError, ValueError) as error:
                # (An address that cannot be one is never called.)
                answers["away" if isinstance(error, ValueError) and not reached else "unclear"] = ""
                continue
            finally:
                if extra:
                    self._spare -= steady() - began
            if status == 200:
                answers["taken"] = ""
            elif status >= 500:
                answers["unclear"] = ""
            else:
                reason = str(reply.get("error", status))
                answers["held" if reason == pool.SAME else "refused"] = reason
            if own:
                self.asked = before[1]
                # The user's own keeps nothing that it refuses, or is too
                # busy or too broken to check.
                self.exposed = (
                    before[0] or status == 200 or 400 <= status < 500 and reason == pool.SAME
                )
        return answers

    def block(self, params: Params, header, limit: float = None) -> Block:
        """A block of our own chain, from whichever node gives the right
        one: it must match the header we already hold. Raises Stop if none
        does. (Taking the first answer let one bad node hide a block that
        an honest one, asked next, would have shown.)"""
        deadline = None if limit is None else steady() + limit
        for url in self._in_turn():
            left = None if deadline is None else deadline - steady()
            if left is not None and left <= 0:
                break
            try:
                # Without the signatures, which we would not check: a
                # fiftieth of the bytes. (Older nodes do not know of that.)
                status, reply = (
                    (404, {})
                    if params.aggregation
                    else self._http("GET", url, f"/block/slim/{header.hash.hex()}", limit=left)
                )
                if status == 200:
                    block = Block.read_slim(bytes.fromhex(reply["slim"]), params.max_txs)
                else:
                    left = None if deadline is None else max(0.05, deadline - steady())
                    status, reply = self._http(
                        "GET", url, f"/block/raw/{header.hash.hex()}", limit=left
                    )
                    if status != 200:
                        continue
                    block = Block.decode(
                        bytes.fromhex(reply["block"]), params.max_txs, params.aggregation
                    )
                if block.hash == header.hash and tx_root(block.txs) == header.tx_root:
                    return block
            except (OSError, ValueError, KeyError, TypeError, Invalid):
                continue
        raise Stop(f"error: no node would show block {header.height}")

    def headers_below(self, low: int, high: int, top: bytes, limit: float) -> dict:
        """{height: header} for `low` to `high`, known to be of our chain
        because they link up to `top`, the hash of the one at `high`."""
        end = steady() + limit
        for url in self._in_turn():
            left = end - steady()
            if left <= 0:
                break
            try:
                status, reply = self._http("GET", url, f"/headers/from/{low}", limit=left)
                batch = [decode_header(bytes.fromhex(h)) for h in reply["headers"]][
                    : high - low + 1
                ]
                if (
                    status == 200
                    and len(batch) == high - low + 1
                    and batch[-1].hash == top
                    and all(h.height == low + i for i, h in enumerate(batch))
                    and all(b.prev == a.hash for a, b in zip(batch, batch[1:]))
                ):
                    return {h.height: h for h in batch}
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
        raise Stop("error: no node would show the old blocks")

    def fee_rates(self) -> tuple:
        """(least, going rate) per 1,000 bytes: what the user's own nodes
        say, or if none answers the highest that any names. Advice only; the
        caller caps what it will act on. (To ask a stranger just before
        signing would also tell them when.)"""
        return self._rates(self.own) or self._rates(self.urls) or (0, 0)

    def _rates(self, urls: list):
        least, now, answered = 0, 0, False
        for url in urls:
            try:
                status, reply = self._http("GET", url, "/fees", limit=5)
            except (OSError, ValueError):
                continue
            a, b = reply.get("least"), reply.get("now")
            if status == 200 and type(a) is int and type(b) is int and 0 <= a <= b < 2**50:
                least, now, answered = max(least, a), max(now, b), True
        return (least, now) if answered else None
