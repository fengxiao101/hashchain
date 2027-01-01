"""Coin under two keys and a waiting time, as its owner deals with it.

Whoever has the everyday key can only ask for what is in a vault, for all to
see. The rescue key takes everything at once. So a vault is worth as much as
the attention of its owner: `Guard` is there to give that. It looks at the
vaults again and again and says when somebody asks. A guard that cannot see
must never look like one that sees nothing, so whatever keeps it from
seeing the chain as it is now is told just as loudly.

The rules themselves are in chain.py.
"""

import time
from typing import NamedTuple

from . import wallet
from .light import steady
from .state import vault_key
from .wallet import Stop

DAY = 86_400
# no block for so many times their spacing (once in some three million): something is wrong
BLIND_BLOCKS = 15
BLIND_SECONDS = 120  # and never sooner than this
NEW_BLOCKS = 6  # so long may a vault that was made just now take to be there


class Vault(NamedTuple):
    asset: bytes
    amount: int
    owner: bytes
    rescuer: bytes
    delay: int
    asked: int  # 0: nothing
    to: bytes
    ready: int  # the first block in which that can be paid


def look(nodes, client, vault: bytes, confirmations: int = 0):
    """The vault by proof, or None if it is not there."""
    found = nodes.entry(client, vault_key(vault), confirmations)
    return found and Vault(*found)


def about(blocks: int, spacing: int) -> str:
    """How long so many blocks take, in words."""
    seconds = max(0, blocks) * spacing
    for size, name in ((DAY, "days"), (3600, "hours"), (60, "minutes")):
        if seconds >= 2 * size:
            return f"about {seconds / size:.0f} {name}"
    return f"about {seconds} seconds"


amount = wallet.amount_of


def request(v: Vault, height: int, spacing: int) -> str:
    """What is asked of a vault, in words."""
    if not v.asked:
        return "nothing is asked of it"
    left = v.ready - height - 1
    return f"{amount(v.asked, v.asset)} asked for {wallet.who(v.to)}, " + (
        f"to be paid from block {v.ready} on, {about(left, spacing)} from now"
        if left > 0
        else f"which can be paid NOW (since block {v.ready})"
    )


NOT_FINAL = (
    "(That is after the last block that your notaries made final, and your own node does not "
    "answer. So it may still be undone, or be made up by the node that shows it. Start your own "
    "node and look again; but do not wait long)"
)


class Guard:
    """Looks at some vaults, and remembers what it has said."""

    def __init__(self, vaults, expected=(), spacing: int = 10):
        self.vaults, self.expected, self.spacing = list(vaults), set(expected), spacing
        self.said = {}  # vault -> (asked, to, ready) last spoken of
        self.last_seen = {}  # vault -> as it was last
        self.began = None  # height at the first look
        # as far as the chain was seen that is gone by, and any that was shown
        self.top, self.shown = (0, 0)
        self.short = False  # whether less is shown now than was
        # vault -> as shown after the last final block, if it is not there yet at that one
        self.open = {}
        self.open_since = {}  # vault -> height at which it was first shown so
        self.open_asked = {}  # vault -> as shown there last with a request
        self.open_said = {}  # vault -> (asked, to, ready) last spoken of, as shown there

    def alarms(self, nodes, client) -> list:
        """What the owner must hear now, each once: (vault, words)."""
        whole = client.whole if client.vouched == wallet.BY_NOTARIES else None
        shown = (whole or client).height
        self.short, self.shown = shown < self.shown, max(self.shown, shown)
        found = self._sure(nodes, client)
        # If it is only known what the notaries made final, what is shown after that is looked at
        # too, but it never overrules what is final: one false block, made with the work of one, can
        # hide a request there, or make one up.
        return found or (self._open(nodes, whole) if whole else [])

    def _open(self, nodes, whole) -> list:
        """What is shown after the last final block, and is not so at that one."""
        found, self.open = [], {}
        for name in self.vaults:
            v, before = look(nodes, whole, name), self.last_seen.get(name)
            if before is None and v:
                self.open[name] = v
                self.open_since.setdefault(name, whole.height)
            asked = self.open_asked.get(name)
            if v and v.asked:
                self.open_asked[name] = v
            if (
                before
                and whole.height >= self.top
                and (v is None or v.amount < before.amount)
                and not (v and any(self._paid(b, v) for b in (before, asked)))
            ):
                words = (
                    f"{amount(before.amount - (v.amount if v else 0), before.asset)} HAS LEFT IT"
                )
            elif (
                v
                and v.asked
                and (v.to not in self.expected or v.to == v.owner)
                and (v.asked, v.to, v.ready) not in (self.said.get(name), self.open_said.get(name))
            ):
                words, self.open_said[name] = request(v, whole.height, self.spacing), (
                    v.asked,
                    v.to,
                    v.ready,
                )
            else:
                continue
            found.append((name, f"{words}. {NOT_FINAL}"))
        return found

    def _paid(self, before, v) -> bool:
        """Whether what is gone since is what was asked for, for somebody the owner expects to be
        paid."""
        return (
            bool(before)
            and before.asked == before.amount - v.amount
            and before.to in self.expected
            and before.to != v.owner
        )

    def _sure(self, nodes, client) -> list:
        found = []
        self.began = client.height if self.began is None else self.began
        # (Where less is known than before, what is not there may only be not there yet.)
        self.top, less = max(self.top, client.height), client.height < self.top
        for name in self.vaults:
            v = look(nodes, client, name)
            before = self.last_seen.get(name)
            if less and before and (v is None or v.amount < before.amount):
                if v is None or not v.asked:
                    continue
                before = None
            if v is None:
                if before is None and name in self.open and client.height < self.open_since[name]:
                    # (it was made after the last final block, as it seems. What is final will tell)
                    continue
                if before is None and client.height < self.began + NEW_BLOCKS:
                    continue  # (perhaps made just now)
                if self.said.get(name) != "gone":
                    self.said[name] = "gone"
                    found.append(
                        (
                            name,
                            "it is NOT THERE. "
                            + (
                                f"It held {amount(before.amount, before.asset)}: all of it was "
                                "paid or rescued"
                                if before
                                else "It was emptied before this began, or never made, or the id "
                                "is wrong"
                            ),
                        )
                    )
                continue
            if not less or name not in self.last_seen or v.amount >= self.last_seen[name].amount:
                self.last_seen[name] = v
            asks = (v.asked, v.to, v.ready)
            # (A rescue takes all, so what leaves something behind was a payment: the one that was
            # asked for.)
            if before and v.amount < before.amount and not self._paid(before, v):
                found.append((name, f"{amount(before.amount - v.amount, v.asset)} HAS LEFT IT"))
            # (Whoever has the everyday key has what is paid to its address. That is never to be
            # passed over.)
            if (
                v.asked
                and (v.to not in self.expected or v.to == v.owner)
                and self.said.get(name) != asks
            ):
                found.append((name, request(v, client.height, self.spacing)))
            self.said[name] = asks
        return found

    def blind(self, client, alone=None, trouble: str = None) -> str:
        """Why it cannot be known what goes on now, or None."""
        limit = max(BLIND_SECONDS, BLIND_BLOCKS * self.spacing)
        if trouble:
            return trouble
        if not client.vouched:
            return (
                "your own node does not answer, and nobody this wallet has reason to believe "
                "shows the chain that others do"
            )
        if client.vouched == wallet.BY_NOTARIES and (
            client.age > 3 * limit
            or any(
                v.delay < 4 * BLIND_BLOCKS for v in (*self.last_seen.values(), *self.open.values())
            )
        ):
            return (
                "your own node does not answer. All that is certain is what your notaries made "
                f"final, up to block {client.height}, and whoever shows the rest may keep back "
                "what somebody asked since"
            )
        if self.short:
            return f"what is shown now ends before block {self.shown}, which was seen already"
        if client.vouched != wallet.BY_NOTARIES and client.age > limit:
            return f"the newest block that any node shows is {client.age} seconds old"
        return alone or None


def watch(
    guard: Guard, view, nodes, alone, end: float, say=print, clock=steady, sleep=time.sleep
) -> int:
    """Look until `end`. Returns 0 if there was nothing to tell, 3 as soon as something is asked or
    gone, 4 if the chain could not be seen for a while. `view(client)` brings the chain up to date,
    `alone()` says why the user's node may be cut off, or None."""
    client, since, patience = None, clock(), max(BLIND_SECONDS, BLIND_BLOCKS * guard.spacing)
    while True:
        trouble = None
        try:
            client = view(client)
            alarms = guard.alarms(nodes, client)
            if alarms:
                for name, words in alarms:
                    say(f"\aALARM: vault {name.hex()}: {words}")
                return 3
        except (Stop, OSError) as error:
            trouble = str(error)
        why = guard.blind(client, alone(), trouble) if client is not None or trouble else None
        if why is None:
            since = clock()
        elif (
            clock() - since >= patience
            or client is not None
            and client.age > patience
            and not trouble
        ):
            say(
                f"\aALARM: this guard CANNOT SEE what goes on: {why}. Until it can, somebody may "
                "ask without your knowing"
            )
            return 4
        if clock() >= end:
            never = [
                name
                for name in guard.vaults
                if name not in guard.last_seen and guard.said.get(name) != "gone"
            ]
            waits = next(
                (f"vault {n.hex()} is shown, but not final yet" for n in never if n in guard.open),
                None,
            )
            never = [n for n in never if n not in guard.open]
            for name in never if why is None else ():
                say(
                    f"\aALARM: vault {name.hex()}: it is NOT THERE, and was not all the while. "
                    "Never made, emptied before, or the id is wrong"
                )
            if why is None and (never or not waits):
                return 3 if never else 0
            why = why or waits
            say(
                f"\aALARM: this guard ends, and CANNOT SEE what goes on: {why}. Somebody may have "
                "asked since"
            )
            return 4
        sleep(max(1, min(guard.spacing / 2, end - clock())))
