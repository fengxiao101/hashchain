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
from .state import vault_key
from .wallet import Stop

DAY = 86_400
BLIND_BLOCKS = 15           # no block for so many times their spacing (once in some three million): something is wrong
BLIND_SECONDS = 120         # and never sooner than this
NEW_BLOCKS = 6              # so long may a vault that was made just now take to be there


class Vault(NamedTuple):
    asset: bytes
    amount: int
    owner: bytes
    rescuer: bytes
    delay: int
    asked: int              # 0: nothing
    to: bytes
    ready: int              # the first block in which that can be paid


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
    return (f"{amount(v.asked, v.asset)} asked for {wallet.show_address(v.to)}, "
            + (f"to be paid from block {v.ready} on, {about(left, spacing)} from now" if left > 0 else
               f"which can be paid NOW (since block {v.ready})"))


class Guard:
    """Looks at some vaults, and remembers what it has said."""

    def __init__(self, vaults, expected=(), spacing: int = 10):
        self.vaults, self.expected, self.spacing = list(vaults), set(expected), spacing
        self.said = {}              # vault -> (asked, to, ready) last spoken of
        self.last_seen = {}         # vault -> as it was last
        self.began = None           # height at the first look

    def alarms(self, nodes, client) -> list:
        """What the owner must hear now, each once: (vault, words)."""
        found = []
        self.began = client.height if self.began is None else self.began
        for name in self.vaults:
            v = look(nodes, client, name)
            before = self.last_seen.get(name)
            if v is None:
                if before is None and client.height < self.began + NEW_BLOCKS:
                    continue            # (perhaps made just now)
                if self.said.get(name) != "gone":
                    self.said[name] = "gone"
                    found.append((name, "it is NOT THERE. " + (
                        f"It held {amount(before.amount, before.asset)}: all of it was paid or rescued"
                        if before else "It was emptied before this began, or never made, or the id is wrong")))
                continue
            self.last_seen[name] = v
            asks = (v.asked, v.to, v.ready)
            # (A rescue takes all, so what leaves something behind was a payment: the one that was asked for.)
            if before and v.amount < before.amount and not (
                    before.asked == before.amount - v.amount and before.to in self.expected and before.to != v.owner):
                found.append((name, f"{amount(before.amount - v.amount, v.asset)} HAS LEFT IT"))
            # (Whoever has the everyday key has what is paid to its address. That is never to be passed over.)
            if v.asked and (v.to not in self.expected or v.to == v.owner) and self.said.get(name) != asks:
                found.append((name, request(v, client.height, self.spacing)))
            self.said[name] = asks
        return found

    def blind(self, client, alone=None, trouble: str = None) -> str:
        """Why it cannot be known what goes on now, or None."""
        limit = max(BLIND_SECONDS, BLIND_BLOCKS * self.spacing)
        if trouble:
            return trouble
        if not client.vouched:
            return "your own node does not answer, and nobody this wallet has reason to believe shows the chain that others do"
        if client.age > limit:
            return f"the newest block that any node shows is {client.age} seconds old"
        return alone or None


def watch(guard: Guard, view, nodes, alone, end: float, say=print, clock=time.time, sleep=time.sleep) -> int:
    """Look until `end`. Returns 0 if there was nothing to tell, 3 as soon as
    something is asked or gone, 4 if the chain could not be seen for a while.
    `view(client)` brings the chain up to date, `alone()` says why the user's node may be cut off, or None."""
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
        elif clock() - since >= patience or client is not None and client.age > patience and not trouble:
            say(f"\aALARM: this guard CANNOT SEE what goes on: {why}. Until it can, somebody may ask without your knowing")
            return 4
        if clock() >= end:
            never = [name for name in guard.vaults if name not in guard.last_seen and guard.said.get(name) != "gone"]
            for name in never if why is None else ():
                say(f"\aALARM: vault {name.hex()}: it is NOT THERE, and was not all the while. Never made, emptied before, or the id "
                    f"is wrong")
            if why is None:
                return 3 if never else 0
            say(f"\aALARM: this guard ends, and CANNOT SEE what goes on: {why}. Somebody may have asked since")
            return 4
        sleep(max(1, min(guard.spacing / 2, end - clock())))
