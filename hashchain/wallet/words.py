"""The words that all of the wallet shares: how it stops, and how it shows and reads addresses."""

import ipaddress
import re
import urllib.parse

from .. import net
from ..encoding import H, HASH_LEN

DEAD_DEPTH = 10             # blocks past its last one before an unmined payment is called dead
EXPIRES_IN = 120            # blocks a payment has to be mined, unless told otherwise
UNTIL_FINAL = 10**9         # confirmations: never so many, so only what notaries signed counts
SMALLEST_PAYMENT = 7_988    # bytes of the smallest payment there can be
DRAFT_EXPIRES_IN = 2000     # blocks the owners of a shared account have to sign and send a draft


class Stop(Exception):
    """The command ends here. The text is for the user, and says what was
    and was not done."""


class Moved(Stop):
    """A node says that the number of a waiting payment is used: most likely
    it was mined since the chain was read. Nothing was signed."""


class SecretOut(Stop):
    """A claim was signed and shown, and no node has said that it holds it.
    An escrow can be settled only once, so giving it out again, as often as
    it takes, is safe, and stopping is what loses the coin."""

    def __init__(self, text: str, entry, known: set, refused: bool = False):
        super().__init__(text)
        self.entry, self.known, self.refused = entry, known, refused


class NotShown(Stop):
    """A claim was signed, but nobody is known to have it."""
    until = 0.0                 # when trying again stops being wise


class NumberTaken(Stop):
    """Another payment with this one's number was mined."""


class Shallow(Stop):
    """Mined, but not yet as deep as was asked for."""


class Refused(Stop):
    """A claim given out again is not taken as it stands."""


class Over(Stop):
    """Nothing that is tried again can change this."""


class Gone(Over):
    """The escrow is not there. That may be because the block it was made in
    was undone, and then it comes back."""

    def __init__(self, text: str, height: int):
        super().__init__(text)
        self.height = height


class Done(Stop):
    """There is nothing left to do. The text says why."""


def safe(value) -> str:
    """Text from a node, made harmless to print: a hostile node must not be
    able to move the cursor or forge lines of wallet output."""
    text = value if isinstance(value, str) else repr(value)
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:200]


def same_url(url: str) -> str:
    """One spelling for one node."""
    try:
        parts = urllib.parse.urlsplit(url if "//" in url else "http://" + url)
        if parts.path.strip("/") or parts.query:
            raise ValueError
        return net.name_of(url)
    except ValueError:
        raise Stop(f"error: {safe(url)} is not a node's address (http://HOST:PORT)") from None


def host_of(url: str) -> str:
    """Who a node counts as when two are asked to agree: its host. (On this
    machine itself, each port: those are the user's own.)"""
    host = urllib.parse.urlsplit(url).hostname
    return url if host.startswith("127.") else host


def is_here(url: str) -> bool:
    """Whether a node is on this machine, so that nobody is on the line."""
    try:
        return ipaddress.ip_address(urllib.parse.urlsplit(url).hostname).is_loopback
    except ValueError:                      # a name can mean another machine tomorrow
        return False


def who(addr: bytes) -> str:
    """An address as it is shown to somebody who may go by it: see people.py."""
    from .. import people                    # (which needs this module)
    return people.who(addr)


def show_address(addr: bytes) -> str:
    """An address as people handle it: with a check on the end."""
    return (addr + H(b"addr-check", addr)[:4]).hex()


def parse_address(text: str) -> bytes:
    if not re.fullmatch(r"[0-9a-fA-F]{72}", text):
        raise ValueError("an address is 72 hex characters (the last 8 are a check)")
    raw = bytes.fromhex(text)
    addr = raw[:HASH_LEN]
    if H(b"addr-check", addr)[:4] != raw[HASH_LEN:]:
        raise ValueError("address check failed: it was mistyped or cut short")
    return addr
