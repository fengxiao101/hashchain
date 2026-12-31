"""Which peers a node knows about and which it talks to.

Peers learned from other peers are hostile input. The dangers:

- **Being surrounded.** If every peer a node talks to belongs to one
  attacker, the attacker decides what the node sees. So one source, and one
  network range, may fill only a small part of the table; the peers given
  by the operator at start are always kept and always used; and the peers
  chosen to talk to are spread over network ranges.
- **Being pointed at something else.** An address is accepted only as a
  bare `http://IP:port`: no names to look up, no paths, no credentials.
  Private and loopback addresses are refused unless the operator allows
  them (test networks on one machine need them).
- **One machine posing as many.** A machine may hold one place in the
  table, whatever number of ports it announces. What limits an attacker is
  then the number of separate network ranges they control, which costs
  money, and not the number of addresses they can type.
- **Being filled with junk.** The table has a fixed size, and an address
  that has never answered is the first to go.

This module is pure: no network, the clock and randomness are passed in.
"""

import ipaddress
import random
import re

from .light import steady

MAX_KNOWN = 1000            # addresses remembered in all
MAX_PER_SOURCE = 16         # of those, how many one informant may have supplied
MAX_PER_RANGE = 16          # and how many may sit in one network range
MAX_HEARSAY_PER_RANGE = 8   # of those, how many may be untried addresses that only others vouch for
MAX_OUTBOUND = 8            # peers a node syncs from at once
MAX_OUTBOUND_PER_RANGE = 1  # learned peers chosen from one network range at a time
MAX_SHARED = 32             # addresses given out in one reply
MAX_FAILURES = 5            # failures in a row before a peer that never answered is forgotten
GOOD_PEER_GRACE = 24 * 3600 # a peer that has answered is kept this long while failing
_URL = re.compile(r"http://(\d{1,3}(?:\.\d{1,3}){3}):([1-9]\d{3,4})", re.ASCII)


def parse_peer(url, allow_private: bool = False):
    """(ip, port) if `url` is an address we are willing to contact, else None."""
    if not isinstance(url, str) or len(url) > 40:
        return None
    match = _URL.fullmatch(url)
    if not match:
        return None
    try:
        ip = ipaddress.IPv4Address(match.group(1))
    except ValueError:
        return None
    port = int(match.group(2))
    if not 1024 <= port <= 65535 or str(ip) != match.group(1):      # no leading zeros either
        return None
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return None
    if not allow_private and (ip.is_private or ip.is_loopback or ip.is_link_local):
        return None
    return ip, port


def _private(ip: str) -> bool:
    address = ipaddress.IPv4Address(ip)
    return address.is_private or address.is_loopback or address.is_link_local


def network_range(url: str) -> str:
    """The /16 an address sits in: one hosting provider's block, roughly."""
    host = url.split("//", 1)[1].rsplit(":", 1)[0]
    return ".".join(host.split(".")[:2])


class _Entry:
    __slots__ = ("url", "source", "good", "failures", "added", "failing_since")

    def __init__(self, url, source, added):
        self.url, self.source, self.good, self.failures, self.added = url, source, False, 0, added
        self.failing_since = None


class AddressBook:
    def __init__(self, anchors=(), allow_private: bool = False, rng=None, clock=steady):
        """`anchors` are the operator's own peers. They are trusted to be
        worth trying, never dropped, and exempt from the address rules (an
        operator may name a host)."""
        self.anchors = list(dict.fromkeys(anchors))
        self.allow_private = allow_private
        self._rng = rng or random.SystemRandom()
        self._clock = clock
        self._entries = {}          # url -> _Entry, learned peers only
        self._by_source = {}        # informant -> how many entries it supplied
        self._by_range = {}         # network range -> how many entries sit in it
        self._untried = {}          # url -> None, oldest first: never answered yet
        self._ips = set()           # machines that hold a place

    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, url) -> bool:
        return url in self._entries or url in self.anchors

    def _remove(self, url: str) -> None:
        entry = self._entries.pop(url)
        self._untried.pop(url, None)
        self._ips.discard(self._ip(url))
        for table, key in ((self._by_source, entry.source), (self._by_range, network_range(url))):
            table[key] -= 1
            if not table[key]:
                del table[key]

    @staticmethod
    def _ip(url: str) -> str:
        return url.split("//", 1)[1].rsplit(":", 1)[0]

    def _hearsay(self, entry) -> bool:
        """Untried, and known only because someone else listed it. (An
        address a node announced for itself came over a real connection
        from that address, which is some evidence it exists.)"""
        return not entry.good and not entry.source.startswith("hello:")

    def add(self, url, source: str) -> bool:
        """Remember an address that `source` told us about. Returns True if
        it was new and kept."""
        if parse_peer(url, self.allow_private) is None or url in self:
            return False
        ip, group = self._ip(url), network_range(url)
        # One place per machine, however many ports it announces. (Private
        # and loopback addresses are exempt: they are accepted only on test
        # networks, where many nodes share one machine.)
        announced = source.startswith("hello:")
        if ip in self._ips and not _private(ip):
            # ...unless the place is held by hearsay and the machine itself
            # is now announcing. Otherwise anyone could list a false port
            # for an honest machine and keep its true address out.
            holder = next((e for e in self._entries.values() if self._ip(e.url) == ip), None)
            if not (announced and holder is not None and self._hearsay(holder)):
                return False
            self._remove(holder.url)
        if self._by_source.get(source, 0) >= MAX_PER_SOURCE:
            return False
        in_range = [e for e in self._entries.values() if network_range(e.url) == group] \
            if self._by_range.get(group, 0) else []
        hearsay = [e for e in in_range if self._hearsay(e)]
        if not announced and len(hearsay) >= MAX_HEARSAY_PER_RANGE:
            return False
        if len(in_range) >= MAX_PER_RANGE:
            # The range is full. A node announcing itself may take the place
            # of an address that is only hearsay; otherwise made-up
            # addresses in a range would keep its real nodes out.
            if not (announced and hearsay):
                return False
            self._remove(min(hearsay, key=lambda e: e.added).url)
        if len(self._entries) >= MAX_KNOWN:
            # Full: make room only by dropping an address that never
            # answered. Addresses that have are not pushed out by claims.
            if not self._untried:
                return False
            self._remove(next(iter(self._untried)))
        self._entries[url] = _Entry(url, source, self._clock())
        self._untried[url] = None
        self._ips.add(ip)
        self._by_source[source] = self._by_source.get(source, 0) + 1
        self._by_range[group] = self._by_range.get(group, 0) + 1
        return True

    def mark_good(self, url: str) -> None:
        """The peer answered and is on our network."""
        entry = self._entries.get(url)
        if entry:
            entry.good, entry.failures, entry.failing_since = True, 0, None
            self._untried.pop(url, None)

    def mark_bad(self, url: str) -> None:
        """The peer failed to answer, or answered with invalid data."""
        entry = self._entries.get(url)
        if not entry:
            return
        entry.failures += 1
        if entry.failing_since is None:
            entry.failing_since = self._clock()
        # A peer that has answered before is not dropped for a few failures:
        # anyone can make an honest node unreachable for a minute, and we
        # would be left with whoever remained. It goes only after failing
        # for a day. One that never answered goes quickly.
        if entry.good:
            if self._clock() - entry.failing_since > GOOD_PEER_GRACE:
                self._remove(url)
        elif entry.failures >= MAX_FAILURES:
            self._remove(url)

    def _expire(self) -> None:
        """Forget peers that answered once but have been failing for a day."""
        now = self._clock()
        for entry in [e for e in self._entries.values()
                      if e.good and e.failing_since is not None
                      and now - e.failing_since > GOOD_PEER_GRACE]:
            self._remove(entry.url)

    def outbound(self) -> list:
        """The peers to sync from now: every anchor, then learned peers,
        spread across network ranges.

        Learned peers come in three kinds: working (answered last time),
        failing (answered before, not last time) and untried. Places are
        shared between the kinds on purpose. If working peers always came
        first, an attacker whose hosts never fail would hold every place as
        soon as each honest peer had one bad moment, and no failing or
        untried peer would ever be visited again to prove itself. So working
        peers get the places left after failing and untried ones have had
        their share, and those two are always given a turn.
        """
        self._expire()
        chosen, per_range = list(self.anchors), {}
        for url in chosen:
            if parse_peer(url, True):
                per_range[network_range(url)] = per_range.get(network_range(url), 0) + 1
        kinds = {"working": [e.url for e in self._entries.values() if e.good and not e.failures],
                 "failing": [e.url for e in self._entries.values() if e.good and e.failures],
                 "untried": [e.url for e in self._entries.values() if not e.good]}
        for group in kinds.values():
            self._rng.shuffle(group)
        places = max(MAX_OUTBOUND, len(self.anchors)) - len(self.anchors)
        # How the places are split. With four or more: a quarter each for
        # failing and untried, the rest for working. With fewer, there is
        # not room for every kind each round, so they take turns: no kind
        # ever goes without a visit for long, however few places there are.
        # The turn is drawn at random, not counted: a counter could be
        # advanced by anyone who makes this node look at its peers (a status
        # request does), and so steered to starve a kind.
        if places >= 4:
            share = {"failing": places // 4, "untried": places // 4}
        elif places == 3:
            share = {"failing": 1, "untried": 1}
        elif places == 2:
            coin = self._rng.randrange(2)
            share = {"failing": coin, "untried": 1 - coin}
        else:
            turn = self._rng.randrange(4)   # working, failing, working, untried
            share = {"failing": int(turn == 1), "untried": int(turn == 3)}
        share["working"] = max(0, places - share["failing"] - share["untried"])

        def take(kind: str, limit: int) -> None:
            taken, group = 0, kinds[kind]
            while group and taken < limit and len(chosen) < len(self.anchors) + places:
                url = group.pop()
                where = network_range(url)
                # (Private ranges are exempt, as in `add`: a test network on
                # one machine is all one range.)
                if per_range.get(where, 0) >= MAX_OUTBOUND_PER_RANGE and not _private(self._ip(url)):
                    continue
                chosen.append(url)
                per_range[where] = per_range.get(where, 0) + 1
                taken += 1

        # Working peers choose first, so an untried address in the same
        # range (which anyone can make up) cannot take a working peer's place.
        for kind in ("working", "failing", "untried"):
            take(kind, share[kind])
        for kind in ("working", "failing", "untried"):      # places a kind could not fill
            take(kind, places)
        return chosen

    def share(self) -> list:
        """Addresses to tell another node about: only ones that have
        answered us, so we never pass on what we could not check."""
        good = [e.url for e in self._entries.values() if e.good and not e.failures]
        self._rng.shuffle(good)
        return good[:MAX_SHARED]
