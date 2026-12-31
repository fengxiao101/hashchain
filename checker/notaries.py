"""python3 -m checker.notaries FILE --name NAME [...] --notary ADDRESS_HEX... [--needed M]

What the votes of some notaries mean: section 11 of spec.md, written from that text alone.

FILE is JSON, an object with "statements": a list of votes in hex. The options that say which
network it is are those of `python3 -m checker`. An address is 64 hex digits, or 72 of which the
last 8 are ignored. The exit code is 0, or 1 if a notary contradicts itself, or 2 if the input
cannot be used.
"""

import json
import re
import sys
from collections import Counter, namedtuple

from .__main__ import network_of, options
from .openssl_verify import OpenSSL
from .rules import KEY_BYTES, SIGNATURE_BYTES, Bad, H, Reader, address, u8, u64

MOST_NOTARIES = 16
STEP = 5                    # only heights that this divides are voted on
HEIGHTS_END = 2 ** 63       # a target is below this

Link = namedtuple("Link", "source_height source_hash target_height target_hash")
Vote = namedtuple("Vote", "suite public_key circle rules link signature")

# `agreed` and `final` are (height, hash) or None, `contradicting` a set of addresses, `counted` a
# number. `agreed_tie` and `final_tie` are empty, or the two or more blocks (height, hash) of the
# same, highest height because of which `agreed` or `final` is None; sorted.
Outcome = namedtuple("Outcome", "agreed final contradicting counted agreed_tie final_tie")


# ------------------------------------------------------------------ the notaries

def enough(notaries, needed=None):
    """The number M gone by; ValueError if the text does not allow these notaries or this M."""
    n = len(notaries)
    if not 1 <= n <= MOST_NOTARIES:
        raise ValueError("there must be 1 to 16 notaries, not %d" % n)
    # TEXT: an address may be that of a policy (suite 5, section 3). It cannot be told from the
    # others, so it is taken, though no vote by it can ever count: a vote's suite is 1, 2 or 3.
    if any(type(a) is not bytes or len(a) != 32 for a in notaries):
        raise ValueError("a notary's address must be 32 bytes")
    if len(set(notaries)) != n:
        raise ValueError("the notaries must all be different")
    m = 2 * n // 3 + 1 if needed is None else needed
    if type(m) is not int or not (n < 2 * m and m <= n):
        raise ValueError("of %d notaries, more than half and at most all must be needed" % n)
    return m


def circle_of(notaries, m):
    return H("notaries", u8(m) + b"".join(sorted(notaries)))


# --------------------------------------------------------------------- one vote

def link_bytes(link):
    return (u64(link.source_height) + link.source_hash
            + u64(link.target_height) + link.target_hash)


def signed_message(chain_id, circle, rules, link):
    return b"hashchain/v1/notary" + b"\x00" + chain_id + circle + u8(rules) + link_bytes(link)


def read_vote(raw):
    """The fields of a vote, or Bad.

    Only what "it can be read so" asks: which heights a vote may have is asked in `outcome`.
    """
    r = Reader(raw)
    if r.u8() != 1:
        raise Bad("vote: first byte is not 1")
    suite = r.u8()
    if suite not in KEY_BYTES:                                  # 1, 2 or 3
        raise Bad("vote: the suite is not 1, 2 or 3")
    public_key = r.take(KEY_BYTES[suite])
    circle = r.take(32)
    rules = r.u8()
    link = Link(r.u64(), r.take(32), r.u64(), r.take(32))
    signature = r.take(SIGNATURE_BYTES[suite])
    r.end()
    return Vote(suite, public_key, circle, rules, link, signature)


def heights_good(link):
    return (link.source_height % STEP == 0 and link.target_height % STEP == 0
            and link.source_height < link.target_height
            and link.target_height < HEIGHTS_END)


# --------------------------------------------------------------- all votes together

def contradict(a, b):
    """Whether two links, voted for by one notary, contradict each other."""
    # TEXT: "different links" is taken over all four fields. So two votes with the same target
    # and two sources contradict each other, also if the sources are both of height 0 and only
    # their hashes differ ("the hash of block 0 is not compared with anything here").
    return a != b and (
        a.target_height == b.target_height
        or (a.source_height < b.source_height and a.target_height > b.target_height)
        or (b.source_height < a.source_height and b.target_height > a.target_height))


def highest(blocks):
    """-> (the highest block or None, the blocks that tie for it if there is more than one)"""
    if not blocks:
        # TEXT: what one goes by if no block is agreed, or none final, is not said: None. Block 0
        # is never agreed, since no vote can have it as its target, and never final.
        return None, ()
    top = max(height for height, _ in blocks)
    there = sorted(block for block in blocks if block[0] == top)
    if len(there) > 1:
        # TEXT: "Then nothing is said here": so None, and not one of them, nor a lower block.
        # The agreed and the final block are taken each by itself: a tie of one leaves the other.
        return None, tuple(there)
    return there[0], ()


def outcome(chain_id, notaries, needed, votes, verify, rules=3):
    """`rules`: the edition in force, or a function that gives it for a height."""
    in_force = rules if callable(rules) else lambda height: rules
    m = enough(notaries, needed)
    circle = circle_of(notaries, m)

    # Which votes count, as pairs (notary, link): the same notary and link is there once.
    count = set()
    for raw in set(votes):                                      # so no vote is verified twice
        try:
            vote = read_vote(raw)
        except Bad:
            continue
        if vote.circle != circle or vote.rules != in_force(vote.link.target_height):
            continue
        notary = address(vote.suite, vote.public_key)
        if notary not in notaries or not heights_good(vote.link):
            continue
        # The same notary and link can come with several signatures: one good one is enough.
        if (notary, vote.link) in count:
            continue
        if verify(vote.suite, vote.public_key, signed_message(chain_id, circle, vote.rules, vote.link),
                  vote.signature):
            count.add((notary, vote.link))

    # The links that enough notaries voted for.
    # TEXT: "by M different notaries" is taken as by M or more.
    voters = Counter(link for _, link in count)                 # a notary is there once per link
    strong = {link for link in voters if voters[link] >= m}

    agreed_blocks = {(k.target_height, k.target_hash) for k in strong}
    # TEXT: it is not said that a final block must itself be agreed: it is not asked here.
    final_blocks = {(k.source_height, k.source_hash) for k in strong
                    if k.source_height > 0 and k.target_height == k.source_height + STEP}

    contradicting = {notary for notary, a in count for other, b in count
                     if notary == other and contradict(a, b)}

    agreed, agreed_tie = highest(agreed_blocks)
    final, final_tie = highest(final_blocks)
    return Outcome(agreed, final, contradicting, len(count), agreed_tie, final_tie)


# ------------------------------------------------------------------ the command

def from_hex(text):
    # Strict, since bytes.fromhex would also take spaces between the bytes.
    if type(text) is not str or not re.fullmatch(r"([0-9a-fA-F]{2})*", text):
        raise ValueError("not hex")
    return bytes.fromhex(text)


def read_address(text):
    if len(text) not in (64, 72):
        raise ValueError("an address must be 64 or 72 hex digits: %s" % text)
    try:
        return from_hex(text)[:32]
    except ValueError:
        raise ValueError("an address must be 64 or 72 hex digits: %s" % text) from None


def read_statements(path):
    with open(path, "rb") as file:
        try:
            content = json.loads(file.read())
        except RecursionError:
            raise ValueError("the file is nested too deeply") from None
    if type(content) is not dict or type(content.get("statements")) is not list:
        raise ValueError('the file is not an object with a list "statements"')
    votes = []
    for position, text in enumerate(content["statements"]):
        try:
            votes.append(from_hex(text))
        except ValueError:
            raise ValueError("statement %d (counted from 0) is not hex" % position) from None
    return votes


def show(name, block, tie):
    if tie:
        print("%-13s nothing is said: %d different blocks at height %d"
              % (name, len(tie), tie[0][0]))
        for _, block_hash in tie:
            print("%-13s   %s" % ("", block_hash.hex()))
    elif block is None:
        print("%-13s none" % name)
    else:
        print("%-13s %d %s" % (name, block[0], block[1].hex()))


def main(argv=None):
    p = options("python3 -m checker.notaries", __doc__)
    p.add_argument("--notary", action="extend", nargs="+", required=True, metavar="ADDRESS_HEX")
    p.add_argument("--needed", type=int, metavar="M", help="floor(2 * notaries / 3) + 1")
    a = p.parse_args(argv)
    network = network_of(p, a)
    try:
        notaries = [read_address(text) for text in a.notary]
        m = enough(notaries, a.needed)
        votes = read_statements(a.file)
        found = outcome(network.chain_id, notaries, m, votes, OpenSSL(), network.rules)
    except (OSError, ValueError, RuntimeError) as error:
        print(error, file=sys.stderr)
        return 2
    print("%-13s %d of %d" % ("needed", m, len(notaries)))
    print("%-13s %s" % ("circle", circle_of(notaries, m).hex()))
    print("%-13s %d different, of %d statements" % ("counted", found.counted, len(votes)))
    show("agreed", found.agreed, found.agreed_tie)
    show("final", found.final, found.final_tie)
    for notary in sorted(found.contradicting):
        print("%-13s %s" % ("contradicting", notary.hex()))
    if not found.contradicting:
        print("%-13s nobody" % "contradicting")
    return 1 if found.contradicting else 0


if __name__ == "__main__":
    sys.exit(main())
