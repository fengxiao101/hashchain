"""Options that several commands have in common."""

from .. import effort, networks, pool, wallet
from ..chain import EDITIONS, LATEST_EDITION
from ..networks import MEMORY
from .common import _anchor, _blocks, _count, _fee, _id, _percent, _seconds
from .drafts import DRAFT_EXPIRES_IN
from .trades import DRAFT_SLIP, SLIP


def _network_options(parser) -> None:
    """Which network is meant, and whom its user goes by."""
    parser.add_argument(
        "--network",
        metavar="NAME",
        help="the network to speak of. Say it once with 'network-use' and leave it out from then "
        f"on ({networks.DEFAULT}, if none is kept)",
    )
    parser.add_argument(
        "--bits",
        type=int,
        help="starting proof-of-work difficulty (12, or 20 with --memory 0); all nodes must agree",
    )
    parser.add_argument(
        "--memory",
        type=int,
        choices=effort.SIZES,
        metavar="MB",
        help=f"MB of memory that each try at a block needs ({MEMORY}), so that graphics cards do "
        "not out-mine everybody; 0 is plain SHA-256, for tests on one machine. All nodes must "
        "agree",
    )
    parser.add_argument(
        "--spacing",
        type=_count(2, 86_400),
        help="seconds between blocks that difficulty aims for (10); all nodes must agree",
    )
    parser.add_argument(
        "--rules",
        type=int,
        choices=sorted(EDITIONS),
        metavar="N",
        help=f"edition of the rules that the network began with ({LATEST_EDITION}; 3 for one made "
        "before there were vaults); all nodes must agree",
    )
    parser.add_argument(
        "--compared",
        action="store_true",
        help="you have compared all of an address that looks like another one",
    )
    parser.add_argument(
        "--anchor",
        type=_anchor,
        metavar="HEIGHT:HASH",
        help="a block that you know to be right, from somebody you trust ('anchor' shows one): no "
        "chain without it is followed, whatever its work. Remembered for this network; 'none' "
        "ends that",
    )
    parser.add_argument(
        "--notary",
        action="append",
        metavar="ADDRESS",
        help="somebody you trust to sign blocks (see the command 'notary'); once for each. What "
        "enough of them signed is not undone for you, whatever its work. Remembered for this "
        "network; 'none' ends that",
    )
    parser.add_argument(
        "--notaries-needed",
        type=int,
        metavar="N",
        help="how many of them are enough: more than half (more than two thirds, if you do not "
        "say)",
    )
    parser.add_argument(
        "--aggregate",
        action="store_true",
        help="EXPERIMENTAL network: allows leanSPHINCS keys (wallet-new --suite lean) and one "
        "proof per block in place of their signatures; needs the project's .venv Python; all "
        "nodes must agree",
    )


def _client(sub, name, run, help_text):
    p = sub.add_parser(name, help=help_text)
    p.set_defaults(run=run)
    return p


def _signer(p):
    p.add_argument("keyfile")
    return p


def _their_nodes(p):
    p.add_argument(
        "--their-node",
        action="append",
        metavar="URL",
        help="repeatable; use nodes the other party does not run",
    )
    p.add_argument(
        "--trust-their-node",
        action="append",
        metavar="URL",
        help="a node of the other network that is YOURS; remembered",
    )
    p.add_argument(
        "--their-allow-stale",
        action="store_true",
        help="accept that the other network's newest block is old",
    )


def _their_side(p):
    p.add_argument("--their-escrow", type=_id, required=True)
    _their_nodes(p)
    p.add_argument("--their-network", required=True)
    p.add_argument("--their-bits", type=int, help="its --bits (12, or 20 with memory 0)")
    p.add_argument(
        "--their-memory", type=int, choices=effort.SIZES, metavar="MB", help="its --memory"
    )
    p.add_argument(
        "--their-rules", type=int, choices=sorted(EDITIONS), metavar="N", help="its --rules"
    )
    p.add_argument("--their-spacing", type=_count(2, 86_400), help="its --spacing (10)")
    p.add_argument(
        "--confirmations",
        type=_count(1, 10**6),
        default=6,
        help="how deep their escrow must be before you lock",
    )


def _common(p, signing=False):
    """Whom a command asks; and with `signing`, how it pays."""
    if signing:
        _paying_options(p)
    p.add_argument(
        "--node",
        action="append",
        metavar="URL",
        help="repeatable: ask several nodes, follow the heaviest chain, send to all (default: "
        "your --trust-node, or http://127.0.0.1:8001 if you named none)",
    )
    p.add_argument(
        "--trust-node",
        action="append",
        metavar="URL",
        help="a node that is YOURS. Its chain is the one to go by, whatever others show. Say "
        "it once: it is remembered and always asked",
    )
    p.add_argument(
        "--node-secret",
        metavar="FILE",
        help="with --trust-node, for a node on another machine: the file it was started with "
        "(--answer-secret). From then on the two speak on a closed line only. Say it once: it "
        "is remembered",
    )
    p.add_argument(
        "--open-line",
        action="store_true",
        help="if OpenSSL's library is missing on this machine: ask a node with --node-secret "
        "in plain. Others can read what you ask then (a claim's secret too), but not change "
        "what it answers",
    )
    p.add_argument(
        "--forget-node",
        action="append",
        metavar="URL",
        help="this node is not yours any more: undoes --trust-node",
    )
    p.add_argument(
        "--allow-stale",
        action="store_true",
        help="accept a chain whose newest block is old (an idle network)",
    )


def _paying_options(p):
    p.add_argument(
        "--fee",
        type=_fee,
        default=None,
        help="default: what nodes say the next block takes, within limits",
    )
    p.add_argument("--allow-high-fee", action="store_true")
    p.add_argument(
        "--wait",
        type=_seconds,
        default=0,
        metavar="SECONDS",
        help="after sending, watch the chain this long for the payment to be mined, and "
        "fail loudly if it is not",
    )
    p.add_argument(
        "--wait-confirmations",
        type=_blocks,
        default=2,
        metavar="N",
        help="with --wait: how many blocks deep the payment must be",
    )
    p.add_argument(
        "--final",
        action="store_true",
        help="with --wait: until it is final, that is, enough of your notaries have "
        "signed what came of it",
    )
    p.add_argument(
        "--expires-in",
        type=_count(pool.MIN_LIFE + 2, 10**7),
        default=wallet.EXPIRES_IN,
        metavar="BLOCKS",
        help="how many blocks the payment has to be mined; after that it is certainly "
        "dead (default %(default)s)",
    )
    p.add_argument(
        "--again",
        action="store_true",
        help="send a payment identical to one still waiting to be mined",
    )


def _drafter(p):
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    return p


def _trade_options(p, shared):
    slip = DRAFT_SLIP if shared else SLIP  # signing takes hours, and the price does not wait
    p.add_argument(
        "--slip",
        type=_percent,
        default=slip,
        metavar="PERCENT",
        help=f"how much worse than now it may turn out (default {slip})",
    )
    p.add_argument(
        "--yes", action="store_true", help="also at a price that is poor, or has just moved"
    )
    _common(p, signing=True)
    if shared:
        p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
