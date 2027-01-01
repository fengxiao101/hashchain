"""The words that each command takes, and the function that it runs."""

import argparse
import os

from .. import pool
from ..chain import MAX_DELAY
from .common import (
    _addr,
    _amount,
    _blocks,
    _count,
    _fee,
    _id,
    _network_name,
    _new_address,
    _publisher,
    _seconds,
)
from .drafts import DRAFT_EXPIRES_IN
from .everyday import cmd_money, cmd_pay, cmd_receive, cmd_start
from .keys import SUITE_NAMES, cmd_address, cmd_backup, cmd_pubkey, cmd_restore, cmd_wallet_new
from .look import (
    cmd_anchor,
    cmd_balance,
    cmd_explore,
    cmd_history,
    cmd_notaries,
    cmd_status,
    cmd_token,
    cmd_token_balance,
    cmd_verify_balance,
)
from .options import (
    _client,
    _common,
    _drafter,
    _network_options,
    _signer,
    _their_nodes,
    _their_side,
    _trade_options,
)
from .payments import cmd_bump, cmd_cancel, cmd_issue, cmd_multisig_pending, cmd_pending, cmd_send
from .running import cmd_node
from .safes import (
    cmd_vault,
    cmd_vault_ask,
    cmd_vault_new,
    cmd_vault_pay,
    cmd_vault_rescue,
    cmd_vault_unask,
    cmd_vault_watch,
)
from .settings import (
    cmd_check,
    cmd_keep_copy,
    cmd_name_add,
    cmd_name_forget,
    cmd_names,
    cmd_network_forget,
    cmd_network_keep,
    cmd_network_new,
    cmd_network_use,
    cmd_networks,
    cmd_node_secret,
    cmd_release_check,
    cmd_release_sign,
    cmd_take_copy,
)
from .shared import (
    cmd_multisig_draft,
    cmd_multisig_lock,
    cmd_multisig_new,
    cmd_multisig_send,
    cmd_multisig_sign,
    cmd_multisig_swap,
)
from .signing import cmd_notary
from .swaps import (
    CLAIM_MARGIN,
    cmd_claim,
    cmd_escrow,
    cmd_find_secret,
    cmd_lock,
    cmd_new_secret,
    cmd_refund,
    cmd_swap_respond,
)
from .trades import (
    cmd_multisig_pool_deposit,
    cmd_multisig_pool_withdraw,
    cmd_multisig_trade,
    cmd_pool,
    cmd_pool_deposit,
    cmd_pool_withdraw,
    cmd_trade,
)


def build() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hashchain",
        description="For everyday use four commands are enough: 'start' makes your key and puts "
        "it on paper, 'receive' shows your address, 'pay' pays, 'money' shows what there is. The "
        "others are for all else.",
    )
    _network_options(parser)
    sub = parser.add_subparsers(dest="command", required=True)
    for add in (
        _keys,
        _networks,
        _node,
        _everyday,
        _names_and_copies,
        _releases,
        _looking,
        _notary_work,
        _paying,
        _trading,
        _escrows,
        _waiting,
        _vaults,
        _shared_drafts,
        _shared_signing,
    ):
        add(sub)
    return parser


def _keys(sub) -> None:
    """Key files, and their paper."""
    p = sub.add_parser("wallet-new", help="create a key file and print its address")
    p.add_argument("keyfile")
    p.add_argument("--suite", choices=SUITE_NAMES, default="128s")
    p.add_argument(
        "--no-passphrase",
        action="store_true",
        help="leave the key file unencrypted (for tests and throwaway keys)",
    )
    p.set_defaults(run=cmd_wallet_new)

    p = sub.add_parser("backup", help="show the key as lines to write down on paper")
    p.add_argument("keyfile")
    p.add_argument(
        "--piped", action="store_true", help="also if it goes to a file or another program"
    )
    p.set_defaults(run=cmd_backup)

    p = sub.add_parser("restore", help="make a key file again from what 'backup' showed")
    p.add_argument("keyfile", help="where to write it; must not exist yet")
    p.add_argument("--no-passphrase", action="store_true", help="leave the key file unencrypted")
    p.set_defaults(run=cmd_restore)

    p = sub.add_parser("address", help="print the address of a key file")
    p.add_argument("keyfile")
    p.set_defaults(run=cmd_address)


def _networks(sub) -> None:
    """Networks by name."""
    p = sub.add_parser(
        "network-new", help="make a name for a new network that nobody can have guessed"
    )
    p.add_argument("name", type=_network_name, help="how it begins, for people to know it by")
    p.set_defaults(run=cmd_network_new)
    for name, command, text in (
        (
            "network-use",
            cmd_network_use,
            "keep the network named with --network and its settings, and go by it from now on",
        ),
        (
            "network-keep",
            cmd_network_keep,
            "keep it without going by it: for the other network of a swap",
        ),
        ("network-forget", cmd_network_forget, "do not keep that network any more"),
        ("networks", cmd_networks, "show the networks that are kept"),
    ):
        p = sub.add_parser(name, help=text)
        p.set_defaults(run=command)


def _node(sub) -> None:
    """A node."""
    p = sub.add_parser("node", help="run a node")
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="the address to listen on. As it is, only this machine gets an answer; 0.0.0.0 lets "
        "others in",
    )
    p.add_argument("--port", type=int, default=8001)
    p.add_argument("--data", help="folder for the chain; omit to keep it in memory")
    p.add_argument("--peer", action="append", default=[], help="http://host:port, repeatable")
    p.add_argument("--mine", type=_addr, help="mine, paying rewards to this address")
    p.add_argument(
        "--mining-threads",
        type=_count(1, 1024),
        default=max(1, (os.cpu_count() or 2) // 2),
        metavar="N",
        help="with --mine on a network with --memory: how many tries at once (half the cores)",
    )
    p.add_argument(
        "--answer-secret",
        metavar="FILE",
        help="a file made by 'node-secret'. Your wallet on another machine, told of it with "
        "--node-secret, then speaks to this node on a line that nobody on the way can read or "
        "change",
    )
    p.add_argument(
        "--peer-secret",
        nargs=2,
        action="append",
        default=[],
        metavar=("URL", "FILE"),
        help="a neighbour of whom you know the owner, and a file made by 'node-secret' that both "
        "of you have. Your nodes then speak on a closed line, and never otherwise (repeatable)",
    )
    p.add_argument(
        "--full-check",
        action="store_true",
        help="on start, verify every stored signature again instead of relying on this node's own "
        "record of having checked them (slow). Blocks whose signatures were let go are fetched "
        "again, unless --keep-signatures is given too",
    )
    p.add_argument(
        "--keep-signatures",
        type=int,
        metavar="BLOCKS",
        help="save disk space: forget the signatures of blocks deeper than this (at least 1000). "
        "They were checked when they came. Nodes that start from nothing need others that keep "
        "them, so leave this out if you have the space",
    )
    p.add_argument(
        "--discover",
        action="store_true",
        help="learn of more peers from the ones given with --peer",
    )
    p.add_argument(
        "--advertise",
        metavar="http://IP:PORT",
        help="with --discover: the address other nodes can reach this one at",
    )
    p.add_argument(
        "--allow-private-peers",
        action="store_true",
        help="with --discover: accept loopback and private addresses (for a test network on one "
        "machine or one LAN)",
    )
    p.add_argument(
        "--prove-first",
        action="store_true",
        help="with --aggregate: wait for a proof before mining, instead of mining an ordinary "
        "block in the meantime",
    )
    p.add_argument(
        "--audit",
        choices=("off", "report", "strict"),
        default="report",
        help="with --aggregate: off trusts proofs alone; report also checks the replaced "
        "signatures when it can get them; strict refuses any block whose replaced signatures it "
        "cannot check",
    )
    p.add_argument(
        "--aggregate-min",
        type=int,
        default=34,
        help="with --aggregate: merge signatures into a proof once a block has this many (a proof "
        "is about as large as 33 signatures)",
    )
    p.set_defaults(run=cmd_node)


def _everyday(sub) -> None:
    """The short path, for the one key that the wallet keeps itself."""
    p = _client(
        sub, "start", cmd_start, "SHORT PATH: make the wallet's own key, and put it on paper"
    )
    p.add_argument(
        "--from-paper", action="store_true", help="the key is on paper already: type it in"
    )
    _common(p)
    _client(
        sub, "receive", cmd_receive, "SHORT PATH: show your address, for whoever wants to pay you"
    )
    p = _client(
        sub, "pay", cmd_pay, "SHORT PATH: pay somebody. Says first what it comes to, and asks"
    )
    p.add_argument("whom", metavar="WHOM", help="an address, or the name that you gave to one")
    p.add_argument("amount", metavar="AMOUNT", help="how much coin, or: all")
    _common(p, signing=True)
    p.set_defaults(wait=300)
    p = _client(
        sub, "money", cmd_money, "SHORT PATH: what you have, what is on its way, what came and went"
    )
    p.add_argument(
        "--blocks",
        type=_count(1, 10**7),
        default=360,
        help="how many of the newest blocks to read for what came and went",
    )
    p.set_defaults(since=None, to=None, time=120)
    _common(p)


def _names_and_copies(sub) -> None:
    """Names for addresses, and a copy of what the wallet was told."""
    p = sub.add_parser(
        "name-add", help="give an address a name; then @NAME will do wherever an address goes"
    )
    p.add_argument("name")
    p.add_argument("address", type=_new_address)
    p.set_defaults(run=cmd_name_add)
    p = sub.add_parser("name-forget", help="forget a name")
    p.add_argument("name")
    p.set_defaults(run=cmd_name_forget)
    p = sub.add_parser("names", help="show the names that you gave to addresses")
    p.add_argument("--all", action="store_true", help="and whom you paid without a name")
    p.set_defaults(run=cmd_names)

    p = sub.add_parser(
        "keep-copy",
        help="write your networks, notaries, anchors, and names to one file, for the day when "
        "this machine is gone",
    )
    p.add_argument("file", help="a file that is not there yet")
    p.add_argument(
        "keyfile", help="a key of yours, which signs it. You need the same one to take it back"
    )
    p.set_defaults(run=cmd_keep_copy)
    p = sub.add_parser(
        "take-copy",
        help="show what is in such a file, if your key signed it; with --take, add it to what is "
        "here",
    )
    p.add_argument("file")
    p.add_argument(
        "keyfile", help="the key that signed it ('restore' brings it back from its sheet)"
    )
    p.add_argument(
        "--take",
        action="store_true",
        help="add it to what is kept here. Where the two differ, nothing is taken",
    )
    p.set_defaults(run=cmd_take_copy)


def _releases(sub) -> None:
    """Signed releases of this program."""
    p = sub.add_parser(
        "release-check",
        help="take a release out of what you downloaded, if its publisher signed it. Runs and "
        "unpacks nothing else",
    )
    p.add_argument("source", help="the archive (.zip, .tar.gz) or folder that you downloaded")
    p.add_argument(
        "--by",
        type=_publisher,
        metavar="KEY",
        help="the publisher's key, known to you from elsewhere (once; it is remembered)",
    )
    p.add_argument(
        "--into",
        metavar="FOLDER",
        help="where to put it: a folder that is not there yet (hashchain-NUMBER in your home "
        "folder)",
    )
    p.set_defaults(run=cmd_release_check)

    p = sub.add_parser("release-sign", help="for the publisher: sign a release")
    p.add_argument("keyfile")
    p.add_argument("archive", help="the file that 'git archive' wrote. It is not unpacked")
    p.add_argument(
        "--number", type=int, required=True, help="higher than that of every release before"
    )
    p.add_argument("--words", required=True, help="what it is, in a few words")
    p.set_defaults(run=cmd_release_sign)


def _looking(sub) -> None:
    """Commands that only look."""
    p = sub.add_parser(
        "check",
        help="see which protections are in place on this machine, and which are not. Sends and "
        "changes nothing",
    )
    p.add_argument(
        "keyfiles", nargs="*", metavar="KEYFILE", help="your key files (no passphrase is asked for)"
    )
    p.set_defaults(run=cmd_check)

    p = _client(sub, "status", cmd_status, "show a node's view of the chain")
    _common(p)
    p = _client(sub, "balance", cmd_balance, "ask a node for a coin balance (trusts the node)")
    p.add_argument("address", type=_addr)
    _common(p)
    p = _client(
        sub,
        "history",
        cmd_history,
        "who paid an address and what it paid, from blocks checked here",
    )
    p.add_argument("address", type=_addr)
    p.add_argument(
        "--blocks", type=_count(1, 10**7), default=360, help="how many of the newest to read"
    )
    p.add_argument(
        "--since",
        type=_count(1, 10**12),
        default=None,
        metavar="HEIGHT",
        help="the first block to read",
    )
    p.add_argument(
        "--to",
        type=_count(1, 10**12),
        default=None,
        metavar="HEIGHT",
        help="the last block to read",
    )
    p.add_argument(
        "--time", type=_count(1, 10**6), default=120, metavar="SECONDS", help="how long it may take"
    )
    _common(p)
    p = _client(sub, "explore", cmd_explore, "show the chain in a browser on this machine")
    p.add_argument("--port", type=_count(1, 65_535), default=8600)
    _common(p)
    p = _client(
        sub,
        "verify-balance",
        cmd_verify_balance,
        "check a coin or token balance by proof, without trusting the node",
    )
    p.add_argument("address", type=_addr)
    p.add_argument("--token", type=_id)
    p.add_argument("--confirmations", type=_count(0, 10**6), default=6)
    _common(p)
    _common(
        _client(
            sub, "notaries", cmd_notaries, "who of your notaries signs, and which block is final"
        )
    )


def _notary_work(sub) -> None:
    """Signing blocks as a notary, and blocks to hold on to."""
    p = _signer(
        _client(
            sub, "notary", cmd_notary, "sign blocks for those who go by this key (see --notary)"
        )
    )
    p.add_argument(
        "--depth", type=_count(1, 10**4), default=6, help="how deep a block must be first (6)"
    )
    p.add_argument(
        "--first-time", action="store_true", help="this key never signed blocks of this network"
    )
    p.add_argument(
        "--alone",
        action="store_true",
        help="sign without asking the other notaries first what they know that this key signed. "
        "If the record here is an old copy, that is then not found out",
    )
    p.add_argument("--time", type=_seconds, default=0, metavar="SECONDS", help="end after so long")
    _common(p)
    p = _client(
        sub,
        "anchor",
        cmd_anchor,
        "show a block to hold other chains against, for a new node or wallet (see --anchor)",
    )
    p.add_argument(
        "--confirmations",
        type=_count(1, 10**6),
        default=100,
        help="how deep it should be (100): one that is undone later is worse than none",
    )
    _common(p)


def _paying(sub) -> None:
    """Paying, and tokens."""
    p = _signer(_client(sub, "send", cmd_send, "pay coin, or a token with --token"))
    p.add_argument(
        "pay",
        nargs="+",
        metavar="ADDRESS AMOUNT",
        help="one or more recipient/amount pairs, paid with one signature. To send everything to "
        "one: ADDRESS all",
    )
    p.add_argument("--token", type=_id, help="pay in this token instead of coin")
    _common(p, signing=True)
    p = _signer(
        _client(sub, "issue", cmd_issue, "create a token with a fixed supply, all of it yours")
    )
    p.add_argument("name", help="up to 16 characters; not unique")
    p.add_argument("supply", type=_amount)
    _common(p, signing=True)
    p = _client(sub, "token", cmd_token, "show a token's name, supply and issuer")
    p.add_argument("token", type=_id)
    _common(p)
    p = _client(sub, "token-balance", cmd_token_balance, "ask a node for a token balance")
    p.add_argument("token", type=_id)
    p.add_argument("address", type=_addr)
    _common(p)
    p = _client(sub, "pool", cmd_pool, "show what a token's exchange pool holds, by proof")
    p.add_argument("token", type=_id)
    p.add_argument("--address", type=_addr, help="show the shares of this address too")
    _common(p)


def _trading(sub) -> None:
    """The exchange: the same commands for a key and for a shared account."""
    for shared, who, before, does in (
        (False, _signer, "", ""),
        (True, _drafter, "multisig-", "write a draft to "),
    ):
        p = who(
            _client(
                sub,
                before + "trade",
                cmd_multisig_trade if shared else cmd_trade,
                does + "sell coin for a token, or a token for coin, to the token's pool",
            )
        )
        p.add_argument("token", type=_id)
        side = p.add_mutually_exclusive_group(required=True)
        side.add_argument("--sell-coin", type=_amount, metavar="AMOUNT")
        side.add_argument("--sell-token", type=_amount, metavar="AMOUNT")
        p.add_argument(
            "--least", type=_amount, help="trade only for at least this much (instead of --slip)"
        )
        _trade_options(p, shared)
        p = who(
            _client(
                sub,
                before + "pool-deposit",
                cmd_multisig_pool_deposit if shared else cmd_pool_deposit,
                does + "put coin and a token in its pool, for a share of the fees",
            )
        )
        p.add_argument("token", type=_id)
        p.add_argument("coin", type=_amount)
        p.add_argument("tokens", type=_amount)
        p.add_argument(
            "--least", type=_amount, help="the fewest shares to take (instead of --slip)"
        )
        p.add_argument(
            "--open", action="store_true", help="open the pool, at the price these two amounts make"
        )
        _trade_options(p, shared)
        p = who(
            _client(
                sub,
                before + "pool-withdraw",
                cmd_multisig_pool_withdraw if shared else cmd_pool_withdraw,
                does + "take coin and tokens out of a pool",
            )
        )
        p.add_argument("token", type=_id)
        p.add_argument("--shares", type=_amount, help="how many (default: all)")
        _trade_options(p, shared)
    _client(
        sub,
        "node-secret",
        cmd_node_secret,
        "make the file by which your own node proves to your wallet that it is the one",
    ).add_argument("file")


def _escrows(sub) -> None:
    """Escrows, and swaps across two networks."""
    _client(sub, "new-secret", cmd_new_secret, "make a secret and its hash, for an escrow")
    p = _signer(
        _client(sub, "lock", cmd_lock, "put coin or a token in escrow behind a hash and a deadline")
    )
    p.add_argument("recipient", type=_addr)
    p.add_argument("amount", type=_amount)
    p.add_argument("--hash", type=_id, required=True, help="SHA-256 of the 32-byte secret")
    p.add_argument(
        "--blocks",
        type=_count(pool.MIN_LIFE + 2, 10**7),
        required=True,
        help=f"deadline, in blocks from now ({pool.MIN_LIFE + 2} or more)",
    )
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    _common(p, signing=True)
    p = _signer(
        _client(sub, "claim", cmd_claim, "pay an escrow to its recipient by revealing the secret")
    )
    p.add_argument("escrow", type=_id)
    p.add_argument(
        "secret",
        nargs="?",
        help="the secret, in hex; asked for if left out, which keeps it out of the shell's "
        "history",
    )
    p.add_argument(
        "--margin",
        type=_blocks,
        default=CLAIM_MARGIN,
        help="refuse to reveal the secret with fewer blocks than this left",
    )
    p.add_argument(
        "--force",
        action="store_true",
        help="send even inside the margin, and where others follow later rules: for a secret that "
        "is public already",
    )
    _common(p, signing=True)
    p.set_defaults(wait=None)
    p = _signer(
        _client(
            sub,
            "swap-respond",
            cmd_swap_respond,
            "second half of a swap across two networks: checks the other party's escrow by proof "
            "and sets a safe deadline for yours",
        )
    )
    p.add_argument("amount", type=_amount, help="what you lock on this network")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    p.add_argument(
        "--recipient", type=_addr, help="who may claim yours (default: whoever made their escrow)"
    )
    _their_side(p)
    p.add_argument("--yes", action="store_true", help="lock without asking (for scripts)")
    _common(p, signing=True)
    p = _client(
        sub,
        "find-secret",
        cmd_find_secret,
        "show the secret that a claim of an escrow revealed (for the second half of a swap)",
    )
    p.add_argument("escrow", type=_id)
    p.add_argument(
        "--wait", type=_seconds, default=0, metavar="SECONDS", help="keep watching this long"
    )
    p.add_argument(
        "--back", type=_blocks, default=2000, metavar="BLOCKS", help="how far back to look"
    )
    _common(p)
    p = _client(sub, "escrow", cmd_escrow, "show an escrow, checked by proof")
    p.add_argument("escrow", type=_id)
    p.add_argument("--confirmations", type=_count(0, 10**6), default=1)
    _common(p)


def _waiting(sub) -> None:
    """What was sent and is not mined yet."""
    p = _signer(
        _client(sub, "pending", cmd_pending, "show what this key has sent that may still be mined")
    )
    _common(p)
    for name, run, text in (
        ("bump", cmd_bump, "pay more for a payment that is still waiting"),
        ("cancel", cmd_cancel, "replace a waiting payment by one that pays nobody"),
    ):
        p = _signer(_client(sub, name, run, text))
        p.add_argument("number", type=_fee, help="the payment's number, from 'pending'")
        if name == "bump":
            p.add_argument(
                "--yes", action="store_true", help="also a trade whose price is out of date"
            )
        _common(p, signing=True)
    p = _signer(_client(sub, "refund", cmd_refund, "return an expired escrow to its sender"))
    p.add_argument("escrow", type=_id)
    _common(p, signing=True)


def _vaults(sub) -> None:
    """Vaults, for a key and for a shared account."""
    for shared, who, before, does in (
        (False, _signer, "", ""),
        (True, _drafter, "multisig-", "write a draft to "),
    ):

        def one(name, run, text):
            p = who(_client(sub, before + name, run, does + text))
            if name != "vault-new":
                p.add_argument("vault", type=_id)
            return p

        p = one(
            "vault-new",
            cmd_vault_new,
            "put coin or a token in a vault: one key asks and must wait, another can take it all "
            "back",
        )
        p.add_argument("amount", type=_amount)
        p.add_argument(
            "--rescue",
            type=_addr,
            required=True,
            metavar="ADDRESS",
            help="address of the rescue key, which can take all of it at any moment. Yours, and "
            "kept offline",
        )
        p.add_argument(
            "--delay",
            type=_count(1, MAX_DELAY),
            metavar="BLOCKS",
            help="how long whoever asks must wait (default: a day)",
        )
        p.add_argument("--token", type=_id, help="keep this token instead of coin")
        ways = [p]
        p = one("vault-ask", cmd_vault_ask, "ask for some of what is in a vault")
        p.add_argument("amount", type=_amount)
        p.add_argument("to", type=_addr)
        p.add_argument(
            "--replace",
            action="store_true",
            help="take the place of what is asked already, and wait anew",
        )
        ways += [
            p,
            one("vault-unask", cmd_vault_unask, "take back what was asked of a vault"),
            one(
                "vault-pay",
                cmd_vault_pay,
                "have what was asked paid, once the waiting time is over",
            ),
            one(
                "vault-rescue",
                cmd_vault_rescue,
                "take ALL that is in a vault, at once, with its rescue key",
            ),
        ]
        ways[-1].add_argument(
            "--force", action="store_true", help="also on a chain that nobody you know vouches for"
        )
        for p in ways:
            _common(p, signing=True)
            if shared:
                p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
        ways[-1].set_defaults(wait=None)
    p = _client(sub, "vault", cmd_vault, "show a vault, by proof")
    p.add_argument("vault", type=_id)
    _common(p)
    p = _client(
        sub,
        "vault-watch",
        cmd_vault_watch,
        "stand guard over vaults: say so when somebody asks, or when it cannot see",
    )
    p.add_argument("vaults", type=_id, nargs="+", metavar="VAULT")
    p.add_argument(
        "--expect",
        type=_addr,
        action="append",
        metavar="ADDRESS",
        help="say nothing of requests for this address: yours, with ANOTHER key than the one that "
        "asks",
    )
    p.add_argument(
        "--time", type=_seconds, default=0, metavar="SECONDS", help="how long (default: for ever)"
    )
    _common(p)


def _shared_drafts(sub) -> None:
    """Accounts of several owners: what they want to do, as a file."""
    p = _signer(
        _client(sub, "pubkey", cmd_pubkey, "print a key's public half, for a shared account")
    )
    p = _client(
        sub,
        "multisig-new",
        cmd_multisig_new,
        "make a shared account that needs several of its owners' signatures",
    )
    p.add_argument("needed", type=_amount, help="how many signatures a payment needs")
    p.add_argument("pubkeys", nargs="+", help="each owner's public key, from the pubkey command")
    p = _client(
        sub, "multisig-draft", cmd_multisig_draft, "write an unsigned payment from a shared account"
    )
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("pay", nargs="+", metavar="ADDRESS AMOUNT")
    p.add_argument("--token", type=_id, help="pay in this token instead of coin")
    _common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = _client(
        sub, "multisig-lock", cmd_multisig_lock, "write an unsigned escrow from a shared account"
    )
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("recipient", type=_addr)
    p.add_argument("amount", type=_amount)
    p.add_argument("--hash", type=_id, required=True, help="SHA-256 of the 32-byte secret")
    p.add_argument(
        "--blocks",
        type=_count(pool.MIN_LIFE + 2, 10**7),
        required=True,
        help=f"deadline, in blocks from now ({pool.MIN_LIFE + 2} or more)",
    )
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    _common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = _client(
        sub,
        "multisig-swap",
        cmd_multisig_swap,
        "second half of a swap across two networks, from a shared account: write the draft",
    )
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("amount", type=_amount, help="what the shared account locks on this network")
    p.add_argument(
        "--claim-key",
        required=True,
        metavar="KEYFILE",
        help="the everyday key that will claim theirs; it pays that fee",
    )
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    p.add_argument(
        "--recipient", type=_addr, help="who may claim yours (default: whoever made their escrow)"
    )
    _their_side(p)
    _common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)


def _shared_signing(sub) -> None:
    """Accounts of several owners: signing and sending."""
    p = _signer(
        _client(
            sub,
            "multisig-sign",
            cmd_multisig_sign,
            "show a draft and add this key's signature to it",
        )
    )
    p.add_argument("file")
    p.add_argument("--yes", action="store_true", help="sign without asking (for scripts)")
    p.add_argument("--again", action="store_true", help="a second identical payment is intended")
    p.add_argument("--allow-high-fee", action="store_true")
    p.add_argument("--never-expires", action="store_true", help="sign a draft that never expires")
    p.add_argument(
        "--chain-height",
        type=_count(0, 10**9),
        default=0,
        metavar="N",
        help="on a machine that is never online: how many blocks there are now, as you read it on "
        "another screen. Drafts whose time ended before that are over",
    )
    p = _client(
        sub, "multisig-send", cmd_multisig_send, "send a draft once it has enough signatures"
    )
    p.add_argument("file")
    _their_nodes(p)
    p.add_argument(
        "--claim-key",
        metavar="KEYFILE",
        help="for a swap drafted by somebody else: the key that will claim theirs",
    )
    p.add_argument(
        "--their-amount", type=_amount, metavar="N", help="and how much their escrow must hold"
    )
    p.add_argument(
        "--their-token", type=_id, metavar="ID", help="and of which token, if not of coin"
    )
    p.add_argument(
        "--confirmations", type=_count(1, 10**6), help="how deep their escrow must be, at least"
    )
    p.add_argument("--yes", action="store_true", help="send without asking (for scripts)")
    p.add_argument("--again", action="store_true", help="a second identical payment is intended")
    p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS")
    p.add_argument("--wait-confirmations", type=_blocks, default=2, metavar="N")
    p.add_argument(
        "--final", action="store_true", help="with --wait: until it is final (see --notary)"
    )
    _common(p)
    p = _client(
        sub,
        "multisig-pending",
        cmd_multisig_pending,
        "show what this wallet drafted, signed or sent from a shared account",
    )
    p.add_argument("policy", help="the policy printed by multisig-new")
    _common(p)
