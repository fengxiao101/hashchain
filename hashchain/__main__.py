"""Command line: python3 -m hashchain <command>. See docs/guide.md."""

import argparse
import contextlib
import os
import signal
import subprocess
import sys

from . import effort, networks, pool, sig, wallet
from .chain import EDITIONS, LATEST_EDITION, MAX_DELAY, Invalid
from .commands.common import (_addr, _amount, _anchor, _blocks, _count, _fee, _id, _look_at_typed, _network_name, _new_address, _params, _percent,
                              _publisher, _seconds, _settle, _typed)
from .commands.drafts import DRAFT_EXPIRES_IN
from .commands.everyday import cmd_money, cmd_pay, cmd_receive, cmd_start
from .commands.keys import SUITE_NAMES, cmd_address, cmd_backup, cmd_pubkey, cmd_restore, cmd_wallet_new
from .commands.look import (cmd_anchor, cmd_balance, cmd_explore, cmd_history, cmd_notaries, cmd_status, cmd_token, cmd_token_balance,
                            cmd_verify_balance)
from .commands.payments import cmd_bump, cmd_cancel, cmd_issue, cmd_multisig_pending, cmd_pending, cmd_send
from .commands.running import cmd_node
from .commands.safes import _no_guard, cmd_vault, cmd_vault_ask, cmd_vault_new, cmd_vault_pay, cmd_vault_rescue, cmd_vault_unask, cmd_vault_watch
from .commands.settings import (cmd_check, cmd_keep_copy, cmd_name_add, cmd_name_forget, cmd_names, cmd_network_forget, cmd_network_keep,
                                cmd_network_new, cmd_network_use, cmd_networks, cmd_node_secret, cmd_release_check, cmd_release_sign, cmd_take_copy)
from .commands.shared import cmd_multisig_draft, cmd_multisig_lock, cmd_multisig_new, cmd_multisig_send, cmd_multisig_sign, cmd_multisig_swap
from .commands.signing import cmd_notary
from .commands.swaps import CLAIM_MARGIN, cmd_claim, cmd_escrow, cmd_find_secret, cmd_lock, cmd_new_secret, cmd_refund, cmd_swap_respond
from .commands.trades import (DRAFT_SLIP, SLIP, cmd_multisig_pool_deposit, cmd_multisig_pool_withdraw, cmd_multisig_trade, cmd_pool, cmd_pool_deposit,
                              cmd_pool_withdraw, cmd_trade)
from .networks import MEMORY
from .wallet import Stop


class Output:
    """Where all commands write. If that is on a disk that is full, or whoever read it is gone, the words are lost and the command is
    not: a claim whose secret is out ended for a word that it could not say, and so did a node."""

    def __init__(self, stream):
        self._stream, self.lost = stream, False
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.reconfigure(errors="backslashreplace")           # (a letter that this log cannot show must not take the line with it)

    def write(self, text: str) -> int:
        try:
            self._stream.write(text)
        except (OSError, ValueError):
            self.lost = True
        return len(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except (OSError, ValueError):
            self.lost = True

    def __getattr__(self, name):
        return getattr(self._stream, name)


def main():
    parser = argparse.ArgumentParser(prog="hashchain", description="For everyday use four commands are enough: 'start' makes your key and puts it "
                                     "on paper, 'receive' shows your address, 'pay' pays, 'money' shows what there is. The others are for all else.")
    parser.add_argument("--network", metavar="NAME",
                        help=f"the network to speak of. Say it once with 'network-use' and leave it out from then on ({networks.DEFAULT}, "
                             f"if none is kept)")
    parser.add_argument("--bits", type=int,
                        help="starting proof-of-work difficulty (12, or 20 with --memory 0); all nodes must agree")
    parser.add_argument("--memory", type=int, choices=effort.SIZES, metavar="MB",
                        help=f"MB of memory that each try at a block needs ({MEMORY}), so that graphics cards do not "
                             f"out-mine everybody; 0 is plain SHA-256, for tests on one machine. All nodes must agree")
    parser.add_argument("--spacing", type=_count(2, 86_400),
                        help="seconds between blocks that difficulty aims for (10); all nodes must agree")
    parser.add_argument("--rules", type=int, choices=sorted(EDITIONS), metavar="N",
                        help=f"edition of the rules that the network began with ({LATEST_EDITION}; 3 for one made before there were "
                             f"vaults); all nodes must agree")
    parser.add_argument("--compared", action="store_true", help="you have compared all of an address that looks like another one")
    parser.add_argument("--anchor", type=_anchor, metavar="HEIGHT:HASH",
                        help="a block that you know to be right, from somebody you trust ('anchor' shows one): no chain "
                             "without it is followed, whatever its work. Remembered for this network; 'none' ends that")
    parser.add_argument("--notary", action="append", metavar="ADDRESS",
                        help="somebody you trust to sign blocks (see the command 'notary'); once for each. What enough of them "
                             "signed is not undone for you, whatever its work. Remembered for this network; 'none' ends that")
    parser.add_argument("--notaries-needed", type=int, metavar="N",
                        help="how many of them are enough: more than half (more than two thirds, if you do not say)")
    parser.add_argument("--aggregate", action="store_true",
                        help="EXPERIMENTAL network: allows leanSPHINCS keys (wallet-new --suite "
                             "lean) and one proof per block in place of their signatures; "
                             "needs the project's .venv Python; all nodes must agree")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("wallet-new", help="create a key file and print its address")
    p.add_argument("keyfile")
    p.add_argument("--suite", choices=SUITE_NAMES, default="128s")
    p.add_argument("--no-passphrase", action="store_true",
                   help="leave the key file unencrypted (for tests and throwaway keys)")
    p.set_defaults(run=cmd_wallet_new)

    p = sub.add_parser("backup", help="show the key as lines to write down on paper")
    p.add_argument("keyfile")
    p.add_argument("--piped", action="store_true", help="also if it goes to a file or another program")
    p.set_defaults(run=cmd_backup)

    p = sub.add_parser("restore", help="make a key file again from what 'backup' showed")
    p.add_argument("keyfile", help="where to write it; must not exist yet")
    p.add_argument("--no-passphrase", action="store_true", help="leave the key file unencrypted")
    p.set_defaults(run=cmd_restore)

    p = sub.add_parser("address", help="print the address of a key file")
    p.add_argument("keyfile")
    p.set_defaults(run=cmd_address)

    p = sub.add_parser("network-new", help="make a name for a new network that nobody can have guessed")
    p.add_argument("name", type=_network_name, help="how it begins, for people to know it by")
    p.set_defaults(run=cmd_network_new)
    for name, command, text in (
            ("network-use", cmd_network_use, "keep the network named with --network and its settings, and go by it from now on"),
            ("network-keep", cmd_network_keep, "keep it without going by it: for the other network of a swap"),
            ("network-forget", cmd_network_forget, "do not keep that network any more"),
            ("networks", cmd_networks, "show the networks that are kept")):
        p = sub.add_parser(name, help=text)
        p.set_defaults(run=command)

    p = sub.add_parser("node", help="run a node")
    p.add_argument("--host", default="127.0.0.1", help="the address to listen on. As it is, only this machine gets an answer; "
                   "0.0.0.0 lets others in")
    p.add_argument("--port", type=int, default=8001)
    p.add_argument("--data", help="folder for the chain; omit to keep it in memory")
    p.add_argument("--peer", action="append", default=[], help="http://host:port, repeatable")
    p.add_argument("--mine", type=_addr, help="mine, paying rewards to this address")
    p.add_argument("--mining-threads", type=_count(1, 1024), default=max(1, (os.cpu_count() or 2) // 2), metavar="N",
                   help="with --mine on a network with --memory: how many tries at once (half the cores)")
    p.add_argument("--answer-secret", metavar="FILE",
                   help="a file made by 'node-secret'. Your wallet on another machine, told of it with --node-secret, "
                        "then speaks to this node on a line that nobody on the way can read or change")
    p.add_argument("--peer-secret", nargs=2, action="append", default=[], metavar=("URL", "FILE"),
                   help="a neighbour of whom you know the owner, and a file made by 'node-secret' that both of you have. "
                        "Your nodes then speak on a closed line, and never otherwise (repeatable)")
    p.add_argument("--full-check", action="store_true",
                   help="on start, verify every stored signature again instead of relying "
                        "on this node's own record of having checked them (slow). Blocks whose signatures "
                        "were let go are fetched again, unless --keep-signatures is given too")
    p.add_argument("--keep-signatures", type=int, metavar="BLOCKS",
                   help="save disk space: forget the signatures of blocks deeper than this (at least 1000). "
                        "They were checked when they came. Nodes that start from nothing need others that "
                        "keep them, so leave this out if you have the space")
    p.add_argument("--discover", action="store_true",
                   help="learn of more peers from the ones given with --peer")
    p.add_argument("--advertise", metavar="http://IP:PORT",
                   help="with --discover: the address other nodes can reach this one at")
    p.add_argument("--allow-private-peers", action="store_true",
                   help="with --discover: accept loopback and private addresses "
                        "(for a test network on one machine or one LAN)")
    p.add_argument("--prove-first", action="store_true",
                   help="with --aggregate: wait for a proof before mining, instead of mining "
                        "an ordinary block in the meantime")
    p.add_argument("--audit", choices=("off", "report", "strict"), default="report",
                   help="with --aggregate: off trusts proofs alone; report also checks the "
                        "replaced signatures when it can get them; strict refuses any block "
                        "whose replaced signatures it cannot check")
    p.add_argument("--aggregate-min", type=int, default=34,
                   help="with --aggregate: merge signatures into a proof once a block has "
                        "this many (a proof is about as large as 33 signatures)")
    p.set_defaults(run=cmd_node)

    def client(name, run, help_text):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(run=run)
        return p

    def signer(p):
        p.add_argument("keyfile")
        return p

    def their_nodes(p):
        p.add_argument("--their-node", action="append", metavar="URL",
                       help="repeatable; use nodes the other party does not run")
        p.add_argument("--trust-their-node", action="append", metavar="URL",
                       help="a node of the other network that is YOURS; remembered")
        p.add_argument("--their-allow-stale", action="store_true",
                       help="accept that the other network's newest block is old")

    def their_side(p):
        p.add_argument("--their-escrow", type=_id, required=True)
        their_nodes(p)
        p.add_argument("--their-network", required=True)
        p.add_argument("--their-bits", type=int, help="its --bits (12, or 20 with memory 0)")
        p.add_argument("--their-memory", type=int, choices=effort.SIZES, metavar="MB", help="its --memory")
        p.add_argument("--their-rules", type=int, choices=sorted(EDITIONS), metavar="N", help="its --rules")
        p.add_argument("--their-spacing", type=_count(2, 86_400), help="its --spacing (10)")
        p.add_argument("--confirmations", type=_count(1, 10**6), default=6,
                       help="how deep their escrow must be before you lock")

    def common(p, signing=False):
        if signing:
            p.add_argument("--fee", type=_fee, default=None,
                           help="default: what nodes say the next block takes, within limits")
            p.add_argument("--allow-high-fee", action="store_true")
            p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS",
                           help="after sending, watch the chain this long for the payment "
                                "to be mined, and fail loudly if it is not")
            p.add_argument("--wait-confirmations", type=_blocks, default=2, metavar="N",
                           help="with --wait: how many blocks deep the payment must be")
            p.add_argument("--final", action="store_true", help="with --wait: until it is final, that is, enough of your notaries "
                                                                "have signed what came of it")
            p.add_argument("--expires-in", type=_count(pool.MIN_LIFE + 2, 10**7),
                           default=wallet.EXPIRES_IN, metavar="BLOCKS",
                           help="how many blocks the payment has to be mined; after that it is "
                                "certainly dead (default %(default)s)")
            p.add_argument("--again", action="store_true",
                           help="send a payment identical to one still waiting to be mined")
        p.add_argument("--node", action="append", metavar="URL",
                       help="repeatable: ask several nodes, follow the heaviest chain, send to "
                            "all (default: your --trust-node, or http://127.0.0.1:8001 if you named none)")
        p.add_argument("--trust-node", action="append", metavar="URL",
                       help="a node that is YOURS. Its chain is the one to go by, whatever others "
                            "show. Say it once: it is remembered and always asked")
        p.add_argument("--node-secret", metavar="FILE",
                       help="with --trust-node, for a node on another machine: the file it was started with "
                            "(--answer-secret). From then on the two speak on a closed line only. Say it once: it is remembered")
        p.add_argument("--open-line", action="store_true",
                       help="if OpenSSL's library is missing on this machine: ask a node with --node-secret in plain. Others can read "
                            "what you ask then (a claim's secret too), but not change what it answers")
        p.add_argument("--forget-node", action="append", metavar="URL",
                       help="this node is not yours any more: undoes --trust-node")
        p.add_argument("--allow-stale", action="store_true",
                       help="accept a chain whose newest block is old (an idle network)")

    p = client("start", cmd_start, "SHORT PATH: make the wallet's own key, and put it on paper")
    p.add_argument("--from-paper", action="store_true", help="the key is on paper already: type it in")
    common(p)
    client("receive", cmd_receive, "SHORT PATH: show your address, for whoever wants to pay you")
    p = client("pay", cmd_pay, "SHORT PATH: pay somebody. Says first what it comes to, and asks")
    p.add_argument("whom", metavar="WHOM", help="an address, or the name that you gave to one")
    p.add_argument("amount", metavar="AMOUNT", help="how much coin, or: all")
    common(p, signing=True)
    p.set_defaults(wait=300)
    p = client("money", cmd_money, "SHORT PATH: what you have, what is on its way, what came and went")
    p.add_argument("--blocks", type=_count(1, 10**7), default=360, help="how many of the newest blocks to read for what came and went")
    p.set_defaults(since=None, to=None, time=120)
    common(p)

    p = sub.add_parser("name-add", help="give an address a name; then @NAME will do wherever an address goes")
    p.add_argument("name")
    p.add_argument("address", type=_new_address)
    p.set_defaults(run=cmd_name_add)
    p = sub.add_parser("name-forget", help="forget a name")
    p.add_argument("name")
    p.set_defaults(run=cmd_name_forget)
    p = sub.add_parser("names", help="show the names that you gave to addresses")
    p.add_argument("--all", action="store_true", help="and whom you paid without a name")
    p.set_defaults(run=cmd_names)

    p = sub.add_parser("keep-copy", help="write your networks, notaries, anchors, and names to one file, for the day when this machine is gone")
    p.add_argument("file", help="a file that is not there yet")
    p.add_argument("keyfile", help="a key of yours, which signs it. You need the same one to take it back")
    p.set_defaults(run=cmd_keep_copy)
    p = sub.add_parser("take-copy", help="show what is in such a file, if your key signed it; with --take, add it to what is here")
    p.add_argument("file")
    p.add_argument("keyfile", help="the key that signed it ('restore' brings it back from its sheet)")
    p.add_argument("--take", action="store_true", help="add it to what is kept here. Where the two differ, nothing is taken")
    p.set_defaults(run=cmd_take_copy)

    p = sub.add_parser("release-check", help="take a release out of what you downloaded, if its publisher signed it. Runs and unpacks nothing else")
    p.add_argument("source", help="the archive (.zip, .tar.gz) or folder that you downloaded")
    p.add_argument("--by", type=_publisher, metavar="KEY", help="the publisher's key, known to you from elsewhere (once; it is remembered)")
    p.add_argument("--into", metavar="FOLDER", help="where to put it: a folder that is not there yet (hashchain-NUMBER in your home folder)")
    p.set_defaults(run=cmd_release_check)

    p = sub.add_parser("release-sign", help="for the publisher: sign a release")
    p.add_argument("keyfile")
    p.add_argument("archive", help="the file that 'git archive' wrote. It is not unpacked")
    p.add_argument("--number", type=int, required=True, help="higher than that of every release before")
    p.add_argument("--words", required=True, help="what it is, in a few words")
    p.set_defaults(run=cmd_release_sign)

    p = sub.add_parser("check", help="see which protections are in place on this machine, and which are not. Sends and changes nothing")
    p.add_argument("keyfiles", nargs="*", metavar="KEYFILE", help="your key files (no passphrase is asked for)")
    p.set_defaults(run=cmd_check)

    p = client("status", cmd_status, "show a node's view of the chain")
    common(p)
    p = client("balance", cmd_balance, "ask a node for a coin balance (trusts the node)")
    p.add_argument("address", type=_addr)
    common(p)
    p = client("history", cmd_history, "who paid an address and what it paid, from blocks checked here")
    p.add_argument("address", type=_addr)
    p.add_argument("--blocks", type=_count(1, 10**7), default=360, help="how many of the newest to read")
    p.add_argument("--since", type=_count(1, 10**12), default=None, metavar="HEIGHT", help="the first block to read")
    p.add_argument("--to", type=_count(1, 10**12), default=None, metavar="HEIGHT", help="the last block to read")
    p.add_argument("--time", type=_count(1, 10**6), default=120, metavar="SECONDS", help="how long it may take")
    common(p)
    p = client("explore", cmd_explore, "show the chain in a browser on this machine")
    p.add_argument("--port", type=_count(1, 65_535), default=8600)
    common(p)
    p = client("verify-balance", cmd_verify_balance,
               "check a coin or token balance by proof, without trusting the node")
    p.add_argument("address", type=_addr)
    p.add_argument("--token", type=_id)
    p.add_argument("--confirmations", type=_count(0, 10**6), default=6)
    common(p)
    common(client("notaries", cmd_notaries, "who of your notaries signs, and which block is final"))
    p = signer(client("notary", cmd_notary, "sign blocks for those who go by this key (see --notary)"))
    p.add_argument("--depth", type=_count(1, 10**4), default=6, help="how deep a block must be first (6)")
    p.add_argument("--first-time", action="store_true", help="this key never signed blocks of this network")
    p.add_argument("--alone", action="store_true",
                   help="sign without asking the other notaries first what they know that this key signed. If the record here is an "
                        "old copy, that is then not found out")
    p.add_argument("--time", type=_seconds, default=0, metavar="SECONDS", help="end after so long")
    common(p)
    p = client("anchor", cmd_anchor, "show a block to hold other chains against, for a new node or wallet (see --anchor)")
    p.add_argument("--confirmations", type=_count(1, 10**6), default=100,
                   help="how deep it should be (100): one that is undone later is worse than none")
    common(p)
    p = signer(client("send", cmd_send, "pay coin, or a token with --token"))
    p.add_argument("pay", nargs="+", metavar="ADDRESS AMOUNT",
                   help="one or more recipient/amount pairs, paid with one signature. To send everything to one: ADDRESS all")
    p.add_argument("--token", type=_id, help="pay in this token instead of coin")
    common(p, signing=True)
    p = signer(client("issue", cmd_issue, "create a token with a fixed supply, all of it yours"))
    p.add_argument("name", help="up to 16 characters; not unique")
    p.add_argument("supply", type=_amount)
    common(p, signing=True)
    p = client("token", cmd_token, "show a token's name, supply and issuer")
    p.add_argument("token", type=_id)
    common(p)
    p = client("token-balance", cmd_token_balance, "ask a node for a token balance")
    p.add_argument("token", type=_id)
    p.add_argument("address", type=_addr)
    common(p)
    p = client("pool", cmd_pool, "show what a token's exchange pool holds, by proof")
    p.add_argument("token", type=_id)
    p.add_argument("--address", type=_addr, help="show the shares of this address too")
    common(p)

    def drafter(p):
        p.add_argument("policy", help="the policy printed by multisig-new")
        p.add_argument("file", help="where to write the draft")
        return p

    def trading(p, shared):
        slip = DRAFT_SLIP if shared else SLIP       # signing takes hours, and the price does not wait
        p.add_argument("--slip", type=_percent, default=slip, metavar="PERCENT",
                       help=f"how much worse than now it may turn out (default {slip})")
        p.add_argument("--yes", action="store_true", help="also at a price that is poor, or has just moved")
        common(p, signing=True)
        if shared:
            p.set_defaults(expires_in=DRAFT_EXPIRES_IN)

    for shared, who, before, does in ((False, signer, "", ""), (True, drafter, "multisig-", "write a draft to ")):
        p = who(client(before + "trade", cmd_multisig_trade if shared else cmd_trade,
                       does + "sell coin for a token, or a token for coin, to the token's pool"))
        p.add_argument("token", type=_id)
        side = p.add_mutually_exclusive_group(required=True)
        side.add_argument("--sell-coin", type=_amount, metavar="AMOUNT")
        side.add_argument("--sell-token", type=_amount, metavar="AMOUNT")
        p.add_argument("--least", type=_amount, help="trade only for at least this much (instead of --slip)")
        trading(p, shared)
        p = who(client(before + "pool-deposit", cmd_multisig_pool_deposit if shared else cmd_pool_deposit,
                       does + "put coin and a token in its pool, for a share of the fees"))
        p.add_argument("token", type=_id)
        p.add_argument("coin", type=_amount)
        p.add_argument("tokens", type=_amount)
        p.add_argument("--least", type=_amount, help="the fewest shares to take (instead of --slip)")
        p.add_argument("--open", action="store_true", help="open the pool, at the price these two amounts make")
        trading(p, shared)
        p = who(client(before + "pool-withdraw", cmd_multisig_pool_withdraw if shared else cmd_pool_withdraw,
                       does + "take coin and tokens out of a pool"))
        p.add_argument("token", type=_id)
        p.add_argument("--shares", type=_amount, help="how many (default: all)")
        trading(p, shared)
    client("node-secret", cmd_node_secret, "make the file by which your own node proves to your wallet that it "
           "is the one").add_argument("file")
    client("new-secret", cmd_new_secret, "make a secret and its hash, for an escrow")
    p = signer(client("lock", cmd_lock, "put coin or a token in escrow behind a hash and a deadline"))
    p.add_argument("recipient", type=_addr)
    p.add_argument("amount", type=_amount)
    p.add_argument("--hash", type=_id, required=True, help="SHA-256 of the 32-byte secret")
    p.add_argument("--blocks", type=_count(pool.MIN_LIFE + 2, 10**7), required=True, help=f"deadline, in blocks from now ({pool.MIN_LIFE + 2} or more)")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    common(p, signing=True)
    p = signer(client("claim", cmd_claim, "pay an escrow to its recipient by revealing the secret"))
    p.add_argument("escrow", type=_id)
    p.add_argument("secret", nargs="?", help="the secret, in hex; asked for if left out, which "
                                             "keeps it out of the shell's history")
    p.add_argument("--margin", type=_blocks, default=CLAIM_MARGIN,
                   help="refuse to reveal the secret with fewer blocks than this left")
    p.add_argument("--force", action="store_true", help="send even inside the margin, and where others follow later rules: for a secret "
                        "that is public already")
    common(p, signing=True)
    p.set_defaults(wait=None)
    p = signer(client("swap-respond", cmd_swap_respond,
                      "second half of a swap across two networks: checks the other party's "
                      "escrow by proof and sets a safe deadline for yours"))
    p.add_argument("amount", type=_amount, help="what you lock on this network")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    p.add_argument("--recipient", type=_addr,
                   help="who may claim yours (default: whoever made their escrow)")
    their_side(p)
    p.add_argument("--yes", action="store_true", help="lock without asking (for scripts)")
    common(p, signing=True)
    p = client("find-secret", cmd_find_secret,
               "show the secret that a claim of an escrow revealed (for the second half of a swap)")
    p.add_argument("escrow", type=_id)
    p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS", help="keep watching this long")
    p.add_argument("--back", type=_blocks, default=2000, metavar="BLOCKS", help="how far back to look")
    common(p)
    p = signer(client("pending", cmd_pending, "show what this key has sent that may still be mined"))
    common(p)
    for name, run, text in (("bump", cmd_bump, "pay more for a payment that is still waiting"),
                            ("cancel", cmd_cancel, "replace a waiting payment by one that pays nobody")):
        p = signer(client(name, run, text))
        p.add_argument("number", type=_fee, help="the payment's number, from 'pending'")
        if name == "bump":
            p.add_argument("--yes", action="store_true", help="also a trade whose price is out of date")
        common(p, signing=True)
    p = signer(client("refund", cmd_refund, "return an expired escrow to its sender"))
    p.add_argument("escrow", type=_id)
    common(p, signing=True)
    for shared, who, before, does in ((False, signer, "", ""), (True, drafter, "multisig-", "write a draft to ")):
        def one(name, run, text):
            p = who(client(before + name, run, does + text))
            if name != "vault-new":
                p.add_argument("vault", type=_id)
            return p
        p = one("vault-new", cmd_vault_new, "put coin or a token in a vault: one key asks and must wait, another can take it all back")
        p.add_argument("amount", type=_amount)
        p.add_argument("--rescue", type=_addr, required=True, metavar="ADDRESS",
                       help="address of the rescue key, which can take all of it at any moment. Yours, and kept offline")
        p.add_argument("--delay", type=_count(1, MAX_DELAY), metavar="BLOCKS",
                       help="how long whoever asks must wait (default: a day)")
        p.add_argument("--token", type=_id, help="keep this token instead of coin")
        ways = [p]
        p = one("vault-ask", cmd_vault_ask, "ask for some of what is in a vault")
        p.add_argument("amount", type=_amount)
        p.add_argument("to", type=_addr)
        p.add_argument("--replace", action="store_true", help="take the place of what is asked already, and wait anew")
        ways += [p, one("vault-unask", cmd_vault_unask, "take back what was asked of a vault"),
                 one("vault-pay", cmd_vault_pay, "have what was asked paid, once the waiting time is over"),
                 one("vault-rescue", cmd_vault_rescue, "take ALL that is in a vault, at once, with its rescue key")]
        ways[-1].add_argument("--force", action="store_true", help="also on a chain that nobody you know vouches for")
        for p in ways:
            common(p, signing=True)
            if shared:
                p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
        ways[-1].set_defaults(wait=None)
    p = client("vault", cmd_vault, "show a vault, by proof")
    p.add_argument("vault", type=_id)
    common(p)
    p = client("vault-watch", cmd_vault_watch, "stand guard over vaults: say so when somebody asks, or when it cannot see")
    p.add_argument("vaults", type=_id, nargs="+", metavar="VAULT")
    p.add_argument("--expect", type=_addr, action="append", metavar="ADDRESS", help="say nothing of requests for this address: yours, with ANOTHER key than the one that asks")
    p.add_argument("--time", type=_seconds, default=0, metavar="SECONDS", help="how long (default: for ever)")
    common(p)
    p = signer(client("pubkey", cmd_pubkey, "print a key's public half, for a shared account"))
    p = client("multisig-new", cmd_multisig_new,
               "make a shared account that needs several of its owners' signatures")
    p.add_argument("needed", type=_amount, help="how many signatures a payment needs")
    p.add_argument("pubkeys", nargs="+", help="each owner's public key, from the pubkey command")
    p = client("multisig-draft", cmd_multisig_draft, "write an unsigned payment from a shared account")
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("pay", nargs="+", metavar="ADDRESS AMOUNT")
    p.add_argument("--token", type=_id, help="pay in this token instead of coin")
    common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = client("multisig-lock", cmd_multisig_lock, "write an unsigned escrow from a shared account")
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("recipient", type=_addr)
    p.add_argument("amount", type=_amount)
    p.add_argument("--hash", type=_id, required=True, help="SHA-256 of the 32-byte secret")
    p.add_argument("--blocks", type=_count(pool.MIN_LIFE + 2, 10**7), required=True,
                   help=f"deadline, in blocks from now ({pool.MIN_LIFE + 2} or more)")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = client("multisig-swap", cmd_multisig_swap,
               "second half of a swap across two networks, from a shared account: write the draft")
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("amount", type=_amount, help="what the shared account locks on this network")
    p.add_argument("--claim-key", required=True, metavar="KEYFILE",
                   help="the everyday key that will claim theirs; it pays that fee")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    p.add_argument("--recipient", type=_addr, help="who may claim yours (default: whoever made their escrow)")
    their_side(p)
    common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = signer(client("multisig-sign", cmd_multisig_sign,
                      "show a draft and add this key's signature to it"))
    p.add_argument("file")
    p.add_argument("--yes", action="store_true", help="sign without asking (for scripts)")
    p.add_argument("--again", action="store_true", help="a second identical payment is intended")
    p.add_argument("--allow-high-fee", action="store_true")
    p.add_argument("--never-expires", action="store_true", help="sign a draft that never expires")
    p.add_argument("--chain-height", type=_count(0, 10**9), default=0, metavar="N",
                   help="on a machine that is never online: how many blocks there are now, as you read "
                        "it on another screen. Drafts whose time ended before that are over")
    p = client("multisig-send", cmd_multisig_send, "send a draft once it has enough signatures")
    p.add_argument("file")
    their_nodes(p)
    p.add_argument("--claim-key", metavar="KEYFILE", help="for a swap drafted by somebody else: the key "
                                                          "that will claim theirs")
    p.add_argument("--their-amount", type=_amount, metavar="N", help="and how much their escrow must hold")
    p.add_argument("--their-token", type=_id, metavar="ID", help="and of which token, if not of coin")
    p.add_argument("--confirmations", type=_count(1, 10**6), help="how deep their escrow must be, at least")
    p.add_argument("--yes", action="store_true", help="send without asking (for scripts)")
    p.add_argument("--again", action="store_true", help="a second identical payment is intended")
    p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS")
    p.add_argument("--wait-confirmations", type=_blocks, default=2, metavar="N")
    p.add_argument("--final", action="store_true", help="with --wait: until it is final (see --notary)")
    common(p)
    p = client("multisig-pending", cmd_multisig_pending,
               "show what this wallet drafted, signed or sent from a shared account")
    p.add_argument("policy", help="the policy printed by multisig-new")
    common(p)
    p = client("escrow", cmd_escrow, "show an escrow, checked by proof")
    p.add_argument("escrow", type=_id)
    p.add_argument("--confirmations", type=_count(0, 10**6), default=1)
    common(p)

    _typed.clear()
    args = parser.parse_args()
    args.network_said = args.network
    # (None: it was closed at the start)
    sys.stdout, sys.stderr = (stream if stream is None or isinstance(stream, Output) else Output(stream) for stream in (sys.stdout, sys.stderr))
    _settle(args)
    if args.run is not cmd_node:
        # A closed terminal is like Ctrl-C: what is on record must be put right first.
        with contextlib.suppress(ValueError, AttributeError):       # (only the main thread may; not on Windows)
            if signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
                signal.signal(signal.SIGHUP, signal.default_int_handler)
    try:
        if args.anchor is not None or args.notary or args.notaries_needed is not None:             # (whatever the command: it is said once, and must not be lost)
            try:
                _params(args)
            except (Stop, OSError, ValueError) as stop:
                if args.run is cmd_vault_watch:
                    _no_guard(stop)
                raise
        if getattr(args, "final", False):           # (before anything is sent)
            if not _params(args).notaries:
                raise Stop("error: only notaries make a payment final, and you have named none for this network (see --notary). "
                           "Nothing was sent")
            if not args.wait:
                raise Stop("error: --final goes with --wait SECONDS. Nothing was sent")
            args.wait_confirmations = wallet.UNTIL_FINAL
        if args.run is not cmd_vault_watch:         # (it does so itself: whatever keeps a guard from its post is an alarm)
            _look_at_typed(args)
        args.run(args)
        for stream in filter(None, (sys.stdout, sys.stderr)):
            stream.flush()
        if any(stream and stream.lost for stream in (sys.stdout, sys.stderr)) and args.run not in (cmd_node, cmd_notary):
            if sys.stderr:
                print("NOTE: this was done, but not all that it said could be written", file=sys.stderr, flush=True)
            sys.exit(120)               # (what Python itself ends with then)
    except Stop as stop:
        sys.exit(str(stop))
    except KeyboardInterrupt:
        sys.exit("\ninterrupted. Anything already sent is on record and may still be mined: "
                 "'pending' shows it.")
    except FileNotFoundError as error:
        lost = error.filename and error.filename == getattr(args, "keyfile", None)
        sys.exit(f"error: there is no file {error.filename}"
                 + (". If the key is on paper, 'restore' writes it again" if lost else ""))
    except FileExistsError as error:
        sys.exit(f"error: {error.filename} is there already, and is left as it is. Give another name")
    except (sig.SignatureError, Invalid, OSError, ValueError, KeyError, RuntimeError,
            TypeError, AttributeError, OverflowError, subprocess.SubprocessError) as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
