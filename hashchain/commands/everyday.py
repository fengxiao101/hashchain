"""The short path, for the one key that the wallet keeps itself: `start`, `receive`, `pay`, `money`.

It leaves out no check that the long commands make, and has none of its own in their place: `pay` is
`send` with the key filled in and one question more. What it adds: the paper is typed back before
anything is paid to the key, and what is sent was shown before."""

import contextlib
import os
import shlex
import signal

from .. import networks, paper, people, sig, wallet
from ..chain import Invalid, address
from ..wallet import Known, Stop, parse_address, show_address
from .common import (
    _ask,
    _at_a_screen,
    _await,
    _confirm,
    _go_by,
    _named,
    _nodes,
    _on_this,
    _own,
    _pairs,
    _params,
    _passphrase,
    _sender,
    _submit,
    _view,
)
from .keys import Instead, _restore, _typed_sheet
from .look import cmd_history
from .payments import _all_of_it, _show_pending

NOT_ON_PAPER = (
    "WARNING: this key is NOT on paper. If this machine is lost or breaks, so is all that was "
    "paid to it. 'start' goes on where it stopped"
)
OUT_OF_IT = signal.SIGINT, signal.SIGTSTP, signal.SIGQUIT, signal.SIGTERM
DEEP = 6  # blocks, after which coin is counted as there (as 'verify-balance' does)


def _grouped(addr: bytes) -> str:
    text = show_address(addr)
    return " ".join(text[i : i + 8] for i in range(0, len(text), 8))


def _at_a_screen_only(why: str) -> None:
    if not _at_a_screen():
        raise Stop(f"error: this asks, and there is nobody to answer. {why}")


def _can_be_cleared() -> None:
    terminal = os.environ.get("TERM", "dumb")
    if (
        terminal == "dumb"
        or os.environ.get("STY")
        or terminal.startswith("screen")
        and not os.environ.get("TMUX")
    ):
        # (GNU screen has no second screen unless it is told to: the whole key could be scrolled
        # back to.)
        raise Stop(
            "error: this terminal cannot take a key from the screen again"
            + ("" if terminal == "dumb" else ", because it runs in 'screen'")
            + ". Say 'start' in a window of its own. No key was made or shown"
        )


@contextlib.contextmanager
def _aside():
    """A second screen, which leaves nothing behind in the window: neither to be seen nor to be
    scrolled back to. Whoever wants out of it, by Ctrl-C, Ctrl-Z, Ctrl-\\ or from another window,
    gets out with the key gone from the screen."""
    before = {}
    with contextlib.suppress(ValueError):  # (only the main thread may)
        before = {number: signal.signal(number, signal.default_int_handler) for number in OUT_OF_IT}
    print("\x1b[?1049h\x1b[2J\x1b[H", end="", flush=True)
    try:
        yield
    finally:
        for number in before:  # (a second one must not cut this short)
            signal.signal(number, signal.SIG_IGN)
        print("\x1b[2J\x1b[H\x1b[?1049l", end="", flush=True)
        for number, old in before.items():
            signal.signal(number, old)


# ---- start -------------------------------------------------------------------


def cmd_start(args) -> None:
    """Make the wallet's own key, have its paper typed back, and say what comes next. It can be
    stopped anywhere and said again."""
    _at_a_screen_only("For a script there are 'wallet-new' and 'backup'. Nothing was made")
    # (without it nothing here works; that is said now, and not after a sheet was typed)
    sig.openssl()
    wallet.home()  # (it may be the first command there ever was here)
    args.keyfile, there = wallet.mine_path(), os.path.lexists(wallet.mine_path())
    if args.trust_node:
        _own(args)
    try:
        if args.from_paper:
            _again(args, there)
        else:
            _begin(args, there)
    except (KeyboardInterrupt, EOFError):
        raise Stop(
            "\ninterrupted. "
            + (
                "The key is made, and stays. Say 'start' again to go on"
                if os.path.lexists(args.keyfile)
                else "No key was made"
            )
        ) from None
    addr, on_paper = _the_key(args)
    print(f"\nYour address, for whoever wants to pay you:\n  {show_address(addr)}\n")
    if not on_paper:
        print(NOT_ON_PAPER + "\n")
    if not wallet.own_nodes(_params(args)):
        print(
            f"What is still missing: a node that you trust, for the network {_named(args)}. Start "
            "one ('node --data FOLDER --peer URL'), and say once\n"
            f"  {_on_this(args)}start --trust-node http://127.0.0.1:8001\n"
            "Until then this wallet pays nobody, because anybody can make up a chain and show it."
        )
    params = _params(args)
    if params.name != networks.DEFAULT and params.name not in networks.load()[1]:
        print(
            f"And no command knows yet that you mean the network {_named(args)}. Say those words "
            "once more with 'network-use' behind them, and leave them out from then on."
        )
    print(
        "From now on: 'receive' shows the address, 'pay WHOM AMOUNT' pays, 'money' shows what "
        "there is."
    )


def _begin(args, there: bool) -> None:
    kept = wallet.kept_of_mine()
    if not there:
        if kept:
            raise Stop(
                f"STOPPED: this wallet had a key, {show_address(kept[0])}, and its file "
                f"{args.keyfile} is gone. With its paper: 'start --from-paper'. If you want "
                f"another key all the same, delete {wallet.mine_path('.json')} first. Nothing was "
                "made"
            )
        if os.path.lexists(record := wallet.record_base(args.keyfile) + ".sent"):
            raise Stop(
                f"STOPPED: a key was in use here before: {record} is its record of payments. With "
                "its paper: 'start --from-paper'. If you want another key all the same, move that "
                "file away first, and what was paid to the old one stays out of reach. Nothing "
                "was made"
            )
        _can_be_cleared()
        print(
            "This makes a key. Whoever has it has the coins, so it is locked with a passphrase "
            "that only you know."
        )
        while True:
            args.passphrase = _ask("choose a passphrase (8 characters or more): ")
            try:
                sig.check_passphrase(args.passphrase)
            except sig.SignatureError as error:
                print(error)
                continue
            if _ask("type it again: ") == args.passphrase:
                break
            print("the two did not match")
        sig.generate_key(args.keyfile, passphrase=args.passphrase)
    try:
        suite, pubkey = sig.public_key(args.keyfile, _passphrase(args))
    except sig.WillNotOpen as error:
        raise _will_not_open(args, error) from None
    addr = address(suite, pubkey)
    if kept is None:
        wallet.keep_mine(addr, suite, False)
        kept = addr, suite, False
    _same(args, addr, kept[0])
    if kept[2]:
        print("Your key is there, it opens, and you have it on paper.")
        return
    _can_be_cleared()
    if _typed_back(args):
        wallet.keep_mine(addr, suite, True)
        print(
            "That is right. Put the paper where neither fire nor other people get at it. It needs "
            "no passphrase: whoever reads it has the coins."
        )


def _will_not_open(args, error) -> Stop:
    """Why it does not cannot be known from here, nor whether anything was paid to it: so nothing of
    the kind is claimed."""
    return Stop(
        f"error: {error}. Nothing was sent or changed. If it is not the passphrase, the file is "
        f"damaged. Then move {args.keyfile} away (do not delete it), and 'start --from-paper' "
        "brings the key back from its paper. Without a paper nothing does: only if this key was "
        "never finished, so that nobody can have paid to it, say 'start' after that, which makes "
        "another one"
    )


def _again(args, there: bool) -> None:
    """The key from its paper, on a new machine or after the file was lost."""
    if there:
        raise Stop(
            "error: this wallet has a key already, and it is left as it is. If its passphrase is "
            f"forgotten or it is damaged, and you have its paper, move {args.keyfile} away first "
            "(do not delete it). Nothing was changed"
        )
    _can_be_cleared()
    kept, args.no_passphrase = wallet.kept_of_mine(), False
    args.passphrase = _restore(args, _aside)
    suite, pubkey = sig.public_key(args.keyfile, args.passphrase)
    addr = address(suite, pubkey)
    if kept and kept[0] != addr:
        print(
            f"NOTE: this wallet had another key before, {show_address(kept[0])}. What was paid to "
            "that one needs that one's paper."
        )
    wallet.keep_mine(addr, suite, True)  # (it was typed from the paper just now)


def _typed_back(args) -> bool:
    """Show the sheet, take it away, and have it typed from the paper. False if that is put off."""
    kind, raw = sig.raw_key(args.keyfile, _passphrase(args))
    sig.try_key(args.keyfile, _passphrase(args))  # (a damaged file would give a sheet of no use)
    lines = paper.lines_of(kind, raw)
    print(
        "\nNow the key goes onto paper. If this machine breaks, that paper is all there is. It "
        "takes a few minutes: you copy "
        f"{len(lines)} short lines by hand, and then type them from the paper, to see that they "
        "are right.\nWhoever sees them has the coins. "
        "So first see that nobody is looking, and no camera is on."
    )
    word = ""
    while True:
        word = word or input("'show' shows the key, 'later' puts it off: ").strip().lower()
        if word == "later":
            return False
        if word != "show":
            word = ""
            continue
        word = ""
        with _aside():
            print(
                "WHOEVER READS THIS HAS THE COINS. Write it on paper; do not photograph it or "
                "save it.\n"
            )
            print(
                "hashchain key for "
                f"{show_address(address(*sig.public_key(args.keyfile, _passphrase(args))))}"
            )
            for number, line in enumerate(lines, 1):
                print(f"{number:3}  {line}")
            input(
                "\nWhen it is written, with its numbers: Enter. The key then goes from the screen. "
            )
        try:
            with _aside():
                print("Take the paper. ('show' brings the key back, 'later' puts this off.)")
                sheet = _typed_sheet(
                    "The key is made, and stays. Say 'start' again to go on", ("show", "later")
                )
                right = sheet.finish() == raw and sheet.kind == kind
        except paper.BadLine:
            right = False
        except Instead as said:
            word = str(said)
            continue
        if right:
            return True
        print(
            "The lines are good ones, and not all are of THIS key: is there another sheet on the "
            "table? Look at both once more."
        )


# ---- receive, pay, money -----------------------------------------------------


def _the_key(args) -> tuple:
    """(its address, whether its paper was typed back). From here on the commands that take a key
    file go by it."""
    kept, args.keyfile = wallet.kept_of_mine(), wallet.mine_path()
    there = os.path.lexists(args.keyfile)
    if there and kept:
        return kept[0], kept[2]
    raise Stop(
        "the key was made and 'start' did not come to its end: say 'start' again"
        if there
        else (
            f"STOPPED: the file of your key, {args.keyfile}, is gone. If you have its paper: "
            "'start --from-paper'"
            if kept
            else "this wallet has no key of its own yet: 'start' makes one. (Commands that name a "
            "key file, 'send' and 'history' say, go on as they are.)"
        )
    )


def _same(args, addr: bytes, shown: bytes) -> None:
    """What `receive` shows comes from a file beside the key, that needs no passphrase. Is it the
    key's?"""
    if addr != shown:
        raise Stop(
            "STOPPED: the address that 'receive' and 'money' show is NOT that of your key. "
            f"Somebody, or a fault, has changed {wallet.mine_path('.json')}. Nothing was sent.\n"
            f"  shown:      {show_address(shown)}\n"
            f"  your key's: {show_address(addr)}\n"
            "Whoever was given the first one pays somebody else: tell them. Then delete that "
            "file, and say 'start'"
        )


def cmd_receive(args) -> None:
    addr, on_paper = _the_key(args)
    _params(args)  # (is that network the one that was meant? They are told of it)
    print(
        f"Whoever pays you needs this address:\n\n  {show_address(addr)}\n\nTo compare it with "
        f"them, all of it:\n\n  {_grouped(addr)}\n"
    )
    print(f"And they need the network: {_named(args)}")
    if not on_paper:
        print(NOT_ON_PAPER)


def _whom(text: str) -> str:
    """`bob` will do for `@bob`: a name is always shorter than an address."""
    bare = text.removeprefix("@")
    if len(bare) <= 32 and people.NAME.fullmatch(bare.lower()):
        return "@" + bare
    return text


def cmd_pay(args) -> None:
    """`send`, with this wallet's own key, once it was said what it comes to."""
    _at_a_screen_only("A script uses 'send', and says there what is to be done. Nothing was sent")
    shown, on_paper = _the_key(args)
    args.pay, args.token = [_whom(args.whom), args.amount], None
    try:  # (a slip in the address costs no passphrase)
        to = (
            people.of(args.pay[0][1:])
            if args.pay[0].startswith("@")
            else parse_address(args.pay[0])
        )
    except ValueError as error:
        raise Stop(f"error: {error}. Nothing was sent") from None
    # (from here on nothing can come between: a name can be changed in another window)
    args.pay[0] = show_address(to)
    try:
        sender = _sender(args)
    except sig.WillNotOpen as error:
        raise _will_not_open(args, error) from None
    _same(args, sender.address, shown)
    waiting, client = sender.waiting()
    # (before a number of that chain is shown)
    wallet.need_vouched(client, "a payment", f"Nothing was sent. {wallet.FIRST_LOOK}")
    if args.pay[1] == "all":
        args.pay[1] = _all_of_it(args)
    pairs = _pairs(args)  # (and here it is looked at: is it another than the user thinks?)
    params, nodes, amount = _params(args), _nodes(args), pairs[0][1]
    waiting = [e for e in waiting if e.state == "waiting"]
    if args.fee is None:
        args.fee = sender.fee_for(pairs, (), None, args.allow_high_fee)
    opening = wallet.opening_cost(nodes, client, params, sender.address, pairs, (), None, waiting)
    has = nodes.account(client, sender.address)[0]
    left = (
        has
        - wallet.held_back(nodes, client, params, sender.address, waiting, 0)
        - opening
        - args.fee
        - (amount if to != sender.address else 0)
    )
    print(f"\n  pay    {amount} coin\n  to     {people.who(to)}")
    print(
        f"  fee    {args.fee}"
        + (
            f", and {opening} to open an entry for an address that holds nothing yet"
            if opening
            else ""
        )
    )
    print(
        f"  left   {left} of the {has} coin that you have"
        + (f" ({len(waiting)} earlier payment(s) on their way are counted)" if waiting else "")
    )
    if left < 0:
        raise Stop("error: you do not have that much. Nothing was sent")
    if not on_paper:
        print(NOT_ON_PAPER)
    if not _confirm("\nA payment cannot be taken back. Send it? type yes: "):
        raise Stop("Nothing was sent.")
    _await(args, *_submit(args, pairs))
    if not people.known(to)[0]:
        print(f"(to pay them by name next time: name-add NAME {show_address(to)})")


def cmd_money(args) -> None:
    """What there is, what is on its way, what came and went."""
    addr, on_paper = _the_key(args)
    if not on_paper:
        print(NOT_ON_PAPER)
    params, nodes, client = _params(args), _nodes(args), _view(args)()
    _go_by(client, args)  # (before a number is shown, and not after it)
    account = Known(args.keyfile, addr, wallet.kept_of_mine()[1], params, nodes, _view(args))
    account._note_retiring(client)
    if os.path.lexists(account.record_base + ".sent") and not wallet.Record.sound(
        account.record_base, addr
    ):
        print(
            "NOTE: what was paid from here so far was paid by another key than that of "
            f"{show_address(addr)}. If you have changed your key, that is why, and this ends with "
            "the first payment of the new one. If you have NOT, somebody has changed that "
            "address: give it to nobody, and say 'start', which holds it against the key"
        )
    now = nodes.account(client, addr)
    print(f"\nYou have {now[0]} coin.")
    deep = (
        (client.height - client.final if client.final else None)
        if params.notaries
        else DEEP if client.height >= DEEP else None
    )
    if deep is None:
        print(
            "All of that could still be undone: "
            + (
                "your notaries have made no block final yet"
                if params.notaries
                else "the chain is too young"
            )
        )
    else:
        try:
            before = nodes.account(client, addr, deep)
        except (Stop, OSError, Invalid):  # (nodes do not keep the balances of long ago)
            print(
                f"NOT FINAL: your notaries have made nothing final for {deep} blocks. What came or "
                "went since could still be undone: hand over nothing for it yet."
                if params.notaries
                else f"What there was {deep} blocks ago could not be checked."
            )
        else:
            if before != now:  # (the count of payments too: as much can have come as went)
                print(
                    f"{deep} blocks ago it was {before[0]}. What came or went since could still be "
                    "undone: hand over nothing for it yet."
                )
    print()
    if waiting := _show_pending(account, args):
        # (numbers begin at 0 on every network)
        which = f"{shlex.quote(args.keyfile)} {min(e.tx.nonce for e in waiting)}"
        print(
            f"If it takes too long, this pays more for the first one:\n  {_on_this(args)}bump "
            f"{which}\nand this tries to take it back:\n  "
            f"{_on_this(args)}cancel {which}"
        )
    print()
    args.address = addr
    cmd_history(args)
