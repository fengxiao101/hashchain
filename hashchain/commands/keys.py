"""Key files: made, copied onto paper, and written again from it."""

import contextlib
import os
import sys

from .. import paper, sig
from ..chain import address
from ..wallet import Stop
from .common import _ask, _passphrase, format_address

SUITE_NAMES = {"128s": 1, "192s": 2, "256s": 3, "lean": 4}


def cmd_wallet_new(args):
    passphrase = None
    if not args.no_passphrase and args.suite != "lean":
        passphrase = _new_passphrase()
    sig.generate_key(args.keyfile, SUITE_NAMES[args.suite], passphrase)
    suite_id, pubkey = sig.public_key(args.keyfile, passphrase)
    if passphrase is None:
        print(
            "WARNING: this key file is NOT protected by a passphrase; anyone who can read it can "
            "spend its coins"
        )
    else:
        print("the key file is encrypted; a forgotten passphrase cannot be recovered")
    print(
        "key file:",
        args.keyfile,
        "(keep it secret; losing it loses the coins: copy it onto paper with 'backup')",
    )
    print("address: ", format_address(address(suite_id, pubkey)))


def cmd_backup(args):
    """The key as lines to copy by hand onto paper."""
    if not sys.stdout.isatty() and not args.piped:
        raise Stop(
            "error: this prints the key itself, and it is not going to a screen but to a file or "
            "another program. If that is meant (a printer, say), pass --piped. Nothing was "
            "printed."
        )
    suite_id, raw = sig.raw_key(args.keyfile, _passphrase(args))
    sig.try_key(args.keyfile, _passphrase(args))  # a damaged file would give a sheet of no use
    print("WHOEVER READS THIS HAS THE COINS. Write it on paper; do not photograph it or save it.\n")
    print(
        "hashchain key for "
        f"{format_address(address(*sig.public_key(args.keyfile, _passphrase(args))))}"
    )
    for number, line in enumerate(paper.lines_of(suite_id, raw), 1):
        print(f"{number:3}  {line}")
    print(
        "\n"
        "The passphrase of the key file is not on it, and is not needed with it. Then try it: "
        "'restore' it under another name, and compare the address. (What a shared account needs "
        "besides is its policy.)"
    )
    if suite_id == sig.LEAN_SUITE:
        print(
            "Not on it: how many signatures this experimental key has made. Move the coin on to a "
            "new key soon after restoring it."
        )


def cmd_restore(args):
    """A key file from such a sheet."""
    try:
        _restore(args)
    except KeyboardInterrupt:
        raise Stop(
            "\ninterrupted. "
            + (
                "The key file was written."
                if os.path.lexists(args.keyfile)
                else "No key was written."
            )
        ) from None


class Instead(Exception):
    """A word in place of a line of the sheet."""


def _typed_sheet(ended: str, words=()):
    """A sheet, typed line by line. `ended`: what to say if nobody types any more; `words`: what may
    be said in place of a line."""

    def ask(number, take):
        while True:
            try:
                text = input(f"line {number}: ")
            except EOFError:
                raise Stop(f"\nerror: the sheet has more lines than that. {ended}") from None
            if text.strip().lower() in words:
                raise Instead(text.strip().lower())
            try:
                return take(text)
            except paper.BadLine as error:
                print(
                    f"  line {number} is not right: {error}. Type that line again (Ctrl-C to stop)"
                )

    print("Type the sheet line by line, without the numbers. Capitals and spaces do not matter.")
    sheet, number = ask(1, paper.Sheet), 1
    while sheet.size():
        number += 1
        ask(number, sheet.add)
    return sheet


def _restore(args, aside=contextlib.nullcontext):
    """Write the key from its sheet; returns the passphrase that it was given. `aside`: where the
    lines are typed."""
    if os.path.lexists(args.keyfile):
        raise Stop(f"error: there is something at {args.keyfile} already. Nothing was changed.")
    folder = os.path.dirname(os.path.abspath(args.keyfile))
    if not os.access(folder, os.W_OK | os.X_OK):
        raise Stop(f"error: no file can be written in {folder}. Nothing was changed.")
    with aside():
        sheet = _typed_sheet("No key was written.")
    try:
        raw = sheet.finish()
    except paper.BadLine as error:
        raise Stop(f"error: {error}. No key was written.") from None
    passphrase = None
    while not args.no_passphrase and sheet.kind != sig.LEAN_SUITE:
        passphrase = _ask("choose a passphrase for the key file (8 characters or more): ")
        try:  # (nobody should have to type the sheet again for this)
            sig.check_passphrase(passphrase)
            if _ask("type it again: ") == passphrase:
                break
            print("the two did not match")
        except sig.SignatureError as error:
            print(f"{error}")
    try:
        sig.write_key(args.keyfile, sheet.kind, raw, passphrase)
    except (sig.SignatureError, OSError) as error:
        raise Stop(
            f"error: {error}. No key was written. Every check on the sheet itself was right, so "
            "KEEP IT: this machine could not write or try the key"
        ) from None
    print(f"key file: {args.keyfile}" + ("" if passphrase else "  (NOT protected by a passphrase)"))
    print(f"address:  {format_address(address(*sig.public_key(args.keyfile, passphrase)))}")
    print(
        "Compare that with the address on the sheet."
        + (
            " The lines are still on this screen: clear it."
            if aside is contextlib.nullcontext
            else ""
        )
    )
    print(
        "What this key has sent from elsewhere is not known here. If that was in the last days, "
        "wait until it is mined or has expired before you send the same again."
    )
    return passphrase


def _new_passphrase() -> str:
    passphrase = _ask("choose a passphrase for the key file (8 characters or more): ")
    if _ask("type it again: ") != passphrase:
        sys.exit("error: the two did not match; no key was made")
    return passphrase


def cmd_address(args):
    print(format_address(address(*sig.public_key(args.keyfile, _passphrase(args)))))


def cmd_pubkey(args):
    suite_id, pubkey = sig.public_key(args.keyfile, _passphrase(args))
    print(f"{suite_id}:{pubkey.hex()}")
    print("give this to the others to build a shared account; it is not secret")
