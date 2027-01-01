"""Command line: python3 -m hashchain <command>. See docs/guide.md."""

import contextlib
import signal
import subprocess
import sys

from . import sig, wallet
from .chain import Invalid
from .commands.common import _look_at_typed, _params, _settle, _typed
from .commands.parser import build
from .commands.running import cmd_node
from .commands.safes import _no_guard, cmd_vault_watch
from .commands.signing import cmd_notary
from .wallet import Stop


class Output:
    """Where all commands write. If that is on a disk that is full, or whoever read it is gone, the
    words are lost and the command is not: a claim whose secret is out ended for a word that it
    could not say, and so did a node."""

    def __init__(self, stream):
        self._stream, self.lost = stream, False
        with contextlib.suppress(AttributeError, OSError, ValueError):
            # (a letter that this log cannot show must not take the line with it)
            stream.reconfigure(errors="backslashreplace")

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


def _look_at_options(args) -> None:
    """What holds for every command, before it begins."""
    # (whatever the command: it is said once, and must not be lost)
    if args.anchor is not None or args.notary or args.notaries_needed is not None:
        try:
            _params(args)
        except (Stop, OSError, ValueError) as stop:
            if args.run is cmd_vault_watch:
                _no_guard(stop)
            raise
    if getattr(args, "final", False):  # (before anything is sent)
        if not _params(args).notaries:
            raise Stop(
                "error: only notaries make a payment final, and you have named none for this "
                "network (see --notary). Nothing was sent"
            )
        if not args.wait:
            raise Stop("error: --final goes with --wait SECONDS. Nothing was sent")
        args.wait_confirmations = wallet.UNTIL_FINAL
    # (it does so itself: whatever keeps a guard from its post is an alarm)
    if args.run is not cmd_vault_watch:
        _look_at_typed(args)


def _all_was_written(args) -> None:
    """A command whose words were lost says so, and does not end as if all were well."""
    for stream in filter(None, (sys.stdout, sys.stderr)):
        stream.flush()
    if any(stream and stream.lost for stream in (sys.stdout, sys.stderr)) and args.run not in (
        cmd_node,
        cmd_notary,
    ):
        if sys.stderr:
            print(
                "NOTE: this was done, but not all that it said could be written",
                file=sys.stderr,
                flush=True,
            )
        sys.exit(120)  # (what Python itself ends with then)


def main():
    _typed.clear()
    args = build().parse_args()
    args.network_said = args.network
    # (None: it was closed at the start)
    sys.stdout, sys.stderr = (
        stream if stream is None or isinstance(stream, Output) else Output(stream)
        for stream in (sys.stdout, sys.stderr)
    )
    _settle(args)
    if args.run is not cmd_node:
        # A closed terminal is like Ctrl-C: what is on record must be put right first.
        # (only the main thread may; not on Windows)
        with contextlib.suppress(ValueError, AttributeError):
            if signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
                signal.signal(signal.SIGHUP, signal.default_int_handler)
    try:
        _look_at_options(args)
        args.run(args)
        _all_was_written(args)
    except Stop as stop:
        sys.exit(str(stop))
    except KeyboardInterrupt:
        sys.exit(
            "\ninterrupted. Anything already sent is on record and may still be mined: "
            "'pending' shows it."
        )
    except FileNotFoundError as error:
        lost = error.filename and error.filename == getattr(args, "keyfile", None)
        sys.exit(
            f"error: there is no file {error.filename}"
            + (". If the key is on paper, 'restore' writes it again" if lost else "")
        )
    except FileExistsError as error:
        sys.exit(
            f"error: {error.filename} is there already, and is left as it is. Give another name"
        )
    except (
        sig.SignatureError,
        Invalid,
        OSError,
        ValueError,
        KeyError,
        RuntimeError,
        TypeError,
        AttributeError,
        OverflowError,
        subprocess.SubprocessError,
    ) as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
