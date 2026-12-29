"""Tests never touch the wallet's real folder (`~/.hashchain`): what is in it
is believed, and it belongs to whoever runs them. One that forgot to name
another made it in the owner's home."""

import atexit
import os
import shutil
import tempfile

_home = tempfile.mkdtemp(prefix="hashchain-tests-home-")
atexit.register(shutil.rmtree, _home, ignore_errors=True)
os.environ["HASHCHAIN_HOME"] = _home
import builtins


def _nobody(prompt=""):
    raise AssertionError(f"a test asks at the keyboard, where nobody is: {prompt!r}")


builtins.input = _nobody            # (else it waits for ever, and nobody knows for what)
