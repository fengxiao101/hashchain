"""An earlier release and this one, with real programs: one network of both, one
wallet used by both, the old folder opened by the new release, and back.

    python3 bench/upgrade.py [COMMIT]

COMMIT is the earlier release (515ba85, the published stage 28, if none is
named); its code is taken from git into a folder of its own. Takes about three
minutes, and ports 9891 and 9892. Ends with 1 if anything went wrong."""

import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

NEW = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
F = tempfile.mkdtemp(prefix="upgrade-")
OLD = os.path.join(F, "earlier")
NET = ["--network", "up-5f0c1d9a77e2b346", "--memory", "0", "--bits", "12", "--spacing", "2"]
O, N = "http://127.0.0.1:9891", "http://127.0.0.1:9892"
sys.path.insert(0, NEW)
from hashchain.net import http_json  # noqa: E402

running, wrong = {}, []


def env(who):
    return dict(os.environ, HASHCHAIN_HOME=f"{F}/{who}-home")


def run(code, *words):
    """One wallet command of that release. Both share one home folder, as after an upgrade."""
    done = subprocess.run(
        [sys.executable, "-m", "hashchain", *NET, *map(str, words)],
        cwd=code,
        capture_output=True,
        text=True,
        env=env("user"),
        timeout=100,
        stdin=subprocess.DEVNULL,
    )
    return done.returncode, (done.stdout + done.stderr).strip()


def start(code, name, port, *words):
    with open(f"{F}/{name}.log", "ab") as log:
        running[name] = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "hashchain",
                *NET,
                "node",
                "--data",
                f"{F}/{name}",
                "--port",
                str(port),
                "--allow-private-peers",
                *words,
            ],
            cwd=code,
            stdout=log,
            stderr=subprocess.STDOUT,
            env=env(name),
            stdin=subprocess.DEVNULL,
        )


def stop(name):
    program = running.pop(name)
    program.terminate()
    program.wait(30)


def state(url):
    try:
        return http_json("GET", url + "/status", limit=3)[1]
    except (OSError, ValueError) as error:
        return {"height": -1, "tip": repr(error)[:80]}


def told(what, good, more=""):
    print(("ok    " if good else "WRONG ") + what + ("" if good else f"\n      {more}"), flush=True)
    if not good:
        wrong.append(what)


def same(what, least):
    """Both nodes come to one chain, higher than that."""
    end = time.time() + 60
    while True:
        both = [state(O), state(N)]
        if both[0]["tip"] == both[1]["tip"] and both[0]["height"] > least:
            told(f"{what} (block {both[0]['height']})", True)
            return both[0]["height"]
        if time.time() > end:
            told(what, False, [(s["height"], s["tip"]) for s in both])
            return least
        time.sleep(0.5)


def say(what, done, want=0):
    told(what, done[0] == want, f"exit {done[0]}: {done[1][-900:]}")
    return done[1]


def main():
    earlier = subprocess.run(
        ["git", "-C", NEW, "archive", *(sys.argv[1:] or ["515ba85"])],
        capture_output=True,
        check=True,
    ).stdout
    with tarfile.open(fileobj=io.BytesIO(earlier)) as tar:
        tar.extractall(OLD, filter="data")
    address = {}
    for name in "ab":
        say(
            f"the earlier release makes key {name}",
            run(OLD, "wallet-new", f"{F}/{name}.pem", "--no-passphrase"),
        )
        address[name] = re.search(
            r"[0-9a-f]{72}", run(OLD, "address", f"{F}/{name}.pem")[1]
        ).group()
    a, b = f"{F}/a.pem", f"{F}/b.pem"
    try:
        start(OLD, "o", 9891, "--mine", address["a"])
        start(NEW, "n", 9892, "--peer", O)
        same("a node of this release follows an earlier one", 5)
        say(
            "the earlier wallet pays",
            run(OLD, "send", a, address["b"], 500_000, "--trust-node", O, "--wait", 60),
        )
        say(
            "this one reads its files, and pays",
            run(NEW, "send", a, address["b"], 600_000, "--wait", 60),
        )
        say(
            "the earlier one goes on with what this one wrote",
            run(OLD, "send", a, address["b"], 700_000, "--wait", 60),
        )
        say(
            "this one pays through its own node",
            run(NEW, "send", b, address["a"], 1000, "--node", N, "--wait", 60),
        )
        say(
            "it notices what the earlier one paid already",
            run(NEW, "send", a, address["b"], 700_000, "--wait", 60),
            want=1,
        )
        say("'check' finds nothing bad", run(NEW, "check", a))
        out = say(
            "the earlier wallet makes a vault",
            run(
                OLD, "vault-new", a, 3_000_000, "--rescue", address["b"], "--delay", 3, "--wait", 60
            ),
        )
        vault = (re.findall(r"\b[0-9a-f]{64}\b", out) or ["00" * 32])[-1]
        say("this one shows it", run(NEW, "vault", vault))
        say("and rescues what is in it", run(NEW, "vault-rescue", b, vault, "--wait", 60))
        stop("o")
        height = state(N)["height"]
        start(NEW, "o", 9891, "--mine", address["a"])
        height = same("the earlier release's folder, opened by this one", height)
        stop("n")
        stop("o")
        shutil.copytree(f"{F}/o", f"{F}/back")
        start(OLD, "back", 9891)
        start(NEW, "o", 9892, "--peer", O, "--mine", address["b"])
        same("back again: the earlier release opens the folder, and follows this one", height)
        for name, code, url in (("the earlier release", OLD, O), ("this one", NEW, N)):
            say(f"the whole history, by {name}", run(code, "history", address["a"], "--node", url))
    finally:
        for name in list(running):
            stop(name)
    print(f"{len(wrong)} went wrong" if wrong else "all is well", "| files in", F)
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
