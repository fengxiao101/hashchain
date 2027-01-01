"""Follow the guide (docs/guide.md): run its own commands, in its order, on this machine.

    python3 bench/readme.py

Takes every `bash` block from "Try it" up to "Shared accounts", puts real
addresses and ids where the guide has names in capitals, and stops at the
first command that fails. Keys are made without a passphrase, since nobody is
there to type one. It uses a folder of its own, and ports 8001 and 8002."""

import os
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FROM, TO = "## Try it", "### A key on a machine that never goes online"
BY_HAND = ("backup", "restore")  # these talk to a person at a terminal


def commands(text: str) -> list:
    part = text[text.index(FROM) : text.index(TO)]
    blocks = re.findall(r"^```bash\n(.*?)^```", part, re.S | re.M)
    return [
        line for block in blocks for line in block.replace("\\\n", " ").splitlines() if line.strip()
    ]


def main() -> int:
    with open(os.path.join(ROOT, "docs", "guide.md")) as f:
        lines = commands(f.read())
    folder = tempfile.mkdtemp(prefix="readme-")
    env = dict(os.environ, PYTHONPATH=ROOT, HASHCHAIN_HOME=os.path.join(folder, "home"))
    names, nodes, failed = {}, [], 0

    def run(argv):
        done = subprocess.run(
            [sys.executable, "-W", "ignore", "-m", "hashchain", *argv],
            cwd=folder,
            env=env,
            capture_output=True,
            text=True,
            timeout=400,
            input="yes\n",
        )
        return done.returncode, done.stdout + done.stderr

    def learn(argv, out):
        """What a person would copy from the screen."""
        for name, pattern in (
            ("TOKEN_ID", r"token id: (\w{64})"),
            ("ESCROW_ID", r"escrow id: (\w{64})"),
            ("VAULT_ID", r"vault id: (\w{64})"),
            ("SECRET", r"^secret.*: (\w{64})"),
            ("HASH", r"^hash.*: (\w{64})"),
            ("POLICY", r"policy[^:]*: *(\w{65,})"),
            ("SHARED_ADDRESS", r"^address: *(\w{72})"),
        ):
            found = re.search(pattern, out, re.M)
            if found and (name != "SHARED_ADDRESS" or argv[0] == "multisig-new"):
                names[name] = found[1]

    for who in ("alice", "bob", "carol", "rescue"):
        code, out = run(["wallet-new", "--no-passphrase", who + ".pem"])
        assert code == 0, out
        names[who.upper() + "_ADDRESS"] = re.search(r"address: *(\w{72})", out)[1]
        names["PUBKEY_" + who[0].upper()] = run(["pubkey", who + ".pem"])[1].split()[0]
    try:
        for line in lines:
            argv = shlex.split(line, comments=True)
            if argv[:3] != ["python3", "-m", "hashchain"] or argv[3] in ("wallet-new", *BY_HAND):
                print("--", line)
                continue
            argv = [names.get(word, word) for word in argv[3:]]
            if argv[0] == "node":
                log = open(os.path.join(folder, f"node{len(nodes)}.log"), "w")
                nodes.append(
                    subprocess.Popen(
                        [sys.executable, "-W", "ignore", "-m", "hashchain", *argv],
                        cwd=folder,
                        env=env,
                        stdout=log,
                        stderr=log,
                    )
                )
                time.sleep(60 if len(nodes) == 2 else 2)  # as long as it takes to read on
                # else all that follows fails, and it looks like the guide's fault
                if nodes[-1].poll() is not None:
                    print(
                        "FAILED",
                        line,
                        "\n    " + open(log.name).read().strip(),
                        "\nstopped: a node did not start",
                    )
                    return 1
                print("ok", line)
                continue
            if argv[0] == "vault-pay":
                time.sleep(60)  # the waiting time
            code, out = run(argv)
            learn(argv, out)
            print("ok" if code == 0 else "FAILED", line, flush=True)
            if code or os.environ.get("SHOW"):
                print("    " + "\n    ".join(out.strip().splitlines()))
            failed += code != 0
            if "send" in argv[0] and "--wait" not in argv:
                time.sleep(25)  # the reader looks at 'pending' meanwhile
    finally:
        for node in nodes:
            node.send_signal(signal.SIGINT)
        for node in nodes:
            node.wait(60)
    print(
        "all commands of the guide work" if not failed else f"{failed} commands FAILED",
        "| files in",
        folder,
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
