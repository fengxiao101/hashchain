"""The storm: real nodes, notaries and wallets, and all that can go wrong with
machines, at the same time. Power cuts (only what had reached the disk is left),
full disks, clocks that jump, programs that are frozen, links that break.

Run: python3 bench/storm.py [minutes; 5] [seed]

No node may end by itself; what is final stays so; nobody is paid twice; and
when the weather clears all agree, and the second implementation finds their
chain valid. Everything runs on this machine, in a temporary folder that is
removed afterwards (kept if there was a problem). Only the processes that this
script starts are stopped.
"""

import collections
import contextlib
import ctypes
import hashlib
import json
import os
import random
import re
import resource
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.path.insert(0, ".")
NODES, MINERS, PAIRS, SWAPS, SPACING, BITS, PORT = (
    4,
    3,
    2,
    4,
    2,
    8,
    int(os.environ.get("STORM_PORT", 9150)),
)
ROOTS = [
    sys.executable,
    "-c",
    "import sys; sys.path.insert(0, '.'); from bench import storm; storm.in_the_storm()",
]
# (coin is swapped between the two)
FIRST, SECOND = ("storm-0123456789abcdef", "gale-fedcba9876543210")
SETTINGS = ["--bits", str(BITS), "--memory", "2", "--spacing", str(SPACING)]


# ---- inside each program: what has reached the disk, and the weather -------


def _clone(source: str, target: str) -> None:
    """A copy that costs nothing where the file system can do that."""
    with contextlib.suppress(FileNotFoundError):
        os.unlink(target)
    if sys.platform != "darwin" or ctypes.CDLL(None, use_errno=True).clonefile(
        source.encode(), target.encode(), 0
    ):
        shutil.copyfile(source, target)


def in_the_storm() -> None:
    """Runs hashchain's command line, with STORM as the folder of this machine: `disk` is its disk,
    `safe` what is really on it."""
    import fcntl

    root = os.path.realpath(os.environ["STORM"])
    disk, safe, real_time = os.path.join(root, "disk"), os.path.join(root, "safe"), time.time
    ahead, lock = [0.0], threading.Lock()
    time.time = lambda: real_time() + ahead[0]

    asked, busy = [0], [False]

    def weather(*_):
        # The last change must have the last word. (On a busy machine the next one can come in the
        # middle of this, and then the older one had it: a node whose clock had been put right went
        # on with the wrong one, and seemed to be stuck. Blocking the signal does not help: it comes
        # by way of another thread.)
        asked[0] += 1
        while not busy[0]:
            busy[0], now = True, asked[0]
            with open(os.path.join(root, "weather")) as f:
                what = json.load(f)
            ahead[0] = what["clock"]
            hard = resource.getrlimit(resource.RLIMIT_FSIZE)[1]
            resource.setrlimit(
                resource.RLIMIT_FSIZE, (hard if what["room"] is None else what["room"], hard)
            )
            busy[0] = False
            if now == asked[0]:
                break

    def probe(*_):
        """What a node has in mind that does not follow the others."""
        import gc
        from hashchain.node import Node

        with open(os.path.join(root, "probe"), "w") as f:
            for n in [x for x in gc.get_objects() if isinstance(x, Node)]:
                print(
                    f"clock {time.time() - real_time():+.0f} s, height {n.chain.height}, at "
                    f"{time.monotonic():.0f}",
                    file=f,
                )
                for what in ("_rests", "_beyond", "_visited", "_broke", "_chased"):
                    print(what, getattr(n, what), file=f)
                print(
                    "way",
                    n._way and (n._way.goal[0], n._way.low),
                    "agreed",
                    n.notaries and n.notaries.agreed and n.notaries.agreed[0],
                    file=f,
                )
            for frame in sys._current_frames().values():
                print("--", file=f)
                traceback.print_stack(frame, file=f)

    signal.signal(signal.SIGUSR2, probe)
    signal.signal(signal.SIGUSR1, weather)
    weather()
    open(os.path.join(root, f"listens-{os.getpid()}"), "w").close()
    if "--mine" in sys.argv:
        os.nice(10)  # (what is late because every core mines says nothing)
    from hashchain import __main__ as cli
    from hashchain import files
    from hashchain.commands import signing

    plain = files.to_disk

    def to_disk(fd):
        plain(fd)
        # (the shadow is no part of the machine: it has room)
        room = resource.getrlimit(resource.RLIMIT_FSIZE)
        info = os.fstat(fd)
        path = (
            fcntl.fcntl(fd, 50, bytes(1024)).rstrip(b"\0").decode()
            if sys.platform == "darwin"
            else os.readlink(f"/proc/self/fd/{fd}")
        )
        if not path.startswith(disk):
            return
        new = os.path.join(safe, f"new-{os.getpid()}")
        with lock:
            resource.setrlimit(resource.RLIMIT_FSIZE, (room[1], room[1]))
            try:
                if stat.S_ISREG(info.st_mode):
                    with contextlib.suppress(FileNotFoundError):
                        _clone(path, new)
                        os.replace(new, os.path.join(safe, f"file-{info.st_ino}"))
                else:
                    with open(new, "w") as f:
                        json.dump(
                            {
                                n: os.lstat(os.path.join(path, n)).st_ino
                                for n in os.listdir(path)
                                if not n.startswith(".new-")
                            },
                            f,
                        )
                    os.replace(
                        new,
                        os.path.join(
                            safe, "names-" + os.path.relpath(path, disk).replace("/", "+")
                        ),
                    )
            finally:
                resource.setrlimit(resource.RLIMIT_FSIZE, room)

    files.to_disk = to_disk

    # (a notary knows its file by a time that no program can set, and that a real power cut does not
    # change)
    def mark(path):
        with open(path, "rb") as f:
            return [hashlib.sha256(f.read()).hexdigest()]

    signing._mark_of = mark
    sys.exit(cli.main())


CLAIM_ENDS = (
    r"mined: this payment[^\n]*|claimed: another[^\n]*|claimed already[^\n]*|NOT CLAIMED IN "
    r"TIME[^\n]*|"
    r"[^\n]*has passed: the chain is[^\n]*|[^\n]*has passed or is passing[^\n]*|[^\n]*only "
    r"about -?\d+ blocks remain[^\n]*"
)
REFUND_ENDS = r"mined: this payment[^\n]*|sent back: another[^\n]*|NOT SENT BACK[^\n]*"
NO_ESCROW = r"[^\n]*no such escrow[^\n]*|[^\n]*escrow is not there[^\n]*"
GONE = r"no such vault[^\n]*|nothing is asked of that vault"


# ---- a machine -------------------------------------------------------------


class Machine:
    def __init__(self, folder: str, name: str):
        self.name, self.root = name, os.path.join(folder, name)
        self.disk, self.safe, self.log = (
            os.path.join(self.root, n) for n in ("disk", "safe", "log")
        )
        for path in (self.disk, self.safe, os.path.join(self.disk, "home")):
            os.makedirs(path, mode=0o700)
        self.now, self.process, self.frozen, self.wanted = (
            {"clock": 0.0, "room": None},
            None,
            False,
            False,
        )
        open(self.log, "w").close()
        self._say()

    def _say(self):
        with open(os.path.join(self.root, "weather-new"), "w") as f:
            json.dump(self.now, f)
        os.replace(os.path.join(self.root, "weather-new"), os.path.join(self.root, "weather"))

    def weather(self, **what):
        self.now.update(what)
        self._say()
        # (else it reads that when it begins)
        if self.up() and os.path.exists(os.path.join(self.root, f"listens-{self.process.pid}")):
            self.process.send_signal(signal.SIGUSR1)

    def up(self) -> bool:
        return self.process is not None and self.process.poll() is None

    def start(self, *argv):
        self.wanted, self.since, self.answered = True, time.time(), False
        with open(self.log, "ab") as log:
            log.write(
                f"\n== {time.strftime('%H:%M:%S')} {' '.join(map(str, argv))[:300]}\n".encode()
            )
            log.flush()
            self.process = subprocess.Popen(
                ROOTS + [str(a) for a in argv],
                stdout=log,
                stderr=log,
                stdin=subprocess.DEVNULL,
                env=dict(
                    os.environ, STORM=self.root, HASHCHAIN_HOME=os.path.join(self.disk, "home")
                ),
            )

    def freeze(self, still: bool):
        if self.up() and self.frozen != still:
            self.process.send_signal(signal.SIGSTOP if still else signal.SIGCONT)
            self.frozen = still

    def told(self) -> bool:
        """The polite way. False if it does not end."""
        self.freeze(False)
        self.wanted = False
        if self.up():
            self.process.send_signal(random.choice((signal.SIGINT, signal.SIGTERM, signal.SIGHUP)))
            try:
                self.process.wait(40)
            except subprocess.TimeoutExpired:
                return False
        return True

    def cut(self, rng, power: bool):
        self.wanted = False
        if self.process:
            if self.up():
                self.process.kill()
            self.process.wait(30)
            self.process, self.frozen = None, False
        if power:
            self.lose(rng)

    def lose(self, rng):
        """The disk as it is after a power cut. For each file, and each name: what was last written
        out, or what came later, or a part of it."""
        how, new = rng.choice(("all", "none", "some", "some")), os.path.join(self.root, "disk-new")
        os.makedirs(new, mode=0o700)
        for at, folders, names in os.walk(self.disk):
            rel = os.path.relpath(at, self.disk)
            there = {n: os.lstat(os.path.join(at, n)).st_ino for n in names}
            try:
                with open(os.path.join(self.safe, "names-" + rel.replace("/", "+"))) as f:
                    then = json.load(f)
            except FileNotFoundError:
                then = there  # (none was ever written out there: nothing to go by)
            os.makedirs(os.path.join(new, rel), mode=0o700, exist_ok=True)
            by_ino = {i: n for n, i in there.items()}
            for name in {*there, *then} - set(folders):
                late = how == "none" or how == "some" and rng.random() < 0.5
                ino = (there if late else then).get(name)
                if ino is None:
                    continue
                kept, target = os.path.join(self.safe, f"file-{ino}"), os.path.join(new, rel, name)
                now = os.path.join(at, by_ino[ino]) if ino in by_ino else None
                old = open(kept, "rb").read() if os.path.exists(kept) else None
                # (keys are made before the storm)
                if name in ("key.pem",) or now is None and old is None:
                    if now:
                        _clone(now, target)
                    continue
                data = open(now, "rb").read() if now else old
                late = how == "none" or how == "some" and rng.random() < 0.5
                if old is None:  # never written out: any part of it may be there
                    data = data if late else data[: rng.randrange(len(data) + 1)]
                elif not late:
                    data = old
                elif how == "some" and data[: len(old)] == old:
                    data = data[: rng.randrange(len(old), len(data) + 1)]
                with open(target, "wb") as f:
                    f.write(data)
                os.chmod(target, 0o600)
        shutil.rmtree(self.disk)
        os.rename(new, self.disk)
        shutil.rmtree(self.safe)  # what is there now is on the disk, all of it
        os.makedirs(self.safe, mode=0o700)
        for at, folders, names in os.walk(self.disk):
            with open(
                os.path.join(
                    self.safe, "names-" + os.path.relpath(at, self.disk).replace("/", "+")
                ),
                "w",
            ) as f:
                json.dump({n: os.lstat(os.path.join(at, n)).st_ino for n in names + folders}, f)
            for n in names:
                _clone(
                    os.path.join(at, n),
                    os.path.join(self.safe, f"file-{os.lstat(os.path.join(at, n)).st_ino}"),
                )

    def said(self) -> str:
        with open(self.log, "rb") as f:
            return f.read().decode(errors="replace")


class Link:
    """The way from one node to another."""

    def __init__(self, port: int, to: int):
        self.to, self.how = to, "good"
        self.server = socket.create_server(("127.0.0.1", port), backlog=64)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                one, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._carry, args=(one, self.how), daemon=True).start()

    def _carry(self, one, how):
        with one, contextlib.suppress(OSError):
            if how == "refuse":
                return
            one.settimeout(60)
            with socket.create_connection(("127.0.0.1", self.to), timeout=10) as other:
                other.settimeout(60)
                left = [random.randrange(20_000) if how == "break" else float("inf")]

                def pump(a, b):
                    with contextlib.suppress(OSError):
                        while data := a.recv(65536):
                            if self.how == "hang":
                                time.sleep(30)
                            if how == "slow":
                                time.sleep(0.5)
                            left[0] -= len(data)
                            if left[0] < 0:
                                break
                            b.sendall(data)
                        else:
                            b.shutdown(socket.SHUT_WR)
                            return
                    for s in (a, b):
                        with contextlib.suppress(OSError):
                            s.shutdown(socket.SHUT_RDWR)

                back = threading.Thread(target=pump, args=(other, one), daemon=True)
                back.start()
                pump(one, other)
                back.join(90)


# ---- the weather -------------------------------------------------------------


class Storm:
    def __init__(self, folder: str, seed: int, first=None):
        """`first`: the other network, if this is the second one. On that live only those who swap,
        with the keys that they have on the first."""
        from hashchain import node, sig
        from hashchain.chain import address
        from hashchain.light import decode_header
        from hashchain.wallet import show_address

        self.http, self.header_of, self.rng = node.http_json, decode_header, random.Random(seed)
        self.problems, self.count, self.lock = (
            (first.problems, first.count, first.lock)
            if first
            else ([], collections.Counter(), threading.Lock())
        )
        self.name, self.port, self.finals = (SECOND, PORT + 300, {}) if first else (FIRST, PORT, {})
        self.network = ["--network", self.name, *SETTINGS]
        some, pre = 0 if first else 1, "far-" if first else ""
        (
            self.nodes,
            self.notaries,
            self.payers,
            self.buyers,
            self.sellers,
            self.owners,
            self.thieves,
            self.guards,
            self.askers,
            self.answerers,
        ) = (
            [Machine(folder, f"{pre}{what}{i}") for i in range(n)]
            for what, n in (
                ("node", NODES),
                ("notary", 4),
                *(
                    (what, some * n)
                    for what, n in (
                        ("payer", 2),
                        ("buyer", PAIRS),
                        ("seller", PAIRS),
                        ("owner", PAIRS),
                        ("thief", PAIRS),
                        ("guard", PAIRS),
                        ("asker", SWAPS),
                        ("answerer", SWAPS),
                    )
                ),
            )
        )
        self.people = (
            self.payers
            + self.buyers
            + self.sellers
            + self.owners
            + self.thieves
            + self.guards
            + self.askers
            + self.answerers
        )
        self.miners = first.answerers if first else self.payers + self.buyers
        self.escrows, self.vaults, self.swaps = [], [], []
        self.address = dict(first.address) if first else {}
        for m in self.notaries + self.people:
            key = os.path.join(m.disk, "key.pem")
            sig.generate_key(key)
            self.address[m.name] = show_address(address(*sig.public_key(key)))
        # (the thief has a copy of the everyday key)
        for owner, thief, guard in zip(self.owners, self.thieves, self.guards):
            _clone(os.path.join(owner.disk, "key.pem"), os.path.join(thief.disk, "key.pem"))
        self.named = [x for m in self.notaries for x in ("--notary", self.address[m.name])] + [
            "--notaries-needed",
            "3",
        ]
        self.links = {
            (a, b): Link(self.port + 100 + 10 * a + b, self.port + b)
            for a in range(NODES)
            for b in range(NODES)
            if a != b
        }
        self.orders, self.clear, self.stop, self.ends = {}, False, False, []

    def url(self, i):
        return f"http://127.0.0.1:{self.port + i}"

    def start(self, m):
        i = int(m.name[-1])
        if m in self.nodes:
            mine = (
                ["--mine", self.address[self.rng.choice(self.miners).name], "--mining-threads", "1"]
                if i < MINERS and not self.stop
                else []
            )
            m.start(
                *self.network,
                *self.named,
                "node",
                "--port",
                self.port + i,
                "--data",
                os.path.join(m.disk, "data"),
                "--allow-private-peers",
                *mine,
                *(
                    x
                    for b in range(NODES)
                    if b != i
                    for x in ("--peer", f"http://127.0.0.1:{self.port + 100 + 10 * i + b}")
                ),
            )
        else:
            first = ["--first-time"] if self.new(m) else []
            m.start(
                *self.network,
                *self.named,
                "notary",
                os.path.join(m.disk, "key.pem"),
                "--depth",
                4,
                "--trust-node",
                self.url(i % NODES),
                *first,
            )

    def new(self, m) -> bool:
        """Whether a notary never signed yet, by its own words. (It may have been cut off just after
        its first start.)"""
        return "signed block" not in m.said() and "Leave --first-time out" not in m.said()

    def problem(self, text):
        with self.lock:
            print("PROBLEM:", text[:1500], flush=True)
            self.problems.append(text)

    def status(self, i):
        try:
            return self.http("GET", self.url(i) + "/status")[1]
        except (OSError, ValueError):
            return {}

    def look(self):
        for i, m in enumerate(self.nodes):
            if not m.up() or m.frozen:
                continue
            with contextlib.suppress(OSError, ValueError, KeyError, IndexError):
                height = self.status(i)["settled"]
                m.answered = True
                if height:
                    header = self.http("GET", f"{self.url(i)}/headers/from/{height}")[1]["headers"][
                        0
                    ]
                    block = self.header_of(bytes.fromhex(header)).hash
                    if self.finals.setdefault(height, block) != block:
                        self.problem(f"two final blocks of height {height}")

    def ended(self):
        for m in self.nodes + self.notaries:
            if m.wanted and not m.up():
                full = m.now["room"] is not None
                if "Leave --first-time out" in m.said().rsplit("\n== ", 1)[-1]:
                    m.wanted = False
                    continue
                self.count["ended by itself"] += 1
                last = m.said().rsplit("\n== ", 1)[-1].partition("\n")[2][-1500:]
                # (one may refuse to begin on a full disk, and a notary to go on)
                if not full or m in self.nodes and m.answered:
                    self.problem(
                        f"{m.name} ended by itself with {m.process.returncode}, disk "
                        f"{'full' if full else 'not full'}: {last}"
                    )
                m.wanted = False

    def passes(self, what, *how, **more):
        """What went wrong is put right after a while. (When it lasted for minutes, nothing was ever
        final, and nobody could do anything: a storm in which nothing works shows less than one in
        which all must begin again and again.)"""
        self.ends.append((time.time() + self.rng.uniform(5, 45), lambda: what(*how, **more)))

    def mend(self):
        for one in [e for e in self.ends if e[0] < time.time()]:
            self.ends.remove(one)
            one[1]()

    def blow(self):
        """One more thing goes wrong, or is put right."""
        rng, m = self.rng, self.rng.choice(self.nodes + self.nodes + self.notaries)
        running = [n for n in self.nodes if n.up() and not n.frozen]
        if self.people and rng.random() < 0.15:  # whoever pays has a clock and a disk too
            m = rng.choice(self.people)
            if rng.random() < 0.5:
                m.weather(
                    clock=(
                        0.0
                        if m.now["clock"]
                        else float(rng.choice((1, -1)) * rng.choice((3, 20, 100, 4000, 90_000)))
                    )
                )
                self.count["clocks changed"] += 1
                self.passes(m.weather, clock=0.0)
            else:
                m.weather(
                    room=(
                        rng.choice((0, rng.randrange(3000), 10_000))
                        if m.now["room"] is None
                        else None
                    )
                )
                self.passes(m.weather, room=None)
                self.count["full disks"] += m.now["room"] is not None
            return
        what = rng.choice(
            (
                "cut",
                "cut",
                "told",
                "freeze",
                "freeze",
                "clock",
                "disk",
                "disk",
                "link",
                "link",
                "link",
                "link",
                "wall",
            )
        )
        if what in ("cut", "told", "freeze") and m in running and len(running) < 3:
            return
        if what == "cut" and m.up():
            power = rng.random() < 0.8
            m.cut(rng, power)
            self.count["power cuts" if power else "kills"] += 1
        elif what == "told" and m.up() and time.time() > m.since + 3:
            self.count["told to end"] += 1
            if not m.told():
                self.problem(f"{m.name} did not end within 40 s when told")
                m.cut(rng, False)
        elif what == "freeze":
            m.freeze(not m.frozen)
            self.count["frozen"] += m.frozen
            self.passes(m.freeze, False)
        elif what == "clock":
            ahead = (
                0.0
                if m.now["clock"] or rng.random() < 0.3
                else rng.choice((1, -1)) * rng.choice((3, 20, 100, 700, 4000, 90_000))
            )
            m.weather(clock=float(ahead))
            self.passes(m.weather, clock=0.0)
            self.count["clocks changed"] += 1
        elif what == "disk":
            full = m.now["room"] is None
            sizes = [
                os.path.getsize(os.path.join(at, n))
                for at, _, names in os.walk(m.disk)
                for n in names
                if os.path.exists(os.path.join(at, n))
            ]
            room = (
                rng.choice((0, rng.randrange(3000), max(sizes, default=0) + rng.randrange(20_000)))
                if full
                else None
            )
            m.weather(room=room)
            self.count["full disks"] += full
            self.passes(m.weather, room=None)
        elif what == "link":
            link = rng.choice(list(self.links.values()))
            link.how = rng.choice(("good", "good", "refuse", "hang", "break", "slow"))
            self.passes(setattr, link, "how", "good")
            self.count["links changed"] += 1
        elif what == "wall":  # the network in two halves, or whole again
            half = set(rng.sample(range(NODES), 2))
            how = rng.choice(("refuse", "hang", "good", "good"))
            for (a, b), link in self.links.items():
                link.how = how if (a in half) != (b in half) else "good"
                self.passes(setattr, link, "how", "good")
            self.count["networks in two"] += how != "good"

    def tell(self):
        """One line: each node's height and what is final there, and what each notary said last."""

        def of(m, i):
            clock = f"{m.now['clock']:+.0f}s" if m.now["clock"] else ""
            how = "frozen" if m.frozen else "" if m.up() else "down"
            now = {} if how else self.status(i)
            height = how or f"{now.get('height')}/{now.get('settled')}"
            return f"{height}{clock}{'' if m.now['room'] is None else ' full'}"

        words = [
            ("frozen " if m.frozen else "" if m.up() else "down ")
            + ("" if m.now["room"] is None else "full ")
            + (f"{m.now['clock']:+.0f}s " if m.now["clock"] else "")
            + (m.said().strip().splitlines() or [""])[-1][9:50]
            for m in self.notaries
        ]
        print(
            " | ".join(of(m, i) for i, m in enumerate(self.nodes)) + "  ||  " + " | ".join(words),
            flush=True,
        )

    def run(self, seconds: float):
        end, said = time.time() + seconds, 0
        while time.time() < end:
            if time.time() - said > 20:
                said = time.time()
                self.tell()
            # (some six at a time are at work then, on thirteen machines and twelve links)
            time.sleep(self.rng.uniform(1, 7))
            self.ended()
            self.look()
            self.mend()
            for m in self.nodes + self.notaries:
                if not m.wanted and self.rng.random() < 0.25:
                    if self.rng.random() < 0.7:
                        m.weather(room=None)
                    self.start(m)
            self.blow()

    def pay(self, m, rng):
        """Somebody pays, has bad luck with their machine, and asks for the same again until the
        wallet says that it is on its way."""
        key, amount = os.path.join(m.disk, "key.pem"), 0
        while not self.clear:
            time.sleep(rng.uniform(0, 1.5))
            if not amount:
                to = self.address[rng.choice(self.owners + self.sellers[:1] + self.askers * 2).name]
                amount = rng.randrange(20_000, 10**7)
                if amount in self.orders:
                    amount = 0
                    continue
                self.orders[amount] = "asked"
            i = rng.randrange(NODES)
            m.start(
                *self.network,
                *self.named,
                "--compared",
                "send",
                key,
                to,
                amount,
                "--node",
                self.url(i),
                "--trust-node",
                self.url(i),
                "--fee",
                60_000,
            )
            try:
                m.process.wait(rng.uniform(0.2, 6) if rng.random() < 0.5 else 100)
            except subprocess.TimeoutExpired:
                m.cut(rng, rng.random() < 0.8)
                self.count["wallets cut off"] += 1
                continue
            code, last = m.process.returncode, m.said().rsplit("\n== ", 1)[-1]
            if "Traceback" in last:
                self.problem(f"{m.name}: {last[-1500:]}")
                amount = 0
            elif code == 0 or "already on record" in last:
                self.orders[amount], amount = "sent", 0
                self.count["orders sent"] += 1
            else:
                self.count[
                    "wallet: "
                    + re.sub(
                        r"[0-9a-f]{8,}|\d+",
                        "N",
                        next(
                            (
                                line
                                for line in last.splitlines()[1:]
                                if re.match("error|STOPPED|UNCERTAIN|NOT", line)
                            ),
                            last[-100:],
                        ),
                    )[:110]
                ] += 1
                # they give up, which is their right; it may have gone out all the same
                if rng.random() < 0.05:
                    amount = 0

    def ask(self, m, rng, *argv, luck=0.3, most=100):
        """Somebody runs a command, by a node of theirs that is up. (code, what it said), or (None,
        what it had said) if the machine went off meanwhile."""
        i = rng.randrange(NODES)
        m.start(
            *self.network,
            *self.named,
            "--compared",
            *argv,
            "--node",
            self.url(i),
            "--trust-node",
            self.url(i),
        )
        program = m.process
        try:
            program.wait(rng.uniform(0.2, 12) if rng.random() < luck and not self.clear else most)
        except subprocess.TimeoutExpired:
            m.cut(rng, rng.random() < 0.8)
            self.count["wallets cut off"] += 1
            return None, m.said().rsplit("\n== ", 1)[-1]
        said = m.said().rsplit("\n== ", 1)[-1]
        if "Traceback" in said:
            self.problem(f"{m.name}: {said[-1500:]}")
        return program.returncode, said.partition("\n")[2]

    def again(self, m, rng, *argv, until, lost=None, after=100, **more):
        """The same command until its words match `until` (then the match), or `lost` six times on
        end (it may only be not mined yet, or undone), or the storm has been over for a while
        (None)."""
        end, times = None, 0
        while end is None or time.time() < end:
            end = end or (time.time() + after if self.clear else None)
            code, said = self.ask(m, rng, *argv, **more)
            if code is not None and not re.search(until, said):
                line = next(
                    (x for x in said.splitlines() if re.match("error|STOPPED|UNCERTAIN|NOT", x)),
                    said[-100:].replace("\n", " "),
                )
                self.count[f"{argv[0]}: " + re.sub(r"[0-9a-f]{8,}|\d+", "N", line)[:110]] += 1
            if found := re.search(until, said):
                return found
            found = lost and code is not None and re.search(lost, said)
            times = times + 1 if found else times if code is None else 0
            if times == 6:
                return found
            time.sleep(rng.uniform(0.2, 2))
        return None

    def trade(self, buyer, seller, rng):
        """Coin behind a secret, over and over. The seller knows the secret, and either claims in
        time or never tries; then the buyer takes it back."""
        key = os.path.join(buyer.disk, "key.pem")
        while not self.clear:
            secret, amount = rng.randbytes(32), rng.randrange(200_000, 2 * 10**6)
            hashed = hashlib.sha256(secret).hexdigest()
            e = dict(
                hash=hashed,
                amount=amount,
                tries=rng.random() < 0.75,
                blocks=rng.randrange(20, 110),
                said="",
                buyer=buyer.name,
                seller=seller.name,
            )
            self.escrows.append(e)
            named = self.again(
                buyer,
                rng,
                "lock",
                key,
                self.address[seller.name],
                amount,
                "--hash",
                hashed,
                "--blocks",
                e["blocks"],
                "--fee",
                60_000,
                until=r"escrow id: ([0-9a-f]{64})|already on record",
            )
            if not named:
                return
            e["id"] = named[1] or self.find(hashed)
            if not e["id"]:
                e["said"] = "the buyer lost sight of it"
                continue

            def claims(e=e, secret=secret, rng=random.Random(rng.random())):
                own = os.path.join(seller.disk, "key.pem")
                end = self.again(
                    seller,
                    rng,
                    "claim",
                    own,
                    e["id"],
                    secret.hex(),
                    "--wait",
                    80,
                    until=CLAIM_ENDS,
                    lost=NO_ESCROW,
                )
                e["said"] = end[0] if end else "no end"

            seller_at_work = threading.Thread(target=claims, daemon=True)
            if e["tries"]:
                seller_at_work.start()
            else:
                self.count["escrows that nobody claims"] += 1
            back = self.again(
                buyer,
                rng,
                "refund",
                key,
                e["id"],
                "--wait",
                60,
                until=REFUND_ENDS,
                lost=r"error: no such escrow[^\n]*",
            )
            e["back"] = back[0] if back else "no end"
            if e["tries"]:  # (one seller does one thing at a time)
                seller_at_work.join()

    def find(self, hashed) -> str:
        """The id of an escrow, for a buyer whose machine went off before it was told: from the
        blocks, as 'history' does it."""
        for _ in range(30):
            for i in range(NODES):
                with contextlib.suppress(OSError, ValueError, KeyError):
                    for tx in transactions(self, i):
                        if tx.kind == "lock" and tx.action[4].hex() == hashed:
                            return hashlib_id(b"escrow", tx)
            time.sleep(2)
        return ""

    def keep(self, owner, thief, guard, rng):
        """Coin in a vault. A thief with the everyday key asks for it; a guard has to see that in
        time, and the rescue key to bring it home."""
        key, rescue = os.path.join(owner.disk, "key.pem"), os.path.join(guard.disk, "key.pem")
        while not self.clear:
            amount = rng.randrange(300_000, 2 * 10**6)
            v = dict(amount=amount, delay=rng.randrange(20, 80), owner=owner.name, said="")
            self.vaults.append(v)
            made = self.again(
                owner,
                rng,
                "vault-new",
                key,
                amount,
                "--rescue",
                self.address[guard.name],
                "--delay",
                v["delay"],
                "--fee",
                60_000,
                "--wait",
                60,
                until=r"vault id: ([0-9a-f]{64})|already on record",
            )
            if not made:
                return
            v["id"] = made[1] or next(
                (
                    hashlib_id(b"vault", tx)
                    for i in range(NODES)
                    for tx in self.seen_by(i)
                    if tx.kind == "vault" and tx.action[2] == amount
                ),
                "",
            )
            if not v["id"]:
                v["said"] = "the owner lost sight of it"
                continue

            def steals(v=v, rng=random.Random(rng.random())):
                time.sleep(rng.uniform(0, 20))
                asked = self.again(
                    thief,
                    rng,
                    "vault-ask",
                    key.replace(owner.name, thief.name),
                    v["id"],
                    amount - 100_000,
                    self.address[thief.name],
                    "--wait",
                    60,
                    until=r"mined: this payment|keeps one request",
                    lost=GONE,
                )
                v["asked"] = asked[0] if asked else "no end"
                self.again(
                    thief,
                    rng,
                    "vault-pay",
                    key.replace(owner.name, thief.name),
                    v["id"],
                    "--wait",
                    60,
                    until=r"mined: this payment",
                    lost=GONE,
                )

            robber = threading.Thread(target=steals, daemon=True)
            robber.start()
            end = None
            # the guard is started again whatever it ends with, and 3 means: rescue
            while end is None or time.time() < end:
                end = end or (time.time() + 100 if self.clear else None)
                code, said = self.ask(guard, rng, "vault-watch", v["id"], "--time", 40)
                self.count[f"guard ended with {code}"] += 1
                if code == 3:
                    if "NOT THERE" in said and "asked" not in v:
                        time.sleep(2)
                        continue
                    saved = self.again(
                        guard,
                        rng,
                        "vault-rescue",
                        rescue,
                        v["id"],
                        "--wait",
                        60,
                        until=r"mined: this payment",
                        lost=GONE,
                        luck=0.2,
                    )
                    v["said"] = saved[0] if saved else "no end"
                    break
            robber.join()

    def swap(self, far, asker, answerer, rng):
        """Coin here for coin on the other network. The asker knows the secret, locks first, and is
        honest, or claims as late as they can, or never does; and in the end always tries to have
        their own coin back too. The answerer does what the guide says."""
        theirs, ours = (os.path.join(m.disk, "key.pem") for m in (asker, answerer))
        # (names the first network's notaries to that machine)
        self.again(answerer, rng, "balance", self.address[answerer.name], until=r"\d")
        while not self.clear:
            secret, amount, price = (
                rng.randbytes(32),
                rng.randrange(200_000, 2 * 10**6),
                rng.randrange(200_000, 2 * 10**6),
            )
            hashed = hashlib.sha256(secret).hexdigest()
            s = dict(
                hash=hashed,
                how=rng.choice(("at once", "at once", "late", "never")),
                blocks=rng.randrange(110, 170),
                asker=asker.name,
                answerer=answerer.name,
                said="",
                back="",
                got="",
            )
            self.swaps.append(s)
            named = self.again(
                asker,
                rng,
                "lock",
                theirs,
                self.address[answerer.name],
                amount,
                "--hash",
                hashed,
                "--blocks",
                s["blocks"],
                "--fee",
                60_000,
                until=r"escrow id: ([0-9a-f]{64})|already on record",
            )
            s["here"] = named and (named[1] or self.find(hashed))
            if not s["here"]:
                s["said"] = "the asker lost sight of it"
                continue

            def other(command, *argv):
                near = self.url(rng.randrange(NODES))
                return far.again(
                    answerer,
                    rng,
                    command,
                    ours,
                    *argv,
                    "--their-escrow",
                    s["here"],
                    "--trust-their-node",
                    near,
                    "--their-network",
                    self.name,
                    *(x.replace("--", "--their-") for x in SETTINGS),
                    "--fee",
                    60_000,
                    "--yes",
                    lost=r"error: no such escrow[^\n]*",
                    until=r"escrow id: ([0-9a-f]{64})|already on record|[^\n]*seconds left, too "
                    r"little[^\n]*",
                )

            named = other("swap-respond", price)
            s["there"] = (
                named and re.match("escrow id|already", named[0]) and (named[1] or far.find(hashed))
            )
            s["answer"] = named[0] if named else "no end"
            started = [
                threading.Thread(
                    target=self.asks,
                    args=(far, asker, s, secret, random.Random(rng.random())),
                    daemon=True,
                )
            ]
            if s["there"]:
                started.append(
                    threading.Thread(
                        target=self.answers,
                        args=(far, answerer, s, random.Random(rng.random())),
                        daemon=True,
                    )
                )
            for one in started:
                one.start()
            for one in started:
                one.join()

    def asks(self, far, asker, s, secret, rng):
        key = os.path.join(asker.disk, "key.pem")
        if s["there"] and s["how"] != "never":
            if s["how"] == "late":
                end = next(
                    (
                        tx.action[5]
                        for i in range(NODES)
                        for tx in far.seen_by(i)
                        if tx.kind == "lock" and tx.action[4].hex() == s["hash"]
                    ),
                    0,
                )
                while (
                    max((far.status(i).get("height") or 0 for i in range(NODES)), default=0)
                    < end - 12
                ):
                    time.sleep(1)
            end = far.again(
                asker,
                rng,
                "claim",
                key,
                s["there"],
                secret.hex(),
                "--wait",
                80,
                until=CLAIM_ENDS,
                lost=NO_ESCROW,
            )
            s["said"] = end[0] if end else "no end"
        back = self.again(
            asker,
            rng,
            "refund",
            key,
            s["here"],
            "--wait",
            60,
            until=REFUND_ENDS,
            lost=r"error: no such escrow[^\n]*",
            after=500,
        )
        s["back"] = back[0] if back else "no end"

    def answers(self, far, answerer, s, rng):
        """They watch for the secret until nothing is to be had with it, and take their own back
        when they can. (Being told that it is back is no reason to stop watching: that can be
        undone, and the claim be mined in its place.)"""
        key, end, home = os.path.join(answerer.disk, "key.pem"), None, 0
        while (end is None or time.time() < end) and home < 6:
            end = end or (time.time() + 500 if self.clear else None)
            _, said = far.ask(answerer, rng, "find-secret", s["there"], "--wait", 20)
            if found := re.search(r"secret: ([0-9a-f]{64})", said):
                s["got"] = time.strftime("the secret at %H:%M:%S")
                took = self.again(
                    answerer,
                    rng,
                    "claim",
                    key,
                    s["here"],
                    found[1],
                    "--wait",
                    80,
                    until=CLAIM_ENDS,
                    lost=NO_ESCROW,
                    after=500,
                )
                s["got"] += ", " + (took[0] if took else "no end")
                return
            code, said = far.ask(answerer, rng, "refund", key, s["there"], "--wait", 20)
            home = (
                home + 1
                if home or re.search(r"mined: this payment|sent back: another", said)
                else 0
            )
        s["got"] = s["got"] or ("their own back" if home else "no end")

    def seen_by(self, i):
        with contextlib.suppress(OSError, ValueError, KeyError):
            return list(transactions(self, i))
        return []


def hashlib_id(what: bytes, tx) -> str:
    from hashchain.chain import H

    return H(what, tx.txid).hex()


def transactions(storm, i):
    """All of them, by the blocks that node i shows."""
    from hashchain.chain import Block
    from hashchain.light import decode_header

    height = 1
    while headers := storm.http("GET", f"{storm.url(i)}/headers/from/{height}")[1]["headers"]:
        for raw in headers:
            block = storm.http(
                "GET", f"{storm.url(i)}/block/raw/{decode_header(bytes.fromhex(raw)).hash.hex()}"
            )[1]
            yield from Block.decode(bytes.fromhex(block["block"]), 64).txs
        height += len(headers)


def settle_up(storm) -> None:
    """What became of every escrow and vault. Whoever showed a secret in time has the coin; nothing
    was put away twice."""
    kinds = collections.defaultdict(list)
    for tx in transactions(storm, 0):
        kinds[tx.kind].append(tx)
    ends = {
        tx.action[1].hex(): kind for kind in ("claim", "refund", "rescue") for tx in kinds[kind]
    }
    for e in storm.escrows:
        made = [tx for tx in kinds["lock"] if tx.action[4].hex() == e["hash"]]
        if len(made) > 1:
            storm.problem(f"locked {len(made)} times for one order: {e}")
        for tx in made:
            end = ends.get(hashlib_id(b"escrow", tx), "open")
            storm.count[
                f"escrow: {end}, the seller {'tried' if e['tries'] else 'never tried'}"
            ] += 1
            tried = [t for t in storm.sellers if t.name == e["seller"]][0].said()
            if end == "refund" and e["tries"]:
                at = tried.find(str(e.get("id")))
                print(f"NOT CLAIMED: {e}\n{tried[at:at + 2500] if at >= 0 else ''}", flush=True)
    for v in storm.vaults:
        made = [tx for tx in kinds["vault"] if tx.action[2] == v["amount"]]
        if len(made) > 1:
            storm.problem(f"{len(made)} vaults for one order: {v}")
        for tx in made:
            name = hashlib_id(b"vault", tx)
            stolen = any(t.kind == "pay" and t.action[1].hex() == name for t in kinds["pay"])
            storm.count[
                "vault: "
                + (
                    "STOLEN"
                    if stolen
                    else "rescued" if ends.get(name) == "rescue" else "still there"
                )
            ] += 1
            if stolen:
                print(f"STOLEN: {v}", flush=True)


def settle_swaps(near, far) -> None:
    """Of every swap: both have what they wanted, or both have their own again. Anything else is
    somebody's loss, and is shown with its story."""
    made, ends = [], {}
    for storm in (near, far):
        txs = list(transactions(storm, 0))
        made.append(
            {tx.action[4].hex(): hashlib_id(b"escrow", tx) for tx in txs if tx.kind == "lock"}
        )
        ends.update({tx.action[1].hex(): tx.kind for tx in txs if tx.kind in ("claim", "refund")})
        for s in near.swaps:
            if (
                times := sum(tx.kind == "lock" and tx.action[4].hex() == s["hash"] for tx in txs)
            ) > 1:
                near.problem(f"locked {times} times for one swap: {s}")
    for s in near.swaps:
        here, there = (
            ends.get(part[s["hash"]], "open") if s["hash"] in part else "never made"
            for part in made
        )
        what = {
            ("claim", "claim"): "both have what they wanted",
            ("refund", "refund"): "both have their own again",
            ("refund", "never made"): "not answered",
            ("never made", "never made"): "never begun",
            ("refund", "claim"): "THE ANSWERER LOST",
            ("open", "claim"): "THE ANSWERER HAS NOT CLAIMED",
            ("claim", "refund"): "THE ASKER LOST",
            ("claim", "open"): "THE ASKER HAS NOT CLAIMED",
        }.get((here, there), f"{here} here, {there} there")
        near.count[f"swap, claimed {s['how']}: {what}"] += 1
        if what.isupper():
            print(f"{what}: {s}", flush=True)


def paid(storm, i) -> collections.Counter:
    """How often each sum was paid, by the blocks that node i shows."""
    from checker.from_node import ask
    from hashchain.chain import Block
    from hashchain.light import decode_header

    found, height = collections.Counter(), 1
    while headers := ask(f"{storm.url(i)}/headers/from/{height}")["headers"]:
        for raw in headers:
            block = ask(f"{storm.url(i)}/block/raw/{decode_header(bytes.fromhex(raw)).hash.hex()}")
            for tx in Block.decode(bytes.fromhex(block["block"]), 64).txs:
                found.update(amount for _, amount in tx.outputs)
        height += len(headers)
    return found


def calm(storm) -> None:
    """The storm is over, and all that was asked for has come to an end: do they agree, and is what
    they agree on right?"""
    end, state = time.time() + 240, []
    while time.time() < end:  # still mining: until nothing waits, and there are new final blocks
        time.sleep(3)
        storm.ended()
        storm.look()
        state = [storm.status(i) for i in range(NODES)]
        if (
            all(s.get("pending") == 0 for s in state)
            and len({s.get("settled") for s in state}) == 1
            and min(s["height"] - (s["settled"] or 0) for s in state) < 12
        ):
            break
    else:
        for m, s in zip(storm.nodes, state):
            if s.get("height", 0) < max(x.get("height", 0) for x in state) - 5 and m.up():
                m.process.send_signal(signal.SIGUSR2)
                time.sleep(2)
                with contextlib.suppress(OSError), open(os.path.join(m.root, "probe")) as f:
                    print(f"{m.name} does not follow. {f.read()}", flush=True)
        storm.problem(
            f"{storm.name}, 240 s after the storm: "
            + "; ".join(
                str(
                    {
                        k: v
                        for k, v in s.items()
                        if k in ("height", "tip", "settled", "pending", "peers")
                        or k.endswith("_error")
                        and v
                    }
                )
                for s in state
            )
        )
    print(f"{storm.name}: calm {240 - (end - time.time()):.0f} s later", flush=True)
    storm.stop = True
    for m in storm.nodes:
        if not m.told():
            storm.problem(f"{m.name} did not end when told, after the storm")
            m.cut(storm.rng, False)
        storm.start(m)
    end, tips = time.time() + 120, []
    while time.time() < end and (len(set(tips)) != 1 or None in tips):
        time.sleep(2)
        tips = [storm.status(i).get("tip") for i in range(NODES)]
    if len(set(tips)) != 1 or None in tips:
        works = [
            (s.get("height"), s.get("work"), s.get("tip")) for s in map(storm.status, range(NODES))
        ]
        # (two last blocks of the same work: nobody can say which)
        if len({w[:2] for w in works}) != 1:
            storm.problem(f"the nodes do not agree: {works}")
    said = subprocess.run(
        [sys.executable, "-m", "checker.from_node", storm.url(0), *storm.network],
        capture_output=True,
        text=True,
        timeout=600,
    )
    print("the checker:", (said.stdout + said.stderr).strip()[-300:])
    if said.returncode:
        storm.problem("the second implementation does not find the chain valid")
    chain = {
        h: storm.http("GET", f"{storm.url(0)}/headers/from/{h}")[1]["headers"][0]
        for h in list(storm.finals)[-40:]
    }
    if any(storm.header_of(bytes.fromhex(raw)).hash != storm.finals[h] for h, raw in chain.items()):
        storm.problem("a final block was undone")
    print(
        f"height {storm.status(0).get('height')}, {len(storm.finals)} heights seen final, the last "
        f"of them {max(storm.finals, default=0)}"
    )


def settle_orders(storm) -> None:
    found = paid(storm, 0)
    twice = [a for a in storm.orders if found[a] > 1]
    if twice:
        storm.problem(f"paid twice: {twice}")
    mined = {
        how: sum(found[a] == 1 for a, h in storm.orders.items() if h == how)
        for how in ("asked", "sent")
    }
    states = collections.Counter(storm.orders.values())
    print(
        f"orders: {len(storm.orders)}. The wallet said of {states['sent']} that they were sent, "
        f"and {mined['sent']} of these are in the chain; of {states['asked']} it did not, and "
        f"{mined['asked']} of these are"
    )


def main() -> int:
    # (started with `&`, this and all that it starts would not hear Ctrl-C)
    signal.signal(signal.SIGINT, signal.default_int_handler)
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 5
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else random.randrange(10**6)
    folder = os.path.realpath(tempfile.mkdtemp(prefix="hashchain-storm-"))
    print(f"{minutes} minutes, seed {seed}, in {folder}", flush=True)
    storm = Storm(folder, seed)
    storms = storm, Storm(folder, seed + 1000, storm)
    machines = [m for one in storms for m in one.nodes + one.notaries + one.people]
    work = [(storm.pay, m) for m in storm.payers] + [
        (storm.trade, *pair) for pair in zip(storm.buyers, storm.sellers)
    ]
    work += [(storm.keep, *three) for three in zip(storm.owners, storm.thieves, storm.guards)]
    work += [(storm.swap, storms[1], *pair) for pair in zip(storm.askers, storm.answerers)]

    # (a thread that ends by a fault of this script must not pass for a quiet one)
    def busy(what, *whom):
        try:
            what(*whom)
        except Exception:
            storm.problem(f"{what.__name__}: {traceback.format_exc()}")

    people = [
        threading.Thread(target=busy, args=(*one, random.Random(seed + 10 + i)), daemon=True)
        for i, one in enumerate(work)
    ]
    try:
        for one in storms:
            for m in one.nodes:
                one.start(m)
        time.sleep(12)
        for one in storms:
            for m in one.notaries:
                one.start(m)
        winds = [
            threading.Thread(target=busy, args=(one.run, minutes * 60), daemon=True)
            for one in storms
        ]
        for t in people + winds:
            t.start()
        for t in winds:
            t.join()
        print("the weather clears", flush=True)  # (all that was to be put right later is so now)
        for one in storms:
            one.clear = True
            for link in one.links.values():
                link.how = "good"
        for m in machines:
            m.freeze(False)
            m.weather(clock=0.0, room=None)
        for one in storms:
            for m in one.nodes + one.notaries:
                if not m.up():
                    one.start(m)
        end = time.time() + 900
        for t in people:
            t.join(max(1, end - time.time()))
            if t.is_alive():
                storm.problem(
                    "somebody's business did not come to an end within 900 s after the storm"
                )
        for one in storms:
            calm(one)
        settle_up(storm)
        settle_swaps(*storms)
        settle_orders(storm)
    finally:
        for one in storms:
            one.clear = True
        for m in machines:
            m.freeze(False)
            m.cut(storm.rng, False)
    for m in machines:
        if "Traceback" in m.said() and not any(m.name in p for p in storm.problems):
            at = m.said().index("Traceback")
            storm.problem(f"{m.name}, in its log: {m.said()[max(0, at - 300):at + 1500]}")
    for what, n in storm.count.most_common():
        print(f"  {n:5} {what}")
    if storm.problems:
        print(f"{len(storm.problems)} PROBLEMS. What is left of the machines is in {folder}")
        return 1
    if "STORM_KEEP" not in os.environ:
        shutil.rmtree(folder)
    print("no problems")
    return 0


if __name__ == "__main__":
    sys.exit(main())
