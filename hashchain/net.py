"""Talking to other programs: requests out, requests in, and one queue per peer.

Everyone on the other end is hostile. So every exchange, in both
directions, has a limit on its size and on its TOTAL time (a socket timeout
only limits the gap between bytes, and one byte every few seconds would
otherwise hold us for ever); nothing is redirected; and nothing another
program sends can raise anything but OSError or ValueError here.
"""

import contextlib
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import threading
import time
import urllib.parse
from collections import Counter, OrderedDict, deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import line

MAX_BODY = 3 * 1024 * 1024  # bytes accepted in one request or response
HTTP_TIMEOUT = 5  # seconds between bytes
HTTP_DEADLINE = 20  # seconds for one whole exchange with a peer, however it drips
BODY_DEADLINE = 10  # seconds a client has to deliver a request body
REQUEST_DEADLINE = 30  # seconds for one whole request, from first byte to reply
MAX_CONNECTIONS = 64  # requests served at once; the rest are turned away
MAX_PER_ADDRESS = 12  # of those, how many one address may hold
MAX_FROM_HERE = 48  # and how many this machine itself may
MAX_HEADER_BYTES = 16 * 1024  # request line and headers together
LANE_MOST = 16  # requests that may wait for a turn in the slow lane, each holding a connection
OUTBOX_BLOCKS = 8  # blocks waiting for one peer
OUTBOX_PAYMENTS = 500  # payments waiting for one peer
OUTBOX_IDLE = 30  # seconds without work before a peer's thread ends


# ---- requests out ----------------------------------------------------------


def _read_all(stream, deadline: float, most: int) -> bytes:
    chunks, total = [], 0
    while True:
        if time.monotonic() > deadline:
            raise OSError("peer too slow")
        chunk = stream.read1(65536)
        if not chunk:
            return b"".join(chunks)
        total += len(chunk)
        if total > most:
            raise ValueError("response too large")
        chunks.append(chunk)


def parse_json(raw: bytes):
    """json.loads, with every failure reported as ValueError (deep nesting
    raises RecursionError, which callers would not expect)."""
    try:
        return json.loads(raw)
    except RecursionError:
        raise ValueError("nested too deeply") from None


def _cutter(sock):
    def cut():
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    return cut


class NotConnected(OSError):
    """The other side was never reached, so nothing was sent to it."""


class Unproven(OSError):
    """What came is not the answer of the user's own node to this question."""


class NoLine(Unproven, NotConnected):
    """It could not be shown that this is the node that was meant, before anything was said to
    it."""


ASK, PROOF = "X-Hashchain-Ask", "X-Hashchain-Proof"
SECRETS = {}  # "http://HOST:PORT" -> what that node and its owner share, and nobody else
PEER_SECRETS = {}  # the same for the nodes of friends, as this program's node was told


def proof_of_answer(
    secret: bytes, ask: bytes, method: str, path: str, sent: bytes, status: int, answer: bytes
) -> str:
    """HMAC-SHA256 over the question and the answer, each of its own length
    or hashed, so that no two of them read alike. `ask` is 32 random bytes of
    whoever asks: an answer to an earlier question proves nothing."""
    return hmac.digest(
        secret,
        b"hashchain answer"
        + ask
        + b"".join(
            hashlib.sha256(part).digest()
            for part in (method.encode(), path.encode(), sent, b"%d" % status, answer)
        ),
        "sha256",
    ).hex()


# whether the user said that others may read, where this machine cannot close a line
OPEN_LINE = False

# (secret, use) -> our end of the lines to whoever shares it
_sides, _sides_lock = (OrderedDict(), threading.Lock())
_proven = {}  # (address, port, link) -> name of the node that has shown its secret there


def _side(held: tuple) -> line.Side:
    with _sides_lock:
        if held not in _sides:
            _sides[held] = line.Side(False, lambda: [held])
        return _sides[held]


def name_of(url: str) -> str:
    """One spelling for one node: http://HOST:PORT. ValueError if it is no node's address."""
    parts = urllib.parse.urlsplit(url if "//" in url else "http://" + url)
    host, port = (parts.hostname or "").lower().rstrip("."), (
        80 if parts.port is None else parts.port
    )
    if (
        parts.scheme != "http"
        or not host
        or not port
        or parts.username is not None
        or not host.isprintable()
        or " " in host
    ):
        raise ValueError("not a node's address (http://HOST:PORT)")
    with contextlib.suppress(ValueError):
        host = str(ipaddress.ip_address(host))
    host = "127.0.0.1" if host == "localhost" else host
    return f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}"


def _held(name: str) -> tuple:
    """(secret, use) for the node of that name, or None."""
    if name in SECRETS:
        return SECRETS[name], line.WALLET
    return (PEER_SECRETS[name], line.FRIEND) if name in PEER_SECRETS else None


def _plain(place: tuple) -> tuple:
    """An address in one spelling (IPv4 may come as IPv6; a link-local one means something on one
    link only)."""
    address = ipaddress.ip_address(place[0].partition("%")[0])
    link = place[3] if len(place) > 3 and address.is_link_local else 0
    return str(getattr(address, "ipv4_mapped", None) or address), place[1], link


def _proved(name: str, place: tuple) -> None:
    """That node was met there, and showed its secret. (One place of each
    kind for each name: where it was before may be anybody by now.)"""
    place = _plain(place)
    with _sides_lock:
        for old in [
            p for p, n in _proven.items() if n == name and (":" in p[0]) == (":" in place[0])
        ]:
            del _proven[old]
        _proven[place] = name


SMALL = 64 * 1024  # bytes of an answer that is an error, or says how a node is


def http_json(
    method: str, url: str, payload=None, limit: float = None, most: int = MAX_BODY, connected=None
):
    """One JSON request, limited in size and in total time from connecting
    to the last byte, never redirected. Returns (status, object). Raises
    OSError or ValueError. `limit` shortens the time allowed, in seconds,
    and `most` is the largest answer read, in bytes. `connected()` is called
    once the other side is there and before anything is sent to it, and may
    raise to prevent that.

    The time limit is enforced by a watchdog that closes the connection.

    To a node that is in SECRETS nothing is said but on a closed line (see
    line.py), and nothing is taken from it otherwise. That is decided here,
    where every question passes, by the node's name in one spelling, or else
    because such a node has shown its secret at the address that was reached
    (it may be met there under another name). Not by looking names up: whoever answers that
    could make anybody pass for it. And never by what the other side does: there is no going
    back to a plain connection, for somebody on the way could bring that
    about. If this machine's own OpenSSL cannot do it, nothing is asked,
    unless the user said that others may read (OPEN_LINE). Then each answer
    must be proven, errors too.
    """
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "http" or not parts.hostname:
        raise ValueError("only http:// addresses are contacted")
    data = None if payload is None else json.dumps(payload).encode()
    path, ask = parts.path or "/", os.urandom(32)
    name = name_of(f"http://{parts.netloc}")
    allowed = HTTP_DEADLINE if limit is None else max(0.05, min(HTTP_DEADLINE, limit))
    deadline = time.monotonic() + allowed
    connection = http.client.HTTPConnection(
        parts.hostname, parts.port or 80, timeout=min(HTTP_TIMEOUT, allowed)
    )
    watchdog = None
    try:
        try:
            connection.connect()
            place = connection.sock.getpeername()
        except OSError as error:
            raise NotConnected(*error.args) from None
        watchdog = threading.Timer(allowed, _cutter(connection.sock))
        watchdog.daemon = True
        watchdog.start()
        held = _held(name)
        if not held:
            name = _proven.get(_plain(place), "")
            held = _held(name)
        secret, use = held or (None, None)
        closed = held is not None and (not OPEN_LINE or use != line.WALLET or line.available())
        if closed:
            try:
                connection.sock = line.Closed(connection.sock, _side(held))
            except OSError as error:
                if not line.available():
                    raise NoLine(
                        f"this machine cannot close a line now, so nothing was asked ({error}). If "
                        "OpenSSL's library (libssl) is missing here for good, --open-line asks "
                        "all the same: others can read then, but not change"
                    ) from None
                raise NoLine(
                    "it did not prove that it is your node, so nothing was asked. It may be busy, "
                    "of an older release, or started without --answer-secret (or with another), "
                    f"or somebody is between you and it ({error})"
                ) from None
            _proved(name, place)
        if connected is not None:
            connected()
        # Named by address, not by whatever name led here: servers refuse names.
        address, port = place[:2]
        connection.request(
            method,
            path,
            body=data,
            headers={
                "Host": f"[{address}]:{port}" if ":" in address else f"{address}:{port}",
                "Content-Type": "application/json",
                "Connection": "close",
                **({ASK: ask.hex()} if secret and not closed else {}),
            },
        )
        response = connection.getresponse()
        status, raw = response.status, _read_all(
            response, deadline, most if response.status < 400 else min(most, SMALL)
        )
    except http.client.HTTPException:
        raise OSError("peer did not speak HTTP") from None
    finally:
        if watchdog:
            watchdog.cancel()
        connection.close()
    if time.monotonic() > deadline:
        raise OSError("peer too slow")
    if (
        secret
        and not closed
        and not hmac.compare_digest(
            proof_of_answer(secret, ask, method, path, data or b"", status, raw).encode(),
            (response.getheader(PROOF) or "").encode(errors="replace"),
        )
    ):
        raise Unproven(
            "it did not prove that it is your node. It may be busy or have been started without "
            "--answer-secret (or with another), or somebody between you and it changed what it said"
        )
    if status >= 500 and not raw:
        return status, {}  # too busy even to say so (see _Server.process_request)
    obj = parse_json(raw)
    if not isinstance(obj, dict):
        raise ValueError("response is not an object")
    return status, obj


# ---- taking turns ------------------------------------------------------------


class Turns:
    """A place for one at a time, given in rotation to the names that wait
    for it, however many wait under each. (A semaphore goes to whoever is
    quickest, which is whoever has the most threads.)"""

    def __init__(self):
        self._lock = threading.Lock()
        self._taken = False
        self._waiting = OrderedDict()  # name -> events of those who wait, next name first

    def enter(self, name: str, wait: float) -> bool:
        with self._lock:
            if not self._taken:
                self._taken = True
                return True
            if sum(map(len, self._waiting.values())) >= LANE_MOST:
                # Whoever waits holds one of the node's connections. So one of those with the most
                # waiting gives way.
                most = max(map(len, self._waiting.values()))
                if len(self._waiting.get(name, ())) >= most:
                    return False
                other = random.choice(
                    [n for n, events in self._waiting.items() if len(events) == most]
                )
                gone = self._waiting[other].pop()
                if not self._waiting[other]:
                    del self._waiting[other]
                gone.given_way = True
                gone.set()
            mine = threading.Event()
            self._waiting.setdefault(name, deque()).append(mine)
        if mine.wait(wait):
            return not getattr(mine, "given_way", False)
        with self._lock:
            if mine.is_set():  # its turn came at the last moment
                return not getattr(mine, "given_way", False)
            self._waiting[name].remove(mine)
            if not self._waiting[name]:
                del self._waiting[name]
            return False

    def leave(self) -> None:
        with self._lock:
            if not self._waiting:
                self._taken = False
                return
            name, events = self._waiting.popitem(last=False)
            events.popleft().set()  # handed over: nobody can step in between
            if events:
                self._waiting[name] = events


# ---- one queue per peer ----------------------------------------------------


class Outbox:
    """What is waiting to be sent to one peer, sent in order by one thread.

    A thread per message parked one thread for every payment as long as the
    peer stalled, without limit, and let messages overtake each other (a
    peer refuses a payment whose predecessor it lacks). Here a stalled peer
    costs one thread and a bounded queue: the oldest payments fall out of
    it, and are offered again later by the node's re-send.
    """

    def __init__(self, url: str, apart=None):
        """`apart()` is called when the peer has no place for a block of ours."""
        self.url, self._apart = url, apart
        self._blocks = deque(maxlen=OUTBOX_BLOCKS)
        self._payments = deque(maxlen=OUTBOX_PAYMENTS)
        self._votes = deque(maxlen=OUTBOX_BLOCKS)  # of notaries: they must not push a block out
        self._changed = threading.Condition()
        self._running = False
        self._closed = False
        self._sending = 0

    def put(self, path: str, payload: dict) -> None:
        with self._changed:
            if self._closed:
                return
            {"/tx": self._payments, "/block": self._blocks}.get(path, self._votes).append(
                (path, payload)
            )
            if not self._running:
                threading.Thread(target=self._work, daemon=True).start()
                self._running = True  # only once it really runs: a failed start may be retried
            self._changed.notify()

    def waiting(self) -> int:
        """How much is still to be sent, the message being sent included."""
        with self._changed:
            return len(self._blocks) + len(self._votes) + len(self._payments) + self._sending

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._blocks.clear()
            self._votes.clear()
            self._payments.clear()
            self._changed.notify()

    def _take(self) -> tuple:
        """(path, message, how many it counts for) of what is sent next."""
        return *(self._blocks or self._votes or self._payments).popleft(), 1

    def _give(self, path: str, payload) -> None:
        status, _ = http_json("POST", self.url + path, payload)
        if status == 409 and path == "/block" and self._apart:
            self._apart()

    def _work(self) -> None:
        while True:
            with self._changed:
                if not (self._blocks or self._votes or self._payments or self._closed):
                    self._changed.wait(OUTBOX_IDLE)
                if not (self._blocks or self._votes or self._payments):
                    self._running = False  # decided under the lock: no message can slip between
                    return
                path, payload, self._sending = self._take()
            try:
                self._give(path, payload)
            except (OSError, ValueError):
                pass
            with self._changed:
                self._sending = 0


# ---- requests in -----------------------------------------------------------


class _Place:
    """One connection being served."""

    def __init__(self, address: str, sock):
        self.address, self.sock = address, sock
        # since when it is the client that we wait for; None while we work
        self.waits_since = time.monotonic()


class _Server(ThreadingHTTPServer):
    """Serves at most MAX_CONNECTIONS requests at once, MAX_PER_ADDRESS from
    any one address, each within REQUEST_DEADLINE.

    None of that is enough against a few machines that open connections and
    then say one byte every few seconds: six of them held every place for as
    long as they liked. So when all places are taken, a newcomer gets that of
    whoever has kept us waiting longest, among those of the address with the
    most of them. An honest request is there in a fraction of a second, and
    whoever sends it has few; so it is not the one to go."""

    daemon_threads = True
    request_queue_size = 128  # a burst of honest connections is queued, not reset

    def __init__(self, *args, side: line.Side = None):
        super().__init__(*args)
        self._side = side
        self._places, self._places_lock = {}, threading.Lock()  # socket's id -> its place

    def handle_error(self, request, client_address):
        pass  # a broken connection is the client's business; nothing to print

    def _take_place(self, address: str, sock) -> bool:
        limit = MAX_FROM_HERE if address.startswith("127.") else MAX_PER_ADDRESS
        with self._places_lock:
            held = Counter(place.address for place in self._places.values())
            if held[address] >= limit:
                return False
            if len(self._places) >= MAX_CONNECTIONS:
                # (Looked at once: it may begin to work at any moment.)
                waits = {key: place.waits_since for key, place in self._places.items()}
                idle = [
                    (-held[place.address], waits[key], key)
                    for key, place in self._places.items()
                    if waits[key] is not None
                    and (held[place.address] > held[address] or place.address == address)
                ]
                if not idle:
                    return False
                # (its thread ends by itself, at once)
                _cutter(self._places.pop(min(idle)[2]).sock)()
            self._places[id(sock)] = _Place(address, sock)
            return True

    def _leave_place(self, sock) -> None:
        with self._places_lock:
            place = self._places.get(id(sock))
            if place is not None and place.sock is sock:
                del self._places[id(sock)]

    @contextlib.contextmanager
    def working(self, sock):
        """While this lasts, the client waits for us and not we for it."""
        place = self._places.get(id(getattr(sock, "under", sock)))
        if place is not None:
            place.waits_since = None
        try:
            yield
        finally:
            if place is not None:
                place.waits_since = time.monotonic()

    def process_request(self, request, client_address):
        if not self._take_place(client_address[0], request):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:  # no thread could be started: give the place back
            self._leave_place(request)
            raise

    def finish_request(self, request, client_address):
        """Plain or on a closed line: the first byte tells."""
        request.settimeout(HTTP_TIMEOUT)
        if request.recv(1, socket.MSG_PEEK) != bytes([line.HELLO]):
            return super().finish_request(request, client_address)
        if self._side is None:
            return
        closed = line.Closed(request, self._side)
        try:
            super().finish_request(closed, client_address)
        finally:
            closed.drop()

    def process_request_thread(self, request, client_address):
        watchdog = threading.Timer(REQUEST_DEADLINE, _cutter(request))
        watchdog.daemon = True
        try:
            watchdog.start()
            super().process_request_thread(request, client_address)
        finally:
            watchdog.cancel()
            self._leave_place(request)


class _Headers:
    """Reads lines from a request up to MAX_HEADER_BYTES in all, then
    nothing, and `overrun` is set. (The library allows a hundred headers of
    64 kB each.) The caller MUST refuse an overrun request: to the library
    it looks like one whose headers simply end there, and whatever came
    after, such as the header that gives a web page away, goes unseen."""

    def __init__(self, stream):
        self._stream, self._left = stream, MAX_HEADER_BYTES

    def readline(self, limit=-1):
        line = self._stream.readline(min(limit, self._left + 1) if limit >= 0 else self._left + 1)
        self._left -= len(line)
        return line if self._left >= 0 else b""

    @property
    def overrun(self) -> bool:
        return self._left < 0

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _names_this_machine(host: str) -> bool:
    """True if a request's Host is a plain address, or localhost. A web page
    can be made to look as if it came from our own address by a name whose
    meaning its owner changes; then only the name in Host gives it away."""
    name = host.rsplit(":", 1)[0].strip("[]")
    if name == "localhost":
        return True
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def make_server(host: str, port: int, on_get, on_post, secret: bytes = None, others=()) -> _Server:
    """A server answering GET with `on_get(path)` and POST with
    `on_post(path, object, client's address)`, both returning (status, object).
    With `secret`, or one of `others`, whoever has it too can speak on a closed
    line, and whoever asks for a proof by `secret` gets one with the answer."""

    class Handler(BaseHTTPRequestHandler):
        timeout, sent = HTTP_TIMEOUT, b""

        def setup(self):
            super().setup()
            self.rfile = _Headers(self.rfile)

        def parse_request(self):
            good = super().parse_request()
            if good and self.rfile.overrun:
                self.send_error(431)
                return False
            return good

        def log_message(self, *args):
            pass

        def _reply(self, status: int, obj: dict) -> None:
            raw = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            ask = self.headers.get(ASK, "")
            if secret and re.fullmatch("[0-9a-f]{64}", ask):
                self.send_header(
                    PROOF,
                    proof_of_answer(
                        secret, bytes.fromhex(ask), self.command, self.path, self.sent, status, raw
                    ),
                )
            try:
                self.end_headers()
                self.wfile.write(raw)
            except OSError:  # the client left, or was cut off for being slow
                self.close_connection = True

        def _from_a_web_page(self) -> bool:
            """Browsers name the page a request comes from. No wallet or
            node does. A page the owner happens to visit must not be able
            to talk to the node on their machine."""
            return "Origin" in self.headers or "Sec-Fetch-Site" in self.headers

        def _answer(self, work) -> None:
            if self._from_a_web_page() or not _names_this_machine(
                self.headers.get("Host", "localhost")
            ):
                return self._reply(403, {"error": "requests from web pages are not served"})
            try:
                status, obj = work()
            except (ValueError, KeyError, IndexError, TypeError):  # includes DecodeError
                status, obj = 400, {"error": "bad request"}
            except OSError:
                self.close_connection = True
                return
            except Exception:  # a request must never take a thread down with it
                status, obj = 500, {"error": "internal error"}
            self._reply(status, obj)

        def do_GET(self):
            def work():
                with self.server.working(self.request):
                    return on_get(self.path)

            self._answer(work)

        def do_POST(self):
            self._answer(self._post)

        def _post(self) -> tuple:
            length = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= length <= MAX_BODY:
                return 413, {"error": "body too large"}
            deadline, parts, got = time.monotonic() + BODY_DEADLINE, [], 0
            while got < length:
                chunk = (
                    self.rfile.read1(min(65536, length - got))
                    if time.monotonic() <= deadline
                    else b""
                )
                if not chunk:
                    self.close_connection = True
                    return 408, {"error": "body too slow"}
                parts.append(chunk)
                got += len(chunk)
            self.sent = b"".join(parts)
            with self.server.working(self.request):
                return on_post(self.path, parse_json(self.sent), self.client_address[0])

    held = [(s, line.WALLET) for s in (secret,) if s] + [(s, line.FRIEND) for s in others]
    return _Server(
        (host, port),
        Handler,
        side=line.Side(True, lambda: held) if held and line.available() else None,
    )
