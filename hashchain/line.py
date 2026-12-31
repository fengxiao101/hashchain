"""A line that nobody on the way can read or change: TLS 1.3, by the same
OpenSSL that checks signatures, called as a library.

No cryptography here. What is chosen here, and why:

- Both sides are proven by a secret that they share (a file made by
  `node-secret`), and by nothing else. There are no certificates, and no
  signatures. A client that is content with TLS alone would also take a server
  that passes over the secret and shows some certificate. So after the
  handshake it is asked whether the secret was used, on both sides.
- One version, one cipher, one key exchange (X25519MLKEM768), so there is
  nothing that somebody on the way could talk the two down to.
- No tickets, no sessions kept, no early data: each connection stands alone, and
  an old one said again is worth nothing.

The TLS works on memory. Sockets, time limits and places stay with whoever
uses it (net.py). Pointers are handled here, and a slip is a crash and no
error: so each is made, used and given back in this file only.
"""

import ctypes
import hashlib
import hmac
import io
import os
import subprocess
import sys
import threading
from ctypes import CFUNCTYPE, c_char_p, c_int, c_long, c_size_t, c_uint, c_uint64, c_void_p

HELLO = 0x16                    # the first byte of every TLS connection, and of no HTTP request
CHUNK = 16384                   # the most that one record holds
MOST_IDLE = 4 * 65536           # bytes that may come without a word in them: a handshake is some 3,000
_CIPHER, _GROUP = b"TLS_CHACHA20_POLY1305_SHA256", b"X25519MLKEM768"
# From openssl/ssl.h of 3.6
_MODE, _CACHE, _GROUPS, _LOWEST, _HIGHEST, _TLS13 = 33, 44, 92, 123, 124, 0x0304
_NO_TICKET, _VERIFY_PEER = 1 << 14, 1
_WANT_READ, _ZERO_RETURN = 2, 6

_ClientAsks = CFUNCTYPE(c_uint, c_void_p, c_void_p, c_void_p, c_uint, c_void_p, c_uint)
_ServerAsks = CFUNCTYPE(c_uint, c_void_p, c_char_p, c_void_p, c_uint)


class LineError(OSError):
    """The line is not to be had, or is no good any more."""


WALLET, FRIEND = b"a wallet and its node", b"two nodes"         # what a line is for


def key_of(secret: bytes, use: bytes) -> tuple:
    """(name, key): what a secret means here. The key is one of its own, not
    the one that proves answers, and another for each use, so that nobody can
    lead a wallet to a friend's node. The name tells nothing of either."""
    key = hmac.digest(secret, b"hashchain: key of a line, 1: " + use, hashlib.sha256)
    return hmac.digest(secret, b"hashchain: name of a line, 1: " + use, hashlib.sha256)[:16].hex().encode(), key


class _Library:
    def __init__(self, ssl_path: str, crypto_path: str, version: str):
        """Raises OSError or AttributeError if this is not that OpenSSL."""
        crypto, self.ssl = ctypes.CDLL(crypto_path), ctypes.CDLL(ssl_path)
        ssl = self.ssl
        for lib, name, result, *takes in (
                (crypto, "OpenSSL_version", c_char_p, c_int),
                (crypto, "BIO_s_mem", c_void_p),
                (crypto, "BIO_new", c_void_p, c_void_p),
                (crypto, "BIO_free", c_int, c_void_p),
                (crypto, "BIO_read", c_int, c_void_p, c_void_p, c_int),
                (crypto, "BIO_write", c_int, c_void_p, c_char_p, c_int),
                (crypto, "ERR_clear_error", None),
                (ssl, "TLS_client_method", c_void_p),
                (ssl, "TLS_server_method", c_void_p),
                (ssl, "SSL_CTX_new", c_void_p, c_void_p),
                (ssl, "SSL_CTX_ctrl", c_long, c_void_p, c_int, c_long, c_void_p),
                (ssl, "SSL_CTX_set_options", c_uint64, c_void_p, c_uint64),
                (ssl, "SSL_CTX_set_num_tickets", c_int, c_void_p, c_size_t),
                (ssl, "SSL_CTX_set_ciphersuites", c_int, c_void_p, c_char_p),
                (ssl, "SSL_CTX_set_verify", None, c_void_p, c_int, c_void_p),
                (ssl, "SSL_CTX_set_psk_client_callback", None, c_void_p, _ClientAsks),
                (ssl, "SSL_CTX_set_psk_server_callback", None, c_void_p, _ServerAsks),
                (ssl, "SSL_new", c_void_p, c_void_p),
                (ssl, "SSL_free", None, c_void_p),
                (ssl, "SSL_set_bio", None, c_void_p, c_void_p, c_void_p),
                (ssl, "SSL_set_connect_state", None, c_void_p),
                (ssl, "SSL_set_accept_state", None, c_void_p),
                (ssl, "SSL_do_handshake", c_int, c_void_p),
                (ssl, "SSL_get_error", c_int, c_void_p, c_int),
                (ssl, "SSL_read", c_int, c_void_p, c_void_p, c_int),
                (ssl, "SSL_write", c_int, c_void_p, c_char_p, c_int),
                (ssl, "SSL_shutdown", c_int, c_void_p),
                (ssl, "SSL_session_reused", c_int, c_void_p),
                (ssl, "SSL_get_client_random", c_size_t, c_void_p, c_void_p, c_size_t),
                (ssl, "SSL_get_version", c_char_p, c_void_p),
                (ssl, "SSL_get0_group_name", c_char_p, c_void_p)):
            function = getattr(lib, name)
            function.restype, function.argtypes = result, takes
            setattr(self, name, function)
        if self.OpenSSL_version(0).decode() != version:
            raise OSError("another version than the program")

    def greeting(self, ssl) -> bytes:
        """The 32 random bytes that the client of that line chose for it."""
        space = ctypes.create_string_buffer(32)
        return space.raw if self.SSL_get_client_random(ssl, space, 32) == 32 else b""

    def context(self, server: bool, asks):
        """What all lines of one side have in common. `asks`: the callback
        that gives the key; whoever calls keeps it for as long as this."""
        ctx = self.SSL_CTX_new(self.TLS_server_method() if server else self.TLS_client_method())
        if not ctx:
            raise LineError("OpenSSL gives no TLS")
        groups = ctypes.create_string_buffer(_GROUP)
        good = self.SSL_CTX_ctrl(ctx, _LOWEST, _TLS13, None) == 1 and self.SSL_CTX_ctrl(ctx, _HIGHEST, _TLS13, None) == 1 \
            and self.SSL_CTX_ctrl(ctx, _GROUPS, 0, ctypes.cast(groups, c_void_p)) == 1 \
            and self.SSL_CTX_set_ciphersuites(ctx, _CIPHER) == 1 and self.SSL_CTX_set_num_tickets(ctx, 0) == 1
        if not good:
            raise LineError("this OpenSSL cannot make such a line")
        self.SSL_CTX_ctrl(ctx, _CACHE, 0, None)
        self.SSL_CTX_set_options(ctx, _NO_TICKET)
        if server:
            self.SSL_CTX_set_psk_server_callback(ctx, asks)
        else:
            self.SSL_CTX_set_verify(ctx, _VERIFY_PEER, None)    # (no certificate is good: none is trusted here)
            self.SSL_CTX_set_psk_client_callback(ctx, asks)
        return ctx


_loaded, _loading = {}, threading.Lock()


def _library():
    """OpenSSL's TLS, of the same version as the program that signs. Or LineError."""
    from . import sig
    try:
        path = sig.openssl()
        with _loading:
            if path not in _loaded:
                version = sig.openssl_version(path)
                if not version:             # (this once: it is not kept)
                    raise LineError("OpenSSL did not say which version it is")
                _loaded[path] = _beside(path, version)
            found = _loaded[path]
    except (sig.SignatureError, OSError, subprocess.SubprocessError) as error:
        raise LineError(str(error)) from None
    if found is None:
        raise LineError("this machine has no OpenSSL library that can close a line")
    return found


def _beside(program: str, version: str):
    folder = os.path.join(os.path.dirname(os.path.dirname(os.path.realpath(program))), "lib")
    end, places = (".3.dylib", [folder]) if sys.platform == "darwin" else (".so.3", [folder + "64", folder, ""])
    for place in places:
        names = [os.path.join(place, name + end) for name in ("libssl", "libcrypto")]
        if place and not all(map(os.path.exists, names)):
            continue
        try:
            return _Library(*names, version)
        except (OSError, AttributeError):
            continue
    return None


def available() -> bool:
    try:
        _library()
    except LineError:
        return False
    return True


_ours = set()                   # the greetings of the lines to friends that this program is making or has now


class Side:
    """One end's part in all its lines. `secrets()`: those it shares, each
    with its use, asked anew for each connection. A client has exactly one."""

    def __init__(self, server: bool, secrets):
        self._lib, self.server = _library(), server
        self._stopped = threading.local()       # Ctrl-C while OpenSSL asked: for whoever called it

        def client(_ssl, _hint, name_to, name_room, key_to, key_room):
            try:
                name, key = key_of(*secrets()[0])
                if len(name) + 1 > name_room or len(key) > key_room:
                    return 0
                ctypes.memmove(name_to, name + b"\0", len(name) + 1)
                ctypes.memmove(key_to, key, len(key))
                return len(key)
            except BaseException as error:       # (nothing may come out of here into OpenSSL. No key, no line)
                self._stopped.by = error
                return 0

        def serve(ssl, name, key_to, key_room):
            try:
                for secret, use in secrets():
                    known, key = key_of(secret, use)
                    if hmac.compare_digest(known, name or b"") and len(key) <= key_room:
                        # Two nodes share one secret for both ways. So whoever is between can lead a node's line back to
                        # itself, and it would take itself for its friend. It is told by its own greeting.
                        if use == FRIEND and self._lib.greeting(ssl) in _ours:
                            return 0
                        ctypes.memmove(key_to, key, len(key))
                        return len(key)
            except BaseException as error:
                self._stopped.by = error
            return 0
        self._asks = _ServerAsks(serve) if server else _ClientAsks(client)      # (kept: OpenSSL has only its address)
        self._ctx = self._lib.context(server, self._asks)       # (never given back: there are as many as there are secrets)

    def stopped(self) -> None:
        """Raise what a callback could not."""
        error, self._stopped.by = getattr(self._stopped, "by", None), None
        if error is not None and not isinstance(error, Exception):
            raise error

    def line(self) -> "Line":
        return Line(self, self._lib, self._ctx, self.server)


class Line:
    """The TLS of one connection, on memory. For one thread at a time."""

    def __init__(self, side: Side, lib: _Library, ctx, server: bool):
        self._side = side           # (OpenSSL calls back into it: it must be there for as long as this is)
        self._ssl = None
        self._lib, self._ssl = lib, lib.SSL_new(ctx)
        if not self._ssl:
            raise LineError("no memory for a line")
        self._in, self._out = lib.BIO_new(lib.BIO_s_mem()), lib.BIO_new(lib.BIO_s_mem())
        if not self._in or not self._out:
            for bio in (self._in, self._out):
                if bio:
                    lib.BIO_free(bio)
            lib.SSL_free(self._ssl)
            self._ssl = None
            raise LineError("no memory for a line")
        lib.SSL_set_bio(self._ssl, self._in, self._out)         # (they belong to it from now on)
        (lib.SSL_set_accept_state if server else lib.SSL_set_connect_state)(self._ssl)
        self._greeting = None       # of a line to a friend, while it is there
        self.open = False           # whether both sides are proven
        self.ended = False          # whether the other side said that it says no more
        self._space = ctypes.create_string_buffer(CHUNK)

    def close(self) -> None:
        if self._greeting:
            _ours.discard(self._greeting)
            self._greeting = None
        if self._ssl:
            self._ssl = self._lib.SSL_free(self._ssl)       # (None)
        self.open = False

    __del__ = close

    def _check(self) -> None:
        if not self._ssl:
            raise LineError("the line is closed")
        self._lib.ERR_clear_error()

    def _failed(self, result: int) -> int:
        """What it was. Raises LineError if that ends the line."""
        why = self._lib.SSL_get_error(self._ssl, result)
        self._lib.ERR_clear_error()
        if why not in (_WANT_READ, _ZERO_RETURN):
            self.open = False
            raise LineError("the other side does not have the same secret, or somebody between changed what was said")
        return why

    def feed(self, data: bytes) -> None:
        """What came from the other side."""
        self._check()
        if data and self._lib.BIO_write(self._in, data, len(data)) != len(data):
            raise LineError("no memory for a line")

    def take(self) -> bytes:
        """What is to be sent to it now."""
        self._check()
        found = []
        while (n := self._lib.BIO_read(self._out, self._space, CHUNK)) > 0:
            found.append(self._space.raw[:n])
        return b"".join(found)

    def greet(self) -> bool:
        """One step of the handshake. Whether it is done."""
        self._check()
        result = self._lib.SSL_do_handshake(self._ssl)
        self._side.stopped()
        if not self._side.server and self._greeting is None:    # (chosen by now, and not sent yet)
            self._greeting = self._lib.greeting(self._ssl)
            _ours.add(self._greeting)
        if result != 1:
            if self._failed(result) == _ZERO_RETURN:
                raise LineError("the other side ended the line")
            return False
        if self._lib.SSL_session_reused(self._ssl) != 1:        # (so OpenSSL calls it when a secret was used, and no certificate)
            self.close()
            raise LineError("the other side did not show that it has the secret")
        if self._lib.SSL_get_version(self._ssl) != b"TLSv1.3" or self._lib.SSL_get0_group_name(self._ssl) != _GROUP:
            self.close()
            raise LineError("not the line that was asked for")
        self.open = True
        return True

    def read(self) -> bytes:
        """What the other side said, as far as it came whole. b"" if nothing more is here."""
        self._check()
        if not self.open:
            raise LineError("the line is not open")
        n = self._lib.SSL_read(self._ssl, self._space, CHUNK)
        if n > 0:
            return self._space.raw[:n]
        if self._failed(n) == _ZERO_RETURN:
            self.ended = True
        return b""

    def write(self, data: bytes) -> None:
        self._check()
        if not self.open:
            raise LineError("the line is not open")
        for at in range(0, len(data), CHUNK):
            part = data[at:at + CHUNK]
            if self._lib.SSL_write(self._ssl, part, len(part)) != len(part):
                self.open = False
                self._lib.ERR_clear_error()
                raise LineError("the line broke")

    def bye(self) -> None:
        """Say that no more comes, so that nobody can cut an answer short unseen."""
        self._check()
        if self.open:
            self._lib.SSL_shutdown(self._ssl)
            self._lib.ERR_clear_error()


class _Reader(io.RawIOBase):
    def __init__(self, sock):
        self._sock = sock

    def readable(self):
        return True

    def close(self):
        if not self.closed:
            super().close()
            self._sock.reader_gone()

    def readinto(self, into):
        return self._sock.recv_into(into)


class Closed:
    """A connected socket with a line on it: as much of a socket as HTTP needs."""

    def __init__(self, sock, side: Side):
        """Raises OSError if the other side does not have the secret."""
        self.under, self._line, self._left = sock, side.line(), b""
        self._readers, self._over = 0, False
        self._idle = 0                          # bytes that came since something was said in them
        try:
            while True:
                done = self._line.greet()
                self._flush()
                if done:
                    break
                self._more()
        except BaseException:
            try:                                # (so that the other side hears why)
                self._flush()
            except OSError:
                pass
            self._line.close()
            raise

    def _flush(self) -> None:
        data = self._line.take()
        if data:
            self.under.sendall(data)

    def _more(self) -> None:
        data = self.under.recv(65536)
        if not data:
            raise LineError("the line was cut")
        self._idle += len(data)
        if self._idle > MOST_IDLE:
            raise LineError("much came, and nothing was said")
        self._line.feed(data)

    def recv_into(self, into, *_) -> int:
        while not self._left:
            self._left = self._line.read()
            self._flush()                       # (TLS may have something to answer by itself)
            if self._left:
                self._idle = 0
                break
            if self._line.ended:
                return 0
            self._more()                        # (an end that was not said is a cut, and no end)
        n = min(len(into), len(self._left))
        into[:n], self._left = self._left[:n], self._left[n:]
        return n

    def sendall(self, data) -> None:
        self._line.write(bytes(data))
        self._flush()

    def makefile(self, mode="rb", *_, **__):
        if "r" not in mode or "b" not in mode:
            raise ValueError("only for reading")
        self._readers += 1
        return io.BufferedReader(_Reader(self), CHUNK)

    def drop(self) -> None:
        """Say good-bye, and give the line back. The socket stays with whoever made it."""
        self.end()
        self._line.close()

    def end(self) -> None:
        try:
            self._line.bye()
            self._flush()
        except OSError:
            pass

    def close(self) -> None:
        """As with a socket, that waits until nobody reads any more."""
        self._over = True
        if not self._readers:
            self.end()
            self._line.close()
            self.under.close()

    def reader_gone(self) -> None:
        self._readers -= 1
        if self._over:
            self.close()

    def __getattr__(self, name):
        return getattr(self.under, name)
