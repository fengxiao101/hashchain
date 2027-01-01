"""A bad line between two nodes, for tests and for `bench/lines.py`."""

import random
import socket
import threading
import time
from collections import Counter

CARRIED = Counter()  # bytes, by what was asked for


class Line:
    """From one node to another: a relay with a delay, a width and a temper."""

    def __init__(self, to: int, delay: float, width: float, lost: float):
        self.to, self.delay, self.width, self.lost, self.cut, self.carried = (
            to,
            delay,
            width,
            lost,
            False,
            0,
        )
        self.rng = random.Random(to)
        self.server = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.url = f"http://127.0.0.1:{self.server.getsockname()[1]}"
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                near, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.join, args=(near,), daemon=True).start()

    def join(self, near):
        # Lost at once, or after some bytes: in the middle of a block.
        left = [self.rng.randrange(1, 200_000) if self.rng.random() < self.lost else 10**12]
        try:
            time.sleep(self.delay)
            far = socket.create_connection(("127.0.0.1", self.to), timeout=30)
        except OSError:
            near.close()
            return
        asked = []  # what the request is for: the answer counts for it too
        ends = [
            threading.Thread(target=self.pump, args=(*way, left, kind, asked), daemon=True)
            for way, kind in (((near, far), asked), ((far, near), None))
        ]
        for end in ends:
            end.start()
        for end in ends:
            end.join()
        near.close()
        far.close()

    def pump(self, source, target, left, kind, asked):
        try:
            first = True
            while True:
                data = source.recv(4096)
                if first and kind is not None:
                    kind.append(
                        "/".join(
                            data.split(b" ")[1]
                            .decode()
                            .split("/")[: 3 if b"/block/" in data[:40] else 2]
                        )
                    )
                if first:
                    time.sleep(self.delay)
                    first = False
                left[0] -= len(data)
                if self.cut or left[0] < 0:
                    raise OSError("the line broke")
                if not data:
                    target.shutdown(socket.SHUT_WR)
                    return
                time.sleep(len(data) / self.width)
                self.carried += len(data)
                CARRIED[(kind or asked or ["?"])[0]] += len(data)
                target.sendall(data)
        except OSError:
            for end in (source, target):
                try:
                    end.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
