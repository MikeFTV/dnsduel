"""Tiny UDP DNS servers on 127.0.0.1 for tests."""

import socket
import struct
import threading
import zlib


def honest_ip(domain: str) -> str:
    n = zlib.crc32(domain.encode())
    return "93.184.%d.%d" % ((n >> 8) % 250 + 1, n % 250 + 1)


class FakeServer:
    """mode: 'honest', 'zero' (answers 0.0.0.0), 'nx' (NXDOMAIN), 'nodata' (NOERROR, no answer) or 'mute'."""

    def __init__(self, mode: str):
        self.mode = mode
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()
        self.sock.close()

    def _loop(self):
        while not self._stop.is_set():
            try:
                data, peer = self.sock.recvfrom(512)
            except socket.timeout:
                continue
            except OSError:
                return
            if self.mode == "mute":
                continue
            self.sock.sendto(self._answer(data), peer)

    def _answer(self, query: bytes) -> bytes:
        qid = query[:2]
        question = query[12:]
        end = question.index(b"\x00") + 5
        question = question[:end]
        labels, i = [], 0
        while question[i]:
            labels.append(question[i + 1:i + 1 + question[i]].decode())
            i += question[i] + 1
        domain = ".".join(labels)
        if self.mode == "nx":
            return qid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0) + question
        if self.mode == "nodata":
            return qid + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + question
        ip = "0.0.0.0" if self.mode == "zero" else honest_ip(domain)
        rdata = bytes(int(x) for x in ip.split("."))
        # answer name is a compression pointer to the question at offset 12
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rdata
        return qid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0) + question + answer
