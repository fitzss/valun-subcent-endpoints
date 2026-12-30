"""Time 64 overlapping safe_https_fetch calls with real default trust stores.

Run this same file twice, with --root pointing to each checkout. DNS, TCP
and TLS handshakes are synthetic. No connection leaves this process.
"""

import argparse
import io
import os
import socket
import ssl
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

CLIENTS = 64


class FakeSocket:
    host: str

    def __init__(self, family, kind):
        assert (family, kind) == (socket.AF_INET, socket.SOCK_STREAM)
        self.wire = io.BytesIO(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.wire.close()

    def settimeout(self, timeout):
        assert 0 < timeout <= 8

    def connect(self, address):
        self.peer = address

    def sendall(self, data):
        assert f"\r\nHost: {self.host}\r\n".encode() in data

    def recv_into(self, buf):
        return self.wire.readinto(buf)


def run_burst(ssrf, *, fail_one=False):
    start = threading.Barrier(CLIENTS, timeout=30)
    handshake = threading.Barrier(CLIENTS, timeout=30)
    sockets = []
    created = 0
    lock = threading.Lock()
    default = ssl.create_default_context

    def create():
        nonlocal created
        with lock:
            created += 1
        return default()

    def wrap(context, tcp, *, server_hostname, suppress_ragged_eofs):
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        assert suppress_ragged_eofs is False
        tcp.host = server_hostname
        assert tcp.peer == (f"1.1.1.{server_hostname.split('.')[0]}", 443)
        with lock:
            sockets.append(tcp)
        handshake.wait()
        if fail_one and server_hostname == "1.example.org":
            raise ssl.SSLCertVerificationError("synthetic failure")
        return tcp

    def fetch(i):
        def resolve(host, port):
            assert (host, port) == (f"{i}.example.org", 443)
            return [f"1.1.1.{i}"]

        start.wait()
        try:
            response = ssrf.safe_https_fetch(f"https://{i}.example.org/", resolver=resolve)
        except ssrf.SubcentError as error:
            assert fail_one and i == 1 and error.code == "E_UPSTREAM_FETCH_FAILED"
            return
        assert response["body"] == b"ok" and not (fail_one and i == 1)

    with (patch.object(socket, "socket", FakeSocket),
          patch.object(ssl, "create_default_context", create),
          patch.object(ssl.SSLContext, "wrap_socket", wrap),
          patch.dict(os.environ), ThreadPoolExecutor(max_workers=CLIENTS) as pool):
        os.environ.pop("SSLKEYLOGFILE", None)
        begin = time.perf_counter()
        list(pool.map(fetch, range(1, CLIENTS + 1)))
        elapsed = (time.perf_counter() - begin) * 1000
    assert len(set(sockets)) == CLIENTS and all(sock.wire.closed for sock in sockets)
    return created, elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--runs", type=int, default=7)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve()))
    from server import ssrf

    run_burst(ssrf)  # warm up
    samples = [run_burst(ssrf) for _ in range(args.runs)]
    print("contexts per burst:", [n for n, _ in samples])
    print("burst ms:", [round(ms, 2) for _, ms in samples])
    print("median ms:", round(statistics.median(ms for _, ms in samples), 2))


if __name__ == "__main__":
    main()
