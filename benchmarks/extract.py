"""Time full extraction with bounded, offline bodies. Run from the checkout under test."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import math
from pathlib import Path
import statistics
import sys
import threading
from time import perf_counter
import tracemalloc

sys.path.insert(0, str(Path.cwd()))
from server.app import ClearingLedger, SubcentServerApp, create_http_server
from server.tools.extract import _normalize, extract
from tests.test_wave2 import ARGS, KeyPair, payment, request


LINES = {
    "list": b"apple\npear\ncherry\n",
    "prose": b"A journey of a thousand miles begins with a single step.\n",
    "long": b"The quick brown fox jumps over the lazy dog. ",
    "wide": "\u754c books \U0001f4d7, reading in the sun\n".encode(),
    "dense": b"    word       \t \t   \n",
    "small": b"Hello world.\n",
    "html": b"<p>Hello world.</p>\n",
}


def peak_rss_mib():
    if sys.platform == "win32":
        import ctypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_uint32), ("faults", ctypes.c_uint32),
                ("peak", ctypes.c_size_t), ("other", ctypes.c_size_t * 7),
            ]

        counts = Counters()
        counts.cb = ctypes.sizeof(counts)
        if not ctypes.windll.psapi.GetProcessMemoryInfo(
            ctypes.c_void_p(-1), ctypes.byref(counts), counts.cb
        ):
            raise ctypes.WinError()
        return counts.peak / 2**20
    import resource
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (
        2**20 if sys.platform == "darwin" else 1024
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=LINES, default="prose")
    parser.add_argument("--count", type=int, default=60, help="measured calls per client")
    parser.add_argument("--clients", type=int, default=1)
    parser.add_argument("--http", action="store_true", help="time pre-signed requests over loopback")
    args = parser.parse_args()
    if min(args.clients, args.count) < 1 or (args.http and args.clients != 1):
        parser.error("use positive counts and one client for HTTP")
    line = LINES[args.case]
    size = 4096 if args.case in ("small", "html") else 1048576
    body = line * (size // len(line))
    mime = "text/html" if args.case == "html" else "text/plain"
    hooks = dict(resolver=lambda *_: ["1.1.1.1"],
                 connect_fn=lambda *_: (200, {"Content-Type": mime}, body))
    sample = ARGS["extract"]
    expected = extract(sample, **hooks)

    def timed_client(count):
        times = []
        for _ in range(count):
            start = perf_counter()
            result = extract(sample, **hooks)
            times.append((perf_counter() - start) * 1000)
            assert result == expected
        return times

    if args.http:
        with ClearingLedger(":memory:", benchmark_pubkeys=()) as ledger:
            app = SubcentServerApp(ledger, **hooks, ln_backend=object(), btc_usd_price=100000)
            spec = app.tools["extract"]
            payer = KeyPair.generate()
            headers = [payment(app, payer, "valun_tab", f"bench-{i}", 1, spec)
                       for i in range(args.count + 3)]
            times = []
            with create_http_server(app, port=0) as server:
                thread = threading.Thread(target=server.serve_forever, args=(.01,))
                thread.start()
                try:
                    for hdr in headers:
                        start = perf_counter()
                        status, h, result = request(server, spec.path, sample, hdr)
                        times.append((perf_counter() - start) * 1000)
                        assert status == 200 and h["X-Valun-Proof"] and result == expected
                finally:
                    server.shutdown()
                    thread.join()
            assert ledger.get_stats()["gross_micro_calls"] == len(headers)
        times = times[3:]
        elapsed = sum(times) / 1000
    else:
        with ThreadPoolExecutor(args.clients) as pool:
            list(pool.map(timed_client, [3] * args.clients))
            start = perf_counter()
            batches = list(pool.map(timed_client, [args.count] * args.clients))
            elapsed = perf_counter() - start
            times = [dt for batch in batches for dt in batch]
    peak = peak_rss_mib()
    tracemalloc.start()
    extract(sample, **hooks)
    _, allocated = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    if mime == "text/plain":
        full = _normalize(body.decode())
        assert expected["markdown"] == full[:20000]
        assert expected["truncated"] == (len(full) > 20000)
    n = len(times)
    print(json.dumps({
        **vars(args), "size_bytes": len(body), "samples": n, "tool_alloc_peak_bytes": allocated,
        "p50_ms": round(statistics.median(times), 4),
        "p95_ms": round(sorted(times)[math.ceil(.95 * n) - 1], 4),
        "calls_per_sec": round(n / elapsed, 2), "peak_rss_mib": round(peak, 2),
    }))


if __name__ == "__main__":
    main()
