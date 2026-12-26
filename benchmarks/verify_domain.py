"""Time verify_domain in the current checkout with offline DNS/TLS delays."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from importlib import import_module
import json
import math
import os
from pathlib import Path
import statistics
import sys
import threading
from time import perf_counter, sleep

sys.path.insert(0, str(Path.cwd()))
from tests.test_wave2 import ARGS, dns, tls, payment, request
from server.app import SubcentServerApp, create_http_server
from server.ledger import ClearingLedger
from server._valun_loader import KeyPair

domain_tool = import_module("server.tools.verify_domain")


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
    parser.add_argument("--clients", type=int, default=1)
    parser.add_argument("--count", type=int, default=40, help="timed calls per client")
    parser.add_argument("--dns-ms", type=float, default=10)
    parser.add_argument("--tls-ms", type=float, default=10)
    parser.add_argument("--http", action="store_true", help="time pre-signed requests over loopback")
    args = parser.parse_args()
    if args.http and args.clients != 1:
        parser.error("HTTP mode measures one client")
    if min(args.clients, args.count) < 1 or min(args.dns_ms, args.tls_ms) < 0:
        parser.error("clients and count must be positive and delays nonnegative")

    sample = ARGS["verify_domain"]
    expected = domain_tool.verify_domain(sample, dns_transport=dns, tls_probe_fn=tls)
    lock = threading.Lock()
    active = peak = requests = probes = 0

    def exchange(query, ip, tcp, deadline):
        nonlocal active, peak, requests
        name = "_dmarc.example.org" if b"_dmarc" in query else "example.org"
        kind = int.from_bytes(query[-4:-2])
        with lock:
            requests += 1
            active += 1
            peak = max(peak, active)
        try:
            if args.dns_ms:
                sleep(args.dns_ms / 1000)
            return dns(query, name, kind)
        finally:
            with lock:
                active -= 1

    def probe(domain, ip, timeout):
        nonlocal probes
        with lock:
            probes += 1
        if args.tls_ms:
            sleep(args.tls_ms / 1000)
        return tls(domain, ip, timeout)

    def client(count):
        times = []
        for _ in range(count):
            start = perf_counter()
            result = domain_tool.verify_domain(sample, tls_probe_fn=probe)
            times.append(1000 * (perf_counter() - start))
            if result != expected:
                raise AssertionError("result differs from serial fixture")
        return times

    os.environ["VALUN_DNS_SERVERS"] = "1.1.1.1"
    domain_tool._exchange = exchange  # keep query generation, parsing and schema checks
    if args.http:
        with ClearingLedger(":memory:", benchmark_pubkeys=()) as ledger:
            app = SubcentServerApp(ledger, tls_probe_fn=probe, ln_backend=object(), btc_usd_price=100000)
            spec = app.tools["verify_domain"]
            payer = KeyPair.generate()
            headers = [payment(app, payer, "valun_tab", f"bench-{i}", 1, spec)
                       for i in range(args.count + 3)]
            times = []
            with create_http_server(app, port=0) as server:
                thread = threading.Thread(target=server.serve_forever, args=(.01,))
                thread.start()
                try:
                    for i, hdr in enumerate(headers):
                        if i == 3:
                            peak = requests = probes = 0
                        start = perf_counter()
                        status, h, result = request(server, spec.path, sample, hdr)
                        dt = perf_counter() - start
                        if status != 200 or not h["X-Valun-Proof"] or result != expected:
                            raise AssertionError("unexpected signed response")
                        if i >= 3:
                            times.append(1000 * dt)
                finally:
                    server.shutdown()
                    thread.join()
            assert ledger.get_stats()["gross_micro_calls"] == len(headers)
            times.sort()
            elapsed = sum(times) / 1000
    else:
        with ThreadPoolExecutor(args.clients) as clients:
            list(clients.map(client, [1] * args.clients))
            peak = requests = probes = 0
            start = perf_counter()
            results = list(clients.map(client, [args.count] * args.clients))
            elapsed = perf_counter() - start
        times = sorted(t for group in results for t in group)
    n = len(times)
    if active or requests != n * 5 or probes != n:
        raise AssertionError("unexpected DNS/TLS call counts")
    print(json.dumps({
        **vars(args), "samples": n, "p50_ms": round(statistics.median(times), 3),
        "p95_ms": round(times[math.ceil(0.95 * n) - 1], 3),
        "calls_per_sec": round(n / elapsed, 2), "peak_rss_mib": round(peak_rss_mib(), 2),
        "peak_dns": peak,
    }))


if __name__ == "__main__":
    main()
