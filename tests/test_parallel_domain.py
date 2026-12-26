"""Offline concurrency contracts for verify_domain. No external sockets."""
import threading
from importlib import import_module
from unittest.mock import Mock

import pytest

from server.errors import SubcentError
from test_wave2 import ARGS, dns, tls

domain = import_module("server.tools.verify_domain")
SAMPLE = ARGS["verify_domain"]
QUERIES = [("example.org", kind) for kind in (1, 28, 15, 16)] + [("_dmarc.example.org", 16)]


@pytest.fixture
def wire(monkeypatch):
    """Replace only the socket exchange, keeping production DNS parsing and retries."""
    monkeypatch.setenv("VALUN_DNS_SERVERS", "1.1.1.1")

    def install(handler):
        def exchange(query, ip, tcp, deadline):
            name = "_dmarc.example.org" if b"_dmarc" in query else "example.org"
            return handler(query, name, int.from_bytes(query[-4:-2]))

        monkeypatch.setattr(domain, "_exchange", exchange)

    return install


def test_parallel_dns_matches_serial_and_joins_before_tls(wire):
    expected = domain.verify_domain(SAMPLE, dns_transport=dns, tls_probe_fn=tls)
    caller = threading.current_thread()
    arrived = threading.Barrier(5, timeout=5)
    workers = {}

    def respond(query, name, kind):
        workers[name, kind] = threading.current_thread()
        arrived.wait()
        return dns(query, name, kind)

    def probe(*args):
        assert workers["example.org", 1] is caller
        assert len(set(workers.values())) == 5
        assert all(not t.is_alive() for t in workers.values() if t is not caller)
        return tls(*args)

    wire(respond)
    assert domain.verify_domain(SAMPLE, tls_probe_fn=probe) == expected


@pytest.mark.parametrize("injected", [True, False])
def test_injected_and_saturated_calls_stay_serial(wire, monkeypatch, injected):
    seen = []
    caller = threading.current_thread()

    def respond(query, name, kind):
        assert threading.current_thread() is caller
        seen.append((name, kind))
        return dns(query, name, kind)

    wire(respond)
    if not injected:
        monkeypatch.setattr(domain, "_DNS_BATCHES", threading.BoundedSemaphore(0))
    result = domain.verify_domain(SAMPLE, dns_transport=respond if injected else None, tls_probe_fn=tls)
    assert seen == QUERIES
    assert result["score"] == 100


@pytest.mark.parametrize("first_error", [1, 28])
def test_dns_error_precedence_cleanup_and_no_tls(wire, monkeypatch, first_error):
    gate = threading.BoundedSemaphore(1)
    monkeypatch.setattr(domain, "_DNS_BATCHES", gate)
    later_error = threading.Event()
    workers = {}
    probe = Mock()

    def respond(query, name, kind):
        workers[name, kind] = threading.current_thread()
        if kind == 15:
            later_error.set()
            raise SubcentError("E_SSRF_BLOCKED", "fixture")
        if kind == first_error:
            assert later_error.wait(5)
            raise OSError("fixture")
        return dns(query, name, kind)

    wire(respond)
    with pytest.raises(SubcentError, match="E_UPSTREAM_FETCH_FAILED"):
        domain.verify_domain(SAMPLE, tls_probe_fn=probe)
    probe.assert_not_called()
    assert set(workers) == set(QUERIES)
    assert all(not t.is_alive() for t in workers.values() if t is not threading.current_thread())
    assert gate.acquire(blocking=False)
    gate.release()
