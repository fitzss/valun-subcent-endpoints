"""Context lifetime, per-request isolation, and failure handling without network I/O."""

from contextlib import ExitStack
from unittest.mock import Mock

import pytest

from scripts.bench_extract_tls import run_burst
from server import ssrf
from server.errors import SubcentError


@pytest.mark.parametrize("limit", [0, 1, 3])
def test_redirect_budget_counts_only_followed_redirects(limit):
    dial = Mock(return_value=(302, {"Location": "/next"}, b""))
    with pytest.raises(SubcentError, match="E_UPSTREAM_FETCH_FAILED"):
        ssrf.safe_https_fetch("https://example.org", resolver=lambda *_: ["1.1.1.1"],
                              connect_fn=dial, max_redirects=limit)
    assert dial.call_count == limit + 1


def test_non_text_dns_answer_aborts_before_dial():
    dial = Mock(side_effect=AssertionError("unexpected socket"))
    records = ["1.1.1.1", (None, None, None, None, (16843009, 443))]
    with pytest.raises(SubcentError, match="E_SSRF_BLOCKED"):
        ssrf.safe_https_fetch("https://example.org", resolver=lambda *_: records, connect_fn=dial)
    dial.assert_not_called()


def test_overlapping_fetches_use_one_context_and_independent_sockets():
    # The mock handshake blocks until all 64 hosts have a separate pinned socket.
    for fail_one in (True, False):
        created, _ = run_burst(ssrf, fail_one=fail_one)
        assert created == 1
        assert ssrf._current_group is None


def test_long_running_fetch_cannot_extend_or_retire_a_new_group(monkeypatch):
    clock = Mock()
    clock.monotonic.return_value = 100.0
    monkeypatch.setattr(ssrf, "time", clock)
    monkeypatch.setattr(ssrf.ssl, "create_default_context", object)
    with ExitStack() as first:
        original = first.enter_context(ssrf._fetch_context())
        clock.monotonic.return_value = 107.999
        with ssrf._fetch_context() as shared:
            assert shared is original
        clock.monotonic.return_value = 108.0
        with ssrf._fetch_context() as refreshed:
            assert refreshed is not original
            first.close()
            with ssrf._fetch_context() as next_request:
                assert next_request is refreshed
    with ssrf._fetch_context() as after_idle:
        assert after_idle is not refreshed


def test_trust_store_load_error_fails_closed_and_next_call_can_retry(monkeypatch):
    factory = Mock(side_effect=[OSError("synthetic trust store failure"), object()])
    monkeypatch.setattr(ssrf.ssl, "create_default_context", factory)
    dial = Mock(side_effect=AssertionError("unexpected socket"))
    monkeypatch.setattr(ssrf.socket, "socket", dial)
    with pytest.raises(SubcentError, match="E_UPSTREAM_FETCH_FAILED"):
        ssrf.safe_https_fetch("https://example.org", resolver=lambda *_: ["1.1.1.1"])
    with ssrf._fetch_context():
        assert factory.call_count == 2
    dial.assert_not_called()
