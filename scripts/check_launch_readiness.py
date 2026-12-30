"""Run all Python release checks offline, including strict known regressions."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "test_launch_readiness.py::test_registry_manifest",
    "test_launch_stress.py::test_concurrent_dual_rail_replays_and_private_snapshots",
    "test_launch_parity.py::test_offline_receipt_parity",
    "test_mcp_discovery.py::test_server_discover",
    "test_mcp_discovery.py::test_tools_list_cache_metadata",
    "test_mcp_contract.py::test_internal_rpc_error",
    "test_lightning_chaos.py::test_cancel_rpc_failure_does_not_claim_success",
    "test_lightning_chaos.py::test_redeemed_payment_locks_are_released",
    "test_tab_chaos.py::test_stats_during_exact_cap_race_and_settlement",
    "test_extract_tls_bursts.py::test_overlapping_fetches_use_one_context_and_independent_sockets",
}
BASE = {
    "test_stage2_x402_base.py::test_x402_v2_base_challenge_v1_rejection_replay_retry_cage_and_422_latch",
    "test_stage2_x402_base.py::test_cdp_and_circle_gateway_base_mainnet_and_dual_rail_l402_receipts",
    "test_stage2_x402_base.py::test_x402_facilitator_failures_receipt_tampering_strip_and_mcp_manifests",
    "test_base_chaos.py::test_base_cap_below_price_without_tab",
    "test_base_chaos.py::test_base_rejected_payers_release_locks",
    *(f"test_base_chaos.py::test_base_shared_database_admits_only_one_payment[{case}]"
      for case in ("cap", "retry", "replay")),
}


def loopback_only(event, args):
    if event in {"socket.connect", "socket.bind", "socket.sendto"}:
        host = args[1][0]
    elif event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"}:
        host = args[0]
    else:
        return
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise RuntimeError("Non-loopback network access blocked by launch check")


class Results:
    def __init__(self):
        self.executed: set[str] = set()
        self.skipped = False

    def pytest_runtest_logreport(self, report):
        if report.when == "call":
            self.executed.add(report.nodeid.removeprefix("tests/"))
        if report.skipped or hasattr(report, "wasxfail"):
            self.skipped = True

    def pytest_collectreport(self, report):
        if report.skipped:
            self.skipped = True


def main():
    if not __debug__:
        raise SystemExit("Run without -O so all assertions execute.")
    os.chdir(ROOT)
    sys.dont_write_bytecode = True
    for name in tuple(os.environ):
        if (name.upper().startswith(("VALUN_", "PYTEST_", "LND_", "PHOENIX", "X402_"))
                or name.upper().endswith("_PROXY")
                or name.upper() in {"NODE_OPTIONS", "NODE_PATH", "SSLKEYLOGFILE"}):
            del os.environ[name]
    os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    os.environ["NO_PROXY"] = "*"
    sys.addaudithook(loopback_only)

    import pytest

    results = Results()
    code = pytest.main(["-p", "no:cacheprovider", "-q", "--tb=no", "--runxfail", "tests"],
                       plugins=[results])
    missing = REQUIRED - results.executed
    if missing:
        print("FAIL  Missing release checks", *sorted(missing), sep="\n")
    if results.skipped:
        print("FAIL  At least one test or module skipped")
    base_missing = BASE - results.executed
    base_available = (ROOT / "server/x402_rail.py").is_file()
    if base_missing or not base_available:
        print(f"FAIL  Stage 2 requires the Base facilitator and all {len(BASE)} Base release checks")
    return int(bool(code or results.skipped or missing or base_missing or not base_available))


if __name__ == "__main__":
    raise SystemExit(main())
