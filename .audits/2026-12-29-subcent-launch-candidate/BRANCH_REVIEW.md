# Review of all six refs

All diffs start at `1c11a6db8904351960fcbd79e1da09a8430ed5aa`. Six read-only explorer assignments ran in two waves of three. The parent and three workers filled the four available slots.

| # | Fetched ref | Commit | Changed files |
|---|---|---|---:|
| 1 | `origin/audit/payment-chaos-20261227` | `b872a36814be254adee8d6057b990fda364caaea` | 7 |
| 2 | `origin/audit/base-registry-20261227` | `034b5522110b8c13a5ef2215e7e4f1130104de3d` | 33 |
| 3 | `origin/audit/stage2-launch-20261227` | `a3eb66483bfc656a0f2cf41c2904421589ade307` | 23 |
| 4 | `origin/audit/verify-endpoints-20261227` | `969f2fbaed5031f3b1368686f150be2f004a593b` | 37 |
| 5 | `origin/perf/extract-tls-bursts-20261227` | `0a5a8da009f0b3f7efe2286d17a2464662855aad` | 3 |
| 6 | `origin/feat/x402-base-mainnet-and-mcp` | `a3eb66483bfc656a0f2cf41c2904421589ade307` | 23 |

## Conflict map

Each cell gives shared paths followed by the number with different content. All 15 pairs have zero conflicting hunks. The sole difference on shared paths is the additive dev dependency edit in `pyproject.toml` on refs 2 and 4. Refs 3 and 6 are the same commit. The 41 distinct paths below identify all overlap, including the historical audits.

| Ref | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| 1 | — | 2 / 0 | 0 / 0 | 4 / 0 | 0 / 0 | 0 / 0 |
| 2 | 2 / 0 | — | 23 / 1 | 32 / 0 | 0 / 0 | 23 / 1 |
| 3 | 0 / 0 | 23 / 1 | — | 23 / 1 | 0 / 0 | 23 / 0 |
| 4 | 4 / 0 | 32 / 0 | 23 / 1 | — | 3 / 0 | 23 / 1 |
| 5 | 0 / 0 | 0 / 0 | 0 / 0 | 3 / 0 | — | 0 / 0 |
| 6 | 0 / 0 | 23 / 1 | 23 / 0 | 23 / 1 | 0 / 0 | — |

## Commit decisions

| Commit | Verdict | Decision |
|---|---|---|
| `a3eb664` | FIX | Keep only repaired directory metadata. The facilitator, verification and spend changes require manual review. |
| `e9a6d94` | KEEP | Deduplicate the shared loopback fixtures. |
| `2919076` | FIX | Fixed fixture typing in ce479ac. Kept every assertion, decorator and explicit raise. |
| `7005be6` | DROP | The merge only combines the feature and common fixtures. |
| `0a5a8da` | FIX | Benchmark, keep and type-check the overlap optimization. |
| `78658ac` | FIX | Split independent Registry checks from the deferred Base implementation. |
| `969f2fb` | DROP | The integration tree is the exact union of its three parents. Use as a comparison only. |
| `034b552` | FIX | Restore an executable offline preflight guide for this candidate. |
| `b872a36` | DROP | Reference historical runs without presenting them as current. |

## File decisions

FIX rows marked `manual_review_only` are withheld. All other FIX rows were repaired in the candidate. KEEP on a test records its usefulness as an assertion. The [gate output](GATE_OUTPUT.txt) records whether the behavior passed.

| Source path | Refs | Source commit | Verdict | Reason |
|---|---|---|---|---|
| `.audits/2026-12-26-stage2-readiness/SUMMARY.md` | 2, 3, 4, 6 | a3eb664 | DROP | Early simulated results and launch instructions predate the failed shared-ledger checks. |
| `.audits/2026-12-27-endpoints-hardening/SUMMARY.md` | 1 | b872a36 | DROP | Historical evidence only. Reproduced blockers and measured this candidate separately. |
| `.audits/2026-12-27-endpoints-hardening/findings.json` | 1 | b872a36 | DROP | Historical evidence only. Reproduced blockers and measured this candidate separately. |
| `.audits/2026-12-27-endpoints-hardening/runs.json` | 1 | b872a36 | DROP | Historical evidence only. Reproduced blockers and measured this candidate separately. |
| `.gitattributes` | 2, 4 | 78658ac | DROP | The single executable script rule no longer applies to the Python entry point. |
| `SKILL.md` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `deploy/cloudflare/worker.mjs` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `docs/mcp-directory-packets/directory-metadata.json` | 2, 3, 4, 6 | a3eb664 | FIX | Ported title, routes, schema pins and integer prices with a tested testnet description. |
| `docs/mcp-directory-packets/glama.md` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `docs/mcp-directory-packets/mcp-so.md` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `docs/mcp-directory-packets/official-mcp-registry.md` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `docs/mcp-directory-packets/pulsemcp.md` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `docs/mcp-directory-packets/smithery.md` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `docs/stage2-preflight.md` | 2 | 034b552 | FIX | Documented installed tools, missing Base checks and the unmasked Python gate. |
| `package.json` | 2, 3, 4, 6 | a3eb664 | DROP | Defer version 0.2.0. |
| `pyproject.toml` | 2, 3, 4, 6 | a3eb664 / 78658ac | FIX | Dropped version change. Kept schema and URI dev extras and added mypy and Playwright for tests. |
| `scripts/bench_extract_tls.py` | 4, 5 | 0a5a8da | FIX | Kept the same benchmark. Declared the synthetic socket hostname for type checking. |
| `scripts/check_launch_readiness` | 2, 4 | 78658ac | FIX | Ported as check_launch_readiness.py. Retained named Base checks, added Lightning, parity and full pytest discovery. |
| `scripts/mcp-registry/LICENSE` | 2, 4 | 78658ac | KEEP | Vendored schema and license, validated against pinned digest. |
| `scripts/mcp-registry/server.schema.json` | 2, 4 | 78658ac | KEEP | Vendored schema and license, validated against pinned digest. |
| `server.json` | 2, 3, 4, 6 | a3eb664 | FIX | Ported title, routes, schema pins and integer prices with a tested testnet description. |
| `server/__init__.py` | 2, 3, 4, 6 | a3eb664 | DROP | Defer version 0.2.0. |
| `server/app.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `server/clearing_strip.py` | 2, 3, 4, 6 | a3eb664 | DROP | The new display could label an inactive Lightning rail. |
| `server/errors.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `server/ledger.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `server/protocol.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `server/receipts.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `server/ssrf.py` | 4, 5 | 0a5a8da | FIX | Kept overlap sharing, made DNS types explicit and tested the redirect limit. |
| `server/x402_rail.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `smithery.yaml` | 2, 3, 4, 6 | a3eb664 | DROP | Withhold public listings, live-rail and blanket batching claims. |
| `starter/node/crypto_core.mjs` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `tests/chaos_support.py` | 1, 2, 4 | e9a6d94 | KEEP | One copy of handler synchronization and loopback isolation. |
| `tests/conftest.py` | 1, 2, 4 | e9a6d94 | KEEP | One copy of handler synchronization and loopback isolation. |
| `tests/test_base_chaos.py` | 2, 4 | 78658ac | FIX | manual_review_only. Depends on the deferred rail. Ran on 969f2fb. |
| `tests/test_extract_tls_bursts.py` | 4, 5 | 0a5a8da | KEEP | All three original checks plus four redirect and address cases. |
| `tests/test_launch_readiness.py` | 2, 4 | 78658ac | FIX | Version and identity checks, nine negative fixtures and metadata validation for this branch. |
| `tests/test_lightning_chaos.py` | 1, 4 | 2919076 | FIX | Named the offline hooks and scoped both method mocks to the fixture. All 37 assertions are unchanged. The same two Lightning checks fail. |
| `tests/test_mcp_discovery.py` | 2, 4 | 78658ac | KEEP | Both strict failures block publication. |
| `tests/test_stage2_x402_base.py` | 2, 3, 4, 6 | a3eb664 | FIX | manual_review_only. Withheld Base changes and dependent tests. The original test also has a blank line at EOF. |
| `tests/test_tab_chaos.py` | 1, 4 | 2919076 | FIX | Bound the four named hooks in one app fixture. All 33 assertions are unchanged. |
