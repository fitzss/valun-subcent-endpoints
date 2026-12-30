# Subcent launch audit · 2026-12-29

**MCP origin passes. Launch remains blocked.** The Python origin passed all 24 MCP tests with and without expected-failure handling. Removing two obsolete markers preserved every assertion. Both strict gate runs reported 120 passes and three failures in Lightning and receipt parity. The Base implementation and eight checks remain withheld. Base observations below are from the separate staged integration at `969f2fb`. All results use offline fixtures.

The unchanged optional Worker drops modern MCP headers. A tab concurrency check also failed intermittently outside the strict gate. The audit records both findings for manual review.

Ranked by impact and then repair risk within each group. The safe group covers each change in isolation. A passing test harness can still expose a release blocker.

| Finding | Impact / risk | File | Evidence | Status |
|---|---|---|---|---|
| **Safe to merge now** | | | | |
| MCP-01 | high / medium | `server/app.py` | Discovery returned HTTP 400 and JSON-RPC -32601. The Python origin returns HTTP 200 with the advertised version and tool capability. | `verified` |
| MCP-02 | high / medium | `server/app.py` | Tool listings omitted completion and cache fields. The result includes resultType, ttlMs and cacheScope. All three discovery tests pass without expected-failure markers. | `verified` |
| MCP-03 | high / medium | `server/app.py` | All three successful tool calls lacked resultType. All three now report complete. Input, output and delivery checks pass for every tool. | `verified` |
| MCP-04 | high / medium | `server/app.py` | Eight transport failures and one internal error response failure. All nine cases pass at the origin, along with the six existing request error tests. The full MCP suite passed 24 of 24 in both modes. | `verified` |
| PAY-01 | high / low | `tests/test_launch_stress.py` | No combined seed-pinned workload on main. 5,128 checks passed. Eight calls and 184 HTTP 409s across 192 submissions, 24,000 micro-USD. | `verified` |
| GATE-01 | high / low | `scripts/check_launch_readiness.py` | The staged preflight omitted Lightning failures and browser execution. All 123 Python tests run unmasked. Missing Base checks prevent a false pass. | `verified` |
| TLS-01 | high / low | `server/ssrf.py` | 64 contexts and 303.72 ms median per synthetic burst. One context and 34.42 ms median, 88.67% less elapsed time for this workload. Seven TLS and boundary tests passed. | `verified` |
| META-01 | medium / low | `docs/mcp-directory-packets/directory-metadata.json` | Staged packet described unverified production rails and a version bump. 11 offline Registry and metadata checks passed on 0.1.0, including nine rejections. | `verified` |
| TYPE-02 | medium / low | `tests/test_tab_chaos.py` | 87 extended mypy errors at a200999, including 12 in test_tab_chaos.py and three in test_lightning_chaos.py. All 15 fixture errors removed. The remaining 72 match errors on main. All 70 assertions, four test decorators and two explicit raises are identical. | `verified` |
| **Manual review** | | | | |
| BASE-01 | critical / high | `server/ledger.py` | 969f2fb shared database, two 3,000 micro-USD deliveries under one 3,000 cap. No fix. Both mock settlements completed. Base withheld. | `manual_review_only` |
| BASE-02 | critical / high | `server/ledger.py` | 969f2fb shared database, same action with two nonces. No fix. Two mock settlements and one recorded payment. Base withheld. | `manual_review_only` |
| BASE-03 | high / high | `server/ledger.py` | 969f2fb explicit 2,999 cap without a tab. No fix. One 3,000 micro-USD mock payment completed. | `manual_review_only` |
| BASE-04 | high / high | `server/ledger.py` | 969f2fb shared nonce across two instances. No fix. Duplicate settlement was attempted twice and the second request returned HTTP 401 instead of 409. | `manual_review_only` |
| LN-01 | high / high | `server/ledger.py` | Mock cancellation failed and the provider still reported ACCEPTED. No fix. The ledger reported cancellation. Zero settlements in this case. | `manual_review_only` |
| JCS-01 | high / high | `server/receipts.py` | 25 signed and malformed cases across Python, Node and Chrome. 23 unanimous verdicts. Only Python accepted leading whitespace and an escaped field name. No verifier changed. | `manual_review_only` |
| EDGE-01 | high / medium | `deploy/cloudflare/worker.mjs` | Direct discovery, listing and an unpaid call returned HTTP 200, 200 and 402. The unchanged Worker dropped Mcp-Method and Mcp-Name. In an offline forwarding check all three requests returned HTTP 400 / -32020 at the origin. | `manual_review_only` |
| TAB-01 | high / medium | `tests/test_tab_chaos.py` | The exact-cap and settlement race failed in the first ordinary run and passed on retry. Four of five isolated runs passed. One stopped with ConnectionResetError in http.client. The cause remains open. No test or ledger change. | `manual_review_only` |
| LN-02 | medium / medium | `server/ledger.py` | Eight independent synthetic redemptions. No fix. Eight payment locks remain. | `manual_review_only` |
| BASE-05 | medium / medium | `server/ledger.py` | 969f2fb rejects 64 mock payers. No fix. All 64 payer locks remain. | `manual_review_only` |
| TYPE-01 | medium / medium | `server/app.py` | 11 default mypy errors in five files on main. Three corrected in the fetcher. Eight remain across app, ledger, lightning_rail and tools/audit_diff. | `manual_review_only` |

See the [triage report](TRIAGE_SUMMARY.md), [commit and file decisions](BRANCH_REVIEW.md), [command output](GATE_OUTPUT.txt) and [machine-readable findings](findings.json).
