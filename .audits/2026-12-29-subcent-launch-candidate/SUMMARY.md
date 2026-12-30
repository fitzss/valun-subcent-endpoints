# Subcent launch audit · 2026-12-29

**FAIL. Hold publication.** This branch preserves the verified subset for review. The strict gate returned 17 failures and 106 passes. No protected implementation changed. Base findings refer to the separate staged integration at `969f2fb`. All payment results use local fixtures.

Ranked by impact and then repair risk within each group. The safe group covers each change in isolation. A passing test harness can still expose a release blocker.

| Finding | Impact / risk | File | Evidence | Status |
|---|---|---|---|---|
| **Safe to merge now** | | | | |
| PAY-01 | high / low | `tests/test_launch_stress.py` | No combined seed-pinned workload on main. 5,128 checks passed. Eight calls and 184 HTTP 409s across 192 submissions, 24,000 micro-USD. | `verified` |
| GATE-01 | high / low | `scripts/check_launch_readiness.py` | The staged preflight omitted Lightning failures and browser execution. All 123 Python tests run unmasked. Missing Base checks prevent a false pass. | `verified` |
| TLS-01 | high / low | `server/ssrf.py` | 64 contexts and 257.11 ms median per synthetic burst. One context and 16.08 ms median, 93.75% less elapsed time for this workload. Seven TLS and boundary tests passed. | `verified` |
| META-01 | medium / low | `docs/mcp-directory-packets/directory-metadata.json` | Staged packet described unverified production rails and a version bump. 11 offline Registry and metadata checks passed on 0.1.0, including nine rejections. | `verified` |
| **Manual review** | | | | |
| BASE-01 | critical / high | `server/ledger.py` | 969f2fb shared database, two 3,000 micro-USD deliveries under one 3,000 cap. No fix. Both mock settlements completed. Base withheld. | `manual_review_only` |
| BASE-02 | critical / high | `server/ledger.py` | 969f2fb shared database, same action with two nonces. No fix. Two mock settlements and one recorded payment. Base withheld. | `manual_review_only` |
| BASE-03 | high / high | `server/ledger.py` | 969f2fb explicit 2,999 cap without a tab. No fix. One 3,000 micro-USD mock payment completed. | `manual_review_only` |
| BASE-04 | high / high | `server/ledger.py` | 969f2fb shared nonce across two instances. No fix. Duplicate settlement was attempted twice and the second request returned HTTP 401 instead of 409. | `manual_review_only` |
| LN-01 | high / high | `server/ledger.py` | Mock cancellation failed and the provider still reported ACCEPTED. No fix. The ledger reported cancellation. Zero settlements in this case. | `manual_review_only` |
| JCS-01 | high / high | `server/receipts.py` | 25 signed and malformed cases across Python, Node and Chrome. 23 unanimous verdicts. Only Python accepted leading whitespace and an escaped field name. No verifier changed. | `manual_review_only` |
| MCP-01 | high / medium | `server/app.py` | Advertises MCP 2026-07-28. No fix. Discovery returned HTTP 400 and JSON-RPC -32601. | `manual_review_only` |
| MCP-02 | high / medium | `server/app.py` | Complete tool listing. No fix. The list omits resultType, ttlMs and cacheScope. | `manual_review_only` |
| MCP-03 | high / medium | `server/app.py` | All three paid tool calls. No fix. All three completed calls lack resultType. | `manual_review_only` |
| MCP-04 | high / medium | `server/app.py` | Transport and JSON-RPC contracts. No fix. Eight transport cases and the internal-error envelope fail. Six standard request errors passed. | `manual_review_only` |
| LN-02 | medium / medium | `server/ledger.py` | Eight independent synthetic redemptions. No fix. Eight payment locks remain. | `manual_review_only` |
| BASE-05 | medium / medium | `server/ledger.py` | 969f2fb rejects 64 mock payers. No fix. All 64 payer locks remain. | `manual_review_only` |
| TYPE-01 | medium / medium | `server/app.py` | 11 default mypy errors in five files on main. Three corrected in the fetcher. Eight remain across app, ledger, lightning_rail and tools/audit_diff. | `manual_review_only` |
| TYPE-02 | medium / low | `tests/test_tab_chaos.py` | 75 diagnostics on main with --check-untyped-defs. 87 on candidate. Three fixed and 15 additional diagnostics in two unchanged staged test files. | `manual_review_only` |

See the [triage report](TRIAGE_SUMMARY.md), [commit and file decisions](BRANCH_REVIEW.md), [command output](GATE_OUTPUT.txt) and [machine-readable findings](findings.json).
