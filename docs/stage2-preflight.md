# Stage 2 offline preflight

**Hold publication while the preflight exits nonzero.** The [Registry submission packet](mcp-directory-packets/official-mcp-registry.md) records the proposed endpoint. Its earlier manifest validation only covers metadata.

Use Python 3.12+ and Node 24 from the Stage 2 checkout. For a fresh Windows worktree with uv, install the development dependencies once.

```powershell
uv venv .venv
uv pip install --python .venv/Scripts/python.exe -r pyproject.toml --extra dev
.venv/Scripts/python.exe -B scripts/check_launch_readiness
```

With an activated environment on any supported platform, run `python -B scripts/check_launch_readiness`. The command uses loopback and local fixtures. It does not need a wallet, payment configuration, a running server or Registry credentials.

The first four tests validate the [pinned Registry schema](https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json), the Streamable HTTP remote and matching package versions. They also exercise mock USDC payments for `eip155:8453` and compare Python and Node verification of valid and altered receipts.

The remaining tests check caps, replay, idempotency and payer lock cleanup, plus [MCP discovery](https://modelcontextprotocol.io/specification/2026-07-28/server/discover) and [list metadata](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching). The command runs these with `--runxfail` so known defects block release. It also rejects missing and skipped checks.

For the full 64-client Base test matrix and detailed failure locations, run the following in the same environment.

```sh
python -B -m pytest -p no:cacheprovider -q --runxfail --tb=short tests/test_base_chaos.py tests/test_mcp_discovery.py
```

An offline pass cannot establish public reachability, provider availability, real settlement or Registry acceptance. Keep deployment and publication separate from this check.
