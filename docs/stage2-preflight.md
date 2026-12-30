# Stage 2 offline preflight

**Publication is blocked.** The candidate includes mock Lightning and testnet voucher checks. The Base facilitator and its release tests are withheld for manual review. The [candidate audit](../.audits/2026-12-29-subcent-launch-candidate/TRIAGE_SUMMARY.md) separates the staged Base results from tests run on this branch.

## Reproduce the checks

Use Python 3.12 or newer, Node 24 and a current Chrome or Chromium. In a fresh Windows checkout, install the development dependencies once. The Node interop tests look for Python in the project-local `.venv`.

```powershell
uv venv .venv
uv pip install --python .venv/Scripts/python.exe -r pyproject.toml --extra dev
.\.venv\Scripts\python.exe -m playwright install chromium
```

The browser download is optional when Chrome is already installed. Run the following commands from the repository root. They use local fixtures and ephemeral signers. No provider configuration or public endpoint is needed.

```powershell
.\.venv\Scripts\python.exe -B scripts/check_launch_readiness.py
node --test --test-isolation=none tests/test_node_e2e.mjs
.\.venv\Scripts\python.exe -B scripts/smoke_e2e.py
.\.venv\Scripts\python.exe -B scripts/anti_custody_lint.py
$env:MYPYPATH = (Resolve-Path tests).Path
.\.venv\Scripts\python.exe -B -m mypy --cache-dir=.venv/mypy --follow-untyped-imports --explicit-package-bases server starter/python tests scripts
```

The Python preflight runs the entire pytest suite with `--runxfail`. A failure, a skip, a missing required check or an absent Base implementation blocks Stage 2. Tests validate the local Registry manifest, compare browser and Node execution of the same JavaScript verifier with Python, and check the advertised MCP revision. Browser modules load from memory. The test adapter supplies WebCrypto SHA-256 and raw DEFLATE decompression.

For [Registry metadata](mcp-directory-packets/directory-metadata.json), prices and schema hashes are checked against the local tool definitions. These checks cannot establish public availability, Registry acceptance or actual settlement.
