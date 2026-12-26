# Offline engineering checks

Run from the repository root with Python 3.12+ and the dev dependencies installed.
The focused acceptance command is `.venv/Scripts/python.exe -I -B tests/test_history_evals.py`.
On POSIX use `.venv/bin/python`. A nonzero exit fails acceptance. Keep the full README verification suite enabled.

- Check the selected interpreter and valun-core 1.2.1 with `python -B -m pytest -p no:cacheprovider -q tests/test_history_evals.py::test_core_environment`.
- Use a real worktree-local `.venv` for Node's Python fixture. A junction or symlink at the repository root fails the lint.
- Use `node --test --test-isolation=none tests/test_node_e2e.mjs` on Node 24. Check new server flags with `python -B -m server.app --help` before changing Docker's command.
- In PowerShell, run each check separately and inspect `$LASTEXITCODE` immediately. Pipe multiline Python through a single-quoted here-string to `python -B -`.
- After a repeated failure, stop replaying the command, inspect the first diagnostic and change one input. If a delegated CLI needs login, run the offline checks directly.
- Check file names and casing with `git ls-files` before editing. After a failed patch, reread the target and run `python -B scripts/anti_custody_lint.py` after reapplying.
- Call `server.tools.TOOLS_BY_NAME["extract"].execute(args)`. For the module use `importlib.import_module("server.tools.extract")` because the package exports a function.
- Pass an integer `max_chars` from 200 through 50000. Mock `server.ssrf.safe_https_fetch` with a bytes body and explicit charset for offline probes.
- Read `/strip` and HTML variants of `/stats` as text. Use plain `/stats` for JSON.
- Keep Fly, Worker and MCP registry origins in sync and check `test_skill_in_build_context` whenever changing Docker COPY inputs or ignore rules.
