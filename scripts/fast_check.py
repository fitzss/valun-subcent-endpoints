"""Run all six offline checks. An optional focus test reports early, in addition to the suite."""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from importlib.util import find_spec
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def commands(workers, focus):
    python = [sys.executable, "-B"]
    pytest = [*python, "-m", "pytest", "-p", "no:cacheprovider", "-q", "--color=no"]
    checks = {}
    if focus:
        checks["focus"] = [*pytest, focus]
    # loadgroup spreads adjacent slow cases over workers, with no collection filters.
    parallel = ["-n", str(workers), "--dist=loadgroup"] if workers > 1 else []
    checks.update({
        "pytest": [*pytest, *parallel],
        "node": ["node", "--test", "tests/test_node_e2e.mjs"],
        "smoke": [*python, "scripts/smoke_e2e.py"],
        "lint": [*python, "scripts/anti_custody_lint.py"],
        "python-demo": [*python, "starter/python/example_5line.py", "--demo"],
        "node-demo": ["node", "starter/node/example_5line.mjs", "--demo"],
    })
    return checks


def run(name, command):
    start = time.perf_counter()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    try:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
        code, output = result.returncode, result.stdout
    except OSError as error:
        code, output = 1, str(error)
    row = {"check": name, "exit_code": code, "seconds": round(time.perf_counter() - start, 3)}
    if not code and name in ("pytest", "focus", "node"):
        row["summary"] = ", ".join(re.findall(
            r"\b(?:\d+ (?:passed|skipped|xfailed|xpassed|deselected|warnings?)|(?:pass|skipped|todo) \d+)\b",
            output))
        # A collector-only or filtered run can otherwise exit successfully.
        passed = r"\bpass [1-9]" if name == "node" else r"\b[1-9]\d* passed"
        omitted = r"\b(?:(?:skipped|todo) [1-9]\d*|[1-9]\d* (?:skipped|deselected|xfailed|xpassed))\b"
        if not re.search(passed, row["summary"]) or re.search(omitted, row["summary"]):
            row["exit_code"] = 1
            output = "Expected passing tests with no omissions.\n" + output
    if row["exit_code"]:
        row["output"] = output
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit one JSON object per completed check")
    parser.add_argument("--focus", help="also run a tests/...py file or node ID for early feedback")
    parser.add_argument("--workers", type=int, help="pytest workers (default up to 6 with pytest-xdist, else 1)")
    args = parser.parse_args()
    if args.focus:
        path = (ROOT / args.focus.split("::", 1)[0]).resolve()
        if not path.is_relative_to(ROOT / "tests") or path.suffix != ".py" or not path.is_file():
            parser.error("--focus requires a Python test file or node ID under tests/")
    if sys.flags.optimize or os.environ.get("PYTHONOPTIMIZE"):
        parser.error("run with Python assertions enabled")
    if os.environ.get("PYTEST_ADDOPTS") or os.environ.get("NODE_OPTIONS"):
        parser.error("clear PYTEST_ADDOPTS and NODE_OPTIONS to prevent test filtering")
    cpus = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    workers = args.workers
    if workers is None:
        workers = min(6, cpus) if find_spec("xdist") else 1
    if workers < 1:
        parser.error("--workers must be positive")
    checks = commands(workers, args.focus)
    failed = False
    with ThreadPoolExecutor(max_workers=len(checks)) as pool:
        jobs = [pool.submit(run, name, cmd) for name, cmd in checks.items()]
        for job in as_completed(jobs):
            row = job.result()
            failed |= row["exit_code"] != 0
            if args.json:
                print(json.dumps(row), flush=True)
            else:
                status = "FAIL" if row["exit_code"] else "PASS"
                print(f"{status} {row['check']} {row['seconds']:.3f}s", row.get("summary", ""), flush=True)
                if row["exit_code"]:
                    print(row["output"], flush=True)
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
