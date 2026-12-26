"""Offline source and manifest checks. Findings never print matched credential text."""

import ast
import json
import re
import stat
import sys
import tomllib
from collections import deque
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TREES = ("server", "starter", "deploy", "scripts", "tests")
MANIFESTS = ("pyproject.toml", "package.json")
PACKAGES = set("fastapi flask django starlette aiohttp uvicorn requests httpx express fastify koa axios dnspython beautifulsoup4 bs4".split())
MODULE = re.compile(r"""(?:\bfrom\s*|\bimport\s*(?:\(\s*)?|\brequire\s*\(\s*|__import__\(\s*|import_module\(\s*)['"]([^'"]+)""")
WORDS = re.compile(
    r"\b(?:risk[\s-]*free\s+yield|fdic[\s-]*insured|staking\s+pool|protocol\s+tvl|"
    r"algorithmic\s+stablecoin|guaranteed\s+profit|custodial\s+(?:pool|fund|deposit|wallet)|"
    r"(?:pool(?:ed|ing)?|omnibus|shared)\s+(?:(?:customer|user)\s+)?(?:custody|fund|deposit|wallet|balance)|"
    r"(?:custody|deposit|fund|balance)\s+pool)s?\b", re.I)
CREDENTIAL = re.compile(
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_[\w]{20,}|"
    r"[sr]k_live_[a-zA-Z0-9]{10,}|sk-(?:proj-|ant-)?[\w-]{16,}|xox[baprs]-[\w-]{12,}|"
    r"AIza[\w-]{30,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"[a-zA-Z][\w+.-]*://[^/\s:@]+:[^@\s]+@|Bearer\s+[\w.+/-]{16,}|"
    r"""(?i:\b(?:[\w-]+[_-])?(?:secret|api[_-]?key|private[_-]?key|password|token)["']?\s*[:=]\s*"""
    r"""(?:["'][^'"\r\n]{10,}["']|[\w/+.-]{20,}(?=\s|$)))""")
NONZERO = re.compile(r"""(?:custody_held_micro|leaked_micro|VALUN_CUSTODY_MICRO)["']?\s*[:=]\s*["']?-?[1-9]""", re.I)


def sources(path):
    # Check reparse points before descending or reading a manifest.
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        yield path, "link or junction"
    elif stat.S_ISDIR(info.st_mode):
        for child in sorted(path.iterdir()):
            yield from sources(child)
    elif not stat.S_ISREG(info.st_mode) or path.suffix.lower() in {".key", ".p12", ".pfx"}:
        yield path, "key material or special file"
    else:
        yield path, None


def packages(path, text):
    if path.suffix.lower() == ".py":
        # Imports are statements. Walk every suite in breadth-first order, but
        # skip expression descendants. MODULE still scans the full source text.
        pending = deque([ast.parse(text)])
        while pending:
            node = pending.popleft()
            if isinstance(node, ast.Import):
                yield from (alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                yield node.module or ""
            elif not isinstance(node, ast.expr):
                pending.extend(ast.iter_child_nodes(node))
    elif path.suffix.lower() in (".md", ".txt"):
        yield from re.findall(r"(?m)^\s*(?:from|import)\s+([\w.]+)", text)
    yield from MODULE.findall(text)
    yield from re.findall(r"(?:pip(?:3)?|npm|pnpm)\s+(?:i|install|add)\s+([\w-]+)", text)
    if path.name == "pyproject.toml":
        yield from re.findall(r"""['"]([\w-]+)(?=["'<>=!~;\[])""", text)
    if path.name == "package.json":
        yield from re.findall(r'"([\w-]+)"\s*:', text)
    if path.name.startswith("requirements"):
        yield from re.findall(r"(?m)^([\w-]+)", text)


def scan(path, text):
    if path == ROOT / "pyproject.toml":
        if tomllib.loads(text).get("project", {}).get("dependencies") != ["valun-core==1.2.1"]:
            yield "invalid Python runtime dependencies"
    if path == ROOT / "package.json":
        data = json.loads(text)
        if any(data.get(k, {}) != {} for k in ("dependencies", "peerDependencies", "optionalDependencies", "devDependencies")):
            yield "external npm dependencies"
    if any(re.split(r"[./@]", pkg.lower())[0] in PACKAGES for pkg in packages(path, text)):
        yield "prohibited package"
    normalized = re.sub(r"([a-z])([A-Z])", r"\1 \2", text).replace("_", " ").replace("-", " ")
    if WORDS.search(normalized):
        yield "prohibited wording or balance aggregation"
    test = path.is_relative_to(ROOT / "tests")
    for n, line in enumerate(text.splitlines(), 1):
        if NONZERO.search(line) and not (test and "# invalid receipt fixture" in line):
            yield f"line {n} nonzero custody or leakage"
        if test and "synthetic fixture" in line.lower():
            # Only exempt the known inert sample values, never the entire line.
            for sample in ("-----BEGIN RSA " + "PRIVATE KEY-----", "mongodb+srv://user:" + "abcdef@example.org",
                           "a long secret string", "changeme123456"):
                line = line.replace(sample, "")
        if CREDENTIAL.search(line):
            yield f"line {n} possible live credential"


def main():
    failures = []
    count = 0
    targets = (*TREES, *MANIFESTS, "README.md", "Dockerfile", "fly.toml")
    # Include root-level key files and links, including dangling links.
    for entry in ROOT.iterdir():
        if entry.name in targets:
            continue
        if entry.is_symlink() or entry.is_junction() or entry.suffix.lower() in {".key", ".p12", ".pfx"}:
            failures.append((entry, "unexpected link or key material"))
    for name in targets:
        try:
            for path, issue in sources(ROOT / name):
                if issue:
                    failures.append((path, issue))
                    continue
                count += 1
                for problem in scan(path, path.read_text(encoding="utf-8-sig")):
                    failures.append((path, problem))
        except (OSError, ValueError, TypeError, SyntaxError, AttributeError) as exc:
            failures.append((ROOT / name, type(exc).__name__))
    for path, issue in failures:
        print(f"{path.relative_to(ROOT)}  {issue}", file=sys.stderr)
    print(f"Anti-custody lint checked {count} files, {len(failures)} findings")
    return int(bool(failures))


if __name__ == "__main__":
    raise SystemExit(main())
