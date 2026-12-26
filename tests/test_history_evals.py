"""Offline regressions from the 2026-12-26 history audit. Also discoverable by pytest."""

import json
import os
import shlex
import socket
import subprocess
import tomllib
from fnmatch import fnmatchcase
from importlib import import_module, metadata
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run_evals():
    # SPEC acceptance must propagate the first result even without any CLIs on PATH.
    with patch.dict(os.environ, {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", "PYTEST_ADDOPTS": "",
                                 "PYTEST_PLUGINS": ""}):
        return pytest.main(["-p", "no:cacheprovider", "-q", str(Path(__file__).resolve())])


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def blocked(*args, **kwargs):
        pytest.fail("history eval attempted network or a child process")

    monkeypatch.setenv("PATH", "")
    monkeypatch.setenv("VALUN_LN_PROVIDER", "mock")
    monkeypatch.setattr(socket, "getaddrinfo", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "bind", blocked)
    monkeypatch.setattr(subprocess, "Popen", blocked)
    monkeypatch.setattr(os, "system", blocked)


def test_runner_propagates_failure(monkeypatch):
    fail = Mock(side_effect=[pytest.ExitCode.TESTS_FAILED, AssertionError("retried a failed suite")])
    monkeypatch.setattr(pytest, "main", fail)
    assert run_evals() == pytest.ExitCode.TESTS_FAILED
    fail.assert_called_once()
    assert str(Path(__file__).resolve()) in fail.call_args.args[0]


def test_core_environment():
    project = tomllib.loads(read("pyproject.toml"))["project"]
    assert project["dependencies"] == ["valun-core==1.2.1"]
    assert metadata.version("valun-core") == "1.2.1", "select the prepared venv interpreter"
    assert import_module("valun_core").__version__ == "1.2.1"
    venv = ROOT / ".venv"
    assert not (venv.is_symlink() or venv.is_junction()), "root links fail anti_custody_lint"


def test_python_edits_compile():
    # Compile without executing demos, starting a service or writing .pyc files.
    for folder in ("scripts", "server/tools", "starter/python"):
        for path in (ROOT / folder).glob("*.py"):
            compile(path.read_bytes(), str(path), "exec")


def test_node_test_command():
    package = json.loads(read("package.json"))
    argv = shlex.split(package["scripts"]["test"])
    assert argv[0] == "node" and argv[-1] == "tests/test_node_e2e.mjs"
    assert {"--test", "--test-isolation=none"} <= set(argv[1:-1])
    assert (ROOT / argv[-1]).is_file()


def test_entry_paths():
    package = json.loads(read("package.json"))
    worker = tomllib.loads(read("deploy/cloudflare/wrangler.toml"))
    paths = [package["exports"]["./starter"], "deploy/cloudflare/" + worker["main"],
             "tests/loopback_origin.py"]
    block = read("README.md").split("## Verify", 1)[1].split("```powershell", 1)[1].split("```", 1)[0]
    for line in block.strip().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        # A second command could hide the first failure in PowerShell.
        assert ";" not in line and "|" not in line, line
        argv = shlex.split(line, posix=False)
        if argv[0].endswith("python.exe"):
            assert "-B" in argv, line
        if "example_5line" in line:
            assert "--demo" in argv, line
        paths.extend(arg for arg in argv if arg.endswith((".py", ".mjs")))
    assert "scripts/anti_custody_lint.py" in paths and "scripts/smoke_e2e.py" in paths
    for name in paths:
        # Windows can open paths with casing that fails on the Linux build host.
        here = ROOT
        for part in Path(name).parts:
            assert part in os.listdir(here), name
            here = here / part
        assert here.is_file(), name


def test_registry_matches_deployment():
    fly = tomllib.loads(read("fly.toml"))
    worker = tomllib.loads(read("deploy/cloudflare/wrangler.toml"))
    registry = json.loads(read("server.json"))
    origin = f"https://{fly['app']}.fly.dev"
    assert worker["vars"]["ORIGIN_URL"] == fly["env"]["VALUN_PUBLIC_BASE_URL"] == origin
    assert {"type": "streamable-http", "url": origin + "/mcp"} in registry["remotes"]
    assert registry["version"] == json.loads(read("package.json"))["version"]
    assert registry["version"] == tomllib.loads(read("pyproject.toml"))["project"]["version"]


def test_skill_in_build_context():
    # a299296: only root-file patterns can affect the root SKILL.md.
    name = "SKILL.md"
    assert name in os.listdir(ROOT) and read(name).strip()
    assert ["COPY", name, name] in [line.split() for line in read("Dockerfile").splitlines()]
    visible = True
    for line in read(".dockerignore").splitlines():
        rule = line.strip()
        if not rule or rule.startswith("#"):
            continue
        pattern = rule.removeprefix("!").strip("/").removeprefix("**/")
        if fnmatchcase(name, pattern):
            visible = rule.startswith("!")
    assert visible, "Dockerfile copies SKILL.md but the last matching ignore rule excludes it"


def test_container_cli(monkeypatch):
    # Let the real parser parse Docker's argv. Stop before opening a database or listener.
    project = tomllib.loads(read("pyproject.toml"))["project"]
    module, entry = project["scripts"]["valun-subcent-server"].split(":")
    app = import_module(module)
    fly = tomllib.loads(read("fly.toml"))
    monkeypatch.setenv("PORT", "1")
    monkeypatch.setenv("VALUN_DB_PATH", ":memory:")
    command, = [json.loads(line[4:]) for line in read("Dockerfile").splitlines()
                if line.startswith("CMD ")]
    assert command[:4] == ["python", "-B", "-m", module]
    with (patch.object(app, "ClearingLedger") as ledger,
          patch.object(app, "SubcentServerApp") as make_app,
          patch.object(app, "create_http_server") as listen):
        getattr(app, entry)(command[4:])
        ledger.assert_called_once_with(fly["env"]["VALUN_DB_PATH"])
        listen.assert_called_once_with(make_app.return_value, "0.0.0.0", fly["http_service"]["internal_port"])
        listen.return_value.__enter__.return_value.serve_forever.assert_called_once_with()


def test_stats_response_types():
    from server.app import SubcentServerApp

    counters = {"calls": 3}
    html = "<html>3 calls</html>"
    app = SimpleNamespace(ledger=SimpleNamespace(get_stats=lambda: counters),
                          strip_renderer=lambda stats: html)
    status, data, _ = SubcentServerApp.get(app, "/stats")
    assert status == 200 and data == counters
    for path, accept in [("/strip", ""), ("/stats?format=html", ""), ("/stats", "text/html")]:
        status, body, _ = SubcentServerApp.get(app, path, accept=accept)
        assert status == 200 and body == html


def test_extract_dispatch(monkeypatch):
    from server import ssrf, tools

    spec = tools.TOOLS_BY_NAME["extract"]
    assert spec is tools.TOOLS_BY_PATH["/v1/extract"]
    assert spec.execute is tools.extract is import_module("server.tools.extract").extract
    page = {"body": "café → 雪".encode("utf-8"), "status": 200, "final_host": "fixture.invalid",
            "headers": {"content-type": "text/plain; charset=utf-8"}, "redirects": 0}
    fetch = Mock(return_value=page)
    monkeypatch.setattr(ssrf, "safe_https_fetch", fetch)
    result = spec.execute({"url": "https://fixture.invalid/", "max_chars": 200})
    fetch.assert_called_once()
    assert result["markdown"] == "café → 雪"
    assert result["char_count"] == len(result["markdown"])
    assert result.keys() == set(spec.descriptor["outputSchema"]["required"])
    assert result["schema_sha256"] == spec.schema_sha256


@pytest.mark.parametrize("invalid", [{"max_chars": True}, {"max_chars": 200.0},
                                     {"max_chars": "200"}, {"limit": 200}])
def test_extract_input_types(monkeypatch, invalid):
    from server import ssrf, tools
    from server.errors import SubcentError

    fetch = Mock(side_effect=AssertionError("invalid input reached fetch"))
    monkeypatch.setattr(ssrf, "safe_https_fetch", fetch)
    with pytest.raises(SubcentError, match="E_INVALID_INPUT"):
        tools.TOOLS_BY_NAME["extract"].execute({"url": "https://fixture.invalid/", **invalid})
    fetch.assert_not_called()


def test_extract_single_attempt(monkeypatch):
    from server import ssrf, tools
    from server.errors import SubcentError

    error = SubcentError("E_UPSTREAM_FETCH_FAILED", "fixture unavailable")
    fetch = Mock(side_effect=error)
    monkeypatch.setattr(ssrf, "safe_https_fetch", fetch)
    with pytest.raises(SubcentError, match="E_UPSTREAM_FETCH_FAILED"):
        tools.TOOLS_BY_NAME["extract"].execute({"url": "https://fixture.invalid/"})
    fetch.assert_called_once()


if __name__ == "__main__":
    raise SystemExit(run_evals())
