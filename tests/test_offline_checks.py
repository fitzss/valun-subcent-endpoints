"""Run manifest and lint checks without importing the server or its fixtures."""

import tomllib
import unittest
from pathlib import Path

from scripts.anti_custody_lint import scan

ROOT = Path(__file__).resolve().parents[1]


class OfflineChecks(unittest.TestCase):
    def test_manifests(self):
        fly = tomllib.loads((ROOT / "fly.toml").read_text())
        self.assertEqual(fly["http_service"]["checks"][0]["path"], "/healthz")
        folder = ROOT / "deploy/cloudflare"
        self.assertTrue((folder / tomllib.loads((folder / "wrangler.toml").read_text())["main"]).exists())

    def test_linter_rejects_policy_violations(self):
        for name, content in [
            ("pyproject.toml", "[project]\ndependencies = []"),
            ("package.json", '{"optionalDependencies":{"other":"1"}}'),
            ("server/example.py", "import " + "flask"),
            ("starter/example.mjs", "import lib from " + "'axios'"),
            ("README.md", "pooled" + "_customer_funds"),
            ("tests/example.py", "# synthetic fixture " + "sk_live_" + "X" * 24),
            ("deploy/sample", "VALUN_CUSTODY_MICRO=" + "10"),
        ]:
            self.assertTrue(list(scan(ROOT / name, content)), name)
