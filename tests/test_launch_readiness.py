"""Offline checks for the MCP Registry manifest against the pinned schema."""

import hashlib
import json
import tomllib
from decimal import Decimal
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from server import SERVER_VERSION, USD_MICRO
from server.jcs_strict import strict_json_loads
from server.tools import TOOLS_BY_NAME

ROOT = Path(__file__).resolve().parents[1]
# Unmodified official schema from its $id URL. Normalize checkout line endings
# before pinning the content so the validator can use only its local references.
SCHEMA_PATH = ROOT / "scripts/mcp-registry/server.schema.json"
SCHEMA_SHA256 = "3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0"
REMOTE = {"type": "streamable-http", "url": "https://valun-subcent-endpoints.fly.dev/mcp"}


@pytest.fixture(scope="module")
def validator():
    raw = SCHEMA_PATH.read_text(encoding="utf-8")
    assert hashlib.sha256(raw.encode()).hexdigest() == SCHEMA_SHA256
    schema = json.loads(raw)
    Draft7Validator.check_schema(schema)
    checker = Draft7Validator.FORMAT_CHECKER
    assert "uri" in checker.checkers, "Install rfc3986-validator from the dev dependencies"
    return Draft7Validator(schema, format_checker=checker)


def validate_manifest(validator, manifest):
    error = next(validator.iter_errors(manifest), None)
    if error is not None:
        # Keep the failing field and rule, never the input (e.g. header values).
        raise ValueError(f"server.json {error.json_path} failed {error.validator}")
    if manifest.get("$schema") != validator.schema["$id"]:
        raise ValueError("Unexpected server.json schema version")
    if not manifest["description"].strip():
        raise ValueError("Blank server description")
    if manifest.get("remotes") != [REMOTE]:
        raise ValueError("Expected the configured Streamable HTTP /mcp remote without headers")


def test_registry_manifest(validator):
    manifest = strict_json_loads((ROOT / "server.json").read_bytes())
    validate_manifest(validator, manifest)
    python = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    node = strict_json_loads((ROOT / "package.json").read_bytes())
    assert manifest["version"] == SERVER_VERSION == python["project"]["version"] == node["version"]
    assert manifest["name"] == "io.github.fitzss/valun-subcent-endpoints"
    assert manifest["repository"] == {
        "source": "github",
        "url": "https://github.com/fitzss/valun-subcent-endpoints",
    }
    assert manifest["websiteUrl"] == "https://valun.tech"


def test_directory_metadata_matches_local_tools():
    manifest = strict_json_loads((ROOT / "server.json").read_bytes())
    packet = strict_json_loads((ROOT / "docs/mcp-directory-packets/directory-metadata.json").read_bytes())
    assert packet == {
        "name": manifest["title"], "registryId": manifest["name"], "version": manifest["version"],
        "shortDescription": manifest["description"], "repositoryUrl": manifest["repository"]["url"],
        "websiteUrl": manifest["websiteUrl"], "remoteMcpUrl": REMOTE["url"], "transport": REMOTE["type"],
        "tools": [
            {"name": spec.name, "route": spec.path, "schemaSha256": spec.schema_sha256,
             "priceMicroUsd": spec.price_micro_usd,
             "priceUsd": f"${Decimal(spec.price_micro_usd) / USD_MICRO:f}"}
            for spec in TOOLS_BY_NAME.values()
        ],
    }


@pytest.mark.parametrize("changes", [
    {"$schema": "https://example.invalid/other.json"},
    {"description": "x" * 101},
    {"description": "   "},
    {"name": "bad namespace/server"},
    {"websiteUrl": "not a URI"},
    {"repository": {"source": "github"}},
    {"remotes": []},
    {"remotes": [dict(REMOTE, type="sse")]},
    {"remotes": [dict(REMOTE, url="https://example.invalid/mcp")]},
])
def test_registry_rejects_invalid_manifest(validator, changes):
    manifest = strict_json_loads((ROOT / "server.json").read_bytes())
    with pytest.raises(ValueError):
        validate_manifest(validator, {**manifest, **changes})
