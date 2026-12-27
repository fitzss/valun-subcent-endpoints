"""Offline checks for the Registry submission and the advertised Base offer."""

import hashlib
import json
import tomllib
from pathlib import Path

import pytest
from jsonschema import Draft7Validator

from server import SERVER_VERSION
from server.jcs_strict import strict_json_loads
from server.x402_rail import BASE_MAINNET_NETWORK, BASE_MAINNET_USDC_ASSET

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
        raise ValueError("Expected the published Streamable HTTP /mcp remote without headers")


def test_registry_manifest(validator):
    manifest = strict_json_loads((ROOT / "server.json").read_bytes())
    validate_manifest(validator, manifest)
    packet = strict_json_loads((ROOT / "docs/mcp-directory-packets/directory-metadata.json").read_bytes())
    python = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    node = strict_json_loads((ROOT / "package.json").read_bytes())
    assert manifest["version"] == SERVER_VERSION == python["project"]["version"] == node["version"] == packet["version"]
    assert manifest["name"] == packet["registryId"] == "io.github.fitzss/valun-subcent-endpoints"
    assert manifest["repository"] == {"source": "github", "url": packet["repositoryUrl"]}
    assert manifest["websiteUrl"] == packet["websiteUrl"]
    assert manifest["description"] == packet["shortDescription"]
    assert manifest["title"] == packet["name"]
    assert packet["transport"] == REMOTE["type"] and packet["remoteMcpUrl"] == REMOTE["url"]
    base = next(rail for rail in packet["paymentRails"] if rail["rail"] == "x402-base-mainnet")
    assert base["network"] == BASE_MAINNET_NETWORK == "eip155:8453"
    assert base["asset"] == BASE_MAINNET_USDC_ASSET == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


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
