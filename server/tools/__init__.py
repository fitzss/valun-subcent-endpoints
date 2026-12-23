"""Closed delivery contracts shared by the HTTP and MCP interfaces."""

from collections.abc import Callable
from dataclasses import dataclass

from .. import ENDPOINT_PRICES
from ..jcs_strict import compute_schema_sha256
from .audit_diff import audit_diff
from .extract import extract
from .verify_domain import verify_domain


def _object(properties, required=None):
    return {"type": "object", "properties": properties, "additionalProperties": False,
            "required": list(properties) if required is None else required}


def _enum(*values):
    return {"type": "string", "enum": list(values)}


def _array(item):
    return {"type": "array", "items": item}


def _range(low, high):
    return {"type": "integer", "minimum": low, "maximum": high}


def _fields(schema, names):
    return {name: dict(schema) for name in names.split()}


_STR = {"type": "string"}
_BOOL = {"type": "boolean"}
_UINT = {"type": "integer", "minimum": 0}
_DIGEST = {"type": "string", "pattern": "^[0-9a-f]{64}$"}

EXTRACT_OUTPUT_SCHEMA = _object({
    "tool": _enum("extract"), "schema_sha256": _DIGEST, "fetched_status": _range(200, 599),
    **_fields(_STR, "final_host title description canonical_url lang author published_at markdown"),
    "redirects": _range(0, 3), **_fields(_UINT, "word_count heading_count link_count"),
    "char_count": _range(0, 50000), "truncated": _BOOL, "content_sha256": _DIGEST,
})
EXTRACT_SCHEMA_SHA256 = compute_schema_sha256(EXTRACT_OUTPUT_SCHEMA)

VERIFY_DOMAIN_OUTPUT_SCHEMA = _object({
    "tool": _enum("verify_domain"), "schema_sha256": _DIGEST, "domain": _STR,
    "dns": _object({
        "resolves": _BOOL, "a": _array(_STR), "aaaa": _array(_STR),
        "mx": _array(_object({"preference": _range(0, 65535), "exchange": _STR})),
        "txt": _array(_STR), "dmarc_txt": _array(_STR),
    }),
    "spf": _object({"present": _BOOL, "valid_syntax": _BOOL,
                    "qualifier": _enum("-all", "~all", "?all", "+all", "none"), "record": _STR}),
    "dmarc": _object({"present": _BOOL, "policy": _enum("reject", "quarantine", "none", "missing"),
                      "pct": _range(0, 100), "rua_present": _BOOL, "record": _STR}),
    "tls": _object({
        **_fields(_BOOL, "reachable cert_verified"),
        **_fields(_STR, "protocol cipher subject_cn issuer"),
        "san_count": _UINT, **_fields({"type": "integer"}, "not_before_epoch not_after_epoch days_remaining"),
    }),
    "headers": _object({
        "https_status": _range(0, 599),
        **_fields(_BOOL, "hsts csp x_content_type_options x_frame_options referrer_policy permissions_policy"),
    }),
    "score": _range(0, 100), "grade": _enum("A", "B", "C", "D", "F"),
})
VERIFY_DOMAIN_SCHEMA_SHA256 = compute_schema_sha256(VERIFY_DOMAIN_OUTPUT_SCHEMA)

AUDIT_DIFF_OUTPUT_SCHEMA = _object({
    "tool": _enum("audit_diff"), "schema_sha256": _DIGEST, "input_sha256": _DIGEST,
    "findings": _array(_object({
        "category": _enum("exposed_secret", "unsafe_sink", "package_risk"),
        "severity": _enum("critical", "high", "medium"),
        "line": {"type": "integer", "minimum": 1},
        **_fields(_STR, "rule_id message redacted_preview"),
    })),
    "summary": _object(_fields(_UINT, "total critical high medium exposed_secret unsafe_sink package_risk")),
    "risk_score": _range(0, 100), "verdict": _enum("PASS", "FAIL"),
    "server_pubkey_hex": {**_STR, "pattern": "^0[23][0-9a-f]{64}$"},
    "audit_signature_hex": {**_STR, "pattern": "^[0-9a-f]{130}$"},
})
AUDIT_DIFF_SCHEMA_SHA256 = compute_schema_sha256(AUDIT_DIFF_OUTPUT_SCHEMA)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    path: str
    price_micro_usd: int
    output_schema: dict
    schema_sha256: str
    descriptor: dict
    descriptor_sha256: str
    execute: Callable


def _spec(name, description, inputs, output, pin, execute):
    path = "/v1/" + name.replace("_", "-")
    price = ENDPOINT_PRICES[path]
    descriptor = {
        "name": name, "description": description, "inputSchema": inputs, "outputSchema": output,
        "annotations": {"price_micro_usd": price, "unit": "USD_MICRO",
                        "custody_held_micro": 0, "schema_sha256": pin},
    }
    return ToolSpec(name, path, price, output, pin, descriptor, compute_schema_sha256(descriptor), execute)


_SPECS = (
    _spec("extract", "Extract Markdown and page metadata from a public HTTPS URL.",
          _object({"url": {**_STR, "minLength": 1, "maxLength": 2048},
                   "max_chars": {**_range(200, 50000), "default": 20000}}, ["url"]),
          EXTRACT_OUTPUT_SCHEMA, EXTRACT_SCHEMA_SHA256, extract),
    _spec("verify_domain", "Check public DNS, email policies, verified TLS and security headers.",
          _object({"domain": {**_STR, "minLength": 1, "maxLength": 253},
                   "timeout_sec": {**_range(1, 10), "default": 5}}, ["domain"]),
          VERIFY_DOMAIN_OUTPUT_SCHEMA, VERIFY_DOMAIN_SCHEMA_SHA256, verify_domain),
    _spec("audit_diff", "Review added lines and dependency manifests and sign a redacted risk report.",
          {**_object({"diff": _STR, "manifest": _STR,
                      "manifest_type": {**_enum("auto", "package.json", "requirements.txt", "pyproject.toml"),
                                        "default": "auto"}}, []),
           "anyOf": [{"required": [k], "properties": {k: {"minLength": 1}}} for k in ("diff", "manifest")]},
          AUDIT_DIFF_OUTPUT_SCHEMA, AUDIT_DIFF_SCHEMA_SHA256, audit_diff),
)
TOOLS_BY_NAME = {spec.name: spec for spec in _SPECS}
TOOLS_BY_PATH = {spec.path: spec for spec in _SPECS}
MCP_TOOL_DESCRIPTORS = [spec.descriptor for spec in _SPECS]
