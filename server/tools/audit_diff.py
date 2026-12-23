"""Static checks only. Never interpolate source text into a finding message."""

import hashlib
import hmac
import re
from collections.abc import Mapping
from typing import Any

from .._valun_loader import KeyPair, blake2b256, schnorr_sign, schnorr_verify_ct
from ..errors import SubcentError
from ..jcs_strict import enforce_schema_latch, strict_jcs_bytes

_DOMAIN = b"valun-subcent-audit-diff/1\x00"
_WEIGHTS = {"critical": 35, "high": 20, "medium": 10}
_FORMATS = ("package.json", "requirements.txt", "pyproject.toml")
_SECRETS = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"),
    "stripe_live_key": re.compile(r"[sr]k_live_[A-Za-z0-9]{12,}"),
    "ai_api_key": re.compile(r"sk-(?:proj-|ant-)[A-Za-z0-9_-]{16,}|sk-[A-Za-z0-9]{24,}"),
    "slack_token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{16,}"),
    "pem_private_key": re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    "hardcoded_secret": re.compile(
        r"""(?:secret|api[_-]?key|private[_-]?key|password)["']?\s*[:=]\s*"""
        r"""(?:"([^"]{12,})"|'([^']{12,})'|([^\s,;'"{}]{12,}))""", re.I),
}
# Consume even unfinished candidates once. Requiring a terminal @ in the
# expression would rescan every remaining suffix on repeated URL prefixes.
_DB_CANDIDATE = re.compile(
    r"(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:([^@\s]*+)(@?)", re.I)
_PLACEHOLDER = re.compile(
    r"^(?:<.*>|\$\{.*\}|(?:your[-_ ]+)?(?:example|change[_-]?me|dummy|placeholder|replace[_-]?me).*"
    r"|your[_-].*|[x*]+|process\.env\..*|os\.environ.*)$", re.I)
_SINKS = {
    "eval": r"\beval\s*\(",
    "exec": r"(?<![\w.])exec\s*\(",
    "function_constructor": r"\bnew\s+Function\s*\(",
    "child_process_exec": r"\bchild_process\.exec\s*\(",
    "exec_sync": r"\bexecSync\s*\(",
    "os_shell": r"\bos\.(?:system|popen)\s*\(",
    "pickle_loads": r"\bpickle\.loads\s*\(",
    "yaml_load": r"\byaml\.load\s*\(",
    "inner_html": r"\binnerHTML\s*=(?!=)",
    "dangerous_html": r"\bdangerouslySetInnerHTML\b",
    "vm_context": r"\bvm\.runInNewContext\s*\(",
}
_SINKS = {rule: re.compile(pattern) for rule, pattern in _SINKS.items()}
_PAIR = re.compile(r'''"([^"\n]+)"\s*:\s*"((?:[^"\\]|\\.)*)"''')
_COMMAND = re.compile(r"\b(?:curl|wget|bash|powershell|sh\s+-c|node\s+-e|python\s+-c)\b", re.I)
_WILDCARD = re.compile(r"(?:^|[.\s])(?:x|\*|latest)(?:$|[.\s])", re.I)
_REMOTE = re.compile(r"(?:git\+)?(?:https?|ssh|git|ftp)://", re.I)


def _secret_hits(line):
    for match in _DB_CANDIDATE.finditer(line):
        if match[2] and len(match[1]) >= 6:
            yield "database_password", f"{match[0][:4]}****[len={len(match[0])}]"
    for rule, pattern in _SECRETS.items():
        for match in pattern.finditer(line):
            value = match[0]
            if rule == "hardcoded_secret":
                value = next(group for group in match.groups() if group)
                if _PLACEHOLDER.fullmatch(value):
                    continue
            preview = ("[REDACTED PEM KEY]" if rule == "pem_private_key"
                       else f"{value[:4]}****[len={len(value)}]")
            yield rule, preview


def _sink_hits(line):
    for rule, pattern in _SINKS.items():
        if rule == "yaml_load" and "SafeLoader" in line:
            continue
        if pattern.search(line):
            yield rule
    start = re.search(r"\bsubprocess\.", line)
    if start and re.search(r"\bshell\s*=\s*True\b", line[start.end():]):
        yield "subprocess_shell"
    start = re.search(r"\b(?:curl|wget)\b", line)
    if start and re.search(r"\|\s*(?:ba)?sh\b", line[start.end():]):
        yield "download_shell"


def _package_hits(line, kind):
    line = line.partition("#")[0].strip()
    if not line:
        return
    if kind == "package.json":
        for key, spec in _PAIR.findall(line):
            if key in ("preinstall", "install", "postinstall", "prepare") and _COMMAND.search(spec):
                yield "lifecycle_script", "high", "Review install-time command execution"
            elif _WILDCARD.search(spec):
                yield "npm_wildcard", "medium", "Pin the package version"
            elif ("http://" in spec.lower() or ("https://" in spec.lower()
                  and re.search(r"\.tgz|\.tar(?:\.gz)?|/tarball/", spec, re.I))):
                yield "npm_remote", "high", "Review insecure or tarball package source"
        return
    if kind == "requirements.txt":
        if _REMOTE.search(line) or re.search(r"@\s*file:", line):
            yield "direct_install", "high", "Review direct dependency source"
        elif not line.startswith("-"):
            spec = line.partition(";")[0]
            if ".*" in spec:
                yield "python_wildcard", "medium", "Remove the wildcard version"
            elif ">=" in spec and "<" not in spec:
                yield "python_unbounded", "medium", "Set an upper version bound"
            elif "==" not in spec and re.match(r"^[a-zA-Z0-9_]", spec):
                yield "python_unpinned", "medium", "Pin the dependency with an exact version"
        return
    if "http://" in line.lower():
        yield "toml_http", "high", "Use a secure dependency source"
    if "*" in line:
        yield "toml_wildcard", "medium", "Remove the wildcard version"
    for spec in re.split(r"""["']""", line):
        if ">=" in spec and "<" not in spec:
            yield "toml_unbounded", "medium", "Set an upper version bound"
            break


def _detect(text):
    stripped = text.lstrip()
    if stripped.startswith("{") or _PAIR.search(text):
        return "package.json"
    if re.search(r"""(?m)^\s*(?:\[|[\w.-]+\s*=\s*["'\[{])""", text):
        return "pyproject.toml"
    return "requirements.txt"


def _sources(diff, manifest, kind):
    current = None
    for number, raw in enumerate(diff.splitlines(), 1):
        if raw.startswith("diff --git "):
            filename = raw.rsplit("/", 1)[-1].strip('"')
            current = filename if filename in _FORMATS else None
        elif raw.startswith("+++ "):
            filename = raw[4:].partition("\t")[0].strip('"').rsplit("/", 1)[-1]
            current = filename if filename in _FORMATS else None
        elif raw.startswith("+") and not raw.startswith("+++"):
            yield number, raw[1:], current, True
    if manifest:
        kind = _detect(manifest) if kind == "auto" else kind
        for number, line in enumerate(manifest.splitlines(), 1):
            yield number, line, kind, False


def _digest(unsigned):
    return blake2b256(_DOMAIN + strict_jcs_bytes(unsigned, utf16_keys=True))


def verify_audit_diff_signature(result: Mapping[str, Any], *,
                                expected_server_pubkey_hex: str | None = None) -> bool:
    from . import AUDIT_DIFF_OUTPUT_SCHEMA, AUDIT_DIFF_SCHEMA_SHA256

    if not isinstance(result, Mapping):
        return False
    try:
        data = dict(result)
        enforce_schema_latch(data, AUDIT_DIFF_OUTPUT_SCHEMA, AUDIT_DIFF_SCHEMA_SHA256)
        key, signature = data.pop("server_pubkey_hex"), data.pop("audit_signature_hex")
        if (data["schema_sha256"] != AUDIT_DIFF_SCHEMA_SHA256
                or not re.fullmatch(r"0[23][0-9a-f]{64}", key)
                or not re.fullmatch(r"[0-9a-f]{130}", signature)):
            return False
        if expected_server_pubkey_hex is not None and not hmac.compare_digest(key, expected_server_pubkey_hex):
            return False
        return schnorr_verify_ct(bytes.fromhex(signature), _digest(data), bytes.fromhex(key))
    except (ValueError, TypeError, KeyError, RecursionError):
        return False


def audit_diff(args: dict, *, server_kp: KeyPair) -> dict:
    from . import AUDIT_DIFF_OUTPUT_SCHEMA, AUDIT_DIFF_SCHEMA_SHA256

    if (type(args) is not dict or args.keys() - {"diff", "manifest", "manifest_type"}
            or any(type(v) is not str for v in args.values())):
        raise SubcentError("E_INVALID_INPUT", "Expected diff or manifest strings")
    diff, manifest, kind = (args.get("diff", ""), args.get("manifest", ""), args.get("manifest_type", "auto"))
    if kind not in ("auto", *_FORMATS) or not (diff.strip() or manifest.strip()):
        raise SubcentError("E_INVALID_INPUT", "Expected nonempty audit input and known manifest type")
    canonical = strict_jcs_bytes(args, utf16_keys=True)
    if len(diff.encode()) + len(manifest.encode()) > 262_144:
        raise SubcentError("E_PAYLOAD_TOO_LARGE", "Audit input too large")

    findings = []
    counts = dict.fromkeys((*_WEIGHTS, "exposed_secret", "unsafe_sink", "package_risk"), 0)

    def add(category, rule, severity, number, message, preview=""):
        counts[category] += 1
        counts[severity] += 1
        findings.append({"category": category, "rule_id": rule, "severity": severity,
                         "line": number, "message": message, "redacted_preview": preview})

    for number, line, package, added in _sources(diff, manifest, kind):
        for rule, preview in _secret_hits(line):
            add("exposed_secret", rule, "critical", number, "Remove and rotate exposed credential", preview)
        if added:
            for rule in _sink_hits(line):
                add("unsafe_sink", rule, "high", number, "Review potentially unsafe execution or rendering")
        if package:
            for rule, severity, message in _package_hits(line, package):
                add("package_risk", rule, severity, number, message)
    findings.sort(key=lambda f: (-_WEIGHTS[f["severity"]], f["category"], f["line"], f["rule_id"]))
    score = min(100, sum(counts[k] * v for k, v in _WEIGHTS.items()))
    result = {
        "tool": "audit_diff", "schema_sha256": AUDIT_DIFF_SCHEMA_SHA256,
        "input_sha256": hashlib.sha256(canonical).hexdigest(), "findings": findings,
        "summary": {"total": len(findings), **counts}, "risk_score": score,
        "verdict": "FAIL" if counts["critical"] or counts["high"] or score >= 25 else "PASS",
    }
    signature = schnorr_sign(_digest(result), server_kp.secret_bytes, server_kp.pubkey)
    result.update(server_pubkey_hex=server_kp.pubkey.hex(), audit_signature_hex=signature.hex())
    enforce_schema_latch(result, AUDIT_DIFF_OUTPUT_SCHEMA, AUDIT_DIFF_SCHEMA_SHA256)
    return result
