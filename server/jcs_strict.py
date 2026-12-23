"""Bounded wire JSON, canonical commitments and delivery validation."""

import json
import math
import re
from collections.abc import Mapping
from hashlib import sha256
from operator import ge, le
from typing import Any

from ._valun_loader import check_json_depth, jcs_encode
from .errors import SubcentError

MAX_INT = (1 << 63) - 1


def require_int(value, *, name, allow_zero=False, max_val=MAX_INT) -> int:
    if type(value) is not int or not (0 if allow_zero else 1) <= value <= max_val:
        raise SubcentError("E_INVALID_INPUT", f"Invalid integer for {name}")
    return value


def is_digest(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SubcentError("E_DUPLICATE_JSON_KEY", "Duplicate JSON object key")
        result[key] = value
    return result


def _reject_float(_):
    raise SubcentError("E_FLOAT_FORBIDDEN", "Floating point or non-finite number forbidden")


def _validate_json(obj, max_depth, allow_bool, allow_floats):
    stack = [(obj, 0)]
    while stack:
        value, depth = stack.pop()
        if type(value) in (dict, list):
            if depth >= max_depth:
                raise SubcentError("E_JSON_FORMAT", "Excessive JSON nesting")
            if type(value) is dict:
                for key in value:
                    if type(key) is not str:
                        raise SubcentError("E_JSON_FORMAT", "Object keys must be strings")
                    key.encode("utf-8")
                value = value.values()
            stack.extend((child, depth + 1) for child in value)
        elif type(value) is str:
            value.encode("utf-8")
        elif type(value) is float:
            if not allow_floats or not math.isfinite(value):
                _reject_float(value)
        elif value is None or type(value) is int or (allow_bool and type(value) is bool):
            continue
        else:
            raise SubcentError("E_JSON_FORMAT", "Unsupported JSON value")


def strict_json_loads(
    raw: bytes | str, *, max_bytes: int = 262_144, max_depth: int = 64, allow_floats: bool = False
) -> Any:
    if not isinstance(raw, (bytes, str)):
        raise SubcentError("E_JSON_FORMAT", "Expected UTF-8 bytes or text")
    try:
        if len(raw) > max_bytes or (isinstance(raw, str) and len(raw.encode("utf-8")) > max_bytes):
            raise SubcentError("E_PAYLOAD_TOO_LARGE", "JSON byte limit exceeded")
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        check_json_depth(text, max_depth=max_depth)
        result = json.loads(
            text, object_pairs_hook=_unique_object, parse_constant=_reject_float,
            parse_float=float if allow_floats else _reject_float,
        )
        _validate_json(result, max_depth, True, allow_floats)
        return result
    except SubcentError:
        raise
    except (ValueError, RecursionError) as exc:
        raise SubcentError("E_JSON_FORMAT", "Malformed or excessively nested JSON") from exc


def _canonical_text(obj, utf16_keys):
    if type(obj) is dict:
        keys = sorted(obj, key=(lambda s: s.encode("utf-16-be")) if utf16_keys else None)
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _canonical_text(obj[k], utf16_keys)
            for k in keys
        ) + "}"
    if type(obj) is list:
        return "[" + ",".join(_canonical_text(v, utf16_keys) for v in obj) + "]"
    if type(obj) is float:
        # Only for the explicit float opt-in. Match JSON.stringify's decimal cutoffs.
        if obj == 0:
            return "0"
        mantissa, _, exponent = repr(obj).partition("e")
        mantissa = mantissa.removesuffix(".0")
        if not exponent:
            return mantissa
        exp = int(exponent)
        if exp < -6 or exp >= 21:
            return f"{mantissa}e{exp:+d}"
        digits = mantissa.lstrip("-").replace(".", "")
        sign = "-" if obj < 0 else ""
        if exp < 0:
            return sign + "0." + "0" * (-exp - 1) + digits
        return sign + digits.ljust(exp + 1, "0")
    return json.dumps(obj, ensure_ascii=False, allow_nan=False)


def strict_jcs_bytes(
    obj: Any, *, allow_bool: bool = True, allow_floats: bool = False,
    max_depth: int = 64, utf16_keys: bool = False,
) -> bytes:
    try:
        _validate_json(obj, max_depth, allow_bool, allow_floats)
        if utf16_keys or allow_floats:
            return _canonical_text(obj, utf16_keys).encode("utf-8")
        return jcs_encode(obj, max_depth=max_depth)
    except SubcentError:
        raise
    except (TypeError, ValueError, RecursionError) as exc:
        raise SubcentError("E_JSON_FORMAT", "Invalid canonical JSON") from exc


def compute_schema_sha256(schema_descriptor: Mapping[str, Any]) -> str:
    if not isinstance(schema_descriptor, Mapping):
        raise SubcentError("E_INVALID_INPUT", "Expected a schema descriptor object")
    data = strict_jcs_bytes(dict(schema_descriptor), utf16_keys=True)
    return sha256(b"valun-meta/schema/1\x00" + data).hexdigest()


def compute_action_ref(
    endpoint_or_tool: str, args: Mapping[str, Any], *, now_sec: int,
    bucket_sec: int = 60, idempotency_key: str | None = None,
) -> str:
    if not isinstance(endpoint_or_tool, str) or not endpoint_or_tool or not endpoint_or_tool.isprintable():
        raise SubcentError("E_INVALID_INPUT", "Invalid action name")
    if not isinstance(args, Mapping):
        raise SubcentError("E_INVALID_INPUT", "Expected an action arguments object")
    prefix = b"valun-subcent/action-ref/1\x00" + endpoint_or_tool.encode("utf-8")
    if idempotency_key is not None:
        if not isinstance(idempotency_key, str) or not re.fullmatch("[ -~]{1,128}", idempotency_key):
            raise SubcentError("E_INVALID_INPUT", "Invalid idempotency key")
        return sha256(prefix + b"\x00key\x00" + idempotency_key.encode("ascii")).hexdigest()
    require_int(now_sec, name="now_sec", allow_zero=True)
    require_int(bucket_sec, name="bucket_sec")
    data = strict_jcs_bytes(dict(args), utf16_keys=True)
    bucket = f"{bucket_sec}:{now_sec // bucket_sec}".encode("ascii")
    return sha256(prefix + b"\x00" + data + b"\x00" + bucket).hexdigest()


_TYPES = {
    "object": dict, "array": list, "integer": int, "number": int,
    "string": str, "boolean": bool, "null": type(None),
}


def validate_object_against_schema(
    value: Any, schema: Mapping[str, Any], path: str = "$"
) -> dict | None:
    """Return the first mismatch. Never echo the offending value."""
    def mismatch(keyword):
        return {"path": path, "keyword": keyword}

    if not isinstance(schema, Mapping):
        return mismatch("schema")
    if "type" in schema:
        types = schema["type"] if type(schema["type"]) is list else [schema["type"]]
        if any(type(t) is not str or t not in _TYPES for t in types):
            return mismatch("type")
        if not any(type(value) is _TYPES[t] for t in types):
            return mismatch("type")
    if "pattern" in schema:
        pattern = schema["pattern"]
        try:
            if type(value) is not str or type(pattern) is not str or not re.search(pattern, value):
                return mismatch("pattern")
        except re.error:
            return mismatch("pattern")
    if "enum" in schema:
        choices = schema["enum"]
        try:
            encoded = strict_jcs_bytes(value)
            if type(choices) is not list or not any(encoded == strict_jcs_bytes(item) for item in choices):
                return mismatch("enum")
        except SubcentError:
            return mismatch("enum")
    for key, compare in (("minimum", ge), ("maximum", le)):
        if key in schema:
            if type(value) is not int or type(schema[key]) is not int or not compare(value, schema[key]):
                return mismatch(key)
    if type(value) is dict:
        required = schema.get("required", [])
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        if type(required) is not list or any(type(k) is not str or k not in value for k in required):
            return mismatch("required")
        if not isinstance(props, Mapping) or not isinstance(extra, (bool, Mapping)):
            return mismatch("properties")
        for k, child in value.items():
            rule = props.get(k, extra)
            if rule is False:
                return mismatch("additionalProperties")
            if rule is not True:
                error = validate_object_against_schema(child, rule, f"{path}.{k}")
                if error:
                    return error
    if type(value) is list and "items" in schema:
        for i, child in enumerate(value):
            error = validate_object_against_schema(child, schema["items"], f"{path}[{i}]")
            if error:
                return error
    return None


def enforce_schema_latch(
    payload: Mapping[str, Any], schema: Mapping[str, Any], expected_schema_sha256: str
) -> str:
    if compute_schema_sha256(schema) != expected_schema_sha256:
        raise SubcentError("E_SCHEMA_DRIFT", "Delivery schema commitment changed")
    try:
        strict_jcs_bytes(payload)
        error = validate_object_against_schema(payload, schema)
    except SubcentError as exc:
        raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Noncanonical delivery") from exc
    if error:
        raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Delivery failed schema validation", details=error)
    return expected_schema_sha256
