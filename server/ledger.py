"""Voucher authorization and atomic, integer-only tab clearing."""

import hashlib
import inspect
import os
import re
import sqlite3
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from . import DEFAULT_SEQ_MAX, DEFAULT_TAB_CAP_MICRO, ENDPOINT_PRICES
from ._valun_loader import KeyPair, blake2b256, schnorr_sign, schnorr_verify_ct
from .errors import SubcentError
from .jcs_strict import (
    MAX_INT, compute_action_ref, compute_schema_sha256, enforce_schema_latch,
    is_digest, require_int, strict_jcs_bytes, strict_json_loads,
)
from .lightning_rail import (
    CreatedInvoice, L402_PAYMENT_RAILS, LightningBackend, validate_l402_bolt11,
    verify_l402_preimage_hex,
)
from .receipts import (
    CALL_RECEIPT_SCHEMA, L402_RECEIPT_SCHEMA, PROTOCOLS, TAB_RAILS, TAB_SETTLEMENT_SCHEMA,
    VERIFY_BASE, X402_RECEIPT_SCHEMA, build_receipt, fee_metrics,
)
from .x402_rail import (
    X402_FACILITATOR_PAYMENT_RAILS, X402FacilitatorBackend, compute_settlement_ref_sha256,
    compute_x402_payer_sha256, compute_x402_payment_id,
)

_MASK = (1 << 64) - 1
VOUCHER_SCHEMA = "valun-subcent-voucher/1"
META_VOUCHER_SCHEMA = "valun-meta-voucher/1"
_REQUIRED = {
    "schema", "tab_id", "seq", "seq_max", "endpoint", "tool_name", "amount_micro",
    "unit", "rail", "network", "expected_schema_sha256", "issued_at", "signature_hex",
}
_OPTIONAL = {"tab_cap_micro", "action_ref"}


def advance_seen_mask(
    hwm_seq: int, seen_mask_u64: int, seq: int, *, seq_max: int = DEFAULT_SEQ_MAX
) -> tuple[int, int]:
    if (any(type(x) is not int for x in (hwm_seq, seen_mask_u64, seq, seq_max))
            or not 0 <= hwm_seq <= seq_max or not 0 <= seen_mask_u64 <= _MASK
            or not 1 <= seq <= seq_max):
        raise SubcentError("E_SEQ_OUT_OF_RANGE", "Sequence or window out of range")
    if seq > hwm_seq:
        offset = seq - hwm_seq
        return seq, 1 if offset >= 64 else ((seen_mask_u64 << offset) & _MASK) | 1
    age = hwm_seq - seq
    if age >= 64:
        raise SubcentError("E_SEQ_TOO_OLD", "Sequence precedes replay window")
    if seen_mask_u64 & (1 << age):
        raise SubcentError("E_SEQ_REPLAY", "Sequence already used")
    return hwm_seq, seen_mask_u64 | (1 << age)


def _voucher_check(condition, message="Invalid voucher fields"):
    if not condition:
        raise SubcentError("E_VOUCHER_INVALID", message)


def _key_field(schema):
    _voucher_check(schema in (VOUCHER_SCHEMA, META_VOUCHER_SCHEMA))
    return "daemon_pubkey_hex" if schema == META_VOUCHER_SCHEMA else "payer_pubkey_hex"


def _matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _validate_voucher_fields(v):
    key = _key_field(v.get("schema"))
    required = _REQUIRED | {key}
    _voucher_check(required <= v.keys() <= required | _OPTIONAL)
    _voucher_check(_matches(v["tab_id"], r"[ -~]{1,128}"))
    _voucher_check(_matches(v["endpoint"], r"/[A-Za-z0-9_./-]{1,255}"))
    _voucher_check(_matches(v["tool_name"], r"[A-Za-z0-9_.-]{1,128}"))
    _voucher_check(v["unit"] == "USD_MICRO" and v["rail"] in TAB_RAILS)
    _voucher_check(_matches(v["network"], r"[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}"))
    network = v["network"].lower()
    if ("mainnet" in network or re.fullmatch("eip155:0*1", network)
            or network == "bip122:000000000019d6689c085ae165831e93"):
        raise SubcentError("E_MAINNET_BLOCKED", "Network is disabled")
    if type(v["seq_max"]) is not int or not 1 <= v["seq_max"] <= 1_000_000:
        raise SubcentError("E_SEQ_OUT_OF_RANGE", "Invalid sequence ceiling")
    advance_seen_mask(0, 0, v["seq"], seq_max=v["seq_max"])
    for name in ("amount_micro", "issued_at", "tab_cap_micro"):
        if name in v:
            _voucher_check(type(v[name]) is int and (0 if name == "issued_at" else 1) <= v[name] <= MAX_INT)
    _voucher_check(is_digest(v["expected_schema_sha256"]))
    _voucher_check("action_ref" not in v or is_digest(v["action_ref"]))
    _voucher_check(_matches(v[key], r"0[23][0-9a-f]{64}"))
    return key


def _voucher_digest(v):
    unsigned = {k: value for k, value in v.items() if k != "signature_hex"}
    data = strict_jcs_bytes(unsigned, utf16_keys=v["schema"] == VOUCHER_SCHEMA)
    return blake2b256(v["schema"].encode("ascii") + b"\x00" + data)


def sign_voucher(payer_kp: KeyPair, fields: Mapping[str, Any]) -> dict:
    _voucher_check(isinstance(fields, Mapping) and "signature_hex" not in fields)
    v = {"schema": VOUCHER_SCHEMA, "seq_max": DEFAULT_SEQ_MAX, "unit": "USD_MICRO", **fields}
    key = _key_field(v["schema"])
    _voucher_check(v.setdefault(key, payer_kp.pubkey.hex()) == payer_kp.pubkey.hex())
    _validate_voucher_fields({**v, "signature_hex": None})
    v["signature_hex"] = schnorr_sign(_voucher_digest(v), payer_kp.secret_bytes, payer_kp.pubkey).hex()
    return v


def verify_voucher(
    voucher: Mapping[str, Any], *, expected_endpoint: str, expected_tool_name: str,
    expected_amount_micro: int, expected_schema_sha256: str,
) -> dict:
    _voucher_check(isinstance(voucher, Mapping))
    v = dict(voucher)
    key = _validate_voucher_fields(v)
    _voucher_check(v["endpoint"] == expected_endpoint and v["tool_name"] == expected_tool_name)
    _voucher_check(type(expected_amount_micro) is int and v["amount_micro"] == expected_amount_micro)
    signature = v["signature_hex"]
    if not _matches(signature, r"[0-9a-f]{130}") or not schnorr_verify_ct(
        bytes.fromhex(signature), _voucher_digest(v), bytes.fromhex(v[key])
    ):
        raise SubcentError("E_VOUCHER_SIGNATURE", "Invalid voucher signature")
    if v["expected_schema_sha256"] != expected_schema_sha256:
        raise SubcentError("E_SCHEMA_DRIFT", "Voucher does not match the current delivery schema")
    return v


_TABLES = (
    """CREATE TABLE IF NOT EXISTS server_meta(
        id INTEGER PRIMARY KEY CHECK(id=1), server_pubkey_hex TEXT NOT NULL,
        created_at INTEGER NOT NULL, signing_secret BLOB
    )""",
    """CREATE TABLE IF NOT EXISTS tabs(
        tab_id TEXT PRIMARY KEY, payer_pubkey_hex TEXT NOT NULL, rail TEXT NOT NULL,
        network TEXT NOT NULL, seq_max INTEGER NOT NULL, tab_cap_micro INTEGER NOT NULL,
        hwm_seq INTEGER NOT NULL, seen_mask_hex TEXT NOT NULL CHECK(length(seen_mask_hex)=16),
        calls_count INTEGER NOT NULL, total_micro INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('OPEN','SETTLED')), created_at INTEGER NOT NULL,
        settled_at INTEGER, settlement_receipt_json TEXT
    )""",
    """CREATE TABLE IF NOT EXISTS calls(
        tab_id TEXT NOT NULL REFERENCES tabs(tab_id), seq INTEGER NOT NULL,
        endpoint TEXT NOT NULL, tool_name TEXT NOT NULL, protocol TEXT NOT NULL,
        rail TEXT NOT NULL, amount_micro INTEGER NOT NULL, action_ref TEXT NOT NULL,
        input_sha256 TEXT NOT NULL, output_sha256 TEXT NOT NULL, schema_sha256 TEXT NOT NULL,
        receipt_fragment TEXT NOT NULL, response_json TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(tab_id, seq)
    )""",
    """CREATE TABLE IF NOT EXISTS idempotency(
        tab_id TEXT NOT NULL, action_ref TEXT NOT NULL, prior_seq INTEGER NOT NULL,
        endpoint TEXT NOT NULL, amount_micro INTEGER NOT NULL, receipt_fragment TEXT NOT NULL,
        response_json TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(tab_id, action_ref),
        FOREIGN KEY(tab_id, prior_seq) REFERENCES calls(tab_id, seq)
    )""",
    """CREATE TABLE IF NOT EXISTS counters(
        name TEXT PRIMARY KEY, value INTEGER NOT NULL CHECK(typeof(value)='integer' AND value>=0)
    )""",
    """CREATE TABLE IF NOT EXISTS latest_receipt(
        id INTEGER PRIMARY KEY CHECK(id=1), kind TEXT NOT NULL, proof_fragment TEXT NOT NULL,
        bundle_json TEXT NOT NULL, updated_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS l402_payments(
        payment_hash TEXT PRIMARY KEY, endpoint TEXT NOT NULL, tool_name TEXT NOT NULL,
        protocol TEXT NOT NULL, transport TEXT NOT NULL CHECK(transport IN ('http','mcp')),
        payment_rail TEXT NOT NULL, amount_micro INTEGER NOT NULL, amount_sats INTEGER NOT NULL,
        hold_invoice INTEGER NOT NULL CHECK(hold_invoice IN (0,1)),
        status TEXT NOT NULL CHECK(status IN ('PENDING','SETTLED','CANCELLED')),
        bolt11 TEXT NOT NULL, hold_preimage_hex TEXT, schema_sha256 TEXT NOT NULL,
        input_sha256 TEXT, output_sha256 TEXT, receipt_fragment TEXT,
        created_at INTEGER NOT NULL, settled_at INTEGER
    )""",
    """CREATE TABLE IF NOT EXISTS x402_payments(
        payment_id TEXT PRIMARY KEY, payer_sha256 TEXT NOT NULL, network TEXT NOT NULL,
        asset TEXT NOT NULL, scheme TEXT NOT NULL, settlement_mode TEXT NOT NULL,
        facilitator TEXT NOT NULL, payment_rail TEXT NOT NULL, endpoint TEXT NOT NULL,
        tool_name TEXT NOT NULL, transport TEXT NOT NULL CHECK(transport IN ('http','mcp')),
        amount_micro INTEGER NOT NULL, action_ref TEXT NOT NULL, tab_id TEXT,
        schema_sha256 TEXT NOT NULL, input_sha256 TEXT NOT NULL, output_sha256 TEXT NOT NULL,
        settlement_ref_sha256 TEXT NOT NULL, receipt_fragment TEXT NOT NULL,
        response_json TEXT NOT NULL, created_at INTEGER NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS x402_idempotency(
        payer_sha256 TEXT NOT NULL, action_ref TEXT NOT NULL,
        prior_payment_id TEXT NOT NULL REFERENCES x402_payments(payment_id),
        endpoint TEXT NOT NULL, amount_micro INTEGER NOT NULL, receipt_fragment TEXT NOT NULL,
        response_json TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(payer_sha256, action_ref)
    )""",
    """CREATE TABLE IF NOT EXISTS x402_spend_caps(
        payer_sha256 TEXT NOT NULL, scope_id TEXT NOT NULL, cap_micro INTEGER NOT NULL,
        spent_micro INTEGER NOT NULL, updated_at INTEGER NOT NULL,
        PRIMARY KEY(payer_sha256, scope_id)
    )""",
)


def parse_benchmark_pubkeys(raw: str | Iterable[str] | None = None) -> frozenset[str]:
    if raw is None:
        raw = os.getenv("VALUN_BENCHMARK_PUBKEYS", "")
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    keys: set[str] = set()
    for item in items:
        if type(item) is not str:
            raise SubcentError("E_INVALID_INPUT", "Invalid benchmark pubkey")
        cleaned = item.strip().lower()
        if not cleaned:
            continue
        if not _matches(cleaned, r"0[23][0-9a-f]{64}"):
            raise SubcentError("E_INVALID_INPUT", "Invalid benchmark pubkey format")
        keys.add(cleaned)
    return frozenset(keys)


def _now(now_sec=None):
    if now_sec is None:
        return time.time_ns() // 1_000_000_000
    return require_int(now_sec, name="now_sec", allow_zero=True)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _tab_hash(tab_id):
    return _sha(b"valun-subcent/tab/1\x00" + tab_id.encode("ascii"))


def _json(value):
    return strict_jcs_bytes(value).decode("utf-8")


def _load_stored(text):
    return strict_json_loads(text, max_bytes=len(text.encode("utf-8")))


def _bump(db, name, amount=1):
    db.execute(
        """INSERT INTO counters(name,value) VALUES(?,?)
           ON CONFLICT(name) DO UPDATE SET value=value+excluded.value""", (name, amount)
    )


def _save_latest(db, kind, receipt, now):
    db.execute(
        "INSERT OR REPLACE INTO latest_receipt VALUES(1,?,?,?,?)",
        (kind, receipt["proof_fragment"], _json(receipt["bundle"]), now),
    )


@dataclass(frozen=True, slots=True)
class _Call:
    voucher: Mapping
    protocol: str
    args_json: bytes
    schema_json: bytes
    action_ref: str
    now_sec: int
    expected_cumulative_micro: int | None = None


class ClearingLedger:
    """One serialized SQLite connection per instance. Tool execution holds no lock."""

    def __init__(self, db_path: str | Path, *, server_kp: KeyPair | None = None,
                 endpoint_prices: Mapping[str, int] | None = None,
                 benchmark_pubkeys: str | Iterable[str] | None = None):
        prices = ENDPOINT_PRICES if endpoint_prices is None else endpoint_prices
        if not isinstance(prices, Mapping) or not prices:
            raise SubcentError("E_INVALID_INPUT", "Expected a price table")
        self.endpoint_prices = MappingProxyType(dict(prices))
        self.benchmark_pubkeys = parse_benchmark_pubkeys(benchmark_pubkeys)
        self._l402_locks_guard = threading.Lock()
        self._l402_locks: dict[str, threading.Lock] = {}
        self._x402_locks_guard = threading.Lock()
        self._x402_locks: dict[str, threading.Lock] = {}
        for path, price in self.endpoint_prices.items():
            require_int(price, name="price_micro")
            if (not _matches(path, r"/[A-Za-z0-9_./-]{1,255}")
                    or price != ENDPOINT_PRICES.get(path, price)):
                raise SubcentError("E_INVALID_INPUT", "Invalid path or built-in price")
        self._lock = threading.RLock()
        self._db = sqlite3.connect(db_path, isolation_level=None, check_same_thread=False, timeout=10)
        self._db.row_factory = sqlite3.Row
        try:
            self._db.execute("PRAGMA busy_timeout=10000")
            mode = self._retry("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode != "wal" and str(db_path) != ":memory:":
                raise sqlite3.OperationalError("WAL unavailable for ledger")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA foreign_keys=ON")
            with self._transaction() as db:
                for statement in _TABLES:
                    db.execute(statement)
                row = db.execute("SELECT * FROM server_meta WHERE id=1").fetchone()
                if row is None:
                    self.server_kp = server_kp or KeyPair.generate()
                    db.execute("INSERT INTO server_meta VALUES(1,?,?,?)", (
                        self.server_kp.pubkey.hex(), _now(),
                        self.server_kp.secret_bytes if server_kp is None else None,
                    ))
                else:
                    if server_kp is None and row["signing_secret"] is None:
                        raise SubcentError("E_INVALID_INPUT", "This ledger requires its injected signing key")
                    self.server_kp = server_kp or KeyPair.from_secret(row["signing_secret"])
                    if self.server_kp.pubkey.hex() != row["server_pubkey_hex"]:
                        raise SubcentError("E_INVALID_INPUT", "Ledger signing key mismatch")
        except BaseException:
            self._db.close()
            raise

    @property
    def server_pubkey_hex(self):
        return self.server_kp.pubkey.hex()

    def close(self):
        with self._lock:
            self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _retry(self, sql):
        for attempt in range(5):
            try:
                return self._db.execute(sql)
            except sqlite3.OperationalError as exc:
                code = getattr(exc, "sqlite_errorcode", 0) & 255
                if code not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or attempt == 4:
                    raise
                time.sleep(0.01 * (2 ** attempt))

    @contextmanager
    def _transaction(self, *, read=False):
        with self._lock:
            self._retry("BEGIN" if read else "BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise

    @staticmethod
    def _check_tab(db, call):
        """Read-only until all admission checks pass. Also used at commit."""
        v = call.voucher
        tab_id = v["tab_id"]
        tab = db.execute("SELECT * FROM tabs WHERE tab_id=?", (tab_id,)).fetchone()
        cap = v.get("tab_cap_micro", DEFAULT_TAB_CAP_MICRO)
        payer = v[_key_field(v["schema"])]
        hwm = mask = count = total = 0
        if tab is not None:
            if tab["status"] != "OPEN":
                raise SubcentError("E_TAB_CLOSED", "Tab is settled")
            _voucher_check(payer == tab["payer_pubkey_hex"], "Tab payer mismatch")
            _voucher_check(all(tab[k] == v[k] for k in ("rail", "network", "seq_max"))
                           and tab["tab_cap_micro"] == cap, "Tab terms changed")
            hwm, mask = tab["hwm_seq"], int(tab["seen_mask_hex"], 16)
            count, total = tab["calls_count"], tab["total_micro"]
        hwm, mask = advance_seen_mask(hwm, mask, v["seq"], seq_max=v["seq_max"])
        prior = db.execute(
            "SELECT * FROM idempotency WHERE tab_id=? AND action_ref=?", (tab_id, call.action_ref)
        ).fetchone()
        if prior:
            raise SubcentError("E_RETRY_LOOP_DETECTED", "Action already delivered", details={
                "action_ref": call.action_ref, "prior_seq": prior["prior_seq"],
                "prior_receipt_fragment": prior["receipt_fragment"],
                "prior_response": _load_stored(prior["response_json"]), "incremental_spend_micro": 0,
            })
        total += v["amount_micro"]
        if total > cap:
            raise SubcentError("E_TAB_CAP_EXCEEDED", "Tab limit exceeded")
        expected = call.expected_cumulative_micro
        if expected is not None and (type(expected) is not int or expected != total):
            raise SubcentError("E_HTTP402_INVALID", "Cumulative amount does not match tab")
        return {
            "tab_id": tab_id, "status": "OPEN", "seq_max": v["seq_max"], "tab_cap_micro": cap,
            "hwm_seq": hwm, "seen_mask_hex": f"{mask:016x}", "calls_count": count + 1,
            "total_micro": total,
        }

    @contextmanager
    def _checked_tab(self, call):
        # Persist a rejection counter only for an admission failure. An exception
        # from any later write or signing operation rolls back the entire call.
        with self._transaction() as db:
            try:
                state = self._check_tab(db, call)
            except SubcentError as exc:
                if exc.code in ("E_SEQ_REPLAY", "E_SEQ_TOO_OLD"):
                    _bump(db, "replays_blocked")
                elif exc.code == "E_RETRY_LOOP_DETECTED":
                    _bump(db, "retry_loops_killed")
                else:
                    raise
                rejected = exc
            else:
                yield db, state
                return
        raise rejected

    def preflight_tab_call(
        self, voucher: Mapping, *, endpoint: str, tool_name: str, args: Mapping, schema: Mapping,
        protocol: str = "http", amount_micro: int | None = None,
        idempotency_key: str | None = None, now_sec: int | None = None,
        expected_cumulative_micro: int | None = None,
    ) -> _Call:
        """Authenticate against server-selected route, price and schema. No spend is reserved."""
        if (type(endpoint) is not str or endpoint not in self.endpoint_prices
                or not _matches(tool_name, r"[A-Za-z0-9_.-]{1,128}")
                or (endpoint in ENDPOINT_PRICES and tool_name != endpoint[4:].replace("-", "_"))
                or protocol not in PROTOCOLS):
            raise SubcentError("E_INVALID_INPUT", "Unknown route, tool or protocol")
        if not isinstance(args, Mapping) or not isinstance(schema, Mapping):
            raise SubcentError("E_INVALID_INPUT", "Expected arguments and schema objects")
        price = self.endpoint_prices[endpoint]
        if amount_micro is not None:
            _voucher_check(type(amount_micro) is int and amount_micro == price)
        now = _now(now_sec)
        schema_json = strict_jcs_bytes(dict(schema), utf16_keys=True)
        schema_hash = compute_schema_sha256(strict_json_loads(schema_json))
        v = verify_voucher(
            voucher, expected_endpoint=endpoint, expected_tool_name=tool_name,
            expected_amount_micro=price, expected_schema_sha256=schema_hash,
        )
        args_json = strict_jcs_bytes(dict(args), utf16_keys=True)
        action = compute_action_ref(
            tool_name if protocol == "mcp" else endpoint, strict_json_loads(args_json),
            now_sec=now, idempotency_key=idempotency_key,
        )
        _voucher_check(v.get("action_ref", action) == action, "Action commitment mismatch")
        call = _Call(MappingProxyType(v), protocol, args_json, schema_json, action, now,
                     expected_cumulative_micro)
        with self._checked_tab(call):
            return call

    def record_paid_call(
        self, voucher: Mapping, *, execute: Callable, endpoint: str, tool_name: str,
        args: Mapping, schema: Mapping, protocol: str = "http", amount_micro: int | None = None,
        idempotency_key: str | None = None, now_sec: int | None = None,
        expected_cumulative_micro: int | None = None,
    ) -> dict:
        """Run execute(args) or a zero-argument callback exactly once after preflight."""
        call = self.preflight_tab_call(
            voucher, endpoint=endpoint, tool_name=tool_name, args=args, schema=schema,
            protocol=protocol, amount_micro=amount_micro, idempotency_key=idempotency_key,
            now_sec=now_sec, expected_cumulative_micro=expected_cumulative_micro,
        )
        # Determine arity before invocation. A tool's own TypeError must never trigger a retry.
        signature = inspect.signature(execute)
        try:
            signature.bind()
        except TypeError:
            inputs = (strict_json_loads(call.args_json),)
        else:
            inputs = ()
        try:
            payload = execute(*inputs)
        except SubcentError as exc:
            if exc.code == "E_SSRF_BLOCKED":
                self.record_ssrf_block()
            raise
        return self.commit_paid_call(call, payload)

    authorize_and_reserve_or_dedupe = record_paid_call

    def commit_paid_call(self, call: _Call, payload: Mapping) -> dict:
        """Latch delivery, recheck all mutable state, sign and save atomically."""
        v, now = call.voucher, call.now_sec
        if not isinstance(payload, Mapping):
            raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Expected a delivery object")
        try:
            output = strict_jcs_bytes(dict(payload), utf16_keys=True)
        except SubcentError as exc:
            raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Noncanonical tool output") from exc
        response = strict_json_loads(output, max_bytes=len(output))
        schema_hash = enforce_schema_latch(
            response, strict_json_loads(call.schema_json), v["expected_schema_sha256"]
        )
        with self._checked_tab(call) as (db, state):
            tab_id = v["tab_id"]
            amount = v["amount_micro"]
            public = {
                "unit": "USD_MICRO", "leaked_micro": 0, "custody_held_micro": 0,
                "tab_id_sha256": _tab_hash(tab_id), "seq": v["seq"], "seq_max": v["seq_max"],
                "endpoint": v["endpoint"], "tool_name": v["tool_name"], "rail": v["rail"],
                "protocol": call.protocol, "payment_rail": "x402-testnet", "amount_micro": amount,
                "created_at": now, "action_ref": call.action_ref, "input_sha256": _sha(call.args_json),
                "output_sha256": _sha(output), "schema_sha256": schema_hash,
                "tab_cap_micro": state["tab_cap_micro"], "calls_count": state["calls_count"],
                "total_micro": state["total_micro"],
            }
            receipt = build_receipt(CALL_RECEIPT_SCHEMA, public, self.server_kp)
            fragment = receipt["proof_fragment"]
            response_json = output.decode("utf-8")
            db.execute(
                """INSERT INTO tabs(tab_id,payer_pubkey_hex,rail,network,seq_max,tab_cap_micro,
                   hwm_seq,seen_mask_hex,calls_count,total_micro,status,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,'OPEN',?) ON CONFLICT(tab_id) DO UPDATE SET
                   hwm_seq=excluded.hwm_seq,seen_mask_hex=excluded.seen_mask_hex,
                   calls_count=excluded.calls_count,total_micro=excluded.total_micro""",
                (tab_id, v[_key_field(v["schema"])], v["rail"], v["network"], v["seq_max"],
                 state["tab_cap_micro"], state["hwm_seq"], state["seen_mask_hex"],
                 state["calls_count"], state["total_micro"], now),
            )
            db.execute(
                """INSERT INTO calls(tab_id,seq,endpoint,tool_name,protocol,rail,amount_micro,
                   action_ref,input_sha256,output_sha256,schema_sha256,receipt_fragment,response_json,
                   created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (tab_id, v["seq"], v["endpoint"], v["tool_name"], call.protocol, v["rail"],
                 amount, call.action_ref, public["input_sha256"], public["output_sha256"],
                 schema_hash, fragment, response_json, now),
            )
            db.execute(
                """INSERT INTO idempotency(tab_id,action_ref,prior_seq,endpoint,amount_micro,
                   receipt_fragment,response_json,created_at) VALUES(?,?,?,?,?,?,?,?)""",
                (tab_id, call.action_ref, v["seq"], v["endpoint"], amount, fragment, response_json, now),
            )
            _bump(db, "gross_micro_calls")
            _bump(db, "gross_volume_micro", amount)
            _bump(db, "endpoint:" + v["endpoint"])
            _bump(db, "protocol:" + call.protocol)
            _save_latest(db, "call", receipt, now)
            return {
                "ok": True, "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
                "response": response, "receipt": receipt, "tab": state, "action_ref": call.action_ref,
                "amount_micro": amount, "proof_fragment": fragment, "verify_url": receipt["verify_url"],
            }

    def settle_tab(
        self, tab_id: str, *, payer_pubkey_hex: str | None = None, now_sec: int | None = None
    ) -> dict:
        if not _matches(tab_id, r"[ -~]{1,128}"):
            raise SubcentError("E_INVALID_INPUT", "Invalid tab identifier")
        now = _now(now_sec)
        with self._transaction() as db:
            tab = db.execute("SELECT * FROM tabs WHERE tab_id=?", (tab_id,)).fetchone()
            if tab is None:
                raise SubcentError("E_TAB_NOT_FOUND", "Unknown tab")
            if payer_pubkey_hex is not None:
                _voucher_check(tab["payer_pubkey_hex"] == payer_pubkey_hex, "Tab payer mismatch")
            if tab["status"] == "SETTLED":
                return _load_stored(tab["settlement_receipt_json"])
            # Commit to a sequence-ordered list of fixed-width call digests.
            commitment = hashlib.sha256(b"valun-subcent/calls/1\x00")
            count = total = 0
            for row in db.execute(
                "SELECT endpoint,amount_micro,receipt_fragment FROM calls WHERE tab_id=? ORDER BY seq", (tab_id,)
            ):
                if row["amount_micro"] != self.endpoint_prices.get(row["endpoint"]):
                    raise SubcentError("E_BUNDLE_FORMAT", "Inconsistent call price")
                count += 1
                total += row["amount_micro"]
                commitment.update(hashlib.sha256(row["receipt_fragment"].encode("ascii")).digest())
            if count != tab["calls_count"] or total != tab["total_micro"]:
                raise SubcentError("E_BUNDLE_FORMAT", "Inconsistent tab totals")
            payload = {
                "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
                "tab_id_sha256": _tab_hash(tab_id), "tab_cap_micro": tab["tab_cap_micro"],
                "calls_count": count, "calls_sha256": commitment.hexdigest(),
                "total_micro": total, "net_settlement_micro": total, "settlement_tickets": 1,
                "batch_compression": f"{count} -> 1", "settled_at": now,
                **fee_metrics(count, 1),
            }
            receipt = build_receipt(TAB_SETTLEMENT_SCHEMA, payload, self.server_kp)
            result = {
                "ok": True, **payload, "receipt": receipt, "proof_fragment": receipt["proof_fragment"],
                "verify_url": receipt["verify_url"],
            }
            db.execute(
                "UPDATE tabs SET status='SETTLED',settled_at=?,settlement_receipt_json=? WHERE tab_id=?",
                (now, _json(result), tab_id),
            )
            _bump(db, "tabs_settled")
            _bump(db, "calls_batched_total", count)
            _save_latest(db, "settlement", receipt, now)
            return result

    def _l402_lock(self, payment_hash_hex: str) -> threading.Lock:
        with self._l402_locks_guard:
            lock = self._l402_locks.get(payment_hash_hex)
            if lock is None:
                lock = threading.Lock()
                self._l402_locks[payment_hash_hex] = lock
            return lock

    def register_l402_invoice(
        self,
        invoice: CreatedInvoice,
        *,
        endpoint: str,
        tool_name: str,
        transport: str,
        amount_micro: int,
        schema_sha256: str,
        now_sec: int | None = None,
    ) -> None:
        if (
            endpoint not in self.endpoint_prices
            or self.endpoint_prices[endpoint] != amount_micro
            or transport not in ("http", "mcp")
            or invoice.payment_rail not in L402_PAYMENT_RAILS
            or not is_digest(invoice.payment_hash_hex)
            or not is_digest(schema_sha256)
        ):
            raise SubcentError("E_INVALID_INPUT", "Invalid L402 invoice registration")
        now = _now(now_sec)
        with self._transaction() as db:
            db.execute(
                """INSERT INTO l402_payments(
                   payment_hash,endpoint,tool_name,protocol,transport,payment_rail,
                   amount_micro,amount_sats,hold_invoice,status,bolt11,hold_preimage_hex,
                   schema_sha256,created_at) VALUES(?,?,?,?,?,?,?,?,?,'PENDING',?,?,?,?)""",
                (
                    invoice.payment_hash_hex, endpoint, tool_name, "l402", transport,
                    invoice.payment_rail, amount_micro, invoice.amount_sats,
                    1 if invoice.is_hold else 0, invoice.bolt11,
                    invoice.preimage_hex if invoice.is_hold else None,
                    schema_sha256, now,
                ),
            )

    def _cancel_hold_on_fault(
        self, payment_hash_hex: str, backend: LightningBackend, *, now: int
    ) -> bool:
        try:
            backend.cancel_invoice(payment_hash_hex)
        except Exception:
            pass
        with self._transaction() as db:
            cur = db.execute(
                """UPDATE l402_payments
                   SET status='CANCELLED', hold_preimage_hex=NULL, settled_at=?
                   WHERE payment_hash=? AND status='PENDING'""",
                (now, payment_hash_hex),
            )
            if cur.rowcount == 1:
                _bump(db, "hold_invoices_cancelled_on_fault")
                return True
        return False

    def execute_l402_call(
        self,
        *,
        macaroon_payload: Mapping[str, Any],
        preimage_hex: str,
        backend: LightningBackend,
        execute: Callable,
        endpoint: str,
        tool_name: str,
        transport: str,
        args: Mapping[str, Any],
        schema: Mapping[str, Any],
        now_sec: int | None = None,
    ) -> dict:
        if (
            type(endpoint) is not str
            or endpoint not in self.endpoint_prices
            or transport not in ("http", "mcp")
            or not isinstance(args, Mapping)
            or not isinstance(schema, Mapping)
        ):
            raise SubcentError("E_INVALID_INPUT", "Invalid L402 call parameters")
        payment_hash_hex = macaroon_payload["payment_hash"]
        amount_micro = self.endpoint_prices[endpoint]
        amount_sats = macaroon_payload["amount_sats"]
        payment_rail = macaroon_payload["payment_rail"]
        is_hold = bool(macaroon_payload["hold"])
        if (
            macaroon_payload["endpoint"] != endpoint
            or macaroon_payload["tool_name"] != tool_name
            or macaroon_payload["amount_micro"] != amount_micro
        ):
            raise SubcentError("E_L402_INVALID", "L402 macaroon endpoint or price mismatch")

        now = _now(now_sec)
        schema_json = strict_jcs_bytes(dict(schema), utf16_keys=True)
        expected_schema_sha256 = compute_schema_sha256(strict_json_loads(schema_json))
        if macaroon_payload["schema_sha256"] != expected_schema_sha256:
            raise SubcentError("E_SCHEMA_DRIFT", "L402 schema commitment mismatch")
        args_json = strict_jcs_bytes(dict(args), utf16_keys=True)

        if not is_hold:
            if not verify_l402_preimage_hex(preimage_hex, payment_hash_hex):
                raise SubcentError("E_L402_INVALID", "Invalid L402 preimage")
        elif preimage_hex not in ("", "hold"):
            if not verify_l402_preimage_hex(preimage_hex, payment_hash_hex):
                raise SubcentError("E_L402_INVALID", "Invalid L402 preimage")

        with self._l402_lock(payment_hash_hex):
            with self._transaction() as db:
                row = db.execute(
                    "SELECT * FROM l402_payments WHERE payment_hash=?", (payment_hash_hex,)
                ).fetchone()
                if row is None:
                    raise SubcentError("E_L402_INVALID", "Unknown L402 payment_hash")
                if row["status"] == "SETTLED":
                    _bump(db, "replays_blocked")
                    rejected: SubcentError | None = SubcentError(
                        "E_L402_REPLAY", "Lightning payment_hash already redeemed"
                    )
                elif row["status"] == "CANCELLED":
                    _bump(db, "replays_blocked")
                    rejected = SubcentError(
                        "E_L402_CANCELLED", "Lightning hold invoice was cancelled"
                    )
                else:
                    rejected = None
                    if (
                        row["endpoint"] != endpoint
                        or row["tool_name"] != tool_name
                        or row["amount_micro"] != amount_micro
                        or row["amount_sats"] != amount_sats
                        or row["payment_rail"] != payment_rail
                        or bool(row["hold_invoice"]) != is_hold
                        or row["schema_sha256"] != expected_schema_sha256
                    ):
                        raise SubcentError("E_L402_INVALID", "L402 invoice record mismatch")
                    bolt11 = row["bolt11"]
                    hold_preimage_hex = row["hold_preimage_hex"]
            if rejected is not None:
                raise rejected

            validate_l402_bolt11(
                bolt11,
                expected_amount_sats=amount_sats,
                expected_payment_hash_hex=payment_hash_hex,
                provider_name=backend.provider_name,
                hold_invoice=bool(is_hold or backend.hold_invoice),
                now_sec=now,
                min_remaining_sec=0,
                expected_payment_rail=payment_rail,
            )

            hold_needs_settle = False
            if is_hold:
                status = backend.lookup_invoice(payment_hash_hex, expected_msat=amount_sats * 1000)
                if status.state == "OPEN":
                    raise SubcentError("E_PAYMENT_REQUIRED", "Lightning hold invoice HTLC not yet accepted")
                if status.state == "CANCELLED":
                    with self._transaction() as db:
                        db.execute(
                            """UPDATE l402_payments SET status='CANCELLED', hold_preimage_hex=NULL, settled_at=?
                               WHERE payment_hash=? AND status='PENDING'""",
                            (now, payment_hash_hex),
                        )
                    raise SubcentError("E_L402_CANCELLED", "Lightning hold invoice was cancelled")
                if status.state == "ACCEPTED":
                    if status.coverage_msat != amount_sats * 1000:
                        raise SubcentError("E_PAYMENT_REQUIRED", "Hold invoice HTLC coverage incomplete")
                    if not (hold_preimage_hex and verify_l402_preimage_hex(hold_preimage_hex, payment_hash_hex)):
                        raise SubcentError("E_L402_INVALID", "Server hold preimage missing or invalid")
                    hold_needs_settle = True
                elif status.state == "SETTLED":
                    if not verify_l402_preimage_hex(preimage_hex, payment_hash_hex):
                        raise SubcentError("E_L402_INVALID", "Settled invoice requires valid preimage")
                else:
                    raise SubcentError("E_L402_INVALID", "Unexpected hold invoice state")

            signature = inspect.signature(execute)
            try:
                signature.bind()
            except TypeError:
                inputs = (strict_json_loads(args_json),)
            else:
                inputs = ()

            try:
                payload = execute(*inputs)
                if not isinstance(payload, Mapping):
                    raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Expected a delivery object")
                try:
                    output = strict_jcs_bytes(dict(payload), utf16_keys=True)
                except SubcentError as exc:
                    raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Noncanonical tool output") from exc
                response = strict_json_loads(output, max_bytes=len(output))
                schema_hash = enforce_schema_latch(
                    response, strict_json_loads(schema_json), expected_schema_sha256
                )
            except SubcentError as exc:
                if exc.code == "E_SSRF_BLOCKED":
                    self.record_ssrf_block()
                if hold_needs_settle:
                    if self._cancel_hold_on_fault(payment_hash_hex, backend, now=now):
                        exc.hold_cancelled = True
                raise
            except Exception as exc:
                if hold_needs_settle:
                    self._cancel_hold_on_fault(payment_hash_hex, backend, now=now)
                raise exc

            settled_preimage_hex = hold_preimage_hex if hold_needs_settle else preimage_hex
            if hold_needs_settle:
                backend.settle_invoice(hold_preimage_hex, expected_payment_hash_hex=payment_hash_hex)

            with self._transaction() as db:
                current = db.execute(
                    "SELECT status FROM l402_payments WHERE payment_hash=?", (payment_hash_hex,)
                ).fetchone()
                if current is None or current["status"] != "PENDING":
                    _bump(db, "replays_blocked")
                    race_rejected: SubcentError | None = SubcentError(
                        "E_L402_REPLAY", "Lightning payment_hash already redeemed"
                    )
                else:
                    race_rejected = None
                    public = {
                        "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
                        "endpoint": endpoint, "tool_name": tool_name, "rail": "l402",
                        "protocol": "l402", "transport": transport, "payment_rail": payment_rail,
                        "payment_hash": payment_hash_hex, "amount_micro": amount_micro,
                        "amount_sats": amount_sats, "hold_invoice": is_hold,
                        "input_sha256": _sha(args_json), "output_sha256": _sha(output),
                        "schema_sha256": schema_hash, "created_at": now,
                    }
                    receipt = build_receipt(L402_RECEIPT_SCHEMA, public, self.server_kp)
                    fragment = receipt["proof_fragment"]
                    db.execute(
                        """UPDATE l402_payments
                           SET status='SETTLED', hold_preimage_hex=NULL, input_sha256=?,
                               output_sha256=?, receipt_fragment=?, settled_at=?
                           WHERE payment_hash=?""",
                        (public["input_sha256"], public["output_sha256"], fragment, now, payment_hash_hex),
                    )
                    _bump(db, "gross_micro_calls")
                    _bump(db, "gross_volume_micro", amount_micro)
                    _bump(db, "endpoint:" + endpoint)
                    _bump(db, "protocol:l402")
                    _save_latest(db, "call", receipt, now)
                    result = {
                        "ok": True, "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
                        "response": response, "receipt": receipt, "amount_micro": amount_micro,
                        "amount_sats": amount_sats, "payment_rail": payment_rail,
                        "payment_hash": payment_hash_hex, "hold_invoice": is_hold,
                        "proof_fragment": fragment, "verify_url": receipt["verify_url"],
                        "preimage_hex": settled_preimage_hex if is_hold else None,
                    }
            if race_rejected is not None:
                raise race_rejected
            return result

    def _x402_payer_lock(self, payer_sha256: str) -> threading.Lock:
        with self._x402_locks_guard:
            lock = self._x402_locks.get(payer_sha256)
            if lock is None:
                lock = threading.Lock()
                self._x402_locks[payer_sha256] = lock
            return lock

    def execute_x402_facilitator_call(
        self,
        *,
        payment_ctx: Mapping[str, Any],
        backend: X402FacilitatorBackend,
        execute: Callable,
        endpoint: str,
        tool_name: str,
        transport: str,
        args: Mapping[str, Any],
        schema: Mapping[str, Any],
        idempotency_key: str | None = None,
        tab_cap_micro: int = DEFAULT_TAB_CAP_MICRO,
        now_sec: int | None = None,
    ) -> dict:
        if (
            type(endpoint) is not str
            or endpoint not in self.endpoint_prices
            or transport not in ("http", "mcp")
            or not isinstance(args, Mapping)
            or not isinstance(schema, Mapping)
            or backend.payment_rail not in X402_FACILITATOR_PAYMENT_RAILS
        ):
            raise SubcentError("E_INVALID_INPUT", "Invalid x402 call parameters")

        now = _now(now_sec)
        amount_micro = self.endpoint_prices[endpoint]
        schema_json = strict_jcs_bytes(dict(schema), utf16_keys=True)
        expected_schema_sha256 = compute_schema_sha256(strict_json_loads(schema_json))
        args_json = strict_jcs_bytes(dict(args), utf16_keys=True)
        action_ref = compute_action_ref(
            tool_name if transport == "mcp" else endpoint,
            strict_json_loads(args_json),
            now_sec=now,
            idempotency_key=idempotency_key,
        )

        accepted = payment_ctx["accepted"]
        auth = payment_ctx["authorization"]
        payment_payload = payment_ctx["payment_payload"]
        requirements = backend.match_requirements(
            accepted,
            amount_micro=amount_micro,
            schema_sha256=expected_schema_sha256,
            max_batch_micro=tab_cap_micro,
        )
        valid_after = int(auth["validAfter"])
        valid_before = int(auth["validBefore"])
        if now < valid_after or now >= valid_before:
            raise SubcentError("E_X402_INVALID", "x402 payment authorization outside validity window")

        payer = auth["from"]
        payer_sha256 = compute_x402_payer_sha256(payer)
        payment_id = compute_x402_payment_id(
            network=backend.network,
            asset=backend.asset,
            payer=payer,
            nonce=auth["nonce"],
        )
        scope_id = payment_ctx.get("tab_id")
        requested_cap = payment_ctx.get("max_batch_micro")
        effective_cap = tab_cap_micro
        if requested_cap is not None:
            require_int(requested_cap, name="max_batch_micro")
            if requested_cap > tab_cap_micro:
                raise SubcentError("E_TAB_CAP_EXCEEDED", "Tab limit exceeded")
            effective_cap = requested_cap

        with self._x402_payer_lock(payer_sha256):
            with self._transaction() as db:
                existing = db.execute(
                    "SELECT payment_id FROM x402_payments WHERE payment_id=?",
                    (payment_id,),
                ).fetchone()
                if existing is not None:
                    _bump(db, "replays_blocked")
                    rejected: SubcentError | None = SubcentError(
                        "E_X402_REPLAY", "x402 payment authorization already redeemed"
                    )
                else:
                    prior = db.execute(
                        "SELECT * FROM x402_idempotency WHERE payer_sha256=? AND action_ref=?",
                        (payer_sha256, action_ref),
                    ).fetchone()
                    if prior is not None:
                        _bump(db, "retry_loops_killed")
                        rejected = SubcentError(
                            "E_RETRY_LOOP_DETECTED",
                            "Action already delivered",
                            details={
                                "action_ref": action_ref,
                                "prior_payment_id": prior["prior_payment_id"],
                                "prior_receipt_fragment": prior["receipt_fragment"],
                                "prior_response": _load_stored(prior["response_json"]),
                                "incremental_spend_micro": 0,
                            },
                        )
                    else:
                        rejected = None
                        if scope_id is not None:
                            cap_row = db.execute(
                                "SELECT cap_micro, spent_micro FROM x402_spend_caps WHERE payer_sha256=? AND scope_id=?",
                                (payer_sha256, scope_id),
                            ).fetchone()
                            if cap_row is not None:
                                if cap_row["cap_micro"] != effective_cap:
                                    raise SubcentError("E_X402_INVALID", "Spend cage cap changed for session tab")
                                if cap_row["spent_micro"] + amount_micro > cap_row["cap_micro"]:
                                    raise SubcentError("E_TAB_CAP_EXCEEDED", "Tab limit exceeded")
                            elif amount_micro > effective_cap:
                                raise SubcentError("E_TAB_CAP_EXCEEDED", "Tab limit exceeded")
            if rejected is not None:
                raise rejected

            verify_res = backend.verify(payment_payload, requirements)
            if not verify_res.is_valid:
                raise SubcentError("E_X402_INVALID", "x402 facilitator rejected payment verification")

            signature = inspect.signature(execute)
            try:
                signature.bind()
            except TypeError:
                inputs = (strict_json_loads(args_json),)
            else:
                inputs = ()

            try:
                payload = execute(*inputs)
                if not isinstance(payload, Mapping):
                    raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Expected a delivery object")
                try:
                    output = strict_jcs_bytes(dict(payload), utf16_keys=True)
                except SubcentError as exc:
                    raise SubcentError("E_DELIVERY_SCHEMA_MISMATCH", "Noncanonical tool output") from exc
                response = strict_json_loads(output, max_bytes=len(output))
                schema_hash = enforce_schema_latch(
                    response, strict_json_loads(schema_json), expected_schema_sha256
                )
            except SubcentError as exc:
                if exc.code == "E_SSRF_BLOCKED":
                    self.record_ssrf_block()
                exc.settlement_skipped = True
                raise

            settle_res = backend.settle(payment_payload, requirements)
            if not settle_res.success or not settle_res.transaction:
                raise SubcentError("E_X402_INVALID", "x402 facilitator failed to settle payment")

            settlement_ref_sha256 = compute_settlement_ref_sha256(settle_res.transaction)
            with self._transaction() as db:
                dup = db.execute(
                    "SELECT payment_id FROM x402_payments WHERE payment_id=?",
                    (payment_id,),
                ).fetchone()
                if dup is not None:
                    _bump(db, "replays_blocked")
                    race_rejected: SubcentError | None = SubcentError(
                        "E_X402_REPLAY", "x402 payment authorization already redeemed"
                    )
                else:
                    race_rejected = None
                    public = {
                        "unit": "USD_MICRO",
                        "custody_held_micro": 0,
                        "leaked_micro": 0,
                        "endpoint": endpoint,
                        "tool_name": tool_name,
                        "rail": "x402",
                        "protocol": "x402_base",
                        "transport": transport,
                        "payment_rail": backend.payment_rail,
                        "network": backend.network,
                        "asset": backend.asset,
                        "scheme": requirements["scheme"],
                        "settlement_mode": settle_res.settlement_mode,
                        "facilitator": backend.provider_name,
                        "payment_id": payment_id,
                        "payer_sha256": payer_sha256,
                        "settlement_ref_sha256": settlement_ref_sha256,
                        "action_ref": action_ref,
                        "amount_micro": amount_micro,
                        "input_sha256": _sha(args_json),
                        "output_sha256": _sha(output),
                        "schema_sha256": schema_hash,
                        "created_at": now,
                    }
                    receipt = build_receipt(X402_RECEIPT_SCHEMA, public, self.server_kp)
                    fragment = receipt["proof_fragment"]
                    response_json = output.decode("utf-8")
                    db.execute(
                        """INSERT INTO x402_payments(
                           payment_id,payer_sha256,network,asset,scheme,settlement_mode,facilitator,
                           payment_rail,endpoint,tool_name,transport,amount_micro,action_ref,tab_id,
                           schema_sha256,input_sha256,output_sha256,settlement_ref_sha256,
                           receipt_fragment,response_json,created_at)
                           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            payment_id, payer_sha256, backend.network, backend.asset,
                            requirements["scheme"], settle_res.settlement_mode, backend.provider_name,
                            backend.payment_rail, endpoint, tool_name, transport, amount_micro,
                            action_ref, scope_id, schema_hash, public["input_sha256"],
                            public["output_sha256"], settlement_ref_sha256, fragment, response_json, now,
                        ),
                    )
                    db.execute(
                        """INSERT INTO x402_idempotency(
                           payer_sha256,action_ref,prior_payment_id,endpoint,amount_micro,
                           receipt_fragment,response_json,created_at)
                           VALUES(?,?,?,?,?,?,?,?)""",
                        (
                            payer_sha256, action_ref, payment_id, endpoint, amount_micro,
                            fragment, response_json, now,
                        ),
                    )
                    if scope_id is not None:
                        db.execute(
                            """INSERT INTO x402_spend_caps(payer_sha256,scope_id,cap_micro,spent_micro,updated_at)
                               VALUES(?,?,?,?,?)
                               ON CONFLICT(payer_sha256,scope_id) DO UPDATE SET
                               spent_micro=spent_micro+excluded.spent_micro, updated_at=excluded.updated_at""",
                            (payer_sha256, scope_id, effective_cap, amount_micro, now),
                        )
                    _bump(db, "gross_micro_calls")
                    _bump(db, "gross_volume_micro", amount_micro)
                    _bump(db, "endpoint:" + endpoint)
                    _bump(db, "protocol:x402_base")
                    _save_latest(db, "call", receipt, now)
                    result = {
                        "ok": True,
                        "unit": "USD_MICRO",
                        "custody_held_micro": 0,
                        "leaked_micro": 0,
                        "response": response,
                        "receipt": receipt,
                        "amount_micro": amount_micro,
                        "payment_rail": backend.payment_rail,
                        "payment_id": payment_id,
                        "network": backend.network,
                        "asset": backend.asset,
                        "scheme": requirements["scheme"],
                        "settlement_mode": settle_res.settlement_mode,
                        "facilitator": backend.provider_name,
                        "transaction": settle_res.transaction,
                        "payer": settle_res.payer,
                        "action_ref": action_ref,
                        "proof_fragment": fragment,
                        "verify_url": receipt["verify_url"],
                    }
            if race_rejected is not None:
                raise race_rejected
            return result

    def record_ssrf_block(self):
        with self._transaction() as db:
            _bump(db, "ssrf_blocked")

    def get_latest_receipt(self) -> dict:
        with self._transaction(read=True) as db:
            row = db.execute("SELECT * FROM latest_receipt WHERE id=1").fetchone()
            if not row:
                return {}
            return {
                "ok": True, "kind": row["kind"], "proof_fragment": row["proof_fragment"],
                "verify_url": VERIFY_BASE + row["proof_fragment"], "updated_at": row["updated_at"],
                "bundle": _load_stored(row["bundle_json"]),
            }

    def get_stats(self, *, active_x402_rails: Iterable[str] = ()) -> dict:
        with self._transaction(read=True) as db:
            counters = dict(db.execute("SELECT name,value FROM counters"))
            opened = db.execute("SELECT COUNT(*) FROM tabs WHERE status='OPEN'").fetchone()[0]
            latest = db.execute("SELECT proof_fragment FROM latest_receipt WHERE id=1").fetchone()
            tab_rows = db.execute(
                """SELECT t.payer_pubkey_hex, COUNT(*) AS cnt, COALESCE(SUM(c.amount_micro), 0) AS vol
                   FROM calls c JOIN tabs t ON c.tab_id = t.tab_id
                   GROUP BY t.payer_pubkey_hex"""
            ).fetchall()
            l402_rows = db.execute(
                """SELECT payment_rail, COUNT(*) AS cnt, COALESCE(SUM(amount_micro), 0) AS vol,
                          COALESCE(SUM(amount_sats), 0) AS sats
                   FROM l402_payments WHERE status='SETTLED'
                   GROUP BY payment_rail"""
            ).fetchall()
            x402_rows = db.execute(
                """SELECT payment_rail, COUNT(*) AS cnt, COALESCE(SUM(amount_micro), 0) AS vol
                   FROM x402_payments
                   GROUP BY payment_rail"""
            ).fetchall()
        gross = counters.get("gross_micro_calls", 0)
        settled = counters.get("tabs_settled", 0)
        batched = counters.get("calls_batched_total", 0)
        l402_calls = counters.get("protocol:l402", 0)
        x402_base_calls = counters.get("protocol:x402_base", 0)
        tickets = opened + settled + l402_calls + x402_base_calls
        fees = fee_metrics(gross, tickets)

        calls_by_payment_rail = {
            "l402-mainnet": 0,
            "l402-testnet": 0,
            "l402-mock": 0,
            "x402-testnet": 0,
        }
        for rail_name in active_x402_rails:
            if rail_name in X402_FACILITATOR_PAYMENT_RAILS:
                calls_by_payment_rail.setdefault(rail_name, 0)
        bench_calls = bench_vol = bench_sats = bench_pubkeys = 0
        ext_calls = ext_vol = ext_sats = ext_pubkeys = 0
        usdc_mainnet_micro = 0
        for row in tab_rows:
            cnt = int(row["cnt"])
            vol = int(row["vol"])
            calls_by_payment_rail["x402-testnet"] += cnt
            if row["payer_pubkey_hex"] in self.benchmark_pubkeys:
                bench_calls += cnt
                bench_vol += vol
                bench_pubkeys += 1
            else:
                ext_calls += cnt
                ext_vol += vol
                ext_pubkeys += 1
        for row in l402_rows:
            rail = row["payment_rail"]
            cnt = int(row["cnt"])
            vol = int(row["vol"])
            sats = int(row["sats"])
            if rail in calls_by_payment_rail:
                calls_by_payment_rail[rail] += cnt
            if rail == "l402-mainnet":
                ext_calls += cnt
                ext_vol += vol
                ext_sats += sats
            else:
                bench_calls += cnt
                bench_vol += vol
        for row in x402_rows:
            rail = row["payment_rail"]
            cnt = int(row["cnt"])
            vol = int(row["vol"])
            calls_by_payment_rail[rail] = calls_by_payment_rail.get(rail, 0) + cnt
            if rail == "x402-base-mainnet":
                ext_calls += cnt
                ext_vol += vol
                usdc_mainnet_micro += vol
            else:
                bench_calls += cnt
                bench_vol += vol

        return {
            "ok": True, "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
            "api_keys_required": False, "gross_micro_calls": gross,
            "gross_volume_micro": counters.get("gross_volume_micro", 0),
            "calls_by_endpoint": {k: counters.get("endpoint:" + k, 0) for k in self.endpoint_prices},
            "calls_by_protocol": {k: counters["protocol:" + k] for k in PROTOCOLS if "protocol:" + k in counters},
            "calls_by_payment_rail": calls_by_payment_rail,
            "sats_settled_mainnet": ext_sats,
            "usdc_settled_base_mainnet_micro": usdc_mainnet_micro,
            "hold_invoices_cancelled_on_fault": counters.get("hold_invoices_cancelled_on_fault", 0),
            "benchmark_ring": {
                "calls": bench_calls,
                "volume_micro": bench_vol,
                "sats_settled_mainnet": bench_sats,
                "distinct_pubkeys": bench_pubkeys,
            },
            "external_callers": {
                "calls": ext_calls,
                "volume_micro": ext_vol,
                "sats_settled_mainnet": ext_sats,
                "distinct_external_pubkeys": ext_pubkeys,
            },
            "distinct_external_pubkeys": ext_pubkeys,
            "tabs_open": opened, "tabs_settled": settled, "calls_batched_total": batched,
            "batch_compression": f"{batched} -> {settled}",
            "retry_loops_killed": counters.get("retry_loops_killed", 0),
            "replays_blocked": counters.get("replays_blocked", 0),
            "ssrf_blocked": counters.get("ssrf_blocked", 0),
            "card_30c_floor_micro": fees["gross_card_30c_floor_avoided_micro"],
            "mpp_50c_floor_micro": fees["gross_mpp_50c_floor_avoided_micro"],
            "valun_per_call_fee_micro": 0, "effective_settlement_tickets": tickets, **fees,
            "server_pubkey_hex": self.server_pubkey_hex,
            "latest_proof_fragment": latest[0] if latest else None,
            "latest_verify_url": VERIFY_BASE + latest[0] if latest else None,
            "pii_present": False, "customer_secrets_present": False,
        }
