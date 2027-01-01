"""Voucher authorization and atomic, integer-only tab clearing."""

import hashlib
import hmac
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
from ._valun_loader import (
    DEFAULT_DELTA_NODE, DEFAULT_DELTA_SAFETY, KeyPair, LightningError,
    blake2b256, compute_force_settle_height, parse_bolt11, schnorr_sign, schnorr_verify_ct,
)
from .errors import SubcentError
from .jcs_strict import (
    MAX_INT, compute_action_ref, compute_schema_sha256, enforce_schema_latch,
    is_digest, require_int, strict_jcs_bytes, strict_json_loads,
)
from .lightning_rail import (
    CreatedInvoice, DEFAULT_L402_EXPIRY_SEC, DEFAULT_L402_MAX_EXPIRY_SKEW_SEC,
    DEFAULT_L402_MAX_ISSUED_SKEW_SEC, DEFAULT_L402_PAID_GRACE_SEC, L402_PAYMENT_RAILS,
    LightningBackend, validate_l402_bolt11, verify_l402_preimage_hex,
)
from .receipts import (
    CALL_RECEIPT_SCHEMA, L402_RECEIPT_SCHEMA, PROTOCOLS, TAB_RAILS, TAB_SETTLEMENT_SCHEMA,
    VERIFY_BASE, build_receipt, fee_metrics,
)

_MASK = (1 << 64) - 1
VOUCHER_SCHEMA = "valun-subcent-voucher/1"
META_VOUCHER_SCHEMA = "valun-meta-voucher/1"
TAB_SETTLE_SCHEMA = "valun-subcent-tab-settle/1"
DEFAULT_MAX_L402_LOCKS = 4096
DEFAULT_MAX_TAB_LOCKS = 4096
DEFAULT_L402_PRUNE_INTERVAL_SEC = 60
DEFAULT_L402_PENDING_TTL_SEC = 600
DEFAULT_RETRY_WINDOW_SEC = 60
DEFAULT_HOLD_DELTA_NODE = DEFAULT_DELTA_NODE
DEFAULT_HOLD_DELTA_SAFETY = DEFAULT_DELTA_SAFETY
DEFAULT_TOOL_TIMEOUT_SEC = 10
DEFAULT_HOLD_SAFETY_MARGIN_SEC = 30
ENDPOINT_TOOL_TIMEOUT_SEC = MappingProxyType({
    "/v1/extract": 8,
    "/v1/verify-domain": 10,
    "/v1/audit-diff": 5,
})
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


def _settle_digest(tab_id: str, payer_pubkey_hex: str) -> bytes:
    data = strict_jcs_bytes(
        {"tab_id": tab_id, "payer_pubkey_hex": payer_pubkey_hex}, utf16_keys=True
    )
    return blake2b256(TAB_SETTLE_SCHEMA.encode("ascii") + b"\x00" + data)


def sign_tab_settle(payer_kp: KeyPair, tab_id: str) -> dict:
    if not _matches(tab_id, r"[ -~]{1,128}"):
        raise SubcentError("E_INVALID_INPUT", "Invalid tab identifier")
    payer_pubkey_hex = payer_kp.pubkey.hex()
    sig = schnorr_sign(
        _settle_digest(tab_id, payer_pubkey_hex), payer_kp.secret_bytes, payer_kp.pubkey
    ).hex()
    return {
        "tab_id": tab_id,
        "payer_pubkey_hex": payer_pubkey_hex,
        "signature_hex": sig,
    }


def verify_tab_settle(payload: Mapping[str, Any]) -> tuple[str, str]:
    if not isinstance(payload, Mapping) or payload.keys() - {"tab_id", "payer_pubkey_hex", "signature_hex"}:
        raise SubcentError("E_INVALID_INPUT", "Invalid settlement request fields")
    tab_id = payload.get("tab_id")
    if not _matches(tab_id, r"[ -~]{1,128}"):
        raise SubcentError("E_INVALID_INPUT", "Invalid tab identifier")
    payer_pubkey_hex = payload.get("payer_pubkey_hex")
    signature_hex = payload.get("signature_hex")
    if (not _matches(payer_pubkey_hex, r"0[23][0-9a-f]{64}")
            or not _matches(signature_hex, r"[0-9a-f]{130}")):
        raise SubcentError("E_SETTLE_UNAUTHORIZED", "Valid payer settlement signature required")
    if not schnorr_verify_ct(
        bytes.fromhex(signature_hex),
        _settle_digest(tab_id, payer_pubkey_hex),
        bytes.fromhex(payer_pubkey_hex),
    ):
        raise SubcentError("E_SETTLE_UNAUTHORIZED", "Invalid payer settlement signature")
    return tab_id, payer_pubkey_hex


_L402_PAYMENTS_TABLE_SQL = """CREATE TABLE IF NOT EXISTS l402_payments(
        payment_hash TEXT PRIMARY KEY, endpoint TEXT NOT NULL, tool_name TEXT NOT NULL,
        protocol TEXT NOT NULL, transport TEXT NOT NULL CHECK(transport IN ('http','mcp')),
        payment_rail TEXT NOT NULL, amount_micro INTEGER NOT NULL, amount_sats INTEGER NOT NULL,
        hold_invoice INTEGER NOT NULL CHECK(hold_invoice IN (0,1)),
        status TEXT NOT NULL CHECK(status IN ('PENDING','SETTLING','SETTLED','CANCELLED')),
        bolt11 TEXT NOT NULL, hold_preimage_hex TEXT, schema_sha256 TEXT NOT NULL,
        input_sha256 TEXT, output_sha256 TEXT, receipt_fragment TEXT,
        response_json TEXT, receipt_json TEXT,
        created_at INTEGER NOT NULL, settling_at INTEGER, settled_at INTEGER,
        expires_at INTEGER,
        is_benchmark INTEGER NOT NULL DEFAULT 0 CHECK(is_benchmark IN (0,1))
    )"""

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
        settled_at INTEGER, settlement_receipt_json TEXT,
        is_benchmark INTEGER NOT NULL DEFAULT 0 CHECK(is_benchmark IN (0,1))
    )""",
    """CREATE TABLE IF NOT EXISTS calls(
        tab_id TEXT NOT NULL REFERENCES tabs(tab_id), seq INTEGER NOT NULL,
        endpoint TEXT NOT NULL, tool_name TEXT NOT NULL, protocol TEXT NOT NULL,
        rail TEXT NOT NULL, amount_micro INTEGER NOT NULL, action_ref TEXT NOT NULL,
        input_sha256 TEXT NOT NULL, output_sha256 TEXT NOT NULL, schema_sha256 TEXT NOT NULL,
        receipt_fragment TEXT NOT NULL, response_json TEXT NOT NULL, created_at INTEGER NOT NULL,
        PRIMARY KEY(tab_id, seq)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_calls_retry_window
       ON calls(tab_id, endpoint, input_sha256, created_at DESC, seq DESC)""",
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
    _L402_PAYMENTS_TABLE_SQL,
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


def parse_benchmark_payment_hashes(raw: str | Iterable[str] | None = None) -> frozenset[str]:
    if raw is None:
        raw = os.getenv("VALUN_BENCHMARK_PAYMENT_HASHES", "")
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    hashes: set[str] = set()
    for item in items:
        if type(item) is not str:
            raise SubcentError("E_INVALID_INPUT", "Invalid benchmark payment hash")
        cleaned = item.strip().lower()
        if not cleaned:
            continue
        if not is_digest(cleaned):
            raise SubcentError("E_INVALID_INPUT", "Invalid benchmark payment hash format")
        hashes.add(cleaned)
    return frozenset(hashes)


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
    is_benchmark: bool = False
    has_idempotency_key: bool = False


class ClearingLedger:
    """One serialized SQLite connection per instance. Tool execution holds no lock."""

    def __init__(self, db_path: str | Path, *, server_kp: KeyPair | None = None,
                 endpoint_prices: Mapping[str, int] | None = None,
                 benchmark_pubkeys: str | Iterable[str] | None = None,
                 benchmark_payment_hashes: str | Iterable[str] | None = None,
                 max_l402_locks: int = DEFAULT_MAX_L402_LOCKS,
                 max_tab_locks: int = DEFAULT_MAX_TAB_LOCKS,
                 l402_prune_interval_sec: int = DEFAULT_L402_PRUNE_INTERVAL_SEC,
                 l402_pending_ttl_sec: int = DEFAULT_L402_PENDING_TTL_SEC,
                 l402_paid_grace_sec: int = DEFAULT_L402_PAID_GRACE_SEC):
        prices = ENDPOINT_PRICES if endpoint_prices is None else endpoint_prices
        if not isinstance(prices, Mapping) or not prices:
            raise SubcentError("E_INVALID_INPUT", "Expected a price table")
        self.endpoint_prices = MappingProxyType(dict(prices))
        self.benchmark_pubkeys = parse_benchmark_pubkeys(benchmark_pubkeys)
        self.benchmark_payment_hashes = parse_benchmark_payment_hashes(benchmark_payment_hashes)
        self._max_l402_locks = require_int(max_l402_locks, name="max_l402_locks")
        self._max_tab_locks = require_int(max_tab_locks, name="max_tab_locks")
        self._l402_prune_interval_sec = require_int(
            l402_prune_interval_sec, name="l402_prune_interval_sec", allow_zero=True
        )
        self._l402_pending_ttl_sec = require_int(l402_pending_ttl_sec, name="l402_pending_ttl_sec")
        self._l402_paid_grace_sec = require_int(
            l402_paid_grace_sec, name="l402_paid_grace_sec", allow_zero=True
        )
        self._l402_locks_guard = threading.Lock()
        self._l402_locks: dict[str, threading.Lock] = {}
        self._l402_lock_refs: dict[str, int] = {}
        self._tab_locks_guard = threading.Lock()
        self._tab_locks: dict[str, threading.Lock] = {}
        self._tab_lock_refs: dict[str, int] = {}
        self._last_l402_prune = 0
        self._l402_since_prune = 0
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
                tab_cols = {r[1] for r in db.execute("PRAGMA table_info(tabs)").fetchall()}
                if "is_benchmark" not in tab_cols:
                    db.execute("ALTER TABLE tabs ADD COLUMN is_benchmark INTEGER NOT NULL DEFAULT 0")
                l402_ddl_row = db.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name='l402_payments'"
                ).fetchone()
                l402_ddl = l402_ddl_row[0] if l402_ddl_row and l402_ddl_row[0] else ""
                if "'SETTLING'" not in l402_ddl:
                    old_cols = {r[1] for r in db.execute("PRAGMA table_info(l402_payments)").fetchall()}
                    db.execute("ALTER TABLE l402_payments RENAME TO _l402_payments_legacy")
                    db.execute(_L402_PAYMENTS_TABLE_SQL)
                    copy_cols = [
                        col for col in (
                            "payment_hash", "endpoint", "tool_name", "protocol", "transport",
                            "payment_rail", "amount_micro", "amount_sats", "hold_invoice", "status",
                            "bolt11", "hold_preimage_hex", "schema_sha256", "input_sha256",
                            "output_sha256", "receipt_fragment", "response_json", "receipt_json",
                            "created_at", "settling_at", "settled_at", "expires_at", "is_benchmark",
                        )
                        if col in old_cols
                    ]
                    col_list = ", ".join(copy_cols)
                    db.execute(
                        f"INSERT INTO l402_payments({col_list}) SELECT {col_list} FROM _l402_payments_legacy"
                    )
                    db.execute("DROP TABLE _l402_payments_legacy")
                else:
                    l402_cols = {r[1] for r in db.execute("PRAGMA table_info(l402_payments)").fetchall()}
                    if "expires_at" not in l402_cols:
                        db.execute("ALTER TABLE l402_payments ADD COLUMN expires_at INTEGER")
                    if "is_benchmark" not in l402_cols:
                        db.execute("ALTER TABLE l402_payments ADD COLUMN is_benchmark INTEGER NOT NULL DEFAULT 0")
                    if "response_json" not in l402_cols:
                        db.execute("ALTER TABLE l402_payments ADD COLUMN response_json TEXT")
                    if "receipt_json" not in l402_cols:
                        db.execute("ALTER TABLE l402_payments ADD COLUMN receipt_json TEXT")
                    if "settling_at" not in l402_cols:
                        db.execute("ALTER TABLE l402_payments ADD COLUMN settling_at INTEGER")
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

    @property
    def l402_paid_grace_sec(self) -> int:
        return self._l402_paid_grace_sec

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
                "action_ref": prior["action_ref"], "prior_seq": prior["prior_seq"],
                "prior_receipt_fragment": prior["receipt_fragment"],
                "prior_response": _load_stored(prior["response_json"]), "incremental_spend_micro": 0,
            })
        if not call.has_idempotency_key:
            # F-MED-06: Enforce a sliding 60-second window on (tab_id, endpoint, input_sha256)
            # for implicit (no Idempotency-Key) retry-loop protection across minute boundaries.
            window_start = call.now_sec - DEFAULT_RETRY_WINDOW_SEC
            window_end = min(MAX_INT, call.now_sec + DEFAULT_RETRY_WINDOW_SEC - 1)
            recent = db.execute(
                """SELECT seq, action_ref, receipt_fragment, response_json
                   FROM calls
                   WHERE tab_id=? AND endpoint=? AND input_sha256=?
                     AND created_at > ? AND created_at <= ?
                   ORDER BY created_at DESC, seq DESC
                   LIMIT 1""",
                (tab_id, v["endpoint"], _sha(call.args_json), window_start, window_end),
            ).fetchone()
            if recent:
                raise SubcentError("E_RETRY_LOOP_DETECTED", "Action already delivered", details={
                    "action_ref": recent["action_ref"], "prior_seq": recent["seq"],
                    "prior_receipt_fragment": recent["receipt_fragment"],
                    "prior_response": _load_stored(recent["response_json"]), "incremental_spend_micro": 0,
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
        expected_cumulative_micro: int | None = None, is_benchmark: bool = False,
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
                     expected_cumulative_micro, bool(is_benchmark), idempotency_key is not None)
        with self._checked_tab(call):
            return call

    @contextmanager
    def _tab_lock(self, tab_id: str):
        with self._tab_locks_guard:
            lock = self._tab_locks.get(tab_id)
            if lock is None:
                if len(self._tab_locks) >= self._max_tab_locks:
                    raise SubcentError("E_RATE_LIMITED", "Too many concurrent tab operations")
                lock = threading.Lock()
                self._tab_locks[tab_id] = lock
                self._tab_lock_refs[tab_id] = 0
            self._tab_lock_refs[tab_id] += 1
        try:
            with lock:
                yield
        finally:
            with self._tab_locks_guard:
                remaining = self._tab_lock_refs.get(tab_id, 0) - 1
                if remaining <= 0:
                    self._tab_lock_refs.pop(tab_id, None)
                    if self._tab_locks.get(tab_id) is lock:
                        self._tab_locks.pop(tab_id, None)
                else:
                    self._tab_lock_refs[tab_id] = remaining

    def record_paid_call(
        self, voucher: Mapping, *, execute: Callable, endpoint: str, tool_name: str,
        args: Mapping, schema: Mapping, protocol: str = "http", amount_micro: int | None = None,
        idempotency_key: str | None = None, now_sec: int | None = None,
        expected_cumulative_micro: int | None = None, is_benchmark: bool = False,
    ) -> dict:
        """Run execute(args) or a zero-argument callback exactly once after preflight."""
        tab_id = voucher.get("tab_id") if isinstance(voucher, Mapping) else None
        if not _matches(tab_id, r"[ -~]{1,128}"):
            self.preflight_tab_call(
                voucher, endpoint=endpoint, tool_name=tool_name, args=args, schema=schema,
                protocol=protocol, amount_micro=amount_micro, idempotency_key=idempotency_key,
                now_sec=now_sec, expected_cumulative_micro=expected_cumulative_micro,
                is_benchmark=is_benchmark,
            )
        with self._tab_lock(tab_id):
            call = self.preflight_tab_call(
                voucher, endpoint=endpoint, tool_name=tool_name, args=args, schema=schema,
                protocol=protocol, amount_micro=amount_micro, idempotency_key=idempotency_key,
                now_sec=now_sec, expected_cumulative_micro=expected_cumulative_micro,
                is_benchmark=is_benchmark,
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
                   hwm_seq,seen_mask_hex,calls_count,total_micro,status,created_at,is_benchmark)
                   VALUES(?,?,?,?,?,?,?,?,?,?,'OPEN',?,?) ON CONFLICT(tab_id) DO UPDATE SET
                   hwm_seq=excluded.hwm_seq,seen_mask_hex=excluded.seen_mask_hex,
                   calls_count=excluded.calls_count,total_micro=excluded.total_micro,
                   is_benchmark=MAX(tabs.is_benchmark, excluded.is_benchmark)""",
                (tab_id, v[_key_field(v["schema"])], v["rail"], v["network"], v["seq_max"],
                 state["tab_cap_micro"], state["hwm_seq"], state["seen_mask_hex"],
                 state["calls_count"], state["total_micro"], now, 1 if call.is_benchmark else 0),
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
        with self._tab_lock(tab_id), self._transaction() as db:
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

    @contextmanager
    def _l402_lock(self, payment_hash_hex: str):
        with self._l402_locks_guard:
            lock = self._l402_locks.get(payment_hash_hex)
            if lock is None:
                if len(self._l402_locks) >= self._max_l402_locks:
                    raise SubcentError("E_RATE_LIMITED", "Too many concurrent Lightning redemptions")
                lock = threading.Lock()
                self._l402_locks[payment_hash_hex] = lock
                self._l402_lock_refs[payment_hash_hex] = 0
            self._l402_lock_refs[payment_hash_hex] += 1
        try:
            with lock:
                yield
        finally:
            with self._l402_locks_guard:
                remaining = self._l402_lock_refs.get(payment_hash_hex, 0) - 1
                if remaining <= 0:
                    self._l402_lock_refs.pop(payment_hash_hex, None)
                    if self._l402_locks.get(payment_hash_hex) is lock:
                        self._l402_locks.pop(payment_hash_hex, None)
                else:
                    self._l402_lock_refs[payment_hash_hex] = remaining

    def _prune_expired_l402_pending_in_tx(self, db, now: int) -> int:
        if self._l402_paid_grace_sec > 0:
            cur = db.execute(
                """DELETE FROM l402_payments
                   WHERE status='PENDING'
                     AND (
                       (hold_invoice=1 AND COALESCE(expires_at, created_at + ?) <= ?)
                       OR (hold_invoice=0 AND COALESCE(expires_at, created_at + ?) + ? < ?)
                     )""",
                (
                    self._l402_pending_ttl_sec,
                    now,
                    self._l402_pending_ttl_sec,
                    self._l402_paid_grace_sec,
                    now,
                ),
            )
        else:
            cur = db.execute(
                """DELETE FROM l402_payments
                   WHERE status='PENDING' AND COALESCE(expires_at, created_at + ?) <= ?""",
                (self._l402_pending_ttl_sec, now),
            )
        self._last_l402_prune = now
        self._l402_since_prune = 0
        return cur.rowcount

    def prune_expired_l402_pending(self, *, now_sec: int | None = None) -> int:
        now = _now(now_sec)
        with self._transaction() as db:
            return self._prune_expired_l402_pending_in_tx(db, now)

    def mark_l402_benchmark(self, payment_hash_hex: str) -> bool:
        if not is_digest(payment_hash_hex):
            raise SubcentError("E_INVALID_INPUT", "Invalid payment hash")
        with self._transaction() as db:
            cur = db.execute(
                "UPDATE l402_payments SET is_benchmark=1 WHERE payment_hash=?",
                (payment_hash_hex,),
            )
            return cur.rowcount == 1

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
        is_benchmark: bool = False,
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
        expires_at = require_int(invoice.expires_at, name="expires_at", allow_zero=True)
        with self._transaction() as db:
            self._l402_since_prune += 1
            if (self._last_l402_prune == 0
                    or now - self._last_l402_prune >= self._l402_prune_interval_sec
                    or self._l402_since_prune >= 128):
                self._prune_expired_l402_pending_in_tx(db, now)
            db.execute(
                """INSERT INTO l402_payments(
                   payment_hash,endpoint,tool_name,protocol,transport,payment_rail,
                   amount_micro,amount_sats,hold_invoice,status,bolt11,hold_preimage_hex,
                   schema_sha256,created_at,expires_at,is_benchmark)
                   VALUES(?,?,?,?,?,?,?,?,?,'PENDING',?,?,?,?,?,?)""",
                (
                    invoice.payment_hash_hex, endpoint, tool_name, "l402", transport,
                    invoice.payment_rail, amount_micro, invoice.amount_sats,
                    1 if invoice.is_hold else 0, invoice.bolt11,
                    invoice.preimage_hex if invoice.is_hold else None,
                    schema_sha256, now, expires_at, 1 if is_benchmark else 0,
                ),
            )

    def is_l402_settling(self, payment_hash_hex: str) -> bool:
        """Return True iff payment_hash is currently durably committed in SETTLING state."""
        if not is_digest(payment_hash_hex):
            return False
        with self._transaction(read=True) as db:
            row = db.execute(
                "SELECT status FROM l402_payments WHERE payment_hash=?",
                (payment_hash_hex,),
            ).fetchone()
            return row is not None and row["status"] == "SETTLING"

    @staticmethod
    def _build_l402_result(
        *,
        response: dict[str, Any],
        receipt: dict[str, Any],
        amount_micro: int,
        amount_sats: int,
        payment_rail: str,
        payment_hash_hex: str,
        is_hold: bool,
        settled_preimage_hex: str | None,
    ) -> dict[str, Any]:
        return {
            "ok": True,
            "unit": "USD_MICRO",
            "custody_held_micro": 0,
            "leaked_micro": 0,
            "response": response,
            "receipt": receipt,
            "amount_micro": amount_micro,
            "amount_sats": amount_sats,
            "payment_rail": payment_rail,
            "payment_hash": payment_hash_hex,
            "hold_invoice": is_hold,
            "proof_fragment": receipt["proof_fragment"],
            "verify_url": receipt["verify_url"],
            "preimage_hex": settled_preimage_hex if is_hold else None,
        }

    @staticmethod
    def _load_settling_l402_row(
        row: sqlite3.Row,
        *,
        payment_hash_hex: str,
        endpoint: str,
        tool_name: str,
        transport: str,
        payment_rail: str,
        amount_micro: int,
        amount_sats: int,
        is_hold: bool,
        expected_schema_sha256: str,
        args_json: bytes,
    ) -> tuple[str, dict[str, Any], dict[str, Any]]:
        if (
            not is_hold
            or not bool(row["hold_invoice"])
            or row["endpoint"] != endpoint
            or row["tool_name"] != tool_name
            or row["amount_micro"] != amount_micro
            or row["amount_sats"] != amount_sats
            or row["payment_rail"] != payment_rail
            or row["schema_sha256"] != expected_schema_sha256
        ):
            raise SubcentError("E_L402_INVALID", "L402 invoice record mismatch")
        input_sha256 = row["input_sha256"]
        output_sha256 = row["output_sha256"]
        receipt_fragment = row["receipt_fragment"]
        response_json = row["response_json"]
        receipt_json = row["receipt_json"]
        hold_preimage_hex = row["hold_preimage_hex"]
        if not all(
            isinstance(v, str) and v
            for v in (
                input_sha256,
                output_sha256,
                receipt_fragment,
                response_json,
                receipt_json,
                hold_preimage_hex,
            )
        ):
            raise SubcentError("E_L402_INVALID", "Incomplete settling L402 record")
        if not hmac.compare_digest(input_sha256, _sha(args_json)):
            raise SubcentError("E_L402_INVALID", "L402 retry arguments do not match settling request")
        if not verify_l402_preimage_hex(hold_preimage_hex, payment_hash_hex):
            raise SubcentError("E_L402_INVALID", "Server hold preimage missing or invalid")
        try:
            response = _load_stored(response_json)
            receipt = _load_stored(receipt_json)
        except (SubcentError, ValueError) as exc:
            raise SubcentError("E_L402_INVALID", "Corrupted settling L402 payload") from exc
        if not isinstance(response, dict) or not isinstance(receipt, dict):
            raise SubcentError("E_L402_INVALID", "Corrupted settling L402 payload")
        payload = receipt.get("payload")
        bundle = receipt.get("bundle")
        if (
            not isinstance(payload, dict)
            or not isinstance(bundle, dict)
            or receipt.get("proof_fragment") != receipt_fragment
            or not isinstance(receipt.get("verify_url"), str)
            or not hmac.compare_digest(_sha(strict_jcs_bytes(response, utf16_keys=True)), output_sha256)
            or payload.get("payment_hash") != payment_hash_hex
            or payload.get("endpoint") != endpoint
            or payload.get("tool_name") != tool_name
            or payload.get("transport") != transport
            or payload.get("payment_rail") != payment_rail
            or payload.get("amount_micro") != amount_micro
            or payload.get("amount_sats") != amount_sats
            or payload.get("hold_invoice") is not True
            or payload.get("input_sha256") != input_sha256
            or payload.get("output_sha256") != output_sha256
            or payload.get("schema_sha256") != expected_schema_sha256
        ):
            raise SubcentError("E_L402_INVALID", "Corrupted settling L402 receipt metadata")
        return hold_preimage_hex, response, receipt

    def _transition_settling_to_settled(
        self,
        *,
        payment_hash_hex: str,
        endpoint: str,
        amount_micro: int,
        amount_sats: int,
        payment_rail: str,
        is_hold: bool,
        is_benchmark: bool,
        now: int,
        settled_preimage_hex: str,
        response: dict[str, Any],
        receipt: dict[str, Any],
    ) -> dict[str, Any]:
        with self._transaction() as db:
            cur = db.execute(
                """UPDATE l402_payments
                   SET status='SETTLED', hold_preimage_hex=NULL, settled_at=?,
                       is_benchmark=MAX(is_benchmark, ?)
                   WHERE payment_hash=? AND status='SETTLING'""",
                (now, 1 if is_benchmark else 0, payment_hash_hex),
            )
            if cur.rowcount != 1:
                current = db.execute(
                    "SELECT status FROM l402_payments WHERE payment_hash=?",
                    (payment_hash_hex,),
                ).fetchone()
                _bump(db, "replays_blocked")
                if current is not None and current["status"] == "CANCELLED":
                    race_rejected: SubcentError | None = SubcentError(
                        "E_L402_CANCELLED", "Lightning hold invoice was cancelled"
                    )
                else:
                    race_rejected = SubcentError(
                        "E_L402_REPLAY", "Lightning payment_hash already redeemed"
                    )
            else:
                race_rejected = None
                _bump(db, "gross_micro_calls")
                _bump(db, "gross_volume_micro", amount_micro)
                _bump(db, "endpoint:" + endpoint)
                _bump(db, "protocol:l402")
                _save_latest(db, "call", receipt, now)
        if race_rejected is not None:
            raise race_rejected
        return self._build_l402_result(
            response=response,
            receipt=receipt,
            amount_micro=amount_micro,
            amount_sats=amount_sats,
            payment_rail=payment_rail,
            payment_hash_hex=payment_hash_hex,
            is_hold=is_hold,
            settled_preimage_hex=settled_preimage_hex,
        )

    def _cancel_hold_on_fault(
        self, payment_hash_hex: str, backend: LightningBackend, *, now: int
    ) -> bool:
        try:
            backend.cancel_invoice(payment_hash_hex)
        except Exception:
            return False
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

    def _cancel_hold_unsafe(
        self, payment_hash_hex: str, backend: LightningBackend, *, now: int
    ) -> bool:
        """Cancel a held HTLC that fails CLTV H_force or remaining-time safety before execution."""
        backend.cancel_invoice(payment_hash_hex)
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
        is_benchmark: bool = False,
        tool_timeout_sec: int | None = None,
        safety_margin_sec: int = DEFAULT_HOLD_SAFETY_MARGIN_SEC,
        delta_node: int = DEFAULT_HOLD_DELTA_NODE,
        delta_safety: int = DEFAULT_HOLD_DELTA_SAFETY,
    ) -> dict:
        if (
            type(endpoint) is not str
            or endpoint not in self.endpoint_prices
            or transport not in ("http", "mcp")
            or not isinstance(args, Mapping)
            or not isinstance(schema, Mapping)
        ):
            raise SubcentError("E_INVALID_INPUT", "Invalid L402 call parameters")
        effective_tool_timeout_sec = (
            ENDPOINT_TOOL_TIMEOUT_SEC.get(endpoint, DEFAULT_TOOL_TIMEOUT_SEC)
            if tool_timeout_sec is None
            else require_int(tool_timeout_sec, name="tool_timeout_sec", allow_zero=True)
        )
        effective_safety_margin_sec = require_int(
            safety_margin_sec, name="safety_margin_sec", allow_zero=True
        )
        effective_delta_node = require_int(delta_node, name="delta_node", allow_zero=True)
        effective_delta_safety = require_int(delta_safety, name="delta_safety", allow_zero=True)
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
        mac_issued_at = macaroon_payload.get("issued_at")
        mac_expires_at = macaroon_payload.get("expires_at")
        max_allowed_remaining = DEFAULT_L402_EXPIRY_SEC + DEFAULT_L402_MAX_EXPIRY_SKEW_SEC
        if mac_issued_at is not None:
            if type(mac_issued_at) is not int or mac_issued_at < 0 or mac_issued_at > MAX_INT:
                raise SubcentError("E_L402_INVALID", "Invalid L402 macaroon issued_at")
            if mac_issued_at > now + DEFAULT_L402_MAX_ISSUED_SKEW_SEC:
                raise SubcentError(
                    "E_L402_INVALID",
                    f"L402 macaroon issued_at exceeds {DEFAULT_L402_MAX_ISSUED_SKEW_SEC}s clock skew limit",
                )
        if mac_expires_at is not None:
            if type(mac_expires_at) is not int or mac_expires_at <= 0 or mac_expires_at > MAX_INT:
                raise SubcentError("E_L402_INVALID", "Invalid L402 macaroon expires_at")
            if mac_expires_at - now > max_allowed_remaining:
                raise SubcentError(
                    "E_L402_INVALID",
                    f"L402 macaroon expiry exceeds {max_allowed_remaining}s upper bound",
                )
        if mac_issued_at is not None and mac_expires_at is not None:
            if mac_issued_at >= mac_expires_at:
                raise SubcentError("E_L402_INVALID", "L402 macaroon issued_at must precede expires_at")
            if mac_expires_at - mac_issued_at > max_allowed_remaining:
                raise SubcentError(
                    "E_L402_INVALID",
                    f"L402 macaroon expiry exceeds {max_allowed_remaining}s upper bound",
                )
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
            settling_row: sqlite3.Row | None = None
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
                elif row["status"] == "SETTLING":
                    rejected = None
                    settling_row = row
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
                    row_expires_at = row["expires_at"]
            if rejected is not None:
                raise rejected

            if settling_row is not None:
                # F-HIGH-04 Part 2: Idempotent crash/timeout recovery for an in-flight
                # SETTLING hold invoice. Never double-execute the tool; reconcile with LND
                # and finalize SETTLED using the durably cached response and receipt.
                hold_preimage_hex, cached_response, cached_receipt = self._load_settling_l402_row(
                    settling_row,
                    payment_hash_hex=payment_hash_hex,
                    endpoint=endpoint,
                    tool_name=tool_name,
                    transport=transport,
                    payment_rail=payment_rail,
                    amount_micro=amount_micro,
                    amount_sats=amount_sats,
                    is_hold=is_hold,
                    expected_schema_sha256=expected_schema_sha256,
                    args_json=args_json,
                )
                status = backend.lookup_invoice(payment_hash_hex, expected_msat=amount_sats * 1000)
                if status.state == "SETTLED":
                    pass
                elif status.state == "ACCEPTED":
                    if status.coverage_msat != amount_sats * 1000:
                        raise SubcentError("E_PAYMENT_REQUIRED", "Hold invoice HTLC coverage incomplete")
                    backend.settle_invoice(hold_preimage_hex, expected_payment_hash_hex=payment_hash_hex)
                elif status.state == "CANCELLED":
                    with self._transaction() as db:
                        db.execute(
                            """UPDATE l402_payments
                               SET status='CANCELLED', hold_preimage_hex=NULL,
                                   receipt_fragment=NULL, response_json=NULL,
                                   receipt_json=NULL, settled_at=?
                               WHERE payment_hash=? AND status='SETTLING'""",
                            (now, payment_hash_hex),
                        )
                    raise SubcentError("E_L402_CANCELLED", "Lightning hold invoice was cancelled")
                elif status.state == "OPEN":
                    raise SubcentError("E_PAYMENT_REQUIRED", "Lightning hold invoice HTLC not yet accepted")
                else:
                    raise SubcentError("E_L402_INVALID", "Unexpected hold invoice state")

                return self._transition_settling_to_settled(
                    payment_hash_hex=payment_hash_hex,
                    endpoint=endpoint,
                    amount_micro=amount_micro,
                    amount_sats=amount_sats,
                    payment_rail=payment_rail,
                    is_hold=is_hold,
                    is_benchmark=is_benchmark,
                    now=now,
                    settled_preimage_hex=hold_preimage_hex,
                    response=cached_response,
                    receipt=cached_receipt,
                )

            paid_grace_sec = 0 if is_hold else self._l402_paid_grace_sec
            bolt11_expired_exc: SubcentError | None = None
            parsed_bolt11 = None
            try:
                parsed_bolt11, _ = validate_l402_bolt11(
                    bolt11,
                    expected_amount_sats=amount_sats,
                    expected_payment_hash_hex=payment_hash_hex,
                    provider_name=backend.provider_name,
                    hold_invoice=bool(is_hold or backend.hold_invoice),
                    now_sec=now,
                    min_remaining_sec=0,
                    post_expiry_grace_sec=paid_grace_sec,
                    expected_payment_rail=payment_rail,
                )
            except SubcentError as exc:
                if is_hold and exc.code == "E_L402_INVALID" and "expired" in exc.message.lower():
                    bolt11_expired_exc = exc
                else:
                    raise

            if not is_hold:
                assert parsed_bolt11 is not None
                std_expiry_candidates: list[int] = [parsed_bolt11.expires_at]
                if type(mac_expires_at) is int:
                    std_expiry_candidates.append(mac_expires_at)
                if type(row_expires_at) is int:
                    std_expiry_candidates.append(row_expires_at)
                effective_expires_at = min(std_expiry_candidates)
                if paid_grace_sec > 0:
                    if now > effective_expires_at + paid_grace_sec:
                        raise SubcentError(
                            "E_L402_INVALID",
                            "L402 invoice expired beyond post-expiry grace window",
                        )
                elif now >= effective_expires_at:
                    raise SubcentError("E_L402_INVALID", "L402 invoice expired")

            hold_needs_settle = False
            if is_hold:
                min_hold_remaining_sec = effective_tool_timeout_sec + effective_safety_margin_sec
                expiry_candidates: list[int] = [
                    parsed_bolt11.expires_at
                    if parsed_bolt11 is not None
                    else parse_bolt11(bolt11, allow_zero_amount=False).expires_at
                ]
                mac_exp = macaroon_payload.get("expires_at")
                if type(mac_exp) is int:
                    expiry_candidates.append(mac_exp)
                if type(row_expires_at) is int:
                    expiry_candidates.append(row_expires_at)
                remaining_sec = min(expiry_candidates) - now

                status = backend.lookup_invoice(payment_hash_hex, expected_msat=amount_sats * 1000)
                if status.state == "CANCELLED":
                    with self._transaction() as db:
                        db.execute(
                            """UPDATE l402_payments SET status='CANCELLED', hold_preimage_hex=NULL, settled_at=?
                               WHERE payment_hash=? AND status='PENDING'""",
                            (now, payment_hash_hex),
                        )
                    raise SubcentError("E_L402_CANCELLED", "Lightning hold invoice was cancelled")
                if bolt11_expired_exc is not None:
                    if status.state == "ACCEPTED":
                        cancelled = self._cancel_hold_unsafe(payment_hash_hex, backend, now=now)
                        err = SubcentError(
                            "E_L402_CANCELLED",
                            "Hold invoice cancelled: invoice expired before safe tool execution",
                            details={
                                "reason": "remaining_time_below_safety_margin",
                                "remaining_sec": remaining_sec,
                                "min_required_sec": min_hold_remaining_sec,
                                "tool_timeout_sec": effective_tool_timeout_sec,
                                "safety_margin_sec": effective_safety_margin_sec,
                            },
                        )
                        if cancelled:
                            err.hold_cancelled = True
                        raise err
                    raise bolt11_expired_exc
                if status.state == "OPEN":
                    if remaining_sec < min_hold_remaining_sec:
                        raise SubcentError(
                            "E_L402_INVALID",
                            f"Hold invoice remaining expiry ({remaining_sec}s) below {min_hold_remaining_sec}s safety margin",
                            details={
                                "reason": "remaining_time_below_safety_margin",
                                "remaining_sec": remaining_sec,
                                "min_required_sec": min_hold_remaining_sec,
                                "tool_timeout_sec": effective_tool_timeout_sec,
                                "safety_margin_sec": effective_safety_margin_sec,
                            },
                        )
                    raise SubcentError("E_PAYMENT_REQUIRED", "Lightning hold invoice HTLC not yet accepted")
                if status.state == "ACCEPTED":
                    if status.coverage_msat != amount_sats * 1000:
                        raise SubcentError("E_PAYMENT_REQUIRED", "Hold invoice HTLC coverage incomplete")
                    if not (hold_preimage_hex and verify_l402_preimage_hex(hold_preimage_hex, payment_hash_hex)):
                        raise SubcentError("E_L402_INVALID", "Server hold preimage missing or invalid")

                    # F-HIGH-04: Enforce CLTV H_force boundary AND remaining-time safety margin
                    # before executing on a held HTLC; cancel the hold invoice cleanly if unsafe.
                    unsafe_msg: str | None = None
                    unsafe_details: dict[str, Any] | None = None
                    if (
                        type(status.accepted_htlc_count) is not int
                        or status.accepted_htlc_count != 1
                        or type(status.min_htlc_expiry_height) is not int
                        or status.min_htlc_expiry_height <= 0
                        or type(status.block_height) is not int
                        or status.block_height <= 0
                    ):
                        unsafe_msg = "Hold invoice cancelled: missing or invalid HTLC CLTV safety metadata"
                        unsafe_details = {
                            "reason": "cltv_metadata_unavailable",
                            "accepted_htlc_count": status.accepted_htlc_count,
                            "min_htlc_expiry_height": status.min_htlc_expiry_height,
                            "block_height": status.block_height,
                        }
                    else:
                        try:
                            h_force = compute_force_settle_height(
                                [status.min_htlc_expiry_height],
                                delta_node=effective_delta_node,
                                delta_safety=effective_delta_safety,
                            )
                        except LightningError:
                            unsafe_msg = "Hold invoice cancelled: invalid HTLC CLTV expiry height"
                            unsafe_details = {
                                "reason": "cltv_metadata_unavailable",
                                "accepted_htlc_count": status.accepted_htlc_count,
                                "min_htlc_expiry_height": status.min_htlc_expiry_height,
                                "block_height": status.block_height,
                            }
                        else:
                            if status.block_height >= h_force:
                                unsafe_msg = (
                                    "Hold invoice cancelled: HTLC CLTV margin at or past H_force safety boundary"
                                )
                                unsafe_details = {
                                    "reason": "cltv_h_force_unsafe",
                                    "block_height": status.block_height,
                                    "min_htlc_expiry_height": status.min_htlc_expiry_height,
                                    "force_settle_height": h_force,
                                    "delta_node": effective_delta_node,
                                    "delta_safety": effective_delta_safety,
                                }

                    if unsafe_msg is None and remaining_sec < min_hold_remaining_sec:
                        unsafe_msg = (
                            "Hold invoice cancelled: remaining expiry below tool timeout plus safety margin"
                        )
                        unsafe_details = {
                            "reason": "remaining_time_below_safety_margin",
                            "remaining_sec": remaining_sec,
                            "min_required_sec": min_hold_remaining_sec,
                            "tool_timeout_sec": effective_tool_timeout_sec,
                            "safety_margin_sec": effective_safety_margin_sec,
                        }

                    if unsafe_msg is not None:
                        cancelled = self._cancel_hold_unsafe(payment_hash_hex, backend, now=now)
                        err = SubcentError("E_L402_CANCELLED", unsafe_msg, details=unsafe_details)
                        if cancelled:
                            err.hold_cancelled = True
                        raise err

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
                input_sha256 = _sha(args_json)
                output_sha256 = _sha(output)
                public = {
                    "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
                    "endpoint": endpoint, "tool_name": tool_name, "rail": "l402",
                    "protocol": "l402", "transport": transport, "payment_rail": payment_rail,
                    "payment_hash": payment_hash_hex, "amount_micro": amount_micro,
                    "amount_sats": amount_sats, "hold_invoice": is_hold,
                    "input_sha256": input_sha256, "output_sha256": output_sha256,
                    "schema_sha256": schema_hash, "created_at": now,
                }
                receipt = build_receipt(L402_RECEIPT_SCHEMA, public, self.server_kp)
                fragment = receipt["proof_fragment"]
                response_json = output.decode("utf-8")
                receipt_json = _json(receipt)
            except SubcentError as exc:
                if exc.code == "E_SSRF_BLOCKED":
                    self.record_ssrf_block()
                if hold_needs_settle:
                    if self._cancel_hold_on_fault(payment_hash_hex, backend, now=now):
                        exc.hold_cancelled = True
                raise
            except Exception as exc:
                if hold_needs_settle:
                    if self._cancel_hold_on_fault(payment_hash_hex, backend, now=now):
                        try:
                            exc.hold_cancelled = True
                        except Exception:
                            pass
                raise exc

            if hold_needs_settle:
                # F-HIGH-04 Part 2: Persist durable SETTLING state (with cached response &
                # receipt metadata) in SQLite BEFORE calling backend.settle_invoice().
                with self._transaction() as db:
                    cur = db.execute(
                        """UPDATE l402_payments
                           SET status='SETTLING', input_sha256=?, output_sha256=?,
                               receipt_fragment=?, response_json=?, receipt_json=?,
                               settling_at=?, is_benchmark=MAX(is_benchmark, ?)
                           WHERE payment_hash=? AND status='PENDING'""",
                        (
                            input_sha256,
                            output_sha256,
                            fragment,
                            response_json,
                            receipt_json,
                            now,
                            1 if is_benchmark else 0,
                            payment_hash_hex,
                        ),
                    )
                    if cur.rowcount != 1:
                        current = db.execute(
                            "SELECT status FROM l402_payments WHERE payment_hash=?",
                            (payment_hash_hex,),
                        ).fetchone()
                        _bump(db, "replays_blocked")
                        if current is not None and current["status"] == "CANCELLED":
                            race_rejected: SubcentError | None = SubcentError(
                                "E_L402_CANCELLED", "Lightning hold invoice was cancelled"
                            )
                        else:
                            race_rejected = SubcentError(
                                "E_L402_REPLAY", "Lightning payment_hash already redeemed"
                            )
                    else:
                        race_rejected = None
                if race_rejected is not None:
                    raise race_rejected

                backend.settle_invoice(hold_preimage_hex, expected_payment_hash_hex=payment_hash_hex)

                return self._transition_settling_to_settled(
                    payment_hash_hex=payment_hash_hex,
                    endpoint=endpoint,
                    amount_micro=amount_micro,
                    amount_sats=amount_sats,
                    payment_rail=payment_rail,
                    is_hold=is_hold,
                    is_benchmark=is_benchmark,
                    now=now,
                    settled_preimage_hex=hold_preimage_hex,
                    response=response,
                    receipt=receipt,
                )

            with self._transaction() as db:
                cur = db.execute(
                    """UPDATE l402_payments
                       SET status='SETTLED', hold_preimage_hex=NULL, input_sha256=?,
                           output_sha256=?, receipt_fragment=?, response_json=?, receipt_json=?,
                           settled_at=?, is_benchmark=MAX(is_benchmark, ?)
                       WHERE payment_hash=? AND status='PENDING'""",
                    (
                        input_sha256,
                        output_sha256,
                        fragment,
                        response_json,
                        receipt_json,
                        now,
                        1 if is_benchmark else 0,
                        payment_hash_hex,
                    ),
                )
                if cur.rowcount != 1:
                    _bump(db, "replays_blocked")
                    race_rejected = SubcentError(
                        "E_L402_REPLAY", "Lightning payment_hash already redeemed"
                    )
                else:
                    race_rejected = None
                    _bump(db, "gross_micro_calls")
                    _bump(db, "gross_volume_micro", amount_micro)
                    _bump(db, "endpoint:" + endpoint)
                    _bump(db, "protocol:l402")
                    _save_latest(db, "call", receipt, now)
            if race_rejected is not None:
                raise race_rejected
            return self._build_l402_result(
                response=response,
                receipt=receipt,
                amount_micro=amount_micro,
                amount_sats=amount_sats,
                payment_rail=payment_rail,
                payment_hash_hex=payment_hash_hex,
                is_hold=is_hold,
                settled_preimage_hex=preimage_hex,
            )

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

    def get_stats(self) -> dict:
        with self._transaction(read=True) as db:
            counters = dict(db.execute("SELECT name,value FROM counters"))
            opened = db.execute("SELECT COUNT(*) FROM tabs WHERE status='OPEN'").fetchone()[0]
            latest = db.execute("SELECT proof_fragment FROM latest_receipt WHERE id=1").fetchone()
            tab_rows = db.execute(
                """SELECT t.payer_pubkey_hex, t.is_benchmark, COUNT(*) AS cnt,
                          COALESCE(SUM(c.amount_micro), 0) AS vol
                   FROM calls c JOIN tabs t ON c.tab_id = t.tab_id
                   GROUP BY t.payer_pubkey_hex, t.is_benchmark"""
            ).fetchall()
            l402_rows = db.execute(
                """SELECT payment_hash, payment_rail, amount_micro, amount_sats, is_benchmark
                   FROM l402_payments WHERE status='SETTLED'"""
            ).fetchall()
        gross = counters.get("gross_micro_calls", 0)
        settled = counters.get("tabs_settled", 0)
        batched = counters.get("calls_batched_total", 0)
        l402_calls = counters.get("protocol:l402", 0)
        tickets = opened + settled + l402_calls
        fees = fee_metrics(gross, tickets)

        calls_by_payment_rail = {
            "l402-mainnet": 0,
            "l402-testnet": 0,
            "l402-mock": 0,
            "x402-testnet": 0,
        }
        bench_calls = bench_vol = bench_sats = 0
        ext_calls = ext_vol = ext_sats = 0
        bench_pubkey_set: set[str] = set()
        ext_pubkey_set: set[str] = set()
        for row in tab_rows:
            cnt = int(row["cnt"])
            vol = int(row["vol"])
            payer = row["payer_pubkey_hex"]
            calls_by_payment_rail["x402-testnet"] += cnt
            if (payer in self.benchmark_pubkeys
                    or payer == self.server_pubkey_hex
                    or bool(row["is_benchmark"])):
                bench_calls += cnt
                bench_vol += vol
                bench_pubkey_set.add(payer)
            else:
                ext_calls += cnt
                ext_vol += vol
                ext_pubkey_set.add(payer)
        bench_pubkeys = len(bench_pubkey_set)
        ext_pubkeys = len(ext_pubkey_set)
        for row in l402_rows:
            rail = row["payment_rail"]
            vol = int(row["amount_micro"])
            sats = int(row["amount_sats"])
            if rail in calls_by_payment_rail:
                calls_by_payment_rail[rail] += 1
            if rail == "l402-mainnet":
                if bool(row["is_benchmark"]) or row["payment_hash"] in self.benchmark_payment_hashes:
                    bench_calls += 1
                    bench_vol += vol
                    bench_sats += sats
                else:
                    ext_calls += 1
                    ext_vol += vol
                    ext_sats += sats
            else:
                bench_calls += 1
                bench_vol += vol

        return {
            "ok": True, "unit": "USD_MICRO", "custody_held_micro": 0, "leaked_micro": 0,
            "api_keys_required": False, "gross_micro_calls": gross,
            "gross_volume_micro": counters.get("gross_volume_micro", 0),
            "calls_by_endpoint": {k: counters.get("endpoint:" + k, 0) for k in self.endpoint_prices},
            "calls_by_protocol": {k: counters["protocol:" + k] for k in PROTOCOLS if "protocol:" + k in counters},
            "calls_by_payment_rail": calls_by_payment_rail,
            "sats_settled_mainnet": ext_sats,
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
