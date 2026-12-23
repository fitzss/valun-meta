"""Persistent spend breakers and the signed delivery evidence boundary."""

import hashlib
import hmac
import json
import re
import sqlite3
import time
from collections.abc import Mapping
from contextlib import contextmanager
from typing import Any

from ._valun_loader import KeyPair, blake2b256, schnorr_sign, schnorr_verify_ct
from .errors import ValunMetaError
from .jcs_strict import MAX_INT, require_int, strict_jcs_bytes, strict_json_loads


_BREAKER_DDL = (
    """CREATE TABLE IF NOT EXISTS velocity_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL,
        tool_name TEXT NOT NULL, ts_ms INTEGER NOT NULL)""",
    """CREATE INDEX IF NOT EXISTS velocity_window
        ON velocity_events(session_id, tool_name, ts_ms)""",
    """CREATE TABLE IF NOT EXISTS idempotency_cache(
        session_id TEXT NOT NULL, action_ref TEXT NOT NULL, tool_name TEXT NOT NULL,
        seq INTEGER NOT NULL, amount_micro INTEGER NOT NULL, receipt_json TEXT NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY(session_id, action_ref))""",
    """CREATE TABLE IF NOT EXISTS metrics(
        name TEXT PRIMARY KEY, value INTEGER NOT NULL CHECK(typeof(value)='integer' AND value>=0))""",
    """CREATE TABLE IF NOT EXISTS retry_events(
        id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, action_ref TEXT NOT NULL,
        prior_seq INTEGER NOT NULL, created_at INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS delivery_disputes(
        id INTEGER PRIMARY KEY, session_id TEXT NOT NULL, seq INTEGER NOT NULL,
        violation_code TEXT NOT NULL, proof_json TEXT NOT NULL, created_at INTEGER NOT NULL)""",
)


@contextmanager
def _transaction(conn: sqlite3.Connection):
    """Join the caller's transaction, or own one for standalone calls."""
    if conn.in_transaction:
        yield
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def init_breaker_tables(conn: sqlite3.Connection) -> None:
    """Initialize a standalone file-backed breaker database or join the store's WAL."""
    if not conn.in_transaction:
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA journal_mode=WAL")
    with _transaction(conn):
        for statement in _BREAKER_DDL:
            conn.execute(statement)


def increment_metric(conn: sqlite3.Connection, name: str) -> None:
    conn.execute("""INSERT INTO metrics(name,value) VALUES (?,1)
                    ON CONFLICT(name) DO UPDATE SET value=value+1""", (name,))


def check_and_record_velocity(conn: sqlite3.Connection, *, session_id: str, tool_name: str,
                              now_ms: int | None = None, max_calls_per_window: int = 10,
                              window_sec: int = 60) -> None:
    now = time.time_ns() // 1_000_000 if now_ms is None else require_int(
        now_ms, name="now_ms", allow_zero=True)
    require_int(max_calls_per_window, name="max_calls_per_window", allow_zero=True)
    require_int(window_sec, name="window_sec", allow_zero=True, max_val=MAX_INT // 1000)
    with _transaction(conn):
        # Retain events across policy changes that may lengthen the window.
        count = conn.execute(
            """SELECT count(*) FROM velocity_events
               WHERE session_id=? AND tool_name=? AND ts_ms>?""",
            (session_id, tool_name, now - window_sec * 1000),
        ).fetchone()[0]
        if not window_sec or count >= max_calls_per_window:
            raise ValunMetaError("E_VELOCITY_LIMIT", "Call window exhausted")
        conn.execute("INSERT INTO velocity_events(session_id,tool_name,ts_ms) VALUES (?,?,?)",
                     (session_id, tool_name, now))


def compute_action_ref(tool: str, args: Mapping[str, Any], *, now_sec: int,
                       bucket_sec: int = 60) -> str:
    require_int(now_sec, name="now_sec", allow_zero=True)
    require_int(bucket_sec, name="bucket_sec")
    if type(tool) is not str or not tool or "\x00" in tool or not isinstance(args, Mapping):
        raise ValunMetaError("E_JSON_FORMAT", "Expected tool name and argument object")
    bucket = f"{bucket_sec}:{now_sec // bucket_sec}".encode("ascii")
    return hashlib.sha256(b"valun-meta/action-ref/1\x00" + tool.encode("utf-8") +
                          b"\x00" + strict_jcs_bytes(dict(args)) + b"\x00" + bucket).hexdigest()


def check_idempotency_gate(conn: sqlite3.Connection, *, session_id: str, action_ref: str,
                           now_sec: int | None = None) -> None:
    with _transaction(conn):
        row = conn.execute(
            "SELECT seq,receipt_json FROM idempotency_cache WHERE session_id=? AND action_ref=?",
            (session_id, action_ref),
        ).fetchone()
        if row is None:
            return
        details = {"action_ref": action_ref, "prior_seq": row[0],
                   "prior_receipt": json.loads(row[1]), "incremental_spend_micro": 0}
        increment_metric(conn, "retry_loops_killed")
        conn.execute("""INSERT INTO retry_events(session_id,action_ref,prior_seq,created_at)
                        VALUES (?,?,?,?)""",
                     (session_id, action_ref, row[0],
                      time.time_ns() // 1_000_000_000 if now_sec is None else now_sec))
    # A standalone call must commit its counter before surfacing the rejection.
    raise ValunMetaError("E_RETRY_LOOP_DETECTED", "Action already reserved in this bucket",
                         details=details)


def store_idempotency_receipt(conn: sqlite3.Connection, *, session_id: str, action_ref: str,
                              tool_name: str, seq: int, amount_micro: int, receipt: Mapping,
                              created_at: int) -> None:
    require_int(seq, name="seq")
    require_int(amount_micro, name="amount_micro")
    require_int(created_at, name="created_at", allow_zero=True)
    with _transaction(conn):
        conn.execute("""INSERT INTO idempotency_cache
                        (session_id,action_ref,tool_name,seq,amount_micro,receipt_json,created_at)
                        VALUES (?,?,?,?,?,?,?)""",
                     (session_id, action_ref, tool_name, seq, amount_micro,
                      strict_jcs_bytes(dict(receipt)).decode(), created_at))


def compute_schema_sha256(schema_descriptor: Mapping[str, Any]) -> str:
    if not isinstance(schema_descriptor, Mapping):
        raise ValunMetaError("E_JSON_FORMAT", "Expected schema descriptor object")
    return hashlib.sha256(b"valun-meta/schema/1\x00" +
                          strict_jcs_bytes(dict(schema_descriptor), utf16_keys=True)).hexdigest()


def is_digest(value: Any) -> bool:
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


_JSON_TYPES = {
    "string": (str,), "integer": (int,), "number": (int, float), "boolean": (bool,),
    "array": (list,), "object": (dict,), "null": (type(None),),
}


def _mismatch(value, schema, path="$"):
    if isinstance(schema, str):
        schema = {"type": schema}
    if not isinstance(schema, dict):
        return {"path": path, "reason": "invalid_descriptor"}
    if "type" in schema and (type(schema["type"]) is not str or schema["type"] not in _JSON_TYPES):
        return {"path": path, "reason": "invalid_descriptor"}
    kind = schema.get("type")
    if kind is None and any(k in schema for k in ("required", "properties", "additionalProperties")):
        kind = "object"
    if kind is None and "items" in schema:
        kind = "array"
    if kind is not None and type(value) not in _JSON_TYPES[kind]:
        return {"path": path, "reason": "wrong_type", "expected": kind}
    if type(value) is dict:
        required = schema.get("required", [])
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        if (type(required) is not list or any(type(k) is not str for k in required)
                or type(props) is not dict or type(extra) is not bool):
            return {"path": path, "reason": "invalid_descriptor"}
        for key in required:
            if key not in value:
                return {"path": path, "reason": "missing_required", "key": key}
        for key, field in value.items():
            if key in props:
                error = _mismatch(field, props[key], f"{path}.{key}")
                if error:
                    return error
            elif not extra:
                return {"path": path, "reason": "additional_property", "key": key}
    if type(value) is list and "items" in schema:
        for i, field in enumerate(value):
            error = _mismatch(field, schema["items"], f"{path}[{i}]")
            if error:
                return error
    return None


def validate_response_against_schema(
    raw_body: bytes, *, expected_schema_sha256: str,
    schema_descriptor: Mapping[str, Any] | None = None,
    observed_header_schema_sha256: str | None = None,
    response_schema: dict | None = None, require_header: bool = False,
    mcp_request_id: str | int | None = None,
) -> tuple[bool, str | None, dict | None]:
    if type(raw_body) is not bytes or not raw_body.strip():
        return False, "E_EMPTY_RESPONSE", None
    try:
        body = strict_json_loads(raw_body, allow_floats=not require_header)
    except ValunMetaError as exc:
        return False, "E_MALFORMED_JSON", {"cause": exc.code}
    if require_header and observed_header_schema_sha256 is None:
        return False, "E_SCHEMA_DRIFT", {"reason": "missing_schema_header"}
    if not is_digest(expected_schema_sha256) or (
        observed_header_schema_sha256 is not None
        and observed_header_schema_sha256 != expected_schema_sha256
    ):
        return False, "E_SCHEMA_DRIFT", {"observed": observed_header_schema_sha256}
    if schema_descriptor is None and observed_header_schema_sha256 is None:
        return False, "E_SCHEMA_DRIFT", {"reason": "missing_schema_evidence"}
    # A tool descriptor and its output schema can have different digests.
    # Bind the descriptor to the pin and check the output shape independently.
    if mcp_request_id is not None:
        if type(body) is not dict or not body:
            return False, "E_MCP_ERROR", {"reason": "empty_result"}
        if "jsonrpc" in body or "result" in body or "error" in body:
            result = body.get("result")
            if (body.get("jsonrpc") != "2.0" or type(body.get("id")) is not type(mcp_request_id)
                    or body["id"] != mcp_request_id or "error" in body or type(result) is not dict
                    or result.get("isError", False) is not False):
                return False, "E_MCP_ERROR", {"reason": "invalid_rpc_response"}
            body = result.get("structuredContent", result)
            if type(body) is not dict or not body:
                return False, "E_MCP_ERROR", {"reason": "empty_result"}
    if schema_descriptor is not None:
        if compute_schema_sha256(schema_descriptor) != expected_schema_sha256:
            return False, "E_SCHEMA_DRIFT", {"reason": "descriptor_hash"}
    shape = response_schema if response_schema is not None else schema_descriptor
    if shape is not None:
        error = _mismatch(body, dict(shape))
        if error:
            return False, "E_DELIVERY_SCHEMA_MISMATCH", error
    return True, None, None


def sign_record(kp: KeyPair, payload: dict) -> dict:
    """Bind each daemon artifact to its schema, signer, and complete payload."""
    unsigned = {**payload, "daemon_pubkey_hex": kp.pubkey.hex()}
    digest = blake2b256(unsigned["schema"].encode("ascii") + b"\x00" + strict_jcs_bytes(unsigned))
    return {**unsigned, "signature_hex": schnorr_sign(digest, kp.secret_bytes, kp.pubkey).hex()}


def verify_record(record: Mapping, schema: str, expected_key: str | None = None) -> bool:
    try:
        unsigned = dict(record)
        signature = unsigned.pop("signature_hex")
        key = unsigned["daemon_pubkey_hex"]
        if (unsigned["schema"] != schema or not re.fullmatch("[0-9a-f]{130}", signature)
                or not re.fullmatch("[0-9a-f]{66}", key)
                or (expected_key is not None and not hmac.compare_digest(key, expected_key))):
            return False
        digest = blake2b256(schema.encode("ascii") + b"\x00" + strict_jcs_bytes(unsigned))
        return schnorr_verify_ct(bytes.fromhex(signature), digest, bytes.fromhex(key))
    except (KeyError, TypeError, ValueError):
        return False


_DISPUTE_SCHEMA = "valun-delivery-dispute/1"
_DISPUTE_FIELDS = {
    "schema", "session_id", "tab_id", "seq", "provider_identity", "tool_name",
    "expected_schema_sha256", "observed_schema_sha256", "observed_body_sha256",
    "violation_code", "amount_micro", "issued_at",
}


def _check_dispute(fields: dict) -> None:
    if set(fields) != _DISPUTE_FIELDS:
        raise ValunMetaError("E_JSON_FORMAT", "Invalid delivery evidence field set")
    for name in ("session_id", "provider_identity", "tool_name", "violation_code"):
        if type(fields[name]) is not str or not fields[name]:
            raise ValunMetaError("E_JSON_FORMAT", f"Invalid {name}")
    for name in ("tab_id", "observed_schema_sha256"):
        if fields[name] is not None and type(fields[name]) is not str:
            raise ValunMetaError("E_JSON_FORMAT", f"Invalid {name}")
    require_int(fields["seq"], name="seq")
    require_int(fields["amount_micro"], name="amount_micro")
    require_int(fields["issued_at"], name="issued_at", allow_zero=True)
    if not is_digest(fields["expected_schema_sha256"]) or not is_digest(fields["observed_body_sha256"]):
        raise ValunMetaError("E_JSON_FORMAT", "Invalid evidence digest")


def build_delivery_dispute_proof(
    daemon_kp: KeyPair, *, session_id: str, tab_id: str | None, seq: int,
    provider_identity: str, tool_name: str, expected_schema_sha256: str,
    observed_schema_sha256: str | None, observed_body_sha256: str, violation_code: str,
    amount_micro: int, issued_at: int, conn: sqlite3.Connection | None = None,
) -> dict:
    fields = {
        "schema": _DISPUTE_SCHEMA, "session_id": session_id, "tab_id": tab_id, "seq": seq,
        "provider_identity": provider_identity, "tool_name": tool_name,
        "expected_schema_sha256": expected_schema_sha256,
        "observed_schema_sha256": observed_schema_sha256,
        "observed_body_sha256": observed_body_sha256, "violation_code": violation_code,
        "amount_micro": amount_micro, "issued_at": issued_at,
    }
    _check_dispute(fields)
    proof = sign_record(daemon_kp, fields)
    if conn is not None:
        with _transaction(conn):
            conn.execute("""INSERT INTO delivery_disputes
                            (session_id,seq,violation_code,proof_json,created_at) VALUES (?,?,?,?,?)""",
                         (session_id, seq, violation_code, strict_jcs_bytes(proof).decode(), issued_at))
    return proof


def verify_delivery_dispute_proof(proof: dict, *, expected_daemon_pubkey_hex: str | None = None) -> bool:
    if type(proof) is not dict:
        return False
    try:
        _check_dispute({k: v for k, v in proof.items() if k not in ("daemon_pubkey_hex", "signature_hex")})
    except ValunMetaError:
        return False
    return verify_record(proof, _DISPUTE_SCHEMA, expected_daemon_pubkey_hex)
