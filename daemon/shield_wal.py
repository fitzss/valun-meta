"""SQLite authorization ledger and isolated local control and agent listeners."""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import re
import socket
import socketserver
import sqlite3
import stat
import tempfile
import threading
import time
from collections import defaultdict
from collections.abc import Mapping
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, unquote

from . import USD_MICRO
from ._valun_loader import (
    ClearingEdge, KeyPair, blake2b256, compute_residuals, decode_point, normalize_domain,
    schnorr_sign, schnorr_verify_ct, sha256, solve_canonical_circulation,
)
from .breakers import (
    build_delivery_dispute_proof, check_and_record_velocity, check_idempotency_gate,
    compute_action_ref, compute_schema_sha256, increment_metric, init_breaker_tables,
    is_digest, sign_record, store_idempotency_receipt, validate_response_against_schema,
    verify_record,
)
from .errors import ValunMetaError
from .jcs_strict import MAX_INT, require_int, strict_jcs_bytes, strict_json_loads

_POLICY_SCHEMA = "valun-meta-policy/1"
_VOUCHER_SCHEMA = "valun-meta-voucher/1"
_VOUCHER_FIELDS = {
    "schema", "session_id", "tab_id", "identity", "domain", "rail", "tool_name",
    "amount_micro", "seq", "seq_max", "action_ref", "policy_seq", "issued_at",
    "expected_schema_sha256", "payer_pubkey_hex", "daemon_pubkey_hex", "signature_hex",
}
_POLICY_TAG = b"valun-meta/policy/1\x00"
_MASK = (1 << 64) - 1
_ZERO = {"leaked_micro": 0, "custody_held_micro": 0}


def _now(now_sec=None):
    if now_sec is None:
        return time.time_ns() // 1_000_000_000
    return require_int(now_sec, name="now_sec", allow_zero=True, max_val=MAX_INT // 1000)


def _genesis(owner: str) -> dict:
    return {
        "schema": _POLICY_SCHEMA, "owner_pubkey_hex": owner, "policy_seq": 0,
        "per_tx_cap_micro": 0, "daily_cap_micro": 0, "seq_max": 2048,
        "allowed_identities": [], "allowed_domains": [], "allowed_rails": [],
        "kill_switch": False, "max_calls_per_window": 0, "velocity_window_sec": 60,
        "idempotency_bucket_sec": 60,
    }


def _label(value, name):
    if (type(value) is not str or not value or len(value) > 1024 or value.strip() != value
            or any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise ValunMetaError("E_JSON_FORMAT", f"Invalid {name}")
    return value


def _policy_fields(policy: dict, owner: str) -> bytes:
    required = _genesis(owner).keys()
    if (not required <= policy.keys() or policy.keys() - required - {"issued_at", "expires_at", "mandate_ref"}
            or policy["schema"] != _POLICY_SCHEMA):
        raise ValunMetaError("E_POLICY_INVALID", "Invalid policy schema or field set")
    key = policy["owner_pubkey_hex"]
    if (type(key) is not str or not re.fullmatch("[0-9a-f]{66}", key)
            or type(owner) is not str or not owner.isascii() or not hmac.compare_digest(key, owner)):
        raise ValunMetaError("E_POLICY_SIGNATURE", "Owner key mismatch")
    try:
        if "mandate_ref" in policy and len(_label(policy["mandate_ref"], "mandate_ref")) > 256:
            raise ValueError("Mandate reference too long")
        require_int(policy["policy_seq"], name="policy_seq")
        require_int(policy["seq_max"], name="seq_max", max_val=1_000_000)
        for name in ("per_tx_cap_micro", "daily_cap_micro", "max_calls_per_window"):
            require_int(policy[name], name=name, allow_zero=True)
        require_int(policy["velocity_window_sec"], name="velocity_window_sec",
                    allow_zero=True, max_val=MAX_INT // 1000)
        require_int(policy["idempotency_bucket_sec"], name="idempotency_bucket_sec")
        for name in ("issued_at", "expires_at"):
            if name in policy:
                require_int(policy[name], name=name, allow_zero=True)
        if policy["daily_cap_micro"] and policy["per_tx_cap_micro"] > policy["daily_cap_micro"]:
            raise ValueError("Per-call cap exceeds daily cap")
        if type(policy["kill_switch"]) is not bool:
            raise ValueError("kill_switch must be a boolean")
        for name in ("allowed_identities", "allowed_domains", "allowed_rails"):
            if type(policy[name]) is not list:
                raise ValueError(f"{name} must be a list")
            for entry in policy[name]:
                _label(entry, name)
                if name == "allowed_domains" and normalize_domain(entry) != entry:
                    raise ValueError("Policy domains must be normalized")
        return strict_jcs_bytes(policy)
    except ValueError as exc:
        raise ValunMetaError("E_POLICY_INVALID", str(exc)) from exc


def sign_policy(owner_kp: KeyPair, policy_draft: Mapping[str, Any]) -> dict:
    if not isinstance(policy_draft, Mapping):
        raise ValunMetaError("E_POLICY_INVALID", "Expected a policy object")
    owner = owner_kp.pubkey.hex()
    policy = {**_genesis(owner), **policy_draft}
    encoded = _policy_fields(policy, owner)
    signature = schnorr_sign(blake2b256(_POLICY_TAG + encoded), owner_kp.secret_bytes, owner_kp.pubkey)
    return {**json.loads(encoded), "owner_signature_hex": signature.hex()}


def verify_policy(signed_policy: Mapping[str, Any], *, expected_owner_pubkey_hex: str,
                  now_sec: int | None = None) -> dict:
    if not isinstance(signed_policy, Mapping):
        raise ValunMetaError("E_POLICY_INVALID", "Expected a signed policy object")
    policy = dict(signed_policy)
    signature = policy.pop("owner_signature_hex", None)
    if type(signature) is not str or not re.fullmatch("[0-9a-f]{130}", signature):
        raise ValunMetaError("E_POLICY_SIGNATURE", "Missing or malformed owner signature")
    encoded = _policy_fields(policy, expected_owner_pubkey_hex)
    if not schnorr_verify_ct(bytes.fromhex(signature), blake2b256(_POLICY_TAG + encoded),
                             bytes.fromhex(expected_owner_pubkey_hex)):
        raise ValunMetaError("E_POLICY_SIGNATURE", "Invalid owner signature")
    verified = json.loads(encoded)
    if "expires_at" in verified and verified["expires_at"] <= _now(now_sec):
        raise ValunMetaError("E_POLICY_EXPIRED", "Policy expired")
    return {**verified, "owner_signature_hex": signature}


def advance_seen_mask(hwm_seq: int, seen_mask_u64: int, seq: int, *,
                      seq_max: int = 2048) -> tuple[int, int]:
    """Bit zero is the high-water mark. Bit 63 is the oldest admissible arrival."""
    if (any(type(n) is not int for n in (hwm_seq, seen_mask_u64, seq, seq_max))
            or not 0 <= hwm_seq <= seq_max or not 0 <= seen_mask_u64 <= _MASK
            or not 1 <= seq <= seq_max):
        raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Sequence outside session range")
    if seq > hwm_seq:
        offset = seq - hwm_seq
        return seq, 1 if offset >= 64 else ((seen_mask_u64 << offset) & _MASK) | 1
    age = hwm_seq - seq
    if age >= 64:
        raise ValunMetaError("E_SEQ_TOO_OLD", "Sequence outside replay window")
    if seen_mask_u64 & (1 << age):
        raise ValunMetaError("E_SEQ_REPLAY", "Voucher sequence already seen")
    return hwm_seq, seen_mask_u64 | (1 << age)


_DDL = (
    """CREATE TABLE IF NOT EXISTS daemon_runtime(
        id INTEGER PRIMARY KEY CHECK(id=1), daemon_pubkey_hex TEXT NOT NULL,
        synchronous_mode TEXT NOT NULL CHECK(synchronous_mode IN ('NORMAL','FULL')))""",
    """CREATE TABLE IF NOT EXISTS active_policy(
        id INTEGER PRIMARY KEY CHECK(id=1), owner_pubkey_hex TEXT NOT NULL,
        policy_seq INTEGER NOT NULL, policy_json TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS audit_log(
        id INTEGER PRIMARY KEY, policy_seq INTEGER UNIQUE NOT NULL,
        policy_json TEXT NOT NULL, created_at INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS sessions(
        session_id TEXT PRIMARY KEY, next_seq INTEGER NOT NULL, seq_max INTEGER NOT NULL,
        reserved_micro INTEGER NOT NULL CHECK(typeof(reserved_micro)='integer'),
        committed_micro INTEGER NOT NULL CHECK(typeof(committed_micro)='integer'))""",
    """CREATE TABLE IF NOT EXISTS reservations(
        session_id TEXT NOT NULL REFERENCES sessions(session_id), seq INTEGER NOT NULL,
        tab_id TEXT, identity TEXT NOT NULL, domain TEXT NOT NULL, rail TEXT NOT NULL,
        tool_name TEXT NOT NULL, action_ref TEXT NOT NULL, amount_micro INTEGER NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('RESERVED','COMMITTED','FAILED')),
        created_at INTEGER NOT NULL, expected_schema_sha256 TEXT NOT NULL,
        payer_id TEXT NOT NULL, voucher_json TEXT NOT NULL, PRIMARY KEY(session_id,seq),
        UNIQUE(session_id,action_ref))""",
    """CREATE TABLE IF NOT EXISTS daily_spend_log(
        session_id TEXT NOT NULL, seq INTEGER NOT NULL, amount_micro INTEGER NOT NULL,
        created_at INTEGER NOT NULL, PRIMARY KEY(session_id,seq),
        FOREIGN KEY(session_id,seq) REFERENCES reservations(session_id,seq))""",
    "CREATE INDEX IF NOT EXISTS spend_window ON daily_spend_log(created_at,amount_micro)",
    """CREATE TABLE IF NOT EXISTS denial_receipts(
        id INTEGER PRIMARY KEY, session_id TEXT, error_code TEXT NOT NULL,
        receipt_json TEXT NOT NULL, created_at INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS seen_windows(
        payer_id TEXT NOT NULL, session_id TEXT NOT NULL, hwm_seq INTEGER NOT NULL,
        seen_mask_hex TEXT NOT NULL CHECK(length(seen_mask_hex)=16), seq_max INTEGER NOT NULL,
        updated_at INTEGER NOT NULL, PRIMARY KEY(payer_id,session_id))""",
)


def _busy(exc: sqlite3.OperationalError) -> bool:
    return ((getattr(exc, "sqlite_errorcode", 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)
            or "locked" in str(exc).lower() or "busy" in str(exc).lower())


class ShieldWalStore:
    """Use one SQLite connection per operation so threads and processes share only the WAL."""

    def __init__(self, db_path, *, owner_pubkey_hex: str, daemon_kp: KeyPair | None = None,
                 sync_full: bool = False, read_only: bool = False):
        if type(owner_pubkey_hex) is not str or not re.fullmatch("[0-9a-f]{66}", owner_pubkey_hex):
            raise ValunMetaError("E_POLICY_INVALID", "Expected compressed owner public key")
        try:
            decode_point(bytes.fromhex(owner_pubkey_hex))
        except ValueError as exc:
            raise ValunMetaError("E_POLICY_INVALID", "Invalid owner public key") from exc
        self.db_path = Path(db_path).absolute()
        self.owner_pubkey_hex = owner_pubkey_hex
        self._read_only = read_only
        if read_only:
            self._kp = daemon_kp
            with closing(self._connect()) as db:
                db.execute("BEGIN")
                self._policy(db)
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='daemon_runtime'").fetchone():
                    key, mode = db.execute("SELECT daemon_pubkey_hex,synchronous_mode FROM daemon_runtime WHERE id=1").fetchone()
                else:
                    # Wave 1 ledgers have no recorded connection mode.
                    row = db.execute("SELECT payer_id FROM reservations ORDER BY rowid DESC LIMIT 1").fetchone()
                    key, mode = (row[0] if row else None), "NORMAL"
            if daemon_kp is not None and (daemon_kp.pubkey.hex() == owner_pubkey_hex
                    or (key is not None and daemon_kp.pubkey.hex() != key)):
                raise ValunMetaError("E_POLICY_SIGNATURE", "Daemon key does not match ledger")
            self.daemon_pubkey_hex = key
            self.synchronous_mode = mode
            return
        self._kp = daemon_kp if daemon_kp is not None else KeyPair.generate()
        self.daemon_pubkey_hex = self._kp.pubkey.hex()
        if self.daemon_pubkey_hex == owner_pubkey_hex:
            raise ValunMetaError("E_POLICY_INVALID", "Use a separate daemon signing key")
        self._sync = "FULL" if sync_full else "NORMAL"
        self.synchronous_mode = self._write(self._initialize)

    def _connect(self):
        # After TerminateProcess, Windows can briefly retain the dead
        # writer's mapping of the WAL index. Retry only the open, before
        # any application SQL. Never replay an ambiguous commit on I/O error.
        for attempt in range(5):
            try:
                return self._open_connection()
            except sqlite3.OperationalError as exc:
                recovering = (os.name == "nt" and
                              getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_IOERR_TRUNCATE)
                if attempt == 4 or not recovering:
                    raise
                time.sleep((20 << attempt) / 1000)

    def _open_connection(self):
        if self._read_only:
            conn = sqlite3.connect(self.db_path.as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=10)
            conn.row_factory = sqlite3.Row
            return conn
        conn = sqlite3.connect(self.db_path, isolation_level=None, timeout=10)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=10000")
            conn.execute("PRAGMA foreign_keys=ON")
            if conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("WAL required")
            conn.execute(f"PRAGMA synchronous={self._sync}")
            mode = conn.execute("PRAGMA synchronous").fetchone()[0]
            if mode != {"FULL": 2, "NORMAL": 1}[self._sync]:
                raise RuntimeError("SQLite durability mode mismatch")
            return conn
        except BaseException:
            conn.close()
            raise

    def _write(self, operation):
        """Retry a complete transaction only on transient SQLite lock errors.

        A returned rejection is durable evidence. A raised exception aborts
        the whole transaction, including any partially constructed reservation.
        """
        for attempt in range(6):
            try:
                with closing(self._connect()) as db:
                    db.execute("BEGIN IMMEDIATE")
                    try:
                        result = operation(db)
                        db.execute("COMMIT")
                    except BaseException:
                        if db.in_transaction:
                            db.execute("ROLLBACK")
                        raise
                if isinstance(result, ValunMetaError):
                    raise result
                return result
            except sqlite3.OperationalError as exc:
                if attempt == 5 or not _busy(exc):
                    raise
                time.sleep((10 << attempt) / 1000)

    def _initialize(self, db):
        for sql in _DDL:
            db.execute(sql)
        init_breaker_tables(db)
        owner = self.owner_pubkey_hex
        db.execute("INSERT OR IGNORE INTO active_policy VALUES(1,?,0,?)",
                   (owner, strict_jcs_bytes(_genesis(owner)).decode()))
        stored = db.execute("SELECT owner_pubkey_hex FROM active_policy WHERE id=1").fetchone()[0]
        if not hmac.compare_digest(stored, owner):
            raise ValunMetaError("E_POLICY_SIGNATURE", "WAL belongs to a different owner")
        mode = {1: "NORMAL", 2: "FULL"}[db.execute("PRAGMA synchronous").fetchone()[0]]
        db.execute("INSERT OR REPLACE INTO daemon_runtime VALUES(1,?,?)", (self.daemon_pubkey_hex, mode))
        return mode

    def _policy(self, db):
        row = db.execute("SELECT owner_pubkey_hex,policy_seq,policy_json FROM active_policy WHERE id=1").fetchone()
        if row is None or not hmac.compare_digest(row[0], self.owner_pubkey_hex):
            raise ValunMetaError("E_POLICY_SIGNATURE", "Missing or mismatched policy owner")
        policy = json.loads(row[2])
        if policy["policy_seq"] != row[1] or policy["owner_pubkey_hex"] != row[0]:
            raise ValunMetaError("E_POLICY_INVALID", "Inconsistent active policy")
        return policy

    def get_policy(self):
        with closing(self._connect()) as db:
            return self._policy(db)

    def _deny(self, db, err, now, policy_seq, **context):
        receipt = sign_record(self._kp, {
            "schema": "valun-meta-denial/1", "error_code": err.code, "issued_at": now,
            "policy_seq": policy_seq, "incremental_spend_micro": 0, **context, **_ZERO,
        })
        db.execute("""INSERT INTO denial_receipts(session_id,error_code,receipt_json,created_at)
                      VALUES (?,?,?,?)""",
                   (context.get("session_id"), err.code, strict_jcs_bytes(receipt).decode(), now))
        if err.code in {"E_PER_TX_CAP", "E_DAILY_CAP", "E_SESSION_CAP", "E_ZERO_CAP"}:
            increment_metric(db, "rogue_spends_blocked")
        if err.code != "E_RETRY_LOOP_DETECTED":
            err.details = {**(err.details or {}), "denial_receipt": receipt}
        return err

    def apply_policy(self, signed_policy: Mapping[str, Any], *, now_sec: int | None = None) -> dict:
        def apply(db):
            now = _now(now_sec)
            current = self._policy(db)["policy_seq"]
            try:
                policy = verify_policy(signed_policy, expected_owner_pubkey_hex=self.owner_pubkey_hex,
                                       now_sec=now)
                seq = policy["policy_seq"]
                if seq <= current:
                    raise ValunMetaError("E_POLICY_REPLAY", "Policy sequence must increase")
            except ValunMetaError as err:
                return self._deny(db, err, now, current)
            encoded = strict_jcs_bytes(policy).decode()
            db.execute("UPDATE active_policy SET policy_seq=?,policy_json=? WHERE id=1", (seq, encoded))
            db.execute("INSERT INTO audit_log(policy_seq,policy_json,created_at) VALUES (?,?,?)",
                       (seq, encoded, now))
            return {"ok": True, "policy_seq": seq, "policy": policy, **_ZERO}
        return self._write(apply)

    @staticmethod
    def _daily_spent(db, now, session_id=None):
        # Count future entries conservatively if the wall clock moves backwards.
        query = "SELECT coalesce(sum(amount_micro),0) FROM daily_spend_log WHERE created_at>?"
        params = (now - 86_400,)
        if session_id is not None:
            query += " AND session_id=?"
            params += (session_id,)
        return db.execute(query, params).fetchone()[0]

    @staticmethod
    def _check_policy(policy, now, identity, domain, rail):
        if policy["kill_switch"]:
            raise ValunMetaError("E_KILL_SWITCH", "Spending disabled by owner")
        if "expires_at" in policy and policy["expires_at"] <= now:
            raise ValunMetaError("E_POLICY_EXPIRED", "Policy expired")
        if not policy["per_tx_cap_micro"] or not policy["daily_cap_micro"]:
            raise ValunMetaError("E_ZERO_CAP", "Positive owner caps required")
        if identity not in policy["allowed_identities"]:
            raise ValunMetaError("E_IDENTITY_DENIED", "Identity outside policy")
        try:
            host = normalize_domain(domain)
        except ValueError as exc:
            raise ValunMetaError("E_DOMAIN_DENIED", "Invalid domain") from exc
        if host not in policy["allowed_domains"]:
            raise ValunMetaError("E_DOMAIN_DENIED", "Domain outside policy")
        if "mainnet" in rail.casefold() or rail.casefold() in {
            "eip155:1", "bip122:000000000019d6689c085ae165831e93",
        }:
            raise ValunMetaError("E_MAINNET_BLOCKED", "Mainnet dispatch disabled")
        if rail not in policy["allowed_rails"]:
            raise ValunMetaError("E_RAIL_DENIED", "Rail outside policy")
        return host

    def authorize_and_reserve(
        self, *, session_id: str, identity: str, domain: str, rail: str, tool_name: str,
        args: Mapping[str, Any], amount_micro: int, expected_schema_sha256: str,
        observed_schema_sha256: str | None = None, tab_id: str | None = None,
        credit_line_micro: int | None = None, max_batch_micro: int | None = None,
        now_sec: int | None = None,
    ) -> dict:
        for name, value in (("session_id", session_id), ("identity", identity), ("domain", domain),
                            ("rail", rail), ("tool_name", tool_name)):
            _label(value, name)
        if tab_id is not None:
            _label(tab_id, "tab_id")
        if credit_line_micro is not None:
            require_int(credit_line_micro, name="credit_line_micro", allow_zero=True)
        if max_batch_micro is not None:
            require_int(max_batch_micro, name="max_batch_micro")
            _label(tab_id, "tab_id")
        require_int(amount_micro, name="amount_micro")
        requested = dict(session_id=session_id, identity=identity, domain=domain, rail=rail,
                         tool_name=tool_name, tab_id=tab_id, amount_micro=amount_micro)

        def reserve(db):
            now_ms = time.time_ns() // 1_000_000 if now_sec is None else _now(now_sec) * 1000
            now = now_ms // 1000
            policy = self._policy(db)
            pseq = policy["policy_seq"]
            try:
                host = self._check_policy(policy, now, identity, domain, rail)
                if not is_digest(expected_schema_sha256) or (
                        observed_schema_sha256 is not None and observed_schema_sha256 != expected_schema_sha256):
                    raise ValunMetaError("E_SCHEMA_DRIFT", "Call schema does not match its pin")
                action = compute_action_ref(tool_name, args, now_sec=now,
                                            bucket_sec=policy["idempotency_bucket_sec"])
                check_idempotency_gate(db, session_id=session_id, action_ref=action, now_sec=now)
            except ValunMetaError as err:
                return self._deny(db, err, now, pseq, **requested)

            # Keep denial evidence, but release the velocity slot on any later rejection.
            db.execute("SAVEPOINT candidate")
            try:
                check_and_record_velocity(db, session_id=session_id, tool_name=tool_name,
                                          now_ms=now_ms, max_calls_per_window=policy["max_calls_per_window"],
                                          window_sec=policy["velocity_window_sec"])
                if amount_micro > policy["per_tx_cap_micro"]:
                    raise ValunMetaError("E_PER_TX_CAP", "Per-call cap exceeded")
                if self._daily_spent(db, now) + amount_micro > policy["daily_cap_micro"]:
                    raise ValunMetaError("E_DAILY_CAP", "Rolling 24-hour cap exceeded")
                db.execute("INSERT OR IGNORE INTO sessions VALUES (?,1,?,0,0)",
                           (session_id, policy["seq_max"]))
                session = db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
                seq = session["next_seq"]
                seq_max = min(session["seq_max"], policy["seq_max"])
                if seq > seq_max:
                    raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Session sequence exhausted")
                if session["reserved_micro"] + amount_micro > MAX_INT:
                    raise ValunMetaError("E_SESSION_CAP", "Session accounting limit exceeded")
                # Include ambiguous wire failures. This check and the next tab
                # position must share the sequence allocation's write lock.
                if credit_line_micro is not None:
                    exposure = db.execute("""SELECT coalesce(sum(amount_micro), 0) FROM reservations
                                             WHERE session_id=? AND identity=?""",
                                          (session_id, identity)).fetchone()[0]
                    if exposure + amount_micro > credit_line_micro:
                        raise ValunMetaError("E_CREDIT_LINE_EXCEEDED", "Counterparty credit exhausted")
                tab = {}
                if tab_id is not None:
                    count, total = db.execute("""SELECT count(*),coalesce(sum(amount_micro),0)
                        FROM reservations WHERE session_id=? AND identity=? AND rail=? AND tab_id=?""",
                        (session_id, identity, rail, tab_id)).fetchone()
                    if max_batch_micro is not None and total + amount_micro > max_batch_micro:
                        raise ValunMetaError("E_SESSION_CAP", "Provider batch limit exceeded")
                    tab = {"call_count": count + 1, "cumulative_micro": total + amount_micro}
            except ValunMetaError as err:
                db.execute("ROLLBACK TO candidate")
                db.execute("RELEASE candidate")
                return self._deny(db, err, now, pseq, action_ref=action, **requested)
            db.execute("RELEASE candidate")

            db.execute("""UPDATE sessions SET next_seq=?, reserved_micro=reserved_micro+?
                          WHERE session_id=?""", (seq + 1, amount_micro, session_id))
            fields = {**requested, "domain": host, "seq": seq, "seq_max": seq_max,
                      "action_ref": action, "policy_seq": pseq, "issued_at": now,
                      "expected_schema_sha256": expected_schema_sha256,
                      "payer_pubkey_hex": self.daemon_pubkey_hex}
            voucher = sign_record(self._kp, {"schema": _VOUCHER_SCHEMA, **fields})
            db.execute("""INSERT INTO reservations
                          (session_id,seq,tab_id,identity,domain,rail,tool_name,action_ref,amount_micro,
                           status,created_at,expected_schema_sha256,payer_id,voucher_json)
                          VALUES (?,?,?,?,?,?,?,?,?,'RESERVED',?,?,?,?)""",
                       (session_id, seq, tab_id, identity, host, rail, tool_name, action, amount_micro,
                        now, expected_schema_sha256, self.daemon_pubkey_hex, strict_jcs_bytes(voucher).decode()))
            db.execute("INSERT INTO daily_spend_log VALUES (?,?,?,?)", (session_id, seq, amount_micro, now))
            receipt = sign_record(self._kp, {
                "schema": "valun-meta-receipt/1", **fields, "status": "RESERVED", **_ZERO,
            })
            store_idempotency_receipt(db, session_id=session_id, action_ref=action,
                                      tool_name=tool_name, seq=seq, amount_micro=amount_micro,
                                      receipt=receipt, created_at=now)
            return {"ok": True, "session_id": session_id, "seq": seq, "action_ref": action,
                    "amount_micro": amount_micro, "status": "RESERVED", "voucher": voucher,
                    "receipt": receipt, **tab, **_ZERO}
        return self._write(reserve)

    @staticmethod
    def _reservation(db, session_id, seq):
        _label(session_id, "session_id")
        if type(seq) is not int or not 1 <= seq <= 1_000_000:
            raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Invalid sequence")
        row = db.execute("SELECT * FROM reservations WHERE session_id=? AND seq=?",
                         (session_id, seq)).fetchone()
        if row is None:
            raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Unknown reservation")
        return row

    def _finalize(self, session_id, seq, status, **metadata):
        def finish(db):
            row = self._reservation(db, session_id, seq)
            key = (session_id, row["action_ref"])
            cached = db.execute("""SELECT receipt_json FROM idempotency_cache
                                   WHERE session_id=? AND action_ref=?""", key).fetchone()
            receipt = json.loads(cached[0])
            if row["status"] == "RESERVED":
                db.execute("UPDATE reservations SET status=? WHERE session_id=? AND seq=?",
                           (status, session_id, seq))
                # reserved_micro is cumulative exposure, including failed dispatches.
                if status == "COMMITTED":
                    db.execute("""UPDATE sessions SET committed_micro=committed_micro+?
                                  WHERE session_id=?""", (row["amount_micro"], session_id))
                    increment_metric(db, "calls_cleared")
                receipt.pop("signature_hex")
                receipt = sign_record(self._kp, {**receipt, **metadata, "status": status,
                                                 "finalized_at": _now()})
                db.execute("""UPDATE idempotency_cache SET receipt_json=?
                              WHERE session_id=? AND action_ref=?""",
                           (strict_jcs_bytes(receipt).decode(), *key))
            elif row["status"] != status:
                raise ValunMetaError("E_SEQ_REPLAY", "Reservation already finalized")
            return {"ok": True, "session_id": session_id, "seq": seq, "status": status,
                    "receipt": receipt, **_ZERO}
        return self._write(finish)

    def mark_reservation_committed(self, session_id, seq, *, response_meta=None):
        if response_meta is not None and type(response_meta) is not dict:
            raise ValunMetaError("E_JSON_FORMAT", "Response metadata must be an object")
        return self._finalize(session_id, seq, "COMMITTED", response_meta=response_meta)

    def mark_reservation_failed(self, session_id, seq, *, reason=""):
        if type(reason) is not str:
            raise ValunMetaError("E_JSON_FORMAT", "Failure reason must be text")
        return self._finalize(session_id, seq, "FAILED", reason=reason)

    def verify_inbound_voucher(self, voucher: Mapping[str, Any], *,
                               expected_payer_pubkey_hex: str | None = None,
                               session_id: str | None = None, seq_max: int | None = None) -> dict:
        if not isinstance(voucher, Mapping):
            raise ValunMetaError("E_POLICY_SIGNATURE", "Expected a signed voucher")
        incoming = dict(voucher)

        def accept(db):
            if (incoming.keys() != _VOUCHER_FIELDS
                    or not verify_record(incoming, _VOUCHER_SCHEMA, expected_payer_pubkey_hex)
                    or incoming.get("payer_pubkey_hex") != incoming.get("daemon_pubkey_hex")):
                raise ValunMetaError("E_POLICY_SIGNATURE", "Invalid voucher signature or payer")
            payer = incoming["payer_pubkey_hex"]
            sid = _label(incoming["session_id"], "session_id")
            for key in ("identity", "domain", "rail", "tool_name"):
                _label(incoming[key], key)
            if incoming["tab_id"] is not None:
                _label(incoming["tab_id"], "tab_id")
            require_int(incoming["issued_at"], name="issued_at", allow_zero=True)
            require_int(incoming["policy_seq"], name="policy_seq")
            if not is_digest(incoming["action_ref"]) or not is_digest(incoming["expected_schema_sha256"]):
                raise ValunMetaError("E_JSON_FORMAT", "Invalid voucher commitments")
            if session_id is not None and session_id != sid:
                raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Voucher session mismatch")
            require_int(incoming.get("amount_micro"), name="amount_micro")
            seq = incoming.get("seq")
            limit = incoming.get("seq_max")
            if type(limit) is not int or not 1 <= limit <= 1_000_000:
                raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Invalid voucher sequence limit")
            if seq_max is not None:
                if type(seq_max) is not int or not 1 <= seq_max <= 1_000_000:
                    raise ValunMetaError("E_SEQ_OUT_OF_RANGE", "Invalid provider sequence limit")
                limit = min(limit, seq_max)
            row = db.execute("SELECT * FROM seen_windows WHERE payer_id=? AND session_id=?",
                             (payer, sid)).fetchone()
            hwm = mask = 0
            if row:
                hwm, mask = row["hwm_seq"], int(row["seen_mask_hex"], 16)
                limit = min(limit, row["seq_max"])
            hwm, mask = advance_seen_mask(hwm, mask, seq, seq_max=limit)
            mask_hex = f"{mask:016x}"
            db.execute("""INSERT INTO seen_windows VALUES (?,?,?,?,?,?)
                          ON CONFLICT(payer_id,session_id) DO UPDATE SET
                          hwm_seq=excluded.hwm_seq,seen_mask_hex=excluded.seen_mask_hex,
                          seq_max=excluded.seq_max,updated_at=excluded.updated_at""",
                       (payer, sid, hwm, mask_hex, limit, _now()))
            return {"ok": True, "payer_id": payer, "session_id": sid, "seq": seq,
                    "hwm_seq": hwm, "seen_mask_hex": mask_hex, "seq_max": limit, **_ZERO}
        return self._write(accept)

    def verify_delivery(self, *, session_id: str, seq: int, raw_body: bytes | str | None = None,
                        raw_body_b64: str | None = None, response_schema: dict | None = None,
                        require_header: bool = False, mcp_request_id: str | int | None = None,
                        schema_descriptor: Mapping[str, Any] | None = None,
                        observed_header_schema_sha256: str | None = None,
                        expected_schema_sha256: str | None = None) -> dict:
        if raw_body_b64 is not None:
            if raw_body is not None or type(raw_body_b64) is not str:
                raise ValunMetaError("E_JSON_FORMAT", "Expected one response body")
            try:
                raw_body = base64.b64decode(raw_body_b64, validate=True)
            except ValueError as exc:
                raise ValunMetaError("E_JSON_FORMAT", "Invalid response encoding") from exc
        if type(require_header) is not bool or (response_schema is not None and type(response_schema) is not dict):
            raise ValunMetaError("E_JSON_FORMAT", "Invalid delivery constraints")
        body = raw_body.encode("utf-8") if type(raw_body) is str else raw_body
        if type(body) is not bytes or (observed_header_schema_sha256 is not None
                                       and type(observed_header_schema_sha256) is not str):
            raise ValunMetaError("E_JSON_FORMAT", "Expected response bytes and optional header text")

        def verify(db):
            row = self._reservation(db, session_id, seq)
            if row["status"] == "FAILED":
                raise ValunMetaError("E_SEQ_REPLAY", "Dispatch already marked failed")
            pin = row["expected_schema_sha256"]
            if expected_schema_sha256 is not None and expected_schema_sha256 != pin:
                return self._deny(db, ValunMetaError("E_SCHEMA_DRIFT", "Reservation pin mismatch"),
                                  _now(), self._policy(db)["policy_seq"], session_id=session_id, seq=seq)
            valid, code, details = validate_response_against_schema(
                body, expected_schema_sha256=pin, schema_descriptor=schema_descriptor,
                observed_header_schema_sha256=observed_header_schema_sha256,
                response_schema=response_schema, require_header=require_header, mcp_request_id=mcp_request_id,
            )
            if valid:
                return {"ok": True, "session_id": session_id, "seq": seq, **_ZERO}
            observed = observed_header_schema_sha256
            if observed is None and schema_descriptor is not None and not require_header:
                observed = compute_schema_sha256(schema_descriptor)
            proof = build_delivery_dispute_proof(
                self._kp, conn=db, session_id=session_id, tab_id=row["tab_id"], seq=seq,
                provider_identity=row["identity"], tool_name=row["tool_name"],
                expected_schema_sha256=pin, observed_schema_sha256=observed,
                observed_body_sha256=hashlib.sha256(body).hexdigest(), violation_code=code,
                amount_micro=row["amount_micro"], issued_at=_now(),
            )
            error = ValunMetaError("E_DELIVERY_SCHEMA_MISMATCH", "Delivery validation failed",
                                   details={"violation_code": code, "violation": details,
                                            "dispute_proof": proof})
            return self._deny(db, error, _now(), self._policy(db)["policy_seq"],
                              session_id=session_id, seq=seq)
        return self._write(verify)

    @staticmethod
    def _netting(db, session_id=None):
        """Only committed claims can clear. Never offset claims across rails."""
        query = """SELECT rail,payer_id,identity,amount_micro,session_id,seq,created_at
                   FROM reservations WHERE status='COMMITTED'"""
        params = ()
        if session_id is not None:
            query += " AND session_id=?"
            params = (session_id,)
        by_rail = defaultdict(list)
        for row in db.execute(query, params):
            by_rail[row["rail"]].append(row)
        gross, residual = {}, {}
        for rail, rows in by_rail.items():
            gross[rail] = sum(r["amount_micro"] for r in rows)
            # A one-way book has no circulation. Avoid building a graph on that hot path.
            payers = {r["payer_id"] for r in rows}
            if payers.isdisjoint(r["identity"] for r in rows):
                residual[rail] = gross[rail]
                continue
            asset = sha256(rail.encode())
            edges = []
            for row in rows:
                if row["payer_id"] == row["identity"]:
                    continue
                ref = sha256(strict_jcs_bytes([row["session_id"], row["seq"]]))
                edges.append(ClearingEdge(
                    obligation_id=ref, slice_id=ref, issuer=row["payer_id"].encode(),
                    holder=row["identity"].encode(), asset_id=asset, face_atoms=row["amount_micro"],
                    maturity_ms=row["created_at"] * 1000, registry_seq=row["seq"],
                ))
            remaining = compute_residuals(edges, solve_canonical_circulation(edges))
            residual[rail] = sum(r.face_atoms for r in remaining)
        total, due = sum(gross.values()), sum(residual.values())
        return {"gross_by_rail": gross, "net_residual_by_rail": residual,
                "total_gross_micro": total, "total_netted_micro": total - due,
                "total_residual_micro": due}

    def _telemetry(self, db, now_sec, session_id=None):
        policy = self._policy(db)
        return {
            "ok": True, "policy_seq": policy["policy_seq"], "synchronous_mode": self.synchronous_mode,
            "seq_max": policy["seq_max"], "kill_switch": policy["kill_switch"],
            "per_tx_cap_micro": policy["per_tx_cap_micro"], "daily_cap_micro": policy["daily_cap_micro"],
            "daily_spent_micro": self._daily_spent(db, _now(now_sec), session_id),
            "daemon_pubkey_hex": self.daemon_pubkey_hex, "owner_pubkey_hex": self.owner_pubkey_hex,
            **self._netting(db, session_id), **_ZERO,
        }

    def get_status(self, *, now_sec: int | None = None) -> dict:
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            metrics = dict(db.execute("SELECT name,value FROM metrics"))
            return {
                **self._telemetry(db, now_sec),
                "calls_cleared": metrics.get("calls_cleared", 0),
                "retry_loops_killed": metrics.get("retry_loops_killed", 0),
                "rogue_spends_blocked": metrics.get("rogue_spends_blocked", 0),
                "delivery_disputes_count": db.execute("SELECT count(*) FROM delivery_disputes").fetchone()[0],
            }

    def get_session_summary(self, session_id: str, *, now_sec: int | None = None) -> dict:
        _label(session_id, "session_id")
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            row = db.execute("SELECT * FROM sessions WHERE session_id=?", (session_id,)).fetchone()
            summary = self._telemetry(db, now_sec, session_id)
            if row:
                limit = min(row["seq_max"], summary["seq_max"])
                summary.update(dict(row), seq_max=limit)
            else:
                summary.update(session_id=session_id, next_seq=1, reserved_micro=0, committed_micro=0)
            counts = dict(db.execute("""SELECT status,count(*) FROM reservations
                                         WHERE session_id=? GROUP BY status""", (session_id,)))
            retries = db.execute("SELECT count(*) FROM retry_events WHERE session_id=?", (session_id,))
            disputes = db.execute("SELECT count(*) FROM delivery_disputes WHERE session_id=?", (session_id,))
            blocked = db.execute("""SELECT count(*) FROM denial_receipts WHERE session_id=?
                                    AND error_code IN ('E_PER_TX_CAP','E_DAILY_CAP','E_SESSION_CAP','E_ZERO_CAP')""",
                                 (session_id,))
            return {**summary, "calls_cleared": counts.get("COMMITTED", 0),
                    "calls_failed": counts.get("FAILED", 0), "pending": counts.get("RESERVED", 0),
                    "retry_loops_killed": retries.fetchone()[0], "rogue_spends_blocked": blocked.fetchone()[0],
                    "delivery_disputes_count": disputes.fetchone()[0]}


_UMASK_LOCK = threading.Lock()
_FORBIDDEN = "Control-plane operations are forbidden on shield.sock"
_MAX_FRAME = 65536


class _Handler(BaseHTTPRequestHandler):
    role: str
    timeout = 10

    def log_message(self, format, *args):
        # Request paths, headers, and payloads are never written to stderr.
        pass

    def _check_local(self):
        if self.server.address_family != socket.AF_INET:
            return
        port = self.server.server_port
        hosts = self.headers.get_all("Host", [])
        allowed = {"127.0.0.1", f"127.0.0.1:{port}", "localhost", f"localhost:{port}"}
        proxy = any(
            name.lower().startswith(("x-forwarded", "proxy-", "x-proxy-", "x-original-"))
            or name.lower() in {"forwarded", "via", "x-real-ip", "x-rewrite-url", "x-client-ip",
                                "x-originating-ip", "true-client-ip", "cf-connecting-ip"}
            for name in self.headers
        )
        if (self.client_address[0] != "127.0.0.1" or len(hosts) != 1
                or hosts[0] not in allowed or proxy or "Origin" in self.headers):
            raise ValunMetaError("E_LOOPBACK_ONLY", "Direct loopback requests only")

    def _read_json(self):
        lengths = self.headers.get_all("Content-Length", [])
        if "Transfer-Encoding" in self.headers or len(lengths) > 1:
            raise ValunMetaError("E_JSON_FORMAT", "Ambiguous HTTP framing")
        if not lengths:
            return {}
        limit = 3 * _MAX_FRAME if self.path == "/v1/delivery/verify" else _MAX_FRAME
        if not re.fullmatch("[0-9]{1,8}", lengths[0]) or int(lengths[0]) > limit:
            raise ValunMetaError("E_JSON_FORMAT", "Invalid request length")
        size = int(lengths[0])
        if size == 0:
            return {}
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise ValunMetaError("E_JSON_FORMAT", "Incomplete request")
        body = strict_json_loads(raw, allow_floats=True, max_bytes=limit)
        if type(body) is not dict:
            raise ValunMetaError("E_JSON_FORMAT", "Expected JSON object")
        if self.role == "shield" and (body.get("method") == "set_policy"
                                      or body.get("action") == "set_policy" or "set_policy" in body):
            raise ValunMetaError("E_ADMIN_FORBIDDEN", _FORBIDDEN)
        strict_jcs_bytes(body)
        return body

    def _route(self):
        path = unquote(self.path.split("?", 1)[0])
        if self.role == "shield" and re.match(r"^/(?:v1/)?(?:admin|set_policy)(?:/|$)", path):
            raise ValunMetaError("E_ADMIN_FORBIDDEN", _FORBIDDEN)
        self._check_local()
        body = self._read_json()
        store = self.server.store
        if self.command == "GET" and path == "/health":
            return {"ok": True, "role": self.role, "policy_seq": store.get_policy()["policy_seq"],
                    "synchronous_mode": store.synchronous_mode, **_ZERO}
        if self.role == "admin":
            if self.command == "GET" and path == "/v1/admin/status":
                return store.get_status()
            if self.command == "POST" and path in (
                "/v1/admin/set_policy", "/admin/policy", "/v1/admin/kill_switch",
            ):
                policy = body
                if set(body) == {"policy"}:
                    policy = body["policy"]
                elif set(body) == {"signed_policy"}:
                    policy = body["signed_policy"]
                if path == "/v1/admin/kill_switch" and (
                    not isinstance(policy, dict) or policy.get("kill_switch") is not True
                ):
                    raise ValunMetaError("E_POLICY_INVALID", "Signed kill-switch policy required")
                return store.apply_policy(policy)
        else:
            if self.command == "GET" and path == "/v1/status":
                return store.get_status()
            if self.command == "GET" and path in ("/v1/session", "/v1/receipt"):
                from .receipts import build_session_proof_bundle
                query = parse_qsl(self.path.partition("?")[2], keep_blank_values=True, errors="replace")
                if any(k.lower() == "proof" for k, _ in query):
                    raise ValunMetaError("E_QUERY_LEAK_FORBIDDEN", "Proofs belong in URL fragments")
                if query and (len(query) != 1 or query[0][0] != "session_id"):
                    raise ValunMetaError("E_JSON_FORMAT", "Expected a single session_id")
                sid = query[0][1] if query else None
                if path == "/v1/session":
                    return store.get_session_summary(sid)
                return build_session_proof_bundle(store, session_id=sid)
            routes = {
                "/v1/session/summary": store.get_session_summary,
                "/v1/authorize": store.authorize_and_reserve,
                "/v1/commit": store.mark_reservation_committed,
                "/v1/fail": store.mark_reservation_failed,
                "/v1/voucher/verify": store.verify_inbound_voucher,
                "/v1/delivery/verify": store.verify_delivery,
            }
            if self.command == "POST" and path in routes:
                # The deterministic clock is a local testing hook only.
                if "now_sec" in body:
                    raise ValunMetaError("E_JSON_FORMAT", "Daemon clock required")
                try:
                    return routes[path](**body)
                except TypeError as exc:
                    raise ValunMetaError("E_JSON_FORMAT", "Invalid request fields") from exc
        raise ValunMetaError("E_NOT_FOUND", "No such local route", 404)

    def _handle(self):
        self.close_connection = True
        try:
            data = strict_jcs_bytes(self._route())
            status = 200
        except ValunMetaError as exc:
            status = exc.http_status
            data = strict_jcs_bytes(exc.as_dict())
        except Exception:
            status = 500
            data = strict_jcs_bytes(ValunMetaError("E_INTERNAL", "Local operation failed", 500).as_dict())
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def __getattr__(self, name):
        # Apply the plane guard before dispatch for every HTTP verb.
        if name.startswith("do_"):
            return self._handle
        raise AttributeError(name)


class _AdminHandler(_Handler):
    role = "admin"


class _ShieldHandler(_Handler):
    role = "shield"


class _UnixThreadingHTTPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    address_family = getattr(socket, "AF_UNIX", None)
    daemon_threads = True
    request_queue_size = 64


class _LoopbackServer(ThreadingHTTPServer):
    request_queue_size = 64
    allow_reuse_address = False


class SplitPlaneDaemon:
    """Own two separate sets of routes. Port zero selects an unused local port."""

    def __init__(self, store: ShieldWalStore, sock_dir, *, transport: str = "auto",
                 agent_port: int = 0, admin_port: int = 0, http_port: int | None = None):
        if transport not in ("tcp", "auto", "unix"):
            raise ValueError("Unknown transport")
        self.store = store
        self.sock_dir = Path(sock_dir).absolute()
        self.transport = "unix" if hasattr(socket, "AF_UNIX") and transport != "tcp" else "tcp"
        self.agent_port = agent_port if http_port is None or self.transport == "unix" else http_port
        self.admin_port = admin_port
        self.http_port = http_port
        self.admin_sock_path = self.sock_dir / "admin.sock"
        self.shield_sock_path = self.sock_dir / "shield.sock"
        self.agent_url = self.admin_url = self.http_url = None
        self._servers = []
        self._threads = []
        self._sockets = {}
        self._manifest = None

    def _prepare_directory(self):
        folder = self.sock_dir
        folder.mkdir(mode=0o700 if os.name == "posix" else 0o777, parents=True, exist_ok=True)
        info = os.lstat(folder)
        if os.path.islink(folder) or not stat.S_ISDIR(info.st_mode) or os.path.isjunction(folder):
            raise PermissionError("A real, private socket directory is required")
        if os.name == "posix":
            if info.st_uid != os.geteuid():
                raise PermissionError("Socket directory owner mismatch")
            current = os.lstat(folder)
            if (not os.path.samestat(info, current) or stat.S_IMODE(info.st_mode) != 0o700
                    or stat.S_IMODE(current.st_mode) != 0o700):
                raise PermissionError("Socket directory must be 0700")

    def _listen_unix(self, path, handler):
        with _UMASK_LOCK:
            old_umask = os.umask(0o177)
            try:
                if os.path.lexists(path):
                    info = os.lstat(path)
                    if not stat.S_ISSOCK(info.st_mode):
                        raise FileExistsError("Refusing to replace a non-socket")
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
                        probe.settimeout(1)
                        try:
                            probe.connect(str(path))
                        except ConnectionRefusedError:
                            if not os.path.samestat(info, os.lstat(path)):
                                raise FileExistsError("Socket changed during startup")
                            path.unlink()
                        else:
                            raise FileExistsError("Local socket already in use")
                server = _UnixThreadingHTTPServer(str(path), handler)
            finally:
                os.umask(old_umask)
        self._servers.append(server)
        info = os.lstat(path)
        self._sockets[path] = info
        if not stat.S_ISSOCK(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise PermissionError("Local socket must be 0600 at bind time")
        return str(path)

    def _listen_tcp(self, port, handler):
        require_int(port, name="port", allow_zero=True, max_val=65535)
        server = _LoopbackServer(("127.0.0.1", port), handler)
        self._servers.append(server)
        return f"http://127.0.0.1:{server.server_port}", server.server_port

    @property
    def endpoints(self):
        result = {"agent_url": self.agent_url, "admin_url": self.admin_url, "transport": self.transport}
        if self.http_url is not None:
            result["http_url"] = self.http_url
        return result

    def start(self):
        if self._servers:
            return self
        self._prepare_directory()
        try:
            if self.transport == "unix":
                self.admin_url = self._listen_unix(self.admin_sock_path, _AdminHandler)
                self.agent_url = self._listen_unix(self.shield_sock_path, _ShieldHandler)
                if self.http_port is not None:
                    self.http_url, self.http_port = self._listen_tcp(self.http_port, _ShieldHandler)
            else:
                self.admin_url, self.admin_port = self._listen_tcp(self.admin_port, _AdminHandler)
                self.agent_url, self.agent_port = self._listen_tcp(self.agent_port, _ShieldHandler)
                self.http_url, self.http_port = self.agent_url, self.agent_port
            for server in self._servers:
                server.store = self.store
                thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
                thread.start()
                self._threads.append(thread)
            target = self.sock_dir / "endpoints.json"
            with tempfile.NamedTemporaryFile(dir=self.sock_dir, delete=False) as tmp:
                tmp.write(strict_jcs_bytes(self.endpoints))
            try:
                os.replace(tmp.name, target)
                self._manifest = os.lstat(target)
            finally:
                Path(tmp.name).unlink(missing_ok=True)
            return self
        except BaseException:
            self.stop()
            raise

    def stop(self):
        for server in self._servers[:len(self._threads)]:
            server.shutdown()
        for thread in self._threads:
            thread.join()
        for server in self._servers:
            server.server_close()
        self._servers.clear()
        self._threads.clear()
        if self._manifest is not None:
            self._sockets[self.sock_dir / "endpoints.json"] = self._manifest
            self._manifest = None
        for path, info in self._sockets.items():
            try:
                if os.path.samestat(info, os.lstat(path)):
                    path.unlink()
            except FileNotFoundError:
                pass
        self._sockets.clear()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        self.stop()


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path, *, timeout=15):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class DaemonClient:
    """request() returns (HTTP status, JSON). get() and post() raise on rejection."""

    def __init__(self, endpoint, *, timeout=15):
        self.endpoint = os.fspath(endpoint)
        self.timeout = timeout
        if self.endpoint.startswith("unix://"):
            self.endpoint = self.endpoint[7:]
        if "://" in self.endpoint:
            match = re.fullmatch(r"http://(?:127\.0\.0\.1|localhost):([1-9][0-9]{0,4})/?", self.endpoint)
            if not match or int(match[1]) > 65535:
                raise ValunMetaError("E_LOOPBACK_ONLY", "Expected a direct IPv4 loopback endpoint")
            self.port = int(match[1])
        else:
            self.port = None

    def request(self, method: str, path: str, payload=None, *, headers=None) -> tuple[int, dict]:
        if self.port is None:
            conn = _UnixHTTPConnection(self.endpoint, timeout=self.timeout)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        body = strict_jcs_bytes(payload) if payload is not None else None
        with closing(conn):
            conn.request(method, path, body=body,
                         headers={"Content-Type": "application/json", **(headers or {})})
            response = conn.getresponse()
            result = strict_json_loads(response.read(1_048_577), max_bytes=1_048_576)
            if type(result) is not dict:
                raise ValunMetaError("E_JSON_FORMAT", "Expected a daemon response object")
            return response.status, result

    def _checked(self, method, path, payload=None):
        status, data = self.request(method, path, payload)
        if status != 200:
            raise ValunMetaError(data["error_code"], data["message"], status, data.get("details"))
        return data

    def get(self, path):
        return self._checked("GET", path)

    def post(self, path, payload):
        return self._checked("POST", path, payload)

    def health(self):
        return self.get("/health")

    def set_policy(self, signed_policy):
        return self.post("/v1/admin/set_policy", signed_policy)

    def authorize(self, **kwargs):
        return self.post("/v1/authorize", kwargs)


def main():
    parser = argparse.ArgumentParser(description="Run the Valun split-plane WAL daemon")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--sock-dir", required=True, type=Path)
    parser.add_argument("--owner-pubkey-hex", required=True)
    parser.add_argument("--sync-full", action="store_true")
    parser.add_argument("--transport", choices=("auto", "tcp", "unix"), default="auto")
    parser.add_argument("--agent-port", type=int, default=0)
    parser.add_argument("--admin-port", type=int, default=0)
    parser.add_argument("--http-port", type=int)
    args = parser.parse_args()
    store = ShieldWalStore(args.db, owner_pubkey_hex=args.owner_pubkey_hex, sync_full=args.sync_full)
    with SplitPlaneDaemon(store, args.sock_dir, transport=args.transport, agent_port=args.agent_port,
                          admin_port=args.admin_port, http_port=args.http_port) as daemon:
        print(strict_jcs_bytes(daemon.endpoints).decode(), flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
