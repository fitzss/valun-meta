"""Crash recovery, control-plane isolation, signing and replay invariants."""
import hashlib
import hmac
import json
import os
import random
import socket
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from daemon import KeyPair, schnorr_verify_ct
from daemon import shield_wal as wal
from daemon._valun_loader import valun_core
from daemon.breakers import compute_action_ref, compute_schema_sha256, sign_record, verify_record
from daemon.errors import ValunMetaError
from daemon.jcs_strict import require_int, strict_jcs_bytes, strict_json_loads
from daemon.receipts import verify_session_proof_offline
from daemon.shield_wal import DaemonClient, ShieldWalStore, SplitPlaneDaemon, sign_policy
from ._harness import CLI, ROOT, cli_daemon, hard_kill
from .conftest import CALL, POLICY, rejected


def run_writers(work, key, cycle, mode, daemon, rng):
    workers = []
    victims = rng.sample(range(16), 4)
    killed = set()
    with ThreadPoolExecutor(max_workers=16) as readers:
        try:
            for idx in range(16):
                stop = ("transaction" if idx in victims[:2] else
                        "reserved" if idx in victims else "none")
                workers.append(subprocess.Popen(
                    [sys.executable, "-B", "-m", "tests._workers", work / "data", key,
                     str(cycle), str(idx), mode, stop], cwd=ROOT,
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
            ready = [readers.submit(p.stdout.readline) for p in workers]
            for p, result in zip(workers, ready):
                assert result.result(timeout=45).strip() == b"ready", p.stderr.read()
            for p in workers:
                p.stdin.write(b"go\n")
                p.stdin.flush()
            active = {readers.submit(workers[i].stdout.readline): workers[i] for i in victims}
            for result in as_completed(active, timeout=90):
                p = active[result]
                line = result.result().strip()
                assert line.isdigit(), line or p.stderr.read()
                killed.add(int(line))
                time.sleep(rng.randint(50, 3_000) / 1_000_000)
                hard_kill(p)
                if len(killed) == 1:
                    hard_kill(daemon)
            assert len(killed) == 4
            for i, p in enumerate(workers):
                out, err = p.communicate(timeout=60)
                if i not in victims:
                    assert p.returncode == 0 and out.strip() == b"done", err.decode(errors="replace")
            return killed
        finally:
            for p in workers:
                if p.poll() is None:
                    p.kill()
                p.wait(timeout=15)
                for stream in (p.stdin, p.stdout, p.stderr):
                    stream.close()


def check_ledger(store, prior, killed, cycles):
    summary = store.get_session_summary("chaos")
    assert summary["leaked_micro"] == summary["custody_held_micro"] == 0
    assert summary["daily_spent_micro"] == summary["reserved_micro"] == cycles * 5000
    assert summary["daily_spent_micro"] <= summary["daily_cap_micro"] == 50_000
    assert summary["committed_micro"] == cycles * 3000
    assert (summary["calls_failed"], summary["calls_cleared"], summary["pending"]) == (
        16 * cycles, 29 * cycles, 4 * cycles)
    with closing(store._connect()) as db:
        for pragma in ("integrity_check", "quick_check"):
            assert [r[0] for r in db.execute(f"PRAGMA {pragma}")] == ["ok"]
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        rows = db.execute("""
            SELECT r.*, c.receipt_json FROM reservations r
            JOIN daily_spend_log USING(session_id,seq,amount_micro,created_at)
            JOIN idempotency_cache c USING(session_id,seq,amount_micro,created_at,action_ref,tool_name)
            ORDER BY r.rowid
        """).fetchall()
        for table in ("reservations", "daily_spend_log", "idempotency_cache", "velocity_events"):
            assert db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] == len(rows) == 49 * cycles
        assert db.execute("SELECT sum(amount_micro) FROM reservations").fetchone()[0] == summary["daily_spent_micro"]
    seqs = [row["seq"] for row in rows]
    assert len(seqs) == len(set(seqs))
    assert seqs == list(range(1, summary["next_seq"]))
    assert {r["seq"] for r in rows if r["status"] == "RESERVED"} == killed
    # Compare immutable snapshots across restarts, including interrupted and FAILED entries.
    snapshot = [tuple(r) for r in rows]
    assert snapshot[:len(prior)] == prior
    for row in rows[len(prior):]:
        voucher, receipt = json.loads(row["voucher_json"]), json.loads(row["receipt_json"])
        for name in ("session_id", "seq", "amount_micro", "action_ref", "tool_name"):
            assert row[name] == voucher[name] == receipt[name]
        assert receipt["status"] == row["status"]
        assert receipt["leaked_micro"] == receipt["custody_held_micro"] == 0
        assert voucher["daemon_pubkey_hex"] == receipt["daemon_pubkey_hex"] == store.daemon_pubkey_hex
        assert verify_record(voucher, "valun-meta-voucher/1", store.daemon_pubkey_hex)
        assert verify_record(receipt, "valun-meta-receipt/1", store.daemon_pubkey_hex)
    return snapshot


def test_sigkill_16_workers_x_10_cycles(work, owner):
    rng = random.Random(0xA110C)
    key = owner.pubkey.hex()
    snapshot, killed = [], set()
    for cycle in range(10):
        mode = "FULL" if cycle % 2 else "NORMAL"
        with cli_daemon(work, key, full=mode == "FULL") as (proc, info):
            shield = DaemonClient(info["agent_url"])
            if cycle == 0:
                signer = info["daemon_pubkey_hex"]
                signed = sign_policy(owner, {**POLICY, "per_tx_cap_micro": 1000})
                assert DaemonClient(info["admin_url"]).set_policy(signed)["policy_seq"] == 1
            status = shield.get("/v1/status")
            assert status["daemon_pubkey_hex"] == signer and status["synchronous_mode"] == mode
            assert status["policy_seq"] == 1 and status["daily_spent_micro"] == cycle * 5000
            auth = shield.authorize(**{**CALL, "session_id": "chaos", "amount_micro": 200,
                                       "args": {"daemon": cycle}})
            assert auth["seq"] == len(snapshot) + 1
            shield.post("/v1/commit", {"session_id": "chaos", "seq": auth["seq"]})
            killed.update(run_writers(work, key, cycle, mode, proc, rng))
        reopened = ShieldWalStore(info["db"], owner_pubkey_hex=key, read_only=True)
        assert reopened.synchronous_mode == mode
        snapshot = check_ledger(reopened, snapshot, killed, cycle + 1)
    with cli_daemon(work, key) as (_, info):
        shield = DaemonClient(info["agent_url"])
        denied = rejected("E_DAILY_CAP", shield.authorize, **{**CALL, "session_id": "chaos"})
        assert verify_record(denied.details["denial_receipt"], "valun-meta-denial/1", signer)
        assert shield.get("/v1/status")["daily_spent_micro"] == 50_000
    check_ledger(ShieldWalStore(info["db"], owner_pubkey_hex=key, read_only=True), snapshot, killed, 10)


def test_split_plane_isolation_and_socket_permissions(work, store, owner):
    unix = os.name == "posix" and hasattr(socket, "AF_UNIX")
    server = SplitPlaneDaemon(store, work / "run", http_port=0)
    policy = sign_policy(owner, POLICY)
    ready, observed, stop = threading.Event(), threading.Event(), threading.Event()
    modes = set()

    def sample():
        ready.set()
        while not stop.is_set():
            try:
                modes.add(stat.S_IMODE(os.lstat(server.admin_sock_path).st_mode))
                observed.set()
            except FileNotFoundError:
                pass

    if unix:
        old = os.umask(0o022)
        watcher = threading.Thread(target=sample, daemon=True)
        watcher.start()
    try:
        if unix:
            assert ready.wait(5)
        with server:
            assert server.transport == ("unix" if unix else "tcp")
            if unix:
                assert observed.wait(5)
                stop.set()
                watcher.join()
                assert modes == {0o600}
                assert os.umask(0o022) == 0o022
                assert stat.S_IMODE(os.lstat(server.sock_dir).st_mode) == 0o700
                for path in (server.admin_sock_path, server.shield_sock_path):
                    info = os.lstat(path)
                    assert stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600
            admin = DaemonClient(server.admin_url)
            assert admin.health()["role"] == "admin"
            for url in {server.agent_url, server.http_url}:
                shield = DaemonClient(url)
                assert shield.health()["role"] == "shield"
                for path, body in [
                    ("/v1/admin/set_policy", policy), ("/admin/policy", policy),
                    ("/v1/set_policy", policy), ("/set_policy", policy),
                    ("/v1/authorize", {"jsonrpc": "2.0", "method": "set_policy", "params": policy}),
                    ("/health", {"action": "set_policy"}),
                ]:
                    status, error = shield.request("POST", path, body)
                    assert (status, error["error_code"], error["leaked_micro"]) == (403, "E_ADMIN_FORBIDDEN", 0)
                    assert shield.health()["policy_seq"] == 0
            for client in (admin, DaemonClient(server.http_url)):
                if client.port is not None:
                    for header in ("Host", "Forwarded", "X-Forwarded-For", "Origin"):
                        status, body = client.request("GET", "/health", headers={header: "remote.example"})
                        assert (status, body["error_code"]) == (403, "E_LOOPBACK_ONLY")
            status, body = admin.request("POST", "/v1/admin/set_policy", policy)
            assert status == 200 and body["policy_seq"] == 1
            assert shield.health()["policy_seq"] == 1
    finally:
        if unix:
            stop.set()
            watcher.join()
            os.umask(old)


def test_unix_syscall_order_and_failures(work, store, monkeypatch):
    # Exercise the actual TCPServer.server_bind path even on Windows.
    server = SplitPlaneDaemon(store, work / "run")
    events = []
    sock = Mock()
    sock.bind.side_effect = lambda path: events.append(("bind", path))
    fs = Mock(name="filesystem")
    fs.name = "posix"
    fs.geteuid.return_value = 1000
    fs.path.lexists.return_value = fs.path.islink.return_value = fs.path.isjunction.return_value = False
    fs.umask.side_effect = lambda mask: events.append(("mask", mask)) or 0o022
    monkeypatch.setattr(wal, "os", fs)
    monkeypatch.setattr(socket, "socket", Mock(return_value=sock))
    path = server.admin_sock_path
    for mode, link in ((0o755, False), (0o700, True)):
        fs.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=1000)
        fs.path.islink.return_value = link
        with patch.object(type(server.sock_dir), "mkdir"), pytest.raises(PermissionError):
            server._prepare_directory()
    fs.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o600)
    assert server._listen_unix(path, wal._AdminHandler) == str(path)
    assert events == [("mask", 0o177), ("bind", str(path)), ("mask", 0o022)]
    events.clear()
    fs.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFSOCK | 0o644)
    with pytest.raises(PermissionError):
        server._listen_unix(path, wal._AdminHandler)
    assert events == [("mask", 0o177), ("bind", str(path)), ("mask", 0o022)]
    events.clear()
    sock.bind.side_effect = OSError("bind failure")
    with pytest.raises(OSError, match="bind failure"):
        server._listen_unix(path, wal._AdminHandler)
    assert events == [("mask", 0o177), ("mask", 0o022)]
    sock.close.assert_called()


def test_durability_genesis_and_ct_schnorr(work, owner, store):
    assert valun_core.__version__ == "1.2.1"
    key = owner.pubkey.hex()
    p = store.get_policy()
    for name in ("policy_seq", "per_tx_cap_micro", "daily_cap_micro", "max_calls_per_window"):
        assert p[name] == 0
    assert p["allowed_identities"] == p["allowed_domains"] == p["allowed_rails"] == []
    assert p["seq_max"] == 2048
    denied = rejected("E_ZERO_CAP", store.authorize_and_reserve, **CALL)
    assert denied.details["denial_receipt"]["leaked_micro"] == store.get_status()["daily_spent_micro"] == 0
    for full, mode, level in ((False, "NORMAL", 1), (True, "FULL", 2)):
        ledger = ShieldWalStore(store.db_path, owner_pubkey_hex=key, sync_full=True) if full else store
        with closing(ledger._connect()) as db:
            for name, value in (("synchronous", level), ("journal_mode", "wal"),
                                ("foreign_keys", 1), ("busy_timeout", 10000)):
                assert db.execute(f"PRAGMA {name}").fetchone()[0] == value
        with cli_daemon(work, key, full=full) as (_, info):
            status = DaemonClient(info["agent_url"]).get("/v1/status")
            assert status["synchronous_mode"] == mode
            if not full:
                signer = status["daemon_pubkey_hex"]
            assert status["daemon_pubkey_hex"] == signer
    flags = ["--db", info["db"], "--owner-pubkey-hex", key]
    offline = json.loads(subprocess.check_output([*CLI, "status", *flags], cwd=ROOT))
    assert offline["daemon_pubkey_hex"] == signer and offline["synchronous_mode"] == "FULL"
    rejected("E_POLICY_SIGNATURE", ShieldWalStore, info["db"], owner_pubkey_hex=key,
             daemon_kp=KeyPair.generate(), read_only=True)
    proof = json.loads(subprocess.check_output(
        [*CLI, "receipt", *flags, "--daemon-key-file", work / "data" / "daemon.key"], cwd=ROOT))
    assert verify_session_proof_offline(proof["verify_url"], expected_daemon_pubkey_hex=signer)["ok"]

    message = b"test"
    sig, pub = owner.sign(message), owner.pubkey
    with patch.object(hmac, "compare_digest", wraps=hmac.compare_digest) as compare:
        assert schnorr_verify_ct(sig, message, pub)
        assert any(isinstance(a, bytes) and a == b and len(a) == 33 and a[0] in (2, 3)
                   for (a, b), _ in compare.call_args_list)
    for i, mask in ((0, 1), (64, 1), (33, 0x80)):
        changed = sig[:i] + bytes([sig[i] ^ mask]) + sig[i+1:]
        assert not schnorr_verify_ct(changed, message, pub)
    assert not schnorr_verify_ct(sig, b"tesu", pub)
    assert not schnorr_verify_ct(sig, message, bytes([pub[0] ^ 1]) + pub[1:])
    with patch("valun_core.schnorr.schnorr_verify", return_value=False):
        assert not schnorr_verify_ct(sig, message, pub)


@pytest.mark.parametrize("size", [32, 64])
def test_zero_recycle_and_seen_mask_reverse_order(store, owner, work, size):
    store.apply_policy(sign_policy(owner, POLICY))
    reserve = store.authorize_and_reserve
    rejected("E_SCHEMA_DRIFT", reserve, **CALL, observed_schema_sha256="f" * 64)
    with patch("daemon.shield_wal.sign_record", side_effect=RuntimeError), pytest.raises(RuntimeError):
        reserve(**CALL)
    vouchers = {}
    for seq in range(1, size + 1):
        auth = reserve(**{**CALL, "args": {"n": seq}})
        assert auth["seq"] == seq
        vouchers[seq] = auth["voucher"]
        if seq == 1:
            failed = store.mark_reservation_failed("s", seq, reason="wire failure")
            assert failed["status"] == "FAILED"
            retry = rejected("E_RETRY_LOOP_DETECTED", reserve, **{**CALL, "args": {"n": 1}})
            assert retry.details["prior_receipt"] == failed["receipt"]
            assert retry.details["incremental_spend_micro"] == 0
    summary = store.get_session_summary("s")
    assert summary["calls_failed"] == 1 and summary["daily_spent_micro"] == size * 100
    provider_db = work / "provider.db"

    def open_provider():
        return ShieldWalStore(provider_db, owner_pubkey_hex=owner.pubkey.hex())

    def check_mask(ledger, mask):
        with closing(ledger._connect()) as db:
            assert [tuple(row) for row in db.execute("SELECT hwm_seq,seen_mask_hex FROM seen_windows")] == [
                (size, f"{mask:016x}")]

    provider = open_provider()
    verify = provider.verify_inbound_voucher
    rejected("E_POLICY_SIGNATURE", verify, {**vouchers[1], "amount_micro": 2})
    for seq in range(size, 0, -1):
        result = verify(vouchers[seq], expected_payer_pubkey_hex=store.daemon_pubkey_hex)
        assert result["seen_mask_hex"] == f"{(1 << (size-seq+1)) - 1:016x}"
    check_mask(open_provider(), (1 << size) - 1)
    rejected("E_SEQ_REPLAY", open_provider().verify_inbound_voucher, vouchers[1])

    if size == 64:
        # A separate provider sees the two extremes first, then fills the holes.
        provider_db = work / "sparse.db"
        provider = open_provider()
        provider.verify_inbound_voucher(vouchers[64])
        assert provider.verify_inbound_voucher(vouchers[1])["seen_mask_hex"] == "8000000000000001"
        provider = open_provider()
        check_mask(provider, 0x8000000000000001)
        rejected("E_SEQ_REPLAY", provider.verify_inbound_voucher, vouchers[1])
        for seq in range(63, 1, -1):
            provider.verify_inbound_voucher(vouchers[seq])
        check_mask(open_provider(), 0xffffffffffffffff)
    verify = provider.verify_inbound_voucher
    template = dict(vouchers[1])
    template.pop("signature_hex")
    for seq in (0, 2049):
        rejected("E_SEQ_OUT_OF_RANGE", verify, sign_record(store._kp, {**template, "seq": seq}))
    verify(sign_record(store._kp, {**template, "seq": 65}))
    rejected("E_SEQ_TOO_OLD", verify, vouchers[1])


def test_seen_mask_matches_reference_set():
    rng = random.Random(2048)
    high = bits = 0
    accepted = set()
    for _ in range(2000):
        seq = high + rng.choice([-65, -64, -63, -1, 0, 1, 64, rng.randint(-63, 4)])
        if not 1 <= seq <= 2048:
            rejected("E_SEQ_OUT_OF_RANGE", wal.advance_seen_mask, high, bits, seq)
        elif high - seq >= 64:
            rejected("E_SEQ_TOO_OLD", wal.advance_seen_mask, high, bits, seq)
        elif seq in accepted:
            rejected("E_SEQ_REPLAY", wal.advance_seen_mask, high, bits, seq)
        else:
            accepted.add(seq)
            high, bits = wal.advance_seen_mask(high, bits, seq)
            assert high == max(accepted)
            assert bits == sum(1 << (high - n) for n in accepted if high - n < 64)


def test_strict_wire_and_action_ref():
    for raw in (b'{"a":1,"\\u0061":2}', b'NaN', b'Infinity', b'1e3', b'"\\ud800"',
                b'[' * 65 + b']' * 65, b'1' * 65537):
        with pytest.raises(ValunMetaError):
            strict_json_loads(raw)
    for invalid in (False, True, "1", -1, 0, 1 << 63):
        with pytest.raises(ValunMetaError):
            require_int(invalid, name="amount_micro")
    with pytest.raises(ValunMetaError):
        strict_jcs_bytes({"n": True}, allow_bool=False)
    expected = hashlib.sha256(b'valun-meta/action-ref/1\x00t\x00{"a":1,"b":2}\x0060:2')
    assert compute_action_ref("t", {"b": 2, "a": 1}, now_sec=125) == expected.hexdigest()
    descriptor = {"fields": [{"\ue000": 1, "😀": 2}]}
    canonical = '{"fields":[{"😀":2,"\ue000":1}]}'.encode()
    assert compute_schema_sha256(descriptor) == hashlib.sha256(b"valun-meta/schema/1\0" + canonical).hexdigest()
