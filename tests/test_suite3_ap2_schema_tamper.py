"""Issuer, owner, schema and delivery boundaries, including restart behavior."""
import base64
import hashlib
import json
import time
from contextlib import closing

from adapters.ap2_mandate import compile_ap2_open_mandate, issue_test_ap2_open_mandate
from adapters.http402_dual import DualHttp402Client
from adapters.mcp_stateless import StatelessMcpBridge
from daemon import KeyPair
from daemon.breakers import validate_response_against_schema, verify_delivery_dispute_proof, verify_record
from daemon.shield_wal import ShieldWalStore, sign_policy
from valun_core.ap2_bridge import AP2_VCT_CLOSED, ECPrivateKey, P256, issue_ap2_sd_jwt
from ._providers import FAULTS, b64
from .conftest import CALL, DOMAIN, MCP, MCP_PIN, PIN, POLICY, SHAPE, X402, rejected


def decode(segment):
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def flip(raw):
    return raw[:-1] + bytes([raw[-1] ^ 1])


def test_ap2_open_mandate_compile_sign_apply(owner, planes, providers, store):
    fields = ("max_amount", "currency", "merchant_allowlist", "per_tx_max_amount")
    token, issuer = issue_test_ap2_open_mandate(
        ECPrivateKey.generate(P256), max_amount=5000, per_tx_max_amount=2500,
        merchant_allowlist=[X402, DOMAIN], selectively_disclose=fields)
    jwt, *disclosures, end = token.split("~")
    header, body, signature = jwt.split(".")
    assert json.loads(decode(header))["alg"] == "ES256" and len(decode(signature)) == 64
    claims = json.loads(decode(body))
    assert claims["vct"] == "mandate.payment.open.1" and not end
    assert set(fields).isdisjoint(claims) and len(claims["_sd"]) == 4
    assert {json.loads(decode(part))[1] for part in disclosures} == set(fields)
    draft = compile_ap2_open_mandate(token, issuer, owner_pubkey_hex=owner.pubkey.hex(), next_policy_seq=1)
    assert draft["signed"] is False and draft["requires_owner_signature"] is True
    assert draft["target_plane"] == "admin.sock"
    policy = draft["policy_draft"]
    assert policy["mandate_ref"] == draft["mandate_binding_sha256"]
    assert (policy["daily_cap_micro"], policy["per_tx_cap_micro"]) == (5000, 2500)
    assert policy["allowed_domains"] == [DOMAIN] and policy["allowed_identities"] == [X402]
    err = rejected("E_POLICY_SIGNATURE", planes.admin.set_policy, policy)
    assert err.http_status == 403 and planes.shield.health()["policy_seq"] == 0
    assert planes.admin.set_policy(sign_policy(owner, policy))["policy_seq"] == 1
    client = DualHttp402Client(providers.router, planes.shield)

    def search(n, path=""):
        return client.call_by_identity(X402, session_id="ap2", tool_name="price", args={"n": n}, path=path)

    assert search(1)["status"] == "COMMITTED"
    rejected("E_PER_TX_CAP", search, 2, "/upto")
    assert search(3)["amount_micro"] == 2500
    rejected("E_DAILY_CAP", search, 4)
    summary = store.get_session_summary("ap2")
    assert summary["daily_spent_micro"] == 5000 and summary["next_seq"] == 3
    assert summary["leaked_micro"] == 0 and len([hit for hit in providers.x402.hits if hit[2]]) == 2


def test_ap2_adversarial_rejections(owner):
    now = int(time.time())

    def compile_token(pair, **kwargs):
        return compile_ap2_open_mandate(*pair, owner_pubkey_hex=owner.pubkey.hex(),
                                       next_policy_seq=1, now_sec=now, **kwargs)

    issue = issue_test_ap2_open_mandate
    invalid = "E_AP2_INVALID_CONSTRAINTS"
    for params, code in [
        (dict(expires_at=now-1), "E_AP2_EXPIRED"), (dict(expires_at=now), "E_AP2_EXPIRED"),
        (dict(not_before=now+60), "E_AP2_EXPIRED"),
        (dict(withhold_claims=["currency"]), "E_AP2_DISCLOSURE_INVALID"),
        (dict(currency="EUR"), invalid), (dict(currency="USD"), invalid),
        (dict(merchant_allowlist=[]), invalid), (dict(merchant_allowlist=["*"]), invalid),
        (dict(merchant_allowlist=["0x" + "A" * 40]), "E_RAW_ADDRESS_FORBIDDEN"),
        # Sign an inconsistent claim as an external issuer. The normal issuer
        # refuses this combination before it can reach the compiler.
        (dict(max_amount=100, extra_claims={"per_tx_max_amount": 101}), invalid),
    ]:
        rejected(code, compile_token, issue(**params))

    closed = issue_ap2_sd_jwt(ECPrivateKey.generate(P256), vct=AP2_VCT_CLOSED,
                              mandate_id="closed", merchant_allowlist=[DOMAIN], currency="USD_MICRO",
                              max_amount=1, expires_at=now + 3600)
    rejected("E_AP2_UNSUPPORTED_VCT", compile_token, closed)
    token, issuer = issue()
    rejected("E_AP2_INVALID_SIGNATURE", compile_token, (token, issue()[1]))
    jwt, disclosure, *rest = token.split("~")
    payload = json.loads(decode(disclosure))
    payload[0] += "x"
    changed = "~".join([jwt, b64(payload, True), *rest])
    rejected("E_AP2_DISCLOSURE_INVALID", compile_token, (changed, issuer))
    head, sig = jwt.rsplit(".", 1)
    tampered = head + "." + b64(flip(decode(sig)), True)
    rejected("E_AP2_INVALID_SIGNATURE", compile_token, (token.replace(jwt, tampered), issuer))
    wildcard = compile_token(issue(merchant_allowlist=["*"]), allow_wildcard_merchants=True)
    assert wildcard["policy_draft"]["allowed_identities"] == wildcard["policy_draft"]["allowed_domains"] == []
    for currency in ("USD_CENTS", "USD-CENT", "USD-CENTS"):
        draft = compile_token(issue(currency=currency, max_amount=8, per_tx_max_amount=2, max_seq=4))
        policy = draft["policy_draft"]
        assert (policy["daily_cap_micro"], policy["per_tx_cap_micro"], policy["seq_max"]) == (80000, 20000, 4)
    for value in ("", " bad", "a" * 257, False):
        rejected("E_POLICY_INVALID", sign_policy, owner, dict(policy_seq=1, mandate_ref=value))


def test_forged_policy_and_rollback_rejected(owner, store, planes):
    apply = planes.admin.set_policy
    signed = planes.policy
    wrong = sign_policy(KeyPair.generate(), POLICY)
    rejected("E_POLICY_SIGNATURE", apply, wrong)
    rejected("E_POLICY_SIGNATURE", apply, {**signed, "owner_signature_hex": wrong["owner_signature_hex"]})
    rejected("E_POLICY_SIGNATURE", apply, {**signed, "daily_cap_micro": 50_001})
    rejected("E_POLICY_INVALID", apply, {**signed, "extra": True})
    rejected("E_POLICY_EXPIRED", apply, sign_policy(owner, {**POLICY, "expires_at": 1}))
    assert rejected("E_ADMIN_FORBIDDEN", planes.shield.set_policy, signed).http_status == 403
    assert store.get_policy()["policy_seq"] == 0
    assert apply(signed)["policy_seq"] == 1
    rejected("E_POLICY_REPLAY", apply, signed)
    reserved = planes.shield.authorize(**CALL)
    retry = rejected("E_RETRY_LOOP_DETECTED", planes.shield.authorize, **CALL)
    assert retry.details["prior_receipt"] == reserved["receipt"]
    final = planes.shield.post("/v1/commit", {"session_id": "s", "seq": 1})
    retry = rejected("E_RETRY_LOOP_DETECTED", planes.shield.authorize, **CALL)
    assert retry.details["prior_receipt"] == final["receipt"]
    dispute = rejected("E_DELIVERY_SCHEMA_MISMATCH", planes.shield.post, "/v1/delivery/verify",
                       dict(session_id="s", seq=1, schema_descriptor=SHAPE, raw_body='{"n":true}'))
    assert verify_delivery_dispute_proof(dispute.details["dispute_proof"],
                                         expected_daemon_pubkey_hex=store.daemon_pubkey_hex)
    freeze = sign_policy(owner, {**POLICY, "policy_seq": 2, "kill_switch": True})
    assert planes.admin.post("/v1/admin/kill_switch", freeze)["policy_seq"] == 2
    for stale in (signed, freeze):
        rejected("E_POLICY_REPLAY", apply, stale)
    for sid in ("s", "other"):
        err = rejected("E_KILL_SWITCH", planes.shield.authorize, **{**CALL, "session_id": sid})
        assert err.http_status == 403 and err.details["denial_receipt"]["leaked_micro"] == 0
        assert verify_record(err.details["denial_receipt"], "valun-meta-denial/1", store.daemon_pubkey_hex)
    assert store.get_status()["daily_spent_micro"] == 100
    assert store.get_policy() == freeze


def test_schema_drift_and_delivery_dispute_proof(planes, store, providers):
    planes.admin.set_policy(planes.policy)
    mcp = StatelessMcpBridge(providers.router, planes.shield)

    def call(fault, preflight=False):
        return mcp.call_tool(MCP, session_id="disputes", tool_name="price", amount_micro=1500,
                             args={"fault": fault}, preflight=preflight)

    providers.mcp.drift = True
    rejected("E_SCHEMA_DRIFT", call, "drift", True)
    assert providers.mcp.hits == [("/", "tools/list", None)]
    assert store.get_status()["daily_spent_micro"] == 0
    providers.mcp.drift = False
    proofs = []
    for seq, fault in enumerate([*FAULTS, "pin", "header_missing"], start=1):
        err = rejected("E_DELIVERY_SCHEMA_MISMATCH", call, fault)
        assert err.http_status == 422
        proof = err.details["dispute_proof"]
        assert proof["seq"] == seq and proof["schema"] == "valun-delivery-dispute/1"
        assert proof["expected_schema_sha256"] == MCP_PIN and proof["amount_micro"] == 1500
        if fault in FAULTS:
            assert proof["observed_body_sha256"] == hashlib.sha256(FAULTS[fault]).hexdigest()
        if fault == "duplicate":
            assert err.details["violation"]["cause"] == "E_DUPLICATE_JSON_KEY"
        if fault == "pin":
            assert proof["observed_schema_sha256"] == "0" * 64
        if fault in ("type", "missing"):
            assert proof["violation_code"] == "E_DELIVERY_SCHEMA_MISMATCH"
        assert verify_delivery_dispute_proof(proof, expected_daemon_pubkey_hex=store.daemon_pubkey_hex) is True
        tampered = {**proof, "observed_body_sha256": flip(bytes.fromhex(proof["observed_body_sha256"])).hex()}
        assert verify_delivery_dispute_proof(tampered, expected_daemon_pubkey_hex=store.daemon_pubkey_hex) is False
        proofs.append(proof)
    with closing(store._connect()) as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        saved = db.execute("SELECT proof_json FROM delivery_disputes ORDER BY seq")
        assert [json.loads(row[0]) for row in saved] == proofs
    summary = store.get_session_summary("disputes")
    assert summary["calls_failed"] == summary["delivery_disputes_count"] == len(proofs)
    assert summary["daily_spent_micro"] == len(proofs) * 1500
    assert summary["calls_cleared"] == summary["pending"] == summary["leaked_micro"] == 0
    assert planes.shield.get("/v1/status")["delivery_disputes_count"] == len(proofs)
    direct = StatelessMcpBridge(providers.router, store)
    assert direct.call_tool(MCP, session_id="good", tool_name="price", amount_micro=1500,
                            args={}, preflight=True)["result"] == {"n": 1}


def test_delivery_latch():
    def check(body, descriptor=None, header=None):
        return validate_response_against_schema(
            body, expected_schema_sha256=PIN, schema_descriptor=descriptor,
            observed_header_schema_sha256=header)

    good = b'{"n":1}'
    assert check(good)[1] == "E_SCHEMA_DRIFT"
    assert check(good, header=PIN) == check(good, SHAPE) == (True, None, None)
    assert check(good, SHAPE, "0" * 64)[1] == check(good, {"type": "object"}, PIN)[1] == "E_SCHEMA_DRIFT"
    assert check(b"", SHAPE)[1] == "E_EMPTY_RESPONSE"
    for body in (b'{"n":1,"n":2}', b'{"n":NaN}', b'{'):
        assert check(body, SHAPE)[1] == "E_MALFORMED_JSON"
    for body in (b'{"n":true}', b'{"n":1,"extra":2}', b'{}', b'[]'):
        assert check(body, SHAPE)[1] == "E_DELIVERY_SCHEMA_MISMATCH"


def test_velocity_breaker_persists_across_restart(owner, store):
    policy = {**POLICY, "max_calls_per_window": 2, "velocity_window_sec": 60,
              "daily_cap_micro": 300, "per_tx_cap_micro": 100, "idempotency_bucket_sec": 60}
    store.apply_policy(sign_policy(owner, policy), now_sec=0)
    for n in range(2):
        assert store.authorize_and_reserve(**{**CALL, "args": {"n": n}}, now_sec=n)["seq"] == n+1
    store.mark_reservation_failed("s", 1, reason="timeout")
    reopened = ShieldWalStore(store.db_path, owner_pubkey_hex=owner.pubkey.hex(), daemon_kp=store._kp)
    reserve = reopened.authorize_and_reserve
    err = rejected("E_VELOCITY_LIMIT", reserve, **CALL, now_sec=59)
    assert err.http_status == 429 and err.details["denial_receipt"]["incremental_spend_micro"] == 0
    assert reserve(**CALL, now_sec=60)["seq"] == 3
    rejected("E_DAILY_CAP", reserve, **{**CALL, "session_id": "other"}, now_sec=86399)
    assert reserve(**CALL, now_sec=86400)["seq"] == 4
    summary = reopened.get_session_summary("s", now_sec=86400)
    assert (summary["reserved_micro"], summary["daily_spent_micro"]) == (400, 300)
    expiring = sign_policy(owner, {**policy, "policy_seq": 2, "expires_at": 86402})
    reopened.apply_policy(expiring, now_sec=86401)
    rejected("E_POLICY_EXPIRED", reserve, **CALL, now_sec=86402)
