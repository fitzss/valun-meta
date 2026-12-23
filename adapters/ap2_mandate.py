"""Verify an AP2 open mandate locally and prepare an unsigned owner policy."""
import re
import time
from collections.abc import Sequence
from typing import Any

from daemon import decode_point
from daemon.errors import ValunMetaError
from daemon.jcs_strict import MAX_INT, require_int
from valun_core.ap2_bridge import (
    AP2_VCT_OPEN, AP2DisclosureError, AP2Error, AP2ExpiredError, AP2MandateError,
    AP2SignatureError, ECPrivateKey, ECPublicKey, P256, issue_ap2_sd_jwt, verify_ap2_sd_jwt,
)
from .identity_router import RAILS, assert_not_raw_address, fqdn, normalize_identity


def issue_test_ap2_open_mandate(issuer_sk: ECPrivateKey | int | None = None, **claims) -> tuple[str, ECPublicKey]:
    if issuer_sk is None:
        issuer_sk = ECPrivateKey.generate(P256)
    defaults = dict(mandate_id="local-test", max_amount=50_000, currency="USD_MICRO",
                    merchant_allowlist=["merchant.example", "@merchant"],
                    expires_at=time.time_ns() // 1_000_000_000 + 3600)
    return issue_ap2_sd_jwt(issuer_sk, vct=AP2_VCT_OPEN, breach_enforceable=False,
                            **{**defaults, **claims})


def _invalid():
    return ValunMetaError("E_AP2_INVALID_CONSTRAINTS", "Invalid AP2 mandate or policy constraints")


def _verified(token, issuer, now):
    try:
        mandate = verify_ap2_sd_jwt(token, issuer, expected_vct=AP2_VCT_OPEN,
                                    require_all_disclosed=True, now=now)
    except AP2ExpiredError as exc:
        raise ValunMetaError("E_AP2_EXPIRED", "Mandate outside validity window") from exc
    except AP2SignatureError as exc:
        raise ValunMetaError("E_AP2_INVALID_SIGNATURE", "Mandate signature rejected") from exc
    except AP2DisclosureError as exc:
        raise ValunMetaError("E_AP2_DISCLOSURE_INVALID", "Invalid or missing disclosures") from exc
    except AP2MandateError as exc:
        if "vct" in str(exc).lower():
            raise ValunMetaError("E_AP2_UNSUPPORTED_VCT", "Open payment mandate required") from exc
        raise _invalid() from exc
    except (AP2Error, ValueError, TypeError, OverflowError) as exc:
        raise _invalid() from exc
    if mandate.vct != AP2_VCT_OPEN:
        raise ValunMetaError("E_AP2_UNSUPPORTED_VCT", "Open payment mandate required")
    if not mandate.check_active(now) or now >= mandate.expires_at:
        raise ValunMetaError("E_AP2_EXPIRED", "Mandate outside validity window")
    return mandate


def compile_ap2_open_mandate(
    sd_jwt: str, issuer_pub: Any, *, owner_pubkey_hex: str, next_policy_seq: int,
    allowed_rails: Sequence[str] = ("x402", "mpp", "xmoney"),
    allowed_identities: Sequence[str] | None = None, now_sec: int | None = None,
    allow_wildcard_merchants: bool = False, max_calls_per_window: int = 60,
    velocity_window_sec: int = 60, idempotency_bucket_sec: int = 60, seq_max: int = 2048,
) -> dict:
    now = time.time_ns() // 1_000_000_000 if now_sec is None else now_sec
    if type(now) is not int or not 0 <= now <= MAX_INT:
        raise _invalid()
    mandate = _verified(sd_jwt, issuer_pub, now)
    try:
        if not re.fullmatch("[0-9a-f]{66}", owner_pubkey_hex):
            raise _invalid()
        decode_point(bytes.fromhex(owner_pubkey_hex))
        require_int(next_policy_seq, name="policy_seq")
        require_int(seq_max, name="seq_max", max_val=1_000_000)
        require_int(max_calls_per_window, name="max_calls_per_window", allow_zero=True)
        require_int(velocity_window_sec, name="velocity_window_sec", max_val=MAX_INT // 1000)
        require_int(idempotency_bucket_sec, name="idempotency_bucket_sec")
        factor = {"USD_MICRO": 1, "USD-MICRO": 1, "USD_CENTS": 10_000,
                  "USD-CENT": 10_000, "USD-CENTS": 10_000}.get(mandate.currency)
        if factor is None or not mandate.merchant_allowlist or type(allow_wildcard_merchants) is not bool:
            raise _invalid()
        daily = require_int(mandate.max_amount, name="max_amount", allow_zero=True,
                            max_val=MAX_INT // factor) * factor
        per_tx = daily
        if mandate.per_tx_max_amount is not None:
            per_tx = require_int(mandate.per_tx_max_amount, name="per_tx_max_amount",
                                 max_val=mandate.max_amount) * factor
        if not isinstance(allowed_rails, Sequence) or isinstance(allowed_rails, str):
            raise _invalid()
        rails = set(allowed_rails)
        if not rails or not rails <= RAILS:
            raise _invalid()
        identities, domains = set(), set()
        for merchant in mandate.merchant_allowlist:
            assert_not_raw_address(merchant)
            if merchant == "*":
                if not allow_wildcard_merchants:
                    raise _invalid()
                # Never synthesize a wildcard grant on the admin plane.
            elif merchant.startswith(("@", "mcp://", "did:valun:")):
                identities.add(normalize_identity(merchant))
            else:
                domains.add(fqdn(merchant))
        if allowed_identities is not None:
            if not isinstance(allowed_identities, Sequence) or isinstance(allowed_identities, str):
                raise _invalid()
            scope = {normalize_identity(entry) for entry in allowed_identities}
            identities = identities & scope if identities and "*" not in mandate.merchant_allowlist else scope
    except (ValueError, TypeError) as exc:
        if isinstance(exc, ValunMetaError) and exc.code == "E_RAW_ADDRESS_FORBIDDEN":
            raise
        raise _invalid() from exc

    binding = mandate.canonical_binding_digest().hex()
    policy = {
        "schema": "valun-meta-policy/1", "owner_pubkey_hex": owner_pubkey_hex,
        "policy_seq": next_policy_seq, "per_tx_cap_micro": per_tx, "daily_cap_micro": daily,
        "seq_max": min(seq_max, mandate.max_seq) if mandate.max_seq is not None else seq_max,
        "allowed_identities": sorted(identities), "allowed_domains": sorted(domains),
        "allowed_rails": sorted(rails), "kill_switch": False,
        "max_calls_per_window": max_calls_per_window, "velocity_window_sec": velocity_window_sec,
        "idempotency_bucket_sec": idempotency_bucket_sec,
        "issued_at": now if mandate.issued_at is None else mandate.issued_at,
        "expires_at": mandate.expires_at, "mandate_ref": binding,
    }
    return {"signed": False, "requires_owner_signature": True, "target_plane": "admin.sock",
            "mandate_id": mandate.mandate_id, "mandate_vct": mandate.vct,
            "mandate_binding_sha256": binding, "policy_draft": policy}
