"""Local session evidence and self-contained Dichroic Obsidian receipts."""
import hmac
import html
import re
import time
from urllib.parse import parse_qsl, urlsplit

from . import (
    MAX_PROOF_BUNDLE_BYTES, USD_MICRO, decode_proof_fragment, domain_hash_jcs_sha256,
    encode_proof_fragment, schnorr_sign, schnorr_verify_ct,
)
from .errors import ValunMetaError
from .jcs_strict import strict_jcs_bytes

SCHEMA = "valun-meta-session-receipt/1"
_VERIFY = "https://valun.tech/verify/#proof="
_NUMBERS = (
    "calls_cleared", "retry_loops_killed", "rogue_spends_blocked", "delivery_disputes_count",
    "leaked_micro", "custody_held_micro", "total_gross_micro", "total_netted_micro",
    "total_residual_micro", "policy_seq", "issued_at",
)
_FIELDS = {*_NUMBERS, "unit", "session_id", "gross_by_rail", "net_residual_by_rail", "synchronous_mode"}


def _validate(payload):
    if type(payload) is not dict or payload.keys() != _FIELDS:
        raise ValueError("Invalid telemetry")
    sid = payload["session_id"]
    if sid is not None and (type(sid) is not str or not sid or sid.strip() != sid
                            or len(sid) > 1024 or not sid.isprintable()):
        raise ValueError("Invalid session")
    if (payload["unit"] != "USD_MICRO" or payload["synchronous_mode"] not in ("FULL", "NORMAL")
            or any(type(payload[k]) is not int or payload[k] < 0 for k in _NUMBERS)
            or payload["leaked_micro"] or payload["custody_held_micro"]):
        raise ValueError("Invalid session invariants")
    gross, due = payload["gross_by_rail"], payload["net_residual_by_rail"]
    for book in (gross, due):
        if type(book) is not dict or any(type(k) is not str or not k or not k.isprintable()
                                         or type(v) is not int or v < 0 for k, v in book.items()):
            raise ValueError("Invalid ledger")
    if (any(k not in gross or v > gross[k] for k, v in due.items())
            or sum(gross.values()) != payload["total_gross_micro"]
            or sum(due.values()) != payload["total_residual_micro"]
            or sum(gross.values()) != sum(due.values()) + payload["total_netted_micro"]):
        raise ValueError("Unbalanced ledger")


def build_session_proof_bundle(store, session_id: str | None = None, *, now_sec: int | None = None) -> dict:
    now = time.time_ns() // 1_000_000_000 if now_sec is None else now_sec
    summary = (store.get_status(now_sec=now) if session_id is None
               else store.get_session_summary(session_id, now_sec=now))
    payload = {k: summary[k] for k in _FIELDS - {"unit", "session_id", "issued_at"}}
    payload.update(unit="USD_MICRO", session_id=session_id, issued_at=now)
    try:
        _validate(payload)
        digest = domain_hash_jcs_sha256(SCHEMA, payload)
        kp = store._kp
        if kp is None:
            raise ValueError("Missing receipt signer")
        bundle = {"schema": SCHEMA, "payload": payload, "evidence_hash": digest.hex(),
                  "daemon_pubkey_hex": kp.pubkey.hex(),
                  "signature_hex": schnorr_sign(digest, kp.secret_bytes, kp.pubkey).hex()}
        fragment = encode_proof_fragment(bundle, compress=True)
    except ValueError as exc:
        raise ValunMetaError("E_BUNDLE_FORMAT", "Cannot sign invalid session evidence") from exc
    return {"ok": True, "bundle": bundle, "proof_fragment": fragment, "verify_url": _VERIFY + fragment}


def verify_session_proof_offline(fragment_or_url: str, *, expected_daemon_pubkey_hex: str | None = None) -> dict:
    try:
        if type(fragment_or_url) is not str or not fragment_or_url.isascii():
            raise ValueError
        parts = urlsplit(fragment_or_url)
        if any(k.lower() == "proof" for k, _ in parse_qsl(parts.query, keep_blank_values=True)):
            raise ValunMetaError("E_QUERY_LEAK_FORBIDDEN", "Use a local proof fragment")
        fragment = fragment_or_url.partition("#")[2] if "#" in fragment_or_url else fragment_or_url
        fragment = fragment.removeprefix("proof=")
        if not fragment.startswith(("v1z.", "v1j.")):
            raise ValueError
        bundle = decode_proof_fragment(fragment)
        if (type(bundle) is not dict or len(strict_jcs_bytes(bundle)) > MAX_PROOF_BUNDLE_BYTES
                or not hmac.compare_digest(fragment, encode_proof_fragment(
                    bundle, compress=fragment.startswith("v1z.")))):
            raise ValueError
        if (set(bundle) != {"schema", "payload", "evidence_hash", "daemon_pubkey_hex", "signature_hex"}
                or bundle["schema"] != SCHEMA):
            raise ValueError
        payload, key = bundle["payload"], bundle["daemon_pubkey_hex"]
        _validate(payload)
        digest = domain_hash_jcs_sha256(SCHEMA, payload)
        if (not re.fullmatch("[0-9a-f]{66}", key)
                or not re.fullmatch("[0-9a-f]{130}", bundle["signature_hex"])
                or (expected_daemon_pubkey_hex is not None and
                    not hmac.compare_digest(key, expected_daemon_pubkey_hex))
                or not hmac.compare_digest(digest.hex(), bundle["evidence_hash"])
                or not schnorr_verify_ct(bytes.fromhex(bundle["signature_hex"]), digest, bytes.fromhex(key))):
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError, OverflowError) as exc:
        if isinstance(exc, ValunMetaError) and exc.code == "E_QUERY_LEAK_FORBIDDEN":
            raise
        raise ValunMetaError("E_BUNDLE_FORMAT", "Invalid session proof") from exc
    return {"ok": True, "zero_rpc": True, "bundle": bundle, "payload": payload,
            "proof_fragment": fragment, "verify_url": _VERIFY + fragment}


def _usd(micro):
    whole, fraction = divmod(micro, USD_MICRO)
    return f"${whole:,}." + f"{fraction:06d}".rstrip("0").ljust(2, "0")


def _esc(value):
    return html.escape(str(value), quote=True)


def _verified(receipt):
    if isinstance(receipt, str):
        return verify_session_proof_offline(receipt)
    verified = verify_session_proof_offline(receipt["proof_fragment"])
    if (strict_jcs_bytes(verified["bundle"]) != strict_jcs_bytes(receipt["bundle"])
            or receipt.get("verify_url", verified["verify_url"]) != verified["verify_url"]):
        raise ValunMetaError("E_BUNDLE_FORMAT", "Receipt and fragment differ")
    return verified


def render_morning_receipt_svg(receipt) -> str:
    proof = _verified(receipt)
    p = proof["payload"]
    rails = ["x402", "mpp", "xmoney", "ergo", "btc"]
    rails += sorted(p["gross_by_rail"].keys() - set(rails))
    footer = 628 + 36 * len(rails)
    height = footer + 148
    colors = ("#2EE6D6", "#7B61FF", "#FF4D9D", "#FF914D")
    session = p["session_id"] or "All sessions"
    if len(session) > 44:
        session = session[:41] + "…"
    items = [f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 {height}"
 width="800" height="{height}" role="img" aria-labelledby="receipt-title">
<title id="receipt-title">Valun Morning Receipt · {_esc(p["session_id"] or "All sessions")}</title>
<defs>
 <linearGradient id="film" x2="100%" y2="100%">
  <stop stop-color="#2EE6D6"/><stop offset=".34" stop-color="#7B61FF"/>
  <stop offset=".68" stop-color="#FF4D9D"/><stop offset="1" stop-color="#FF914D"/>
 </linearGradient>
 <radialGradient id="light"><stop stop-color="#7B61FF" stop-opacity=".28"/>
  <stop offset="1" stop-color="#040509" stop-opacity="0"/></radialGradient>
 <style>
 text{{font-family:Helvetica Neue,Helvetica,Arial,sans-serif;font-variant-numeric:tabular-nums;fill:#F4F7FC;font-size:19px}}
 .label{{font-size:14px;letter-spacing:2px;fill:#CED7EB}}
 .num{{font-size:36px;letter-spacing:-1px;font-weight:600}}
 .slab{{fill:#0A0C12;fill-opacity:.74;stroke:url(#film);stroke-width:1;backdrop-filter:blur(18px) saturate(145%)}}
 .mono{{font:15px monospace;fill:#CED7EB}}
 </style>
</defs>
<rect width="800" height="{height}" fill="#040509"/>
<circle cx="649" cy="129" r="286" fill="url(#light)"/>
<text x="48" y="58" class="label">VALUN   /   USD_MICRO</text>
<text x="46" y="119" style="font-size:51px;font-weight:600;letter-spacing:-2px">Morning Receipt</text>
<text x="48" y="161" class="mono">{_esc(session)}</text>
<circle cx="662" cy="106" r="69" fill="none" stroke="url(#film)" stroke-width="1"/>
<circle cx="662" cy="106" r="61" fill="none" stroke="#FFFFFF" stroke-width="2"/>
<text x="662" y="116" text-anchor="middle" style="fill:#FFFFFF;font-size:29px">Δ = 0</text>
<rect class="slab" x="36" y="208" width="728" height="236" rx="20"/>"""]
    for i, (label, field) in enumerate((
            ("Sub-cent calls cleared", "calls_cleared"), ("Retry loops killed", "retry_loops_killed"),
            ("Rogue spends blocked", "rogue_spends_blocked"), ("Delivery disputes", "delivery_disputes_count"))):
        y = 254 + i * 51
        items.append(f'<circle cx="68" cy="{y-6}" r="4" fill="{colors[i]}"/>'
                     f'<text x="88" y="{y}">{_esc(label)}</text>'
                     f'<text x="730" y="{y+3}" text-anchor="end" class="num">{_esc(p[field])}</text>')
    for x, label, field in [(48, "LEAKED", "leaked_micro"), (278, "CUSTODY", "custody_held_micro"),
                            (752, "NET RESIDUAL", "total_residual_micro")]:
        anchor = "end" if x == 752 else "start"
        items.append(f'<text x="{x}" y="490" text-anchor="{anchor}" class="label">{_esc(label)}</text>'
                     f'<text x="{x}" y="533" text-anchor="{anchor}" class="num">{_esc(_usd(p[field]))}</text>')
    items.append(f'<rect class="slab" x="36" y="566" width="728" height="{footer-566}" rx="20"/>'
                 '<text x="64" y="603" class="label">RESIDUAL BY RAIL</text>')
    for i, rail in enumerate(rails):
        y = 640 + i * 36
        items.append(f'<text x="64" y="{y}">{_esc(rail)}</text><text x="734" y="{y}" text-anchor="end">'
                     f'{_esc(_usd(p["net_residual_by_rail"].get(rail, 0)))}</text>')
    items.append(f"""<text class="mono" x="48" y="{footer+39}">{_esc(proof["bundle"]["evidence_hash"])}</text>
<a href="{_esc(proof["verify_url"])}"><text x="48" y="{footer+83}" style="fill:#2EE6D6">Verify offline ↗   #proof=v1z.</text></a>
<text class="label" x="752" y="{footer+83}" text-anchor="end">POLICY {_esc(p["policy_seq"])} · WAL {_esc(p["synchronous_mode"])}</text>
</svg>""")
    return "\n".join(items)


def render_morning_receipt_html(receipt) -> str:
    svg = render_morning_receipt_svg(receipt)
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Valun · Morning Receipt</title>
<style>
body{background:#040509;color:#F4F7FC;margin:0}
main{max-width:800px;margin:auto;background:rgba(10, 12, 18, 0.74);
backdrop-filter: blur(18px) saturate(145%);border:1px solid;
border-image:linear-gradient(135deg,#2EE6D6,#7B61FF,#FF4D9D,#FF914D) 1}
svg{display:block;width:100%;height:auto}a:hover{text-decoration:underline}
</style></head><body><main>""" + svg + "</main></body></html>"
