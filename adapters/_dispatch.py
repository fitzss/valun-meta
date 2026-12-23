"""One wire attempt per reserved sequence, shared by HTTP 402 and MCP."""
import base64
import hashlib
import http.client
import re
from contextlib import closing
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from daemon.breakers import compute_schema_sha256, is_digest, verify_delivery_dispute_proof
from daemon.errors import ValunMetaError
from daemon.jcs_strict import strict_jcs_bytes, strict_json_loads
from daemon.shield_wal import DaemonClient


@dataclass(frozen=True)
class SessionTab:
    tab_id: str
    identity: str
    rail: str
    call_count: int
    cumulative_micro: int
    l1_settlements: int = 0


def encode(value, *, url=False):
    raw = strict_jcs_bytes(value)
    if url:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    return base64.b64encode(raw).decode("ascii")


def schema_for(route, expected, shape):
    if shape is None:
        shape = route.response_schema
    if shape is not None and (type(shape) is not dict or (route.response_schema is not None
            and strict_jcs_bytes(shape) != strict_jcs_bytes(route.response_schema))):
        raise ValunMetaError("E_SCHEMA_DRIFT", "Response schema differs from route")
    pin = expected if expected is not None else route.pinned_schema_sha256
    if pin is None and shape is not None:
        pin = compute_schema_sha256(shape)
    if not is_digest(pin) or route.pinned_schema_sha256 not in (None, pin):
        raise ValunMetaError("E_SCHEMA_DRIFT", "A matching schema pin is required")
    return pin, shape


def request(url, method, data, headers, timeout, code="E_HTTP402_INVALID"):
    target = urlsplit(url)
    conn = http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
    try:
        with closing(conn(target.hostname, target.port, timeout=timeout)) as connection:
            connection.request(method, target.path or "/", data, {"Content-Type": "application/json", **headers})
            res = connection.getresponse()
            fields = {}
            for key, value in res.getheaders():
                key = key.lower()
                if key in fields and key in {
                    "payment-required", "www-authenticate", "x-mpp-challenge",
                    "payment-response", "payment-receipt", "x-valun-schema-sha256",
                }:
                    raise ValunMetaError(code, "Ambiguous provider headers")
                fields[key] = value
            # Never follow Location, including on the initial request.
            if 300 <= res.status < 400:
                raise ValunMetaError(code, "Provider redirect forbidden")
            return res.status, fields, res.read(65_537)
    except (OSError, http.client.HTTPException) as exc:
        raise ValunMetaError(code, "Provider request failed") from exc


def tool_args(tool_name, args):
    if (type(tool_name) is not str or not re.fullmatch(r"[!-~]{1,256}", tool_name)
            or type(args) is not dict):
        raise ValunMetaError("E_JSON_FORMAT", "Expected tool name and argument object")
    return strict_json_loads(strict_jcs_bytes(args))


class GuardedClient:
    def __init__(self, router, daemon, *, timeout=15):
        self.router, self.daemon, self.timeout = router, daemon, timeout
        self.tabs = {}

    def _post(self, operation, payload):
        if isinstance(self.daemon, DaemonClient):
            return self.daemon.post("/v1/" + operation, payload)
        handlers = {"authorize": self.daemon.authorize_and_reserve,
                    "delivery/verify": self.daemon.verify_delivery,
                    "commit": self.daemon.mark_reservation_committed,
                    "fail": self.daemon.mark_reservation_failed}
        return handlers[operation](**payload)

    def _paid(self, route, session_id, tool, args, rail, amount, pin, shape, send, *,
              max_batch=None, descriptor=None, mcp=False):
        if rail not in (route.preferred_rail, *route.fallback_rails):
            raise ValunMetaError("E_RAIL_DENIED", "Challenge outside registered rails")
        key = (session_id, route.identity, rail)
        tab_id = hashlib.sha256(strict_jcs_bytes(list(key))).hexdigest()
        try:
            auth = self._post("authorize", dict(
                session_id=session_id, identity=route.identity, domain=route.domain, rail=rail,
                tool_name=tool, args=args, amount_micro=amount, expected_schema_sha256=pin,
                tab_id=tab_id, credit_line_micro=route.credit_line_micro, max_batch_micro=max_batch,
            ))
        except ValunMetaError as exc:
            if exc.code == "E_RETRY_LOOP_DETECTED":
                return {**exc.as_dict(), **exc.details, "cached": True, "custody_held_micro": 0}
            raise
        ref = {"session_id": session_id, "seq": auth["seq"]}
        try:
            tab = SessionTab(tab_id, route.identity, rail, auth["call_count"], auth["cumulative_micro"])
            self.tabs[key] = tab
            headers = {"X-Valun-Tab-Id": tab_id, "X-Valun-Seq": str(auth["seq"]),
                       "X-Valun-Schema-Sha256": pin}
            fields, body = send(auth["voucher"], tab, headers)
            delivery = dict(**ref, expected_schema_sha256=pin, response_schema=shape,
                            schema_descriptor=descriptor, require_header=True,
                            observed_header_schema_sha256=fields.get("x-valun-schema-sha256"),
                            mcp_request_id=auth["seq"] if mcp else None)
            if isinstance(self.daemon, DaemonClient):
                delivery["raw_body_b64"] = base64.b64encode(body).decode("ascii")
            else:
                delivery["raw_body"] = body
            self._post("delivery/verify", delivery)
            data = strict_json_loads(body)
        except Exception as exc:
            self._post("fail", {**ref, "reason": getattr(exc, "code", "wire_failure")})
            if isinstance(exc, ValunMetaError) and exc.code == "E_DELIVERY_SCHEMA_MISMATCH":
                proof = (exc.details or {}).get("dispute_proof")
                if not verify_delivery_dispute_proof(
                    proof, expected_daemon_pubkey_hex=auth["voucher"]["daemon_pubkey_hex"],
                ):
                    raise ValunMetaError("E_BUNDLE_FORMAT", "Invalid delivery dispute") from exc
            raise
        # Never change an ambiguous commit into a failed reservation.
        committed = self._post("commit", {**ref, "response_meta": {"http_status": 200}})
        return {**committed, "protocol": "mcp" if mcp else rail, "amount_micro": amount,
                "tab": asdict(tab), "tab_id": tab_id, "l1_settlements": 0, "body": data}
