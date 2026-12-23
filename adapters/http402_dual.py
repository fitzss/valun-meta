"""Strict x402 V2 and MPP negotiation over a single, pinned provider URL."""
import base64
import re
from urllib.parse import urlsplit

from daemon.errors import ValunMetaError
from daemon.jcs_strict import MAX_INT, strict_jcs_bytes, strict_json_loads
from ._dispatch import GuardedClient, SessionTab, encode, request, schema_for, tool_args
from .identity_router import check_network


def _invalid(message="Invalid payment challenge"):
    return ValunMetaError("E_HTTP402_INVALID", message)


def _headers(headers):
    result = {}
    for key, value in headers.items():
        name = key.lower()
        if name in ("payment-required", "www-authenticate", "x-mpp-challenge"):
            if name in result or type(value) is not str or not re.fullmatch(r"[ -~]+", value.strip()):
                raise _invalid("Malformed or repeated challenge header")
            result[name] = value.strip()
    return result


def detect_402_protocol(headers):
    fields = _headers(headers)
    x402 = "payment-required" in fields
    mpp = "x-mpp-challenge" in fields or bool(
        re.match(r"(?i)^Payment +\S", fields.get("www-authenticate", "")))
    if x402 == mpp:
        raise _invalid("Expected exactly one payment protocol")
    return "x402" if x402 else "mpp"


def _decode(value, *, url=False):
    try:
        if type(value) is not str or not value or len(value) > 65_536:
            raise ValueError
        if url:
            raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
            canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        else:
            raw = base64.b64decode(value, validate=True)
            canonical = base64.b64encode(raw).decode()
        if value != canonical:
            raise ValueError
        obj = strict_json_loads(raw)
        if type(obj) is not dict:
            raise ValueError
        return obj
    except (TypeError, ValueError) as exc:
        raise _invalid("Invalid payment header encoding or JSON") from exc


def _amount(value, *, string_only=False):
    if type(value) is str and re.fullmatch(r"[1-9][0-9]{0,18}", value):
        value = int(value)
    elif string_only:
        raise _invalid("Expected canonical atomic amount string")
    if type(value) is not int or not 1 <= value <= MAX_INT:
        raise _invalid("Expected positive integer USD_MICRO")
    return value


def _text(value):
    if type(value) is not str or not re.fullmatch(r"[!-~]{1,512}", value):
        raise _invalid()
    return value


def _network(network):
    try:
        check_network(network)
    except ValunMetaError as exc:
        if exc.code == "E_MAINNET_BLOCKED":
            raise
        raise _invalid("Expected settlement network") from exc


def parse_x402_challenge(value, *, expected_url):
    obj = _decode(value)
    resource, offers = obj.get("resource"), obj.get("accepts")
    if (obj.get("x402Version") != 2 or type(resource) is not dict
            or resource.get("url") != expected_url or type(offers) is not list or not offers):
        raise _invalid("Invalid x402 version, resource or offers")
    quotes = []
    for offer in offers:
        if type(offer) is not dict:
            raise _invalid()
        _network(offer.get("network"))
        extra = offer.get("extra")
        if (offer.get("scheme") not in ("exact", "upto", "batch", "valun-netted")
                or offer.get("asset") != "USD_MICRO" or type(extra) is not dict
                or extra.get("tabSupported") is not True):
            raise _invalid("Unsupported x402 offer")
        amount = _amount(offer.get("amount"), string_only=True)
        limit = _amount(extra["maxBatchMicro"]) if "maxBatchMicro" in extra else None
        quotes.append(dict(amount=amount, scheme=offer["scheme"], network=offer["network"],
                           quote_id=_text(extra.get("quoteId")), max_batch=limit))
    return quotes[0]


_PARAM = re.compile(r'([a-zA-Z][a-zA-Z0-9_-]*) *= *"([^"\\\r\n]*)" *(, *|$)')


def _payment_params(value):
    prefix = re.match(r"(?i)^Payment +", value)
    if not prefix:
        raise _invalid()
    pos, fields = prefix.end(), {}
    while pos < len(value):
        match = _PARAM.match(value, pos)
        if not match or match[1].lower() in fields or (match[3] and match.end() == len(value)):
            raise _invalid("Malformed or duplicate Payment parameter")
        fields[match[1].lower()] = match[2]
        pos = match.end()
    return fields


def _mpp_quote(fields):
    challenge_id = _text(fields.get("id"))
    realm, method = _text(fields.get("realm")), _text(fields.get("method"))
    intent, obj = fields.get("intent"), fields.get("request")
    if type(obj) is str:
        obj = _decode(obj, url=True)
    if type(obj) is not dict or intent not in ("session", "charge"):
        raise _invalid()
    for part in (fields, obj):
        if "network" in part:
            _network(part["network"])
    units = [obj[k] for k in ("asset", "currency", "unit") if k in obj]
    values = [obj[k] for k in ("amount", "amount_micro", "amountMicro") if k in obj]
    if (len(values) != 1 or not units or any(unit != "USD_MICRO" for unit in units)
            or obj.get("intent", intent) != intent):
        raise _invalid("Invalid MPP amount, unit or intent")
    return dict(challenge_id=challenge_id, realm=realm, method=method, intent=intent,
                amount=_amount(values[0]), request=obj)


def parse_mpp_challenge(headers):
    fields = _headers(headers)
    quotes = []
    if "www-authenticate" in fields:
        quotes.append(_mpp_quote(_payment_params(fields["www-authenticate"])))
    if "x-mpp-challenge" in fields:
        quotes.append(_mpp_quote(_decode(fields["x-mpp-challenge"], url=True)))
    if not quotes or any(strict_jcs_bytes(q) != strict_jcs_bytes(quotes[0]) for q in quotes[1:]):
        raise _invalid("Missing or conflicting MPP challenges")
    return quotes[0]


def _receipt(protocol, fields, quote, tab, seq):
    if protocol == "x402":
        receipt = _decode(fields.get("payment-response"))
        if (receipt.get("x402Version") != 2 or receipt.get("success") is not True
                or receipt.get("quoteId", quote["quote_id"]) != quote["quote_id"]):
            raise _invalid("Unconfirmed x402 response")
    else:
        receipt = _decode(fields.get("payment-receipt"), url=True)
        if (receipt.get("success", True) is not True or receipt.get("status", "success") != "success"
                or not ("success" in receipt or "status" in receipt)
                or any(receipt.get(k, quote["challenge_id"]) != quote["challenge_id"]
                       for k in ("challenge_id", "challengeId"))):
            raise _invalid("Unconfirmed MPP receipt")
    if "network" in receipt:
        _network(receipt["network"])
    for name, expected in (("seq", seq), ("tabId", tab.tab_id), ("session_tab_id", tab.tab_id),
                           ("amount_micro", quote["amount"]), ("cumulative_micro", tab.cumulative_micro)):
        if name in receipt and (type(receipt[name]) is not type(expected) or receipt[name] != expected):
            raise _invalid("Receipt does not match reservation")


class DualHttp402Client(GuardedClient):
    def call_by_identity(self, identity: str, *, session_id: str, tool_name: str, args: dict,
                         method: str = "POST", path: str = "", expected_schema_sha256: str | None = None,
                         response_schema: dict | None = None) -> dict:
        route = self.router.resolve(identity)
        args = tool_args(tool_name, args)
        pin, shape = schema_for(route, expected_schema_sha256, response_schema)
        if (method not in ("POST", "GET") or type(path) is not str or path.startswith("//")
                or not re.fullmatch(r"(?:/[a-zA-Z0-9._~!$&'()*+,;=:/%-]*)?", path)):
            raise _invalid("Invalid method or provider path")
        url = route.endpoint_url
        if path:
            url = urlsplit(url)._replace(path=path).geturl()
        body = strict_jcs_bytes({"tool": tool_name, "args": args}) if method == "POST" else None
        status, fields, raw = request(url, method, body, {}, self.timeout)
        if status == 200:
            return {"ok": True, "paid": False, "amount_micro": 0, "body": strict_json_loads(raw),
                    "leaked_micro": 0, "custody_held_micro": 0}
        if status != 402:
            raise _invalid("Expected HTTP 402 or 200")
        protocol = detect_402_protocol(fields)
        quote = (parse_x402_challenge(fields["payment-required"], expected_url=url)
                 if protocol == "x402" else parse_mpp_challenge(fields))

        def send(voucher, tab, headers):
            seq = voucher["seq"]
            if protocol == "x402":
                headers["PAYMENT-SIGNATURE"] = encode({
                    "x402Version": 2, "scheme": quote["scheme"], "network": quote["network"],
                    "quoteId": quote["quote_id"], "tabId": tab.tab_id, "seq": seq, "voucher": voucher,
                })
            else:
                headers["Authorization"] = "Payment " + encode({
                    "challenge_id": quote["challenge_id"], "session_tab_id": tab.tab_id,
                    "seq": seq, "amount_micro": quote["amount"], "cumulative_micro": tab.cumulative_micro,
                    "voucher": voucher,
                }, url=True)
                headers["X-MPP-Session-Id"] = tab.tab_id
            status, fields, raw = request(url, method, body, headers, self.timeout)
            if status != 200:
                raise _invalid("Paid request failed")
            _receipt(protocol, fields, quote, tab, seq)
            return fields, raw

        return self._paid(route, session_id, tool_name, args, protocol, quote["amount"], pin, shape,
                          send, max_batch=quote.get("max_batch"))
