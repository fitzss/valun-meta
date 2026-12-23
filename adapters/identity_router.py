"""Resolve configured identities locally. Never treat an address as a route."""
import re
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlsplit

from daemon import normalize_domain
from daemon.breakers import is_digest
from daemon.errors import ValunMetaError
from daemon.jcs_strict import require_int, strict_jcs_bytes

RAILS = frozenset({"x402", "mpp", "xmoney", "ergo", "btc"})
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
_BASE58 = r"[1-9A-HJ-NP-Za-km-z]"
_RAW = re.compile(
    r"(?i:0x[0-9a-f]{40}|(?<![a-z0-9])(?:bc1|tb1|bcrt1|lnbc|lntb|lnbcrt)[a-z0-9]{6,})"
    rf"|(?<![a-zA-Z0-9])(?:[13]{_BASE58}{{25,34}}|(?:9|3W){_BASE58}{{45,60}})(?![a-zA-Z0-9])"
)


def assert_not_raw_address(value: str) -> None:
    if isinstance(value, str) and _RAW.search(value):
        raise ValunMetaError("E_RAW_ADDRESS_FORBIDDEN", "Use a Valun identity")


def assert_zero_address_config(obj: Any) -> None:
    stack, seen = [obj], set()
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            assert_not_raw_address(value)
        elif isinstance(value, (Mapping, list, tuple, set, frozenset)) and id(value) not in seen:
            seen.add(id(value))
            stack.extend(value)
            if isinstance(value, Mapping):
                stack.extend(value.values())


def check_network(network: str) -> None:
    if type(network) is str and ("mainnet" in network.lower() or network.lower().strip() in {
        "bip122:000000000019d6689c085ae165831e93", "eip155:1",
    }):
        raise ValunMetaError("E_MAINNET_BLOCKED", "Mainnet dispatch disabled")
    if type(network) is not str or not re.fullmatch(r"[A-Za-z0-9:._-]+", network):
        raise ValunMetaError("E_PROTOCOL_UNSUPPORTED", "Invalid network")


def fqdn(host: str) -> str:
    host = normalize_domain(host)
    if len(host) > 253 or "." not in host or re.fullmatch(r"(?:[0-9]+|0x[0-9a-f]+)", host.rsplit(".", 1)[1]):
        raise ValueError("Expected an ASCII DNS name")
    return host


def normalize_identity(identity: str, *, local_test: bool = False) -> str:
    assert_not_raw_address(identity)
    if type(identity) is str and identity.isascii():
        if re.fullmatch(r"@[a-z0-9][a-z0-9_.-]{1,62}", identity.lower()):
            return identity.lower()
        if re.fullmatch(r"did:valun:[a-z0-9][a-z0-9._:-]{1,126}", identity):
            return identity
        match = re.fullmatch(r"mcp://([A-Za-z0-9.-]+)(/[a-zA-Z0-9._~!$&'()*+,;=:/%-]*)?", identity)
        if match and not re.search(r"%(?![a-fA-F0-9]{2})", identity):
            host, path = match.groups()
            try:
                name = "localhost" if host.lower() == "localhost" and local_test is True else fqdn(host)
                return "mcp://" + name + (path or "")
            except ValueError:
                pass
    raise ValunMetaError("E_IDENTITY_DENIED", "Invalid Valun identity")


@dataclass(frozen=True)
class CounterpartyRoute:
    identity: str
    unit: str = "USD_MICRO"
    preferred_rail: str = "x402"
    fallback_rails: tuple[str, ...] = ()
    endpoint_url: str = ""
    domain: str = ""
    credit_line_micro: int = 0
    pinned_schema_sha256: str | None = None
    response_schema: dict | None = None
    settlement_network: str = "offline"
    local_test: bool = False


class IdentityRouter:
    assert_zero_address_config = staticmethod(assert_zero_address_config)

    def __init__(self, routes=()):
        self._routes = {}
        for route in routes:
            self.register(route)

    def register(self, route: CounterpartyRoute) -> None:
        if not isinstance(route, CounterpartyRoute) or type(route.local_test) is not bool:
            raise ValunMetaError("E_JSON_FORMAT", "Expected counterparty route")
        identity = normalize_identity(route.identity, local_test=route.local_test)
        check_network(route.settlement_network)
        if type(route.fallback_rails) in (tuple, list):
            for rail in (route.preferred_rail, *route.fallback_rails):
                check_network(rail)
        require_int(route.credit_line_micro, name="credit_line_micro", allow_zero=True)
        if (route.unit != "USD_MICRO" or type(route.fallback_rails) not in (tuple, list)
                or any(type(r) is not str or r not in RAILS
                       for r in (route.preferred_rail, *route.fallback_rails))):
            raise ValunMetaError("E_PROTOCOL_UNSUPPORTED", "Invalid route unit or rail")
        if route.pinned_schema_sha256 is not None and not is_digest(route.pinned_schema_sha256):
            raise ValunMetaError("E_SCHEMA_DRIFT", "Invalid schema pin")
        if route.response_schema is not None:
            if type(route.response_schema) is not dict:
                raise ValunMetaError("E_SCHEMA_DRIFT", "Invalid response schema")
            strict_jcs_bytes(route.response_schema)
        assert_zero_address_config(vars(route))
        try:
            domain = route.domain if route.domain in ("localhost", "127.0.0.1") else fqdn(route.domain)
            url = route.endpoint_url
            if type(url) is not str or not re.fullmatch(r"[!-~]+", url) or any(c in url for c in "@\\?#"):
                raise ValueError
            target = urlsplit(url)
            if not target.hostname or target.port == 0 or target.netloc.endswith(":"):
                raise ValueError
            if target.hostname in LOCAL_HOSTS:
                if target.scheme not in ("http", "https"):
                    raise ValueError
            elif target.scheme != "https" or fqdn(target.hostname) != domain:
                raise ValueError
            if identity.startswith("mcp://localhost/") or identity == "mcp://localhost":
                if target.hostname not in LOCAL_HOSTS:
                    raise ValueError
        except ValueError as exc:
            raise ValunMetaError("E_DOMAIN_DENIED", "Expected matching HTTPS or loopback endpoint") from exc
        self._routes[identity] = replace(route, identity=identity, domain=domain,
                                         fallback_rails=tuple(route.fallback_rails),
                                         response_schema=deepcopy(route.response_schema))

    def resolve(self, identity: str, *, requested_amount_micro: int | None = None,
                session_spent_micro: int = 0) -> CounterpartyRoute:
        name = normalize_identity(identity, local_test=True)
        route = self._routes.get(name)
        if route is None:
            raise ValunMetaError("E_UNKNOWN_IDENTITY", "Unregistered counterparty")
        require_int(session_spent_micro, name="session_spent_micro", allow_zero=True)
        if requested_amount_micro is not None:
            require_int(requested_amount_micro, name="requested_amount_micro", allow_zero=True)
            if session_spent_micro + requested_amount_micro > route.credit_line_micro:
                raise ValunMetaError("E_CREDIT_LINE_EXCEEDED", "Counterparty credit exhausted")
        return deepcopy(route)
