"""Local providers validate each paid wire request before returning a response."""
import base64
import json
import threading
from contextlib import ExitStack, contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

from adapters.identity_router import CounterpartyRoute, IdentityRouter
from daemon.breakers import verify_record
from daemon.jcs_strict import strict_jcs_bytes
from .conftest import DOMAIN, MCP, MCP_PIN, MPP, PIN, SHAPE, TOOL, X402


def b64(obj, url=False):
    raw = obj if isinstance(obj, bytes) else strict_jcs_bytes(obj)
    return (base64.urlsafe_b64encode(raw).rstrip(b"=") if url else base64.b64encode(raw)).decode()


def offer(url, amount="2500", scheme="exact", network="offline"):
    return {"x402Version": 2, "resource": {"url": url},
            "accepts": [{"scheme": scheme, "network": network, "asset": "USD_MICRO", "amount": amount,
                         "extra": {"quoteId": "q1", "tabSupported": True, "maxBatchMicro": 50000}}]}


def challenge(intent="session"):
    return {"id": "c1", "realm": "tempo.valun.test", "method": "tempo", "intent": intent,
            "request": b64({"currency": "USD_MICRO", "amount": "4000"}, True)}


FAULTS = {
    "empty": b"", "malformed": b"{not-json", "duplicate": b'{"ok":true,"ok":false}',
    "encoding": b"\xff!!", "missing": b'{"other":1}', "type": b'{"n":true}',
}


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, headers, data=None):
        body = data if isinstance(data, bytes) else strict_jcs_bytes(data)
        self.send_response(code)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        try:
            self.handle_call()
        except Exception as exc:
            # Propagate handler assertions to the pytest thread at teardown.
            self.server.errors.append(exc)
            self.reply(500, {})

    def handle_call(self):
        server, h = self.server, self.headers
        frame = json.loads(self.rfile.read(int(h["Content-Length"])))
        server.hits.append((self.path, frame.get("method"), h.get("X-Valun-Seq")))
        headers = {}
        data = {"n": 1}
        if server.identity == MCP:
            assert "Mcp-Session-Id" not in h
            assert h["MCP-Protocol-Version"] == "2026-07-28"
            assert h["Mcp-Method"] == frame["method"]
            assert frame["method"] in ("tools/list", "tools/call")
            if frame["method"] == "tools/list":
                assert "X-Valun-Seq" not in h
                tool = {**TOOL, "description": "changed"} if server.drift else TOOL
                return self.reply(200, {}, {"jsonrpc": "2.0", "id": frame["id"], "result": {"tools": [tool]}})
            assert h["Mcp-Name"] == frame["params"]["name"] == "price"
            assert str(frame["id"]) == h["X-Valun-Seq"]
            voucher = json.loads(base64.b64decode(h["X-Valun-Voucher"], validate=True))
            amount, pin = 1500, MCP_PIN
            data = {"jsonrpc": "2.0", "id": frame["id"], "result": {"structuredContent": data}}
            fault = frame["params"]["arguments"].get("fault")
            data = FAULTS.get(fault, data)
        elif server.identity == MPP:
            amount, pin, fault = 4000, PIN, None
            if "X-Valun-Seq" not in h:
                if self.path == "/charge":
                    return self.reply(402, {"X-MPP-Challenge": b64(challenge("charge"), True)})
                params = ", ".join(f'{k}="{v}"' for k, v in challenge().items())
                return self.reply(402, {"WWW-Authenticate": "Payment " + params,
                                        "X-MPP-Challenge": b64(challenge(), True)})
            assert h["Authorization"].startswith("Payment ")
            payment = json.loads(base64.urlsafe_b64decode(h["Authorization"].split()[1] + "==="))
            assert h["X-MPP-Session-Id"] == payment["session_tab_id"] == h["X-Valun-Tab-Id"]
            assert payment["challenge_id"] == "c1" and payment["amount_micro"] == amount
            assert payment["seq"] == int(h["X-Valun-Seq"])
            voucher = payment["voucher"]
            headers["Payment-Receipt"] = b64({"status": "success", "challengeId": "c1",
                                              "cumulative_micro": payment["cumulative_micro"]}, True)
        else:
            scheme = {"/upto": "upto", "/batch": "batch"}.get(self.path, "exact")
            amount = 4_200_000_000 if self.path == "/cap" else (2500 if scheme == "exact" else 5000)
            pin, fault = PIN, None
            if "X-Valun-Seq" not in h:
                quote = offer(server.url + self.path, str(amount), scheme)
                return self.reply(402, {"PAYMENT-REQUIRED": b64(quote)})
            payment = json.loads(base64.b64decode(h["PAYMENT-SIGNATURE"], validate=True))
            assert payment["x402Version"] == 2 and payment["scheme"] == scheme
            assert payment["tabId"] == h["X-Valun-Tab-Id"] and payment["seq"] == int(h["X-Valun-Seq"])
            assert payment["quoteId"] == "q1" and payment["network"] == "offline"
            voucher = payment["voucher"]
            headers["PAYMENT-RESPONSE"] = b64({"x402Version": 2, "success": self.path != "/bad",
                                               "quoteId": "q1", "amount_micro": amount})
        assert verify_record(voucher, "valun-meta-voucher/1", server.signer)
        assert voucher["identity"] == server.identity and voucher["amount_micro"] == amount
        assert voucher["rail"] == server.rail and voucher["tool_name"] == "price"
        assert voucher["tab_id"] == h["X-Valun-Tab-Id"] and len(voucher["tab_id"]) == 64
        assert str(voucher["seq"]) == h["X-Valun-Seq"]
        assert voucher["expected_schema_sha256"] == h["X-Valun-Schema-Sha256"] == pin
        if self.path == "/redirect":
            return self.reply(307, {"Location": server.url + "/other"})
        if fault != "header_missing":
            headers["X-Valun-Schema-Sha256"] = "0" * 64 if fault == "pin" else pin
        self.reply(200, headers, data)


@contextmanager
def local_providers(signer):
    routes, servers, errors = [], [], []
    with ExitStack() as stack:
        for identity, domain, rail in ((X402, DOMAIN, "x402"), (MPP, "tempo.valun.test", "mpp"),
                                       (MCP, "quotes.valun.test", "xmoney")):
            server = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Provider))
            server.url = f"http://127.0.0.1:{server.server_port}"
            server.hits, server.errors, server.drift = [], errors, False
            server.identity, server.rail, server.signer = identity, rail, signer
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            stack.callback(thread.join)
            stack.callback(server.shutdown)
            servers.append(server)
            routes.append(dict(identity=identity, domain=domain, preferred_rail=rail,
                               endpoint_url=server.url + "/", credit_line_micro=50_000,
                               pinned_schema_sha256=MCP_PIN if identity == MCP else PIN, response_schema=SHAPE))
        router = IdentityRouter(CounterpartyRoute(**route) for route in routes)
        yield SimpleNamespace(routes=routes, router=router, x402=servers[0], mpp=servers[1], mcp=servers[2],
                              counts=lambda: tuple(len(s.hits) for s in servers))
    assert not errors, errors
