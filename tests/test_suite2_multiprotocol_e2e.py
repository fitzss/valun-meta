"""Real provider round trips, local policy boundaries and portable receipts."""
import json
import sys
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor

from adapters.http402_dual import (
    DualHttp402Client, detect_402_protocol, parse_mpp_challenge, parse_x402_challenge,
)
from adapters.identity_router import CounterpartyRoute, assert_zero_address_config, normalize_identity
from adapters.mcp_stateless import StatelessMcpBridge
from cli.valun_meta import main
from daemon import encode_proof_fragment
from daemon.breakers import verify_record
from daemon.errors import ValunMetaError
from daemon.receipts import (
    build_session_proof_bundle, render_morning_receipt_html, render_morning_receipt_svg,
    verify_session_proof_offline,
)
from ._providers import b64, offer
from .conftest import CALL, MCP, MPP, X402, rejected

RESIDUALS = {"x402": 7500, "mpp": 8000, "xmoney": 3000}


def cli(capsys, planes, command, *args):
    shield = planes.shield
    flag = "--daemon-url" if shield.port else "--daemon-sock"
    assert main([command, flag, shield.endpoint, *map(str, args)]) == 0
    return json.loads(capsys.readouterr().out)


def check_artwork(content, url):
    for token in ("#040509", "#2EE6D6", "#7B61FF", "#FF4D9D", "#FF914D", "#FFFFFF", "Δ = 0", url):
        assert token in content
    svg = ET.fromstring(content[content.index("<svg"):content.index("</svg>") + 6])
    labels = [elem.text for elem in svg.iter("{http://www.w3.org/2000/svg}text")]
    pairs = dict(zip(labels, labels[1:]))
    for label, value in {"Sub-cent calls cleared": "6", "Retry loops killed": "4",
                         "Rogue spends blocked": "1", "Delivery disputes": "0",
                         "LEAKED": "$0.00", "CUSTODY": "$0.00", "NET RESIDUAL": "$0.0185",
                         "x402": "$0.0075", "mpp": "$0.008", "xmoney": "$0.003"}.items():
        assert pairs[label] == value


def check_proof(receipt, signer, wrong_key):
    url, fragment = receipt["verify_url"], receipt["proof_fragment"]
    assert "#proof=v1z." in url and url.endswith("#proof=" + fragment)
    verify = verify_session_proof_offline
    result = verify(url, expected_daemon_pubkey_hex=signer)
    assert result["ok"] and result["zero_rpc"] is True
    assert result["bundle"] == receipt["bundle"]
    payload = result["payload"]
    assert payload["net_residual_by_rail"] == payload["gross_by_rail"] == RESIDUALS
    assert payload["total_residual_micro"] == 18_500
    assert payload["calls_cleared"] == 6 and payload["retry_loops_killed"] == 4
    assert payload["rogue_spends_blocked"] == 1
    assert payload["leaked_micro"] == payload["custody_held_micro"] == 0
    rejected("E_QUERY_LEAK_FORBIDDEN", verify, url.replace("#proof=", "?proof="))
    rejected("E_BUNDLE_FORMAT", verify, fragment, expected_daemon_pubkey_hex=wrong_key)
    for i in (50, len(fragment) - 1):
        mutated = fragment[:i] + ("A" if fragment[i] != "A" else "B") + fragment[i+1:]
        rejected("E_BUNDLE_FORMAT", verify, mutated)
    for name, value in (("total_gross_micro", 99), ("leaked_micro", 1), ("calls_cleared", True)):
        changed = {**result["bundle"], "payload": {**payload, name: value}}
        rejected("E_BUNDLE_FORMAT", verify, encode_proof_fragment(changed))


def test_multiprotocol_zero_address_e2e_and_morning_receipt(work, store, planes, providers, capsys):
    agent_config = {"session_id": "morning", "services": [X402, MPP, MCP]}
    assert_zero_address_config(agent_config)
    assert_zero_address_config(providers.routes)
    sid = agent_config["session_id"]
    planes.admin.set_policy(planes.policy)
    http = DualHttp402Client(providers.router, planes.shield)
    bridge = StatelessMcpBridge(providers.router, planes.shield)
    common = dict(session_id=sid, tool_name="price")

    def call(identity, n, path=""):
        return http.call_by_identity(identity, **common, args={"n": n}, path=path)

    def quote(asset, preflight=False):
        return bridge.call_tool(MCP, **common, amount_micro=1500, args={"asset": asset}, preflight=preflight)

    cleared = [call(X402, 1), call(X402, 2, "/upto"), call(MPP, 3), call(MPP, 4),
               quote("silver", True), quote("gold")]
    assert [r["amount_micro"] for r in cleared] == [2500, 5000, 4000, 4000, 1500, 1500]
    assert [r["seq"] for r in cleared] == list(range(1, 7))
    for r in cleared:
        assert r["status"] == "COMMITTED" and r["l1_settlements"] == r["tab"]["l1_settlements"] == 0
        assert verify_record(r["receipt"], "valun-meta-receipt/1", store.daemon_pubkey_hex)
    for index, total in ((1, 7500), (3, 8000), (5, 3000)):
        assert cleared[index]["tab_id"] == cleared[index-1]["tab_id"]
        assert cleared[index]["tab"]["cumulative_micro"] == total
    assert cleared[-1]["result"] == {"n": 1}
    assert providers.counts() == (4, 4, 3)
    for retry in range(1, 5):
        result = quote("gold")
        assert result["error_code"] == "E_RETRY_LOOP_DETECTED" and result["cached"] is True
        assert result["incremental_spend_micro"] == 0 and result["prior_receipt"] == cleared[-1]["receipt"]
        assert providers.counts() == (4, 4, 3)
        summary = store.get_session_summary(sid)
        assert summary["retry_loops_killed"] == retry and summary["next_seq"] == 7
        assert summary["daily_spent_micro"] == 18_500
    err = rejected("E_PER_TX_CAP", call, X402, 7, "/cap")
    denial = err.details["denial_receipt"]
    assert denial["amount_micro"] == 4_200_000_000 and denial["leaked_micro"] == 0
    assert verify_record(denial, "valun-meta-denial/1", store.daemon_pubkey_hex)
    assert providers.x402.hits[-1] == ("/cap", None, None) and providers.counts() == (5, 4, 3)
    assert [method for _, method, _ in providers.mcp.hits] == ["tools/list", "tools/call", "tools/call"]
    summary = planes.shield.get("/v1/session?session_id=morning")
    assert summary == planes.shield.post("/v1/session/summary", {"session_id": sid})
    assert summary["rogue_spends_blocked"] == 1 and summary["net_residual_by_rail"] == RESIDUALS
    assert summary["next_seq"] == 7 and summary["pending"] == summary["calls_failed"] == 0
    assert cli(capsys, planes, "status") == store.get_status()
    local = build_session_proof_bundle(store, sid)
    check_proof(local, store.daemon_pubkey_hex, store.owner_pubkey_hex)
    for render in (render_morning_receipt_svg, render_morning_receipt_html):
        check_artwork(render(local), local["verify_url"])

    svg, html, proof = (work / f"morning.{ext}" for ext in ("svg", "html", "json"))
    exported = cli(capsys, planes, "receipt", "--session-id", sid, "--out-svg", svg,
                   "--out-html", html, "--out-proof", proof)
    assert exported["zero_rpc"] is True and exported["net_residual_by_rail"] == RESIDUALS
    saved = json.loads(proof.read_bytes())
    assert saved["verify_url"] == exported["verify_url"]
    check_proof(saved, store.daemon_pubkey_hex, store.owner_pubkey_hex)
    for path in (svg, html):
        check_artwork(path.read_text("utf8"), exported["verify_url"])


def test_zero_address_and_mainnet_guards(planes, providers):
    router = providers.router
    for raw in ("0x" + "F" * 40, "bc1" + "q" * 38, "tb1" + "a" * 39, "bcrt1" + "b" * 40,
                "1" + "A" * 30, "3" + "x" * 32, "9" + "B" * 49, "3W" + "Q" * 50,
                "lnbc" + "1f" * 24, "lntb" + "x" * 80, "lnbcrt" + "p" * 30):
        rejected("E_RAW_ADDRESS_FORBIDDEN", normalize_identity, raw)
        for config in (raw, {raw: 1}, {"nested": [{"uri": "pay:" + raw}]}):
            rejected("E_RAW_ADDRESS_FORBIDDEN", assert_zero_address_config, config)
    for name in ("mcp://127.0.0.1", "mcp://host", "mcp://localhost", "mcp://a@b.c",
                 "mcp://shop.example?", "mcp://shop.example#x", "@a", "did:valun:x"):
        rejected("E_IDENTITY_DENIED", normalize_identity, name)
    assert normalize_identity("mcp://localhost/t", local_test=True) == "mcp://localhost/t"
    for name in (X402.upper(), MCP, MPP):
        assert router.resolve(name).unit == "USD_MICRO"
    rejected("E_UNKNOWN_IDENTITY", router.resolve, "@test")
    rejected("E_CREDIT_LINE_EXCEEDED", router.resolve, MPP, session_spent_micro=49999, requested_amount_micro=2)
    planes.admin.set_policy(planes.policy)
    for net in ("mainnet", "eip155:1", "bip122:000000000019d6689c085ae165831e93"):
        rejected("E_MAINNET_BLOCKED", router.register,
                 CounterpartyRoute(**providers.routes[0], settlement_network=net))
        rejected("E_MAINNET_BLOCKED", planes.shield.authorize, **{**CALL, "rail": net})
        url = providers.x402.url
        rejected("E_MAINNET_BLOCKED", parse_x402_challenge, b64(offer(url, network=net)), expected_url=url)
    assert providers.counts() == (0, 0, 0)
    child = """import os, sys
env = os.environ
assert env['VALUN_META_ZERO_ADDRESS'] == '1'
assert env['VALUN_META_SESSION_ID'] == 'wrapped'
assert env[sys.argv[1]] == sys.argv[2] and sys.argv[3] not in env
sys.exit(7)
"""
    for endpoint in {planes.server.agent_url, planes.server.http_url}:
        tcp = endpoint.startswith("http:")
        selected, absent = ("URL", "SOCK") if tcp else ("SOCK", "URL")
        assert main(["wrap", "--daemon-url" if tcp else "--daemon-sock", endpoint,
                     "--session-id", "wrapped", "--", sys.executable, "-B", "-c", child,
                     "VALUN_META_" + selected, endpoint, "VALUN_META_" + absent]) == 7


def test_challenge_parsing_and_direct_wrap(work, planes, providers, capsys):
    url = providers.x402.url
    for fields in ({}, {"payment-required": "a", "X-MPP-Challenge": "b"}):
        rejected("E_HTTP402_INVALID", detect_402_protocol, fields)
    for value in (1, False, "1.0", "01", "-1", "", None):
        rejected("E_HTTP402_INVALID", parse_x402_challenge, b64(offer(url, value)), expected_url=url)
    for raw in (b'{"amount":1,"amount":2}', b'{"amount":1.0}'):
        rejected("E_HTTP402_INVALID", parse_mpp_challenge, {"X-MPP-Challenge": b64(raw, True)})
    for scheme in ("exact", "upto", "batch", "valun-netted"):
        assert parse_x402_challenge(b64(offer(url, scheme=scheme)), expected_url=url)["scheme"] == scheme
    planes.admin.set_policy(planes.policy)
    routes = work / "routes.json"
    routes.write_text(json.dumps([*providers.routes[:2], {**providers.routes[2], "amount_micro": 1500}]))
    for identity in (X402, MCP):
        result = cli(capsys, planes, "wrap", "--session-id", "cli", "--routes-file", routes,
                     "--identity", identity, "--tool", "price", "--args", json.dumps({"id": identity}))
        assert result["status"] == "COMMITTED"
    assert cli(capsys, planes, "status")["calls_cleared"] == 2


def test_http_failures_and_receipt_escaping(store, planes, providers):
    sid = '<script>&"'
    direct, remote = [DualHttp402Client(providers.router, d) for d in (store, planes.shield)]

    def call(client, n, who=X402, path=""):
        return client.call_by_identity(who, session_id=sid, tool_name="price", args={"n": n}, path=path)

    rejected("E_ZERO_CAP", call, direct, 0)
    planes.admin.set_policy(planes.policy)
    first = call(direct, 1)
    assert call(remote, 1)["prior_receipt"] == first["receipt"]
    assert call(remote, 2, X402, "/batch")["tab"]["cumulative_micro"] == 7500
    assert call(direct, 3, MPP)["tab"]["l1_settlements"] == 0
    assert call(remote, 4, MPP, "/charge")["tab"]["cumulative_micro"] == 8000
    rejected("E_PER_TX_CAP", call, remote, 5, X402, "/cap")
    for path in ("/redirect", "/bad"):
        rejected("E_HTTP402_INVALID", call, direct, path, X402, path)
    summary = store.get_session_summary(sid)
    assert (summary["next_seq"], summary["calls_failed"], summary["pending"]) == (7, 2, 0)
    assert summary["gross_by_rail"] == {"x402": 7500, "mpp": 8000}
    assert summary["rogue_spends_blocked"] == 2
    assert "/other" not in [hit[0] for hit in providers.x402.hits]
    for receipt in (build_session_proof_bundle(store, sid), planes.shield.get("/v1/receipt")):
        svg = render_morning_receipt_svg(receipt)
        ET.fromstring(svg)
        assert "<script>" not in svg and "$0.0075" in svg


def test_atomic_credit_and_tab_limit(planes, store):
    planes.admin.set_policy(planes.policy)
    common = {**CALL, "tab_id": "tab", "credit_line_micro": 300}

    def attempt(n):
        try:
            return planes.shield.authorize(**{**common, "args": {"n": n}})["cumulative_micro"]
        except ValunMetaError as exc:
            assert exc.code == "E_CREDIT_LINE_EXCEEDED"
            return 0

    with ThreadPoolExecutor(max_workers=6) as workers:
        assert sorted(workers.map(attempt, range(6))) == [0, 0, 0, 100, 200, 300]
    planes.shield.post("/v1/fail", dict(session_id="s", seq=1))
    rejected("E_CREDIT_LINE_EXCEEDED", planes.shield.authorize, **common)
    rejected("E_SESSION_CAP", planes.shield.authorize, **{**common, "credit_line_micro": 500},
             max_batch_micro=350)
    assert store.get_session_summary("s")["next_seq"] == 4
