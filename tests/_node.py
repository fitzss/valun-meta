"""Own the native temporary directory and test signer for the Node CLI test."""
import http.client
import json
import sys
import time
from contextlib import closing

from adapters.http402_dual import DualHttp402Client
from adapters.identity_router import CounterpartyRoute, IdentityRouter
from cli.valun_meta import _key
from daemon import KeyPair
from daemon.breakers import compute_schema_sha256, verify_delivery_dispute_proof, verify_record
from daemon.shield_wal import ShieldWalStore, sign_policy
from ._harness import workspace


def exchange(path, payload):
    with closing(http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=60)) as conn:
        conn.request("POST", path, body=json.dumps(payload))
        reply = conn.getresponse()
        assert reply.status == 200
        return json.loads(reply.read())


def main():
    owner = KeyPair.generate()
    policy = sign_policy(owner, dict(
        policy_seq=1, per_tx_cap_micro=5000, daily_cap_micro=50_000, max_calls_per_window=100,
        allowed_identities=["@x402_node", "did:valun:mpp-node", "mcp://node.valun.test/quote"],
        allowed_domains=["node.valun.test"], allowed_rails=["x402", "mpp", "xmoney"],
        idempotency_bucket_sec=2**32))
    shape = {"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}
    # Exercise different UTF-16 and Unicode code point order in live preflight.
    tool = {"name": "quote", "outputSchema": shape, "inputSchema": {
        "type": "object", "properties": {"\ue000": {"type": "integer"}, "😀": {"type": "string"}}}}
    with workspace() as work:
        data, run = work / "data", work / "run"
        exchange("/start", {"data": str(data), "run": str(run), "policy": policy,
                            "pin": compute_schema_sha256(tool), "tool": tool})
        manifest = run / "endpoints.json"
        deadline = time.monotonic() + 15
        while not manifest.exists():
            if time.monotonic() >= deadline:
                raise TimeoutError("CLI did not publish endpoints")
            time.sleep(0.02)
        result = exchange("/ready", json.loads(manifest.read_bytes()))
        if not result:
            return
        # Node has stopped the daemon. Check durable records from a new connection.
        ledger = ShieldWalStore(data / "shield.db", owner_pubkey_hex=owner.pubkey.hex(),
                                daemon_kp=_key(data / "daemon.key"))
        signer = ledger.daemon_pubkey_hex
        assert verify_record(result["denial"], "valun-meta-denial/1", signer)
        with closing(ledger._connect()) as db:
            saved = [json.loads(r[0]) for r in db.execute("SELECT proof_json FROM delivery_disputes ORDER BY seq")]
            assert saved == result["proofs"] and len(saved) == 2
            assert all(verify_delivery_dispute_proof(p, expected_daemon_pubkey_hex=signer) for p in saved)
            for row in db.execute("SELECT voucher_json FROM reservations"):
                assert verify_record(json.loads(row[0]), "valun-meta-voucher/1", signer)
        # Continue the same session using the Python adapter and the Node provider.
        route = CounterpartyRoute(identity="did:valun:mpp-node", preferred_rail="mpp",
                                  credit_line_micro=50_000, domain="node.valun.test",
                                  endpoint_url=f"http://127.0.0.1:{int(result['mppPort'])}/",
                                  response_schema=shape)
        resumed = DualHttp402Client(IdentityRouter([route]), ledger).call_by_identity(
            route.identity, session_id="node", tool_name="quote", args={"n": 9})
        assert resumed["tab_id"] == result["tab"] and resumed["tab"]["cumulative_micro"] == 12000
    assert not work.exists()


if __name__ == "__main__":
    main()
