"""Each test owns its temporary directory, keys, and listeners."""
from types import SimpleNamespace

import pytest

from daemon import KeyPair
from daemon.breakers import compute_schema_sha256
from daemon.errors import ValunMetaError
from daemon.shield_wal import DaemonClient, ShieldWalStore, SplitPlaneDaemon, sign_policy
from ._harness import workspace

X402 = "@search_x402"
MPP = "did:valun:tempo-mpp-relay"
MCP = "mcp://quotes.valun.test/price"
DOMAIN = "search.valun.test"
SHAPE = {"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}},
         "additionalProperties": False}
TOOL = {"name": "price", "description": "Quote", "outputSchema": SHAPE}
PIN = compute_schema_sha256(SHAPE)
MCP_PIN = compute_schema_sha256(TOOL)
CALL = dict(session_id="s", identity=X402, domain=DOMAIN, rail="x402", tool_name="price",
            args={"asset": "a"}, amount_micro=100, expected_schema_sha256=PIN)
POLICY = dict(policy_seq=1, per_tx_cap_micro=5_000, daily_cap_micro=50_000,
              allowed_identities=[X402, MPP, MCP],
              allowed_domains=[DOMAIN, "tempo.valun.test", "quotes.valun.test"],
              allowed_rails=["x402", "mpp", "xmoney"], seq_max=2048,
              max_calls_per_window=2_000, idempotency_bucket_sec=2**32)


def rejected(code, fn, *args, **kwargs):
    with pytest.raises(ValunMetaError) as caught:
        fn(*args, **kwargs)
    assert caught.value.code == code
    assert caught.value.as_dict()["leaked_micro"] == 0
    return caught.value


@pytest.fixture
def work():
    with workspace() as path:
        yield path


@pytest.fixture
def owner():
    return KeyPair.generate()


@pytest.fixture
def store(work, owner):
    return ShieldWalStore(work / "ledger.db", owner_pubkey_hex=owner.pubkey.hex())


@pytest.fixture
def planes(work, store, owner):
    with SplitPlaneDaemon(store, work / "run", http_port=0) as server:
        yield SimpleNamespace(server=server, shield=DaemonClient(server.agent_url),
                              admin=DaemonClient(server.admin_url), policy=sign_policy(owner, POLICY))


@pytest.fixture
def providers(store):
    from ._providers import local_providers
    with local_providers(store.daemon_pubkey_hex) as mocks:
        yield mocks
