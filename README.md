# Valun Meta Daemon

A local SQLite WAL records reservations, signed vouchers, delivery disputes and clearing receipts. All amounts are integer `USD_MICRO`. One dollar is 1,000,000 units. Each session sequence is consumed once. A failed wire attempt still counts toward exposure. Only committed calls enter clearing. The adapters do no L1 settlement.

## Start and connect

Use Python 3.12+ with `valun-core==1.2.1` and Node 24. The Python console entry point is `valun-meta`. In a source checkout use `.venv\Scripts\python.exe -B -m cli.valun_meta` in its place.

```powershell
.\.venv\Scripts\python.exe -B -m cli.valun_meta start --data-dir .\out\data --sock-dir .\out\run --transport tcp --owner-pubkey-hex $env:VALUN_OWNER_PUBKEY_HEX
```

Use the compressed owner public key for a separately held owner signer. The optional `--owner-key-file` accepts a 32-byte secret or its hex encoding. If neither option is given on first start, the CLI generates a separate local `owner.key` in the data directory. Keep that file private. The daemon signer persists in `daemon.key`. POSIX secret files use mode 0600.

The first stdout line gives the endpoints and public keys. For TCP set `VALUN_META_URL` to `agent_url`. For Unix set `VALUN_META_SOCK` to the shield socket path. Keep `admin_url` with the owner. Genesis caps are zero. Spending requires a signed policy on the admin plane.

On POSIX the daemon creates its socket directory with mode 0700. If the directory already exists, it must belong to the caller and have mode 0700. Use a native Linux filesystem for WSL sockets and databases.

```powershell
.\.venv\Scripts\python.exe -B -m cli.valun_meta status
.\.venv\Scripts\python.exe -B -m cli.valun_meta wrap --session-id morning --routes-file routes.json --identity '@shop' --tool read --args '{}'
.\.venv\Scripts\python.exe -B -m cli.valun_meta wrap --session-id morning -- node agent.mjs
.\.venv\Scripts\python.exe -B -m cli.valun_meta receipt --session-id morning --out-svg morning.svg --out-html morning.html --out-proof morning.json
```

Subprocess mode passes the shield endpoint, `VALUN_META_SESSION_ID` and `VALUN_META_ZERO_ADDRESS=1`. The child must use the SDK or shield API to guard its calls.

## Route file and SDK

The CLI and SDK both accept a JSON array of routes. Use a matching HTTPS provider domain or an explicit loopback test endpoint. Public MCP identities require a DNS name. A local `mcp://localhost` identity also needs `local_test: true`.

```json
[
  {
    "identity": "@shop",
    "domain": "shop.example",
    "endpoint_url": "https://shop.example/read",
    "preferred_rail": "x402",
    "fallback_rails": ["mpp"],
    "credit_line_micro": 50000,
    "response_schema": {"type": "object", "required": ["n"], "properties": {"n": {"type": "integer"}}}
  }
]
```

For HTTP 402 the client derives a pin from the response schema unless `pinned_schema_sha256` is supplied. For an MCP route set `protocol` to `mcp` and supply `amount_micro`. To check the tool before reserving, set `preflight` to true and pin the entire descriptor using `daemon.breakers.compute_schema_sha256`. Paid responses must echo `X-Valun-Schema-Sha256`. A missing or mismatched header fails delivery.

```js
import { createValunMetaFetch } from './sdk/meta_fetch.mjs';
import routes from './routes.json' with { type: 'json' };

const call = createValunMetaFetch({ routes, sessionId: 'morning' });
const result = await call('@shop', { toolName: 'read', args: { n: 1 } });
console.log(result.cached ? result.prior_receipt : result.receipt);
```

Schema pins use RFC 8785 UTF-16 property ordering recursively. Regenerate pins for descriptors where supplementary Unicode keys sort differently under code point ordering.

The SDK also accepts explicit `daemonUrl` or `socketPath` options. The JavaScript path rejects unsafe integers. Both clients use the same tab ID for a given session, identity and rail. The daemon checks the route credit limit across all rails for that identity in the session.

## Mandates and evidence

`compile_ap2_open_mandate` verifies the issuer and disclosures, then returns an unsigned draft. The owner reviews the policy and signs it with `sign_policy(owner_kp, draft["policy_draft"])` before calling `DaemonClient(admin_url).set_policy(signed)`. The shield checks the identity and domain lists independently. An empty list grants no access. Opting into a wildcard mandate never creates a wildcard policy grant.

The compatibility field `mandate_binding_sha256` and signed `mandate_ref` both store the hex output of `canonical_binding_digest()`. Valun Core 1.2.1 computes that binding with BLAKE2b-256.

Verify exported evidence locally with the daemon public key saved at startup. Without a pin, verification authenticates the signature against the key in the bundle alone.

```python
import json
from pathlib import Path
from daemon.receipts import verify_session_proof_offline

receipt = json.loads(Path("morning.json").read_bytes())
verified = verify_session_proof_offline(
    receipt["proof_fragment"], expected_daemon_pubkey_hex=daemon_pubkey_hex
)
print(verified["payload"])
```

Omit `--session-id` for all sessions. Offline CLI reads use `--db` with `--owner-pubkey-hex`. Offline signing also needs `--daemon-key-file`. The offline verifier makes zero RPC calls. Share proof URLs only with the proof after `#proof=`.

## Local checks

```powershell
.\.venv\Scripts\python.exe -B -m pytest -v
node --test sdk/test_meta_fetch.mjs
.\.venv\Scripts\python.exe -B scripts\anti_custody_lint.py
```

Run `python3 -B -m pytest -v` from the checkout in WSL2. The Python suites use native temporary storage under `/tmp` on Linux and the user temp directory on Windows. The WAL test launches 16 concurrent writers in each of ten crash cycles.

The Node suite starts the CLI and three local providers. It uses the Windows virtual environment or `python3` on Linux by default. Set `PYTHON` to select another interpreter with the pinned runtime. Where the Node test runner cannot create its isolation process, use `node --test --test-isolation=none sdk/test_meta_fetch.mjs`. The live daemon still runs in a separate process.
