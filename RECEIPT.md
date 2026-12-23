# `valun-meta` Verification Receipt — Zero-Address Clearing, Credit & Spend-Physics Daemon (`C:\Users\fitzd\valun-meta-daemon`)

- **Date:** `2026-12-22`
- **Repository Root:** `C:\Users\fitzd\valun-meta-daemon`
- **Drive Mirror Drop:** `C:\Users\fitzd\Valun-Truth\SPRINT_DROPS\118_VALUN_META_DAEMON_RECEIPT.md`
- **Core Cryptographic & Clearing Dependency:** PyPI `valun-core==1.2.1` installed strictly inside project-local `.venv` (RFC 8785 JCS, `secp256k1` hedged Schnorr with `hmac.compare_digest` serialized point verification wrapper, bounded raw-DEFLATE `#proof=v1z.` receipts, `valun_core.ap2_bridge` ES256 SD-JWT verifier, exact integer `solve_canonical_circulation`)
- **Core Systems Engineering & Adversarial Test Authoring:** Delegated across 3 scoped waves to **Codex `gpt-6.3-astra`** under `workspace-write` isolation, followed by line-by-line architectural review and independent full cross-platform verification (Windows Python `3.14.7`, native WSL2 Linux Python `3.14.4`, and Node `v24.21.0`)
- **Custody, Dependency & Fail-Closed Invariants:**
  - **ZERO CUSTODY (`custody_held_micro == 0`, `leaked_micro == 0`)** — local signed vouchers, off-chain session tabs, and exact integer `USD_MICRO` (`$1.00 = 1,000,000`) residuals only; `0` L1 transactions per sub-cent call.
  - **ZERO External Web Frameworks & ZERO External npm Packages** — Python stdlib + `valun-core==1.2.1` only; Node `v24` stdlib only (`0` `dependencies` in `package.json`).
  - **Strictly Fail-Closed Defaults** — genesis `policy_seq = 0` enforces `per_tx_cap_micro = 0`, `daily_cap_micro = 0`, `max_calls_per_window = 0`, empty allowlists (`allowed_identities = []`, `allowed_domains = []`, `allowed_rails = []`), `seq_max = 2048`, and `E_MAINNET_BLOCKED` on mainnet settlement networks.

---

## 1. Architecture Delivered (5 Integrated Modules)

### Module 1 — Hardened Split-Plane WAL Core (`daemon/shield_wal.py`, `daemon/_valun_loader.py`, `daemon/jcs_strict.py`, `daemon/errors.py`)
1. **Control-Plane Isolation (`shield.sock` vs. `admin.sock`):**
   - On POSIX (`AF_UNIX`), creates the socket directory at mode `0700` (rejecting symlinks, junctions, owner mismatches, or permissive filesystems such as drvfs) and binds `admin.sock` and `shield.sock` under a locked `os.umask(0o177)` window so the kernel creates `admin.sock` atomically at mode `0600` (eliminating the `3–7 µs` `chmod` race window).
   - `shield.sock` (and its loopback HTTP agent plane on Windows / `--http-port`) unconditionally rejects `/v1/admin/*`, `/admin/*`, and `{"method": "set_policy"}` / `{"action": "set_policy"}` with HTTP `403 E_ADMIN_FORBIDDEN` (`leaked_micro: 0`) **even when carrying a valid owner Schnorr signature**.
   - Loopback TCP listeners strictly enforce peer IP `127.0.0.1`, single loopback `Host`, no `Origin`, and reject forwarding/proxy headers (`X-Forwarded-*`, `Forwarded`, `Via`, `X-Real-IP`, `CF-Connecting-IP`, `True-Client-IP`) with HTTP `403 E_LOOPBACK_ONLY`.
2. **Owner-Signed Policies & Constant-Time Point Verification:**
   - Canonical RFC 8785 JCS (`strict_jcs_bytes`) + `schnorr_verify_ct` (verifying `valun_core.schnorr` point math with `hmac.compare_digest(encode_point(lhs), encode_point(rhs))` on serialized 33-byte SEC1 bytes and requiring agreement with `valun_core.schnorr.schnorr_verify`).
   - Strict monotonic `policy_seq` persisted inside SQLite WAL `BEGIN IMMEDIATE` transactions (`E_POLICY_REPLAY` on stale/equal sequence; `E_POLICY_EXPIRED` on expired policy; `E_POLICY_SIGNATURE` on forged/tampered signature).
3. **Durability Toggle (`NORMAL` vs. `--sync-full`):**
   - Defaults to `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL` (`1`), `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=10000`.
   - CLI flag `--sync-full` (and `ShieldWalStore(..., sync_full=True)`) switches SQLite to `PRAGMA synchronous=FULL` (`2`) for power-loss durability.
4. **Zero-Recycle `seq` + `O(1)` 64-Bit `seen_mask`:**
   - Atomically allocates monotonic `seq` + budget reservation + rolling 24-hour `daily_spend_log` + idempotency record inside one `BEGIN IMMEDIATE` transaction. Failed downstream dispatches transition to `FAILED` without ever recycling `seq` or releasing encumbered cap.
   - Provider-side `verify_inbound_voucher` uses `advance_seen_mask(hwm_seq, seen_mask_u64, seq, seq_max=2048)` persisted as a canonical 16-char lowercase hex bitmask in `seen_windows` (avoiding SQLite signed int64 overflow on bit 63 `0x8000000000000001`), accepting full `32 → 1` and `64 → 1` reverse-order parallel arrivals while rejecting replays (`E_SEQ_REPLAY`), stale sequences (`E_SEQ_TOO_OLD`), and out-of-range sequences (`E_SEQ_OUT_OF_RANGE`).

### Module 2 — Velocity / Retry-Loop Breaker + Delivery `schema_sha256` Latch (`daemon/breakers.py`)
1. **Sliding-Window Velocity Limiter:** WAL-persisted per `(session_id, tool_name)` in `velocity_events` (`max_calls_per_window` over `velocity_window_sec`), surviving daemon restarts and rejecting bursts with HTTP `429 E_VELOCITY_LIMIT`.
2. **Content-Addressed Idempotency Gate:** Computes `action_ref = sha256("valun-meta/action-ref/1\0" || tool || "\0" || jcs(args) || "\0" || "<bucket_sec>:<bucket_idx>")`. Attempt #2+ within the bucket is rejected immediately with HTTP `409 E_RETRY_LOOP_DETECTED`, allocates `0` new `seq`, incurs `$0.00` incremental spend, increments persisted `retry_loops_killed`, and returns the cached `prior_receipt`.
3. **Response-Schema Verifier & Signed Delivery-Dispute Proof:** Pins `schema_sha256 = sha256("valun-meta/schema/1\0" || jcs(descriptor))`. Rejects pre-call schema drift (`E_SCHEMA_DRIFT`, `$0.00` spent) and validates post-call HTTP/MCP responses (rejecting empty bodies, malformed JSON, duplicate keys, missing required fields, wrong types, or mismatched `X-Valun-Schema-Sha256`). On post-call failure, persists and returns a Schnorr-signed `valun-delivery-dispute/1` proof verified via `verify_delivery_dispute_proof`.

### Module 3 — Multi-Protocol "One Layer Above" Adapters (`adapters/`)
1. **Zero-Address Identity Router (`adapters/identity_router.py`):** Accepts strictly `@handle`, `mcp://<fqdn>[/<path>]`, and `did:valun:<id>`. Explicitly rejects raw EVM (`0x...`), Bitcoin (`bc1...`/`tb1...`/`bcrt1...`/`1...`/`3...`), Lightning BOLT11 (`lnbc...`/`lntb...`/`lnbcrt...`), and Ergo (`9...`/`3W...`) addresses both as direct targets and recursively inside nested configs (`E_RAW_ADDRESS_FORBIDDEN`). Resolves identity → `USD_MICRO` + preferred rail (`x402`, `mpp`, `xmoney`, `ergo`, `btc`) + active credit line.
2. **Unified Dual HTTP 402 Interceptor (`adapters/http402_dual.py`, `adapters/_dispatch.py`):** Auto-detects `x402` V2 (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` across `exact`, `upto`, `batch`, and `valun-netted` schemes) and Stripe/Tempo `MPP` (`WWW-Authenticate: Payment` / `X-MPP-Challenge` → `Authorization: Payment` + `X-MPP-Session-Id` → `Payment-Receipt`, `charge` & `session` intents). Accumulates sub-cent `$0.0001–$0.05` calls into off-chain session tabs (`l1_settlements == 0` per call) and forbids redirects on payment hops.
3. **Stateless `MCP 2026-07-28` Bridge (`adapters/mcp_stateless.py`):** Dispatches direct JSON-RPC `tools/call` with `MCP-Protocol-Version: 2026-07-28`, `Mcp-Method`, `Mcp-Name`, `X-Valun-Tab-Id`, `X-Valun-Seq`, `X-Valun-Schema-Sha256`, and `X-Valun-Voucher` with **zero legacy `initialize` session handshake required**, optional `tools/list` preflight schema pin check, and full post-call delivery latch.
4. **`AP2 v0.2` Open Payment Mandate Compiler (`adapters/ap2_mandate.py`):** Uses `valun_core.ap2_bridge.verify_ap2_sd_jwt` (real NIST P-256 `ES256` + RFC 9901 `_sd` SHA-256 disclosure verification) enforcing `vct == "mandate.payment.open.1"`, active timestamps, exact integer `USD_MICRO` conversion, and non-wildcard / zero-address merchant constraints. Emits an **unsigned** `admin.sock` `valun-meta-policy/1` draft (`signed: false`, `requires_owner_signature: true`) that cannot be activated until signed by the owner's `secp256k1` Schnorr key.

### Module 4 — CLI, ~10-Line JS Wrapper & Dichroic Morning Receipt (`cli/valun_meta.py`, `sdk/meta_fetch.mjs`, `daemon/receipts.py`)
1. **Python CLI (`cli/valun_meta.py`, entry point `valun-meta`):** Provides `valun-meta start [--sync-full]`, `valun-meta wrap` (both direct identity invocation and guarded subprocess execution exporting `VALUN_META_SOCK`/`VALUN_META_URL` + `VALUN_META_ZERO_ADDRESS=1`), `valun-meta status`, and `valun-meta receipt`.
2. **Zero-Dependency JS SDK (`sdk/meta_fetch.mjs` + `sdk/meta_core.mjs`):** Clean 13-line `createValunMetaFetch(...)` wrapper enforcing zero-address targeting, RFC 8785 UTF-16 key ordering, Unix socket or direct IPv4 loopback daemon transport, dual `x402` V2 / `MPP` 402 negotiation, stateless `MCP 2026-07-28`, cached retry return on `E_RETRY_LOOP_DETECTED`, and fail-closed cap/delivery checks.
3. **Offline `#proof=v1z.` Bundle & Dichroic Obsidian Morning Receipt (`daemon/receipts.py`):** Emits canonical compressed `#proof=v1z.` bundles verified `100%` offline (`zero_rpc: true`, rejecting `?proof=` query leaks, 1-byte mutations, and invariant violations) plus self-contained Dichroic Obsidian SVG & HTML receipts (`#040509` void, `rgba(10, 12, 18, 0.74)` smoked glass + `backdrop-filter: blur(18px) saturate(145%)`, `#2EE6D6`/`#7B61FF`/`#FF4D9D`/`#FF914D` spectral lines, `#FFFFFF` pure-white `Δ = 0` equilibrium halo, strict zero-CDN CSP and HTML escaping) showing sub-cent calls cleared, retry loops killed, rogue spends blocked, `$0.00` leaked, `$0.00` custody, and exact net residual by rail.

---

## 2. Automated Verification & Adversarial Suite Summary

| Gate | Environment & Command | Result | Exact Measured Output |
| :--- | :--- | :---: | :--- |
| **Suite 1–3 Full Python Verification (Windows)** | Python `3.14.7`, `pytest 9.2.0` (`.\.venv\Scripts\python.exe -B -m pytest -v`) | **PASS** | **`19/19` passed, `0` failed, `0` skipped** (`62.57s`) |
| **Suite 1–3 Full Python Verification (Native Linux WSL2)** | WSL2 Ubuntu Python `3.14.4`, `pytest 9.0.2` (`python3 -B -m pytest -v`) | **PASS** | **`19/19` passed, `0` failed, `0` skipped** (`59.73s`) — real kernel `SIGKILL` (`kill -9`) + real `AF_UNIX` `0o700` dir / `0o600` `admin.sock` + live tight-loop `lstat` `umask 0o177` race watcher |
| **Suite 1 (`SIGKILL` 16 × 10 Chaos Torture)** | `tests/test_suite1_sigkill_wal.py` (Win `TerminateProcess` + WSL2 `SIGKILL`) | **PASS** | **`160`** concurrent worker launches across **`10`** kill cycles (`40` mid-flight worker kills + `10` live daemon kills) — **`0`** DB corruption (`PRAGMA integrity_check == ok`, `quick_check == ok`, `foreign_key_check == []`), **`0`** duplicate/recycled seqs (`490/490` strictly monotonic `1..490`), **`0`** cap overruns (`50,000 <= 50,000` `USD_MICRO`), `$0.00` leaked, `$0.00` custody |
| **Suite 2 (Multi-Protocol Zero-Address E2E)** | `tests/test_suite2_multiprotocol_e2e.py` (Win + WSL2) | **PASS** | Single agent calling 3 real local mock endpoints (`x402` V2 `exact` + `upto`, `MPP` `session`, stateless `MCP 2026-07-28` with `0` `initialize` calls) by identity only (`0` raw addresses), `6` sub-cent calls cleared (`0` L1 settlements), retry storm blocked on call #2 (`4/4` retries killed, `$0.00` incremental spend, cached `prior_receipt`), **`$4,200` (`4,200,000,000` `USD_MICRO`) cap breach blocked (`E_PER_TX_CAP`, `$0.00` leaked)**, `#proof=v1z.` verified offline (`zero_rpc: true`, 1-byte tamper + `?proof=` rejected), Dichroic Obsidian SVG & HTML tokens + exact per-rail residuals verified |
| **Suite 3 (`AP2 v0.2` & Schema Tamper)** | `tests/test_suite3_ap2_schema_tamper.py` (Win + WSL2) | **PASS** | Valid ES256 `mandate.payment.open.1` SD-JWT compiled to unsigned `admin.sock` draft (rejected unsigned → accepted owner-signed); expired, `nbf`, tampered `_sd`, wrong `vct`, bad ES256 sig, wildcard/raw-address mandates rejected; forged/replayed `set_policy` & `shield.sock` admin attempts rejected (`403 E_ADMIN_FORBIDDEN`); pre-call `E_SCHEMA_DRIFT` (`$0.00` spent) & post-call garbage/mutated schema logged & verified signed `valun-delivery-dispute/1` proofs; velocity limiter persistence verified across restart |
| **Node SDK E2E & Adversarial Suite** | Node `v24.21.0` (`node --test sdk/test_meta_fetch.mjs`) | **PASS** | **`4/4` passed, `0` failed, `0` skipped** (`2,440 ms`) — live spawned `valun-meta` daemon + 3 mock servers (`x402` V2, `MPP`, stateless `MCP`), `403 E_ADMIN_FORBIDDEN` on `shield`, zero-address rejection, RFC 8785 UTF-16 key ordering, retry block on call #2, `$4,200` cap breach (`$0.00` leaked), and signed delivery-dispute proof |
| **Anti-Custody & Dependency Lint** | `.\.venv\Scripts\python.exe -B scripts\anti_custody_lint.py` | **PASS** | `0` prohibited web frameworks/HTTP clients, `0` custodial pools/secrets, `0` external npm deps, `pyproject.toml` pinned strictly to `valun-core==1.2.1` |
| **Valun Canon Originality & Voice Lint** | `python -B C:\Users\fitzd\valun-canon\scripts\canon_lint.py` | **PASS** | **`0`** verbatim 8-gram overlaps against `5,762` quarantined 8-grams, **`0`** banned custodial/hype terms across source files, `README.md`, and `RECEIPT.md` |
| **Bytecode & Workspace Hygiene** | Full scan outside `.venv` / `.pytest_cache` | **PASS** | **`0`** `.pyc`/`.pyo` files, **`0`** stray `tmp*` dirs or runtime `.db`/`.sock`/`.key` artifacts in checkout |

### Breakdown of `19` Passing `pytest` Tests (Identical `19/19`, `0` Skipped on Both Windows and WSL2 Linux)

| Test Module | Tests | Coverage Scope |
| :--- | :---: | :--- |
| `tests/test_suite1_sigkill_wal.py` | `8` | `16 × 10` `SIGKILL` / `TerminateProcess` WAL crash torture (`NORMAL` & `FULL`), split-plane `shield.sock` `403 E_ADMIN_FORBIDDEN` & `admin.sock` `0600` in `0700` dir (`umask 0o177` live race watcher on Linux + syscall-order checks), genesis fail-closed defaults & `schnorr_verify_ct`, zero-recycle `seq` + `32 → 1` & `64 → 1` `seen_mask` reverse-order windows + reference-set fuzz check, strict JCS wire & `action_ref` |
| `tests/test_suite2_multiprotocol_e2e.py` | `5` | 3-protocol zero-address E2E (`x402` V2 `exact`/`upto` + `MPP` session + stateless `MCP 2026-07-28` with `0` `initialize` calls) + retry storm blocked on call #2 + `$4,200` breach (`$0.00` leaked) + CLI `status`/`receipt` + `#proof=v1z.` offline verify + Dichroic SVG/HTML, raw-address & mainnet guards, challenge parsing & `valun-meta wrap`, HTTP failure non-recycling & XSS escaping, atomic cross-rail credit line & batch tab cap |
| `tests/test_suite3_ap2_schema_tamper.py` | `6` | `AP2 v0.2` ES256 SD-JWT open mandate compile → unsigned reject → owner sign → apply, full adversarial `AP2` rejection matrix, forged/tampered/replayed `set_policy` & kill-switch freeze, pre-call `E_SCHEMA_DRIFT` & post-call signed `valun-delivery-dispute/1` proofs, delivery latch edge cases (empty/malformed/duplicate-key/wrong-type/header-drift), WAL-persisted velocity breaker across restarts |

---

## 3. Strict Read-Only Repository Isolation Proof (SHA-256 Tree Match)

All four sibling repositories were cryptographically hashed before Wave 1 and re-hashed after all tests and linters completed — **`0` bytes modified across `29,992` read-only files**:

| Read-Only Repository | File Count | Total Bytes | Pre- & Post-Build Tree SHA-256 | Match |
| :--- | ---: | ---: | :--- | :---: |
| `C:\Users\fitzd\valun-v121-final-seal` | `1,757 / 1,757` | `310,569,731` | `28bd5b71549274f18f3363231d4f02ad08f10fe63edb3bfb2a49d0cdf935b53a` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\bindvalun-x` | `82 / 82` | `8,364,025` | `b2beac9a3587004b4dceaaf3813f8dd228adbe6061cbdc14a560bdf206db33f7` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\valun-studio` | `28,105 / 28,105` | `2,532,770,106` | `a46f7f77a107db79bae0f8d8c3ba924ee8d4841b1eb45d4afef0f76ac71bd464` | **100% IDENTICAL (`0 B` Δ)** |
| `C:\Users\fitzd\www-v7-dichroic` | `58 / 58` | `10,697,783` | `00cfb490140db33f7dc5d5a77dfc9082ed39cdc2d6da5d7315b54b03c72dd475` | **100% IDENTICAL (`0 B` Δ)** |

---

## 4. Architecture Inventory (`C:\Users\fitzd\valun-meta-daemon`)

- **`daemon/`** — [_valun_loader.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/_valun_loader.py) (`3,006 B`), [errors.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/errors.py) (`1,807 B`), [jcs_strict.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/jcs_strict.py) (`4,436 B`), [breakers.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/breakers.py) (`15,372 B`), [shield_wal.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/shield_wal.py) (`58,127 B`), [receipts.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/receipts.py) (`11,159 B`), [__init__.py](file:///C:/Users/fitzd/valun-meta-daemon/daemon/__init__.py) (`568 B`)
- **`adapters/`** — [identity_router.py](file:///C:/Users/fitzd/valun-meta-daemon/adapters/identity_router.py) (`7,086 B`), [http402_dual.py](file:///C:/Users/fitzd/valun-meta-daemon/adapters/http402_dual.py) (`9,879 B`), [mcp_stateless.py](file:///C:/Users/fitzd/valun-meta-daemon/adapters/mcp_stateless.py) (`3,417 B`), [ap2_mandate.py](file:///C:/Users/fitzd/valun-meta-daemon/adapters/ap2_mandate.py) (`6,609 B`), [_dispatch.py](file:///C:/Users/fitzd/valun-meta-daemon/adapters/_dispatch.py) (`6,708 B`), [__init__.py](file:///C:/Users/fitzd/valun-meta-daemon/adapters/__init__.py) (`96 B`)
- **`cli/`** — [valun_meta.py](file:///C:/Users/fitzd/valun-meta-daemon/cli/valun_meta.py) (`9,910 B`), [__init__.py](file:///C:/Users/fitzd/valun-meta-daemon/cli/__init__.py) (`75 B`)
- **`sdk/`** — [meta_fetch.mjs](file:///C:/Users/fitzd/valun-meta-daemon/sdk/meta_fetch.mjs) (`557 B`, 13 lines), [meta_core.mjs](file:///C:/Users/fitzd/valun-meta-daemon/sdk/meta_core.mjs) (`20,590 B`), [test_meta_fetch.mjs](file:///C:/Users/fitzd/valun-meta-daemon/sdk/test_meta_fetch.mjs) (`14,286 B`)
- **`tests/`** — [test_suite1_sigkill_wal.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/test_suite1_sigkill_wal.py) (`19,596 B`), [test_suite2_multiprotocol_e2e.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/test_suite2_multiprotocol_e2e.py) (`13,045 B`), [test_suite3_ap2_schema_tamper.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/test_suite3_ap2_schema_tamper.py) (`12,839 B`), [conftest.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/conftest.py), [_harness.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/_harness.py), [_providers.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/_providers.py), [_workers.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/_workers.py), [_node.py](file:///C:/Users/fitzd/valun-meta-daemon/tests/_node.py)
- **`scripts/` & Root** — [anti_custody_lint.py](file:///C:/Users/fitzd/valun-meta-daemon/scripts/anti_custody_lint.py) (`4,177 B`), [pyproject.toml](file:///C:/Users/fitzd/valun-meta-daemon/pyproject.toml), [package.json](file:///C:/Users/fitzd/valun-meta-daemon/package.json), [README.md](file:///C:/Users/fitzd/valun-meta-daemon/README.md), [RECEIPT.md](file:///C:/Users/fitzd/valun-meta-daemon/RECEIPT.md)

---

## 5. Quick Reproduce Commands

```powershell
# 1. Windows Python 3.14.7 adversarial suites (19/19 passed, 0 skipped)
Set-Location C:\Users\fitzd\valun-meta-daemon
.\.venv\Scripts\python.exe -B -m pytest -v

# 2. WSL2 Linux real SIGKILL & AF_UNIX 0700/0600 verification (19/19 passed, 0 skipped)
wsl -d Ubuntu -- bash -c 'cd /mnt/c/Users/fitzd/valun-meta-daemon && python3 -B -m pytest -v'

# 3. Node v24.21.0 zero-dependency SDK E2E suite (4/4 passed, 0 skipped)
node --test sdk/test_meta_fetch.mjs

# 4. Anti-custody & Valun canon linters (0 violations)
.\.venv\Scripts\python.exe -B scripts\anti_custody_lint.py
.\.venv\Scripts\python.exe -B C:\Users\fitzd\valun-canon\scripts\canon_lint.py README.md RECEIPT.md
```
