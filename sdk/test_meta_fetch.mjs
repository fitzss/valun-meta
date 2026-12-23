import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { canonical } from './meta_core.mjs';
import { createValunMetaFetch, assertZeroAddressTarget, detect402Protocol, ValunMetaFetchError } from './meta_fetch.mjs';

const x402 = '@x402_node', mpp = 'did:valun:mpp-node', mcp = 'mcp://node.valun.test/quote';
const python = process.env.PYTHON || (process.platform === 'win32' ? '.venv/Scripts/python.exe' : 'python3');
const domain = 'node.valun.test';
const error = code => ({ name: 'ValunMetaFetchError', code, leaked_micro: 0 });
const encode = (v, format = 'base64') => Buffer.from(JSON.stringify(v)).toString(format);
const decode = (s, format = 'base64') => JSON.parse(Buffer.from(s, format));

test('identity-only configuration rejects addresses in targets and nested values', () => {
  for (const raw of ['0x' + 'F'.repeat(40), '9' + 'A'.repeat(48), '3W' + 'B'.repeat(50),
    '1' + 'a'.repeat(30), '3' + 'x'.repeat(30), 'lnbc' + '1'.repeat(60), 'bc1' + 'x'.repeat(39),
    'tb1' + 'q'.repeat(39), 'lntb' + 'z'.repeat(60)]) {
    assert.throws(() => assertZeroAddressTarget(raw), error('E_RAW_ADDRESS_FORBIDDEN'));
    assert.throws(() => createValunMetaFetch({ daemonUrl: 'http://localhost',
      routes: { [x402]: { metadata: [{ pay: raw }] } } }), error('E_RAW_ADDRESS_FORBIDDEN'));
  }
  assert.equal(assertZeroAddressTarget('@SHOP'), '@shop');
  assert.equal(assertZeroAddressTarget('mcp://Shop.example/T'), 'mcp://shop.example/T');
  assert.equal(assertZeroAddressTarget(mpp), mpp);
  for (const id of ['mcp://localhost', 'mcp://1.2.3.4', 'mcp://user@example.org', '@a']) {
    assert.throws(() => assertZeroAddressTarget(id), error('E_IDENTITY_DENIED'));
  }
});

test('RFC 8785 orders raw UTF-16 units recursively, including numeric keys', () => {
  const value = { '\ue000': 1, '😀': 2, '€': 3, '2': 4, '10': 5, '\r': 6 };
  const expected = '{"\\r":6,"10":5,"2":4,"€":3,"😀":2,"\ue000":1}';
  assert.equal(canonical(value), expected);
  assert.equal(canonical([value]), '[' + expected + ']');
  for (const invalid of ['\ud800', Number.MAX_SAFE_INTEGER + 1, 1.5]) {
    assert.throws(() => canonical({ invalid }), error('E_JSON_FORMAT'));
  }
});

test('loopback daemon, network restrictions and unambiguous 402 negotiation', () => {
  for (const daemonUrl of ['http://localhost.example', 'http://127.1', 'http://user@127.0.0.1',
    'http://127.0.0.1:8080/admin', 'https://localhost', 'http://127.0.0.1:8080?test']) {
    assert.throws(() => createValunMetaFetch({ daemonUrl }), error('E_LOOPBACK_ONLY'));
  }
  for (const settlementNetwork of ['mainnet', 'eip155:1', 'bip122:000000000019d6689c085ae165831e93']) {
    assert.throws(() => createValunMetaFetch({ daemonUrl: 'http://localhost',
      routes: [{ identity: x402, domain, endpointUrl: 'https://' + domain, settlementNetwork }] }),
    error('E_MAINNET_BLOCKED'));
  }
  assert.equal(detect402Protocol({ 'Payment-Required': 'x' }), 'x402');
  assert.equal(detect402Protocol({ 'WWW-Authenticate': 'payMENT id="y"' }), 'mpp');
  assert.equal(detect402Protocol({ 'X-MPP-Challenge': 'z' }), 'mpp');
  for (const h of [{}, { 'PAYMENT-REQUIRED': 'x', 'x-mpp-challenge': 'y' }]) {
    assert.throws(() => detect402Protocol(h), error('E_HTTP402_INVALID'));
  }
});

async function read(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks));
}

async function listen(t, handle) {
  const failures = [];
  const server = http.createServer(async (req, res) => {
    try {
      await handle(req, res, await read(req));
    } catch (err) {
      failures.push(err);
      res.writeHead(500).end();
    }
  });
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    if (failures.length) throw failures[0];
  });
  return server.address().port;
}

function api(base, path, body) {
  return new Promise((resolve, reject) => {
    const data = body && JSON.stringify(body);
    const req = http.request(base + path, { method: data ? 'POST' : 'GET', agent: false,
      headers: data ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } : {} },
    res => read(res).then(json => resolve([res.statusCode, json]), reject));
    req.setTimeout(10000, () => req.destroy(new Error('Local daemon timeout')));
    req.on('error', reject).end(data);
  });
}

async function withDaemon(t, run) {
  // The Python fixture owns TemporaryDirectory and signing. Node owns the CLI process.
  const ready = Promise.withResolvers();
  let daemon, closed, finish, config, evidence;
  const port = await listen(t, (req, res, body) => {
    if (req.url === '/start') {
      config = body;
      daemon = spawn(python, ['-B', 'cli/valun_meta.py', 'start', '--transport', 'tcp',
        '--data-dir', body.data, '--sock-dir', body.run, '--owner-pubkey-hex', body.policy.owner_pubkey_hex],
      { stdio: ['ignore', 'ignore', 'inherit'], windowsHide: true });
      daemon.on('error', ready.reject);
      closed = new Promise(resolve => daemon.once('close', resolve));
      closed.then(() => ready.reject(new Error('CLI stopped before startup')));
      res.end('{}');
    } else {
      assert.equal(req.url, '/ready');
      finish = res;
      ready.resolve(body);
    }
  });
  const fixture = spawn(python, ['-B', '-m', 'tests._node', String(port)],
    { stdio: ['ignore', 'ignore', 'inherit'], windowsHide: true });
  fixture.on('error', ready.reject);
  const cleaned = new Promise(resolve => fixture.once('close', resolve));
  cleaned.then(() => ready.reject(new Error('Python fixture failed during startup')));
  try {
    const endpoints = await ready.promise;
    evidence = await run({ ...config, ...endpoints });
  } finally {
    daemon?.kill();
    await closed;
    finish?.end(JSON.stringify(evidence ?? null));
    assert.equal(await cleaned, 0, 'temporary directory cleanup and offline proof verification');
  }
}

function paidHeaders(h, voucher, identity, amount, signer) {
  assert.equal(voucher.schema, 'valun-meta-voucher/1');
  assert.equal(voucher.daemon_pubkey_hex, signer);
  assert.equal(voucher.identity, identity);
  assert.equal(voucher.amount_micro, amount);
  assert.equal(voucher.session_id, 'node');
  assert.match(voucher.signature_hex, /^[0-9a-f]{130}$/);
  assert.match(h['x-valun-tab-id'], /^[0-9a-f]{64}$/);
  assert.equal(h['x-valun-tab-id'], voucher.tab_id);
  assert.equal(h['x-valun-seq'], String(voucher.seq));
  assert.equal(h['x-valun-schema-sha256'], voucher.expected_schema_sha256);
  return { 'X-Valun-Schema-Sha256': voucher.expected_schema_sha256 };
}

async function providers(t, tool, pin, signer) {
  const hits = { x402: 0, mpp: 0, mcp: [] };
  const xPort = await listen(t, (req, res) => {
    hits.x402++;
    const h = req.headers;
    const amount = req.url === '/cap' ? 4_200_000_000 : 2500;
    if (!h['payment-signature']) {
      const quote = { x402Version: 2, resource: { url: 'http://' + h.host + req.url },
        accepts: [{ scheme: 'exact', amount: String(amount), asset: 'USD_MICRO', network: 'offline',
          extra: { quoteId: 'q1', tabSupported: true, maxBatchMicro: 50000 } }] };
      return res.writeHead(402, { 'PAYMENT-REQUIRED': encode(quote) }).end();
    }
    const payment = decode(h['payment-signature']);
    assert.equal(payment.scheme, 'exact');
    assert.equal(payment.x402Version, 2);
    assert.equal(payment.tabId, h['x-valun-tab-id']);
    const fields = paidHeaders(h, payment.voucher, x402, amount, signer);
    if (req.url === '/redirect') return res.writeHead(307, { Location: '/other' }).end();
    res.writeHead(200, { ...fields, 'PAYMENT-RESPONSE': encode({ success: true, x402Version: 2 }) });
    res.end('{"n":1}');
  });
  const mppPort = await listen(t, (req, res) => {
    hits.mpp++;
    const h = req.headers;
    if (!h.authorization) {
      const challenge = { id: 'c1', realm: domain, method: 'tempo',
        intent: req.url === '/charge' ? 'charge' : 'session',
        request: encode({ currency: 'USD_MICRO', amount: '4000' }, 'base64url') };
      const params = Object.entries(challenge).map(([k, v]) => k + '="' + v + '"').join(', ');
      return res.writeHead(402, { 'WWW-Authenticate': 'Payment ' + params,
        'X-MPP-Challenge': encode(challenge, 'base64url') }).end();
    }
    assert.match(h.authorization, /^Payment /);
    const p = decode(h.authorization.split(' ')[1], 'base64url');
    assert.equal(p.session_tab_id, h['x-mpp-session-id']);
    assert.equal(p.session_tab_id, h['x-valun-tab-id']);
    assert.equal(p.challenge_id, 'c1');
    const fields = paidHeaders(h, p.voucher, mpp, 4000, signer);
    const receipt = encode({ status: 'success', challengeId: 'c1', cumulative_micro: p.cumulative_micro }, 'base64url');
    res.writeHead(200, { ...fields, 'Payment-Receipt': receipt }).end('{"n":1}');
  });
  const mcpPort = await listen(t, (req, res, frame) => {
    const h = req.headers;
    hits.mcp.push(frame.method);
    assert.equal(h['mcp-protocol-version'], '2026-07-28');
    assert.equal(h['mcp-method'], frame.method);
    assert.equal(h['mcp-session-id'], undefined);
    const response = result => JSON.stringify({ jsonrpc: '2.0', id: frame.id, result });
    if (frame.method === 'tools/list') return res.end(response({ tools: [tool] }));
    assert.equal(frame.method, 'tools/call');
    assert.equal(h['mcp-name'], 'quote');
    assert.equal(h['x-valun-schema-sha256'], pin);
    const v = decode(h['x-valun-voucher']);
    assert.equal(v.seq, frame.id);
    const fields = paidHeaders(h, v, mcp, 1500, signer);
    const { fault } = frame.params.arguments;
    if (fault === 'pin') fields['X-Valun-Schema-Sha256'] = '0'.repeat(64);
    res.writeHead(200, fields).end(fault === 'json' ? '{not-json' : response({ structuredContent: { n: 1 } }));
  });
  const route = (identity, preferredRail, port) => ({ identity, domain, preferredRail,
    endpointUrl: 'http://127.0.0.1:' + port + '/', creditLineMicro: 50_000, responseSchema: tool.outputSchema });
  const routes = [route(x402, 'x402', xPort), route(mpp, 'mpp', mppPort),
    { ...route(mcp, 'xmoney', mcpPort), amountMicro: 1500, pinnedSchemaSha256: pin }];
  return { routes, hits, mppPort };
}

test('live CLI, split planes, three providers, retry storm, cap and signed disputes', async t => {
  await withDaemon(t, async ({ agent_url, admin_url, policy, tool, pin }) => {
    const path = '/v1/admin/set_policy';
    const [blocked, errorBody] = await api(agent_url, path, policy);
    assert.equal(blocked, 403);
    assert.equal(errorBody.error_code, 'E_ADMIN_FORBIDDEN');
    assert.equal(errorBody.leaked_micro, 0);
    const status = async () => {
      const [code, result] = await api(agent_url, '/v1/status');
      assert.equal(code, 200);
      return result;
    };
    const genesis = await status();
    assert.equal(genesis.policy_seq, 0);
    const [ok, applied] = await api(admin_url, path, policy);
    assert.equal(ok, 200);
    assert.equal(applied.policy_seq, 1);
    const { routes, hits, mppPort } = await providers(t, tool, pin, genesis.daemon_pubkey_hex);
    const fetch = createValunMetaFetch({ daemonUrl: agent_url, sessionId: 'node', routes });
    const call = (id, n, opts) => fetch(id, { toolName: 'quote', args: { n }, ...opts });
    const first = await call(x402, 1);
    const session = await call(mpp, 2);
    const charge = await call(mpp, 3, { path: '/charge' });
    assert.equal(charge.cumulative_micro, 8000);
    assert.equal(charge.tab_id, session.tab_id);
    const quote = await call(mcp, 4, { preflight: true });
    assert.deepEqual(quote.result, { n: 1 });
    const cleared = [first, session, charge, quote];
    assert.deepEqual(cleared.map(r => r.amount_micro), [2500, 4000, 4000, 1500]);
    assert.deepEqual(cleared.map(r => r.seq), [1, 2, 3, 4]);
    for (const r of cleared) {
      assert.equal(r.status, 'COMMITTED');
      assert.equal(r.l1_settlements, 0);
    }
    for (let attempt = 2; attempt <= 5; attempt++) {
      const retry = await call(mcp, 4);
      assert.equal(retry.error_code, 'E_RETRY_LOOP_DETECTED');
      assert.equal(retry.cached, true);
      assert.deepEqual(retry.prior_receipt, quote.receipt);
      assert.equal(retry.incremental_spend_micro, 0);
      assert.equal((await status()).retry_loops_killed, attempt - 1);
    }
    assert.deepEqual(hits, { x402: 2, mpp: 4, mcp: ['tools/list', 'tools/call'] });
    let denial;
    await assert.rejects(call(x402, 5, { path: '/cap' }), err => {
      assert.ok(err instanceof ValunMetaFetchError);
      assert.equal(err.code, 'E_PER_TX_CAP');
      assert.equal(err.leaked_micro, 0);
      denial = err.details.denial_receipt;
      assert.equal(denial.amount_micro, 4_200_000_000);
      return true;
    });
    assert.equal(hits.x402, 3);
    assert.equal((await status()).daily_spent_micro, 12000);
    await assert.rejects(call(x402, 6, { path: '/redirect' }), error('E_HTTP402_INVALID'));
    const proofs = [];
    for (const fault of ['json', 'pin']) {
      await assert.rejects(call(mcp, 7, { args: { fault } }), err => {
        assert.ok(err instanceof ValunMetaFetchError);
        assert.equal(err.code, 'E_DELIVERY_SCHEMA_MISMATCH');
        const proof = err.details.dispute_proof;
        assert.equal(proof.schema, 'valun-delivery-dispute/1');
        assert.equal(proof.daemon_pubkey_hex, genesis.daemon_pubkey_hex);
        assert.match(proof.signature_hex, /^[a-f0-9]{130}$/);
        proofs.push(proof);
        return true;
      });
      assert.equal((await status()).delivery_disputes_count, proofs.length);
    }
    const [, summary] = await api(agent_url, '/v1/session?session_id=node');
    assert.equal(summary.next_seq, 8);
    assert.equal(summary.calls_failed, 3);
    assert.equal(summary.calls_cleared, 4);
    assert.equal(summary.rogue_spends_blocked, 1);
    assert.equal(summary.leaked_micro, 0);
    assert.equal(summary.custody_held_micro, 0);
    assert.deepEqual(hits.mcp, ['tools/list', 'tools/call', 'tools/call', 'tools/call']);
    return { proofs, denial, mppPort, tab: session.tab_id };
  });
});
