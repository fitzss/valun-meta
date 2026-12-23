import http from 'node:http';
import https from 'node:https';
import { createHash } from 'node:crypto';
import { URL } from 'node:url';

export class ValunMetaFetchError extends Error {
  constructor(code, message, details, status) {
    super(message);
    this.name = 'ValunMetaFetchError';
    this.code = this.error_code = code;
    this.details = details;
    this.status = status;
    this.leaked_micro = this.custody_held_micro = 0;
  }
}

const fail = (code, message) => { throw new ValunMetaFetchError(code, message); };
const invalid = () => fail('E_HTTP402_INVALID', 'Malformed or ambiguous payment frame');
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const text = v => typeof v === 'string' && /^[!-~]{1,512}$/.test(v);
const hash = value => createHash('sha256').update(value).digest('hex');
const digest = s => typeof s === 'string' && /^[a-f0-9]{64}$/.test(s);
const rails = new Set(['x402', 'mpp', 'xmoney', 'ergo', 'btc']);
const loopback = new Set(['localhost', '127.0.0.1']);
const address = /0x[a-f0-9]{40}|(?<![a-z0-9])(?:bc1|tb1|bcrt1|lnbc|lntb|lnbcrt)[a-z0-9]{6,}/i;
const base58 = /(?<![a-zA-Z0-9])(?:[13][1-9A-HJ-NP-Za-km-z]{25,34}|(?:9|3W)[1-9A-HJ-NP-Za-km-z]{45,60})(?![a-zA-Z0-9])/;

function noAddress(s) {
  if (address.test(s) || base58.test(s)) fail('E_RAW_ADDRESS_FORBIDDEN', 'Use a Valun identity');
}

function domain(name, local = false) {
  if (typeof name !== 'string' || !/^[A-Za-z0-9.-]{1,253}$/.test(name)) return false;
  if (local && loopback.has(name.toLowerCase())) return true;
  const parts = name.split('.');
  return parts.length > 1 && !/^(?:[0-9]+|0x[0-9a-f]+)$/i.test(parts.at(-1)) &&
    parts.every(s => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s));
}

export function assertZeroAddressTarget(identity, { localTest = false } = {}) {
  if (typeof identity === 'string') {
    noAddress(identity);
    if (/^@[a-z0-9][a-z0-9_.-]{1,62}$/i.test(identity)) return identity.toLowerCase();
    if (/^did:valun:[a-z0-9][a-z0-9._:-]{1,126}$/.test(identity)) return identity;
    const m = /^mcp:\/\/([A-Za-z0-9.-]+)(\/[a-zA-Z0-9._~!$&'()*+,;=:/%-]*)?$/.exec(identity);
    if (m && !/%(?![a-fA-F0-9]{2})/.test(identity) &&
        (domain(m[1]) || (localTest === true && m[1].toLowerCase() === 'localhost'))) {
      return 'mcp://' + m[1].toLowerCase() + (m[2] ?? '');
    }
  }
  fail('E_IDENTITY_DENIED', 'Invalid Valun identity');
}

function network(name) {
  if (typeof name !== 'string') invalid();
  if (/mainnet|^eip155:1$|^bip122:000000000019d6689c085ae165831e93$/i.test(name.trim())) {
    fail('E_MAINNET_BLOCKED', 'Mainnet dispatch disabled');
  }
  if (!/^[a-z0-9:._-]+$/i.test(name)) invalid();
}

// RFC 8785 sorts unescaped property names by UTF-16 code units.
export function canonical(value, depth = 0) {
  if (depth > 64) fail('E_JSON_FORMAT', 'JSON too deep');
  if (Array.isArray(value)) return '[' + value.map(v => canonical(v, depth + 1)).join(',') + ']';
  if (object(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return '{' + keys.map(k => canonical(k) + ':' + canonical(value[k], depth + 1)).join(',') + '}';
  }
  if (value === null || typeof value === 'boolean' || Number.isSafeInteger(value) ||
      (typeof value === 'string' && value.isWellFormed())) return JSON.stringify(value);
  fail('E_JSON_FORMAT', 'Expected exact JSON data');
}

// JSON.parse alone loses duplicate members and the original numeric spelling.
function parse(raw) {
  const source = raw.toString('utf8');
  if (Buffer.isBuffer(raw) && !Buffer.from(source).equals(raw)) invalid();
  const stack = [];
  const tokens = /"(?:\\.|[^"\\])*"|[{}\[\]]|-?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/g;
  for (const match of source.matchAll(tokens)) {
    const s = match[0];
    if (s === '{' || s === '[') {
      if (stack.length >= 64) invalid();
      stack.push(new Set());
    } else if (s === '}' || s === ']') stack.pop();
    else if (s[0] === '"') {
      let val;
      try { val = JSON.parse(s); } catch { invalid(); }
      if (!val.isWellFormed()) invalid();
      if (/^\s*:/.test(source.slice(match.index + s.length))) {
        if (!stack.length || stack.at(-1).has(val)) invalid();
        stack.at(-1).add(val);
      }
    } else if (!/^-?(0|[1-9]\d*)$/.test(s) || !Number.isSafeInteger(Number(s))) invalid();
  }
  try { return JSON.parse(source); } catch { invalid(); }
}

const encode = (v, format = 'base64') => Buffer.from(canonical(v)).toString(format);
function decode(s, format = 'base64') {
  if (typeof s !== 'string' || !s || s.length > 65536) invalid();
  const buf = Buffer.from(s, format);
  if (buf.toString(format) !== s) invalid();
  const obj = parse(buf);
  if (!object(obj)) invalid();
  return obj;
}

function daemonEndpoint(options) {
  const socketPath = options.socketPath ?? options.daemonSock;
  const url = options.daemonUrl;
  if (typeof socketPath === 'string' && socketPath.startsWith('/') && !url) return { socketPath };
  if (!socketPath && typeof url === 'string' && /^http:\/\/(?:127\.0\.0\.1|localhost)(?::[1-9][0-9]{0,4})?\/?$/.test(url)) {
    const port = Number(url.match(/:([0-9]+)\/?$/)?.[1] ?? 80);
    if (port <= 65535) return { hostname: '127.0.0.1', port };
  }
  fail('E_LOOPBACK_ONLY', 'Use a local socket or direct loopback daemon URL');
}

function readRoute(identity, route) {
  if (!object(route)) fail('E_JSON_FORMAT', 'Invalid route');
  const name = assertZeroAddressTarget(identity, { localTest: route.localTest ?? route.local_test });
  const endpoint = route.endpointUrl ?? route.endpoint_url;
  const host = route.domain;
  const rail = route.preferredRail ?? route.preferred_rail ?? 'x402';
  const fallback = route.fallbackRails ?? route.fallback_rails ?? [];
  const credit = route.creditLineMicro ?? route.credit_line_micro ?? 0;
  network(route.settlementNetwork ?? route.settlement_network ?? 'offline');
  if (Array.isArray(fallback)) [rail, ...fallback].forEach(network);
  if (!Array.isArray(fallback) || ![rail, ...fallback].every(r => rails.has(r)) ||
      (route.unit ?? 'USD_MICRO') !== 'USD_MICRO' || !Number.isSafeInteger(credit) || credit < 0) {
    fail('E_PROTOCOL_UNSUPPORTED', 'Invalid route constraints');
  }
  if (typeof endpoint !== 'string' || !/^https?:\/\/[A-Za-z0-9.-]+(?::[1-9][0-9]*)?(?:\/[!-~]*)?$/.test(endpoint)
      || /[@\\?#]/.test(endpoint) || !URL.canParse(endpoint) || !domain(host, true)) {
    fail('E_DOMAIN_DENIED', 'Invalid provider endpoint');
  }
  const target = new URL(endpoint);
  const literal = endpoint.split('/')[2].split(':')[0].toLowerCase();
  if (target.hostname !== literal || (!loopback.has(literal) &&
      (target.protocol !== 'https:' || literal !== host.toLowerCase() || !domain(literal) ||
       /^mcp:\/\/localhost(\/|$)/.test(name)))) fail('E_DOMAIN_DENIED', 'Provider host mismatch');
  return { name, endpoint, domain: host.toLowerCase(), rail, fallback, credit,
    pin: route.pinnedSchemaSha256 ?? route.pinned_schema_sha256,
    shape: route.responseSchema ?? route.response_schema,
    protocol: route.protocol, amount: route.amountMicro ?? route.amount_micro, preflight: route.preflight };
}

export function configure(options) {
  const daemon = daemonEndpoint(options.daemonUrl || options.socketPath || options.daemonSock ? options :
    { socketPath: process.env.VALUN_META_SOCK, daemonUrl: process.env.VALUN_META_URL });
  const routes = new Map();
  const config = options.routes ?? {};
  const entries = Array.isArray(config) ? config.map(r => [r.identity, r]) : Object.entries(config);
  for (const [identity, value] of entries) {
    noAddress(canonical(value));
    const route = readRoute(identity, structuredClone(value));
    routes.set(route.name, route);
  }
  return { daemon, routes, sessionId: options.sessionId ?? process.env.VALUN_META_SESSION_ID,
    timeout: options.timeoutMs ?? 15000 };
}

function request(target, method, body, headers, timeout, local = false) {
  return new Promise((resolve, reject) => {
    const options = { method, agent: false, timeout, maxHeaderSize: 65536,
      headers: { 'Content-Type': 'application/json', ...headers } };
    if (body != null) options.headers['Content-Length'] = Buffer.byteLength(body);
    const callback = res => {
      const chunks = [];
      let size = 0;
      res.on('data', chunk => {
        size += chunk.length;
        if (size > (local ? 1048576 : 65537)) res.destroy(new Error('Response too large'));
        else chunks.push(chunk);
      });
      res.on('error', reject);
      res.on('end', () => {
        for (const field of ['payment-required', 'www-authenticate', 'x-mpp-challenge',
          'payment-response', 'payment-receipt', 'x-valun-schema-sha256']) {
          if (res.headersDistinct[field]?.length > 1) {
            reject(new ValunMetaFetchError('E_HTTP402_INVALID', 'Duplicate provider header'));
            return;
          }
        }
        resolve({ status: res.statusCode, headers: res.headers, raw: Buffer.concat(chunks) });
      });
    };
    // The native clients never follow redirects.
    const req = local ? http.request({ ...target, ...options }, callback)
      : (target.startsWith('https:') ? https : http).request(target, options, callback);
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', reject);
    req.end(body);
  });
}

async function post(client, operation, data) {
  const res = await request({ ...client.daemon, path: '/v1/' + operation }, 'POST',
    canonical(data), {}, client.timeout, true);
  const result = parse(res.raw);
  if (res.status !== 200 || result?.ok !== true) {
    throw new ValunMetaFetchError(result?.error_code ?? 'E_JSON_FORMAT',
      result?.message ?? 'Shield rejected request', result?.details, res.status);
  }
  return result;
}

export function detect402Protocol(headers) {
  const h = new Map();
  for (const [k, v] of Object.entries(headers)) {
    const name = k.toLowerCase();
    if (!['payment-required', 'www-authenticate', 'x-mpp-challenge'].includes(name)) continue;
    if (h.has(name) || typeof v !== 'string' || !/^[ -~]+$/.test(v.trim())) invalid();
    h.set(name, v.trim());
  }
  const x = h.has('payment-required');
  const m = h.has('x-mpp-challenge') || /^Payment +\S/i.test(h.get('www-authenticate') ?? '');
  if (x === m) invalid();
  return x ? 'x402' : 'mpp';
}

function amount(v, stringOnly = false) {
  if (typeof v === 'string' && /^[1-9][0-9]*$/.test(v)) v = Number(v);
  else if (stringOnly) invalid();
  if (!Number.isSafeInteger(v) || v < 1) invalid();
  return v;
}

function x402(value, url) {
  const data = decode(value);
  if (data.x402Version !== 2 || data.resource?.url !== url ||
      !Array.isArray(data.accepts) || !data.accepts.length) invalid();
  return data.accepts.map(offer => {
    network(offer?.network);
    if (!['exact', 'upto', 'batch', 'valun-netted'].includes(offer.scheme) ||
        offer.asset !== 'USD_MICRO' || !text(offer.extra?.quoteId) || offer.extra.tabSupported !== true) invalid();
    return { rail: 'x402', amount: amount(offer.amount, true), scheme: offer.scheme,
      network: offer.network, quoteId: offer.extra.quoteId,
      limit: 'maxBatchMicro' in offer.extra ? amount(offer.extra.maxBatchMicro) : null };
  })[0];
}

function params(value) {
  let pos = /^Payment +/i.exec(value)?.[0].length;
  if (!pos) invalid();
  const fields = Object.create(null);
  const pattern = /([A-Za-z][A-Za-z0-9_-]*) *= *"([^"\\\r\n]*)" *(, *|$)/y;
  while (pos < value.length) {
    pattern.lastIndex = pos;
    const m = pattern.exec(value);
    if (!m || Object.hasOwn(fields, m[1].toLowerCase()) || (m[3] && pattern.lastIndex === value.length)) invalid();
    fields[m[1].toLowerCase()] = m[2];
    pos = pattern.lastIndex;
  }
  return fields;
}

function mpp(headers) {
  const offers = [];
  if (headers['www-authenticate']) offers.push(params(headers['www-authenticate']));
  if (headers['x-mpp-challenge']) offers.push(decode(headers['x-mpp-challenge'], 'base64url'));
  const quotes = offers.map(o => {
    const req = typeof o.request === 'string' ? decode(o.request, 'base64url') : o.request;
    if (!object(req) || ![o.id, o.realm, o.method].every(text) ||
        !['charge', 'session'].includes(o.intent) || ('intent' in req && req.intent !== o.intent)) invalid();
    for (const part of [o, req]) if ('network' in part) network(part.network);
    const values = ['amount', 'amount_micro', 'amountMicro'].filter(k => k in req);
    const units = ['currency', 'unit', 'asset'].filter(k => k in req);
    if (values.length !== 1 || !units.length || units.some(k => req[k] !== 'USD_MICRO')) invalid();
    return { rail: 'mpp', id: o.id, realm: o.realm, method: o.method, intent: o.intent,
      amount: amount(req[values[0]]), request: req };
  });
  if (!quotes.length || quotes.some(q => canonical(q) !== canonical(quotes[0]))) invalid();
  return quotes[0];
}

function paymentHeaders(q, auth, tab) {
  const { seq, voucher, cumulative_micro } = auth;
  if (q.rail === 'x402') return { 'PAYMENT-SIGNATURE': encode({
    x402Version: 2, scheme: q.scheme, network: q.network, quoteId: q.quoteId, tabId: tab, seq, voucher,
  }) };
  return { 'X-MPP-Session-Id': tab, Authorization: 'Payment ' + encode({
    challenge_id: q.id, session_tab_id: tab, seq, amount_micro: q.amount, cumulative_micro, voucher,
  }, 'base64url') };
}

function validateReceipt(headers, q, auth, tab) {
  const x = q.rail === 'x402';
  const r = x ? decode(headers['payment-response']) : decode(headers['payment-receipt'], 'base64url');
  if (x && (r.x402Version !== 2 || r.success !== true || ('quoteId' in r && r.quoteId !== q.quoteId))) invalid();
  if (!x && ((!('success' in r) && !('status' in r)) || ('status' in r && r.status !== 'success') ||
      ('success' in r && r.success !== true) || ('challenge_id' in r && r.challenge_id !== q.id) ||
      ('challengeId' in r && r.challengeId !== q.id))) invalid();
  if ('network' in r) network(r.network);
  for (const [key, value] of Object.entries({ tabId: tab, session_tab_id: tab, seq: auth.seq,
    amount_micro: q.amount, cumulative_micro: auth.cumulative_micro })) {
    if (key in r && r[key] !== value) invalid();
  }
}

const schemaHash = shape => hash('valun-meta/schema/1\0' + canonical(shape));
const mcpHeaders = method => ({ 'MCP-Protocol-Version': '2026-07-28', 'Mcp-Method': method });
const rpc = (method, id, params) => canonical({ jsonrpc: '2.0', method, id, params });

async function preflight(client, url, tool, pin) {
  const res = await request(url, 'POST', rpc('tools/list', 'list', {}), mcpHeaders('tools/list'), client.timeout);
  if (res.status !== 200) fail('E_MCP_ERROR', 'Tool discovery failed');
  const reply = parse(res.raw);
  if (reply?.jsonrpc !== '2.0' || reply.id !== 'list' || 'error' in reply ||
      !Array.isArray(reply.result?.tools)) fail('E_MCP_ERROR', 'Invalid tools/list response');
  const matches = reply.result.tools.filter(t => t?.name === tool);
  if (matches.length !== 1 || schemaHash(matches[0]) !== pin) fail('E_SCHEMA_DRIFT', 'Tool differs from pin');
  return matches[0];
}

async function paid(client, ctx, quote) {
  const { name, domain, credit, rail, fallback } = ctx.route;
  if (![rail, ...fallback].includes(quote.rail)) fail('E_RAIL_DENIED', 'Challenge outside registered rails');
  const tab = hash(canonical([ctx.sid, name, quote.rail]));
  let auth;
  try {
    auth = await post(client, 'authorize', {
      session_id: ctx.sid, identity: name, domain, rail: quote.rail, tool_name: ctx.tool, args: ctx.args,
      amount_micro: quote.amount, expected_schema_sha256: ctx.pin, tab_id: tab,
      credit_line_micro: credit, max_batch_micro: quote.limit ?? null,
    });
  } catch (err) {
    if (err.status === 409 && err.code === 'E_RETRY_LOOP_DETECTED' && err.details?.prior_receipt) {
      return { ...err.details, ok: false, cached: true, error_code: err.code,
        incremental_spend_micro: 0, leaked_micro: 0, custody_held_micro: 0 };
    }
    throw err;
  }
  const ref = { session_id: ctx.sid, seq: auth.seq };
  let data;
  try {
    const v = auth.voucher;
    if (!object(v) || amount(auth.seq) !== v.seq || v.amount_micro !== quote.amount ||
        v.identity !== name || v.tab_id !== tab || v.session_id !== ctx.sid ||
        v.expected_schema_sha256 !== ctx.pin || v.rail !== quote.rail ||
        !Number.isSafeInteger(auth.cumulative_micro) || auth.cumulative_micro < quote.amount) invalid();
    const headers = { 'X-Valun-Tab-Id': tab, 'X-Valun-Seq': String(auth.seq),
      'X-Valun-Schema-Sha256': ctx.pin };
    let body = ctx.body;
    if (ctx.mcp) {
      Object.assign(headers, mcpHeaders('tools/call'), { 'Mcp-Name': ctx.tool, 'X-Valun-Voucher': encode(v) });
      body = rpc('tools/call', auth.seq, { name: ctx.tool, arguments: ctx.args });
    } else Object.assign(headers, paymentHeaders(quote, auth, tab));
    const res = await request(ctx.url, ctx.method, body, headers, client.timeout);
    if (res.status !== 200) fail(ctx.mcp ? 'E_MCP_ERROR' : 'E_HTTP402_INVALID', 'Paid request failed');
    if (!ctx.mcp) validateReceipt(res.headers, quote, auth, tab);
    await post(client, 'delivery/verify', { ...ref, raw_body_b64: res.raw.toString('base64'),
      require_header: true, observed_header_schema_sha256: res.headers['x-valun-schema-sha256'] ?? null,
      expected_schema_sha256: ctx.pin, response_schema: ctx.shape ?? null,
      schema_descriptor: ctx.descriptor ?? null, mcp_request_id: ctx.mcp ? auth.seq : null });
    data = parse(res.raw);
  } catch (err) {
    await post(client, 'fail', { ...ref, reason: err.code ?? 'wire_failure' });
    throw err;
  }
  const result = await post(client, 'commit', { ...ref, response_meta: { http_status: 200 } });
  return { ...result, body: data, protocol: ctx.mcp ? 'mcp' : quote.rail, amount_micro: quote.amount,
    tab_id: tab, cumulative_micro: auth.cumulative_micro, call_count: auth.call_count, l1_settlements: 0,
    ...(ctx.mcp ? { result: data.result?.structuredContent ?? data.result ?? data } : {}) };
}

export async function run(client, route, sid, call) {
  if (!route) fail('E_UNKNOWN_IDENTITY', 'Unregistered counterparty');
  const tool = call.toolName ?? call.tool;
  const args = structuredClone(call.args ?? {});
  if (!text(tool) || typeof sid !== 'string' || !sid.trim() || !object(args)) fail('E_JSON_FORMAT', 'Invalid call');
  canonical(args);
  const ctx = { route, sid, tool, args, url: route.endpoint, method: call.method ?? 'POST' };
  ctx.shape = structuredClone(call.responseSchema ?? route.shape);
  ctx.pin = call.expectedSchemaSha256 ?? route.pin ?? (ctx.shape && schemaHash(ctx.shape));
  if (!digest(ctx.pin) || (route.pin && ctx.pin !== route.pin) || (ctx.shape != null && !object(ctx.shape)) ||
      (route.shape && canonical(route.shape) !== canonical(ctx.shape))) fail('E_SCHEMA_DRIFT', 'Schema pin mismatch');
  const mode = call.protocol ?? route.protocol ?? (route.name.startsWith('mcp://') ? 'mcp' : 'auto');
  if (mode === 'mcp') {
    ctx.mcp = true;
    if (ctx.method !== 'POST') fail('E_MCP_ERROR', 'Expected MCP POST');
    const price = amount(call.amountMicro ?? route.amount);
    if (call.preflight ?? route.preflight) {
      ctx.descriptor = await preflight(client, ctx.url, tool, ctx.pin);
      if ('outputSchema' in ctx.descriptor) {
        const output = ctx.descriptor.outputSchema;
        if (!object(output) || (ctx.shape && canonical(output) !== canonical(ctx.shape))) {
          fail('E_SCHEMA_DRIFT', 'Output schema mismatch');
        }
        ctx.shape = output;
      }
    }
    return paid(client, ctx, { amount: price, rail: route.rail });
  }
  if (!['auto', 'http402', 'x402', 'mpp'].includes(mode)) fail('E_PROTOCOL_UNSUPPORTED', 'Invalid protocol');
  if (!['POST', 'GET'].includes(ctx.method)) invalid();
  if (call.path) {
    if (!/^\/(?!\/)[a-zA-Z0-9._~!$&'()*+,;=:/%-]*$/.test(call.path)) invalid();
    ctx.url = new URL(call.path, ctx.url).href;
  }
  ctx.body = ctx.method === 'POST' ? canonical({ tool, args }) : null;
  const res = await request(ctx.url, ctx.method, ctx.body, {}, client.timeout);
  if (res.status === 200) return { ok: true, paid: false, body: parse(res.raw),
    amount_micro: 0, leaked_micro: 0, custody_held_micro: 0 };
  if (res.status !== 402) invalid();
  const rail = detect402Protocol(res.headers);
  const quote = rail === 'x402' ? x402(res.headers['payment-required'], ctx.url) : mpp(res.headers);
  return paid(client, ctx, quote);
}
