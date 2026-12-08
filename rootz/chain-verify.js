// chain-verify.js — read the corporate root's record from Ethereum itself. CorpID is used as an INDEX: it supplies the
// transaction hashes (block numbers) of the root's executed acts, so nothing has to be scanned; every fact the verifier
// relies on is then read from the chain:
//   1. the Safe's current owners and threshold, and that it has no modules (a module could act without the owners);
//   2. COMPLETENESS: the number of executions the index lists equals the Safe's nonce. Every Safe execution consumes one
//      nonce, so if the count matches and each listed tx is a distinct, real execution of this Safe, none is missing —
//      a revocation cannot be left out of the index;
//   3. for each execution: success or failure (the Safe's ExecutionSuccess / ExecutionFailure log, which it emits only
//      after checking the owners' signatures at the threshold), the block time, and the statement text in its data.
// The verifier then decides authority from these chain acts, not from the index's reading of them.
//
// A node that has pruned old receipts answers null. That is "could not read", never "no such transaction": the next
// endpoint is tried, and if none can read it the check fails closed.

// Public Ethereum endpoints that serve OLD receipts (tested 2026-12-01; publicnode and cloudflare have pruned them,
// and drpc rate-limits bursts). Each call tries them in order. For production, pass your own node (ethRpcs).
export const DEFAULT_ETH_RPCS = ['https://gateway.tenderly.co/public/mainnet', 'https://rpc.mevblocker.io', 'https://eth.meowrpc.com',
  'https://eth-pokt.nodies.app', 'https://eth-mainnet.public.blastapi.io', 'https://api.zan.top/eth-mainnet', 'https://eth.drpc.org', 'https://ethereum-rpc.publicnode.com'];
const EXECUTION_SUCCESS = '0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e'; // ExecutionSuccess(bytes32,uint256)
const EXECUTION_FAILURE = '0x23428b18acfb3ea64b08dc0c1d296ea9c09702c09083ca5272e64d115b687d23'; // ExecutionFailure(bytes32,uint256)
const EXEC_TRANSACTION = '0x6a761202';
const SENTINEL = '0x0000000000000000000000000000000000000001';
const lc = (s) => String(s || '').toLowerCase();
const word = (hex, i) => hex.slice(i * 64, i * 64 + 64);
const uint = (w) => Number.parseInt(w, 16);
const pad = (h) => String(h).replace(/^0x/, '').padStart(64, '0');

/** to, value, operation and the `data` bytes of Safe execTransaction(to, value, data, operation, …, signatures). */
export function safeExecCall(input) {
  if (!lc(input).startsWith(EXEC_TRANSACTION)) return null;
  const a = input.slice(10);
  const off = uint(word(a, 2)) * 2; const len = uint(a.slice(off, off + 64));
  const hex = a.slice(off + 64, off + 64 + len * 2);
  if (!Number.isFinite(len) || hex.length !== len * 2) return null;
  return { to: '0x' + word(a, 0).slice(24), value: BigInt('0x' + (word(a, 1) || '0')), operation: uint(word(a, 3)), data: Uint8Array.from(hex.match(/../g) || [], (h) => Number.parseInt(h, 16)) };
}
export const safeExecData = (input) => safeExecCall(input)?.data ?? null;

function decodeAddressArray(hex, wordIndexOfOffset = 0) {
  const a = (hex || '').replace(/^0x/, '');
  const off = uint(word(a, wordIndexOfOffset)) / 32; const n = uint(word(a, off));
  if (!Number.isFinite(n) || n > 100) return null;
  return Array.from({ length: n }, (_, i) => '0x' + word(a, off + 1 + i).slice(24));
}
const asText = (bytes) => { try { const t = new TextDecoder('utf-8', { fatal: true }).decode(bytes); return /^[\x20-\x7e\n\r\t -￿]*$/.test(t) && t.trim() ? t : null; } catch { return null; } };

/** Results of finished transactions and blocks never change, so they are cached for the life of the process. */
const IMMUTABLE = new Set(['eth_getTransactionReceipt', 'eth_getTransactionByHash', 'eth_getBlockByNumber']);
const caches = new WeakMap(); // per fetch function: a test's fake chain never sees another's answers
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const lastCall = new Map(); const PACE_MS = 150;
/** Calls to one endpoint go out one at a time, PACE_MS apart, even when several verifications run at once. */
const queues = new Map();
function paced(url, fn) {
  const prev = queues.get(url) || Promise.resolve();
  const next = prev.then(async () => { const wait = (lastCall.get(url) || 0) + PACE_MS - Date.now(); if (wait > 0) await sleep(wait); lastCall.set(url, Date.now()); return fn(); });
  queues.set(url, next.catch(() => {}));
  return next;
}
/** One JSON-RPC read, tried on each endpoint in turn (a pruned node answers null; a busy one is retried with backoff).
 *  Immutable reads are shared while in flight and cached after, so parallel verifications do not repeat them. */
function rpcOne(fetchImpl, rpcs, method, params, errors) {
  const key = IMMUTABLE.has(method) ? `${method}:${JSON.stringify(params)}` : null;
  if (!caches.has(fetchImpl)) caches.set(fetchImpl, new Map());
  const cache = caches.get(fetchImpl);
  if (key && cache.has(key)) return cache.get(key);
  const p = (async () => {
    for (const url of rpcs) {
      for (let attempt = 0; attempt < 4; attempt++) {
        try {
          const r = await paced(url, () => fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) }));
          const j = await r.json().catch(() => null);
          const msg = j?.error?.message || (r.status === 429 ? 'rate limited' : (!j ? `HTTP ${r.status}` : ''));
          if (msg) { if (/rate|limit|429|busy|too many/i.test(msg) && attempt < 3) { await sleep(500 * 2 ** attempt); continue; } errors.push(`${url} ${method}: ${msg}`); break; }
          if (j.result == null) { errors.push(`${url} ${method}: null (pruned?)`); break; }
          return j.result;
        } catch (e) { errors.push(`${url} ${method}: ${e.message}`); break; }
      }
    }
    return null;
  })();
  if (key) { cache.set(key, p); p.then((v) => { if (v == null) cache.delete(key); }); }
  return p;
}
async function rpcMany(fetchImpl, rpcs, calls, errors) {
  const out = [];
  for (const [method, params] of calls) out.push(await rpcOne(fetchImpl, rpcs, method, params, errors));
  return out;
}

/**
 * Read the root's record from Ethereum, using the index only for transaction hashes.
 * opts: { fetch, rpcs, root, index: CorpID root-control body, about: [addresses whose acts need a time] }
 * Returns { ok, checks[], acts[] (chain-derived: { tx_hash, at, result, text, to, block }), owners, threshold, rpc }. Never throws.
 */
export async function readRootOnChain({ fetch: fetchImpl = globalThis.fetch, rpcs = DEFAULT_ETH_RPCS, root, index, about = [] }) {
  const listed = (index?.acts || []).filter((a) => a.tx_hash && (a.result === 'success' || a.result === 'failed' || a.result === 'failure'));
  const hashes = [...new Set(listed.map((a) => lc(a.tx_hash)))];
  const errors = [];
  for (const url of [rpcs.join(' | ')]) {
    try {
      const head = await rpcMany(fetchImpl, rpcs, [
        ['eth_call', [{ to: root, data: '0xe75235b8' }, 'latest']], // getThreshold()
        ['eth_call', [{ to: root, data: '0xa0e67e2b' }, 'latest']], // getOwners()
        ['eth_call', [{ to: root, data: '0xaffed0e0' }, 'latest']], // nonce()
        ['eth_call', [{ to: root, data: '0xcc2f8452' + pad(SENTINEL.slice(2)) + pad('a') }, 'latest']], // getModulesPaginated(SENTINEL, 10)
      ], errors);
      if (head.some((x) => x == null)) { errors.push(`${url}: the Safe's state was not served`); continue; }
      const threshold = uint(head[0].slice(2)); const owners = decodeAddressArray(head[1]); const nonce = uint(head[2].slice(2));
      const modules = decodeAddressArray(head[3]);
      const per = await rpcMany(fetchImpl, rpcs, hashes.flatMap((h) => [['eth_getTransactionReceipt', [h]], ['eth_getTransactionByHash', [h]]]), errors);
      if (per.some((x) => x == null)) { errors.push(`${url}: a listed transaction was not served (node may have pruned it)`); continue; }
      // Block times are needed only for acts that name the root or a key we judge (ordering of grants/revocations, identity).
      const names = [root, ...about].map((x) => lc(x).replace(/^0x/, ''));
      const needsTime = (i) => { const c = safeExecCall(per[2 * i + 1].input || ''); const t = lc(c?.data?.length ? asText(c.data) : ''); return names.some((n) => t.includes(n)); };
      const blocks = [...new Set(hashes.map((_, i) => (needsTime(i) ? per[2 * i].blockNumber : null)).filter(Boolean))];
      const blk = await rpcMany(fetchImpl, rpcs, blocks.map((b) => ['eth_getBlockByNumber', [b, false]]), errors);
      if (blk.some((x) => x == null)) { errors.push(`${url}: a block was not served`); continue; }
      const timeOf = new Map(blocks.map((b, i) => [b, new Date(Number.parseInt(blk[i].timestamp, 16) * 1000).toISOString()]));
      const checks = []; const add = (id, pass, detail) => checks.push({ id, pass, detail });
      const idx = new Map(listed.map((a) => [lc(a.tx_hash), a]));
      add('chain:root', !!owners && threshold >= 1 && Array.isArray(modules) && modules.length === 0
        && owners.length === (index?.root_control?.owners || []).length && owners.every((o) => (index.root_control.owners || []).map(lc).includes(lc(o))) && threshold === Number(index?.root_control?.threshold),
        `the Safe today is ${threshold}-of-${owners?.length ?? '?'}${modules?.length ? `, with ${modules.length} module(s) that could act without the owners` : ', no modules'}, as the index reports`);
      const acts = []; const bad = [];
      hashes.forEach((h, i) => {
        const rc = per[2 * i]; const tx = per[2 * i + 1];
        const fromSafe = (rc.logs || []).filter((l) => lc(l.address) === lc(root));
        const ok = fromSafe.some((l) => lc(l.topics?.[0]) === EXECUTION_SUCCESS); const failed = fromSafe.some((l) => lc(l.topics?.[0]) === EXECUTION_FAILURE);
        const call = safeExecCall(tx.input || '');
        if (lc(tx.to) !== lc(root) || !call || rc.status !== '0x1' || !(ok || failed)) { bad.push(`${h} is not an execution of this Safe`); return; }
        const at = timeOf.get(rc.blockNumber) ?? null; const text = call.data.length ? asText(call.data) : null;
        const a = { tx_hash: tx.hash || h, at, result: ok ? 'success' : 'failed', text, to: call.to, block: Number.parseInt(rc.blockNumber, 16) };
        const said = idx.get(h);
        if (at && Date.parse(said.at) !== Date.parse(at)) bad.push(`${h}: the index says ${said.at}, the chain says ${at}`);
        if ((said.result === 'success') !== ok) bad.push(`${h}: the index says ${said.result}, the chain says ${a.result}`);
        if (said.text && text !== null && said.text !== text) bad.push(`${h}: the index's text differs from the executed data`);
        acts.push(a);
      });
      add('chain:acts', bad.length === 0, bad.length ? bad.join('; ') : `all ${acts.length} listed executions were read on chain; the index agrees with them`);
      add('chain:complete', hashes.length === nonce, hashes.length === nonce
        ? `the index lists ${nonce} executions and the Safe's nonce is ${nonce}: no executed act (no revocation) is missing`
        : `the index lists ${hashes.length} executions but the Safe has executed ${nonce}: an act may be missing, so a revocation cannot be ruled out`);
      return { ok: checks.every((c) => c.pass), checks, acts, owners, threshold, nonce, rpc: url };
    } catch (e) { errors.push(`${url}: ${e.message}`); }
  }
  return { ok: false, checks: [{ id: 'chain:read', pass: false, detail: `could not read the root from Ethereum (${errors.join('; ')}); failing closed` }], acts: [], rpc: null };
}

/** "The wallet 0x… is authorized for <scope> by <org> until <date>" — the grant form, read from the executed text itself. */
// Loose on purpose: anything in this form is treated as a grant, and its scope and date are then judged (an unreadable
// date or an unknown scope fails), so a badly written grant fails for the right, stated reason.
export const GRANT_RE = /^\s*the wallet (0x[0-9a-f]{40}) is authori[sz]ed (?:for|to) (.+?)(?: by .+?)? until (.+?)\.?\s*$/i;
/** "<Legal name> - this wallet <root> is …" — the root's statement of whose it is. */
export const IDENTITY_RE = /^\s*(.+?)\s+[-–—]\s+this wallet (0x[0-9a-f]{40}) is\b/i;
