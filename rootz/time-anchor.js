// time-anchor.js — prove WHEN a signed manifest existed, so it keeps verifying after its key's authority ends.
//
// An anchor is a public-chain transaction whose input lists manifest hashes, one per line:
//     cpwp-time-anchor/1 sha256(JCS({manifest,signature}))
//     <label> <64 hex>
//     …
// The block time is an upper bound on when that exact signed manifest existed. It proves time only, not authority:
// it does not matter which key posts it. Authority is then judged as of the anchored time: the key must have been
// authorized from the declared signing time up to the anchor, and nothing that happens later can undo that.
//
// Sidecar receipt (next to the manifest file, "<file>.anchor.json"):
//   { v: "rootz-time-anchor/1", chain: "polygon", chain_id: 137, tx: "0x…", label: "RD", hash: "<64 hex>" }

import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { canonicalJson } from './canonical.js';

export const ANCHOR_VERSION = 'rootz-time-anchor/1';
export const ANCHOR_HEADER = 'cpwp-time-anchor/1 sha256(JCS({manifest,signature}))';
export const DEFAULT_POLYGON_RPCS = ['https://polygon-bor-rpc.publicnode.com', 'https://polygon.drpc.org'];
const HEX64 = /^[0-9a-f]{64}$/;

/** The hash an anchor commits to: sha256 of the canonical JSON of { manifest, signature }. */
export const anchorHash = (manifest, signature) => bytesToHex(sha256(utf8ToBytes(canonicalJson({ manifest, signature }))));
/** The bytes to put on chain for a set of { label, manifest, signature }. */
export const anchorStatement = (entries) => [ANCHOR_HEADER, ...entries.map((e) => `${e.label} ${anchorHash(e.manifest, e.signature)}`)].join('\n');

async function rpc(fetchImpl, url, method, params) {
  const r = await fetchImpl(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }) });
  const j = await r.json(); if (j?.error) throw new Error(`${method}: ${j.error.message}`); return j?.result ?? null;
}

/**
 * Check an anchor receipt against a manifest. opts: { fetch, rpcs }.
 * Returns { ok, at (ISO), block, checks[] }. Never throws.
 */
export async function verifyAnchor(receipt, manifest, signature, { fetch: fetchImpl = globalThis.fetch, rpcs = DEFAULT_POLYGON_RPCS } = {}) {
  const checks = []; const add = (id, pass, detail) => checks.push({ id, pass, detail });
  const out = (extra = {}) => ({ ok: checks.length > 0 && checks.every((c) => c.pass), checks, ...extra });
  if (!receipt || receipt.v !== ANCHOR_VERSION || receipt.chain_id !== 137 || !/^0x[0-9a-f]{64}$/i.test(receipt.tx || '') || !HEX64.test(receipt.hash || '') || !/^[A-Za-z0-9_-]{1,16}$/.test(receipt.label || '')) {
    add('time:anchor-receipt', false, 'the anchor receipt is not a rootz-time-anchor/1 receipt for Polygon (chain 137)'); return out();
  }
  const mine = anchorHash(manifest, signature);
  add('time:anchor-hash', mine === receipt.hash, mine === receipt.hash ? 'the receipt names this exact signed manifest' : 'the receipt is for a different manifest or signature');
  if (mine !== receipt.hash) return out();
  const errors = [];
  for (const url of rpcs) {
    try {
      const rc = await rpc(fetchImpl, url, 'eth_getTransactionReceipt', [receipt.tx]);
      const tx = rc && await rpc(fetchImpl, url, 'eth_getTransactionByHash', [receipt.tx]);
      const blk = tx && await rpc(fetchImpl, url, 'eth_getBlockByNumber', [rc.blockNumber, false]);
      if (!rc || !tx || !blk) { errors.push(`${url}: not served`); continue; }
      let text = null; try { text = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from((tx.input || '0x').slice(2).match(/../g) || [], (h) => Number.parseInt(h, 16))); } catch { text = null; }
      const lines = (text || '').split('\n');
      const listed = text !== null && lines[0] === ANCHOR_HEADER && lines.slice(1).some((l) => l === `${receipt.label} ${receipt.hash}`);
      add('time:anchor-tx', rc.status === '0x1' && listed, rc.status !== '0x1' ? 'the anchor transaction failed' : listed ? `Polygon tx ${receipt.tx} lists "${receipt.label} ${receipt.hash.slice(0, 16)}…"` : 'the anchor transaction does not list this hash under this label');
      const at = new Date(Number.parseInt(blk.timestamp, 16) * 1000).toISOString();
      const block = Number.parseInt(rc.blockNumber, 16);
      if (checks.every((c) => c.pass)) add('time:anchored', true, `this signed manifest existed by Polygon block ${block}, ${at}`);
      return out({ at, block });
    } catch (e) { errors.push(`${url}: ${e.message}`); }
  }
  add('time:anchor-tx', false, `could not read the anchor from Polygon (${errors.join('; ')}); failing closed`);
  return out();
}
