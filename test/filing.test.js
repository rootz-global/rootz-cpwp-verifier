// The registry as a shortcut, not a gate (2026-12-03): the verifier accepts the caller's
// own check of the state filing the Safe pinned on chain, in place of the registry's "reference" grade.
// F1 failed before this change: a draft registry record always failed rootz:registry-status.
import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { generateSigningKey, partyId, buildManifest, signManifest } from './cpwp.js';
import { verifyWithRootz, buildKeyBinding, bindingDigestBytes } from '../rootz/rootz-cpwp.js';
import { readTradeNameFile, FILING_TOOL, sameEntityName } from '../rootz/filing.js';
import { eip191Sign, ethAddress } from '../rootz/eth.js';
import { withChain } from './fake-chain.js';

// ── a minimal .xlsx writer (zip of sharedStrings + one sheet), enough to exercise the reader ──
const te = new TextEncoder();
async function deflate(bytes) { return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream('deflate-raw'))).arrayBuffer()); }
async function zip(files) {
  const parts = []; const central = []; let off = 0;
  for (const [name, text] of Object.entries(files)) {
    const raw = te.encode(text); const data = await deflate(raw); const n = te.encode(name);
    const h = new DataView(new ArrayBuffer(30));
    h.setUint32(0, 0x04034b50, true); h.setUint16(4, 20, true); h.setUint16(8, 8, true); h.setUint32(18, data.length, true); h.setUint32(22, raw.length, true); h.setUint16(26, n.length, true);
    parts.push(new Uint8Array(h.buffer), n, data);
    const c = new DataView(new ArrayBuffer(46));
    c.setUint32(0, 0x02014b50, true); c.setUint16(6, 20, true); c.setUint16(10, 8, true); c.setUint32(20, data.length, true); c.setUint32(24, raw.length, true); c.setUint16(28, n.length, true); c.setUint32(42, off, true);
    central.push(new Uint8Array(c.buffer), n); off += 30 + n.length + data.length;
  }
  const cdSize = central.reduce((s, x) => s + x.length, 0);
  const e = new DataView(new ArrayBuffer(22)); e.setUint32(0, 0x06054b50, true); e.setUint16(8, central.length / 2, true); e.setUint16(10, central.length / 2, true); e.setUint32(12, cdSize, true); e.setUint32(16, off, true);
  const all = [...parts, ...central, new Uint8Array(e.buffer)]; const out = new Uint8Array(all.reduce((s, x) => s + x.length, 0)); let p = 0; for (const x of all) { out.set(x, p); p += x.length; } return out;
}
const HEAD = ['TradenameID', 'File_Number', 'County_Code', 'Tradename', 'Parent_Company', 'County_Filing_Date', 'Status_Code'];
// rows: arrays of values; strings go to shared strings (with an optional multi-line entry first to shift indexes).
async function xlsx(rows, { multilineFirst = true } = {}) {
  const ss = multilineFirst ? ['a\nmulti-line\nentry'] : []; const idx = (s) => { let i = ss.indexOf(s); if (i < 0) { ss.push(s); i = ss.length - 1; } return i; };
  const L = 'ABCDEFG';
  const sheetRows = [HEAD, ...rows].map((r, ri) => `<row r="${ri + 1}">${r.map((v, ci) => v === null ? `<c r="${L[ci]}${ri + 1}"/>`
    : typeof v === 'number' ? `<c r="${L[ci]}${ri + 1}"><v>${v}</v></c>` : `<c r="${L[ci]}${ri + 1}" t="s"><v>${idx(v)}</v></c>`).join('')}</row>`).join('');
  return zip({
    'xl/sharedStrings.xml': `<?xml version="1.0"?><sst>${ss.map((s) => `<si><t xml:space="preserve">${s.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</t></si>`).join('\n')}</sst>`,
    'xl/worksheets/sheet1.xml': `<?xml version="1.0"?><worksheet><sheetData>${sheetRows}</sheetData></worksheet>`,
  });
}

const ek = () => { const sk = secp256k1.utils.randomSecretKey(); return { sk, address: ethAddress(secp256k1.getPublicKey(sk)) }; };
const OWNERS = [ek(), ek(), ek()].map((k) => k.address); const K = ek(); const DN = '0x2222222222222222222222222222222222222222';
const NAME = 'Example Markets LLC'; const NOW = Date.parse('2026-12-01T12:00:00Z');
const OTHER = '0x3333333333333333333333333333333333333333';

test('reader: finds the Tradename row by cell, not by text search; ignores the address in other columns and other rows', async () => {
  const file = await xlsx([
    [1, 100, 'NC', 'SOMEONE ELSE', 'OTHER CO', 45435, 'Act '],
    [2, 101, 'NC', 'NOTES', `about ${DN}`, 45435, 'Act '],            // address text, wrong column, not equal
    [3, 102, 'NC', DN, 'EXAMPLE MARKETS LLC', 45435, 'Act '],
    [4, 103, 'NC', OTHER, 'EXAMPLE MARKETS LLC', 45435, 'Act '],
  ]);
  const r = await readTradeNameFile(file, DN.toUpperCase().replace('0X', '0x'));
  assert.equal(r.tool, FILING_TOOL);
  assert.deepEqual(r.rows.map((x) => x.file_number), ['102']);
  assert.equal(r.rows[0].parent_company, 'EXAMPLE MARKETS LLC');
  assert.equal(r.rows[0].county_filing_date, '2024-05-23');
  assert.equal(r.rows[0].status, 'Act');
  assert.match(r.sha256, /^[0-9a-f]{64}$/);
});
test('reader: no row → empty; not a zip → error', async () => {
  assert.deepEqual((await readTradeNameFile(await xlsx([[1, 1, 'NC', OTHER, 'X', 1, 'Act']]), DN)).rows, []);
  await assert.rejects(readTradeNameFile(te.encode('<html>Request Rejected</html>'), DN), /not an \.xlsx/);
});
test('sameEntityName: case, spacing and punctuation do not matter; words do', () => {
  assert.ok(sameEntityName('ROOTZ CORP.', 'Rootz Corp.'));
  assert.ok(!sameEntityName('ROOTZ CORP.', 'Rootz Corporation'));
  assert.ok(!sameEntityName('', ''));
});

// ── the verifier ──
async function filingFor(rows) { const f = await xlsx(rows); return { ...(await readTradeNameFile(f, DN)), source: 'test copy' }; }
const ACTIVE = [[1, 636000, 'NC', DN, 'EXAMPLE MARKETS LLC', 45435, 'Act ']];
const identity = (sha) => ({ at: '2026-06-01T00:00:00Z', result: 'success', tx_hash: '0xid', kind: 'statement', signers: OWNERS.slice(0, 2).map((o) => ({ owner: o })),
  text: `${NAME} - this wallet ${DN} is the registered Delaware trade name (DBA) of ${NAME}: file numbers 636000. Public record: Tradename.xlsx${sha ? `, sha256 ${sha}` : ''}.` });
const grant = () => ({ at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xg', kind: 'authorization-statement', interpretation: 'text-parsed', depth: 'contract-verified-message',
  subject: K.address, scope: 'secure messages', until: '2027-07-17T23:59:59.000Z', until_text: 'july 17 2027',
  text: `The wallet ${K.address} is authorized for secure messages by Example until july 17 2027`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) });
const registry = (acts, status) => async (url) => new URL(url).pathname.endsWith('/resolve')
  ? { status: 200, json: async () => ({ slug: 'example', corp_id: `corp:example:${DN}`, legal_name: NAME, jurisdiction: 'US-DE', digital_name: DN, status,
      registry_refs: status === 'reference' ? [{ registry: 'Delaware trade names', id: '636000', role: 'legal-entity-reference' }] : [] }) }
  : { status: 200, json: async () => ({ address: DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts }) };
async function signed() {
  const k = await generateSigningKey(); const party = await partyId('example', k.publicJwk);
  const binding = await buildKeyBinding({ digitalName: DN, legalName: NAME, signerAddress: K.address, publicJwk: k.publicJwk, party, issuedAt: '2026-01-01T00:00:00Z', notAfter: '2027-07-01T00:00:00Z' });
  const manifest = buildManifest({ manifestId: crypto.randomUUID(), createdAt: '2026-11-30T15:00:00Z', issuer: { party, name: NAME, publicJwk: k.publicJwk, rootz: { binding, signature: eip191Sign(await bindingDigestBytes(binding), K.sk) } },
    asset: { title: 'note', kind: 'research', mediaType: 'text/markdown', version: '1.0' }, content: { sha256: 'a'.repeat(64), bytes: 10 },
    watermark: { codec: 'none', payloadBits: 0 }, policy: { authorizedUse: 'internal', expiresAt: '2027-06-01T00:00:00Z' } });
  return [manifest, await signManifest(manifest, k.privateJwk)];
}
const failed = (r) => r.checks.find((c) => c.pass === false);
const run = async ({ status = 'draft', filingCheck, pin = 'match', chain } = {}) => {
  const sha = pin === 'match' ? filingCheck?.sha256 : pin === 'none' ? null : 'f'.repeat(64);
  return verifyWithRootz(...(await signed()), { fetch: withChain(registry([identity(sha), grant()], status)), now: NOW, ...(filingCheck ? { filingCheck } : {}), ...(chain === false ? { chain: false } : {}) });
};

test('F1 a draft registry record + your own filing check of the pinned file → ok, and says so (failed before: registry was a gate)', async () => {
  const r = await run({ filingCheck: await filingFor(ACTIVE) });
  assert.equal(r.ok, true, failed(r)?.detail);
  assert.match(r.checks.find((c) => c.id === 'rootz:filing').detail, /1 active row\(s\) registering .* trade name of EXAMPLE MARKETS LLC: file 636000/);
  assert.equal(r.checks.find((c) => c.id === 'rootz:registry-status'), undefined);
  assert.deepEqual(r.authority.identity_evidence, ['filing-checked']);
});
test('F2 a draft registry record and no filing check → fails, and says how to check without the registry', async () => {
  const f = failed(await run());
  assert.equal(f.id, 'rootz:registry-status'); assert.match(f.detail, /check-filing\.mjs/);
});
test('F3 the reference grade alone still works (the shortcut), and reports its evidence', async () => {
  const r = await run({ status: 'reference' });
  assert.equal(r.ok, true, failed(r)?.detail); assert.deepEqual(r.authority.identity_evidence, ['registry-reference']);
});
test('F4 a check of a different file than the one the Safe pinned → fails', async () => {
  const f = failed(await run({ filingCheck: await filingFor(ACTIVE), pin: 'other' }));
  assert.equal(f.id, 'rootz:filing'); assert.match(f.detail, /the Safe pinned f{16}/);
});
test('F5 the Safe pinned no filing → fails', async () => {
  const f = failed(await run({ filingCheck: await filingFor(ACTIVE), pin: 'none' }));
  assert.equal(f.id, 'rootz:filing'); assert.match(f.detail, /pins no filing/);
});
test('F6 the filing names a different parent company (a forger registered the name to itself) → fails', async () => {
  const f = failed(await run({ filingCheck: await filingFor([[1, 7, 'NC', DN, 'FORGER HOLDINGS LLC', 45435, 'Act ']]) }));
  assert.equal(f.id, 'rootz:filing'); assert.match(f.detail, /trade name of "FORGER HOLDINGS LLC", not "Example Markets LLC"/);
});
test('F7 an inactive (cancelled) filing row → fails', async () => {
  const f = failed(await run({ filingCheck: await filingFor([[1, 7, 'NC', DN, 'EXAMPLE MARKETS LLC', 45435, 'Can ']]) }));
  assert.equal(f.id, 'rootz:filing'); assert.match(f.detail, /not active \(7: Can\)/);
});
test('F8 the pinned file has no row for the Safe → fails', async () => {
  const f = failed(await run({ filingCheck: await filingFor([[1, 7, 'NC', OTHER, 'EXAMPLE MARKETS LLC', 45435, 'Act ']]) }));
  assert.equal(f.id, 'rootz:filing'); assert.match(f.detail, /no row of the pinned filing/);
});
test('F9 a filing check needs the chain read', async () => {
  const f = failed(await run({ filingCheck: await filingFor(ACTIVE), chain: false }));
  assert.equal(f.id, 'rootz:filing'); assert.match(f.detail, /needs the chain read/);
});
test('F10 a filingCheck object that is not from the tool is ignored (falls back to the registry gate)', async () => {
  assert.equal(failed(await run({ filingCheck: { rows: [], sha256: 'x' } })).id, 'rootz:registry-status');
});
