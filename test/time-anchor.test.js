// Time anchors (blind review 2026-12-01: "verification expires with the authority"). An anchor proves WHEN the signed
// manifest existed; authority is judged as of that block, so a later revocation or expiry does not undo it.
import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { generateSigningKey, partyId, buildManifest, signManifest } from './cpwp.js';
import { verifyWithRootz, buildKeyBinding, bindingDigestBytes } from '../rootz/rootz-cpwp.js';
import { anchorHash, anchorStatement, ANCHOR_HEADER } from '../rootz/time-anchor.js';
import { eip191Sign, ethAddress } from '../rootz/eth.js';
import { withChain } from './fake-chain.js';

const ek = () => { const sk = secp256k1.utils.randomSecretKey(); return { sk, address: ethAddress(secp256k1.getPublicKey(sk)) }; };
const OWNERS = [ek(), ek(), ek()].map((k) => k.address); const K = ek(); const DN = '0x1111111111111111111111111111111111111111';
const failed = (r) => r.checks.find((c) => c.pass === false)?.id;
const grant = (o = {}) => ({ at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xg', kind: 'authorization-statement', subject: K.address, scope: 'secure messages',
  until: '2027-07-17T23:59:59.000Z', text: `The wallet ${K.address} is authorized for secure messages by Example until july 17 2027`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })), ...o });
const revoke = (at) => ({ at, result: 'success', tx_hash: '0xrev', kind: 'statement', text: `Example revokes the authorization of wallet ${K.address}.`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) });
const registry = (acts) => async (url) => new URL(url).pathname.endsWith('/resolve')
  ? { status: 200, json: async () => ({ slug: 'example', legal_name: 'Example Markets LLC', jurisdiction: 'US-DE', digital_name: DN, status: 'reference', registry_refs: [{ registry: 'Delaware Division of Corporations', id: '1234567', role: 'legal-entity-reference' }] }) }
  : { status: 200, json: async () => ({ address: DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts }) };
const ANCHOR_TX = '0x' + 'ab'.repeat(32);
/** Ethereum from the registry fixture, plus a fake Polygon that holds one anchor transaction. */
function world(acts, { statement, anchorAt = '2026-12-01T00:00:00Z', status = '0x1' } = {}) {
  const eth = withChain(registry(acts));
  return async (url, init = {}) => {
    if (!url.includes('polygon')) return eth(url, init);
    const { method, params } = JSON.parse(init.body);
    const ok = (result) => ({ status: 200, json: async () => ({ jsonrpc: '2.0', id: 1, result }) });
    if (method === 'eth_getTransactionReceipt') return ok(params[0] === ANCHOR_TX ? { status, blockNumber: '0x5' } : null);
    if (method === 'eth_getTransactionByHash') return ok(params[0] === ANCHOR_TX ? { input: '0x' + Buffer.from(statement, 'utf8').toString('hex') } : null);
    if (method === 'eth_getBlockByNumber') return ok({ timestamp: '0x' + Math.floor(Date.parse(anchorAt) / 1000).toString(16) });
    return ok(null);
  };
}
async function signed(createdAt = '2026-11-30T00:00:00Z', notAfter = '2027-01-15T23:59:59Z') {
  const k = await generateSigningKey(); const party = await partyId('example', k.publicJwk);
  const binding = await buildKeyBinding({ digitalName: DN, legalName: 'Example Markets LLC', signerAddress: K.address, publicJwk: k.publicJwk, party, issuedAt: '2026-11-01T00:00:00Z', notAfter });
  const manifest = buildManifest({ manifestId: crypto.randomUUID(), createdAt, issuer: { party, name: 'Example Markets LLC', publicJwk: k.publicJwk, rootz: { binding, signature: eip191Sign(await bindingDigestBytes(binding), K.sk) } },
    asset: { title: 'note', kind: 'research', mediaType: 'text/markdown', version: '1.0' }, content: { sha256: 'a'.repeat(64), bytes: 10 },
    watermark: { codec: 'none', payloadBits: 0 }, policy: { authorizedUse: 'archive', expiresAt: null } });
  return { manifest, signature: await signManifest(manifest, k.privateJwk) };
}
const receiptFor = (m, s, label = 'RD') => ({ v: 'rootz-time-anchor/1', chain: 'polygon', chain_id: 137, tx: ANCHOR_TX, label, hash: anchorHash(m, s) });
const LATER = Date.parse('2028-06-01T00:00:00Z'); // after the binding (2027-01-15) and the grant (2027-07-17) have ended

test('A1 without an anchor, a genuine manifest stops verifying once its authority has ended (the problem)', async () => {
  const { manifest, signature } = await signed();
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: world([grant()], { statement: '' }), now: LATER })), 'rootz:still-authorized');
});
test('A2 with an anchor, the same manifest still verifies in 2028: authority is judged at the anchored block', async () => {
  const { manifest, signature } = await signed();
  const statement = anchorStatement([{ label: 'RD', manifest, signature }]);
  const r = await verifyWithRootz(manifest, signature, { fetch: world([grant()], { statement }), now: LATER, anchor: receiptFor(manifest, signature) });
  assert.equal(r.ok, true, failed(r)); assert.ok(r.checks.some((c) => c.id === 'time:anchored' && c.pass));
  assert.equal(r.checks.find((c) => c.id === 'rootz:time').grade, 'anchored (Polygon block 5)');
});
test('A3 a revocation AFTER the anchor does not undo it', async () => {
  const { manifest, signature } = await signed();
  const statement = anchorStatement([{ label: 'RD', manifest, signature }]);
  const r = await verifyWithRootz(manifest, signature, { fetch: world([grant(), revoke('2027-03-01T00:00:00Z')], { statement }), now: LATER, anchor: receiptFor(manifest, signature) });
  assert.equal(r.ok, true, failed(r));
});
test('A4 a revocation BETWEEN the declared signing time and the anchor fails: the signature may postdate it', async () => {
  const { manifest, signature } = await signed();
  const statement = anchorStatement([{ label: 'RD', manifest, signature }]);
  const r = await verifyWithRootz(manifest, signature, { fetch: world([grant(), revoke('2026-11-30T12:00:00Z')], { statement, anchorAt: '2026-12-01T00:00:00Z' }), now: LATER, anchor: receiptFor(manifest, signature) });
  assert.equal(failed(r), 'rootz:root-grant');
});
test('A5 an anchor for a different manifest, a tampered statement, or a failed anchor tx: fail (never fall back silently)', async () => {
  const a = await signed(); const b = await signed();
  const stA = anchorStatement([{ label: 'RD', manifest: a.manifest, signature: a.signature }]);
  assert.equal(failed(await verifyWithRootz(b.manifest, b.signature, { fetch: world([grant()], { statement: stA }), now: LATER, anchor: receiptFor(a.manifest, a.signature) })), 'time:anchor-hash');
  assert.equal(failed(await verifyWithRootz(b.manifest, b.signature, { fetch: world([grant()], { statement: stA }), now: LATER, anchor: receiptFor(b.manifest, b.signature) })), 'time:anchor-tx');
  const stB = anchorStatement([{ label: 'RD', manifest: b.manifest, signature: b.signature }]);
  assert.equal(failed(await verifyWithRootz(b.manifest, b.signature, { fetch: world([grant()], { statement: stB, status: '0x0' }), now: LATER, anchor: receiptFor(b.manifest, b.signature) })), 'time:anchor-tx');
  assert.equal(failed(await verifyWithRootz(b.manifest, b.signature, { fetch: world([grant()], { statement: stB.replace(ANCHOR_HEADER, 'other/1') }), now: LATER, anchor: receiptFor(b.manifest, b.signature) })), 'time:anchor-tx');
});
test('A6 a manifest that declares a signing time AFTER its own anchor fails', async () => {
  const { manifest, signature } = await signed('2026-12-05T00:00:00Z');
  const statement = anchorStatement([{ label: 'RD', manifest, signature }]);
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: world([grant()], { statement, anchorAt: '2026-12-01T00:00:00Z' }), now: LATER, anchor: receiptFor(manifest, signature) })), 'time:declared-before-anchor');
});
