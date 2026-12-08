// Regression tests from a blind AI review (2026-12-01): an AI given only the files, asked to verify them.
// Each one failed before its fix.
import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { generateSigningKey, partyId, buildManifest, signManifest } from './cpwp.js';
import { verifyWithRootz, buildKeyBinding, bindingDigestBytes } from '../rootz/rootz-cpwp.js';
import { eip191Sign, ethAddress } from '../rootz/eth.js';
import { withChain } from './fake-chain.js';

const NOW = Date.parse('2026-12-01T12:00:00Z');
const ek = () => { const sk = secp256k1.utils.randomSecretKey(); return { sk, address: ethAddress(secp256k1.getPublicKey(sk)) }; };
const OWNERS = [ek(), ek(), ek()].map((k) => k.address); const K = ek(); const DN = '0x1111111111111111111111111111111111111111';
const failed = (r) => r.checks.find((c) => c.pass === false)?.id;
const grant = (o = {}) => ({ at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xg', kind: 'authorization-statement', interpretation: 'text-parsed', depth: 'contract-verified-message',
  subject: K.address, scope: 'secure messages', until: '2027-07-17T23:59:59.000Z', until_text: 'july 17 2027',
  text: `The wallet ${K.address} is authorized for secure messages by Example until july 17 2027`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })), ...o });
const registry = (acts) => async (url) => new URL(url).pathname.endsWith('/resolve')
  ? { status: 200, json: async () => ({ slug: 'example', corp_id: `corp:example:${DN}`, legal_name: 'Example Markets LLC', jurisdiction: 'US-DE', digital_name: DN, status: 'reference', registry_refs: [{ registry: 'Delaware Division of Corporations', id: '1234567', role: 'legal-entity-reference' }] }) }
  : { status: 200, json: async () => ({ address: DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts }) };
async function signed(createdAt = '2026-11-30T15:00:00Z') {
  const k = await generateSigningKey(); const party = await partyId('example', k.publicJwk);
  const binding = await buildKeyBinding({ digitalName: DN, legalName: 'Example Markets LLC', signerAddress: K.address, publicJwk: k.publicJwk, party, issuedAt: '2026-01-01T00:00:00Z', notAfter: '2027-07-01T00:00:00Z' });
  const manifest = buildManifest({ manifestId: crypto.randomUUID(), createdAt, issuer: { party, name: 'Example Markets LLC', publicJwk: k.publicJwk, rootz: { binding, signature: eip191Sign(await bindingDigestBytes(binding), K.sk) } },
    asset: { title: 'note', kind: 'research', mediaType: 'text/markdown', version: '1.0' }, content: { sha256: 'a'.repeat(64), bytes: 10 },
    watermark: { codec: 'none', payloadBits: 0 }, policy: { authorizedUse: 'internal', expiresAt: '2027-06-01T00:00:00Z' } });
  return [manifest, await signManifest(manifest, k.privateJwk)];
}
const run = async (acts, tweak, o = {}) => verifyWithRootz(...(await signed(o.createdAt)), { fetch: withChain(registry(acts), tweak), now: NOW, ...o });

test('baseline: registry and Ethereum agree → ok, with the chain checks shown', async () => {
  const r = await run([grant()]);
  assert.equal(r.ok, true, failed(r));
  for (const id of ['chain:root', 'chain:acts', 'chain:complete', 'chain:identity']) assert.equal(r.checks.find((c) => c.id === id)?.pass, true, id);
  assert.match(r.proves.join(' '), /read on Ethereum \(complete against the Safe's nonce\)/);
});
test('B1 a registry answer with no such transaction on Ethereum fails (the fabricated-registry probe)', async () => {
  assert.equal(failed(await run([grant()], (k, v) => (k === 'receipt' ? null : v))), 'chain:read');
});
test('B1 the executed statement differs from what the registry reported → fails', async () => {
  const r = await run([grant()], (k, v, act) => (k === 'tx' ? { ...v, input: v.input.replace(Buffer.from('2027').toString('hex'), Buffer.from('2099').toString('hex')) } : v));
  assert.equal(failed(r), 'chain:acts');
});
test('B1 a failed execution, or one the Safe did not log as executed, fails', async () => {
  assert.equal(failed(await run([grant()], (k, v) => (k === 'receipt' && v ? { ...v, status: '0x0' } : v))), 'chain:acts');
  assert.equal(failed(await run([grant()], (k, v) => (k === 'receipt' && v ? { ...v, logs: [] } : v))), 'chain:acts');
});
test('B1 a different block time, or different Safe owners today, fails', async () => {
  assert.equal(failed(await run([grant()], (k, v, a) => (k === 'time' && a?.tx_hash === '0xg' ? v + 86400 : v))), 'chain:acts');
  assert.equal(failed(await run([grant()], (k, v) => (k === 'threshold' ? '0x' + '1'.padStart(64, '0') : v))), 'chain:root');
});
test('B1 the end date applied is the one in the executed text, not the registry\'s field', async () => {
  const r = await run([grant({ until: '2099-01-01T23:59:59.000Z' })]);
  assert.equal(r.ok, true); assert.match(r.checks.find((c) => c.id === 'rootz:root-grant').detail, /until 2027-07-17/);
});
test('B1 chain check turned off: still ok, but proves says "as reported by the CorpID registry" and a caveat says so', async () => {
  const r = await run([grant()], undefined, { chain: false });
  assert.equal(r.ok, true); assert.match(r.proves.join(' '), /as reported by the CorpID registry/); assert.ok(r.caveats.some((c) => /NOT read on Ethereum/.test(c)));
});
test('B2 revoked after the declared time, manifest backdated before it: FAILS (was ok:true with a caveat)', async () => {
  const rev = { at: '2026-11-20T00:00:00Z', result: 'success', tx_hash: '0xrev', kind: 'statement', text: `Example revokes the authorization of wallet ${K.address}.`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) };
  const r = await run([grant(), rev], undefined, { createdAt: '2026-11-01T00:00:00Z' });
  assert.equal(failed(r), 'rootz:still-authorized'); assert.match(r.checks.find((c) => c.id === 'rootz:still-authorized').detail, /0xrev/);
});
test('B2 the same, but with a trusted signing time before the revocation: passes (authority judged at that time)', async () => {
  const rev = { at: '2026-11-20T00:00:00Z', result: 'success', tx_hash: '0xrev', kind: 'statement', text: `Example revokes the authorization of wallet ${K.address}.`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) };
  const r = await run([grant(), rev], undefined, { createdAt: '2026-11-01T00:00:00Z', trustedTime: async () => ({ at: '2026-11-01T00:00:00Z', source: 'test anchor' }) });
  assert.equal(r.ok, true, failed(r));
});
test('B2 a later fresh grant (renewal) after the declared time does not fail', async () => {
  const r = await run([grant(), grant({ at: '2026-11-20T00:00:00Z', tx_hash: '0xrenew' })], undefined, { createdAt: '2026-11-01T00:00:00Z' });
  assert.equal(r.ok, true, failed(r));
});
test('B4 the verify hint is only a pointer: copying Rootz\'s hint into a forgery does not help it', async () => {
  const { ROOTZ_HINT } = await import('../rootz/verify-hint.js');
  const forger = ek(); const k = await generateSigningKey(); const party = await partyId('rootz', k.publicJwk);
  const binding = await buildKeyBinding({ digitalName: DN, legalName: 'Example Markets LLC', signerAddress: forger.address, publicJwk: k.publicJwk, party, issuedAt: '2026-01-01T00:00:00Z', notAfter: '2027-07-01T00:00:00Z' });
  const manifest = buildManifest({ manifestId: 'f', createdAt: '2026-11-30T15:00:00Z', issuer: { party, name: 'Example Markets LLC', publicJwk: k.publicJwk, rootz: { binding, signature: eip191Sign(await bindingDigestBytes(binding), forger.sk), verify: ROOTZ_HINT() } },
    asset: { title: 'note', kind: 'research', mediaType: 'text/markdown', version: '1.0' }, content: { sha256: 'a'.repeat(64), bytes: 10 },
    watermark: { codec: 'none', payloadBits: 0 }, policy: { authorizedUse: 'internal', expiresAt: '2027-06-01T00:00:00Z' } });
  const r = await verifyWithRootz(manifest, await signManifest(manifest, k.privateJwk), { fetch: withChain(registry([grant()])), now: NOW });
  assert.equal(r.ok, false); assert.equal(failed(r), 'rootz:root-grant');
});
