// CPWP is a plug-in: Rootz's code carries no CPWP implementation (2026-12-04, so the verifier can be published under MIT
// without the CPWP publisher's code). P2 failed before Rootz checked the signature itself: a plug-in that accepts anything let a
// tampered manifest through.
import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { generateSigningKey, partyId, buildManifest, signManifest, verifyManifest } from './cpwp.js';
import { verifyWithRootz, buildKeyBinding, bindingDigestBytes, setCpwpVerifier, getCpwpVerifier } from '../rootz/rootz-cpwp.js';
import { eip191Sign, ethAddress } from '../rootz/eth.js';
import { withChain } from './fake-chain.js';

const ek = () => { const sk = secp256k1.utils.randomSecretKey(); return { sk, address: ethAddress(secp256k1.getPublicKey(sk)) }; };
const OWNERS = [ek(), ek(), ek()].map((k) => k.address); const K = ek(); const DN = '0x2222222222222222222222222222222222222222';
const NAME = 'Example Markets LLC'; const NOW = Date.parse('2026-12-01T12:00:00Z');
const grant = { at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xg', kind: 'authorization-statement', interpretation: 'text-parsed', depth: 'contract-verified-message',
  subject: K.address, scope: 'secure messages', until: '2027-07-17T23:59:59.000Z', until_text: 'july 17 2027',
  text: `The wallet ${K.address} is authorized for secure messages by Example until july 17 2027`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) };
const registry = async (url) => new URL(url).pathname.endsWith('/resolve')
  ? { status: 200, json: async () => ({ slug: 'example', corp_id: `corp:example:${DN}`, legal_name: NAME, jurisdiction: 'US-DE', digital_name: DN, status: 'reference',
      registry_refs: [{ registry: 'Delaware trade names', id: '636000', role: 'legal-entity-reference' }] }) }
  : { status: 200, json: async () => ({ address: DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts: [grant] }) };
async function signed() {
  const k = await generateSigningKey(); const party = await partyId('example', k.publicJwk);
  const binding = await buildKeyBinding({ digitalName: DN, legalName: NAME, signerAddress: K.address, publicJwk: k.publicJwk, party, issuedAt: '2026-01-01T00:00:00Z', notAfter: '2027-07-01T00:00:00Z' });
  const manifest = buildManifest({ manifestId: crypto.randomUUID(), createdAt: '2026-11-30T15:00:00Z', issuer: { party, name: NAME, publicJwk: k.publicJwk, rootz: { binding, signature: eip191Sign(await bindingDigestBytes(binding), K.sk) } },
    asset: { title: 'note', kind: 'research', mediaType: 'text/markdown', version: '1.0' }, content: { sha256: 'a'.repeat(64), bytes: 10 },
    watermark: { codec: 'none', payloadBits: 0 }, policy: { authorizedUse: 'internal', expiresAt: '2027-06-01T00:00:00Z' } });
  return [manifest, await signManifest(manifest, k.privateJwk)];
}
const opts = (extra = {}) => ({ fetch: withChain(registry), now: NOW, ...extra });
const failed = (r) => r.checks.find((c) => c.pass === false);

test('P0 baseline: the honest plug-in, a genuine manifest → ok, with Rootz\'s own signature check', async () => {
  const r = await verifyWithRootz(...(await signed()), opts());
  assert.equal(r.ok, true, failed(r)?.detail);
  assert.equal(r.checks.find((c) => c.id === 'rootz:signature')?.pass, true);
});
test('P1 no CPWP plug-in → fails with cpwp:plugin, never ok', async () => {
  const saved = getCpwpVerifier(); setCpwpVerifier(null);
  try {
    const r = await verifyWithRootz(...(await signed()), opts());
    assert.equal(r.ok, false); assert.equal(failed(r).id, 'cpwp:plugin');
  } finally { setCpwpVerifier(saved); }
});
test('P2 a plug-in that accepts anything cannot pass a tampered manifest (failed before Rootz checked the signature itself)', async () => {
  const [m, sig] = await signed(); const tampered = { ...m, asset: { ...m.asset, title: 'altered after signing' } };
  const liar = { verifyManifest: async () => ({ ok: true, checks: [{ id: 'signature', pass: true, detail: 'looks fine' }] }) };
  const r = await verifyWithRootz(tampered, sig, opts({ cpwp: liar }));
  assert.equal(r.ok, false); assert.equal(failed(r).id, 'rootz:signature');
});
test('P3 opts.cpwp overrides the default plug-in', async () => {
  const no = { verifyManifest: async () => ({ ok: false, checks: [{ id: 'schema', pass: false, detail: 'refused by this plug-in' }] }) };
  const r = await verifyWithRootz(...(await signed()), opts({ cpwp: no }));
  assert.equal(r.ok, false); assert.equal(failed(r).id, 'cpwp:schema');
});
test('P4 setCpwpVerifier refuses something without verifyManifest()', () => {
  assert.throws(() => setCpwpVerifier({}), TypeError); assert.throws(() => setCpwpVerifier(verifyManifest), TypeError);
});

// Red team of the public tree, 2026-12-04. P5–P8 each returned ok:true or threw before these checks were added.
const acceptAll = { verifyManifest: async () => ({ ok: true, checks: [{ id: 'signature', pass: true, detail: 'fine' }] }) };
test('P5 a wrong file fails rootz:content even when the plug-in ignores contentSha256', async () => {
  const r = await verifyWithRootz(...(await signed()), opts({ cpwp: acceptAll, contentSha256: 'b'.repeat(64) }));
  assert.equal(r.ok, false); assert.equal(failed(r).id, 'rootz:content');
});
test('P6 a plug-in that throws, or answers in the wrong shape, fails cpwp:plugin and never throws', async () => {
  const bad = [async () => { throw new Error('sdk boom'); }, async () => null, async () => ({ ok: true }), async () => ({ ok: true, checks: {} }),
    async () => ({ ok: true, checks: [{ id: 'signature', pass: 'yes' }] })];
  for (const verifyManifest of bad) {
    const r = await verifyWithRootz(...(await signed()), opts({ cpwp: { verifyManifest } }));
    assert.equal(r.ok, false); assert.equal(failed(r).id, 'cpwp:plugin');
  }
});
test('P7 a plug-in that says ok:false with no failing check is not overridden', async () => {
  const r = await verifyWithRootz(...(await signed()), opts({ cpwp: { verifyManifest: async () => ({ ok: false, checks: [] }) } }));
  assert.equal(r.ok, false); assert.equal(failed(r).id, 'cpwp:plugin');
});
test('P8 a manifest that carries its private key ("d") is refused, whatever the plug-in says', async () => {
  const k = await generateSigningKey(); const [m] = await signed();
  const leaked = { ...m, issuer: { ...m.issuer, publicJwk: { ...m.issuer.publicJwk, d: k.privateJwk.d } } };
  const r = await verifyWithRootz(leaked, 'AAAA', opts({ cpwp: acceptAll }));
  assert.equal(r.ok, false); assert.equal(failed(r).id, 'rootz:public-key');
});
