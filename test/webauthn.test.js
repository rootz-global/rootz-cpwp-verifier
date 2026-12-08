// Passkey (WebAuthn) signatures over CPWP manifests, with a software authenticator that builds real assertions.
import { withChain } from './fake-chain.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { p256 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { utf8ToBytes, concatBytes } from '@noble/hashes/utils.js';
import { partyId, buildManifest, verifyManifest } from './cpwp.js';
import { buildKeyBinding, bindingDigestBytes, verifyWithRootz } from '../rootz/rootz-cpwp.js';
import { eip191Sign, ethAddress } from '../rootz/eth.js';
import { packAssertion, manifestChallenge, verifyWebAuthnManifest } from '../rootz/webauthn.js';

const b64u = (u) => Buffer.from(u).toString('base64url');
const NOW = Date.parse('2026-12-01T13:00:00Z');
// A software "authenticator": P-256 key; makes assertions like navigator.credentials.get() does.
const sk = p256.utils.randomSecretKey(); const pub = p256.getPublicKey(sk, false);
const jwk = { kty: 'EC', crv: 'P-256', x: b64u(pub.slice(1, 33)), y: b64u(pub.slice(33)) };
function assertFor(manifest, { flags = 0x05, type = 'webauthn.get', origin = 'https://rp.example.com', rpId = 'rp.example.com', challenge } = {}) {
  const authenticatorData = concatBytes(sha256(utf8ToBytes(rpId)), new Uint8Array([flags]), new Uint8Array([0, 0, 0, 7]));
  const clientDataJSON = utf8ToBytes(JSON.stringify({ type, challenge: challenge ?? b64u(manifestChallenge(manifest)), origin, crossOrigin: false }));
  const signature = p256.sign(sha256(concatBytes(authenticatorData, sha256(clientDataJSON))), sk, { prehash: false, format: 'der' });
  return packAssertion({ authenticatorData, clientDataJSON, signature });
}
// Fixture corporation granting Ethereum key K, which binds the passkey's P-256 key.
const ek = () => { const s = secp256k1.utils.randomSecretKey(); return { sk: s, address: ethAddress(secp256k1.getPublicKey(s)) }; };
const OWNERS = [ek(), ek(), ek()].map((k) => k.address); const K = ek(); const DN = '0x1111111111111111111111111111111111111111';
const fetchFx = withChain(async (url) => ({ status: 200, json: async () => new URL(url).pathname.endsWith('/resolve')
  ? { slug: 'example', corp_id: 'corp:example', legal_name: 'Example Markets LLC', jurisdiction: 'US-DE', digital_name: DN, status: 'reference', registry_refs: [{ registry: 'Delaware Division of Corporations', id: '1234567', role: 'legal-entity-reference' }] }
  : { address: DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts: [{ at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xg', kind: 'authorization-statement', subject: K.address, scope: 'secure messages', until: '2027-07-17T23:59:59.000Z', until_text: 'july 17 2027', text: `The wallet ${K.address} is authorized for secure messages by Example until july 17 2027`, signers: OWNERS.slice(0, 2).map((o) => ({ owner: o })) }] } }));
const party = await partyId('example', jwk);
const binding = await buildKeyBinding({ digitalName: DN, legalName: 'Example Markets LLC', signerAddress: K.address, publicJwk: jwk, party, issuedAt: '2026-11-01T00:00:00Z', notAfter: '2027-07-01T00:00:00Z',
  key: { type: 'webauthn-es256', rp_id: 'rp.example.com', origins: ['https://rp.example.com'] } });
const rootz = { binding, signature: eip191Sign(await bindingDigestBytes(binding), K.sk) };
const manifest = buildManifest({ manifestId: 'pk-1', createdAt: '2026-12-01T12:00:00Z', issuer: { party, name: 'Example Markets LLC', publicJwk: jwk, rootz },
  asset: { title: 'Research note', kind: 'research', mediaType: 'text/markdown', version: '1.0' }, content: { sha256: 'a'.repeat(64), bytes: 10 },
  watermark: { codec: 'none', payloadBits: 0 }, policy: { authorizedUse: 'internal review', expiresAt: '2027-06-01T00:00:00Z' } });
const run = (m, sig, o = {}) => verifyWithRootz(m, sig, { fetch: fetchFx, now: NOW, ...o });
const failed = (r) => r.checks.find((c) => c.pass !== true)?.id;

test('a passkey-signed manifest, with Touch ID (UP+UV), verifies through to the corporate root', async () => {
  const r = await run(manifest, assertFor(manifest));
  assert.equal(r.ok, true, JSON.stringify(r.checks.filter((c) => !c.pass)));
  assert.ok(r.checks.some((c) => c.id === 'webauthn:user-verified' && c.pass));
  assert.ok(r.caveats.some((c) => /not attested/.test(c)));
});
test('presence without verification (UP only, no Touch ID or PIN) fails', async () => {
  assert.equal(failed(await run(manifest, assertFor(manifest, { flags: 0x01 }))), 'webauthn:user-verified');
});
test('an assertion made for a different manifest fails', async () => {
  const other = { ...manifest, manifestId: 'pk-2' };
  assert.equal(failed(await run(manifest, assertFor(other))), 'webauthn:challenge');
});
test('editing the manifest after the user approved it fails', async () => {
  const sig = assertFor(manifest); const edited = { ...manifest, policy: { ...manifest.policy, authorizedUse: 'redistribution' } };
  assert.equal(failed(await run(edited, sig)), 'webauthn:challenge');
});
test('a registration ceremony (webauthn.create) is not a signature', async () => {
  assert.equal(failed(await run(manifest, assertFor(manifest, { type: 'webauthn.create' }))), 'webauthn:challenge'); // the required prefix starts with "type":"webauthn.get"
});
test('the binding pins the relying party and origin: an assertion from another site fails', async () => {
  const r = await run(manifest, assertFor(manifest, { rpId: 'evil.example', origin: 'https://evil.example' }), { webauthn: { rpId: 'evil.example', allowedOrigins: ['https://evil.example'] } });
  assert.equal(r.ok, false); assert.ok(['webauthn:origin', 'webauthn:rp'].includes(failed(r)), failed(r)); // caller options cannot override the binding
});
test('a passkey signature by a different key fails', async () => {
  const otherSk = p256.utils.randomSecretKey();
  const sig = assertFor(manifest); const a = JSON.parse(Buffer.from(sig.slice(9), 'base64url').toString());
  const msg = concatBytes(Buffer.from(a.authenticatorData, 'base64url'), sha256(Buffer.from(a.clientDataJSON, 'base64url')));
  a.signature = b64u(p256.sign(sha256(msg), otherSk, { prehash: false, format: 'der' }));
  assert.equal(failed(await run(manifest, 'webauthn.' + Buffer.from(JSON.stringify(a)).toString('base64url'))), 'webauthn:signature');
});
test('compatibility: CPWP\'s own verifyManifest does not understand passkey signatures (it needs this module)', async () => {
  assert.equal((await verifyManifest(manifest, assertFor(manifest))).ok, false);
  assert.equal(verifyWebAuthnManifest(manifest, assertFor(manifest), { rpId: 'rp.example.com', allowedOrigins: ['https://rp.example.com'] }).ok, true);
});

test('backup flags: a synced passkey is reported, and fails when policy requires a device-bound key', async () => {
  const sig = assertFor(manifest, { flags: 0x05 | 0x08 | 0x10 });
  const r = await run(manifest, sig);
  assert.equal(r.ok, true); assert.ok(r.caveats.some((c) => /syncable/.test(c)));
  assert.equal(failed(await run(manifest, sig, { webauthn: { requireDeviceBound: true } })), 'webauthn:device-bound');
  assert.equal(failed(await run(manifest, assertFor(manifest, { flags: 0x05 | 0x10 }))), 'webauthn:backup-flags'); // BS without BE is invalid
});

// ---------- Regression: step-6 red team ----------
import { signManifest, manifestHash } from './cpwp.js';
test('#1 a key bound as raw cannot present a passkey signature (no self-declared Touch ID)', async () => {
  const rawBinding = await buildKeyBinding({ digitalName: DN, legalName: 'Example Markets LLC', signerAddress: K.address, publicJwk: jwk, party, issuedAt: '2026-11-01T00:00:00Z', notAfter: '2027-07-01T00:00:00Z' });
  const m = { ...manifest, issuer: { ...manifest.issuer, rootz: { binding: rawBinding, signature: eip191Sign(await bindingDigestBytes(rawBinding), K.sk) } } };
  assert.equal(failed(await run(m, assertFor(m))), 'rootz:key-type');
});
test('#1 a key bound as a passkey cannot present a raw signature', async () => {
  const raw = Buffer.from(p256.sign(sha256(utf8ToBytes(JSON.stringify(manifest))), sk, { prehash: false })).toString('base64url');
  assert.equal((await run(manifest, raw)).ok, false);
});
test('#2/#8 the challenge is domain-separated: an assertion over CPWP\'s public manifest hash (a login-style challenge) fails', async () => {
  const h = await manifestHash(manifest);
  const r = await run(manifest, assertFor(manifest, { challenge: Buffer.from(h, 'hex').toString('base64url') }));
  assert.equal(failed(r), 'webauthn:challenge');
});
test('#3 without a binding and without caller policy, a passkey signature fails closed', () => {
  assert.equal(verifyWebAuthnManifest(manifest, assertFor(manifest)).ok, false);
});
test('#3 an assertion made inside another site\'s frame fails', async () => {
  const sig = assertFor(manifest); const a = JSON.parse(Buffer.from(sig.slice(9), 'base64url').toString());
  const cd = JSON.parse(Buffer.from(a.clientDataJSON, 'base64url').toString()); cd.crossOrigin = true; cd.topOrigin = 'https://evil.example';
  const cdj = utf8ToBytes(JSON.stringify(cd)); const ad = Buffer.from(a.authenticatorData, 'base64url');
  const s2 = packAssertion({ authenticatorData: ad, clientDataJSON: cdj, signature: p256.sign(sha256(concatBytes(ad, sha256(cdj))), sk, { prehash: false, format: 'der' }) });
  assert.equal(failed(await run(manifest, s2)), 'webauthn:cross-origin');
});
test('#4 garbage never throws: null client data, missing manifest', async () => {
  const s2 = packAssertion({ authenticatorData: new Uint8Array(37), clientDataJSON: utf8ToBytes('null'), signature: new Uint8Array(8) });
  assert.equal((await run(manifest, s2)).ok, false);
  assert.equal(verifyWebAuthnManifest(undefined, s2, { rpId: 'x', allowedOrigins: ['https://x'] }).ok, false);
});
test('#5 padded or whitespace base64 and extra keys are refused', () => {
  const sig = assertFor(manifest); const opt = { rpId: 'rp.example.com', allowedOrigins: ['https://rp.example.com'] };
  assert.equal(verifyWebAuthnManifest(manifest, sig + '=', opt).ok, false);
  const a = JSON.parse(Buffer.from(sig.slice(9), 'base64url').toString()); a.extra = 1;
  assert.equal(verifyWebAuthnManifest(manifest, 'webauthn.' + Buffer.from(JSON.stringify(a)).toString('base64url'), opt).ok, false);
});
test('#6/#7 a duplicated challenge key, AT flag or trailing authenticator bytes are refused', () => {
  const opt = { rpId: 'rp.example.com', allowedOrigins: ['https://rp.example.com'] };
  const ok = (ad, cdj) => verifyWebAuthnManifest(manifest, packAssertion({ authenticatorData: ad, clientDataJSON: cdj, signature: p256.sign(sha256(concatBytes(ad, sha256(cdj))), sk, { prehash: false, format: 'der' }) }), opt).ok;
  const rp = sha256(utf8ToBytes('rp.example.com')); const good = Buffer.from(manifestChallenge(manifest)).toString('base64url');
  const cdj = utf8ToBytes(JSON.stringify({ type: 'webauthn.get', challenge: good, origin: 'https://rp.example.com' }));
  assert.equal(ok(concatBytes(rp, new Uint8Array([0x05, 0, 0, 0, 1])), cdj), true);
  assert.equal(ok(concatBytes(rp, new Uint8Array([0x45, 0, 0, 0, 1])), cdj), false); // AT in an assertion
  assert.equal(ok(concatBytes(rp, new Uint8Array([0x05, 0, 0, 0, 1, 9, 9])), cdj), false); // trailing bytes
  const dup = utf8ToBytes(`{"type":"webauthn.get","challenge":"AAAA","origin":"https://rp.example.com","challenge":"${good}"}`);
  assert.equal(ok(concatBytes(rp, new Uint8Array([0x05, 0, 0, 0, 1])), dup), false);
});
test('#final a passkey declaration without origins is refused cleanly (no 500)', async () => {
  const b = { ...binding, key: { type: 'webauthn-es256', rp_id: 'rp.example.com' } };
  const m = { ...manifest, issuer: { ...manifest.issuer, rootz: { binding: b, signature: eip191Sign(await bindingDigestBytes(b), K.sk) } } };
  assert.equal(failed(await run(m, assertFor(m))), 'rootz:key-type');
});
