// Run: node --test test/   (offline by default; LIVE=1 also runs the cases that read corpid.rootz.global and Ethereum)
import { withChain } from './fake-chain.js';
import test from 'node:test';
import assert from 'node:assert/strict';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { generateSigningKey, partyId, buildManifest, signManifest, verifyManifest } from './cpwp.js';
import { verifyWithRootz, buildKeyBinding, bindingDigestBytes } from '../rootz/rootz-cpwp.js';
import { eip191Sign, ethAddress } from '../rootz/eth.js';

const ROOTZ_DN = '0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664';
const ROOTZ_SIGNER = '0xD447EB21E0845B85410bA307D0F9FD7D58Eb44A0';
const NOW = Date.parse('2026-12-01T12:00:00Z');
const live = process.env.LIVE === '1';
const failed = (r) => r.checks.find((c) => c.pass === false)?.id;

function ethKey() { const sk = secp256k1.utils.randomSecretKey(); return { sk, address: ethAddress(secp256k1.getPublicKey(sk)) }; }

async function makeManifest({ name, hint = 'issuer', createdAt = '2026-11-30T15:00:00Z', expiresAt = '2027-06-01T00:00:00Z', binding = null }) {
  const k = await generateSigningKey();
  const party = await partyId(hint, k.publicJwk);
  return { k, party, build: (rootz) => buildManifest({
    manifestId: crypto.randomUUID(), createdAt,
    issuer: { party, name, publicJwk: k.publicJwk, ...(rootz ? { rootz } : {}) },
    asset: { title: 'Research note', kind: 'research', mediaType: 'text/markdown', version: '1.0' },
    content: { sha256: 'a'.repeat(64), bytes: 10 },
    watermark: { codec: 'none', payloadBits: 0 },
    policy: { authorizedUse: 'internal review', expiresAt } }) };
}

async function signedWithBinding({ name, digitalName, legalName, signerKey, claimedSigner, createdAt, expiresAt, notAfter = '2027-07-01T00:00:00Z', mutate }) {
  const m = await makeManifest({ name, createdAt, expiresAt });
  let binding = await buildKeyBinding({ digitalName, legalName, signerAddress: claimedSigner ?? signerKey.address,
    publicJwk: m.k.publicJwk, party: m.party, issuedAt: '2026-11-01T00:00:00Z', notAfter });
  if (mutate) binding = mutate(binding);
  const bsig = eip191Sign(await bindingDigestBytes(binding), signerKey.sk);
  const manifest = m.build({ binding, signature: bsig });
  return { manifest, signature: await signManifest(manifest, m.k.privateJwk) };
}

// ---------- Fixture corporation for the passing path (no network) ----------
const OWNERS = [ethKey(), ethKey(), ethKey()].map((k) => k.address);
const K = ethKey();
const FIX_DN = '0x1111111111111111111111111111111111111111';
const UNTIL_ISO = { 'july 17 2027': '2027-07-17T23:59:59.000Z', 'january 1 2026': '2026-01-01T23:59:59.000Z' };
const fixtureFetch = (o) => withChain(fixtureFetchRaw(o));
function fixtureFetchRaw({ grantAt = '2026-10-01T00:00:00Z', until = 'july 17 2027', signers = OWNERS.slice(0, 2), legal = 'Example Markets LLC', status = 'reference' } = {}) {
  return async (url) => {
    const u = new URL(url);
    const body = u.pathname.endsWith('/resolve')
      ? (u.searchParams.get('identifier').toLowerCase() === FIX_DN ? { slug: 'example', corp_id: `corp:example:${FIX_DN}`, legal_name: legal, jurisdiction: 'US-DE', digital_name: FIX_DN, status, registry_refs: [{ registry: 'Delaware Division of Corporations', id: '1234567', role: 'legal-entity-reference' }] } : null)
      : { address: FIX_DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts: [{ at: grantAt, result: 'success', tx_hash: '0xfeed', explorer_url: 'https://etherscan.io/tx/0xfeed',
          interpretation: 'text-parsed', depth: 'contract-verified-message', text: `The wallet ${K.address} is authorized for secure messages by Example until ${until}`,
          kind: 'authorization-statement', subject: K.address, scope: 'secure messages', until: UNTIL_ISO[until], until_text: until,
          signers: signers.map((o) => ({ owner: o })) }] };
    return { status: body ? 200 : 404, json: async () => body ?? { error: 'CorpID not found' } };
  };
}
const fx = (over = {}) => signedWithBinding({ name: 'Example Markets LLC', digitalName: FIX_DN, legalName: 'Example Markets LLC', signerKey: K, ...over });

test('fixture: genuine manifest under a granted key passes', async () => {
  const { manifest, signature } = await fx();
  const r = await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW, contentSha256: 'a'.repeat(64) });
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.equal(r.authority.key, K.address);
  assert.ok(r.caveats.some((c) => /declared|backdated/.test(c)), 'declared time must be stated');
  assert.ok(r.caveats.some((c) => /Revocation status was not checked/.test(c)));
});
test('fixture: name claimed differs from the Digital Name owner', async () => {
  const { manifest, signature } = await fx({ name: 'Other Markets LLC', legalName: 'Other Markets LLC' });
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW })), 'rootz:legal-name');
});
test('fixture: grant executed after the signing time fails', async () => {
  const { manifest, signature } = await fx();
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch({ grantAt: '2026-12-01T00:00:00Z' }), now: NOW })), 'rootz:root-grant');
});
test('fixture: grant that ended before the signing time fails', async () => {
  const { manifest, signature } = await fx();
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch({ until: 'january 1 2026' }), now: NOW })), 'rootz:root-grant');
});
test('fixture: grant below the root threshold fails (registry mode: the signer count; chain mode: it never executed)', async () => {
  const { manifest, signature } = await fx();
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch({ signers: OWNERS.slice(0, 1) }), now: NOW, chain: false })), 'rootz:root-grant');
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch({ signers: OWNERS.slice(0, 1) }), now: NOW })), 'chain:acts');
});
test('fixture: expired terms of use fail', async () => {
  const { manifest, signature } = await fx({ expiresAt: '2001-01-01T00:00:00Z' });
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW })), 'rootz:terms');
});
test('fixture: signing time outside the binding window fails', async () => {
  const { manifest, signature } = await fx({ createdAt: '2020-01-01T00:00:00Z' });
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW })), 'rootz:binding-window');
});
test('fixture: revoked status fails when a status source is given', async () => {
  const { manifest, signature } = await fx();
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW, status: async () => 'Revoked' })), 'rootz:status');
});
test('fixture: binding lifted from another manifest (different P-256 key) fails', async () => {
  const a = await fx(); const m = await makeManifest({ name: 'Example Markets LLC' });
  const manifest = m.build(a.manifest.issuer.rootz);
  const signature = await signManifest(manifest, m.k.privateJwk);
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW })), 'rootz:binding-subject');
});
test('fixture: tampering with the binding after signing breaks the manifest signature', async () => {
  const { manifest, signature } = await fx();
  manifest.issuer.rootz.binding.not_after = '2099-01-01T00:00:00Z';
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: fixtureFetch(), now: NOW })), 'cpwp:signature');
});

// ---------- Live red-team cases against corpid.rootz.global ----------
test('LIVE: a forgery with no binding passes CPWP but fails Rootz', { skip: !live }, async () => {
  const m = await makeManifest({ name: 'Other Markets LLC', hint: 'OtherMarkets', createdAt: '2020-01-01T00:00:00Z', expiresAt: '2001-01-01T00:00:00Z' });
  const manifest = m.build(null); const signature = await signManifest(manifest, m.k.privateJwk);
  assert.equal((await verifyManifest(manifest, signature)).ok, true, 'CPWP alone accepts it');
  const r = await verifyWithRootz(manifest, signature);
  assert.equal(failed(r), 'rootz:binding');
});
test('LIVE: forger invents an "Other Markets" Digital Name — no CorpID record', { skip: !live }, async () => {
  const attacker = ethKey();
  const { manifest, signature } = await signedWithBinding({ name: 'Other Markets LLC', digitalName: ethKey().address, legalName: 'Other Markets LLC', signerKey: attacker });
  assert.equal(failed(await verifyWithRootz(manifest, signature)), 'rootz:digital-name');
});
test('LIVE: forger claims Rootz Corp with their own key — the root never granted it', { skip: !live }, async (t) => {
  const attacker = ethKey();
  const { manifest, signature } = await signedWithBinding({ name: 'Rootz Corp.', digitalName: ROOTZ_DN, legalName: 'Rootz Corp.', signerKey: attacker });
  const r = await verifyWithRootz(manifest, signature);
  assert.equal(r.ok, false);
  // Free public Ethereum endpoints rate-limit parallel test runs; the verifier then fails closed (chain:read), which is
  // correct but says nothing about this case. Report that as inconclusive rather than as a pass or a failure.
  if (failed(r) === 'chain:read') return t.skip('public Ethereum endpoints rate-limited this run; failed closed (chain:read)');
  assert.equal(failed(r), 'rootz:root-grant');
});
test('LIVE: forger names the real authorized Rootz key as signer but cannot sign as it', { skip: !live }, async () => {
  const attacker = ethKey();
  const { manifest, signature } = await signedWithBinding({ name: 'Rootz Corp.', digitalName: ROOTZ_DN, legalName: 'Rootz Corp.', signerKey: attacker, claimedSigner: ROOTZ_SIGNER });
  assert.equal(failed(await verifyWithRootz(manifest, signature)), 'rootz:binding-signature');
});

// ---------- Regression: red-team findings F1–F11 (2026-12-01), with acts shaped as CorpID presents them ----------
// Each act carries CorpID's structured fields, so a "block" is the fix working, not a missing field.
const rtFetch = (o) => withChain(rtFetchRaw(o));
function rtFetchRaw({ acts, corp = {} }) {
  return async (url) => {
    const u = new URL(url);
    if (u.pathname.endsWith('/resolve')) return { status: 200, json: async () => ({ slug: 'example', corp_id: `corp:example:${FIX_DN}`, legal_name: 'Example Markets LLC', jurisdiction: 'US-DE', digital_name: FIX_DN, status: 'reference', registry_refs: [{ registry: 'Delaware Division of Corporations', id: '1234567', role: 'legal-entity-reference' }], ...corp }) };
    return { status: 200, json: async () => ({ address: FIX_DN, chain_id: 1, is_contract: true, root_control: { owners: OWNERS, threshold: 2 }, acts }) };
  };
}
const grantAct = (o = {}) => ({ at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xg', kind: 'authorization-statement', interpretation: 'text-parsed', depth: 'contract-verified-message',
  subject: K.address, scope: 'secure messages', until: '2027-07-17T23:59:59.000Z', until_text: 'july 17 2027',
  text: `The wallet ${K.address} is authorized for secure messages by Example until july 17 2027`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })), ...o });
const rt = async (acts, corp, over) => { const { manifest, signature } = await fx(over); return verifyWithRootz(manifest, signature, { fetch: rtFetch({ acts, corp }), now: NOW }); };

test('F1 revocation after the grant (before signing) ends it', async () => {
  const r = await rt([grantAct(), grantAct({ at: '2026-11-15T00:00:00Z', tx_hash: '0xr', text: `The wallet ${K.address} is no longer authorized by Example`, until: null, until_text: null })]);
  assert.equal(r.ok, false); assert.equal(failed(r), 'rootz:root-grant');
});
test('F1 an act parsed as a grant but saying "is NOT authorized" is not a grant', async () => {
  const r = await rt([grantAct({ text: `The wallet ${K.address} is NOT authorized for secure messages by Example` , until: null, until_text: null })]);
  assert.equal(r.ok, false);
});
test('F1 a structured revocation act ends the grant', async () => {
  const r = await rt([grantAct(), { ...grantAct({ at: '2026-11-15T00:00:00Z', tx_hash: '0xr' }), kind: 'revocation', text: `Revoke ${K.address}` }]);
  assert.equal(r.ok, false);
});
test('F2 a grant to another wallet that mentions K does not authorize K', async () => {
  const X = ethKey();
  const r = await rt([grantAct({ subject: X.address, text: `The wallet ${X.address} is authorized for secure messages by Example until july 17 2027, replacing compromised wallet ${K.address}` })]);
  assert.equal(r.ok, false); assert.match(r.checks.find((c) => c.id === 'rootz:root-grant').detail, /not a grant to it/);
});
test('F3 an end date CorpID could not parse fails closed', async () => {
  const r = await rt([grantAct({ until: null, until_text: '8/22/2025', text: `The wallet ${K.address} is authorized for secure messages until 8/22/2025` })]);
  assert.equal(r.ok, false); assert.match(r.checks.find((c) => c.id === 'rootz:root-grant').detail, /no readable end date/);
});
test('F4 a draft registry record is refused', async () => {
  const r = await rt([grantAct()], { status: 'draft' });
  assert.equal(failed(r), 'rootz:registry-status');
});
test('F5 a grant whose scope is not signing fails', async () => {
  const r = await rt([grantAct({ scope: 'invoice payments', text: `The wallet ${K.address} is authorized for invoice payments by Example until july 17 2027` })]);
  assert.equal(r.ok, false); assert.match(r.checks.find((c) => c.id === 'rootz:root-grant').detail, /does not cover manifest signing/);
});
test('F5 the "secure messages" scope passes but is caveated', async () => {
  const r = await rt([grantAct()]);
  assert.equal(r.ok, true); assert.ok(r.caveats.some((c) => /secure messages/.test(c)));
});
test('F6 a failed result claims nothing in proves', async () => {
  const r = await rt([grantAct()], { status: 'draft' });
  assert.deepEqual(r.proves, []);
});
test('F7 an act with no readable time is ignored', async () => {
  const r = await rt([grantAct({ at: null })]);
  assert.equal(r.ok, false);
});
test('F8 no terms expiry is caveated', async () => {
  const r = await rt([grantAct()], {}, { expiresAt: null });
  assert.ok(r.caveats.some((c) => /no expiry for its terms/.test(c)));
});
test('F9 an empty legal name never matches', async () => {
  const { manifest, signature } = await signedWithBinding({ name: '', digitalName: FIX_DN, legalName: '', signerKey: K });
  const r = await verifyWithRootz(manifest, signature, { fetch: rtFetch({ acts: [grantAct()], corp: { legal_name: '' } }), now: NOW });
  assert.equal(failed(r), 'rootz:legal-name');
});
test('F10 a grant that has ended by now FAILS when the signing time is only declared (blind review 2026-12-01: was a caveat)', async () => {
  const r = await verifyWithRootz(...Object.values(await fx()), { fetch: rtFetch({ acts: [grantAct()] }), now: Date.parse('2028-01-01T00:00:00Z') });
  assert.equal(failed(r), 'rootz:still-authorized'); assert.match(r.checks.find((c) => c.id === 'rootz:still-authorized').detail, /grant ended 2027-07-17/);
});
test('F11 a stale root read is caveated in registry mode; in chain mode the record is read from Ethereum, so it does not matter', async () => {
  const { manifest, signature } = await fx();
  const f = async (url) => { const r = await rtFetchRaw({ acts: [grantAct()] })(url); const b = await r.json(); if (!url.includes('/resolve')) b.stale_while_refreshing = true; return { status: 200, json: async () => b }; };
  assert.ok((await verifyWithRootz(manifest, signature, { fetch: withChain(f), now: NOW, chain: false })).caveats.some((c) => /cached copy/.test(c)));
  const r = await verifyWithRootz(manifest, signature, { fetch: withChain(f), now: NOW });
  assert.equal(r.ok, true); assert.ok(!r.caveats.some((c) => /cached copy/.test(c)));
});
test('network failure fails closed, never throws to ok', async () => {
  const { manifest, signature } = await fx();
  const r = await verifyWithRootz(manifest, signature, { fetch: async () => { throw new Error('offline'); }, now: NOW });
  assert.equal(r.ok, false);
});
test('a revocation CorpID labels a plain "statement" (no subject) still ends the grant', async () => {
  const r = await rt([grantAct(), { at: '2026-11-15T00:00:00Z', result: 'success', tx_hash: '0xrv', kind: 'statement', interpretation: 'text-parsed',
    text: `Example revokes the authorization of wallet ${K.address}.`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) }]);
  assert.equal(r.ok, false); assert.match(r.checks.find((c) => c.id === 'rootz:root-grant').detail, /0xrv.*not a grant/);
});
test('a revocation signed by only one owner: registry mode ignores it; chain mode refuses an index listing a non-execution', async () => {
  const acts = [grantAct(), { at: '2026-11-15T00:00:00Z', result: 'success', tx_hash: '0xrv', kind: 'statement',
    text: `Example revokes the authorization of wallet ${K.address}.`, signers: OWNERS.slice(0, 1).map((x) => ({ owner: x })) }];
  const { manifest, signature } = await fx();
  assert.equal((await verifyWithRootz(manifest, signature, { fetch: rtFetch({ acts }), now: NOW, chain: false })).ok, true);
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: rtFetch({ acts }), now: NOW })), 'chain:acts');
});

// ---------- Regression: step-3 red team (2026-12-01) ----------
test('S1 a "claimed" record (domain control only) is refused', async () => {
  assert.equal(failed(await rt([grantAct()], { status: 'claimed' })), 'rootz:registry-status');
});
test('S1 a reference record with no legal-entity registry citation is refused', async () => {
  assert.equal(failed(await rt([grantAct()], { registry_refs: [] })), 'rootz:registry-status');
});
for (const [label, text] of [
  ['cancelled', (k) => `Authority of ${k} is cancelled effective today.`],
  ['removed', (k) => `${k} has been removed as an authorized signer.`],
  ['replaced', (k) => `Replace ${k} with 0x2222222222222222222222222222222222222222.`],
  ['no 0x prefix', (k) => `Wallet ${k.slice(2)} no longer acts for Example.`],
  ['lower case', (k) => `wallet ${k.toLowerCase()} is cancelled.`],
]) test(`S2 a later root act about the key (${label}) ends the grant`, async () => {
  const r = await rt([grantAct(), { at: '2026-11-15T00:00:00Z', result: 'success', tx_hash: '0xs2', kind: 'statement', text: text(K.address), signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) }]);
  assert.equal(r.ok, false, label);
});
test('S3 a newer grant that shortens the term governs; no fallback to the older grant', async () => {
  const r = await rt([grantAct(), grantAct({ at: '2026-11-01T00:00:00Z', tx_hash: '0xshort', until: '2026-11-10T23:59:59.000Z', until_text: 'november 10 2026', text: `The wallet ${K.address} is authorized for secure messages by Example until november 10 2026` })]);
  assert.equal(r.ok, false); assert.match(r.checks.find((c) => c.id === 'rootz:root-grant').detail, /0xshort.*ended/);
});
test('a renewal (newer grant, longer term) still passes', async () => {
  const r = await rt([grantAct({ until: '2026-11-20T23:59:59.000Z', until_text: 'november 20 2026' }), grantAct({ at: '2026-11-15T00:00:00Z', tx_hash: '0xrenew' })]);
  assert.equal(r.ok, true);
});
test('a 1-of-1 root is caveated', async () => {
  const f = async (url) => { const r = await rtFetchRaw({ acts: [grantAct({ signers: [{ owner: OWNERS[0] }] })] })(url); const b = await r.json(); if (!url.includes('/resolve')) b.root_control = { owners: [OWNERS[0]], threshold: 1 }; return { status: 200, json: async () => b }; };
  const { manifest, signature } = await fx();
  const r = await verifyWithRootz(manifest, signature, { fetch: withChain(f), now: NOW });
  assert.equal(r.ok, true); assert.ok(r.caveats.some((c) => /single key controls it/.test(c)));
});

// ---------- Regression: final red team  ----------
test('T1 a grant and a revocation at the same instant: not authorized, whichever is listed first', async () => {
  const rev = { at: '2026-10-01T00:00:00Z', result: 'success', tx_hash: '0xrev', kind: 'statement', text: `Example revokes the authorization of wallet ${K.address}.`, signers: OWNERS.slice(0, 2).map((x) => ({ owner: x })) };
  assert.equal((await rt([grantAct(), rev])).ok, false);
  assert.equal((await rt([rev, grantAct()])).ok, false);
});
test('T2 a grant with no end date is refused', async () => {
  assert.equal((await rt([grantAct({ until: null, until_text: null, text: `The wallet ${K.address} is authorized for secure messages by Example` })])).ok, false);
});
test('T3 a root that is not an Ethereum mainnet contract is refused', async () => {
  const f = async (url) => { const r = await rtFetchRaw({ acts: [grantAct()] })(url); const b = await r.json(); if (!url.includes('/resolve')) { b.chain_id = 137; } return { status: 200, json: async () => b }; };
  const { manifest, signature } = await fx();
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: withChain(f), now: NOW })), 'rootz:root-grant');
});
test('T4 the legal name must match exactly (case included)', async () => {
  const { manifest, signature } = await signedWithBinding({ name: 'EXAMPLE MARKETS LLC', digitalName: FIX_DN, legalName: 'EXAMPLE MARKETS LLC', signerKey: K });
  assert.equal(failed(await verifyWithRootz(manifest, signature, { fetch: rtFetch({ acts: [grantAct()] }), now: NOW })), 'rootz:legal-name');
});
test('every result carries the "never true or correct" caveat, even an early failure', async () => {
  const { manifest, signature } = await fx();
  const r = await verifyWithRootz({ ...manifest, issuer: { ...manifest.issuer, rootz: undefined } }, signature, { fetch: rtFetch({ acts: [grantAct()] }), now: NOW });
  assert.ok(r.caveats.some((c) => /never says the content is true/.test(c)));
});
