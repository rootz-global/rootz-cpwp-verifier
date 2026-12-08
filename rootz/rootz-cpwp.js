// rootz-cpwp.js — Rootz authority check for CPWP manifests.
//
// CPWP's own verifyManifest() checks the signature against the public key carried INSIDE the manifest, and its
// "issuer-binding" check only confirms the party id was derived from that same key. Anyone can therefore sign as
// anyone. This module adds the missing link:
//
//   manifest P-256 key  ──(key binding, signed by K)──▶  Ethereum key K
//   K  ──(grant executed by the corporate root, at threshold, on chain)──▶  Digital Name (the org's root)
//   Digital Name  ──(CorpID registry record)──▶  legal name the manifest claims
//
// Two-sided binding: the P-256 key signs the manifest, which embeds the binding ("I act under N"); the binding is
// signed by K, which is granted by N's root ("N vouches for this P-256 key and this party").
//
// What it proves and does not prove is reported with every result. Validation needs no account.

import { canonicalJson, sha256Hex, utf8 } from './canonical.js';
import { eip191Recover, hexToBytes } from './eth.js';
import { isWebAuthnSignature, verifyWebAuthnManifest } from './webauthn.js';
import { readRootOnChain, DEFAULT_ETH_RPCS, GRANT_RE, IDENTITY_RE } from './chain-verify.js';
import { FILING_TOOL, sameEntityName } from './filing.js';
import { verifyAnchor } from './time-anchor.js';

export const BINDING_VERSION = 'cpwp-key-binding/1';

// CPWP's own check (schema, signature, party derivation, content hash) is not part of this code: it belongs to the CPWP
// publisher's SDK. Plug it in once with setCpwpVerifier({ verifyManifest }), or per call with opts.cpwp. It must be
// verifyManifest(manifest, signature, { contentSha256 }) → { ok, checks: [{ id, pass, detail }] }. Without one, every verification fails with the check "cpwp:plugin".
let defaultCpwp = null;
export function setCpwpVerifier(impl) {
  if (impl !== null && typeof impl?.verifyManifest !== 'function') throw new TypeError('setCpwpVerifier needs an object with verifyManifest()');
  defaultCpwp = impl;
}
export const getCpwpVerifier = () => defaultCpwp;
export const DEFAULT_CORPID = 'https://corpid.rootz.global';
const SKEW_MS = 5 * 60 * 1000;

// A raw CPWP signature: ECDSA P-256 / SHA-256 over the UTF-8 canonical JSON of the manifest, IEEE P1363 (r‖s), base64url.
async function p256ManifestSignatureOk(manifest, signature) {
  try {
    if (typeof signature !== 'string' || !/^[A-Za-z0-9_-]+$/.test(signature)) return false;
    const bin = atob(signature.replace(/-/g, '+').replace(/_/g, '/'));
    const sig = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const jwk = manifest?.issuer?.publicJwk;
    if (jwk?.kty !== 'EC' || jwk?.crv !== 'P-256') return false;
    const key = await globalThis.crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await globalThis.crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, utf8(canonicalJson(manifest)));
  } catch { return false; }
}

/** SHA-256 over the RFC 7638 thumbprint input of a P-256 public key, written as lowercase hex (RFC 7638 itself uses base64url). */
export async function jwkThumbprint(jwk) {
  return sha256Hex(canonicalJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
}

/**
 * The statement the authorized Ethereum key K signs: "this P-256 key and this party act for Digital Name N".
 * Same signing scheme as CorpID authority envelopes: EIP-191 over the 32-byte SHA-256 of the canonical JSON.
 */
/**
 * `key` (optional) declares how the key signs. Absent = a raw P-256 key (CPWP's own signature format).
 * { type: 'webauthn-es256', rp_id, origins: [...] } = a passkey for that relying party; the verifier then accepts ONLY
 * passkey signatures from it, for that site, so a software key cannot pass itself off as one, nor a passkey as raw.
 */
export async function buildKeyBinding({ digitalName, legalName, signerAddress, publicJwk, party, issuedAt, notAfter, scope = 'cpwp-manifest-signing', key }) {
  if (key && !(key.type === 'webauthn-es256' && typeof key.rp_id === 'string' && Array.isArray(key.origins) && key.origins.length)) throw new Error('key must be { type: "webauthn-es256", rp_id, origins[] }');
  return {
    ...(key ? { key: { type: key.type, rp_id: key.rp_id, origins: [...key.origins] } } : {}),
    version: BINDING_VERSION,
    digital_name: digitalName,
    legal_name: legalName,
    signer: signerAddress,
    subject: { p256_thumbprint: await jwkThumbprint(publicJwk), canton_party: party },
    scope,
    issued_at: issuedAt,
    not_after: notAfter,
  };
}

export async function bindingDigestBytes(binding) {
  return hexToBytes(await sha256Hex(canonicalJson(binding)));
}

const lc = (s) => String(s || '').toLowerCase();
const MONTHS = { january: 0, february: 1, march: 2, april: 3, may: 4, june: 5, july: 6, august: 7, september: 8, october: 9, november: 10, december: 11 };

/** "… until july 17 2027" → end of that UTC day. Text-parsed, so reported at that grade. */
export function parseUntil(text) {
  const m = /until\s+([a-z]+)\s+(\d{1,2}),?\s+(\d{4})/i.exec(text || '');
  if (!m || MONTHS[lc(m[1])] === undefined) return null;
  return Date.UTC(Number(m[3]), MONTHS[lc(m[1])], Number(m[2]), 23, 59, 59);
}

/** Scopes a root grant may carry for a key to sign CPWP manifests. Anything else fails; non-exact matches are caveated. */
export const MANIFEST_SCOPES = ['cpwp-manifest-signing', 'secure messages', 'signed publications'];
const NEGATION = /\b(not|no longer|revok\w*|unauthori[sz]ed|rescind\w*|withdraw\w*|terminat\w*|suspend\w*)\b/i;

/**
 * Decide whether `key` held a grant from the corporate root at `atMs`.
 * Rule: among executed root acts at threshold, on or before atMs, that are ABOUT this key (CorpID's structured
 * subject, or the address appearing in the text with or without 0x), the NEWEST one governs. It must itself be a
 * valid grant (structured authorization-statement for this subject, not negated, in scope, not expired at atMs).
 * Anything else (a revocation, a replacement, a shortened term, wording we cannot read) ends or changes the
 * authority and fails closed: "needs review". An older grant is never used as a fallback.
 */
export function findRootGrant(rootControl, key, atMs) {
  const owners = (rootControl?.root_control?.owners || []).map(lc);
  const threshold = Number(rootControl?.root_control?.threshold);
  if (!Number.isFinite(threshold) || threshold < 1) return { ok: false, reasons: ['root threshold unknown'] };
  const bare = lc(key).replace(/^0x/, '');
  const signersOf = (a) => new Set((a.signers || []).map((s) => lc(s.owner)).filter((o) => owners.includes(o)));
  const about = (rootControl?.acts || []).filter((a) => a.result === 'success' && Number.isFinite(Date.parse(a.at))
    && (lc(a.subject) === lc(key) || lc(a.text).includes(bare)) && (rootControl.executedAtThreshold === true || signersOf(a).size >= threshold));
  const before = about.filter((a) => Date.parse(a.at) <= atMs).sort((x, y) => Date.parse(y.at) - Date.parse(x.at));
  const later = about.filter((a) => Date.parse(a.at) > atMs);
  if (!before.length) {
    const r = later.length ? [`the root's first act about ${key} (${later[0].tx_hash}, ${later[0].at}) is after the signing time`] : [`no executed root grant names ${key} as its subject`];
    return { ok: false, reasons: r };
  }
  const a = before[0];
  const fail = (why) => ({ ok: false, reasons: [`the most recent root act about this key before signing (${a.tx_hash}, ${a.at}) ${why}`] });
  const tied = before.filter((x) => Date.parse(x.at) === Date.parse(a.at));
  if (tied.length > 1) { // several acts at the same instant: every one of them must be a valid grant
    const others = tied.slice(1).map((x) => findRootGrant({ ...rootControl, acts: [x] }, key, atMs));
    if (!others.every((r) => r.ok)) return fail(`shares its time with another root act about this key that is not a grant (${tied.length} acts at ${a.at})`);
  }
  if (a.kind !== 'authorization-statement' || lc(a.subject) !== lc(key)) return fail('is not a grant to it; it ends or changes its authority (needs review)');
  if (NEGATION.test(a.text || '')) return fail('negates the grant');
  const until = a.until ? Date.parse(a.until) : null;
  if (!Number.isFinite(until)) return fail('has no readable end date; a grant must state one (failing closed)');
  if (until < atMs) return fail(`ended ${a.until}`);
  const scope = lc(a.scope).trim();
  if (!MANIFEST_SCOPES.includes(scope)) return fail(`has scope "${a.scope ?? 'none'}", which does not cover manifest signing`);
  const signers = signersOf(a);
  return { ok: true, act: a, until, signers: [...signers], threshold, owners: owners.length, scope, laterActs: later };
}

async function getJson(fetchImpl, url) {
  try {
    const r = await fetchImpl(url, { headers: { accept: 'application/json' } });
    const body = await r.json().catch(() => null);
    return { status: r.status, body };
  } catch (e) { return { status: 0, body: null, error: e.message }; }
}

/**
 * Verify a CPWP manifest the CPWP way, then check who it speaks for.
 * opts: { contentSha256, now, fetch, corpid, status: async (manifestId) => 'Active'|'Revoked'|'Superseded'|null,
 *         trustedTime: async (manifest, signature) => { at, source } | null,
 *         chain: true (default: read the root's whole executed record on Ethereum; CorpID is only the index) | false
 *         (trust CorpID's report, and say so), ethRpcs: [urls],
 *         anchor: a rootz-time-anchor/1 receipt (proves when the signed manifest existed), polygonRpcs: [urls],
 *         filingCheck: the JSON from scripts/check-filing.mjs, run by you (the legal link checked without the registry),
 *         cpwp: { verifyManifest } (CPWP's own check; default: the one given to setCpwpVerifier) }
 * Returns { ok, checks[{id,pass,detail}], proves[], does_not_prove[], caveats[], authority }
 */
export async function verifyWithRootz(manifest, signature, opts = {}) {
  const now = opts.now ?? Date.now();
  const fetchImpl = opts.fetch ?? globalThis.fetch;
  const corpid = opts.corpid ?? DEFAULT_CORPID;
  const checks = [];
  const caveats = [];
  const add = (id, pass, detail, grade) => checks.push({ id, pass, detail, ...(grade ? { grade } : {}) });
  const onChain = opts.chain !== false;
  const done = (authority = null) => { if (!caveats.some((c) => /origin and that it is unaltered/.test(c))) caveats.push('Rootz checks origin and that the manifest is unaltered; it never says the content is true or correct.'); const ok = checks.length > 0 && checks.every((c) => c.pass === true); return { ok, checks, caveats, authority,
    proves: !ok ? [] : [
      'The manifest was signed by the P-256 key it names (directly, or through a passkey assertion whose challenge commits to it), and the file matches the committed hash (when a file is given).',
      'That key is bound to a party id and to a Digital Name by a statement signed by an Ethereum key.',
      onChain ? 'That Ethereum key was granted authority by the corporate root: the root\'s whole executed record was read on Ethereum (complete against the Safe\'s nonce), the Safe executed the grant at its threshold, and no later act revoked it before the time judged.'
        : 'That Ethereum key was granted authority by the corporate root, as reported by the CorpID registry (not re-read on Ethereum by this check).',
    ],
    does_not_prove: [
      'That the content is true or correct. It proves who published it and that it is unaltered.',
      'That the declared signing time is real, unless a trusted time source is given.',
      'Anything about copies, recipients or leaks (that is the watermark layer).',
    ] }; };

  // 1. CPWP's own checks: schema, signature, party derivation, content hash.
  const cpwp = opts.cpwp ?? defaultCpwp;
  if (typeof cpwp?.verifyManifest !== 'function') { add('cpwp:plugin', false, 'no CPWP verifier was given: pass opts.cpwp or call setCpwpVerifier() with the CPWP SDK\'s verifyManifest'); return done(); }
  let base;
  try { base = await cpwp.verifyManifest(manifest, isWebAuthnSignature(signature) ? 'AA' : signature, { contentSha256: opts.contentSha256 }); }
  catch (e) { add('cpwp:plugin', false, `the CPWP plug-in failed to run: ${e?.message ?? e}`); return done(); }
  if (!(base && typeof base.ok === 'boolean' && Array.isArray(base.checks) && base.checks.every((c) => c && typeof c.id === 'string' && typeof c.pass === 'boolean'))) {
    add('cpwp:plugin', false, 'the CPWP plug-in returned something other than { ok, checks: [{ id, pass, detail }] }'); return done();
  }
  // Checked by Rootz's own code whatever the plug-in says: the authority result must not rest on the plug-in.
  const jwk = manifest?.issuer?.publicJwk;
  const pubOk = !!jwk && typeof jwk === 'object' && jwk.kty === 'EC' && jwk.crv === 'P-256' && typeof jwk.x === 'string' && typeof jwk.y === 'string' && jwk.d === undefined;
  add('rootz:public-key', pubOk, pubOk ? 'the manifest carries a P-256 public key' : (jwk?.d !== undefined ? 'the manifest carries its private key (JWK "d"): its signing key is published' : 'the manifest does not carry a P-256 public key'));
  if (!pubOk) return done();
  if (opts.contentSha256 !== undefined) {
    const same = opts.contentSha256 === manifest?.content?.sha256;
    add('rootz:content', same, same ? 'the file\'s sha256 is the one the manifest commits to (checked by Rootz)' : 'the file\'s sha256 differs from the one the manifest commits to');
    if (!same) return done();
  }
  const declared = manifest?.issuer?.rootz?.binding?.key;
  const bound = !!manifest?.issuer?.rootz?.binding;
  if (isWebAuthnSignature(signature)) {
    // Passkey signature: CPWP's raw-signature check does not apply; the WebAuthn assertion replaces it.
    const rest = base.checks.filter((x) => x.id !== 'signature');
    for (const c of rest) add(`cpwp:${c.id}`, c.pass, c.detail);
    // The plug-in saw a placeholder signature, so its "signature" check is expected to fail. Any other "no" stands,
    // including an ok:false with no failing check to show for it.
    if (!base.ok && !base.checks.some((x) => x.id === 'signature' && !x.pass)) { add('cpwp:plugin', false, 'the CPWP plug-in refused the manifest without a failing check'); return done(); }
    if (!checks.every((c) => c.pass)) return done();
    if (bound && declared && !(typeof declared.rp_id === 'string' && Array.isArray(declared.origins) && declared.origins.length && declared.origins.every((o) => typeof o === 'string'))) { add('rootz:key-type', false, 'the binding\'s passkey declaration is malformed (needs rp_id and origins)'); return done(); }
    if (bound && declared?.type !== 'webauthn-es256') { add('rootz:key-type', false, 'the binding declares a raw key; a passkey signature is not accepted for it'); return done(); }
    if (bound) add('rootz:key-type', true, `the binding declares a passkey for ${declared.rp_id} (${declared.origins.join(', ')})`);
    // The relying party and origins come from the company's binding; the caller's options apply only to an unbound key.
    const policy = bound ? { rpId: declared.rp_id, allowedOrigins: declared.origins, requireDeviceBound: opts.webauthn?.requireDeviceBound } : (opts.webauthn || {});
    const w = verifyWebAuthnManifest(manifest, signature, policy);
    for (const c of w.checks) add(c.id, c.pass, c.detail);
    caveats.push(`Passkey signature. The authenticator approved a request whose challenge is this manifest's hash; what the person was shown is not proven. UP/UV and the backup flags are reported by the key holder's authenticator, not attested, so neither the hardware nor the gesture is proven.${w.intent?.backupEligible ? ' This credential reports itself syncable: the key can exist on other devices.' : ''} signCount is not checked (no credential record is kept).`);
    if (!checks.every((c) => c.pass)) return done();
  } else {
    for (const c of base.checks) add(`cpwp:${c.id}`, c.pass, c.detail);
    if (!base.ok || !checks.every((c) => c.pass)) { if (checks.every((c) => c.pass)) add('cpwp:plugin', false, 'the CPWP plug-in refused the manifest without a failing check'); return done(); }
    // Checked again here, by Rootz's own code: the authority result must not rest on the plug-in's signature check.
    const own = await p256ManifestSignatureOk(manifest, signature);
    add('rootz:signature', own, own ? 'ECDSA P-256 signature over the canonical manifest, checked by Rootz' : 'the signature does not match the manifest (Rootz\'s own check), although the CPWP plug-in accepted it');
    if (!own) return done();
    if (declared?.type === 'webauthn-es256') { add('rootz:key-type', false, 'the binding declares a passkey; a raw signature is not accepted for it'); return done(); }
  }

  // 2. The binding must be present and signed into the manifest (it sits under issuer, which the P-256 key signed).
  const b = manifest.issuer?.rootz;
  if (!b?.binding || !b?.signature) { add('rootz:binding', false, 'no Rootz key binding: the manifest names no Digital Name, so nothing says whose key this is'); return done(); }
  const binding = b.binding;
  if (binding.version !== BINDING_VERSION) { add('rootz:binding', false, `unsupported binding version ${binding.version}`); return done(); }

  // 3. The binding names exactly this P-256 key and this party (key side of the two-sided binding).
  const tp = await jwkThumbprint(manifest.issuer.publicJwk);
  const sameKey = binding.subject?.p256_thumbprint === tp;
  const sameParty = binding.subject?.canton_party === manifest.issuer.party;
  add('rootz:binding-subject', sameKey && sameParty, sameKey && sameParty ? 'binding names this signing key and this party'
    : `binding names ${sameKey ? '' : 'a different key '}${sameParty ? '' : 'a different party'}`.trim());
  if (!(sameKey && sameParty)) return done();
  if (binding.scope !== 'cpwp-manifest-signing') { add('rootz:binding-scope', false, `binding scope is ${binding.scope}, not cpwp-manifest-signing`); return done(); }

  // 4. Who signed the binding (org side).
  let recovered;
  try { recovered = eip191Recover(await bindingDigestBytes(binding), b.signature); } catch (e) { add('rootz:binding-signature', false, `unreadable: ${e.message}`); return done(); }
  const sigOk = lc(recovered) === lc(binding.signer);
  add('rootz:binding-signature', sigOk, sigOk ? `binding signed by ${recovered}` : `binding signature recovers to ${recovered}, not ${binding.signer}`);
  if (!sigOk) return done();

  // 5. Time. The manifest's createdAt is declared by the signer unless a trusted time source vouches for it.
  let at = Date.parse(manifest.createdAt);
  let timeGrade = 'declared';
  if (opts.anchor) {
    // A time anchor: judge authority as of the block that proves the signed manifest existed.
    const t = await verifyAnchor(opts.anchor, manifest, signature, { fetch: fetchImpl, ...(opts.polygonRpcs ? { rpcs: opts.polygonRpcs } : {}) });
    for (const c of t.checks) add(c.id, c.pass, c.detail);
    if (!t.ok) return done();
    const declaredOk = Number.isFinite(at) && at <= Date.parse(t.at) + SKEW_MS;
    add('time:declared-before-anchor', declaredOk, declaredOk ? `declared signing time ${manifest.createdAt} is before the anchor` : `declared signing time ${manifest.createdAt} is after the anchor (${t.at})`);
    if (!declaredOk) return done();
    at = Date.parse(t.at); timeGrade = `anchored (Polygon block ${t.block})`;
  } else if (opts.trustedTime) {
    const t = await opts.trustedTime(manifest, signature);
    if (t?.at) { at = Date.parse(t.at); timeGrade = `trusted (${t.source})`; }
  }
  if (timeGrade === 'declared') caveats.push('Signing time is the time the signer wrote into the manifest. Without a receipt or anchor, a backdated manifest is not detected.');
  const timeOk = Number.isFinite(at) && at <= now + SKEW_MS;
  add('rootz:time', timeOk, timeOk ? `signing time ${new Date(at).toISOString()}` : 'signing time missing or in the future', timeGrade);
  if (!timeOk) return done();
  const inWindow = Date.parse(binding.issued_at) <= at && at <= Date.parse(binding.not_after);
  add('rootz:binding-window', inWindow, inWindow ? `binding valid ${binding.issued_at} → ${binding.not_after}` : `signed at ${new Date(at).toISOString()}, outside the binding window ${binding.issued_at} → ${binding.not_after}`);
  if (!inWindow) return done();

  // 6. The Digital Name: which corporation is it, and does that match the name the manifest claims?
  const res = await getJson(fetchImpl, `${corpid}/api/v1/resolve?identifier=${encodeURIComponent(binding.digital_name)}`);
  if (res.status !== 200 || !res.body?.slug) {
    add('rootz:digital-name', false, `no CorpID record for Digital Name ${binding.digital_name}`);
    return done();
  }
  const corp = res.body;
  // Whose is the Digital Name? Two kinds of evidence are accepted, and the result says which was used:
  //  - the registry's "reference" grade (CorpID's operator checked the legal-entity record): a shortcut;
  //  - your own filing check (opts.filingCheck, from scripts/check-filing.mjs), matched below against the filing the
  //    Safe pinned on chain. With it, the registry is not needed for the name; it stays the index of transactions.
  // CorpID record status: draft = nothing proven; claimed = control of a domain only; reference = kept by the operator.
  const legalRef = (corp.registry_refs || []).find((r) => r.role === 'legal-entity-reference');
  const regOk = lc(corp.status) === 'reference' && !!legalRef;
  const filing = opts.filingCheck && opts.filingCheck.tool === FILING_TOOL ? opts.filingCheck : null;
  const regDetail = regOk
    ? `record grade "reference" (kept by the registry operator); cites ${legalRef.registry} ${legalRef.id}${corp.jurisdiction ? ` (${corp.jurisdiction})` : ''}`
    : `record grade "${corp.status ?? 'none'}"${legalRef ? '' : ', no legal-entity registry reference'}: a draft record proves nothing and a claimed record shows only control of a domain`;
  if (!filing) {
    add('rootz:registry-status', regOk, regOk ? regDetail : `${regDetail}. To establish the name without the registry, run scripts/check-filing.mjs on the filing the Digital Name's Safe pins on chain, and pass the result as filingCheck.`);
    if (!regOk) return done();
    caveats.push(`The legal link rests on the registry's "reference" grade, kept by its operator (CorpID, run by Rootz Corp.). Check it without the registry: run scripts/check-filing.mjs on the filing the Safe pins on chain (${legalRef.registry} ${legalRef.id}).`);
  } else if (!onChain) {
    add('rootz:filing', false, 'a filing check is matched against the Safe\'s on-chain identity statement, so it needs the chain read (chain: true)');
    return done();
  } else caveats.push(regOk ? `The registry grade is "reference" too; the name is also checked below against your own filing check.` : `The registry grade ("${corp.status ?? 'none'}") was not used; the name rests on your own filing check, matched below against the Safe's on-chain statement.`);
  if (corp.digital_name_basis) caveats.push(`How the Digital Name is tied to the legal entity, in the registry's own words: ${corp.digital_name_basis}`);
  const claimed = String(manifest.issuer.name || '').trim();
  const nameOk = !!claimed && manifest.issuer.name === binding.legal_name && (filing ? true : corp.legal_name === manifest.issuer.name); // exact match
  add('rootz:digital-name', lc(corp.digital_name) === lc(binding.digital_name), `Digital Name ${corp.digital_name}${corp.legal_name ? ` is listed as ${corp.legal_name}` : ''}${corp.jurisdiction ? ` (${corp.jurisdiction})` : ''}; registry basis: ${corp.digital_name_basis || 'n/a'}`);
  add('rootz:legal-name', nameOk, nameOk
    ? (filing ? `manifest issuer name matches the binding; the Safe's own statement and the filing are checked below` : `manifest issuer name matches the registered legal name`)
    : (filing ? `manifest says "${manifest.issuer.name}", the binding says "${binding.legal_name}"` : `manifest says "${manifest.issuer.name}", the Digital Name belongs to "${corp.legal_name}"`));
  if (!nameOk) return done();

  // 7. Was K authorized by that corporation's root at the signing time? Read from the root's executed acts.
  const rc = await getJson(fetchImpl, `${corpid}/api/v1/corps/${encodeURIComponent(corp.slug)}/root-control`);
  if (rc.status !== 200 || lc(rc.body?.address) !== lc(binding.digital_name) || rc.body?.chain_id !== 1 || rc.body?.is_contract !== true) { add('rootz:root-grant', false, 'could not read the corporate root as an Ethereum contract at the Digital Name'); return done(); }
  if (rc.body.stale_while_refreshing && !onChain) caveats.push('The root was read from a cached copy that was being refreshed; re-check the grant on Ethereum at its transaction hash.');
  // 7a. CorpID is the index (transaction hashes); the record itself is read from Ethereum: the Safe's owners, every
  // executed act (counted against its nonce, so none is missing), each act's time and text, and its identity statement.
  let source = rc.body;
  if (onChain) {
    const c = await readRootOnChain({ fetch: fetchImpl, rpcs: opts.ethRpcs ?? DEFAULT_ETH_RPCS, root: rc.body.address, index: rc.body, about: [binding.signer] });
    for (const x of c.checks) add(x.id, x.pass, x.detail);
    if (!c.ok) return done();
    const ids = c.acts.filter((a) => a.result === 'success' && a.at && a.text).map((a) => ({ a, m: IDENTITY_RE.exec(a.text) }))
      .filter((x) => x.m && lc(x.m[2]) === lc(rc.body.address)).sort((x, y) => Date.parse(y.a.at) - Date.parse(x.a.at));
    const named = ids.filter((x) => x.m[1].trim() === manifest.issuer.name);
    add('chain:identity', named.length > 0, named.length
      ? `the root itself states on chain that it is ${manifest.issuer.name} (${named[0].a.tx_hash}, ${named[0].a.at.slice(0, 10)}): "${named[0].a.text.slice(0, 160)}${named[0].a.text.length > 160 ? '…' : ''}"`
      : ids.length ? `the root's on-chain identity statements name ${ids.map((x) => `"${x.m[1]}"`).join(', ')}, not "${manifest.issuer.name}"` : 'the root has made no on-chain statement of whose it is');
    if (!named.length) return done();
    if (filing) {
      // The Safe pinned the filing by sha256 in its own statement; the caller's check must be of that very file, and an
      // active row must register this Safe's address as a trade name of the company the manifest names.
      const stmt = named[0].a.text; const pinned = /sha256\s+([0-9a-f]{64})/i.exec(stmt)?.[1]?.toLowerCase();
      const rows = (filing.rows || []).filter((r) => lc(r.tradename) === lc(rc.body.address));
      const active = rows.filter((r) => /^act/i.test(String(r.status || '').trim()));
      const parentOk = active.filter((r) => sameEntityName(r.parent_company, manifest.issuer.name));
      const problems = [
        ...(!pinned ? ['the Safe\'s identity statement pins no filing (no sha256 in it)'] : []),
        ...(pinned && lc(filing.sha256) !== pinned ? [`the filing checked has sha256 ${filing.sha256}, the Safe pinned ${pinned}`] : []),
        ...(pinned && lc(filing.sha256) === pinned && !rows.length ? ['no row of the pinned filing registers the Safe\'s address as a trade name'] : []),
        ...(rows.length && !active.length ? [`the filing's rows for the Safe are not active (${rows.map((r) => `${r.file_number}: ${r.status}`).join(', ')})`] : []),
        ...(active.length && !parentOk.length ? [`the filing names the Safe a trade name of ${[...new Set(active.map((r) => `"${r.parent_company}"`))].join(', ')}, not "${manifest.issuer.name}"`] : []),
      ];
      add('rootz:filing', problems.length === 0, problems.length === 0
        ? `your filing check (sha256 ${pinned.slice(0, 16)}…, the file the Safe pinned on chain, from ${filing.source || 'a copy you supplied'}) has ${parentOk.length} active row(s) registering ${rc.body.address} as a trade name of ${parentOk[0].parent_company}: file ${parentOk.map((r) => r.file_number).join(', ')}${parentOk[0].county_filing_date ? `, filed ${parentOk[0].county_filing_date}` : ''}`
        : problems.join('; '));
      if (problems.length) return done();
    }
    caveats.push('The root\'s identity statement is the company\'s own declaration, executed by its multisig. The legal-entity link it cites is a public record (for example a state trade-name filing): the registry\'s "reference" grade says its operator checked it; anyone can check it again.');
    source = { ...rc.body, executedAtThreshold: true, acts: c.acts.filter((a) => a.at).map((a) => {
      const gm = GRANT_RE.exec(a.text || '');
      const until = gm ? parseUntil(`until ${gm[3]}`) : null;
      return { tx_hash: a.tx_hash, at: a.at, result: a.result, text: a.text || '', explorer_url: `https://etherscan.io/tx/${a.tx_hash}`, interpretation: 'read from the executed text', depth: 'on chain',
        ...(gm ? { kind: 'authorization-statement', subject: gm[1], scope: gm[2].trim().toLowerCase(), until: until === null ? null : new Date(until).toISOString(), until_text: gm[3] } : { kind: 'statement' }) };
    }) };
  } else caveats.push('The grant was taken from the CorpID registry\'s report and NOT read on Ethereum (chain check turned off). Re-check it at its transaction hash.');
  const g = findRootGrant(source, binding.signer, at);
  add('rootz:root-grant', g.ok, g.ok
    ? `root ${rc.body.address} granted ${binding.signer} on ${g.act.at} for "${g.act.scope}"${g.until ? ` until ${new Date(g.until).toISOString().slice(0, 10)}` : ' with no end date'} (${onChain ? `executed by the Safe at its threshold of ${g.threshold}` : `${g.signers.length} signers, threshold ${g.threshold} of ${g.owners} owners`}); tx ${g.act.tx_hash}`
    : g.reasons.join('; '), g.ok ? `${g.act.interpretation || 'decoded'} (${g.act.depth})` : undefined);
  if (g.ok) caveats.push(onChain ? 'The grant is an English statement executed by the corporate root; the verifier reads its key, scope and end date from the executed text itself.' : 'The grant is an English statement executed by the corporate root, read as text ("text-parsed"). It is not yet a structured CorpID authorization.');
  if (!g.ok) return done();
  // 7c. A declared signing time cannot rule out backdating, so authority must still hold today, unchanged.
  if (timeGrade === 'declared') {
    const changed = (g.laterActs || []).filter((x) => !findRootGrant({ ...source, acts: [x] }, binding.signer, Date.parse(x.at)).ok);
    const problems = [
      ...changed.map((x) => `the root acted on this key after the declared signing time and that act is not a fresh grant (${x.tx_hash}, ${x.at})`),
      ...(g.until < now ? [`the grant ended ${new Date(g.until).toISOString().slice(0, 10)}`] : []),
      ...(Date.parse(binding.not_after) < now ? [`the binding ended ${binding.not_after}`] : []),
    ];
    add('rootz:still-authorized', problems.length === 0, problems.length === 0
      ? 'authority still holds today with no later change (required, because the signing time is only declared)'
      : `the signing time is only declared, so a backdated manifest cannot be ruled out, and ${problems.join('; ')}. A trusted time (a receipt or an anchor) would settle it.`);
    if (problems.length) return done();
  }
  if (g.threshold < 2) caveats.push(`The corporate root acts with ${g.threshold} signature: a single key controls it.`);
  if (timeGrade !== 'declared') caveats.push(`Authority is judged as of the ${timeGrade.startsWith('anchored') ? 'anchored' : 'trusted'} time ${new Date(at).toISOString()}${g.laterActs?.length ? `; the root's ${g.laterActs.length} later act(s) about this key do not affect a manifest that already existed` : ''}.`);
  if (g.scope !== 'cpwp-manifest-signing') caveats.push(`The root granted this key for "${g.act.scope}". This verifier reads that scope as covering signed publications; the corporation's own policy is what settles it.`);

  // 8. Terms of use and status.
  const exp = manifest.policy?.expiresAt;
  if (!exp) caveats.push('The manifest declares no expiry for its terms of use.');
  if (exp) add('rootz:terms', Date.parse(exp) >= now, Date.parse(exp) >= now ? `authorized use runs to ${exp}` : `authorized use expired ${exp}`);
  if (opts.status) {
    const s = await opts.status(manifest.manifestId);
    add('rootz:status', s === 'Active', s ? `issuer status: ${s}` : 'status unknown');
  } else {
    caveats.push('Revocation status was not checked: no status source was given. A revoked manifest would still pass.');
  }

  caveats.push(onChain
    ? 'Every executed act of the root was read on Ethereum and counted against the Safe\'s nonce; the CorpID registry served only as the index of transaction hashes.'
    : 'Rootz reads the root and the registry through corpid.rootz.global. Every grant can be re-checked on Ethereum at its transaction hash.');
  return done({ corp_id: corp.corp_id, legal_name: filing ? manifest.issuer.name : corp.legal_name, digital_name: corp.digital_name, key: binding.signer, grant_tx: g.act.tx_hash, grant_explorer: g.act.explorer_url,
    identity_evidence: [...(filing ? ['filing-checked'] : []), ...(regOk ? ['registry-reference'] : [])] });
}

