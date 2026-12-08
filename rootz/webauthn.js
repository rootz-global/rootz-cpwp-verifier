// WebAuthn (passkey) signatures over a CPWP manifest.
//
// What this does and does not show (stated in every result):
// - The authenticator approved a request whose challenge commits to this manifest (domain-separated, so a login
//   challenge or CPWP's public manifest hash is never the same value). What the person was SHOWN is not proven.
// - UP/UV and the backup flags are written by the authenticator, i.e. by whoever holds the key. A software key can set
//   them. They become meaningful because the company's key binding DECLARES this key is a passkey for a named relying
//   party and origins; the verifier then requires that format. Hardware is still not proven without attestation.
//
// Format: signature = "webauthn." + base64url(JSON{authenticatorData, clientDataJSON, signature}), exactly those three
// keys, strict base64url (no padding, no whitespace). signature is DER, as authenticators return it.

import { p256 } from '@noble/curves/nist.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes, concatBytes } from '@noble/hashes/utils.js';
import { canonicalJson } from './canonical.js';

export const PREFIX = 'webauthn.';
export const CHALLENGE_DOMAIN = 'cpwp-manifest-approval/1\n';
const B64U = /^[A-Za-z0-9_-]*$/;
const b64u = (u) => { let s = ''; for (const b of u) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
function fromB64u(s) {
  if (typeof s !== 'string' || !B64U.test(s) || s.length % 4 === 1) throw new Error('not strict base64url');
  const u = Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
  if (b64u(u) !== s) throw new Error('non-canonical base64url');
  return u;
}
export const isWebAuthnSignature = (sig) => typeof sig === 'string' && sig.startsWith(PREFIX);
/** Domain-separated: never equal to CPWP's manifestHash, nor to any challenge another protocol would issue. */
export const manifestChallenge = (manifest) => sha256(utf8ToBytes(CHALLENGE_DOMAIN + canonicalJson(manifest)));
export const packAssertion = ({ authenticatorData, clientDataJSON, signature }) => PREFIX + b64u(utf8ToBytes(JSON.stringify({
  authenticatorData: b64u(authenticatorData), clientDataJSON: b64u(clientDataJSON), signature: b64u(signature) })));

function jwkToPoint(jwk) {
  const x = fromB64u(jwk.x), y = fromB64u(jwk.y);
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || x.length !== 32 || y.length !== 32) throw new Error('not a P-256 JWK');
  return concatBytes(new Uint8Array([4]), x, y);
}

/**
 * Verify a WebAuthn assertion as the signature over `manifest`, with the manifest's own issuer.publicJwk.
 * opts: { rpId, allowedOrigins[], requireDeviceBound } — rpId and allowedOrigins are REQUIRED (fail closed);
 * verifyWithRootz supplies them from the company's binding.
 * Returns { ok, checks[], intent } and never throws.
 */
export function verifyWebAuthnManifest(manifest, signature, opts = {}) {
  const checks = [];
  const add = (id, pass, detail) => checks.push({ id, pass, detail });
  let intent = null;
  const out = () => ({ ok: checks.length > 0 && checks.every((c) => c.pass), checks, intent });
  try {
    if (!opts.rpId || !Array.isArray(opts.allowedOrigins) || !opts.allowedOrigins.length) {
      add('webauthn:policy', false, 'no relying party and origins to check against: a passkey signature is only meaningful for a declared site'); return out();
    }
    const packed = JSON.parse(new TextDecoder().decode(fromB64u(signature.slice(PREFIX.length))));
    const keys = Object.keys(packed || {}).sort().join(',');
    if (keys !== 'authenticatorData,clientDataJSON,signature') { add('webauthn:format', false, `assertion must have exactly authenticatorData, clientDataJSON, signature (has ${keys})`); return out(); }
    const authData = fromB64u(packed.authenticatorData), cdj = fromB64u(packed.clientDataJSON), der = fromB64u(packed.signature);
    // Client data: WebAuthn L3 "limited verification" — the serialisation begins with type, challenge, origin in order.
    const want = b64u(manifestChallenge(manifest));
    const text = new TextDecoder('utf-8', { fatal: true }).decode(cdj);
    const prefix = `{"type":"webauthn.get","challenge":"${want}","origin":"`;
    add('webauthn:challenge', text.startsWith(prefix), text.startsWith(prefix)
      ? 'the authenticator approved a request whose challenge is this manifest\'s domain-separated hash'
      : 'client data is not a webauthn.get for this manifest (or is not in the standard serialisation)');
    const cd = JSON.parse(text);
    if (!cd || typeof cd !== 'object' || Array.isArray(cd)) { add('webauthn:client-data', false, 'client data is not an object'); return out(); }
    add('webauthn:origin', opts.allowedOrigins.includes(cd.origin), `signed through ${cd.origin}`);
    add('webauthn:cross-origin', cd.crossOrigin !== true && cd.topOrigin === undefined, cd.crossOrigin ? `made inside a frame on ${cd.topOrigin}` : 'not made inside another site\'s frame');
    add('webauthn:token-binding', !(cd.tokenBinding && cd.tokenBinding.status === 'present'), 'no token binding to check');
    // Authenticator data: 37 bytes (no extensions), AT must not be set in an assertion, RFU bits clear.
    if (authData.length < 37) { add('webauthn:authenticator-data', false, 'authenticator data too short'); return out(); }
    const flags = authData[32];
    const ed = !!(flags & 0x80), at = !!(flags & 0x40), rfu = !!(flags & 0x02) || !!(flags & 0x20);
    add('webauthn:authenticator-data', !at && !rfu && !ed && authData.length === 37, at ? 'attested credential data in an assertion' : ed ? 'extensions present (none are used)' : rfu ? 'reserved flag bits set' : authData.length !== 37 ? 'trailing bytes after the signature counter' : 'well-formed (37 bytes)');
    const rpIdHash = bytesToHex(authData.slice(0, 32));
    intent = { userPresent: !!(flags & 0x01), userVerified: !!(flags & 0x04), backupEligible: !!(flags & 0x08), backedUp: !!(flags & 0x10),
      rpIdHash, origin: cd.origin, signCount: new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0) };
    add('webauthn:rp', rpIdHash === bytesToHex(sha256(utf8ToBytes(opts.rpId))), `relying party ${opts.rpId}`);
    add('webauthn:user-present', intent.userPresent, intent.userPresent ? 'authenticator reports a person was present (UP) — reported by the key holder\'s authenticator' : 'no user presence (UP) flag');
    add('webauthn:user-verified', intent.userVerified, intent.userVerified ? 'authenticator reports user verification such as Touch ID or PIN (UV) — reported, not attested' : 'no user verification (UV) flag');
    add('webauthn:backup-flags', !(intent.backedUp && !intent.backupEligible), intent.backupEligible
      ? `authenticator reports a SYNCABLE credential${intent.backedUp ? ', currently synced' : ''}: the key can exist outside this device`
      : 'authenticator reports a single-device credential (reported, not attested)');
    if (opts.requireDeviceBound) add('webauthn:device-bound', !intent.backupEligible, intent.backupEligible ? 'policy requires a device-bound key; this one reports syncable' : 'reports device-bound, as the policy requires');
    let sigOk = false;
    try { sigOk = p256.verify(der, sha256(concatBytes(authData, sha256(cdj))), jwkToPoint(manifest.issuer.publicJwk), { prehash: false, format: 'der', lowS: false }); } catch { sigOk = false; }
    add('webauthn:signature', sigOk, sigOk ? 'P-256 signature by the manifest\'s key over authenticator data + client data' : 'assertion signature does not verify with the manifest\'s key');
  } catch (e) {
    add('webauthn:format', false, `unreadable passkey signature: ${e.message}`);
  }
  return out();
}
