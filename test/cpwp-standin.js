// A stand-in for the CPWP SDK, written by Rootz for this repo's tests only. It is NOT the CPWP publisher's code and not a
// CPWP implementation to build on: use the CPWP publisher's own SDK, plugged in with setCpwpVerifier().
// It follows the manifest rules the verifier relies on (ECDSA P-256 / SHA-256 over the canonical JSON, signature as
// base64url r‖s; party id = "<hint>::1220" + SHA-256 of the canonical public key), so the tests can sign and check.
// Rootz checks, in its internal tests, that it answers exactly as the CPWP publisher's SDK does.
import { canonicalJson, sha256Hex, utf8 } from '../rootz/canonical.js';

const EC = { name: 'ECDSA', namedCurve: 'P-256' }; const SIG = { name: 'ECDSA', hash: 'SHA-256' };
const subtle = globalThis.crypto.subtle;
const b64u = (u) => btoa(String.fromCharCode(...u)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const REQUIRED = ['cpwp', 'manifestId', 'createdAt', 'issuer', 'asset', 'content', 'watermark'];

export async function generateSigningKey() {
  const k = await subtle.generateKey(EC, true, ['sign', 'verify']);
  return { publicJwk: await subtle.exportKey('jwk', k.publicKey), privateJwk: await subtle.exportKey('jwk', k.privateKey) };
}
export const partyId = async (hint, jwk) => `${hint}::1220${await sha256Hex(canonicalJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))}`;
export const buildManifest = ({ manifestId, issuer, asset, content, watermark, policy, createdAt }) =>
  ({ cpwp: '0.1-draft', manifestId, createdAt, issuer, asset, content, watermark, policy });
export const manifestHash = (m) => sha256Hex(canonicalJson(m));
export async function signManifest(m, privateJwk) {
  const key = await subtle.importKey('jwk', privateJwk, EC, false, ['sign']);
  return b64u(new Uint8Array(await subtle.sign(SIG, key, utf8(canonicalJson(m)))));
}
export async function verifyManifest(m, signature, { contentSha256 } = {}) {
  const checks = []; const add = (id, pass, detail) => checks.push({ id, pass, detail });
  const missing = REQUIRED.filter((k) => m?.[k] === undefined);
  add('schema', !missing.length, missing.length ? `missing: ${missing.join(', ')}` : 'all required fields present');
  if (missing.length) return { ok: false, checks };
  try {
    const key = await subtle.importKey('jwk', m.issuer.publicJwk, EC, false, ['verify']);
    const ok = await subtle.verify(SIG, key, unb64u(signature), utf8(canonicalJson(m)));
    add('signature', ok, ok ? 'signed by the key in the manifest' : 'signature does not match the manifest');
  } catch (e) { add('signature', false, `could not verify: ${e.message}`); }
  let partyOk = false;
  try { partyOk = (await partyId(String(m.issuer.party).split('::')[0], m.issuer.publicJwk)) === m.issuer.party; } catch { /* below */ }
  add('issuer-binding', partyOk, partyOk ? 'issuer party id is derived from the signing key' : 'issuer party id does not match the signing key');
  if (contentSha256 !== undefined) { const same = contentSha256 === m.content.sha256; add('content', same, same ? 'file is byte-identical to the committed master' : 'file differs from the committed master'); }
  return { ok: checks.every((c) => c.pass), checks, manifestHash: await manifestHash(m) };
}
