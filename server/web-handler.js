// Framework-neutral CPWP verification for Web-standard runtimes (TanStack Start, Cloudflare Workers, Deno, Node ≥ 20).
// One function, Request → Response, so a host app wraps it in two lines:
//   mode 'cpwp'  → CPWP's original answer (the signature matches the key inside the manifest). Restores /api/verify.
//   mode 'rootz' → the same checks, then WHOSE key it is: bound to a Digital Name whose corporate root granted it,
//                  read on Ethereum (CorpID is only the index). The original answer is kept as `cpwp_only`.
//   CPWP's own check comes from the CPWP SDK: opts.cpwp = { verifyManifest }, or setCpwpVerifier() once at start-up.
import { verifyWithRootz, getCpwpVerifier } from '../rootz/rootz-cpwp.js';
import { canonicalJson, sha256Hex } from '../rootz/canonical.js';

const manifestHash = (m) => sha256Hex(canonicalJson(m));

export const SPEC = '0.2-draft+rootz';
const MAX_BODY = 64 * 1024;
const HEX64 = /^[0-9a-f]{64}$/;
const HEADERS = { 'content-type': 'application/json; charset=utf-8', 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type', 'cache-control': 'no-store' };
const json = (status, obj) => new Response(JSON.stringify(obj), { status, headers: HEADERS });

export function describe(mode) {
  return mode === 'rootz'
    ? { service: 'CPWP verification + Rootz authority', spec: SPEC, usage: 'POST application/json { manifest, signature, contentSha256?, anchor? }',
        ok_means: 'CPWP checks pass AND the signing key is bound to a Digital Name whose corporate root granted it, read on Ethereum. cpwp_only.ok is the original answer.',
        limits: 'Proves origin and that the manifest is unaltered, never that its content is true. Signing time is declared by the signer unless a time anchor is given.' }
    : { service: 'CPWP verification', spec: '0.1-draft', usage: 'POST application/json { manifest, signature, contentSha256? }',
        ok_means: 'The signature matches the public key written inside the manifest. It does not say whose key that is: see /api/v2/verify.' };
}

/** opts: { mode: 'cpwp' | 'rootz', cpwp: { verifyManifest }, fetch, now, ethRpcs, corpid } */
export async function handleVerify(request, opts = {}) {
  const mode = opts.mode === 'rootz' ? 'rootz' : 'cpwp';
  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: HEADERS });
  if (request.method === 'GET') return json(200, describe(mode));
  if (request.method !== 'POST') return json(405, { error: 'POST only' });
  const text = await request.text();
  if (text.length > MAX_BODY) return json(413, { error: 'body too large' });
  let body; try { body = JSON.parse(text); } catch { return json(400, { error: 'body must be JSON' }); }
  const { manifest, signature, contentSha256, anchor } = body || {};
  if (!manifest || typeof manifest !== 'object' || typeof signature !== 'string') return json(400, { error: 'Send { manifest, signature } and optionally contentSha256.' });
  if (contentSha256 !== undefined && !(typeof contentSha256 === 'string' && HEX64.test(contentSha256))) return json(400, { error: 'contentSha256 must be 64 lowercase hex characters' });
  const at = opts.now ?? Date.now();
  let mh = null; try { mh = await manifestHash(manifest); } catch { /* unhashable */ }
  const cpwp = opts.cpwp ?? getCpwpVerifier();
  if (typeof cpwp?.verifyManifest !== 'function') return json(500, { ok: false, error: 'verification failed to run', detail: 'no CPWP verifier configured (opts.cpwp or setCpwpVerifier)' });
  const original = await cpwp.verifyManifest(manifest, signature, { contentSha256 }).catch((e) => ({ ok: false, checks: [{ id: 'error', pass: false, detail: e.message }] }));
  if (mode === 'cpwp') return json(200, { ok: original.ok, checks: original.checks, manifestHash: mh, spec: '0.1-draft', checkedAt: new Date(at).toISOString(),
    note: 'CPWP answer: the signature matches the key inside the manifest. It does not say whose key that is; /api/v2/verify does.' });
  try {
    const r = await verifyWithRootz(manifest, signature, { cpwp, contentSha256, now: at, ...(anchor ? { anchor } : {}), ...(opts.fetch ? { fetch: opts.fetch } : {}),
      ...(opts.ethRpcs ? { ethRpcs: opts.ethRpcs } : {}), ...(opts.corpid ? { corpid: opts.corpid } : {}) });
    return json(200, { ok: r.ok, checks: r.checks, cpwp_only: { ok: original.ok, checks: original.checks }, authority: r.authority,
      proves: r.proves, does_not_prove: r.does_not_prove, caveats: r.caveats, manifestHash: mh, spec: SPEC, checkedAt: new Date(at).toISOString() });
  } catch (e) {
    return json(500, { ok: false, error: 'verification failed to run', detail: e.message });
  }
}
