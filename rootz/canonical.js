// Deterministic JSON and hashing helpers, written by Rootz for this verifier.
// canonicalJson: object keys sorted, undefined members dropped, no whitespace. It must produce byte-for-byte the form a
// CPWP manifest is signed over, since key bindings and passkey challenges hash it. Rootz checks it against the CPWP
// publisher's SDK in its internal tests.
const enc = new TextEncoder();

export const utf8 = (s) => enc.encode(s);

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? utf8(data) : data;
  const d = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bytes));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}
