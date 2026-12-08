// Minimal Ethereum signature helpers (EIP-191 personal_sign), built on audited @noble libraries.
// CorpID signs "EIP-191 over the 32-byte SHA-256 digest of the canonical envelope text"
// (corpid.rootz.global/.well-known/corpid.json → authority.scheme). This module reproduces exactly that.

import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, utf8ToBytes, concatBytes } from '@noble/hashes/utils.js';

const strip0x = (h) => (h.startsWith('0x') ? h.slice(2) : h);

/** EIP-55 checksummed address from an uncompressed or compressed secp256k1 public key. */
export function ethAddress(publicKey) {
  const pt = secp256k1.Point.fromBytes(publicKey).toBytes(false); // 65 bytes, 0x04 prefix
  const addr = bytesToHex(keccak_256(pt.slice(1))).slice(-40);
  const h = bytesToHex(keccak_256(utf8ToBytes(addr)));
  return '0x' + [...addr].map((c, i) => (parseInt(h[i], 16) >= 8 ? c.toUpperCase() : c)).join('');
}

/** keccak256("\x19Ethereum Signed Message:\n" + len + message), as personal_sign / ethers.verifyMessage do. */
export function eip191Hash(messageBytes) {
  const prefix = utf8ToBytes(`\x19Ethereum Signed Message:\n${messageBytes.length}`);
  return keccak_256(concatBytes(prefix, messageBytes));
}

/** Recover the signer address of a 65-byte r||s||v signature (v = 27/28 or 0/1) over messageBytes. */
export function eip191Recover(messageBytes, signatureHex) {
  const sig = hexToBytes(strip0x(signatureHex));
  if (sig.length !== 65) throw new Error(`signature must be 65 bytes, got ${sig.length}`);
  let v = sig[64];
  if (v >= 27) v -= 27;
  if (v !== 0 && v !== 1) throw new Error(`bad recovery byte ${sig[64]}`);
  const recovered = concatBytes(new Uint8Array([v]), sig.slice(0, 64)); // noble "recovered" format: [rec, r, s]
  const pub = secp256k1.recoverPublicKey(recovered, eip191Hash(messageBytes), { prehash: false });
  return ethAddress(pub);
}

/** Sign messageBytes the way personal_sign does. Demo and test use only; real keys sign on hardware. */
export function eip191Sign(messageBytes, secretKey) {
  const rec = secp256k1.sign(eip191Hash(messageBytes), secretKey, { prehash: false, format: 'recovered' });
  return '0x' + bytesToHex(concatBytes(rec.slice(1), new Uint8Array([rec[0] + 27])));
}

export { bytesToHex, hexToBytes };
