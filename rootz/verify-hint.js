// verify-hint.js — the "how to check me" block a publisher puts in issuer.rootz.verify, so an AI (or a person) handed
// the file alone knows where to look and how the signatures are encoded. Without it, a reader has to guess the encodings
// and where the registry is.
// HINTS ONLY: a verifier re-derives every fact and trusts none of these values. A wrong hint can mislead a reader
// about where to look, never make a verification pass.

export const HINT_VERSION = 'rootz-verify-hint/1';

export function verifyHint({ digitalName, grantTx, legalEntity, corpid = 'https://corpid.rootz.global' }) {
  return {
    v: HINT_VERSION,
    note: 'How to check whose key signed this. Hints only: re-check every value; none is trusted by a verifier.',
    steps: [
      'Manifest: ECDSA P-256 with SHA-256 over the canonical JSON of `manifest` (keys sorted, no whitespace, UTF-8; RFC 8785 JCS for this data). The signature is base64url of r||s (64 bytes); the key is issuer.publicJwk. This shows only that the key inside signed it.',
      'Key binding: EIP-191 personal_sign over the 32 RAW bytes of SHA-256(canonical JSON of issuer.rootz.binding), i.e. prefix "\\x19Ethereum Signed Message:\\n32". It must recover binding.signer, and binding.subject.p256_thumbprint must equal SHA-256(canonical JSON of {crv,kty,x,y} of issuer.publicJwk) in hex.',
      `Registry: GET ${corpid}/api/v1/resolve?identifier=<binding.digital_name>, then GET ${corpid}/api/v1/corps/<slug>/root-control for the root's executed acts.`,
      'Root: the Digital Name is a Safe multisig on Ethereum mainnet (chain id 1). The grant to binding.signer is a Safe execTransaction whose data is the grant text; confirm it on Ethereum by its transaction hash (receipt status, ExecutionSuccess log, data == text, getOwners/getThreshold).',
      'This proves origin and that the content is unaltered. It never says the content is true.',
    ],
    registry: { resolve: `${corpid}/api/v1/resolve?identifier=${digitalName}`, spec: `${corpid}/.well-known/corpid.json` },
    root: { chain: 'ethereum-mainnet', chain_id: 1, address: digitalName, kind: 'safe-multisig' },
    ...(grantTx ? { grant_tx: grantTx, grant_explorer: `https://etherscan.io/tx/${grantTx}` } : {}),
    ...(legalEntity ? { legal_entity: legalEntity } : {}),
  };
}

/** Rootz Corp.'s own values, for the demo manifests Rootz signs. */
export const ROOTZ_DN = '0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664';
export const ROOTZ_HINT = () => verifyHint({
  digitalName: ROOTZ_DN,
  grantTx: '0x0b3a642b53a932272d9e101958ba946aa8d88289f57dbda3520a4d58e9aa3f9d',
  legalEntity: {
    name: 'Rootz Corp. (Delaware corporation, file 3246351)',
    trade_name: 'Rootz Corp.\'s Delaware trade name (DBA) is the Digital Name address itself.',
    trade_name_record: 'Delaware trade-name file numbers 636000 and 636001, New Castle County, filed 2024-05-23, parent company ROOTZ CORP., status active.',
    where: 'Delaware Division of Revenue historic trade-name file, linked from https://revenue.delaware.gov/trade-business-and-fictitious-names-search/ (the live search form covers only filings since 2026-02-02).',
  },
});
