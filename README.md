# rootz-cpwp-verifier

A CPWP manifest is signed with a P-256 key that the manifest itself carries. CPWP's own check proves the signature
matches that key. It does not say **whose** key it is: anyone can make a key and write any company's name next to it.

This verifier adds the missing link. It accepts a manifest only when its signing key is bound to the issuer's
**Digital Name** (an organisation's own multisig on Ethereum), and that Digital Name's corporate root granted the key
authority at the time of signing. The grant is read on Ethereum itself.

```
manifest P-256 key ──(key binding, signed by Ethereum key K)──▶ K
K ──(grant executed by the corporate root's Safe, at its threshold)──▶ Digital Name
Digital Name ──(state trade-name filing, pinned on chain by the Safe; or the CorpID registry)──▶ legal name
```

It proves **origin and that the manifest is unaltered**. It never says that the content is true or correct.

MIT licensed, by Rootz Corp. No account or key is needed to verify.

## Install and run the tests
```
npm install
npm test          # offline
LIVE=1 npm test   # also reads corpid.rootz.global and public Ethereum nodes
```
Node 20 or later. The only dependencies are `@noble/curves` and `@noble/hashes`.

## CPWP itself is a plug-in
This repo contains no CPWP implementation. CPWP's own checks (schema, signature, party id, content hash) come from
the CPWP publisher's SDK. Plug its `verifyManifest` in once:

```js
import { verifyManifest } from '<your CPWP SDK>/manifest.js';
import { setCpwpVerifier, verifyWithRootz } from 'rootz-cpwp-verifier';

setCpwpVerifier({ verifyManifest });            // or per call: verifyWithRootz(m, sig, { cpwp: { verifyManifest } })
const r = await verifyWithRootz(manifest, signature, { contentSha256 });
// r.ok, r.checks[{ id, pass, detail }], r.proves, r.does_not_prove, r.caveats, r.authority
```

- **With no plug-in,** every verification fails, with the check `cpwp:plugin`. So does a plug-in that throws or
  answers in the wrong shape.
- **The authority result does not rest on the plug-in.** This verifier checks these itself:
  - the signature (`rootz:signature`);
  - that the manifest carries a P-256 public key, and not its private key (`rootz:public-key`);
  - the file's hash, when one is given (`rootz:content`).
  So a faulty plug-in cannot make a tampered manifest, or a different file, pass.
- **The tests use a stand-in** (`test/cpwp-standin.js`), written by Rootz for testing only. Use the real SDK.

## As a web endpoint
`server/web-handler.js` is a Web-standard `Request → Response` handler, for Cloudflare Workers, TanStack Start,
Deno or Node 20 and later:

```js
import { handleVerify } from 'rootz-cpwp-verifier/web-handler';
export const POST = (request) => handleVerify(request, { mode: 'rootz', cpwp: { verifyManifest } });
```

- `mode: 'cpwp'` gives CPWP's original answer.
- `mode: 'rootz'` adds whose key it is, and keeps the original answer as `cpwp_only`.

To build a single-file bundle with your SDK plugged in:
```
npx esbuild your-entry.js --bundle --format=esm --platform=neutral --target=es2022 --legal-comments=inline --outfile=rootz-verify.mjs
```

## Checking the name without the Rootz registry (`check-filing`)
The verifier needs evidence that a Digital Name belongs to the company a manifest names. It accepts either:
- **the CorpID registry's "reference" grade:** a shortcut, kept by the registry's operator; or
- **your own filing check:**
  ```
  node scripts/check-filing.mjs --address <Safe> --url <filing .xlsx> --out filing-check.json
  ```
  Then pass the result to `verifyWithRootz(…, { filingCheck })`.

**How the filing check is accepted:**
- **The file is identified by its hash.** The Safe's own on-chain identity statement pins the filing file by
  sha256. Any copy with that hash is the state's file, wherever it came from: the state's site, the Internet
  Archive, or your own download.
- **The cells are read.** The name is accepted only if the pinned file has an **active** row whose Tradename is the
  Safe's address, and whose parent company is the issuer.
- **The evidence is reported.** `authority.identity_evidence` lists which evidence was used.

**For example, Rootz Corp.:**
- Its Delaware trade-name files 636000 and 636001 are in `Tradename_02_18_2026-1.xlsx` (sha256 `37b9f9a2…a414`).
- The file is pinned by Ethereum tx `0x457b14ef28f8851128ff167db9a73a4f3c288e3749e4661e3268ab92763a4c19`.

## Status: what is and is not proven today
- **CorpID is used only as an index** of the Safe's transaction hashes. Every listed act is re-read on Ethereum, and
  their count is checked against the Safe's nonce, so an index that left out a revocation would be caught. Pass
  `chain: false` to trust the registry's report instead; the result then says so.
- **The signing time is declared by the signer,** unless a time anchor (`anchor`) or a trusted time source is given.
- **A hosted endpoint cannot take a caller's own filing check on trust,** so a web route uses the registry grade.
  The filing check is for anyone verifying for themselves.
- **Passkey signatures** (`webauthn-es256` bindings): the authenticator's flags are reported by the key holder's
  device, not attested.
- **A signature has more than one valid encoding.** ECDSA allows a second ("high-S") form of the same signature,
  and WebCrypto accepts both. The signer is still the same. A time anchor commits to the exact signature text, so
  the other form fails an anchor check.
- **Nothing here judges content.** It proves who published a manifest and that the manifest is unaltered.

## Files
| Path | What it is |
|---|---|
| `rootz/rootz-cpwp.js` | `verifyWithRootz`, the key binding, and the CPWP plug-in point |
| `rootz/chain-verify.js` | reads the corporate root's whole executed record on Ethereum |
| `rootz/filing.js`, `scripts/check-filing.mjs` | the state trade-name filing check |
| `rootz/time-anchor.js` | time anchors: proof that a signed manifest existed by a given time |
| `rootz/webauthn.js` | passkey (WebAuthn) signatures on manifests |
| `rootz/verify-hint.js` | the "how to check me" block that publishers can embed |
| `rootz/eth.js`, `rootz/canonical.js` | EIP-191, addresses, canonical JSON |
| `server/web-handler.js` | the Web-standard endpoint |
