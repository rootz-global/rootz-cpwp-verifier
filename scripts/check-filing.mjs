#!/usr/bin/env node
// Check a Digital Name's trade-name filing yourself, without the Rootz registry.
//
//   node scripts/check-filing.mjs --address 0x… (--file <path.xlsx> | --url <url>) [--out filing-check.json]
//
// It reads the state's trade-name spreadsheet, prints its sha256 and every row whose Tradename is the address, and
// writes the result as JSON. Give that JSON to the verifier (opts.filingCheck): it accepts the name when the Safe's
// own on-chain identity statement pins this file's sha256 and an active row names the Safe, under the issuer's name.
//
// Any copy works when its sha256 matches the one the Safe pinned on chain. Delaware's server rejects automated
// downloads, so with --url the tool also tries the Internet Archive's copy of the same URL.
import { readFile, writeFile } from 'node:fs/promises';
import { readTradeNameFile } from '../rootz/filing.js';

const arg = (k) => { const i = process.argv.indexOf(`--${k}`); return i > 0 ? process.argv[i + 1] : undefined; };
const address = arg('address'); const file = arg('file'); const url = arg('url'); const outPath = arg('out');
if (!/^0x[0-9a-fA-F]{40}$/.test(address || '') || (!file && !url)) {
  console.error('usage: check-filing.mjs --address 0x… (--file <path.xlsx> | --url <url>) [--out filing-check.json]');
  process.exit(2);
}

async function download(u) {
  const tries = [u, `https://web.archive.org/web/2026id_/${u}`];
  for (const t of tries) {
    try {
      const r = await fetch(t, { redirect: 'follow' });
      const b = new Uint8Array(await r.arrayBuffer());
      if (r.ok && b[0] === 0x50 && b[1] === 0x4b) return { bytes: b, source: t };   // "PK": a zip, not an error page
      console.error(`  ${t}: HTTP ${r.status}, ${b.length} bytes, not a spreadsheet`);
    } catch (e) { console.error(`  ${t}: ${e.message}`); }
  }
  throw new Error('no copy of the file could be downloaded');
}

const { bytes, source } = file ? { bytes: new Uint8Array(await readFile(file)), source: `file:${file}` } : await download(url);
const r = await readTradeNameFile(bytes, address);
const result = { ...r, address, source, checkedAt: new Date().toISOString() };
console.log(JSON.stringify(result, null, 2));
if (outPath) await writeFile(outPath, JSON.stringify(result, null, 2) + '\n');
const active = r.rows.filter((x) => /^act/i.test(x.status || ''));
console.error(active.length
  ? `\n${active.length} active row(s) name ${address} as a trade name: ${active.map((x) => `${x.file_number} (parent ${x.parent_company})`).join(', ')}. sha256 ${r.sha256}.`
  : `\nNo active row names ${address} as a trade name in this file (sha256 ${r.sha256}).`);
process.exit(active.length ? 0 : 1);
