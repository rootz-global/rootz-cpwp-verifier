// Read a state trade-name filing (an .xlsx spreadsheet) and find the rows that register a given Ethereum address as a
// trade name. Used to check a Digital Name's legal link without the Rootz registry: the Safe's own on-chain identity
// statement pins the filing file by sha256, so any copy whose hash matches is that file, wherever it came from (the
// state's site, the Internet Archive, your own download).
//
// No dependencies: zip via the central directory, deflate via DecompressionStream (Node ≥ 18, browsers, Workers).
// Reads the real cell structure. A plain text search is wrong here: shared strings are numbered, and the same
// address text can sit in another column or another company's row.
export const FILING_TOOL = 'rootz-check-filing/1';

const td = new TextDecoder();
const lc = (s) => String(s ?? '').toLowerCase();
const XML_ENT = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
const unxml = (s) => String(s).replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_, e) =>
  e[0] === '#' ? String.fromCodePoint(e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10)) : XML_ENT[e.toLowerCase()]);

export async function sha256Hex(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  return Array.from(d, (b) => b.toString(16).padStart(2, '0')).join('');
}

function zipEntries(buf) {
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  if (eocd < 0) throw new Error('not an .xlsx (zip) file');
  const count = dv.getUint16(eocd + 10, true); let p = dv.getUint32(eocd + 16, true);
  if (count === 0xffff || p === 0xffffffff) throw new Error('zip64 archives are not supported');
  const out = new Map();
  for (let k = 0; k < count; k++) {
    if (dv.getUint32(p, true) !== 0x02014b50) throw new Error('corrupt zip central directory');
    const nl = dv.getUint16(p + 28, true), el = dv.getUint16(p + 30, true), cl = dv.getUint16(p + 32, true);
    out.set(td.decode(buf.subarray(p + 46, p + 46 + nl)), { method: dv.getUint16(p + 10, true), csize: dv.getUint32(p + 20, true), lho: dv.getUint32(p + 42, true) });
    p += 46 + nl + el + cl;
  }
  return { out, dv };
}

async function readEntry(buf, dv, e) {
  if (dv.getUint32(e.lho, true) !== 0x04034b50) throw new Error('corrupt zip entry');
  const start = e.lho + 30 + dv.getUint16(e.lho + 26, true) + dv.getUint16(e.lho + 28, true);
  const data = buf.subarray(start, start + e.csize);
  if (e.method === 0) return td.decode(data);
  if (e.method !== 8) throw new Error(`unsupported zip compression method ${e.method}`);
  return new Response(new Blob([data]).stream().pipeThrough(new DecompressionStream('deflate-raw'))).text();
}

const colOf = (ref) => ref.replace(/\d+$/, '');
// One row's cells: { column: value }, shared strings resolved, inline strings read, empty cells skipped.
function rowCells(body, ss) {
  const cells = {};
  for (const m of body.matchAll(/<c\s+([^>]*?)(?:\/>|>([\s\S]*?)<\/c>)/g)) {
    const attrs = m[1]; const inner = m[2] || '';
    const ref = /\br="([A-Z]+\d+)"/.exec(attrs)?.[1]; if (!ref) continue;
    const type = /\bt="([^"]+)"/.exec(attrs)?.[1];
    let v;
    if (type === 'inlineStr') v = unxml([...inner.matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g)].map((x) => x[1]).join(''));
    else { const raw = /<v>([\s\S]*?)<\/v>/.exec(inner)?.[1]; if (raw === undefined) continue; v = type === 's' ? ss[Number(raw)] : unxml(raw); }
    cells[colOf(ref)] = v;
  }
  return cells;
}

const excelDate = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? new Date(Math.round((n - 25569) * 86400000)).toISOString().slice(0, 10) : (v ?? null); };
const clean = (v) => { const s = String(v ?? '').trim(); return s === '' || s === 'NULL' ? null : s; };

/**
 * bytes: the .xlsx file (Uint8Array). address: 0x… to look for in the Tradename column.
 * Returns { tool, sha256, size, sheet, rows: [{ row, file_number, tradename, parent_company, status, county, county_filing_date, formation_date, affiant }] }.
 */
export async function readTradeNameFile(bytes, address) {
  const buf = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const sha256 = await sha256Hex(buf);
  const { out, dv } = zipEntries(buf);
  const ssEntry = out.get('xl/sharedStrings.xml');
  const ss = ssEntry ? [...(await readEntry(buf, dv, ssEntry)).matchAll(/<si(?:\s[^>]*)?>([\s\S]*?)<\/si>/g)]
    .map((m) => unxml([...m[1].matchAll(/<t(?:\s[^>]*)?>([\s\S]*?)<\/t>/g)].map((x) => x[1]).join(''))) : [];
  const want = lc(address).trim();
  const ssHits = new Set(); ss.forEach((s, i) => { if (lc(s).trim() === want) ssHits.add(i); });
  const rows = [];
  for (const sheetName of [...out.keys()].filter((n) => /^xl\/worksheets\/[^/]+\.xml$/.test(n)).sort()) {
    const xml = await readEntry(buf, dv, out.get(sheetName));
    const first = /<row\b[^>]*>([\s\S]*?)<\/row>/.exec(xml);
    if (!first) continue;
    const header = rowCells(first[1], ss); const col = {};
    for (const [c, name] of Object.entries(header)) col[String(name).trim().toLowerCase()] = c;
    if (!col.tradename) continue;
    // Candidate rows: those holding a hit as a shared string, or the address as inline text. Then the Tradename cell
    // itself must equal the address.
    const needles = [...ssHits].map((i) => `<v>${i}</v>`);
    const lower = xml.toLowerCase(); if (lower.includes(want)) needles.push(want);
    const seen = new Set();
    for (const needle of needles) {
      const hay = needle === want ? lower : xml;
      for (let pos = hay.indexOf(needle); pos >= 0; pos = hay.indexOf(needle, pos + needle.length)) {
        const rs = xml.lastIndexOf('<row', pos); const re = xml.indexOf('</row>', pos);
        if (rs < 0 || re < 0 || seen.has(rs)) continue;
        seen.add(rs);
        const body = xml.slice(rs, re); const cells = rowCells(body.slice(body.indexOf('>') + 1), ss);
        if (lc(cells[col.tradename]).trim() !== want) continue;
        const g = (h) => clean(cells[col[h]]);
        rows.push({ sheet: sheetName, row: Number(/\br="(\d+)"/.exec(body)?.[1]), file_number: g('file_number'), tradename: g('tradename'),
          parent_company: g('parent_company'), status: g('status_code'), county: g('county_code'),
          county_filing_date: excelDate(g('county_filing_date')), formation_date: excelDate(g('tradename_formation_date')), affiant: g('affiant_name') });
      }
    }
  }
  rows.sort((a, b) => a.row - b.row);
  return { tool: FILING_TOOL, sha256, size: buf.length, rows };
}

// "ROOTZ CORP." and "Rootz Corp." are the same name; spacing, case and punctuation are not part of it.
export const sameEntityName = (a, b) => { const n = (s) => lc(s).replace(/[^a-z0-9]/g, ''); return !!n(a) && n(a) === n(b); };
