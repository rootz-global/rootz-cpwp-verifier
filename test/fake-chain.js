// Test helper: a fake Ethereum that answers JSON-RPC from the same fixture the fake registry serves, so the verifier's
// on-chain steps run in unit tests. withChain(fetch, tweak) wraps a fixture fetch:
//  - GET /resolve passes through (the legal name is remembered);
//  - GET /root-control passes through, with one identity statement added if the fixture has none (as a real root has),
//    so the chain and the index describe the same Safe;
//  - JSON-RPC POSTs are answered as a Safe would: an act signed below the threshold cannot have executed, so it is
//    a failed transaction; the nonce counts real executions.
// tweak(kind, value, act) lets a test make Ethereum disagree with the registry.
const EXEC_SUCCESS = '0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e';
const pad = (hex) => String(hex).replace(/^0x/, '').padStart(64, '0');
const lc = (s) => String(s || '').toLowerCase();

/** Safe execTransaction calldata whose `data` argument is the statement's UTF-8 bytes. */
export function execTransactionInput(text, to = '0x' + '00'.repeat(20)) {
  const data = Buffer.from(text, 'utf8').toString('hex');
  const padded = data.padEnd(Math.ceil(data.length / 64) * 64, '0');
  const sigOffset = 10 * 32 + 32 + padded.length / 2;
  const head = [pad(to.slice(2)), pad(0), pad((10 * 32).toString(16)), pad(0), pad(0), pad(0), pad(0), pad(0), pad(0), pad(sigOffset.toString(16))];
  return '0x6a761202' + head.join('') + pad((data.length / 2).toString(16)) + padded + pad(0);
}
const addrArray = (xs) => '0x' + pad('20') + pad(xs.length.toString(16)) + xs.map((o) => pad(o.toLowerCase())).join('');

export function withChain(inner, tweak = (_kind, value) => value) {
  let root = null; let legal = null;
  const executes = (a) => { const owners = (root.root_control.owners || []).map(lc); const thr = Number(root.root_control.threshold);
    return a.result === 'success' && (!a.signers || new Set(a.signers.map((x) => lc(x.owner)).filter((o) => owners.includes(o))).size >= thr); };
  const listed = () => (root?.acts || []).filter((a) => a.tx_hash);
  return async (url, init = {}) => {
    if ((init.method || 'GET') !== 'POST') {
      const r = await inner(url, init);
      const path = new URL(url).pathname;
      if (path.endsWith('/resolve')) { const body = await r.json(); legal = body?.legal_name ?? null; return { status: r.status, json: async () => body }; }
      if (path.endsWith('/root-control')) {
        const body = await r.json();
        if (body?.acts && !body.acts.some((a) => / - this wallet 0x[0-9a-f]{40} is /i.test(a.text || '')) && legal) {
          body.acts = [...body.acts, { at: '2026-01-01T00:00:00Z', result: 'success', tx_hash: '0x1d', kind: 'statement', text: `${legal} - this wallet ${body.address} is the registered trade name of ${legal}.`, signers: body.root_control.owners.slice(0, body.root_control.threshold).map((o) => ({ owner: o })) }];
        }
        root = body; return { status: r.status, json: async () => body };
      }
      return r;
    }
    const { method, params } = JSON.parse(init.body);
    const reply = (result) => ({ status: 200, json: async () => ({ jsonrpc: '2.0', id: 1, result }) });
    const acts = listed();
    const byHash = (h) => acts.find((a) => lc(a.tx_hash) === lc(h));
    const blockOf = (a) => '0x' + (100 + acts.indexOf(a)).toString(16);
    if (method === 'eth_call') {
      const d = params[0].data;
      if (d === '0xe75235b8') return reply(tweak('threshold', '0x' + pad(Number(root.root_control.threshold).toString(16)), null));
      if (d === '0xa0e67e2b') return reply(tweak('owners', addrArray(root.root_control.owners), null));
      if (d === '0xaffed0e0') return reply(tweak('nonce', '0x' + pad(acts.filter(executes).length.toString(16)), null));
      if (d.startsWith('0xcc2f8452')) return reply(tweak('modules', '0x' + pad('40') + pad('1') + pad(0), null));
      return reply(null);
    }
    if (method === 'eth_getTransactionReceipt') {
      const a = byHash(params[0]); if (!a) return reply(tweak('receipt', null, null));
      const ok = executes(a);
      return reply(tweak('receipt', { status: ok ? '0x1' : '0x0', to: root.address, blockNumber: blockOf(a), logs: ok ? [{ address: root.address, topics: [EXEC_SUCCESS] }] : [] }, a));
    }
    if (method === 'eth_getTransactionByHash') { const a = byHash(params[0]); return reply(a ? tweak('tx', { hash: a.tx_hash, to: root.address, input: execTransactionInput(a.text || '') }, a) : null); }
    if (method === 'eth_getBlockByNumber') {
      const a = acts.find((x) => blockOf(x) === params[0]);
      return reply(a ? { timestamp: '0x' + tweak('time', Math.floor(Date.parse(a.at) / 1000), a).toString(16) } : null);
    }
    return reply(null);
  };
}
