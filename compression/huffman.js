// STEP 4: Canonical Huffman coding
// Frequent tokens get short bit codes, rare tokens get long ones.
// "Canonical" = we only store code LENGTHS; both sides rebuild identical codes.

function buildLengths(freq) {
  const lens = new Uint8Array(freq.length);
  let nodes = [];
  freq.forEach((f, s) => { if (f > 0) nodes.push({ f, s }); });
  if (nodes.length === 0) return lens;
  if (nodes.length === 1) { lens[nodes[0].s] = 1; return lens; }
  while (nodes.length > 1) {
    nodes.sort((a, b) => a.f - b.f);
    const a = nodes.shift(), b = nodes.shift();
    nodes.push({ f: a.f + b.f, l: a, r: b });
  }
  (function walk(n, d) {
    if (n.s !== undefined) { lens[n.s] = d; return; }
    walk(n.l, d + 1); walk(n.r, d + 1);
  })(nodes[0], 0);
  return lens;
}

function canon(lens) {
  const maxLen = Math.max(...lens);
  if (maxLen > 30) throw new Error('code too long');
  const count = new Int32Array(maxLen + 2);
  for (const l of lens) if (l) count[l]++;
  const sorted = [];
  for (let l = 1; l <= maxLen; l++)
    for (let s = 0; s < lens.length; s++) if (lens[s] === l) sorted.push(s);
  const first = new Int32Array(maxLen + 2), idx = new Int32Array(maxLen + 2);
  let code = 0, index = 0;
  for (let l = 1; l <= maxLen; l++) {
    first[l] = code; idx[l] = index;
    code += count[l]; index += count[l];
    code <<= 1;
  }
  return { maxLen, count, sorted, first, idx };
}

function encode(toks, lens) {
  const { sorted, first, idx } = canon(lens);
  const codes = new Int32Array(lens.length);
  sorted.forEach((s, i) => { const l = lens[s]; codes[s] = first[l] + (i - idx[l]); });
  const out = [];
  let cur = 0, nbits = 0;
  for (const t of toks) {
    const l = lens[t], c = codes[t];
    for (let b = l - 1; b >= 0; b--) {
      cur = (cur << 1) | ((c >> b) & 1);
      if (++nbits === 8) { out.push(cur); cur = 0; nbits = 0; }
    }
  }
  if (nbits) out.push(cur << (8 - nbits));
  return Buffer.from(out);
}

function decode(payload, lens, count) {
  const { maxLen, count: cnt, sorted, first, idx } = canon(lens);
  const out = new Uint16Array(count);
  let code = 0, len = 0, o = 0;
  for (let i = 0; i < payload.length * 8 && o < count; i++) {
    code = (code << 1) | ((payload[i >> 3] >> (7 - (i & 7))) & 1);
    len++;
    if (len <= maxLen && cnt[len] > 0 && code - first[len] < cnt[len] && code >= first[len]) {
      out[o++] = sorted[idx[len] + code - first[len]];
      code = 0; len = 0;
    }
  }
  return out;
}

module.exports = { buildLengths, encode, decode };