// STEP 2: Move-To-Front + STEP 3: zero-run encoding
// After BWT, equal bytes sit together. MTF turns "recently seen byte" into small
// numbers (mostly 0). Then runs of zeros are stored as a short count.

function mtfEncode(buf) {
  const t = Array.from({ length: 256 }, (_, i) => i);
  const out = new Uint8Array(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i], j = t.indexOf(c);
    out[i] = j;
    t.splice(j, 1);
    t.unshift(c);
  }
  return out;
}

function mtfDecode(buf) {
  const t = Array.from({ length: 256 }, (_, i) => i);
  const out = new Uint8Array(buf.length);
  for (let i = 0; i < buf.length; i++) {
    const c = t[buf[i]];
    out[i] = c;
    t.splice(buf[i], 1);
    t.unshift(c);
  }
  return out;
}

// Tokens: 0 = RUNA, 1 = RUNB (digits of a zero-run length in bijective base 2),
// 2..256 = MTF value 1..255.  Run of n zeros -> few tokens (about log2 n).
const ALPHABET = 257;

function rleEncode(m) {
  const toks = [];
  let i = 0;
  while (i < m.length) {
    if (m[i] === 0) {
      let n = 0;
      while (i < m.length && m[i] === 0) { n++; i++; }
      while (n > 0) { n -= 1; toks.push(n & 1); n >>= 1; }
    } else toks.push(m[i++] + 1);
  }
  return Uint16Array.from(toks);
}

function rleDecode(toks, outLen) {
  const out = new Uint8Array(outLen);
  let o = 0, run = 0, weight = 1;
  const flush = () => { o += run; run = 0; weight = 1; }; // zeros already 0
  for (const t of toks) {
    if (t < 2) { run += (t + 1) * weight; weight *= 2; }
    else { flush(); out[o++] = t - 1; }
  }
  flush();
  return out;
}

module.exports = { mtfEncode, mtfDecode, rleEncode, rleDecode, ALPHABET };
