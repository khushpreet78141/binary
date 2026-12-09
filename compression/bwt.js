// STEP 1: Burrows-Wheeler Transform
// Idea: sort ALL rotations of the block, keep the last column.
// Same letters, but similar contexts get grouped -> long runs of equal bytes.
// It is fully reversible if we remember which row was the original string.

function bwt(buf) {
  const n = buf.length;
  let sa = Int32Array.from({ length: n }, (_, i) => i);
  let rank = Int32Array.from(buf);
  let tmp = new Int32Array(n);

  // Prefix doubling: sort rotations by first 1, 2, 4, 8... characters.
  for (let k = 1; ; k <<= 1) {
    sa.sort((a, b) => rank[a] - rank[b] || rank[(a + k) % n] - rank[(b + k) % n]);
    tmp[sa[0]] = 0;
    for (let i = 1; i < n; i++) {
      const a = sa[i - 1], b = sa[i];
      const same = rank[a] === rank[b] && rank[(a + k) % n] === rank[(b + k) % n];
      tmp[b] = tmp[a] + (same ? 0 : 1);
    }
    [rank, tmp] = [tmp, rank];
    if (rank[sa[n - 1]] === n - 1 || k >= n) break; // all rotations ranked (or periodic data)
  }

  const last = new Uint8Array(n);
  let primary = 0;
  for (let i = 0; i < n; i++) {
    last[i] = buf[(sa[i] + n - 1) % n];
    if (sa[i] === 0) primary = i;
  }
  return { last, primary };
}

function inverseBwt(last, primary) {
  
  const n = last.length;
  const start = new Int32Array(256);
  for (const c of last) start[c]++;
  let sum = 0;
  for (let c = 0; c < 256; c++) { const t = start[c]; start[c] = sum; sum += t; }
  // lf[i] = row that holds the rotation one step "earlier" than row i
  const lf = new Int32Array(n);
  for (let i = 0; i < n; i++) lf[i] = start[last[i]]++;
  const out = new Uint8Array(n);
  let p = primary;
  for (let i = n - 1; i >= 0; i--) { out[i] = last[p]; p = lf[p]; }
  return out;

}

module.exports = { bwt, inverseBwt };
 