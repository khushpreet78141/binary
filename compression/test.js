const zlib = require('zlib');
const crypto = require('crypto');
const { compress, decompress } = require('./bwz');

const words = 'the quick brown fox jumps over the lazy dog compression algorithm block sort data'.split(' ');
let text = '';
let seed = 1;
const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
while (text.length < 2_000_000) text += words[Math.floor(rnd() * words.length)] + ' ';

const cases = {
  'english-like text (2MB)': Buffer.from(text),
  'all zeros (5MB)': Buffer.alloc(5_000_000),
  'repeating pattern (3MB)': Buffer.from('ABCDEFGH12345678'.repeat(190000)),
  'random bytes (500KB)': crypto.randomBytes(500_000),
  'empty': Buffer.alloc(0),
  'one byte': Buffer.from('x'),
};

for (const [name, buf] of Object.entries(cases)) {
  const t0 = Date.now();
  const c = compress(buf);
  const t1 = Date.now();
  const d = decompress(c);
  const ok = Buffer.compare(buf, d) === 0;
  const gz = zlib.gzipSync(buf, { level: 9 }).length;
  console.log(`${name.padEnd(26)} ${String(buf.length).padStart(8)} -> ${String(c.length).padStart(8)} B` +
    `  (gzip: ${gz})  roundtrip: ${ok ? 'OK' : 'FAIL'}  ${t1 - t0}ms`);
}
