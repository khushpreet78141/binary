// STEP 5: Container format - split into blocks, run the pipeline on each.
//   BWT -> MTF -> zero-run tokens -> Huffman
const fs = require('fs');
const { bwt, inverseBwt } = require('./bwt');
//const { mtfEncode, mtfDecode, rleEncode, rleDecode, ALPHABET } = require('./mtf');
import  { mtfEncode, mtfDecode, rleEncode, rleDecode, ALPHABET } from './mtf.js'
const huff = require('./huffman');

const BLOCK = 128 * 1024;
const MAGIC = Buffer.from('BWZ1');


function compress(input) {
  const parts = [MAGIC];
  for (let off = 0; off < input.length; off += BLOCK) {
    const block = input.subarray(off, off + BLOCK);
    const { last, primary } = bwt(block);
    const toks = rleEncode(mtfEncode(last));
    const freq = new Array(ALPHABET).fill(0);
    for (const t of toks) freq[t]++;
    const lens = huff.buildLengths(freq);
    const payload = huff.encode(toks, lens);
    const head = Buffer.alloc(16);
    head.writeUInt32LE(block.length, 0);
    head.writeUInt32LE(primary, 4);
    head.writeUInt32LE(toks.length, 8);
    head.writeUInt32LE(payload.length, 12);
    parts.push(head, Buffer.from(lens), payload);
  }
  return Buffer.concat(parts);
}

function decompress(data) {
  if (!data.subarray(0, 4).equals(MAGIC)) throw new Error('not a BWZ file');
  const out = [];
  let p = 4;
  while (p < data.length) {
    const blockLen = data.readUInt32LE(p), primary = data.readUInt32LE(p + 4);
    const tokCount = data.readUInt32LE(p + 8), payLen = data.readUInt32LE(p + 12);
    p += 16;
    const lens = Uint8Array.from(data.subarray(p, p + ALPHABET)); p += ALPHABET;
    const toks = huff.decode(data.subarray(p, p + payLen), lens, tokCount); p += payLen;
    out.push(Buffer.from(inverseBwt(mtfDecode(rleDecode(toks, blockLen)), primary)));
  }
  return Buffer.concat(out);
}

module.exports = { compress, decompress };

if (require.main === module) {
  const [mode, src, dst] = process.argv.slice(2);
  if (!['c', 'd'].includes(mode) || !src || !dst) {
    console.log('usage: node bwz.js c|d <input> <output>'); process.exit(1);
  }
  const input = fs.readFileSync(src);
  fs.writeFileSync(dst, mode === 'c' ? compress(input) : decompress(input));
}