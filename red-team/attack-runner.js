import { headerTampering } from './head-temper.js';
import { bitFlip } from './bit-flip.js';
import { blockReordering } from './block-reordering.js';
import { truncation } from './truncation.js';

let length = 12;
function simulateBlockReordering(archive, compressedBlocks) {

    if (!Buffer.isBuffer(archive) || !Array.isArray(compressedBlocks)) {
        throw new Error("Invalid archive or compressed blocks");
    }

    const HEADER_LENGTH = 22;
    const TAG_LENGTH = 32;

    // Extract manifest length from the header
    const manifestLength = archive.readUInt32BE(10);

    // Calculate section boundaries
    const manifestStart = HEADER_LENGTH;
    const manifestEnd = manifestStart + manifestLength;

    const payloadStart = manifestEnd;
    const tagStart = archive.length - TAG_LENGTH;

    // Extract original sections
    const originalHeader = archive.subarray(0, HEADER_LENGTH);
    const originalManifest = archive.subarray(manifestStart, manifestEnd);
    const originalTag = archive.subarray(tagStart);

    // Reorder blocks using your existing function
    const reorderedBlocks = blockReordering(
        compressedBlocks,
        0,
        compressedBlocks.length - 1
    );

    // Construct modified payload
    const modifiedPayload = Buffer.concat(reorderedBlocks);

    // Reconstruct archive without generating a new HMAC
    const modifiedArchive = Buffer.concat([
        originalHeader,
        originalManifest,
        modifiedPayload,
        originalTag
    ]);

    return modifiedArchive;
}


function attackRunner(archive, compressedBlocks) {
    // Simulate an attack run
    console.log("Starting attack run...");
  const payloadStart = 22 + archive.readUInt32BE(10);
const payloadIndex = payloadStart + 5;

const flipped = bitFlip(archive, payloadIndex, 3);// Example: Flip the 3rd bit of the 10th byte
   

    const reorderedArchive = simulateBlockReordering(
    Buffer.from(archive),
    compressedBlocks
);

    const tampered = headerTampering(archive);

    const truncated = truncation(archive, length); 


    console.log("Attack run completed.");
    return{
        bitFlipped: flipped,
        reorderedBlocks: reorderedArchive,
        tamperedHeader: tampered,
        truncatedArchive: truncated
    }
}

export { attackRunner };