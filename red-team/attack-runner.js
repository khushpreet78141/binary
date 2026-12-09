import { headerTampering } from './head-temper.js';
import { bitFlip } from './bit-flip.js';
import { blockReordering } from './block-reordering.js';
import { truncation } from './truncation.js';

function attackRunner(archive, compressedBlocks) {
    // Simulate an attack run
    console.log("Starting attack run...");

    const flipped = bitFlip(archive, 10, 3); // Example: Flip the 3rd bit of the 10th byte
   

    const reordered = blockReordering(compressedBlocks, 0, compressedBlocks.length - 1);

    const tampered = headerTampering(archive);

    const truncated = truncation(archive, archive.length - 10); 


    console.log("Attack run completed.");
    return{
        bitFlipped: flipped,
        reorderedBlocks: reordered,
        tamperedHeader: tampered,
        truncatedArchive: truncated
    }
}

export { attackRunner };