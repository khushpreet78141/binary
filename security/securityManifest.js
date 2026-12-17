
import crypto from 'crypto'
function createSecurityManifest(compressedBlocks,originalFileSize) {
    if(!Array.isArray(compressedBlocks) || typeof originalFileSize !== 'number') {
        throw new Error('Invalid input types for createSecurityManifest');
    }
    //let index = 0;
    const output = [];
    const totalCompressedSize = compressedBlocks.reduce((acc, curr) => acc + curr.length, 0);
    const completeHash = crypto.createHash('sha256').update(Buffer.concat(compressedBlocks)).digest('hex');
    for (const [index, block] of compressedBlocks.entries()) {
        const size = block.length;
        const hash = crypto.createHash('sha256').update(block).digest('hex');       
        output.push({
            blockIndex: index,
            blockSize: size,
            blockHash: hash,
            
        });
    }
    return {
        format: "SecureZip",
        version: "1.0",
        originalFileSize: originalFileSize,
        totalCompressedSize: totalCompressedSize,   
        blockCount: compressedBlocks.length,
        integrity: {
            algorithm: "SHA-256",
            completeHash: completeHash,
            blocks: output
        },
    }
}

export {createSecurityManifest}