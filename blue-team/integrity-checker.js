import crypto, { createHash } from 'node:crypto'


function integrityChecker(manifest, payload) {

    if (!Buffer.isBuffer(payload)) {
        throw new Error("PayLoad is not valid ");
    }

    if (!manifest || typeof manifest != 'object') {
        throw new Error("Manifest is not valid");
    }

    if (!manifest.integrity || typeof manifest.integrity != 'object') {
        throw new Error("Integrity is not valid");
    }

    if (!Array.isArray(manifest.integrity.blocks)) {
        throw new Error("Integrity blocks should be valid array");
    }


    let offset = 0;
    const blockResults = [];

    for (const block of manifest.integrity.blocks) {
        if (!block || typeof block !== 'object') {
            throw new Error("Invalid block metadata");
        }
        if (!Number.isSafeInteger(block.blockSize) || block.blockSize < 0) {
            throw new Error("Invalid block size");
        }
        const start = offset;
        const end = start + block.blockSize;

        if (end > payload.length) {
            throw new Error("Block Size should not exceed Payload Length");
        }

        const blockData = payload.subarray(start, end);
        const actualHash = crypto.createHash('sha256').update(blockData).digest("hex");
        if (
            typeof block.blockHash !== 'string' ||
            !/^[a-fA-F0-9]{64}$/.test(block.blockHash)
        ) {
            throw new Error("Invalid block hash");
        }
        //if (block.blockIndex !== expectedIndex) {
        //    throw new Error("Invalid block index");
        //}
        
        const valid = actualHash === block.blockHash;
        blockResults.push({
            blockIndex: block.blockIndex,
            expectedHash: block.blockHash,
            actualHash,
            valid,
            status: valid ? "Valid" : "Modified"
        })
        offset = end;
    }

    if (offset != payload.length) {
        throw new Error("Offset is not same as payload length");
    }

    const completeHash = crypto.createHash('sha256').update(payload).digest("hex");

    const expectedHash = Buffer.from(manifest.integrity.completeHash, "hex");
    const actualHash = Buffer.from(completeHash, "hex");
    let completeHashValid = true;
    if (
        expectedHash.length !== 32 ||
        actualHash.length !== 32 ||
        !crypto.timingSafeEqual(expectedHash, actualHash)
    ) {
        completeHashValid = false;
    }

    let validBlock = true;
    let modifiedIndex = [];

    for (const blockResult of blockResults) {
        if (blockResult.valid === false) {
            validBlock = false;
            modifiedIndex.push(blockResult.blockIndex);
        }
    }

    return {
        completeHash: completeHash,
        blockIntegrityValid: validBlock,
        hashvalidity: completeHashValid,
        blockResults: blockResults,
        modifiedIndex: modifiedIndex,
        validBlock: validBlock
    }

}

export { integrityChecker }