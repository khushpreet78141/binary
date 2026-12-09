import crypto, { createHash } from 'node:crypto'


function integrityChecker(manifest,payload){
    
    if(!Buffer.isBuffer(payload)){
        throw new Error("PayLoad is not valid ");
    }

    if(!manifest || typeof manifest != 'object' ){
        throw new Error("Manifest is not valid");
    }
    
    if(!manifest.integrity || typeof manifest.integrity != 'object'){
        throw new Error("Integrity is not valid");
    }

    if(!Array.isArray(manifest.integrity.blocks ) ){
        throw new Error("Integrity blocks should be valid array");
    }

    
    
    let offset = 0;
    const blockResults = [];
    
    for(const block of manifest.integrity.blocks){
        const start = offset;
        const end = start + block.blockSize;

        if(end > payload.length){
            throw new Error("Block Size should not exceed Payload Length");
        }

        const blockData = payload.subarray(start,end);
        const actualHash = crypto.createHash('sha256').update(blockData).digest("hex");

        const valid = actualHash === block.blockHash;
        blockResults.push({
            blockIndex:block.blockIndex,
            expectedHash:block.blockHash,
            actualHash,
            valid,
            status:valid?"Valied":"Modified"
        })
        offset = end;
    }

    if(offset != payload.length){
        throw new Error("Offset is not same as payload length");
    }

    const completeHash = crypto.createHash('sha256').update(payload).digest("hex");
   
   const expectedHash = Buffer.from(manifest.integrity.completeHash, "hex");
const actualHash = Buffer.from(completeHash, "hex");

if (
    expectedHash.length !== 32 ||
    actualHash.length !== 32 ||
    !crypto.timingSafeEqual(expectedHash, actualHash)
) {
    throw new Error("Complete payload hash mismatch");
}
let validBlock = true;
let modifiedIndex = [];
for(const [blockResult,index]of blockResults.entries()){
    if(blockResult.valid === false){
        validBlock = false;
        modifiedIndex.push(index);
    }
}
return {
    completeHash:completeHash,
    blockIntegrityValid:"yes",
    hashvalidity:"true",
    blockResults:blockResults,
    modifiedBlock:
}

}

export {integrityChecker}