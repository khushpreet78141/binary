const MAGIC = Buffer.from('SECUREZP');
const MAX_MANIFEST_SIZE = 1024 * 1024;
const MAX_PAYLOAD_SIZE = 1024n * 1024n * 1024n;

function validateHeader(header){
    if(!Buffer.isBuffer(header) || header.length <22){
        throw new Error('Invalid header: must be a Buffer of at least 22 bytes');
    }

   const magicBytes = header.subarray(0, 8);
   const formatVersion = header.readUInt16BE(8);
   const manifestLength = header.readUInt32BE(10);

   if(!magicBytes.equals(MAGIC)){
       throw new Error('Invalid header: incorrect magic bytes');
   }

   if(formatVersion !== 1){
         throw new Error('Invalid header: unsupported format version');
}
    if(manifestLength <= 0){
        throw new Error('Invalid header: manifest length must be positive');
    }
    const payloadLength = header.readBigUInt64BE(14);
    if(payloadLength <= 0n || payloadLength > MAX_PAYLOAD_SIZE){
        throw new Error('Invalid header: payload length must be positive and less than 1GB');
    }

    return {
        formatVersion,
        manifestLength,
        payloadLength
    };
}


function validateManifest(manifest){
    if(!Buffer.isBuffer(manifest) || manifest.length > MAX_MANIFEST_SIZE){
        throw new Error('Invalid manifest: must be a Buffer and not exceed 1MB');
    }
    const jsonString = manifest.toString('utf8');
    const data = JSON.parse(jsonString);

    if(data.format !== "SecureZip" || data.version !== "1.0"){
        throw new Error('Invalid manifest: unsupported format or version');
    }
    
    if(!Number.isSafeInteger(data.originalFileSize) || data.originalFileSize < 0){
        throw new Error('Invalid manifest: original file size must be a positive number');
    }

    if(!Number.isSafeInteger(data.totalCompressedSize) || data.totalCompressedSize <= 0){
        throw new Error('Invalid manifest: total compressed size must be a positive number');
    }

    if(!Array.isArray(data.integrity?.blocks)){
        throw new Error('Invalid manifest: integrity blocks must be an array');
    }
    if(data.integrity.algorithm !== 'SHA-256'){
        throw new Error('Invalid manifest: unsupported integrity algorithm');
    }
    if(data.integrity.blocks.length !== data.blockCount){
        throw new Error('Invalid manifest: block count does not match integrity blocks length');
    }
    
    const entries = data.integrity.blocks.map((block, index) => {
        if(typeof block.blockIndex !== 'number' || block.blockIndex !== index){
            throw new Error(`Invalid manifest: block index at position ${index} is incorrect`);
        }
        if(!Number.isSafeInteger(block.blockSize) || block.blockSize < 0){
            throw new Error(`Invalid manifest: block size at position ${index} must be a positive number`);
        }
        if(typeof block.blockHash !== 'string' || !/^[a-f0-9]{64}$/.test(block.blockHash)){
            throw new Error(`Invalid manifest: block hash at position ${index} must be a valid SHA-256 hex string`);
        }
        
        return {
            blockIndex: block.blockIndex,
            blockSize: block.blockSize,
            blockHash: block.blockHash
        };
    });

    

    return {
        format: data.format,
        version: data.version,
        originalFileSize: data.originalFileSize,
        totalCompressedSize: data.totalCompressedSize,
        blockCount: entries.length,
        integrity: {
            algorithm: data.integrity.algorithm,
            completeHash: data.integrity.completeHash,
            blocks: entries
        }
    };

}

function validatePayload(payload, expectedLength){
    if (!Number.isSafeInteger(expectedLength) || expectedLength < 0) {
        throw new Error('Invalid expected payload length');
    }  
    if(!Buffer.isBuffer(payload) || payload.length !== expectedLength){
        throw new Error(`Invalid payload: must be a Buffer of length ${expectedLength}`);
    }
    return true;
}

export {
    validateHeader,
    validateManifest,
    validatePayload
};  

