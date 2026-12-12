import crypto from 'crypto';

function generateKey(){
    return crypto.randomBytes(32);

}

function validateKey(key){
    
    if(!Buffer.isBuffer(key) || key.length !== 32){
        throw new Error('Invalid key: must be a Buffer of length 32 bytes');
    }

    return true;

}

export {generateKey, validateKey};