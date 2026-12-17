import crypto from 'crypto';

function generateAuthenticationTag(data, key) {
    if (!Buffer.isBuffer(data) || !Buffer.isBuffer(key) || key.length !== 32) {
        throw new Error('Invalid input types for generateAuthenticationTag');
    }
    const hmac = crypto.createHmac('sha256', key);
    hmac.update(data);
    return hmac.digest('hex');
    
}

function verifyAuthenticationTag(data, key, tag) {
    if (!Buffer.isBuffer(data) || !Buffer.isBuffer(key) || key.length !== 32 || typeof tag !== 'string') {
        throw new Error('Invalid input types for verifyAuthenticationTag');
    }

    const expectedTag = generateAuthenticationTag(data, key);
    return crypto.timingSafeEqual(Buffer.from(expectedTag, 'hex'), Buffer.from(tag, 'hex'));
}

export {generateAuthenticationTag,verifyAuthenticationTag};

