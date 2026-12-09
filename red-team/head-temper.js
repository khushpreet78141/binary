function headerTampering(data) {
    if (!Buffer.isBuffer(data)) {
        throw new Error('Input must be a Buffer');
    }

    const output = Buffer.from(data);
    const headerLength = 22; 
    // Assuming the header is 22 bytes long
    if(output.length !== headerLength) {
        throw new Error('Input buffer is not the correct length to contain a valid header');
    }   
    const magicBytes = output.subarray(0, 8);

    // Flip the least significant bit of the magic bytes
    for (let i = 0; i < magicBytes.length; i++) {
        magicBytes[i] ^= 0x01;
    }

    const formatVersion = output.readUInt16BE(8);
    output.writeUInt16BE(formatVersion + 1, 8);
    const manifestLength = output.readUInt32BE(10);
    output.writeUInt32BE(manifestLength + 1, 10);
    const payloadLength = output.readBigUInt64BE(14);
    output.writeBigUInt64BE(payloadLength + 1n, 14);

    return output;
}

export { headerTampering };