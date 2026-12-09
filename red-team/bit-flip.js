function  bitFlip(archive,byteIndex, bitPosition) {
    if(!Buffer.isBuffer(archive) || !Number.isInteger(byteIndex) || byteIndex < 0 || byteIndex >= archive.length || !Number.isInteger(bitPosition) || bitPosition < 0 || bitPosition > 7) {
        throw new Error('Invalid input');
    }

   const byte = archive[byteIndex];

   const bit = (byte >> bitPosition) & 1;
   const flipped = byte ^ (1 << bitPosition);
   const newArchive = Buffer.from(archive);
   newArchive[byteIndex] = flipped;
   return newArchive;
   
}

export { bitFlip };