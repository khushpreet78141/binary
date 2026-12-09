function blockReordering(compressedBlocks,firstIndex, lastIndex) {
    if(!Array.isArray(compressedBlocks) || compressedBlocks.length === 0) {
        throw new Error('Invalid input: compressedBlocks must be a non-empty array');
    }
    if(!Number.isInteger(firstIndex) || !Number.isInteger(lastIndex) || firstIndex < 0 || lastIndex >= compressedBlocks.length || firstIndex > lastIndex || firstIndex >= compressedBlocks.length ) {
        throw new Error('Invalid input: firstIndex and lastIndex must be valid indices within the bounds of compressedBlocks');
    }

    if(!Buffer.isBuffer(compressedBlocks[firstIndex]) || !Buffer.isBuffer(compressedBlocks[lastIndex])) {
        throw new Error('Invalid input: compressedBlocks elements must be Buffers');
    }

    const reorderBlock = [...compressedBlocks];
    [reorderBlock[firstIndex], reorderBlock[lastIndex]] = [reorderBlock[lastIndex], reorderBlock[firstIndex]];

    
    return reorderBlock;

}

export { blockReordering };