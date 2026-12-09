function truncation(input, length) {

    if (!Buffer.isBuffer(input)) {
        throw new Error('Input must be a Buffer');
    }

    if (!Number.isInteger(length) || length < 0 || length > input.length) {
        throw new Error('Invalid length for truncation');
    }

    const inputCopy = Buffer.from(input);
    return inputCopy.subarray(0, length);

}

export { truncation };