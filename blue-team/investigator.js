
function investigateArchive(scanResults) {

    let failedChecks = [...(scanResults.failedChecks || [])];

let structureValid = scanResults.structureValid;
    if (!scanResults || typeof scanResults !== "object" || Array.isArray(scanResults)) {
        throw new Error("Input should be a valid object");
    }



    if (!scanResults.authenticated) {
        failedChecks.push("Authentication Failed");
    }

    if (!scanResults.manifestValid) {
        failedChecks.push("Manifest check failed");
        structureValid = false;
    }

    if (!scanResults.payloadValid) {
        failedChecks.push("Payload check failed");
        structureValid = false;
    }

    if (!scanResults.payloadSizeConsistent) {
        failedChecks.push("Payload size does not match manifest");
        structureValid = false;
    }

    if (!scanResults.blockCountValid) {
        failedChecks.push("Manifest block count mismatch");
        structureValid = false;
    }

    const blockIntegrity = scanResults.blockIntegrity;

    let modifiedBlocks = [];

    if (!blockIntegrity || typeof blockIntegrity !== "object" || Array.isArray(blockIntegrity)) {
        failedChecks.push("Block Integrity results unavailable");
    } else {
        modifiedBlocks = Array.isArray(blockIntegrity.modifiedBlocks)
            ? blockIntegrity.modifiedBlocks
            : [];

        if (!blockIntegrity.validBlock) {
            failedChecks.push("Block Validation failed");
        }

        if (!blockIntegrity.blockIntegrityValid) {
            failedChecks.push("Block Integrity not valid: block hashes mismatch");
        }

        if (!blockIntegrity.hashValidity) {
            failedChecks.push("Complete payload hash is not valid");
        }
    }

    return {
        investigationStatus: failedChecks.length === 0
            ? "Security checks Passed"
            : "Security Issues Detected",

        failedChecks,
        modifiedBlocks,
        structureValid
    };
}

export { investigateArchive };
