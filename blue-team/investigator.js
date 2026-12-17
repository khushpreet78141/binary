function investigateArchive(scanResults){
    if (!scanResults || typeof scanResults !== "object" || Array.isArray(scanResults)) {
    throw new Error("Input should be a valid object");
    }
    
    let failedChecks = [];
    let structureValid = true;
    if(!scanResults.authenticated){
        failedChecks.push("Authentication Failed");
    }
    if(!scanResults.manifestValid){
        failedChecks.push("Manifest check failed");
        structureValid = false;
    }
    if(!scanResults.payloadValid){
        failedChecks.push("Payload check failed");
        structureValid = false;
    }

    if(typeof scanResults.blockIntegrity !== "object"){
        failedChecks.push("Block Integrity failed ")
    }else{
         if(!scanResults.blockIntegrity.validBlock){
        failedChecks.push("Block Validation failed");
    }
    if(!scanResults.blockIntegrity.blockIntegrityValid){
        failedChecks.push("Block Integrity not Valid: block hashes mismatch");
    }
    if(!scanResults.blockIntegrity.hashValidity){
        failedChecks.push("Complete payload hash is not valid");
    }
    }
   
    return {
        investigationStatus:failedChecks.length===0?"Security checks Passed":"Security Issues Detected",
        failedChecks:failedChecks,
        modifiedBlocks:scanResults?.blockIntegrity.modifiedBlocks,
        structureValid:structureValid
    }

}

export { investigateArchive }