function generateSecurityReport(investigationResults){
    if(!investigationResults || typeof investigationResults !== "object" || Array.isArray(investigationResults)){
        throw new Error("InvestigationResults should be valid object");
    }

    if(typeof investigationResults.investigationStatus !== "string"){
        throw new Error("InvestigationStatus is not valid string");
    }

    if(!Array.isArray(investigationResults.failedChecks)){
        throw new Error("failedChecks must be an array");
    }

    if(!Array.isArray(investigationResults.modifiedBlocks)){
        throw new Error("modifiedBlocks must be an array");
    }

    if(typeof investigationResults.structureValid !== "boolean"){
        throw new Error("structureValid must be boolean");
    }

    return {
        reportType:"SecureZip Security Report",
        investigationStatus:investigationResults.investigationStatus,
        failedChecks:investigationResults.failedChecks,
        modifiedBlocks:investigationResults.modifiedBlocks,
        structureValid:investigationResults.structureValid,
        timestamp: new Date().toISOString()
    }
    
}

export {generateSecurityReport}