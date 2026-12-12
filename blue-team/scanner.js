
import { validateKey } from "../security/key-manager.js";
import { verifyAuthenticationTag } from "../security/authentication.js";
import {
    validateHeader,
    validateManifest,
    validatePayload
} from "../security/validation.js";
import { integrityChecker } from "./integrity-checker.js";

function archiveScanner(archive, key) {

    if (!Buffer.isBuffer(archive) || !Buffer.isBuffer(key)) {
        throw new Error("Invalid input: archive and key must be Buffers");
    }
    validateKey(key);

    const header = archive.subarray(0, 22);

    if (header.length !== 22) {
        throw new Error("Invalid archive: incomplete header");
    }

    const {
        formatVersion,
        manifestLength,
        payloadLength
    } = validateHeader(header);
   
    if (payloadLength > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error("Invalid archive: payload length exceeds safe integer range");
    }

    const payloadSize = Number(payloadLength);

    const HEADER_LENGTH = 22;
    const TAG_LENGTH = 32;

    const expectedArchiveLength =
        HEADER_LENGTH + manifestLength + payloadSize + TAG_LENGTH;

    if (archive.length !== expectedArchiveLength) {
        throw new Error("Invalid archive: size mismatch or truncation detected");
    }

    const payloadStart = HEADER_LENGTH + manifestLength;
    const tagStart = payloadStart + payloadSize;
    const tagEnd = tagStart + TAG_LENGTH;
  
    const manifest = archive.subarray(HEADER_LENGTH, payloadStart);
    const payload = archive.subarray(payloadStart, tagStart);
    const authenticationTag = archive.subarray(tagStart, tagEnd);
 
    const authenticatedData = archive.subarray(0, tagStart);

    const isAuthenticated = verifyAuthenticationTag(
        authenticatedData,
        key,
        authenticationTag.toString("hex")
    );

    //if (!isAuthenticated) {
    //    throw new Error("Security alert: HMAC verification failed. Archive rejected.");
    //}
 
    //const validatedManifest = validateManifest(manifest);
    let manifestValid = false;
    let validatedManifest = null;

    try{
        validatedManifest = validateManifest(manifest);
        manifestValid = true;
    }
    catch(error){
        console.error("Error Occured: ",error);
    }

    let isPayloadValid = false;
    try{
        isPayloadValid = validatePayload(payload, payloadSize);
    }catch(error){
        console.error("Error in payload",error);
    }
    
    //if (!isPayloadValid) {
    //    throw new Error("Invalid archive: payload validation failed");
    //}

    //if (validatedManifest.totalCompressedSize !== payloadSize) {
    //    throw new Error("Invalid archive: manifest and header payload sizes do not match");
    //}

   
    let blockIntegrity = null;
    let blockCountValid = true;
    if (manifestValid && validatedManifest) {
         if(validatedManifest.blockCount !== validatedManifest.integrity.blocks.length) {
            //throw new Error("Invalid archive: block count mismatch");
            blockCountValid = false;
            
        }else{ 
        blockIntegrity = integrityChecker(validatedManifest, payload);
        }
    }

    const payloadSizeConsistent = manifestValid && validatedManifest.totalCompressedSize === payloadSize;
    
    return {
        formatVersion,
        authenticated: isAuthenticated,
        manifestValid: manifestValid,
        payloadValid: isPayloadValid,
        payloadSizeConsistent,
        blockIntegrity: blockIntegrity ? blockIntegrity :"BlockIntegrity isnot available : Manifest is not validated.",
        blockCountValid:blockCountValid,
        status: isAuthenticated ? "AUTHENTICATED" : "AUTHENTICATION_FAILED",
        manifest: validatedManifest,
        payload
    };

}

export { archiveScanner };
