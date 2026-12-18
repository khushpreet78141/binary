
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
    const result = {
        formatVersion: null,
        authenticated: false,
        manifestValid: false,
        payloadValid: false,
        payloadSizeConsistent: false,
        blockCountValid: false,
        blockIntegrity: null,
        structureValid: false,
        failedChecks: [],
        manifest: null,
        payload: null
    }
    const header = archive.subarray(0, 22);
    const HEADER_LENGTH = 22;
    const TAG_LENGTH = 32;
    if (archive.length < HEADER_LENGTH) {
        //throw new Error("Invalid archive: incomplete header");
        result.failedChecks.push("Invalid Archive : Incomplete header")
        return result;
    }

    let headerData;

    try {
        headerData = validateHeader(archive.subarray(0, HEADER_LENGTH));

        result.formatVersion = headerData.formatVersion;
    } catch (error) {
        result.failedChecks.push(error.message);
        return result;
    }

    if (payloadLength > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error("Invalid archive: payload length exceeds safe integer range");
    }

    const payloadSize = Number(payloadLength);


    const expectedArchiveLength =
        HEADER_LENGTH + manifestLength + payloadSize + TAG_LENGTH;

    if (archive.length !== expectedArchiveLength) {
        result.failedChecks.push("Archive length mismatch detected");
    }

    const payloadStart = HEADER_LENGTH + manifestLength;
    const tagStart = payloadStart + payloadSize;
    const tagEnd = tagStart + TAG_LENGTH;

    const manifest = archive.subarray(HEADER_LENGTH, payloadStart);
    const payload = archive.subarray(payloadStart, tagStart);
    const authenticationTag = archive.subarray(tagStart, tagEnd);

    const authenticatedData = archive.subarray(0, tagStart);

    result.authenticated =  verifyAuthenticationTag(
        authenticatedData,
        key,
        authenticationTag.toString("hex")
    );

    //if (!isAuthenticated) {
    //    throw new Error("Security alert: HMAC verification failed. Archive rejected.");
    //}

    //const validatedManifest = validateManifest(manifest);
   

    try {
        result.manifest = validateManifest(manifest);
        result.manifestValid = true;
    }
    catch (error) {
        result.failedChecks.push(`Manifestation Failed : ${error.message}`);
    }

  
    try {
        result.payloadValid = validatePayload(payload, payloadSize);
    } catch (error) {
        result.failedChecks.push(`Payload is not valid ${error.message}`)
    }

    //let blockIntegrity = null;
    //let blockCountValid = true;
    if (result.manifestValid ) {
       result.payloadSizeConsistent = result.manifest.totalCompressedSize === payloadSize;

       result.blockCountValid = result.manifest.blockCount === result.manifest.integrity.blocks.length;
       if(!result.payloadSizeConsistent){
        result.failedChecks.push("Payload Size Inconsistent");
       }
       if(!result.blockCountValid){
        result.failedChecks.push("Block count invalid");
       }
    }


     if (
        result.manifestValid &&
        result.payloadValid &&
        result.payloadSizeConsistent &&
        result.blockCountValid
    ) {
        result.blockIntegrity = integrityChecker(
            result.manifest,
            payload
        );
    }

    result.structureValid =
        result.manifestValid &&
        result.payloadValid &&
        result.payloadSizeConsistent &&
        result.blockCountValid;

     result.status = result.structureValid
        ? (result.authenticated ? "AUTHENTICATED" : "AUTHENTICATION_FAILED")
        : "STRUCTURE_FAILURE";

    return result;

}

export { archiveScanner };
