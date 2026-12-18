
import { generateKey } from "./security/key-manager.js";
import { createSecurityManifest } from "./security/securityManifest.js";
import { generateAuthenticationTag } from "./security/authentication.js";

import { attackRunner } from "./red-team/attack-runner.js";
import { archiveScanner } from "./blue-team/scanner.js";
import { investigateArchive } from "./blue-team/investigator.js";
import { generateSecurityReport } from "./blue-team/report.js";
import { ALPHABET } from "./compression/mtf.js";
import fs from 'fs';

// --------------------------------------------------
// 1. Constants
// --------------------------------------------------

const HEADER_LENGTH = 22;
const TAG_LENGTH = 32;
const MAGIC = Buffer.from("SECUREZP");

const VERSION = 1;




const MAGIC_LENGTH = 4;
const BLOCK_HEADER_LENGTH = 16;

function extractCompressedBlocks(data) {

    if (!Buffer.isBuffer(data)) {
        throw new Error("Expected BWZ Buffer");
    }

    if (!data.subarray(0, 4).equals(Buffer.from("BWZ1"))) {
        throw new Error("Invalid BWZ file");
    }

    const blocks = [];
    let offset = MAGIC_LENGTH;

    while (offset < data.length) {

        if (offset + BLOCK_HEADER_LENGTH > data.length) {
            throw new Error("Incomplete block header");
        }

        const payloadLength = data.readUInt32LE(offset + 12);

        const blockEnd =
            offset + BLOCK_HEADER_LENGTH + ALPHABET + payloadLength;

        if (blockEnd > data.length) {
            throw new Error("Incomplete compressed block");
        }

        blocks.push(data.subarray(offset, blockEnd));

        offset = blockEnd;
    }

    return blocks;
}

// --------------------------------------------------
// 2. Archive construction
// --------------------------------------------------

function createSecureArchive(compressedBlocks, originalFileSize, key) {

    const manifestObject = createSecurityManifest(
        compressedBlocks,
        originalFileSize
    );

    const manifest = Buffer.from(
        JSON.stringify(manifestObject),
        "utf8"
    );

    const payload = Buffer.concat(compressedBlocks);

    const header = Buffer.alloc(HEADER_LENGTH);

    MAGIC.copy(header, 0);

    header.writeUInt16BE(VERSION, 8);
    header.writeUInt32BE(manifest.length, 10);
    header.writeBigUInt64BE(BigInt(payload.length), 14);

    const authenticatedData = Buffer.concat([
        header,
        manifest,
        payload
    ]);

    const authenticationTag = Buffer.from(
        generateAuthenticationTag(authenticatedData, key),
        "hex"
    );

    if (authenticationTag.length !== TAG_LENGTH) {
        throw new Error("Invalid authentication tag length");
    }

    return Buffer.concat([
        authenticatedData,
        authenticationTag
    ]);
}

// --------------------------------------------------
// 3. Display report
// --------------------------------------------------

function displayReport(title, report) {

    console.log("\n========================================");
    console.log(title);
    console.log("========================================");

    console.log(JSON.stringify(report, null, 2));
}

// --------------------------------------------------
// 4. Main demo
// --------------------------------------------------

function runDemo(compressedBlocks, originalFileSize) {

    console.log("\n========== SECUREZIP DEMO ==========\n");

    // Generate one key for the original archive
    const key = generateKey();

    // Create original archive
    const originalArchive = createSecureArchive(
        compressedBlocks,
        originalFileSize,
        key
    );

    console.log("Original archive created.");
    console.log("Archive size:", originalArchive.length);

    // Run independent Red Team attacks
    const attacks = attackRunner(
        originalArchive,
        compressedBlocks
    );

    console.log("\nRed Team attacks completed.");

    // Process every attack independently
    for (const [attackName, modifiedArchive] of Object.entries(attacks)) {

        console.log(`\nScanning: ${attackName}`);

        try {

            // Blue Team scanning
            const scanResults = archiveScanner(
                modifiedArchive,
                key
            );

            // Investigation
            const investigationResults = investigateArchive(
                scanResults
            );

            // Generate report
            const report = generateSecurityReport(
                investigationResults
            );

            displayReport(attackName, report);

        } catch (error) {

            console.error(
                `Scanner rejected ${attackName}:`,
                error.message
            );


            const failureResults = {
                investigationStatus: "STRUCTURE_FAILURE",
                authenticated: false,
                structureValid: false,
                failedChecks: [error.message],
                modifiedBlocks: []
            };

            const report = generateSecurityReport(failureResults);

            displayReport(attackName, report);
        }
        //}
    }

    console.log("\n========== DEMO COMPLETED ==========\n");
}

export { runDemo, createSecureArchive };


const originalFile = fs.readFileSync("./compression/binary.txt");

const compressedFile = fs.readFileSync("./compression/compiled.bwz");

const compressedBlocks = extractCompressedBlocks(compressedFile);

runDemo(compressedBlocks, originalFile.length);

