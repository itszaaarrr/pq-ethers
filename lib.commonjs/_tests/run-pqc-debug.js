"use strict";
/**
 *  PQC Debug Runner - Run individual test functions for debugging
 */
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || function (mod) {
    if (mod && mod.__esModule) return mod;
    var result = {};
    if (mod != null) for (var k in mod) if (k !== "default" && Object.prototype.hasOwnProperty.call(mod, k)) __createBinding(result, mod, k);
    __setModuleDefault(result, mod);
    return result;
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.runHDWalletTests = exports.runTransactionTests = exports.runSigningKeyTests = exports.runAllTests = exports.runIndividualTests = void 0;
const pqcDebug = __importStar(require("./pqc-debug.js"));
// Example of running individual tests
async function runIndividualTests() {
    console.log("🔍 Running individual PQC debug tests...\n");
    try {
        // Test individual functions
        console.log("=== Testing SigningKey Creation ===");
        await pqcDebug.testCreateSigningKeyWithValidMLDSAKey();
        console.log("\n=== Testing Invalid Key Sizes ===");
        pqcDebug.testRejectInvalidPrivateKeySizes();
        console.log("\n=== Testing Signature Generation ===");
        await pqcDebug.testGenerateValidSignatures();
        console.log("\n=== Testing Address Computation ===");
        pqcDebug.testComputeCorrectAddresses();
        console.log("\n=== Testing Transaction Creation ===");
        pqcDebug.testCreatePQCTransaction();
        console.log("\n=== Testing HDWallet Creation ===");
        pqcDebug.testCreateHDWalletFromMnemonic();
        console.log("\n🎉 Individual tests completed successfully!");
    }
    catch (error) {
        console.error("❌ Test failed:", error);
        console.error("Stack trace:", error);
    }
}
exports.runIndividualTests = runIndividualTests;
// Example of running all tests
async function runAllTests() {
    console.log("🚀 Running all PQC debug tests...\n");
    await pqcDebug.runAllTests();
}
exports.runAllTests = runAllTests;
// Example of running specific test categories
async function runSigningKeyTests() {
    console.log("🔑 Running SigningKey tests...\n");
    try {
        await pqcDebug.testCreateSigningKeyWithValidMLDSAKey();
        pqcDebug.testRejectInvalidPrivateKeySizes();
        await pqcDebug.testGenerateValidSignatures();
        // await pqcDebug.testRejectInvalidDigestLengths();
        pqcDebug.testComputeCorrectAddresses();
        await pqcDebug.testRecoverPublicKeyFromSignature();
        pqcDebug.testGenerateRandomKeys();
        console.log("\n🎉 All SigningKey tests passed!");
    }
    catch (error) {
        console.error("❌ SigningKey test failed:", error);
        throw error;
    }
}
exports.runSigningKeyTests = runSigningKeyTests;
async function runTransactionTests() {
    console.log("📝 Running Transaction tests...\n");
    try {
        pqcDebug.testCreatePQCTransaction();
        pqcDebug.testRejectNonPQCTransactionTypes();
        pqcDebug.testSerializeAndDeserializePQCTransactions();
        pqcDebug.testRejectLegacyTransactionFormats();
        await pqcDebug.testHandlePQCAddressRecovery();
        console.log("\n🎉 All Transaction tests passed!");
    }
    catch (error) {
        console.error("❌ Transaction test failed:", error);
        throw error;
    }
}
exports.runTransactionTests = runTransactionTests;
async function runHDWalletTests() {
    console.log("👛 Running HDWallet tests...\n");
    try {
        pqcDebug.testCreateHDWalletFromMnemonic();
        pqcDebug.testUseCorrectArmchainCoinType();
        pqcDebug.testDeriveHardenedChildAccounts();
        pqcDebug.testRejectNonHardenedDerivation();
        console.log("\n🎉 All HDWallet tests passed!");
    }
    catch (error) {
        console.error("❌ HDWallet test failed:", error);
        throw error;
    }
}
exports.runHDWalletTests = runHDWalletTests;
// // Run based on command line arguments
// if (import.meta.url === `file://${process.argv[1]}`) {
//     const testType = process.argv[2] || "all";
//     switch (testType) {
//         case "individual":
//             runIndividualTests().catch(console.error);
//             break;
//         case "signingkey":
//             runSigningKeyTests().catch(console.error);
//             break;
//         case "transaction":
//             runTransactionTests().catch(console.error);
//             break;
//         case "hdwallet":
//             runHDWalletTests().catch(console.error);
//             break;
//         case "all":
//         default:
//             runAllTests().catch(console.error);
//             break;
//     }
// }
//# sourceMappingURL=run-pqc-debug.js.map