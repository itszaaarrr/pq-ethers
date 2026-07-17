"use strict";
/**
 *  PQC Debug Functions - Individual test functions for debugging
 *  Each function corresponds to one unit test from test-pqc-refactor.ts
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.runAllTests = exports.testRejectNonHardenedDerivation = exports.testDeriveHardenedChildAccounts = exports.testUseCorrectArmchainCoinType = exports.testCreateHDWalletFromMnemonic = exports.testHandlePQCAddressRecovery = exports.testRejectLegacyTransactionFormats = exports.testSerializeAndDeserializePQCTransactions = exports.testRejectNonPQCTransactionTypes = exports.testCreatePQCTransaction = exports.testVerifySignaturesCorrectly = exports.testCreateSignatureFromPQCSignatureBlob = exports.testGenerateRandomKeys = exports.testRecoverPublicKeyFromSignature = exports.testComputeCorrectAddresses = exports.testGenerateValidSignatures = exports.testRejectInvalidPrivateKeySizes = exports.testCreateSigningKeyWithValidMLDSAKey = void 0;
const signing_key_js_1 = require("../crypto/signing-key.js");
const signature_js_1 = require("../crypto/signature.js");
const transaction_js_1 = require("../transaction/transaction.js");
const hdwallet_js_1 = require("../wallet/hdwallet.js");
const mnemonic_js_1 = require("../wallet/mnemonic.js");
const ethers_js_1 = require("../ethers.js");
const index_js_1 = require("../crypto/index.js");
const index_js_2 = require("../utils/index.js");
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
// Helper function for assertions
function assertEqual(actual, expected, message) {
    if (actual !== expected) {
        throw new Error(message || `Expected ${expected}, got ${actual}`);
    }
}
function assertNotEqual(actual, expected, message) {
    if (actual === expected) {
        throw new Error(message || `Expected not equal, but both were ${actual}`);
    }
}
function assertOk(value, message) {
    if (!value) {
        throw new Error(message || `Expected truthy value, got ${value}`);
    }
}
function assertThrows(fn, expectedError) {
    try {
        fn();
        throw new Error("Expected function to throw");
    }
    catch (error) {
        if (expectedError && !expectedError(error)) {
            throw new Error(`Expected different error: ${error}`);
        }
    }
}
// ============================================================================
// SigningKey PQC Tests
// ============================================================================
async function testCreateSigningKeyWithValidMLDSAKey() {
    console.log("Testing: Create SigningKey with valid ML-DSA private key");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    assertEqual(signingKey.algo, "mldsa44", "Algorithm should be mldsa44");
    assertEqual(signingKey.privateKey.length, 2560, "Private key should be 2560 bytes");
    assertEqual(signingKey.publicKey.length, 1312, "Public key should be 1312 bytes");
    assertOk(signingKey._isSigningKey, "Should be a SigningKey instance");
    const addressPattern = /^0x[a-fA-F0-9]{40}$/;
    assertOk(addressPattern.test(signingKey.address), "Address should match pattern");
    console.log("✓ Passed: Create SigningKey with valid ML-DSA private key");
}
exports.testCreateSigningKeyWithValidMLDSAKey = testCreateSigningKeyWithValidMLDSAKey;
function testRejectInvalidPrivateKeySizes() {
    console.log("Testing: Reject invalid private key sizes");
    assertThrows(() => {
        new signing_key_js_1.SigningKey((0, index_js_1.randomBytes)(32)); // Too small
    }, (error) => {
        return error.message.includes("invalid ML-DSA44 private key size");
    });
    assertThrows(() => {
        new signing_key_js_1.SigningKey((0, index_js_1.randomBytes)(8000)); // Too large
    }, (error) => {
        return error.message.includes("invalid ML-DSA44 private key size");
    });
    console.log("✓ Passed: Reject invalid private key sizes");
}
exports.testRejectInvalidPrivateKeySizes = testRejectInvalidPrivateKeySizes;
async function testGenerateValidSignatures() {
    console.log("Testing: Generate valid signatures");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    const message = (0, ethers_js_1.hashMessage)("hello world");
    const signature = await signingKey.sign(message);
    assertOk(signature instanceof signature_js_1.Signature, "Signature should be Signature instance");
    assertEqual(signature.algorithm, "MLDSA_44", "Algorithm should be MLDSA_44");
    assertOk(signature.serialized.length > 0, "Serialized signature should not be empty");
    console.log("✓ Passed: Generate valid signatures");
}
exports.testGenerateValidSignatures = testGenerateValidSignatures;
// export async function testRejectInvalidDigestLengths(): Promise<void> {
//     console.log("Testing: Reject invalid digest lengths");
//     const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
//     const signingKey = new SigningKey(privateKey);
//     assertThrows(async () => {
//         await signingKey.sign("0x1234"); // Too short
//     }, (error) => {
//         return error.message.includes("invalid digest length");
//     });
//     console.log("✓ Passed: Reject invalid digest lengths");
// }
function testComputeCorrectAddresses() {
    console.log("Testing: Compute correct addresses");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    const computedAddress = signingKey.computeAddress();
    const expectedAddress = (0, signing_key_js_1.computePQCAddress)(signingKey.publicKey);
    assertEqual(computedAddress, expectedAddress, "Computed address should match expected");
    const addressPattern = /^0x[a-fA-F0-9]{40}$/;
    assertOk(addressPattern.test(computedAddress), "Address should match pattern");
    console.log("✓ Passed: Compute correct addresses");
}
exports.testComputeCorrectAddresses = testComputeCorrectAddresses;
async function testRecoverPublicKeyFromSignature() {
    console.log("Testing: Recover public key from signature");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    const message = (0, ethers_js_1.hashMessage)("test message");
    const signature = await signingKey.sign(message);
    const recoveredPublicKey = signing_key_js_1.SigningKey.recoverPublicKey(message, signature);
    assertEqual(recoveredPublicKey, signingKey.publicKeyHex, "Recovered public key should match original");
    console.log("✓ Passed: Recover public key from signature");
}
exports.testRecoverPublicKeyFromSignature = testRecoverPublicKeyFromSignature;
function testGenerateRandomKeys() {
    console.log("Testing: Generate random keys");
    const key1 = signing_key_js_1.SigningKey.generate();
    const key2 = signing_key_js_1.SigningKey.generate();
    assertNotEqual(key1.privateKeyHex, key2.privateKeyHex, "Private keys should be different");
    assertNotEqual(key1.publicKeyHex, key2.publicKeyHex, "Public keys should be different");
    assertNotEqual(key1.address, key2.address, "Addresses should be different");
    console.log("✓ Passed: Generate random keys");
}
exports.testGenerateRandomKeys = testGenerateRandomKeys;
// ============================================================================
// Signature PQC Tests
// ============================================================================
async function testCreateSignatureFromPQCSignatureBlob() {
    console.log("Testing: Create signature from PQC signature blob");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    const message = (0, ethers_js_1.hashMessage)("test message");
    const signatureBlob = signingKey.signDigest((0, index_js_2.getBytes)(message));
    const { signature } = signature_js_1.Signature.fromPQCSignature(signatureBlob);
    assertEqual(signature.algorithm, "MLDSA_44", "Algorithm should be MLDSA_44");
    assertOk(signature.serialized.length > 0, "Serialized signature should not be empty");
    console.log("✓ Passed: Create signature from PQC signature blob");
}
exports.testCreateSignatureFromPQCSignatureBlob = testCreateSignatureFromPQCSignatureBlob;
// export function testRejectInvalidSignatureBlobSizes(): void {
//     console.log("Testing: Reject invalid signature blob sizes");
//     const invalidBlob = randomBytes(1000); // Wrong size
//     assertThrows(() => {
//         Signature.fromPQCSignature(invalidBlob);
//     }, (error) => {
//         return error.message.includes("invalid PQC signature length");
//     });
//     console.log("✓ Passed: Reject invalid signature blob sizes");
// }
async function testVerifySignaturesCorrectly() {
    console.log("Testing: Verify signatures correctly");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    const message = (0, ethers_js_1.hashMessage)("verification test");
    const signature = await signingKey.sign(message);
    const isValid = signature.verify(message);
    assertOk(isValid, "Signature should be valid");
    console.log("✓ Passed: Verify signatures correctly");
}
exports.testVerifySignaturesCorrectly = testVerifySignaturesCorrectly;
// ============================================================================
// Transaction PQC Tests
// ============================================================================
function testCreatePQCTransaction() {
    console.log("Testing: Create PQC transaction (type 3)");
    const tx = new transaction_js_1.Transaction();
    assertEqual(tx.type, 3, "Transaction type should be 3");
    assertEqual(tx.typeName, "pqctxv1", "Type name should be pqctxv1");
    console.log("✓ Passed: Create PQC transaction");
}
exports.testCreatePQCTransaction = testCreatePQCTransaction;
function testRejectNonPQCTransactionTypes() {
    console.log("Testing: Reject non-PQC transaction types");
    const tx = new transaction_js_1.Transaction();
    assertThrows(() => {
        tx.type = 0; // Legacy
    }, (error) => {
        return error.message.includes("unsupported transaction type - only PQC transactions (type 3) are supported");
    });
    assertThrows(() => {
        tx.type = 1; // EIP-2930
    }, (error) => {
        return error.message.includes("unsupported transaction type - only PQC transactions (type 3) are supported");
    });
    assertThrows(() => {
        tx.type = 2; // EIP-1559
    }, (error) => {
        return error.message.includes("unsupported transaction type - only PQC transactions (type 3) are supported");
    });
    console.log("✓ Passed: Reject non-PQC transaction types");
}
exports.testRejectNonPQCTransactionTypes = testRejectNonPQCTransactionTypes;
function testSerializeAndDeserializePQCTransactions() {
    console.log("Testing: Serialize and deserialize PQC transactions");
    const tx = new transaction_js_1.Transaction();
    tx.to = "0x8a8C150a834457AeEc8Ad8A6cE7F0879E5671089";
    tx.value = 1000000000000000000n;
    tx.nonce = 42;
    tx.gasLimit = 21000n;
    tx.maxFeePerGas = 20000000000n;
    tx.maxPriorityFeePerGas = 1000000000n;
    tx.chainId = 1;
    tx.data = "0x";
    const serialized = tx.unsignedSerialized;
    const deserialized = transaction_js_1.Transaction.from(serialized);
    assertEqual(deserialized.type, 3, "Deserialized type should be 3");
    assertEqual(deserialized.to, tx.to, "To address should match");
    assertEqual(deserialized.value, tx.value, "Value should match");
    console.log("✓ Passed: Serialize and deserialize PQC transactions");
}
exports.testSerializeAndDeserializePQCTransactions = testSerializeAndDeserializePQCTransactions;
function testRejectLegacyTransactionFormats() {
    console.log("Testing: Reject legacy transaction formats");
    const legacyTx = "0xf86c0a8509184e72a00082271094000000000000000000000000000000000000000080a47f7465737432000000000000000000000000000000000000000000000000000000006000571ca08a8bbf888cfa37bbf0bb965423625641fc956967b81d12e23709cead01446075a01ce999b56a8a88504be365442ea61239198e23d1fce7d00fcfc5cd3b44b7215f";
    assertThrows(() => {
        transaction_js_1.Transaction.from(legacyTx);
    }, (error) => {
        return error.message.includes("legacy transactions are not supported");
    });
    console.log("✓ Passed: Reject legacy transaction formats");
}
exports.testRejectLegacyTransactionFormats = testRejectLegacyTransactionFormats;
async function testHandlePQCAddressRecovery() {
    console.log("Testing: Handle PQC address recovery");
    const privateKey = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
    const signingKey = new signing_key_js_1.SigningKey(privateKey);
    const tx = new transaction_js_1.Transaction();
    tx.to = "0x8a8C150a834457AeEc8Ad8A6cE7F0879E5671089";
    tx.value = 1000000000000000000n;
    tx.nonce = 42;
    tx.gasLimit = 21000n;
    tx.maxFeePerGas = 20000000000n;
    tx.maxPriorityFeePerGas = 1000000000n;
    tx.chainId = 1;
    tx.data = "0x";
    const signature = await signingKey.sign(tx.unsignedHash);
    tx.signature = signature;
    assertEqual(tx.from, signingKey.address, "Transaction from should match signing key address");
    console.log("✓ Passed: Handle PQC address recovery");
}
exports.testHandlePQCAddressRecovery = testHandlePQCAddressRecovery;
// ============================================================================
// HDWallet PQC Tests
// ============================================================================
function testCreateHDWalletFromMnemonic() {
    console.log("Testing: Create HD wallet from mnemonic");
    const mnemonic = mnemonic_js_1.Mnemonic.fromEntropy((0, index_js_1.randomBytes)(16));
    const wallet = hdwallet_js_1.HDNodeWallet.fromMnemonic(mnemonic);
    assertOk(wallet.hasPath(), "Wallet should have a path");
    assertEqual(wallet.path, "m/44'/65536'/0'/0'/0'", "Path should be correct");
    const addressPattern = /^0x[a-fA-F0-9]{40}$/;
    assertOk(addressPattern.test(wallet.address), "Address should match pattern");
    console.log("✓ Passed: Create HD wallet from mnemonic");
}
exports.testCreateHDWalletFromMnemonic = testCreateHDWalletFromMnemonic;
function testUseCorrectArmchainCoinType() {
    console.log("Testing: Use correct Armchain coin type (65536)");
    const accountPath = (0, hdwallet_js_1.getAccountPath)(0);
    const indexedPath = (0, hdwallet_js_1.getIndexedAccountPath)(0);
    assertEqual(accountPath, "m/44'/65536'/0'/0'/0'", "Account path should be correct");
    assertEqual(indexedPath, "m/44'/65536'/0'/0'/0'", "Indexed path should be correct");
    console.log("✓ Passed: Use correct Armchain coin type");
}
exports.testUseCorrectArmchainCoinType = testUseCorrectArmchainCoinType;
function testDeriveHardenedChildAccounts() {
    console.log("Testing: Derive hardened child accounts");
    const mnemonic = mnemonic_js_1.Mnemonic.fromEntropy((0, index_js_1.randomBytes)(16));
    const wallet = hdwallet_js_1.HDNodeWallet.fromMnemonic(mnemonic);
    const child1 = wallet.deriveChild(0x80000000); // 0'
    const child2 = wallet.deriveChild(0x80000001); // 1'
    assertNotEqual(child1.address, child2.address, "Child addresses should be different");
    assertNotEqual(child1.address, wallet.address, "Child address should differ from parent");
    assertOk(child1.hasPath(), "Child should have a path");
    assertOk(child2.hasPath(), "Child should have a path");
    console.log("✓ Passed: Derive hardened child accounts");
}
exports.testDeriveHardenedChildAccounts = testDeriveHardenedChildAccounts;
function testRejectNonHardenedDerivation() {
    console.log("Testing: Reject non-hardened derivation");
    const mnemonic = mnemonic_js_1.Mnemonic.fromEntropy((0, index_js_1.randomBytes)(16));
    const wallet = hdwallet_js_1.HDNodeWallet.fromMnemonic(mnemonic); // This is the root node
    // First assertion: Test deriveChild with a non-hardened index
    assertThrows(() => {
        wallet.deriveChild(0); // This should correctly fail with the PQC error
    }, (error) => {
        return error.message.includes("non-hardened derivation not supported for PQC signatures");
    });
    // Second assertion: Test derivePath with a non-hardened path component
    assertThrows(() => {
        // Correctly derive a child using derivePath with a hardened index first
        const derivedWallet = wallet.derivePath("44'/65536'/0'");
        // Then, try to derive a non-hardened child from it. This should throw the correct PQC error.
        derivedWallet.deriveChild(0);
    }, (error) => {
        return error.message.includes("non-hardened derivation not supported for PQC signatures");
    });
    console.log("✓ Passed: Reject non-hardened derivation");
}
exports.testRejectNonHardenedDerivation = testRejectNonHardenedDerivation;
// ============================================================================
// Main test runner
// ============================================================================
async function runAllTests() {
    console.log("🚀 Starting PQC Debug Tests...\n");
    try {
        // SigningKey tests
        await testCreateSigningKeyWithValidMLDSAKey();
        testRejectInvalidPrivateKeySizes();
        await testGenerateValidSignatures();
        // await testRejectInvalidDigestLengths();
        testComputeCorrectAddresses();
        await testRecoverPublicKeyFromSignature();
        testGenerateRandomKeys();
        console.log("\n");
        // Signature tests
        await testCreateSignatureFromPQCSignatureBlob();
        // testRejectInvalidSignatureBlobSizes();
        await testVerifySignaturesCorrectly();
        console.log("\n");
        // Transaction tests
        testCreatePQCTransaction();
        testRejectNonPQCTransactionTypes();
        testSerializeAndDeserializePQCTransactions();
        testRejectLegacyTransactionFormats();
        await testHandlePQCAddressRecovery();
        console.log("\n");
        // HDWallet tests
        testCreateHDWalletFromMnemonic();
        testUseCorrectArmchainCoinType();
        testDeriveHardenedChildAccounts();
        testRejectNonHardenedDerivation();
        console.log("\n🎉 All tests passed!");
    }
    catch (error) {
        console.error("❌ Test failed:", error);
        throw error;
    }
}
exports.runAllTests = runAllTests;
// // Run tests if this file is executed directly
// if (import.meta.url === `file://${process.argv[1]}`) {
//     runAllTests().catch(console.error);
// }
//# sourceMappingURL=pqc-debug.js.map