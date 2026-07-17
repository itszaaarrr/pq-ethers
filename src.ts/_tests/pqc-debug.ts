/**
 *  PQC Debug Functions - Individual test functions for debugging
 *  Each function corresponds to one unit test from test-pqc-refactor.ts
 */

import { SigningKey, computePQCAddress } from "../crypto/signing-key.js";
import { Signature } from "../crypto/signature.js";
import { Transaction } from "../transaction/transaction.js";
import { HDNodeWallet, getAccountPath, getIndexedAccountPath } from "../wallet/hdwallet.js";
import { Mnemonic } from "../wallet/mnemonic.js";
import { hashMessage } from "../ethers.js";

import { randomBytes } from "../crypto/index.js";
import { getBytes } from "../utils/index.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";

// Helper function for assertions
function assertEqual(actual: any, expected: any, message?: string): void {
    if (actual !== expected) {
        throw new Error(message || `Expected ${expected}, got ${actual}`);
    }
}

function assertNotEqual(actual: any, expected: any, message?: string): void {
    if (actual === expected) {
        throw new Error(message || `Expected not equal, but both were ${actual}`);
    }
}

function assertOk(value: any, message?: string): void {
    if (!value) {
        throw new Error(message || `Expected truthy value, got ${value}`);
    }
}

function assertThrows(fn: () => void, expectedError?: (error: Error) => boolean): void {
    try {
        fn();
        throw new Error("Expected function to throw");
    } catch (error) {
        if (expectedError && !expectedError(error as Error)) {
            throw new Error(`Expected different error: ${error}`);
        }
    }
}

// ============================================================================
// SigningKey PQC Tests
// ============================================================================

export async function testCreateSigningKeyWithValidMLDSAKey(): Promise<void> {
    console.log("Testing: Create SigningKey with valid ML-DSA private key");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    
    assertEqual(signingKey.algo, "mldsa44", "Algorithm should be mldsa44");
    assertEqual(signingKey.privateKey.length, 2560, "Private key should be 2560 bytes");
    assertEqual(signingKey.publicKey.length, 1312, "Public key should be 1312 bytes");
    assertOk(signingKey._isSigningKey, "Should be a SigningKey instance");
    
    const addressPattern = /^0x[a-fA-F0-9]{40}$/;
    assertOk(addressPattern.test(signingKey.address), "Address should match pattern");
    
    console.log("✓ Passed: Create SigningKey with valid ML-DSA private key");
}

export function testRejectInvalidPrivateKeySizes(): void {
    console.log("Testing: Reject invalid private key sizes");
    
    assertThrows(() => {
        new SigningKey(randomBytes(32)); // Too small
    }, (error) => {
        return error.message.includes("invalid ML-DSA44 private key size");
    });
    
    assertThrows(() => {
        new SigningKey(randomBytes(8000)); // Too large
    }, (error) => {
        return error.message.includes("invalid ML-DSA44 private key size");
    });
    
    console.log("✓ Passed: Reject invalid private key sizes");
}

export async function testGenerateValidSignatures(): Promise<void> {
    console.log("Testing: Generate valid signatures");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    const message = hashMessage("hello world");
    
    const signature = await signingKey.sign(message);
    
    assertOk(signature instanceof Signature, "Signature should be Signature instance");
    assertEqual(signature.algorithm, "MLDSA_44", "Algorithm should be MLDSA_44");
    assertOk(signature.serialized.length > 0, "Serialized signature should not be empty");
    
    console.log("✓ Passed: Generate valid signatures");
}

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

export function testComputeCorrectAddresses(): void {
    console.log("Testing: Compute correct addresses");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    
    const computedAddress = signingKey.computeAddress();
    const expectedAddress = computePQCAddress(signingKey.publicKey);
    
    assertEqual(computedAddress, expectedAddress, "Computed address should match expected");
    
    const addressPattern = /^0x[a-fA-F0-9]{40}$/;
    assertOk(addressPattern.test(computedAddress), "Address should match pattern");
    
    console.log("✓ Passed: Compute correct addresses");
}

export async function testRecoverPublicKeyFromSignature(): Promise<void> {
    console.log("Testing: Recover public key from signature");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    const message = hashMessage("test message");
    
    const signature = await signingKey.sign(message);
    const recoveredPublicKey = SigningKey.recoverPublicKey(message, signature);
    
    assertEqual(recoveredPublicKey, signingKey.publicKeyHex, "Recovered public key should match original");
    
    console.log("✓ Passed: Recover public key from signature");
}

export function testGenerateRandomKeys(): void {
    console.log("Testing: Generate random keys");
    
    const key1 = SigningKey.generate();
    const key2 = SigningKey.generate();
    
    assertNotEqual(key1.privateKeyHex, key2.privateKeyHex, "Private keys should be different");
    assertNotEqual(key1.publicKeyHex, key2.publicKeyHex, "Public keys should be different");
    assertNotEqual(key1.address, key2.address, "Addresses should be different");
    
    console.log("✓ Passed: Generate random keys");
}

// ============================================================================
// Signature PQC Tests
// ============================================================================

export async function testCreateSignatureFromPQCSignatureBlob(): Promise<void> {
    console.log("Testing: Create signature from PQC signature blob");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    const message = hashMessage("test message");
    
    const signatureBlob = signingKey.signDigest(getBytes(message));
    const { signature } = Signature.fromPQCSignature(signatureBlob);
    
    assertEqual(signature.algorithm, "MLDSA_44", "Algorithm should be MLDSA_44");
    assertOk(signature.serialized.length > 0, "Serialized signature should not be empty");
    
    console.log("✓ Passed: Create signature from PQC signature blob");
}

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

export async function testVerifySignaturesCorrectly(): Promise<void> {
    console.log("Testing: Verify signatures correctly");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    const message = hashMessage("verification test");
    
    const signature = await signingKey.sign(message);
    const isValid = signature.verify(message);
    
    assertOk(isValid, "Signature should be valid");
    
    console.log("✓ Passed: Verify signatures correctly");
}

// ============================================================================
// Transaction PQC Tests
// ============================================================================

export function testCreatePQCTransaction(): void {
    console.log("Testing: Create PQC transaction (type 3)");
    
    const tx = new Transaction();
    
    assertEqual(tx.type, 3, "Transaction type should be 3");
    assertEqual(tx.typeName, "pqctxv1", "Type name should be pqctxv1");
    
    console.log("✓ Passed: Create PQC transaction");
}

export function testRejectNonPQCTransactionTypes(): void {
    console.log("Testing: Reject non-PQC transaction types");
    
    const tx = new Transaction();
    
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

export function testSerializeAndDeserializePQCTransactions(): void {
    console.log("Testing: Serialize and deserialize PQC transactions");
    
    const tx = new Transaction();
    tx.to = "0x8a8C150a834457AeEc8Ad8A6cE7F0879E5671089";
    tx.value = 1000000000000000000n;
    tx.nonce = 42;
    tx.gasLimit = 21000n;
    tx.maxFeePerGas = 20000000000n;
    tx.maxPriorityFeePerGas = 1000000000n;
    tx.chainId = 1;
    tx.data = "0x";
    
    const serialized = tx.unsignedSerialized;
    const deserialized = Transaction.from(serialized);
    
    assertEqual(deserialized.type, 3, "Deserialized type should be 3");
    assertEqual(deserialized.to, tx.to, "To address should match");
    assertEqual(deserialized.value, tx.value, "Value should match");
    
    console.log("✓ Passed: Serialize and deserialize PQC transactions");
}

export function testRejectLegacyTransactionFormats(): void {
    console.log("Testing: Reject legacy transaction formats");
    
    const legacyTx = "0xf86c0a8509184e72a00082271094000000000000000000000000000000000000000080a47f7465737432000000000000000000000000000000000000000000000000000000006000571ca08a8bbf888cfa37bbf0bb965423625641fc956967b81d12e23709cead01446075a01ce999b56a8a88504be365442ea61239198e23d1fce7d00fcfc5cd3b44b7215f";
    
    assertThrows(() => {
        Transaction.from(legacyTx);
    }, (error) => {
        return error.message.includes("legacy transactions are not supported");
    });
    
    console.log("✓ Passed: Reject legacy transaction formats");
}

export async function testHandlePQCAddressRecovery(): Promise<void> {
    console.log("Testing: Handle PQC address recovery");
    
    const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
    const signingKey = new SigningKey(privateKey);
    const tx = new Transaction();
    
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

// ============================================================================
// HDWallet PQC Tests
// ============================================================================

export function testCreateHDWalletFromMnemonic(): void {
    console.log("Testing: Create HD wallet from mnemonic");
    
    const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
    const wallet = HDNodeWallet.fromMnemonic(mnemonic);
    
    assertOk(wallet.hasPath(), "Wallet should have a path");
    assertEqual(wallet.path, "m/44'/65536'/0'/0'/0'", "Path should be correct");
    
    const addressPattern = /^0x[a-fA-F0-9]{40}$/;
    assertOk(addressPattern.test(wallet.address), "Address should match pattern");
    
    console.log("✓ Passed: Create HD wallet from mnemonic");
}

export function testUseCorrectArmchainCoinType(): void {
    console.log("Testing: Use correct Armchain coin type (65536)");
    
    const accountPath = getAccountPath(0);
    const indexedPath = getIndexedAccountPath(0);
    
    assertEqual(accountPath, "m/44'/65536'/0'/0'/0'", "Account path should be correct");
    assertEqual(indexedPath, "m/44'/65536'/0'/0'/0'", "Indexed path should be correct");
    
    console.log("✓ Passed: Use correct Armchain coin type");
}

export function testDeriveHardenedChildAccounts(): void {
    console.log("Testing: Derive hardened child accounts");
    
    const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
    const wallet = HDNodeWallet.fromMnemonic(mnemonic);
    
    const child1 = wallet.deriveChild(0x80000000); // 0'
    const child2 = wallet.deriveChild(0x80000001); // 1'
    
    assertNotEqual(child1.address, child2.address, "Child addresses should be different");
    assertNotEqual(child1.address, wallet.address, "Child address should differ from parent");
    assertOk(child1.hasPath(), "Child should have a path");
    assertOk(child2.hasPath(), "Child should have a path");
    
    console.log("✓ Passed: Derive hardened child accounts");
}

export function testRejectNonHardenedDerivation(): void {
    console.log("Testing: Reject non-hardened derivation");
    
    const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
    const wallet = HDNodeWallet.fromMnemonic(mnemonic); // This is the root node
    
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

// ============================================================================
// Main test runner
// ============================================================================

export async function runAllTests(): Promise<void> {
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
        
    } catch (error) {
        console.error("❌ Test failed:", error);
        throw error;
    }
}

// // Run tests if this file is executed directly
// if (import.meta.url === `file://${process.argv[1]}`) {
//     runAllTests().catch(console.error);
// }
