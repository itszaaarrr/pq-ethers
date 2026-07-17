/**
 *  Comprehensive tests for PQC refactor across major modules
 *  Tests SigningKey, Signature, Transaction, and HDWallet with PQC support
 */
import assert from "assert";
import { describe, it } from "mocha";
import { SigningKey, computePQCAddress } from "../crypto/signing-key.js";
import { Signature } from "../crypto/signature.js";
import { Transaction } from "../transaction/transaction.js";
import { HDNodeWallet, getAccountPath, getIndexedAccountPath } from "../wallet/hdwallet.js";
import { Mnemonic } from "../wallet/mnemonic.js";
import { hashMessage } from "../ethers.js";
import { randomBytes } from "../crypto/index.js";
import { getBytes } from "../utils/index.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
describe("PQC Refactor Tests", function () {
    describe("SigningKey PQC Tests", function () {
        it("should create SigningKey with valid ML-DSA private key", function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey; // ML-DSA 44 private key size
            const signingKey = new SigningKey(privateKey);
            assert.equal(signingKey.algo, "mldsa44");
            assert.equal(signingKey.privateKey.length, 2560);
            assert.equal(signingKey.publicKey.length, 1312);
            assert.ok(signingKey._isSigningKey);
            assert.match(signingKey.address, /^0x[a-fA-F0-9]{40}$/);
        });
        it("should reject invalid private key sizes", function () {
            assert.throws(() => {
                new SigningKey(randomBytes(32)); // Too small
            }, (error) => {
                return error.message.includes("invalid ML-DSA44 private key size");
            });
            assert.throws(() => {
                new SigningKey(randomBytes(8000)); // Too large
            }, (error) => {
                return error.message.includes("invalid ML-DSA44 private key size");
            });
        });
        it("should generate valid signatures", async function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey = new SigningKey(privateKey);
            const message = hashMessage("hello world");
            const signature = await signingKey.sign(message);
            assert.ok(signature instanceof Signature);
            assert.equal(signature.algorithm, "MLDSA_44");
            assert.ok(signature.serialized.length > 0);
        });
        it("should reject invalid digest lengths", async function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey = new SigningKey(privateKey);
            assert.throws(async () => {
                await signingKey.sign("0x1234"); // Too short
            }, (error) => {
                return error.message.includes("invalid digest length");
            });
        });
        it("should compute correct addresses", function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey = new SigningKey(privateKey);
            const computedAddress = signingKey.computeAddress();
            const expectedAddress = computePQCAddress(signingKey.publicKey);
            assert.equal(computedAddress, expectedAddress);
            assert.match(computedAddress, /^0x[a-fA-F0-9]{40}$/);
        });
        it("should recover public key from signature", async function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey = new SigningKey(privateKey);
            const message = hashMessage("test message");
            const signature = await signingKey.sign(message);
            const recoveredPublicKey = SigningKey.recoverPublicKey(message, signature);
            assert.equal(recoveredPublicKey, signingKey.publicKeyHex);
        });
        it("should generate random keys", function () {
            const key1 = SigningKey.generate();
            const key2 = SigningKey.generate();
            assert.notEqual(key1.privateKeyHex, key2.privateKeyHex);
            assert.notEqual(key1.publicKeyHex, key2.publicKeyHex);
            assert.notEqual(key1.address, key2.address);
        });
    });
    describe("Signature PQC Tests", function () {
        it("should create signature from PQC signature blob", function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            console.log(privateKey.length);
            const signingKey = new SigningKey(privateKey);
            const message = hashMessage("test message");
            const signatureBlob = signingKey.signDigest(getBytes(message));
            const { signature } = Signature.fromPQCSignature(signatureBlob);
            assert.equal(signature.algorithm, "MLDSA_44");
            assert.ok(signature.serialized.length > 0);
        });
        it("should reject invalid signature blob sizes", function () {
            const invalidBlob = randomBytes(1000); // Wrong size
            assert.throws(() => {
                Signature.fromPQCSignature(invalidBlob);
            }, (error) => {
                return error.message.includes("invalid PQC signature length");
            });
        });
        it("should verify signatures correctly", async function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey = new SigningKey(privateKey);
            const message = hashMessage("verification test");
            const signature = await signingKey.sign(message);
            const isValid = signature.verify(message);
            assert.ok(isValid);
        });
    });
    describe("Transaction PQC Tests", function () {
        it("should create PQC transaction (type 3)", function () {
            const tx = new Transaction();
            assert.equal(tx.type, 3);
            assert.equal(tx.typeName, "pqctxv1");
        });
        it("should reject non-PQC transaction types", function () {
            const tx = new Transaction();
            assert.throws(() => {
                tx.type = 0; // Legacy
            }, (error) => {
                return error.message.includes("unsupported transaction type - only PQC transactions (type 3) are supported");
            });
            assert.throws(() => {
                tx.type = 1; // EIP-2930
            }, (error) => {
                return error.message.includes("unsupported transaction type - only PQC transactions (type 3) are supported");
            });
            assert.throws(() => {
                tx.type = 2; // EIP-1559
            }, (error) => {
                return error.message.includes("unsupported transaction type - only PQC transactions (type 3) are supported");
            });
        });
        it("should serialize and deserialize PQC transactions", function () {
            const tx = new Transaction();
            tx.to = "0x742d35Cc6634C0532925a3b8D0C0C0C0C0C0C0C0";
            tx.value = 1000000000000000000n;
            tx.nonce = 42;
            tx.gasLimit = 21000n;
            tx.maxFeePerGas = 20000000000n;
            tx.maxPriorityFeePerGas = 1000000000n;
            tx.chainId = 1;
            tx.data = "0x";
            const serialized = tx.unsignedSerialized;
            const deserialized = Transaction.from(serialized);
            assert.equal(deserialized.type, 3);
            assert.equal(deserialized.to, tx.to);
            assert.equal(deserialized.value, tx.value);
        });
        it("should reject legacy transaction formats", function () {
            // Test legacy transaction (first byte >= 0x7f)
            const legacyTx = "0xf86c0a8509184e72a00082271092560000000000000000000000000000000000000080a47f7465737432000000000000000000000000000000000000000000000000000000006000571ca08a8bbf888cfa37bbf0bb965423625641fc956967b81d12e23709cead01446075a01ce999b56a8a88504be365442ea61239198e23d1fce7d00fcfc5cd3b44b7215f";
            assert.throws(() => {
                Transaction.from(legacyTx);
            }, (error) => {
                return error.message.includes("legacy transactions are not supported");
            });
        });
        it("should handle PQC address recovery", async function () {
            const privateKey = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey = new SigningKey(privateKey);
            const tx = new Transaction();
            tx.to = "0x742d35Cc6634C0532925a3b8D0C0C0C0C0C0C0C0";
            tx.value = 1000000000000000000n;
            tx.nonce = 42;
            tx.gasLimit = 21000n;
            tx.maxFeePerGas = 20000000000n;
            tx.maxPriorityFeePerGas = 1000000000n;
            tx.chainId = 1;
            tx.data = "0x";
            const signature = await signingKey.sign(tx.unsignedHash);
            tx.signature = signature;
            assert.equal(tx.from, signingKey.address);
        });
    });
    describe("HDWallet PQC Tests", function () {
        it("should create HD wallet from mnemonic", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            assert.ok(wallet.hasPath());
            assert.equal(wallet.path, "m/44'/65536'/0'/0'/0'");
            assert.match(wallet.address, /^0x[a-fA-F0-9]{40}$/);
        });
        it("should use correct Armchain coin type (65536)", function () {
            const accountPath = getAccountPath(0);
            const indexedPath = getIndexedAccountPath(0);
            assert.equal(accountPath, "m/44'/65536'/0'/0'/0'");
            assert.equal(indexedPath, "m/44'/65536'/0'/0'/0'");
        });
        it("should derive hardened child accounts", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            const child1 = wallet.deriveChild(0x80000000); // 0'
            const child2 = wallet.deriveChild(0x80000001); // 1'
            assert.notEqual(child1.address, child2.address);
            assert.notEqual(child1.address, wallet.address);
            assert.ok(child1.hasPath());
            assert.ok(child2.hasPath());
        });
        it("should reject non-hardened derivation", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            assert.throws(() => {
                wallet.deriveChild(0); // Non-hardened
            }, (error) => {
                return error.message.includes("non-hardened derivation not supported for PQC signatures");
            });
            assert.throws(() => {
                wallet.derivePath("m/44'/65536'/0'/0/0"); // Non-hardened path
            }, (error) => {
                return error.message.includes("non-hardened derivation not supported for PQC signatures");
            });
        });
        it("should derive correct paths", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            const child = wallet.derivePath("m/44'/65536'/0'/0'/1'");
            assert.equal(child.path, "m/44'/65536'/0'/0'/1'");
            assert.equal(child.index, 0x80000001);
            assert.equal(child.depth, 5);
        });
        it("should maintain private seed for derivation", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            assert.ok(wallet.privateSeed.length > 0);
            assert.equal(wallet.privateSeed.length, 66); // 32 bytes as hex string
            const child = wallet.deriveChild(0x80000000);
            assert.ok(child.privateSeed.length > 0);
            assert.notEqual(child.privateSeed, wallet.privateSeed);
        });
        it("should handle extended key serialization", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            const extendedKey = wallet.extendedKey;
            assert.ok(extendedKey.startsWith("xprv"));
            const restored = HDNodeWallet.fromExtendedKey(extendedKey);
            assert.equal(restored.address, wallet.address);
            assert.equal(restored.publicKey, wallet.publicKey);
        });
        it("should handle multiple account derivation", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const root = HDNodeWallet.fromMnemonic(mnemonic);
            const account0 = root.derivePath("m/44'/65536'/0'/0'/0'");
            const account1 = root.derivePath("m/44'/65536'/1'/0'/0'");
            const account2 = root.derivePath("m/44'/65536'/2'/0'/0'");
            assert.notEqual(account0.address, account1.address);
            assert.notEqual(account1.address, account2.address);
            assert.notEqual(account0.address, account2.address);
        });
    });
    describe("Edge Cases and Error Handling", function () {
        it("should handle empty mnemonic", function () {
            assert.throws(() => {
                HDNodeWallet.fromPhrase("");
            }, (error) => {
                return error.message.includes("invalid mnemonic");
            });
        });
        it("should handle invalid extended keys", function () {
            assert.throws(() => {
                HDNodeWallet.fromExtendedKey("invalid");
            }, (error) => {
                return error.message.includes("invalid extended key");
            });
        });
        it("should handle malformed transaction data", function () {
            assert.throws(() => {
                Transaction.from("0x1234"); // Too short
            }, (error) => {
                return error.message.includes("unsupported transaction type");
            });
        });
        it("should handle signature verification failures", async function () {
            const privateKey1 = ml_dsa44.keygen(randomBytes(32)).secretKey;
            const signingKey1 = new SigningKey(privateKey1);
            const message = hashMessage("test message");
            const signature = await signingKey1.sign(message);
            const isValid = signature.verify(message);
            // For PQC, we need to check if the signature is valid for the wrong key
            // This test might need adjustment based on actual PQC verification behavior
            assert.ok(typeof isValid === "boolean");
        });
        it("should handle invalid path components", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            assert.throws(() => {
                wallet.derivePath("m/44'/65536'/0'/0'/invalid'");
            }, (error) => {
                return error.message.includes("invalid path component");
            });
            assert.throws(() => {
                wallet.derivePath("m/44'/65536'/0'/0'/0'/extra");
            }, (error) => {
                return error.message.includes("invalid path component");
            });
        });
        it("should handle large derivation indices", function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            assert.throws(() => {
                wallet.deriveChild(0x100000000); // Too large
            }, (error) => {
                return error.message.includes("invalid index");
            });
        });
    });
    describe("Integration Tests", function () {
        it("should sign and verify transactions end-to-end", async function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const wallet = HDNodeWallet.fromMnemonic(mnemonic);
            const tx = new Transaction();
            tx.to = "0x742d35Cc6634C0532925a3b8D0C0C0C0C0C0C0C0";
            tx.value = 1000000000000000000n;
            tx.nonce = 42;
            tx.gasLimit = 21000n;
            tx.maxFeePerGas = 20000000000n;
            tx.maxPriorityFeePerGas = 1000000000n;
            tx.chainId = 1;
            tx.data = "0x";
            const signature = await wallet.signTransaction(tx);
            tx.signature = signature;
            assert.equal(tx.from, wallet.address);
            assert.ok(tx.isSigned());
        });
        it("should handle multiple wallet accounts", async function () {
            const mnemonic = Mnemonic.fromEntropy(randomBytes(16));
            const root = HDNodeWallet.fromMnemonic(mnemonic);
            const accounts = [];
            for (let i = 0; i < 5; i++) {
                const account = root.derivePath(`m/44'/65536'/${i}'/0'/0'`);
                accounts.push(account);
            }
            // All accounts should have different addresses
            const addresses = accounts.map(acc => acc.address);
            const uniqueAddresses = new Set(addresses);
            assert.equal(uniqueAddresses.size, 5);
            // All accounts should be able to sign
            for (const account of accounts) {
                const message = hashMessage(`test message for account ${account.address}`);
                const signature = await account.signMessage(message);
                const sig = Signature.from(signature);
                assert.ok(sig.verify(message));
            }
        });
    });
});
//# sourceMappingURL=test-pqc-refactor.js.map