"use strict";
/**
 *  Add details about MLDSA signing here.
 *
 *  @_subsection: api/crypto:Signing  [about-signing]
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.computePQCAddress = exports.computePQCPublicKey = exports.recoverPQCPublicKey = exports.recoverPQCAddress = exports.SigningKey = void 0;
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
const index_js_1 = require("../crypto/index.js");
const index_js_2 = require("../crypto/index.js");
const index_js_3 = require("../utils/index.js");
const signature_js_1 = require("./signature.js");
const const_js_1 = require("./const.js");
/**
 *  A **SigningKey** provides high-level access to MLDSA (PQC) operations and key management.
 */
class SigningKey {
    algo;
    privateKey;
    publicKey;
    address;
    _isSigningKey;
    /**
     *  Creates a new **SigningKey** for %%privateKey%%.
     */
    constructor(privateKey) {
        this.algo = "mldsa44";
        // Normalize private key
        const pkBytes = (0, index_js_3.getBytes)(privateKey);
        if (pkBytes.length !== const_js_1.MLDSA_44_PRIVATE_KEY_SIZE) {
            (0, index_js_3.assertArgument)(false, `invalid ML-DSA44 private key size: expected ${const_js_1.MLDSA_44_PRIVATE_KEY_SIZE} bytes`, "privateKey", "[REDACTED]");
        }
        this.privateKey = pkBytes;
        // Derive public key from secret
        const pubKey = ml_dsa_js_1.ml_dsa44.getPublicKey(pkBytes);
        this.publicKey = pubKey;
        this._isSigningKey = true;
        this.address = this.computeAddress();
    }
    /**
     *  The private key as hex string.
     */
    get privateKeyHex() {
        return (0, index_js_3.hexlify)(this.privateKey);
    }
    /**
     *  The public key as hex string.
     */
    get publicKeyHex() {
        return (0, index_js_3.hexlify)(this.publicKey);
    }
    /**
     *  Sign a message hash.
     *
     *  @example:
     *    key = new SigningKey(id("some-secret"))
     *    digest = id("hello world")
     *    sig = key.sign(digest)
     *
     *    // Notice the signer public key...
     *    key.publicKey
     *    //_result:
     *
     *    // ...is equal to the recovered public key
     *    SigningKey.recoverPublicKey(digest, sig)
     *    //_result:
     *
     */
    async sign(digest) {
        (0, index_js_3.assertArgument)((0, index_js_3.dataLength)(digest) === 32, "invalid digest length", "digest", digest);
        const messageBytes = (0, index_js_3.getBytes)(digest);
        // Generate signature using the new PQC format
        const signatureBlob = this.signDigest(messageBytes);
        // Parse the signature blob to create Signature object
        const { signature } = signature_js_1.Signature.fromPQCSignature(signatureBlob);
        return signature;
    }
    /**
     * Sign a digest (32 bytes). Returns a PQC signature blob (sig || pubkey).
     */
    signDigest(digest) {
        const msg = (0, index_js_3.getBytes)(digest);
        if (msg.length !== 32) {
            (0, index_js_3.assertArgument)(false, "digest must be 32 bytes", "digest", digest);
        }
        // ML‑DSA raw signature
        const rawSig = ml_dsa_js_1.ml_dsa44.sign(msg, this.privateKey);
        // Concatenate signature || public key (per pqctxv1 serialization)
        const sigBlob = new Uint8Array(rawSig.length + this.publicKey.length);
        sigBlob.set(rawSig, 0);
        sigBlob.set(this.publicKey, rawSig.length);
        return sigBlob;
    }
    /**
     * Compute Ethereum-style address from PQC public key
     * Mimics: common.BytesToAddress(Keccak256(pubkey[1:])[12:])
     */
    computeAddress() {
        const pubBytes = this.publicKey;
        const hashed = (0, index_js_2.keccak256)(pubBytes.slice(1)); // drop first byte (mimic ECDSA)
        return '0x' + hashed.slice(-40); // last 20 bytes = 40 hex chars
    }
    /**
     *  Compute the public key for %%key%%.
     *
     *  The %%key%% may be any valid form of private key for the
     *  MLDSA algorithm.
     *
     *  @example:
     *    SigningKey.computePublicKey("0x1234...")
     *    //_result:
     *
     */
    static computePublicKey(key) {
        (0, index_js_3.assertArgument)((0, index_js_3.dataLength)(key) === const_js_1.MLDSA_44_PRIVATE_KEY_SIZE, `invalid private key length: expected ${const_js_1.MLDSA_44_PRIVATE_KEY_SIZE} bytes`, "key", "[REDACTED]");
        const privateKeyBytes = (0, index_js_3.getBytes)(key);
        const publicKeyBytes = ml_dsa_js_1.ml_dsa44.getPublicKey(privateKeyBytes);
        return (0, index_js_3.hexlify)(publicKeyBytes);
    }
    /**
     *  Returns the public key for the private key which produced the
     *  %%signature%% for the given %%digest%%.
     *
     *  For MLDSA, this extracts the public key from the signature
     *  since it's embedded in the signature data.
     *
     *  @example:
     *    key = new SigningKey(id("some-secret"))
     *    digest = id("hello world")
     *    sig = key.sign(digest)
     *
     *    // Notice the signer public key...
     *    key.publicKey
     *    //_result:
     *
     *    // ...is equal to the recovered public key
     *    SigningKey.recoverPublicKey(digest, sig)
     *    //_result:
     *
     */
    static recoverPublicKey(digest, signature) {
        (0, index_js_3.assertArgument)((0, index_js_3.dataLength)(digest) === 32, "invalid digest length", "digest", digest);
        const sig = signature_js_1.Signature.from(signature);
        // For MLDSA, the public key is embedded in the signature
        // so we just return it directly
        return (0, index_js_3.hexlify)(sig.publicKey.bytes);
    }
    /**
     *  Generate a new random private key.
     *
     *  @example:
     *    key = SigningKey.generate()
     *    //_result:
     *
     */
    static generate() {
        const privateKeyBytes = ml_dsa_js_1.ml_dsa44.keygen((0, index_js_1.randomBytes)(32)).secretKey;
        return new SigningKey((0, index_js_3.hexlify)(privateKeyBytes));
    }
    /**
     * Return a SigningKey-like object
     */
    static isSigningKey(value) {
        return !!(value && value._isSigningKey);
    }
}
exports.SigningKey = SigningKey;
/**
 * Recover address from PQC signature blob
 * Our signature format = [signature || publicKey]
 */
function recoverPQCAddress(digest, sigWithPk) {
    const sigLen = const_js_1.MLDSA_44_SIGNATURE_SIZE;
    const pubLen = const_js_1.MLDSA_44_PUBLIC_KEY_SIZE;
    if (sigWithPk.length !== sigLen + pubLen) {
        (0, index_js_3.assertArgument)(false, "invalid PQC signature length", "signature", "[REDACTED]");
    }
    const signature = sigWithPk.slice(0, sigLen);
    const pubKey = sigWithPk.slice(sigLen);
    // Verify signature
    const valid = ml_dsa_js_1.ml_dsa44.verify(signature, digest, pubKey);
    if (!valid) {
        (0, index_js_3.assertArgument)(false, "invalid PQC signature", "signature", "[REDACTED]");
    }
    // Compute Ethereum-style address from pubKey
    const hashed = (0, index_js_2.keccak256)(pubKey.slice(1)); // hashed is hex string
    const addr = '0x' + hashed.slice(-40); // last 20 bytes = 40 hex chars
    return addr;
}
exports.recoverPQCAddress = recoverPQCAddress;
/**
 * Recover public key from PQC signature blob
 * Our signature format = [signature || publicKey]
 */
function recoverPQCPublicKey(digest, sigWithPk) {
    const sigLen = const_js_1.MLDSA_44_SIGNATURE_SIZE;
    const pubLen = const_js_1.MLDSA_44_PUBLIC_KEY_SIZE;
    if (sigWithPk.length !== sigLen + pubLen) {
        (0, index_js_3.assertArgument)(false, "invalid PQC signature length", "signature", "[REDACTED]");
    }
    const signature = sigWithPk.slice(0, sigLen);
    const pubKey = sigWithPk.slice(sigLen);
    // Verify signature
    const valid = ml_dsa_js_1.ml_dsa44.verify(signature, digest, pubKey);
    if (!valid) {
        (0, index_js_3.assertArgument)(false, "invalid PQC signature", "signature", "[REDACTED]");
    }
    return (0, index_js_3.hexlify)(pubKey);
}
exports.recoverPQCPublicKey = recoverPQCPublicKey;
/**
 * Compute PQC public key (wrapper for noble)
 */
function computePQCPublicKey(privateKey) {
    if (privateKey.length !== const_js_1.MLDSA_44_PRIVATE_KEY_SIZE) {
        (0, index_js_3.assertArgument)(false, "invalid private key size", "privateKey", "[REDACTED]");
    }
    return ml_dsa_js_1.ml_dsa44.getPublicKey(privateKey);
}
exports.computePQCPublicKey = computePQCPublicKey;
/**
 * Compute Ethereum-style address from ML-DSA44 public key.
 * Equivalent to Go: common.BytesToAddress(Keccak256(pubkey[1:])[12:])
 */
function computePQCAddress(pubKey) {
    if (pubKey.length !== const_js_1.MLDSA_44_PUBLIC_KEY_SIZE) {
        (0, index_js_3.assertArgument)(false, "invalid public key size", "pubKey", "[REDACTED]");
    }
    const hashed = (0, index_js_2.keccak256)(pubKey.slice(1)); // drop first byte (mimic ECDSA)
    return '0x' + hashed.slice(-40); // last 20 bytes = 40 hex chars
}
exports.computePQCAddress = computePQCAddress;
//# sourceMappingURL=signing-key.js.map