"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Signature = exports.MLDSAPublicKey = void 0;
const index_js_1 = require("../utils/index.js");
const ml_dsa_js_1 = require("@noble/post-quantum/ml-dsa.js");
// PQC Constants for ML-DSA 44
const MLDSA_44_SIGNATURE_SIZE = 2420; // ML-DSA 44 signature size in bytes
const MLDSA_44_PUBLIC_KEY_SIZE = 1312; // ML-DSA 44 public key size in bytes
const PQC_SIGNATURE_TYPE = "MLDSA_44";
const _guard = {};
/**
 *  ML-DSA Public Key implementation
 *
 *  @_docloc: api/crypto:Signing
 */
class MLDSAPublicKey {
    algorithm = "ML-DSA-44";
    bytes;
    constructor(publicKeyBytes) {
        (0, index_js_1.assertArgument)(publicKeyBytes.length === MLDSA_44_PUBLIC_KEY_SIZE, "invalid ML-DSA public key size", "publicKeyBytes", publicKeyBytes);
        this.bytes = publicKeyBytes.slice();
    }
    verify(message, signature) {
        try {
            return ml_dsa_js_1.ml_dsa44.verify(this.bytes, message, signature);
        }
        catch (error) {
            return false;
        }
    }
    static fromBytes(bytes) {
        return new MLDSAPublicKey(bytes);
    }
}
exports.MLDSAPublicKey = MLDSAPublicKey;
/**
 *  A PQC Signature using ML-DSA
 *
 *  This class maintains API compatibility with the original ECDSA Signature class
 *  while internally using Post-Quantum Cryptography (ML-DSA) for signature operations.
 *
 *  @_docloc: api/crypto:Signing
 */
class Signature {
    _signatureBytes;
    _publicKey;
    _algorithm;
    /**
     *  The signature bytes for ML-DSA signature.
     */
    get signatureBytes() {
        return (0, index_js_1.hexlify)(this._signatureBytes);
    }
    /**
     *  The public key used for signature verification.
     */
    get publicKey() {
        return this._publicKey;
    }
    /**
     *  The algorithm used for this signature.
     */
    get algorithm() {
        return this._algorithm;
    }
    /**
     *  Legacy compatibility: r value (derived from signature bytes)
     *  @deprecated Use signatureBytes instead
     */
    get r() {
        // For compatibility, return first 32 bytes of signature as hex
        return (0, index_js_1.hexlify)(this._signatureBytes.slice(0, 32));
    }
    /**
     *  Legacy compatibility: s value (derived from signature bytes)
     *  @deprecated Use signatureBytes instead
     */
    get s() {
        // For compatibility, return next 32 bytes of signature as hex
        return (0, index_js_1.hexlify)(this._signatureBytes.slice(32, 64));
    }
    /**
     *  Legacy compatibility: v value (always 27 for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get v() {
        return 27;
    }
    /**
     *  Legacy compatibility: networkV (always null for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get networkV() {
        return null;
    }
    /**
     *  Legacy compatibility: legacyChainId (always null for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get legacyChainId() {
        return null;
    }
    /**
     *  Legacy compatibility: yParity (always 0 for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get yParity() {
        return 0;
    }
    /**
     *  Legacy compatibility: yParityAndS
     *  @deprecated Use signatureBytes instead
     */
    get yParityAndS() {
        return this.s;
    }
    /**
     *  Legacy compatibility: compactSerialized
     *  @deprecated Use serialized instead
     */
    get compactSerialized() {
        return this.serialized;
    }
    /**
     *  The complete serialized signature (signature + public key concatenated).
     */
    get serialized() {
        return (0, index_js_1.concat)([this._signatureBytes, this._publicKey.bytes]);
    }
    /**
     *  @private
     */
    constructor(guard, signatureBytes, publicKey, algorithm = PQC_SIGNATURE_TYPE) {
        (0, index_js_1.assertPrivate)(guard, _guard, "Signature");
        this._signatureBytes = signatureBytes.slice();
        this._publicKey = publicKey;
        this._algorithm = algorithm;
    }
    [Symbol.for('nodejs.util.inspect.custom')]() {
        return `Signature { algorithm: "${this._algorithm}", signatureSize: ${this._signatureBytes.length}, publicKey: "${this._publicKey.algorithm}" }`;
    }
    /**
     *  Returns a new identical [[Signature]].
     */
    clone() {
        return new Signature(_guard, this._signatureBytes, this._publicKey, this._algorithm);
    }
    /**
     *  Returns a representation that is compatible with ``JSON.stringify``.
     */
    toJSON() {
        return {
            _type: "pqc-signature",
            algorithm: this._algorithm,
            signatureBytes: this._signatureBytes,
            publicKey: (0, index_js_1.hexlify)(this._publicKey.bytes),
        };
    }
    /**
     *  Verify the signature against a message.
     */
    verify(message) {
        const messageBytes = (0, index_js_1.getBytes)(message);
        return ml_dsa_js_1.ml_dsa44.verify(this._signatureBytes, messageBytes, this._publicKey.bytes);
    }
    /**
     *  Legacy compatibility methods (not applicable for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    static getChainId(v) {
        return BigInt(0);
    }
    static getChainIdV(chainId, v) {
        return BigInt(0);
    }
    static getNormalizedV(v) {
        return 27;
    }
    /**
     *  Parse a PQC signature from concatenated signature + public key bytes.
     *
     *  Based on the Go implementation:
     *  - Last MLDSA_44_PUBLIC_KEY_SIZE bytes are the public key
     *  - Remaining bytes are the signature
     */
    static fromPQCSignature(sig) {
        (0, index_js_1.assertArgument)(sig.length >= MLDSA_44_SIGNATURE_SIZE + MLDSA_44_PUBLIC_KEY_SIZE, `signature too short for ML-DSA: got ${sig.length} bytes`, "sig", sig);
        // Extract signature and public key parts
        const sigPart = sig.slice(0, sig.length - MLDSA_44_PUBLIC_KEY_SIZE);
        const pkPart = sig.slice(sig.length - MLDSA_44_PUBLIC_KEY_SIZE);
        // Create public key
        const publicKey = MLDSAPublicKey.fromBytes(pkPart);
        // Create signature
        const signature = new Signature(_guard, sigPart, publicKey, PQC_SIGNATURE_TYPE);
        return { publicKey, signature };
    }
    /**
     *  Creates a new [[Signature]] from various input formats.
     *
     *  Supports both legacy ECDSA formats (for compatibility) and new PQC formats.
     */
    static from(sig) {
        function assertError(check, message) {
            (0, index_js_1.assertArgument)(check, message, "signature", sig);
        }
        if (sig == null) {
            // Create empty signature for compatibility
            const emptySignature = new Uint8Array(MLDSA_44_SIGNATURE_SIZE);
            const emptyPubKey = new MLDSAPublicKey(new Uint8Array(MLDSA_44_PUBLIC_KEY_SIZE));
            return new Signature(_guard, emptySignature, emptyPubKey);
        }
        if (typeof sig === "string") {
            return Signature.from((0, index_js_1.getBytes)(sig));
        }
        if (sig instanceof Uint8Array) {
            // Try to parse as PQC signature (signature + public key concatenated)
            try {
                const { signature } = Signature.fromPQCSignature(sig);
                return signature;
            }
            catch (error) {
                assertError(false, "invalid PQC signature format");
            }
        }
        if (sig instanceof Signature) {
            return sig.clone();
        }
        // Handle object format
        if (typeof sig === "object") {
            // PQC format
            if (sig.signatureBytes && sig.publicKey) {
                const sigBytes = (0, index_js_1.getBytes)(sig.signatureBytes);
                const pubKeyBytes = (0, index_js_1.getBytes)(sig.publicKey);
                const publicKey = MLDSAPublicKey.fromBytes(pubKeyBytes);
                const algorithm = sig.algorithm || PQC_SIGNATURE_TYPE;
                return new Signature(_guard, sigBytes, publicKey, algorithm);
            }
        }
        assertError(false, "invalid signature format");
    }
    static recover(message, signature) {
        const sig = this.from(signature);
        const { publicKey, signature: sig2 } = this.fromPQCSignature((0, index_js_1.getBytes)(sig.signatureBytes));
        const ok = ml_dsa_js_1.ml_dsa44.verify((0, index_js_1.getBytes)(sig2.signatureBytes), publicKey.bytes, (0, index_js_1.getBytes)(message));
        if (!ok) {
            throw new Error("Invalid signature");
        }
        return new MLDSAPublicKey(publicKey.bytes);
    }
}
exports.Signature = Signature;
//# sourceMappingURL=signature.js.map