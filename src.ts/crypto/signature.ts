import {
    concat,  getBytes, hexlify,
    assertArgument, assertPrivate, 
} from "../utils/index.js";

import type {
    BigNumberish, BytesLike 
} from "../utils/index.js";

import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";


// PQC Constants for ML-DSA 44
const MLDSA_44_SIGNATURE_SIZE = 2420;  // ML-DSA 44 signature size in bytes
const MLDSA_44_PUBLIC_KEY_SIZE = 1312; // ML-DSA 44 public key size in bytes
const PQC_SIGNATURE_TYPE = "MLDSA_44";

const _guard = { };

/**
 *  A PQC PublicKey interface for ML-DSA
 *
 *  @_docloc: api/crypto:Signing
 */
export interface PQCPublicKey {
    readonly algorithm: string;
    readonly bytes: Uint8Array;
    verify(message: Uint8Array, signature: Uint8Array): boolean;
}

/**
 *  ML-DSA Public Key implementation
 *
 *  @_docloc: api/crypto:Signing
 */
export class MLDSAPublicKey implements PQCPublicKey {
    readonly algorithm = "ML-DSA-44";
    readonly bytes: Uint8Array;

    constructor(publicKeyBytes: Uint8Array) {
        assertArgument(publicKeyBytes.length === MLDSA_44_PUBLIC_KEY_SIZE, 
                      "invalid ML-DSA public key size", "publicKeyBytes", publicKeyBytes);
        this.bytes = publicKeyBytes.slice();
    }

    verify(message: Uint8Array, signature: Uint8Array): boolean {
        try {
            return ml_dsa44.verify(this.bytes, message, signature);
        } catch (error) {
            return false;
        }
    }

    static fromBytes(bytes: Uint8Array): MLDSAPublicKey {
        return new MLDSAPublicKey(bytes);
    }
}

/**
 *  A SignatureLike for PQC signatures
 *
 *  @_docloc: api/crypto:Signing
 */
export type SignatureLike = Signature | string | Uint8Array | {
    signatureBytes: BytesLike;
    publicKey: BytesLike;
    algorithm?: string;
} | {
    // Legacy compatibility properties (will be ignored for PQC)
    r?: string;
    s?: string;
    v?: BigNumberish;
    yParity?: 0 | 1;
    yParityAndS?: string;
    // PQC properties
    signatureBytes?: BytesLike;
    publicKey?: BytesLike;
    algorithm?: string;
};

/**
 *  A PQC Signature using ML-DSA
 *
 *  This class maintains API compatibility with the original ECDSA Signature class
 *  while internally using Post-Quantum Cryptography (ML-DSA) for signature operations.
 *
 *  @_docloc: api/crypto:Signing
 */
export class Signature {
    private _signatureBytes: Uint8Array;
    private _publicKey: MLDSAPublicKey;
    private _algorithm: string;

    /**
     *  The signature bytes for ML-DSA signature.
     */
    get signatureBytes(): string { 
        return hexlify(this._signatureBytes); 
    }

    /**
     *  The public key used for signature verification.
     */
    get publicKey(): MLDSAPublicKey { 
        return this._publicKey; 
    }

    /**
     *  The algorithm used for this signature.
     */
    get algorithm(): string { 
        return this._algorithm; 
    }

    /**
     *  Legacy compatibility: r value (derived from signature bytes)
     *  @deprecated Use signatureBytes instead
     */
    get r(): string { 
        // For compatibility, return first 32 bytes of signature as hex
        return hexlify(this._signatureBytes.slice(0, 32));
    }

    /**
     *  Legacy compatibility: s value (derived from signature bytes)
     *  @deprecated Use signatureBytes instead
     */
    get s(): string { 
        // For compatibility, return next 32 bytes of signature as hex
        return hexlify(this._signatureBytes.slice(32, 64));
    }

    /**
     *  Legacy compatibility: v value (always 27 for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get v(): 27 { 
        return 27; 
    }

    /**
     *  Legacy compatibility: networkV (always null for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get networkV(): null { 
        return null; 
    }

    /**
     *  Legacy compatibility: legacyChainId (always null for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get legacyChainId(): null { 
        return null; 
    }

    /**
     *  Legacy compatibility: yParity (always 0 for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get yParity(): 0 { 
        return 0; 
    }

    /**
     *  Legacy compatibility: yParityAndS
     *  @deprecated Use signatureBytes instead
     */
    get yParityAndS(): string {
        return this.s;
    }

    /**
     *  Legacy compatibility: compactSerialized
     *  @deprecated Use serialized instead
     */
    get compactSerialized(): string {
        return this.serialized;
    }

    /**
     *  The complete serialized signature (signature + public key concatenated).
     */
    get serialized(): string {
        return concat([this._signatureBytes, this._publicKey.bytes]);
    }

    /**
     *  @private
     */
    constructor(guard: any, signatureBytes: Uint8Array, publicKey: MLDSAPublicKey, algorithm: string = PQC_SIGNATURE_TYPE) {
        assertPrivate(guard, _guard, "Signature");
        this._signatureBytes = signatureBytes.slice();
        this._publicKey = publicKey;
        this._algorithm = algorithm;
    }

    [Symbol.for('nodejs.util.inspect.custom')](): string {
        return `Signature { algorithm: "${ this._algorithm }", signatureSize: ${ this._signatureBytes.length }, publicKey: "${ this._publicKey.algorithm }" }`;
    }

    /**
     *  Returns a new identical [[Signature]].
     */
    clone(): Signature {
        return new Signature(_guard, this._signatureBytes, this._publicKey, this._algorithm);
    }

    /**
     *  Returns a representation that is compatible with ``JSON.stringify``.
     */
    toJSON(): any {
        return {
            _type: "pqc-signature",
            algorithm: this._algorithm,
            signatureBytes: this._signatureBytes,
            publicKey: hexlify(this._publicKey.bytes),
        };
    }

    /**
     *  Verify the signature against a message.
     */
    verify(message: BytesLike): boolean {
        const messageBytes = getBytes(message);
        return ml_dsa44.verify(this._signatureBytes, messageBytes, this._publicKey.bytes);
    }

    /**
     *  Legacy compatibility methods (not applicable for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    static getChainId(v: BigNumberish): bigint {
        return BigInt(0);
    }

    static getChainIdV(chainId: BigNumberish, v: 27 | 28): bigint {
        return BigInt(0);
    }

    static getNormalizedV(v: BigNumberish): 27 {
        return 27;
    }

    /**
     *  Parse a PQC signature from concatenated signature + public key bytes.
     *  
     *  Based on the Go implementation:
     *  - Last MLDSA_44_PUBLIC_KEY_SIZE bytes are the public key
     *  - Remaining bytes are the signature
     */
    static fromPQCSignature(sig: Uint8Array): { publicKey: PQCPublicKey, signature: Signature } {
        assertArgument(sig.length >= MLDSA_44_SIGNATURE_SIZE + MLDSA_44_PUBLIC_KEY_SIZE, 
                      `signature too short for ML-DSA: got ${sig.length} bytes`, "sig", sig);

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
    static from(sig?: SignatureLike): Signature {
        function assertError(check: unknown, message: string): asserts check {
            assertArgument(check, message, "signature", sig);
        }

        if (sig == null) {
            // Create empty signature for compatibility
            const emptySignature = new Uint8Array(MLDSA_44_SIGNATURE_SIZE);
            const emptyPubKey = new MLDSAPublicKey(new Uint8Array(MLDSA_44_PUBLIC_KEY_SIZE));
            return new Signature(_guard, emptySignature, emptyPubKey);
        }

        if (typeof sig === "string") {
            return Signature.from(getBytes(sig));
        }

        if (sig instanceof Uint8Array) {
            // Try to parse as PQC signature (signature + public key concatenated)
            try {
                const { signature } = Signature.fromPQCSignature(sig);
                return signature;
            } catch (error) {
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
                const sigBytes = getBytes(sig.signatureBytes);
                const pubKeyBytes = getBytes(sig.publicKey);
                const publicKey = MLDSAPublicKey.fromBytes(pubKeyBytes);
                const algorithm = sig.algorithm || PQC_SIGNATURE_TYPE;
                return new Signature(_guard, sigBytes, publicKey, algorithm);
            }
        }

        assertError(false, "invalid signature format");
    }

    static recover(message: BytesLike, signature: SignatureLike): MLDSAPublicKey {
        const sig = this.from(signature);
        const { publicKey, signature: sig2 } = this.fromPQCSignature(getBytes(sig.signatureBytes));
        const ok = ml_dsa44.verify(getBytes(sig2.signatureBytes), publicKey.bytes, getBytes(message));
        if (!ok) {
            throw new Error("Invalid signature");
        }
        return new MLDSAPublicKey(publicKey.bytes);
    }
}

