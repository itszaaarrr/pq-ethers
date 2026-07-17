import type { BigNumberish, BytesLike } from "../utils/index.js";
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
export declare class MLDSAPublicKey implements PQCPublicKey {
    readonly algorithm = "ML-DSA-44";
    readonly bytes: Uint8Array;
    constructor(publicKeyBytes: Uint8Array);
    verify(message: Uint8Array, signature: Uint8Array): boolean;
    static fromBytes(bytes: Uint8Array): MLDSAPublicKey;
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
    r?: string;
    s?: string;
    v?: BigNumberish;
    yParity?: 0 | 1;
    yParityAndS?: string;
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
export declare class Signature {
    private _signatureBytes;
    private _publicKey;
    private _algorithm;
    /**
     *  The signature bytes for ML-DSA signature.
     */
    get signatureBytes(): string;
    /**
     *  The public key used for signature verification.
     */
    get publicKey(): MLDSAPublicKey;
    /**
     *  The algorithm used for this signature.
     */
    get algorithm(): string;
    /**
     *  Legacy compatibility: r value (derived from signature bytes)
     *  @deprecated Use signatureBytes instead
     */
    get r(): string;
    /**
     *  Legacy compatibility: s value (derived from signature bytes)
     *  @deprecated Use signatureBytes instead
     */
    get s(): string;
    /**
     *  Legacy compatibility: v value (always 27 for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get v(): 27;
    /**
     *  Legacy compatibility: networkV (always null for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get networkV(): null;
    /**
     *  Legacy compatibility: legacyChainId (always null for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get legacyChainId(): null;
    /**
     *  Legacy compatibility: yParity (always 0 for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    get yParity(): 0;
    /**
     *  Legacy compatibility: yParityAndS
     *  @deprecated Use signatureBytes instead
     */
    get yParityAndS(): string;
    /**
     *  Legacy compatibility: compactSerialized
     *  @deprecated Use serialized instead
     */
    get compactSerialized(): string;
    /**
     *  The complete serialized signature (signature + public key concatenated).
     */
    get serialized(): string;
    /**
     *  @private
     */
    constructor(guard: any, signatureBytes: Uint8Array, publicKey: MLDSAPublicKey, algorithm?: string);
    /**
     *  Returns a new identical [[Signature]].
     */
    clone(): Signature;
    /**
     *  Returns a representation that is compatible with ``JSON.stringify``.
     */
    toJSON(): any;
    /**
     *  Verify the signature against a message.
     */
    verify(message: BytesLike): boolean;
    /**
     *  Legacy compatibility methods (not applicable for PQC)
     *  @deprecated Not applicable for PQC signatures
     */
    static getChainId(v: BigNumberish): bigint;
    static getChainIdV(chainId: BigNumberish, v: 27 | 28): bigint;
    static getNormalizedV(v: BigNumberish): 27;
    /**
     *  Parse a PQC signature from concatenated signature + public key bytes.
     *
     *  Based on the Go implementation:
     *  - Last MLDSA_44_PUBLIC_KEY_SIZE bytes are the public key
     *  - Remaining bytes are the signature
     */
    static fromPQCSignature(sig: Uint8Array): {
        publicKey: PQCPublicKey;
        signature: Signature;
    };
    /**
     *  Creates a new [[Signature]] from various input formats.
     *
     *  Supports both legacy ECDSA formats (for compatibility) and new PQC formats.
     */
    static from(sig?: SignatureLike): Signature;
    static recover(message: BytesLike, signature: SignatureLike): MLDSAPublicKey;
}
//# sourceMappingURL=signature.d.ts.map