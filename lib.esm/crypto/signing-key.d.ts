/**
 *  Add details about MLDSA signing here.
 *
 *  @_subsection: api/crypto:Signing  [about-signing]
 */
import { Signature } from "./signature.js";
import type { BytesLike } from "../utils/index.js";
import type { SignatureLike } from "./index.js";
/**
 *  A **SigningKey** provides high-level access to MLDSA (PQC) operations and key management.
 */
export declare class SigningKey {
    readonly algo: string;
    readonly privateKey: Uint8Array;
    readonly publicKey: Uint8Array;
    readonly address: string;
    readonly _isSigningKey: boolean;
    /**
     *  Creates a new **SigningKey** for %%privateKey%%.
     */
    constructor(privateKey: BytesLike);
    /**
     *  The private key as hex string.
     */
    get privateKeyHex(): string;
    /**
     *  The public key as hex string.
     */
    get publicKeyHex(): string;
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
    sign(digest: BytesLike): Promise<Signature>;
    /**
     * Sign a digest (32 bytes). Returns a PQC signature blob (sig || pubkey).
     */
    signDigest(digest: Uint8Array): Uint8Array;
    /**
     * Compute Ethereum-style address from PQC public key
     * Mimics: common.BytesToAddress(Keccak256(pubkey[1:])[12:])
     */
    computeAddress(): string;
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
    static computePublicKey(key: BytesLike): string;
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
    static recoverPublicKey(digest: BytesLike, signature: SignatureLike): string;
    /**
     *  Generate a new random private key.
     *
     *  @example:
     *    key = SigningKey.generate()
     *    //_result:
     *
     */
    static generate(): SigningKey;
    /**
     * Return a SigningKey-like object
     */
    static isSigningKey(value: any): value is SigningKey;
}
/**
 * Recover address from PQC signature blob
 * Our signature format = [signature || publicKey]
 */
export declare function recoverPQCAddress(digest: Uint8Array, sigWithPk: Uint8Array): string;
/**
 * Recover public key from PQC signature blob
 * Our signature format = [signature || publicKey]
 */
export declare function recoverPQCPublicKey(digest: Uint8Array, sigWithPk: Uint8Array): string;
/**
 * Compute PQC public key (wrapper for noble)
 */
export declare function computePQCPublicKey(privateKey: Uint8Array): Uint8Array;
/**
 * Compute Ethereum-style address from ML-DSA44 public key.
 * Equivalent to Go: common.BytesToAddress(Keccak256(pubkey[1:])[12:])
 */
export declare function computePQCAddress(pubKey: Uint8Array): string;
//# sourceMappingURL=signing-key.d.ts.map