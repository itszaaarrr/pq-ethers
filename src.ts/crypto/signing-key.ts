/**
 *  Add details about MLDSA signing here.
 *
 *  @_subsection: api/crypto:Signing  [about-signing]
 */

import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { randomBytes } from "../crypto/index.js";
import { keccak256 } from "../crypto/index.js";

import {
    dataLength, getBytes, hexlify,
    assertArgument, 
} from "../utils/index.js";

import { Signature } from "./signature.js";

import type { BytesLike } from "../utils/index.js";

import type { SignatureLike } from "./index.js";
import { MLDSA_44_PRIVATE_KEY_SIZE, MLDSA_44_PUBLIC_KEY_SIZE, MLDSA_44_SIGNATURE_SIZE } from "./const.js";


/**
 *  A **SigningKey** provides high-level access to MLDSA (PQC) operations and key management.
 */
export class SigningKey {
    readonly algo: string;
    readonly privateKey: Uint8Array;
    readonly publicKey: Uint8Array;
    readonly address: string;
    readonly _isSigningKey: boolean;

    /**
     *  Creates a new **SigningKey** for %%privateKey%%.
     */
    constructor(privateKey: BytesLike) {
        this.algo = "mldsa44";

        // Normalize private key
        const pkBytes = getBytes(privateKey);
        if (pkBytes.length !== MLDSA_44_PRIVATE_KEY_SIZE) {
            assertArgument(false, `invalid ML-DSA44 private key size: expected ${MLDSA_44_PRIVATE_KEY_SIZE} bytes`, "privateKey", "[REDACTED]");
        }

        this.privateKey = pkBytes;

        // Derive public key from secret
        const pubKey = (ml_dsa44 as any).getPublicKey(pkBytes);
        this.publicKey = pubKey;

        this._isSigningKey = true;
        this.address = this.computeAddress();
    }

    /**
     *  The private key as hex string.
     */
    get privateKeyHex(): string { 
        return hexlify(this.privateKey); 
    }

    /**
     *  The public key as hex string.
     */
    get publicKeyHex(): string { 
        return hexlify(this.publicKey); 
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
    async sign(digest: BytesLike): Promise<Signature> {
        assertArgument(dataLength(digest) === 32, "invalid digest length", "digest", digest);

        const messageBytes = getBytes(digest);
        
        // Generate signature using the new PQC format
        const signatureBlob = this.signDigest(messageBytes);
        
        // Parse the signature blob to create Signature object
        const { signature } = Signature.fromPQCSignature(signatureBlob);
        
        return signature;
    }

    /**
     * Sign a digest (32 bytes). Returns a PQC signature blob (sig || pubkey).
     */
    signDigest(digest: Uint8Array): Uint8Array {
        const msg = getBytes(digest);

        if (msg.length !== 32) {
            assertArgument(false, "digest must be 32 bytes", "digest", digest);
        }

        // ML‑DSA raw signature
        const rawSig: Uint8Array = ml_dsa44.sign(msg, this.privateKey);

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
    computeAddress(): string {
        const pubBytes = this.publicKey;
        const hashed = keccak256(pubBytes.slice(1));         // drop first byte (mimic ECDSA)
        return '0x' + hashed.slice(-40);                    // last 20 bytes = 40 hex chars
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
    static computePublicKey(key: BytesLike): string {
        assertArgument(dataLength(key) === MLDSA_44_PRIVATE_KEY_SIZE, 
            `invalid private key length: expected ${MLDSA_44_PRIVATE_KEY_SIZE} bytes`, "key", "[REDACTED]");

        const privateKeyBytes = getBytes(key);
        const publicKeyBytes = (ml_dsa44 as any).getPublicKey(privateKeyBytes);

        return hexlify(publicKeyBytes);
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
    static recoverPublicKey(digest: BytesLike, signature: SignatureLike): string {
        assertArgument(dataLength(digest) === 32, "invalid digest length", "digest", digest);

        const sig = Signature.from(signature);
        
        // For MLDSA, the public key is embedded in the signature
        // so we just return it directly
        return hexlify(sig.publicKey.bytes);
    }

    /**
     *  Generate a new random private key.
     *
     *  @example:
     *    key = SigningKey.generate()
     *    //_result:
     *
     */
    static generate(): SigningKey {
        const privateKeyBytes = (ml_dsa44 as any).keygen(randomBytes(32)).secretKey;
        return new SigningKey(hexlify(privateKeyBytes));
    }

    /**
     * Return a SigningKey-like object
     */
    static isSigningKey(value: any): value is SigningKey {
        return !!(value && value._isSigningKey);
    }
}

/**
 * Recover address from PQC signature blob
 * Our signature format = [signature || publicKey]
 */
export function recoverPQCAddress(digest: Uint8Array, sigWithPk: Uint8Array): string {
    const sigLen = MLDSA_44_SIGNATURE_SIZE;
    const pubLen = MLDSA_44_PUBLIC_KEY_SIZE;

    if (sigWithPk.length !== sigLen + pubLen) {
        assertArgument(false, "invalid PQC signature length", "signature", "[REDACTED]");
    }

    const signature = sigWithPk.slice(0, sigLen);
    const pubKey = sigWithPk.slice(sigLen);

    // Verify signature
    const valid = ml_dsa44.verify(signature, digest, pubKey);
    if (!valid) {
        assertArgument(false, "invalid PQC signature", "signature", "[REDACTED]");
    }

    // Compute Ethereum-style address from pubKey
    const hashed = keccak256(pubKey.slice(1));       // hashed is hex string
    const addr = '0x' + hashed.slice(-40);            // last 20 bytes = 40 hex chars
    return addr;
}

/**
 * Recover public key from PQC signature blob
 * Our signature format = [signature || publicKey]
 */
export function recoverPQCPublicKey(digest: Uint8Array, sigWithPk: Uint8Array): string {
    const sigLen = MLDSA_44_SIGNATURE_SIZE;
    const pubLen = MLDSA_44_PUBLIC_KEY_SIZE;

    if (sigWithPk.length !== sigLen + pubLen) {
        assertArgument(false, "invalid PQC signature length", "signature", "[REDACTED]");
    }

    const signature = sigWithPk.slice(0, sigLen);
    const pubKey = sigWithPk.slice(sigLen);

    // Verify signature
    const valid = ml_dsa44.verify(signature, digest, pubKey);
    if (!valid) {
        assertArgument(false, "invalid PQC signature", "signature", "[REDACTED]");
    }

    return hexlify(pubKey);
}

/**
 * Compute PQC public key (wrapper for noble)
 */
export function computePQCPublicKey(privateKey: Uint8Array): Uint8Array {
    if (privateKey.length !== MLDSA_44_PRIVATE_KEY_SIZE) {
        assertArgument(false, "invalid private key size", "privateKey", "[REDACTED]");
    }
    return (ml_dsa44 as any).getPublicKey(privateKey);
}

/**
 * Compute Ethereum-style address from ML-DSA44 public key.
 * Equivalent to Go: common.BytesToAddress(Keccak256(pubkey[1:])[12:])
 */
export function computePQCAddress(pubKey: Uint8Array): string {
    if (pubKey.length !== MLDSA_44_PUBLIC_KEY_SIZE) {
        assertArgument(false, "invalid public key size", "pubKey", "[REDACTED]");
    }

    const hashed = keccak256(pubKey.slice(1));         // drop first byte (mimic ECDSA)
    return '0x' + hashed.slice(-40);                    // last 20 bytes = 40 hex chars
}

