import { SigningKey, keccak256 } from "../crypto/index.js";

import type { SignatureLike } from "../crypto/index.js";
import { getBytes, type BytesLike } from "../utils/index.js";

/**
 *  Returns the address for the %%key%%.
 *
 *  The key may be any standard form of public key or a private key.
 */
export function computeAddress(key: string | SigningKey): string {
    if (typeof key === "string") {
        const pubBytes = getBytes(key);
        const hashed = keccak256(pubBytes.slice(1));         // drop first byte (mimic ECDSA)
        return '0x' + hashed.slice(-40);                    // last 20 bytes = 40 hex chars
    } else {
        const pubBytes = key.publicKey;
        const hashed = keccak256(pubBytes.slice(1));         // drop first byte (mimic ECDSA)
        return '0x' + hashed.slice(-40);                    // last 20 bytes = 40 hex chars
    }
}

/**
 *  Returns the recovered address for the private key that was
 *  used to sign %%digest%% that resulted in %%signature%%.
 */
export function recoverAddress(digest: BytesLike, signature: SignatureLike): string {
    return computeAddress(SigningKey.recoverPublicKey(digest, signature));
}
