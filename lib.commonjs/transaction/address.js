"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.recoverAddress = exports.computeAddress = void 0;
const index_js_1 = require("../crypto/index.js");
const index_js_2 = require("../utils/index.js");
/**
 *  Returns the address for the %%key%%.
 *
 *  The key may be any standard form of public key or a private key.
 */
function computeAddress(key) {
    if (typeof key === "string") {
        const pubBytes = (0, index_js_2.getBytes)(key);
        const hashed = (0, index_js_1.keccak256)(pubBytes.slice(1)); // drop first byte (mimic ECDSA)
        return '0x' + hashed.slice(-40); // last 20 bytes = 40 hex chars
    }
    else {
        const pubBytes = key.publicKey;
        const hashed = (0, index_js_1.keccak256)(pubBytes.slice(1)); // drop first byte (mimic ECDSA)
        return '0x' + hashed.slice(-40); // last 20 bytes = 40 hex chars
    }
}
exports.computeAddress = computeAddress;
/**
 *  Returns the recovered address for the private key that was
 *  used to sign %%digest%% that resulted in %%signature%%.
 */
function recoverAddress(digest, signature) {
    return computeAddress(index_js_1.SigningKey.recoverPublicKey(digest, signature));
}
exports.recoverAddress = recoverAddress;
//# sourceMappingURL=address.js.map