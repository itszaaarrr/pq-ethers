import { getAddress } from "../address/index.js";
import { MLDSA_44_SIGNATURE_SIZE, MLDSA_44_PUBLIC_KEY_SIZE } from "../crypto/const.js";
import { keccak256, Signature, SigningKey } from "../crypto/index.js";
import { concat, decodeRlp, encodeRlp, getBytes, getBigInt, getNumber, hexlify, assert, assertArgument, toBeArray } from "../utils/index.js";
import { accessListify } from "./accesslist.js";
import { recoverPQCAddress } from "../crypto/signing-key.js";
const BN_0 = BigInt(0);
const BN_MAX_UINT = BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
function handleAddress(value) {
    if (value === "0x") {
        return null;
    }
    return getAddress(value);
}
function handleAccessList(value, param) {
    try {
        return accessListify(value);
    }
    catch (error) {
        assertArgument(false, error.message, param, value);
    }
}
function handleNumber(_value, param) {
    if (_value === "0x") {
        return 0;
    }
    return getNumber(_value, param);
}
function handleUint(_value, param) {
    if (_value === "0x") {
        return BN_0;
    }
    const value = getBigInt(_value, param);
    assertArgument(value <= BN_MAX_UINT, "value exceeds uint size", param, value);
    return value;
}
function formatNumber(_value, name) {
    const value = getBigInt(_value, "value");
    const result = toBeArray(value);
    assertArgument(result.length <= 32, `value too large`, `tx.${name}`, value);
    return result;
}
function formatAccessList(value) {
    return accessListify(value).map((set) => [set.address, set.storageKeys]);
}
/**
 * Parse PQC Transaction (Type 3) - PQCTxV1
 * PQC transactions are an extension of EIP-1559 with PQC signatures
 */
function _parsePqcTx(data) {
    const fields = decodeRlp(getBytes(data).slice(1));
    assertArgument(Array.isArray(fields) && (fields.length === 9 || fields.length === 10), "invalid field count for transaction type: 3", "data", hexlify(data));
    const tx = {
        type: 3,
        chainId: handleUint(fields[0], "chainId"),
        nonce: handleNumber(fields[1], "nonce"),
        maxPriorityFeePerGas: handleUint(fields[2], "maxPriorityFeePerGas"),
        maxFeePerGas: handleUint(fields[3], "maxFeePerGas"),
        gasLimit: handleUint(fields[4], "gasLimit"),
        to: handleAddress(fields[5]),
        value: handleUint(fields[6], "value"),
        data: hexlify(fields[7]),
        accessList: handleAccessList(fields[8], "accessList"),
    };
    // Unsigned PQC Transaction
    if (fields.length === 9) {
        return tx;
    }
    // Parse PQC signature (signature + public key concatenated)
    const pqcSigBytes = getBytes(fields[9]);
    const expectedSigSize = MLDSA_44_SIGNATURE_SIZE + MLDSA_44_PUBLIC_KEY_SIZE;
    assertArgument(pqcSigBytes.length === expectedSigSize, `invalid PQC signature length: expected ${expectedSigSize}, got ${pqcSigBytes.length}`, "pqcSignature", pqcSigBytes);
    // Create Signature object from PQC signature blob
    const { signature } = Signature.fromPQCSignature(pqcSigBytes);
    tx.signature = signature;
    return tx;
}
/**
 * Serialize PQC Transaction (Type 3) - PQCTxV1
 */
function _serializePqcTx(tx, sig) {
    const fields = [
        formatNumber(tx.chainId, "chainId"),
        formatNumber(tx.nonce, "nonce"),
        formatNumber(tx.maxPriorityFeePerGas || 0, "maxPriorityFeePerGas"),
        formatNumber(tx.maxFeePerGas || 0, "maxFeePerGas"),
        formatNumber(tx.gasLimit, "gasLimit"),
        (tx.to || "0x"),
        formatNumber(tx.value, "value"),
        tx.data,
        formatAccessList(tx.accessList || [])
    ];
    if (sig) {
        // For PQC signatures, we need the raw signature blob (signature + public key)
        if (sig.algorithm === "MLDSA_44") {
            // This is a PQC signature, use the serialized format
            fields.push(sig.serialized);
        }
        else {
            // Legacy ECDSA signature - convert to PQC format for compatibility
            assertArgument(false, "PQC transactions only support PQC signatures", "signature", sig);
        }
    }
    return concat(["0x03", encodeRlp(fields)]);
}
/**
 *  A **Transaction** describes an operation to be executed on
 *  Ethereum by an Externally Owned Account (EOA). It includes
 *  who (the [[to]] address), what (the [[data]]) and how much (the
 *  [[value]] in ether) the operation should entail.
 *
 *  @example:
 *    tx = new Transaction()
 *    //_result:
 *
 *    tx.data = "0x1234";
 *    //_result:
 */
export class Transaction {
    _type;
    _to;
    _data;
    _nonce;
    _gasLimit;
    _maxPriorityFeePerGas;
    _maxFeePerGas;
    _value;
    _chainId;
    _sig;
    _accessList;
    /**
     *  The transaction type (always 3 for PQC transactions).
     */
    get type() { return this._type; }
    set type(value) {
        switch (value) {
            case null:
                this._type = null;
                break;
            case 3:
            case "pqc":
            case "pqc-tx":
            case "pqctxv1":
                this._type = 3;
                break;
            default:
                assertArgument(false, "unsupported transaction type - only PQC transactions (type 3) are supported", "type", value);
        }
    }
    /**
     *  The name of the transaction type.
     */
    get typeName() {
        switch (this.type) {
            case 3: return "pqctxv1";
        }
        return null;
    }
    /**
     *  The ``to`` address for the transaction or ``null`` if the
     *  transaction is an ``init`` transaction.
     */
    get to() {
        return this._to;
    }
    set to(value) {
        this._to = (value == null) ? null : getAddress(value);
    }
    /**
     *  The transaction nonce.
     */
    get nonce() { return this._nonce; }
    set nonce(value) { this._nonce = getNumber(value, "value"); }
    /**
     *  The gas limit.
     */
    get gasLimit() { return this._gasLimit; }
    set gasLimit(value) { this._gasLimit = getBigInt(value); }
    /**
     *  The maximum priority fee per unit of gas to pay.
     */
    get maxPriorityFeePerGas() {
        const value = this._maxPriorityFeePerGas;
        if (value == null) {
            return BN_0;
        }
        return value;
    }
    set maxPriorityFeePerGas(value) {
        this._maxPriorityFeePerGas = (value == null) ? null : getBigInt(value, "maxPriorityFeePerGas");
    }
    /**
     *  The maximum total fee per unit of gas to pay.
     */
    get maxFeePerGas() {
        const value = this._maxFeePerGas;
        if (value == null) {
            return BN_0;
        }
        return value;
    }
    set maxFeePerGas(value) {
        this._maxFeePerGas = (value == null) ? null : getBigInt(value, "maxFeePerGas");
    }
    /**
     *  The transaction data. For ``init`` transactions this is the
     *  deployment code.
     */
    get data() { return this._data; }
    set data(value) { this._data = hexlify(value); }
    /**
     *  The amount of ether (in wei) to send in this transactions.
     */
    get value() { return this._value; }
    set value(value) {
        this._value = getBigInt(value, "value");
    }
    /**
     *  The chain ID this transaction is valid on.
     */
    get chainId() { return this._chainId; }
    set chainId(value) { this._chainId = getBigInt(value); }
    /**
     *  If signed, the signature for this transaction.
     */
    get signature() { return this._sig || null; }
    set signature(value) {
        this._sig = (value == null) ? null : Signature.from(value);
    }
    /**
     *  The access list.
     *
     *  An access list permits discounted (but pre-paid) access to
     *  bytecode and state variable access within contract execution.
     */
    get accessList() {
        const value = this._accessList || null;
        if (value == null) {
            return [];
        }
        return value;
    }
    set accessList(value) {
        this._accessList = (value == null) ? null : accessListify(value);
    }
    /**
     *  Creates a new Transaction with default values.
     */
    constructor() {
        this._type = 3; // Default to PQC transaction type
        this._to = null;
        this._nonce = 0;
        this._gasLimit = BN_0;
        this._maxPriorityFeePerGas = null;
        this._maxFeePerGas = null;
        this._data = "0x";
        this._value = BN_0;
        this._chainId = BN_0;
        this._sig = null;
        this._accessList = null;
    }
    /**
     *  The transaction hash, if signed. Otherwise, ``null``.
     */
    get hash() {
        if (this.signature == null) {
            return null;
        }
        return keccak256(this._getSerialized(true, false));
    }
    /**
     *  The pre-image hash of this transaction.
     *
     *  This is the digest that a [[Signer]] must sign to authorize
     *  this transaction.
     */
    get unsignedHash() {
        return keccak256(this.unsignedSerialized);
    }
    /**
     *  The sending address, if signed. Otherwise, ``null``.
     */
    get from() {
        if (this.signature == null) {
            return null;
        }
        // For PQC transactions, use PQC address recovery
        try {
            const digest = getBytes(this.unsignedHash);
            const sigBytes = getBytes(this.signature.serialized);
            return recoverPQCAddress(digest, sigBytes);
        }
        catch (error) {
            return null;
        }
    }
    /**
     *  The public key of the sender, if signed. Otherwise, ``null``.
     */
    get fromPublicKey() {
        if (this.signature == null) {
            return null;
        }
        return SigningKey.recoverPublicKey(this.unsignedHash, this.signature);
    }
    /**
     *  Returns true if signed.
     *
     *  This provides a Type Guard that properties requiring a signed
     *  transaction are non-null.
     */
    isSigned() {
        return this.signature != null;
    }
    _getSerialized(signed, sidecar) {
        assert(!signed || this.signature != null, "cannot serialize unsigned transaction; maybe you meant .unsignedSerialized", "UNSUPPORTED_OPERATION", { operation: ".serialized" });
        const sig = signed ? this.signature : null;
        return _serializePqcTx(this, sig);
    }
    /**
     *  The serialized transaction.
     *
     *  This throws if the transaction is unsigned. For the pre-image,
     *  use [[unsignedSerialized]].
     */
    get serialized() {
        return this._getSerialized(true, true);
    }
    /**
     *  The transaction pre-image.
     *
     *  The hash of this is the digest which needs to be signed to
     *  authorize this transaction.
     */
    get unsignedSerialized() {
        return this._getSerialized(false, false);
    }
    /**
     *  Return the most "likely" type; always 3 for PQC transactions.
     */
    inferType() {
        return 3;
    }
    /**
     *  Validates the explicit properties and returns a list of compatible
     *  transaction types (always [3] for PQC transactions).
     */
    inferTypes() {
        // Only PQC transactions are supported
        return [3];
    }
    /**
     *  Returns true if this transaction is a PQC transaction (i.e.
     *  ``type === 3``).
     *
     *  This provides a Type Guard that the related properties are
     *  non-null.
     */
    isPQC() {
        return (this.type === 3);
    }
    /**
     *  Create a copy of this transaciton.
     */
    clone() {
        return Transaction.from(this);
    }
    /**
     *  Return a JSON-friendly object.
     */
    toJSON() {
        const s = (v) => {
            if (v == null) {
                return null;
            }
            return v.toString();
        };
        return {
            type: this.type,
            to: this.to,
            data: this.data,
            nonce: this.nonce,
            gasLimit: s(this.gasLimit),
            maxPriorityFeePerGas: s(this.maxPriorityFeePerGas),
            maxFeePerGas: s(this.maxFeePerGas),
            value: s(this.value),
            chainId: s(this.chainId),
            sig: this.signature ? this.signature.toJSON() : null,
            accessList: this.accessList
        };
    }
    /**
     *  Create a **Transaction** from a serialized transaction or a
     *  Transaction-like object.
     */
    static from(tx) {
        if (tx == null) {
            return new Transaction();
        }
        if (typeof (tx) === "string") {
            const payload = getBytes(tx);
            // Check if it's a legacy transaction (first byte >= 0x7f)
            if (payload[0] >= 0x7f) {
                assertArgument(false, "legacy transactions are not supported - only PQC transactions (type 3) are supported", "tx", tx);
            }
            // Check transaction type
            switch (payload[0]) {
                case 0:
                    assertArgument(false, "legacy transactions are not supported - only PQC transactions (type 3) are supported", "tx", tx);
                case 1:
                    assertArgument(false, "EIP-2930 transactions are not supported - only PQC transactions (type 3) are supported", "tx", tx);
                case 2:
                    assertArgument(false, "EIP-1559 transactions are not supported - only PQC transactions (type 3) are supported", "tx", tx);
                case 3:
                    return Transaction.from(_parsePqcTx(payload));
                default:
                    assertArgument(false, "unsupported transaction type - only PQC transactions (type 3) are supported", "tx", tx);
            }
        }
        const result = new Transaction();
        if (tx.type != null) {
            assertArgument(tx.type === 3, "only PQC transactions (type 3) are supported", "tx.type", tx.type);
            result.type = tx.type;
        }
        if (tx.to != null) {
            result.to = tx.to;
        }
        if (tx.nonce != null) {
            result.nonce = tx.nonce;
        }
        if (tx.gasLimit != null) {
            result.gasLimit = tx.gasLimit;
        }
        if (tx.maxPriorityFeePerGas != null) {
            result.maxPriorityFeePerGas = tx.maxPriorityFeePerGas;
        }
        if (tx.maxFeePerGas != null) {
            result.maxFeePerGas = tx.maxFeePerGas;
        }
        if (tx.data != null) {
            result.data = tx.data;
        }
        if (tx.value != null) {
            result.value = tx.value;
        }
        if (tx.chainId != null) {
            result.chainId = tx.chainId;
        }
        if (tx.signature != null) {
            result.signature = Signature.from(tx.signature);
        }
        if (tx.accessList != null) {
            result.accessList = tx.accessList;
        }
        if (tx.hash != null) {
            assertArgument(result.isSigned(), "unsigned transaction cannot define '.hash'", "tx", tx);
            assertArgument(result.hash === tx.hash, "hash mismatch", "tx", tx);
        }
        if (tx.from != null) {
            assertArgument(result.isSigned(), "unsigned transaction cannot define '.from'", "tx", tx);
            assertArgument(result.from.toLowerCase() === (tx.from || "").toLowerCase(), "from mismatch", "tx", tx);
        }
        return result;
    }
}
//# sourceMappingURL=transaction.js.map