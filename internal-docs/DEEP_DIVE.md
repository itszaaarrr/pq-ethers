# Deep Dive: armchain-ethersv6 — Explained Simply
**For personal understanding** | July 2026

This document explains what `armchain-ethersv6` is, how it enables developers to interact with ArmChain's Account Abstraction (AA) and Post-Quantum Cryptography (PQC) systems, and the design decisions behind the SDK.

---

## Part 1: Why a Custom Ethers.js Fork?

### Ethers.js v6
Ethers.js is the standard web library for interacting with Ethereum. It formats JSON-RPC requests, parses blockchain responses, and encodes/decodes transaction parameters.

### Why standard Ethers.js fails on ArmChain
Standard Ethers.js only knows about:
1. Standard transaction types (`0x00` legacy, `0x01` EIP-2930, `0x02` EIP-1559, `0x03` blob).
2. Standard ECDSA signatures ($V, R, S$ elements derived from `secp256k1`).
3. Standard EOA wallets (controlled by a 32-byte private key).

ArmChain introduces:
- **Transaction Type `0x04` (`AATx`)** with custom RLP fields (like `Deployer`, `SenderValidationData`, `Paymaster`).
- **Post-Quantum Cryptography** using large keys (2,560-byte ML-DSA keys) and out-of-band signature blobs.
- **Custom Account Schemes** (like WebAuthn P-256 Passkeys or SLH-DSA).

To support this natively in frontends and dApps (such as our `armchain-wallet` extension), we forked Ethers.js v6 as `@armchain-ethersv6/ethers` and added these capabilities directly to the core library classes.

---

## Part 2: SmartAccountWallet and its Strategy

### EOA Wallet vs. SmartAccountWallet
In standard Ethers:
```ts
const wallet = new Wallet(privateKey, provider);
// wallet.address is derived directly from the ECDSA private key.
```
In `armchain-ethersv6`:
```ts
const scheme = await MLDSAScheme.initialize(mldsaPrivateKey);
const wallet = new SmartAccountWallet(scheme, provider);
// wallet.address is the counterfactual smart contract address.
```

### Under the Hood: Counterfactual Address Derivation
How does the SDK know the smart account's address before it is deployed on-chain?
1. The smart wallet is deployed using a factory contract (e.g. the ML-DSA factory at `0x77A1`).
2. The factory uses the EVM's `CREATE2` opcode.
3. The address is calculated using a hash of:
   - The factory address.
   - A salt value (usually `0`).
   - The init-code hash.
   - The owner configuration data (e.g. the ML-DSA public key).
4. The SDK runs this calculation locally to derive the counterfactual address. The user gets a stable address immediately.

### Auto-Deployment Strategy (Phase 0)
When the user sends their first transaction:
1. The SDK checks if the `Sender` address has code on-chain (`provider.getCode(sender)`).
2. **If no code exists**:
   - The SDK automatically populates the `Deployer` field with the scheme's factory address.
   - It populates `DeployerData` with the arguments for `createAccount(...)`.
   - It sets `Paymaster` to the `FoundationPaymaster` (`0x7703`), which sponsors the deployment gas.
3. **If code already exists**:
   - The SDK leaves `Deployer` and `DeployerData` empty.
   - It sets `Paymaster` to the zero address (the user pays their own gas, or uses a custom dApp paymaster).

This logic is entirely abstracted away. From the developer's perspective, they just call `wallet.sendTransaction()`.

---

## Part 3: The `ValidationScheme` Interface

Instead of hardcoding a single smart wallet style, we created the `ValidationScheme` interface (`src.ts/schemes/validation-scheme.ts`). This allows any authorization logic to be plugged in.

```ts
export interface ValidationScheme {
    readonly factoryAddress: string;
    getOwnerData(): Promise<string>; // Hex-encoded ABI parameters for factory deployment
    sign(txHashBytes: Uint8Array): Promise<string>; // Produces the SenderValidationData payload
    readonly defaultValidationGas: bigint;
}
```

We ship with five default implementations matching the genesis factories:

1. **`MLDSAScheme`** — lattice-based post-quantum signature (Dilithium). Requires a 2,560-byte private key.
2. **`PasskeyScheme`** — uses the browser's WebAuthn API to generate signatures from TouchID/FaceID.
3. **`HybridScheme`** — requires dual signature verification (one standard ECDSA + one ML-DSA).
4. **`GuardianScheme`** — coordinates multi-signature validation between a primary owner and a list of backup guardians.
5. **`SLHDSAScheme`** — stateless hash-based signature scheme.

---

## Part 4: Transaction Encoding (aa-transaction.ts)

Standard transactions serialize their fields into an RLP list. `src.ts/transaction/aa-transaction.ts` implements this serialization for type `0x04` transactions.

When encoding a type `0x04` transaction, it packs the fields in this specific order:
```ts
const fields = [
    tx.chainId,
    tx.nonce,
    tx.maxPriorityFeePerGas,
    tx.maxFeePerGas,
    tx.gasLimit,
    tx.sender,
    tx.deployer,
    tx.paymaster,
    tx.senderValidationGas,
    tx.paymasterValidationGas,
    tx.senderExecutionGas,
    tx.paymasterPostOpGas,
    tx.to,
    tx.value,
    tx.data,
    tx.deployerData,
    tx.paymasterData,
    tx.senderValidationData,
    tx.accessList || []
];
```
It then prefixes this RLP-encoded list with the transaction type byte `0x04`.

When reading a transaction from the node, the parser reads the prefix byte: if it is `0x04`, it routes it to the AA transaction deserializer to reconstruct the transaction object correctly.

---

## Part 5: JSON-RPC Formatter Changes (format.ts)

When the SDK fetches a transaction from the blockchain via JSON-RPC (e.g. `provider.getTransaction(...)`), it parses the JSON fields into an Ethers transaction object. This happens in `src.ts/providers/format.ts`.

We updated this file to accommodate the custom signature structures:

```typescript
// Compute the signature for tx types that carry one in RPC shape.
if (result.type === 4) {
    // AA transactions do not use standard ECDSA signature recovery.
    // The signature payload is inside senderValidationData, not v/r/s.
    result.signature = null;
} else if (value.signature) {
    result.signature = Signature.from(value.signature);
} else {
    // Falls back to parsing from v, r, s elements
    result.signature = Signature.from(value);
}
```

Now that the node (`fantom-geth`) correctly exposes `v`, `r`, `s` in JSON for standard transactions (instead of hiding them via `json:"-"`), the Ethers SDK can correctly recover the transaction sender and signature object for standard legacy transactions.

---

## Part 6: ML-DSA Private Key Validation

### The Key Size Enforcer
In the PQC implementation, the `Wallet` class was modified to support the new ML-DSA-44 post-quantum key standard:
- **ML-DSA-44 Private Keys are exactly 2,560 bytes**.
- Standard ECDSA private keys are **32 bytes**.

To prevent developers from accidentally using legacy ECDSA keys in ML-DSA flows, the `Wallet` constructor checks the key size:
```typescript
if (getBytes(privateKey).length !== 2560) {
    throw new Error("invalid ML-DSA private key length; expected 2560 bytes");
}
```

### Why Legacy Unit Tests Failed
Ethers.js has several internal unit tests (`test-providers-errors.ts`, `test-contract.ts` etc.) that instantiate dummy wallets using hardcoded environment variables or short keys:
```typescript
const wallet = new Wallet("0x0123456789012345678901234567890123456789012345678901234567890123");
```
Because the `Wallet` constructor was upgraded to enforce the 2,560-byte constraint, all these legacy tests crashed. 

We fixed these tests by:
1. Supplying a valid 2,560-byte ML-DSA-44 private key literal for test cases.
2. Gating tests that run transfers with a skip condition if no valid private key is available in the execution environment.
