# ArmChain Account Abstraction (AA) Integration Guide

This guide provides end-to-end documentation for interacting with ArmChain's native Account Abstraction (AA) and Post-Quantum Cryptography (PQC) systems using the `@armchain-ethersv6/ethers` SDK. 

The ArmChain SDK is a custom fork of **ethers.js v6** that integrates quantum-resistant signatures (ML-DSA) and native Smart Accounts (EIP-7701).

---

## 1. Installation

The `@armchain-ethersv6/ethers` package is published to a private GitLab registry. To consume it in your project, follow these setup steps:

### Step 1: Set the GitLab Auth Token
Ensure you have a GitLab Access Token (Personal Access Token, Deploy Token, or Project Access Token) with the `read_registry` scope. Export this token to your shell:

```bash
export NPM_TOKEN="<YOUR_NPM_TOKEN>"
```

### Step 2: Configure `.npmrc`
Create or update a `.npmrc` file in the root of your project to tell npm to route the `@armchain-ethersv6` scope to the private registry:

```ini
@armchain-ethersv6:registry=http:```

### Step 3: Install Package
Run the npm install command to add the SDK:

```bash
npm install @armchain-ethersv6/ethers
```

---

## 2. Transaction Types in ArmChain

ArmChain introduces two new custom transaction envelopes to support post-quantum cryptography and native account abstraction:

### Type 3: Post-Quantum Cryptography (PQC) Transaction
Standard Externally Owned Accounts (EOAs) on ArmChain use **Type 3** transactions instead of legacy Type 0/1/2 transactions. 
- **Signature Algorithm**: ML-DSA44 (lattice-based digital signatures).
- **Key Sizes**: Private key is exactly 2,560 bytes; public key is 1,312 bytes.
- **Wire Signature Format**: Combined signature blob: `[ML-DSA Signature: 2420 bytes] + [Public Key: 1312 bytes] = 3732 bytes`.
- **Address Derivation**: The EOA address is derived from `keccak256(publicKey.slice(1))` taking the last 20 bytes.
- **RLP Layout**:
  ```
  RLP([
      chainId,
      nonce,
      maxPriorityFeePerGas,
      maxFeePerGas,
      gasLimit,
      to,
      value,
      data,
      accessList,
      signatureBlob (3732 bytes)
  ])
  ```

### Type 4: Account Abstraction (AA) Transaction
Smart Accounts use **Type 4** transactions (`AATx`). This envelope enables gas sponsorship (paymasters), arbitrary authorization rules, and atomic execution batches without relying on standard ECDSA/PQC signatures on the outer transaction.
- **Sender**: A smart contract account address.
- **Signature**: None on the outer envelope; validation payload is packaged within `senderValidationData`.
- **Execution Payload**: Housed in `senderExecutionData` (rather than the top-level `to` and `data` fields).
- **RLP Layout** (17 wire fields):
  1. `chainId`
  2. `nonce`
  3. `maxPriorityFeePerGas`
  4. `maxFeePerGas`
  5. `gasLimit`
  6. `sender` (Smart account address)
  7. `deployer` (Factory address on first tx; `0x00...00` otherwise)
  8. `paymaster` (Sponsor address or `0x00...00`)
  9. `senderValidationGas`
  10. `paymasterValidationGas`
  11. `senderExecutionGas`
  12. `paymasterPostOpGas`
  13. `to` (Target contract/recipient)
  14. `value` (Transfer value)
  15. `data` (Execution calldata)
  16. `deployerData` (`abi.encode(salt, ownerData)` on first tx)
  17. `paymasterData` (Paymaster-specific parameters)
  18. `senderValidationData` (Signature/authorization bytes)
  19. `accessList` (Optional)

#### Signing Hash for Type 4 Transactions
When generating a signature, the SDK computes the hash to sign by omitting the `senderValidationData` field and stripping signatures from authorization tuples:
```typescript
const hash = keccak256(concat(["0x04", rlpEncode(fieldsExceptValidationData)]));
```

---

## 3. Validation Schemes

Account Abstraction decouples signature verification from the protocol layer. Each smart account uses a validation contract defined by a **Validation Scheme**. 

The SDK exports the `ValidationScheme` interface (`src.ts/schemes/validation-scheme.ts`) and provides five built-in schemes matching ArmChain's genesis factories:

| Validation Scheme | Description | Factory Address | Default Validation Gas | Initialization Data (`getOwnerData`) |
|-------------------|-------------|-----------------|------------------------|------------------------------------|
| **`MLDSAScheme`** | Lattice-based post-quantum signature (Dilithium) | `0x77A1` | `1,500,000` | `abi.encode(bytes pubKey)` |
| **`PasskeyScheme`** | WebAuthn P-256 Passkeys (TouchID / FaceID) | `0x77A0` | `20,000` | `abi.encode(uint256 x, uint256 y, bytes32 rpIdHash)` |
| **`HybridScheme`** | Dual signatures (ECDSA + ML-DSA) | `0x77A2` | `420,000` | `abi.encode(address ecdsa, bytes mldsaPubKey)` |
| **`GuardianScheme`**| Multi-signature validation (Primary + Guardians) | `0x77A3` | `150,000` | `abi.encode(address primary, address[] guardians, uint256 threshold)` |
| **`SLHDSAScheme`** | Stateless hash-based signatures | `0x77A4` | `500,000` | *Custom hash parameters* |

### System Infrastructure Contracts
- **`FactoryRegistry` (`0x7702`)**: Tracks valid smart account factories.
- **`Foundation Paymaster` (`0x7703`)**: A system-sponsored paymaster used *exclusively* for deploying counterfactual smart accounts for the first time.

---

## 4. SmartAccountWallet

`SmartAccountWallet` is a drop-in replacement for the standard EOA `Wallet` class. It manages account addresses, detects deployment status, signs validation payloads, and broadcasts Type 4 transactions.

### Counterfactual Address Derivation
The smart account address is derived locally using `CREATE2` based on:
1. The Factory address (e.g. `0x77A1` for ML-DSA)
2. The user salt (default: `1`)
3. The owner configuration data (`getOwnerData()`)

This allows developers to obtain a stable address before deploying the wallet on-chain.

### Auto-Deployment & Paymaster Model
The gas strategy for `SmartAccountWallet` is divided into two phases:
1. **Deployment Phase**: Before any transactions are sent, the contract has no code. The first transaction automatically populates the `deployer`, `deployerData`, and sets the `paymaster` to `0x7703` (Foundation Paymaster). The Foundation Paymaster sponsors the deployment gas.
2. **Post-Deployment Phase**: Once the contract is deployed on-chain, it has code. Subsequent transactions **must** be self-paid (paymaster set to `0x00...00`). The developer must fund the counterfactual address with ARM token beforehand. 

> [!WARNING]
> Attempting to use the `FoundationPaymaster` (`0x7703`) for transactions after the wallet is already deployed will result in a pool simulation rejection: `ROLE_PAYMASTER_VALIDATION did not ACCEPT_ROLE`.

---

## 5. Developer Code Examples

Here is a complete, end-to-end integration workflow for creating, deploying, funding, and interacting with a Smart Account using `MLDSAScheme`:

### End-to-End Smart Wallet Workflow

```typescript
import { JsonRpcProvider, Wallet, parseEther, Interface } from "@armchain-ethersv6/ethers";
import { SmartAccountWallet } from "@armchain-ethersv6/ethers";
import { MLDSAScheme } from "@armchain-ethersv6/ethers";

// 1. Initialize the Provider and validation scheme
const provider = new JsonRpcProvider("http://localhost:4000");
const MLDSA_PRIVATE_KEY_HEX = "0x..."; // 2,560-byte private key (or seed)
const scheme = await MLDSAScheme.initialize(MLDSA_PRIVATE_KEY_HEX);

// Recommended gas overrides for fakenet / devnet environment
const gasOverrides = {
  senderValidationGas: 9_850_000n,
  senderExecutionGas: 300_000n,
  paymasterValidationGas: 10_000n,
  paymasterPostOpGas: 10_000n,
};

// 2. Setup first-time deployment (Uses Foundation Paymaster by default)
const deployingWallet = new SmartAccountWallet(scheme, provider, undefined, undefined, {
  userSalt: 1n,
  gasOverrides: gasOverrides
});

const smartAccountAddress = await deployingWallet.getAddress();
console.log("Smart Account Counterfactual Address:", smartAccountAddress);

const isDeployed = (await provider.getCode(smartAccountAddress)) !== "0x";
console.log("Is smart account deployed on-chain?", isDeployed);

if (!isDeployed) {
  console.log("Deploying smart account and executing transfer sponsored by Foundation Paymaster...");
  const deployTx = await deployingWallet.sendTransaction({
    to: "0x000000000000000000000000000000000000dEaD",
    value: parseEther("0.001"),
  });
  const deployReceipt = await deployTx.wait();
  console.log("Deployment Tx Hash:", deployTx.hash, "Status:", deployReceipt.status);
}

// 3. Switch to Self-Paid Wallet for subsequent transactions
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const selfPaidWallet = new SmartAccountWallet(scheme, provider, ZERO_ADDRESS, "0x", {
  userSalt: 1n,
  gasOverrides: gasOverrides
});

// 4. Fund the Smart Account from an EOA
// (Required because self-paid transactions require the smart account to hold a balance)
const eoaFunder = new Wallet(MLDSA_PRIVATE_KEY_HEX, provider);
console.log("Funding smart account from EOA...");
const fundTx = await eoaFunder.sendTransaction({
  to: smartAccountAddress,
  value: parseEther("0.05")
});
await fundTx.wait();
console.log("Funding confirmed.");

// 5. Send a self-paid transaction
console.log("Executing self-paid transaction...");
const selfPaidTx = await selfPaidWallet.sendTransaction({
  to: "0x000000000000000000000000000000000000dEaD",
  value: parseEther("0.001")
});
const selfPaidReceipt = await selfPaidTx.wait();
console.log("Self-paid Tx Hash:", selfPaidTx.hash, "Status:", selfPaidReceipt.status);
```

### Batch Transactions (`sendCalls`)
One major advantage of Account Abstraction is the ability to batch multiple operations into a single atomic execution. You can do this via the `sendCalls` method:

```typescript
const erc20Interface = new Interface([
  "function approve(address spender, uint256 amount)"
]);

const tokenAddress = "0xTokenAddress...";
const spenderAddress = "0xSpenderAddress...";
const dexAddress = "0xDexAddress...";
const swapCalldata = "0x..."; // Encoded swap function call

console.log("Sending atomic batch (Approve + Swap)...");
const batchTx = await selfPaidWallet.sendCalls([
  {
    to: tokenAddress,
    data: erc20Interface.encodeFunctionData("approve", [spenderAddress, parseEther("100")])
  },
  {
    to: dexAddress,
    data: swapCalldata
  }
]);

const batchReceipt = await batchTx.wait();
console.log("Batch Tx Hash:", batchTx.hash, "Status:", batchReceipt.status);
```

---

## 6. Implementing a Custom Validation Scheme

To implement custom validation (e.g. multi-factor authentication, TOTP, session keys), create a class that implements the `ValidationScheme` interface:

```typescript
import { ValidationScheme } from "@armchain-ethersv6/ethers";
import { getBytes, Uint8Array } from "@armchain-ethersv6/ethers";

export class CustomValidationScheme implements ValidationScheme {
  // Address of your custom factory contract
  readonly factoryAddress = "0xYourCustomFactoryAddress";
  
  // High default gas validation due to custom verify execution overhead
  readonly defaultValidationGas = 300_000n;

  private ownerData: Uint8Array;
  private signingKey: any;

  constructor(ownerData: Uint8Array, signingKey: any) {
    this.ownerData = ownerData;
    this.signingKey = signingKey;
  }

  // Returns configuration parameters passed to the factory during CREATE2 deployment
  async getOwnerData(): Promise<string> {
    return this.ownerData;
  }

  // Signs the Type 4 transaction signing hash (keccak256 of transaction)
  async sign(txHashBytes: Uint8Array): Promise<string> {
    // Generate signature payload compatible with custom contract's validation logic
    const signature = await this.signingKey.sign(txHashBytes);
    return signature;
  }
}
```
Deploy the factory contract, register it with the `FactoryRegistry` (`0x7702`), and initialize your `SmartAccountWallet` using the new scheme:
```typescript
const customScheme = new CustomValidationScheme(ownerBytes, signingKey);
const wallet = new SmartAccountWallet(customScheme, provider);
```

---

## 7. JSON-RPC Formatting Quirks

When querying Account Abstraction transactions via `eth_getTransactionByHash` or `eth_getTransactionReceipt`, the returned JSON objects differ from standard transactions in several ways:

1. **`to` is `null`**: In Type 4 transactions, the execution target exists inside the nested `senderExecutionData` field rather than the top-level envelope. The node returns `to: null` in the RPC response.
2. **`signature` / `v`/`r`/`s` are `null`**: Validation data is scheme-specific and resides inside the `senderValidationData` field. Standard Ethers uses a PQC-aware formatter (`src.ts/providers/format.ts`) that handles these variations:
   - For Type 0/1/2: returns standard `v`, `r`, `s` signatures.
   - For Type 3: parses `signature` as a raw 3732-byte PQC blob.
   - For Type 4: sets signature to `null` to bypass standard ECDSA recovery.

---

## 8. Gas Management & limits

Type 4 transactions carry four individual gas fields:
- **`senderValidationGas`**: Covers smart account verification, factory deployment runtime, and precompile checks. ML-DSA precompile calls require up to 9.5M gas.
- **`senderExecutionGas`**: Covers executing the actual transaction calls.
- **`paymasterValidationGas`**: Covers the validation check on the paymaster contract.
- **`paymasterPostOpGas`**: Covers any post-execution actions the paymaster runs.

### Gas Cap Warnings
- The local fakenet validator enforces a block/event gas cap of **`10,028,000`**.
- Keep `senderValidationGas` at or below **`9,850,000`** to avoid exceeding block limits.
- If execution reverts, increase `senderExecutionGas` (default: 120,000, recommended for complex calls: 300,000+).
