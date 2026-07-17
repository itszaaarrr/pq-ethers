# ArmChain Ethers v6 SDK — AA Guide
**Branch**: `kz/feat/aa-support` | **Last updated**: July 7, 2026

This is the single reference doc for the `armchain-ethersv6` AA branch. The SDK is a fork of ethers.js v6, extended for ArmChain's native AA and post-quantum signature schemes.

---

## 1. What's New in This Branch

This branch adds full client-side support for ArmChain's native Account Abstraction (EIP-7701). Key additions:

| Module | What It Does |
|---|---|
| `src.ts/schemes/` | Five validation scheme implementations (see §3) |
| `src.ts/transaction/aa-transaction.ts` | Type `0x04` tx RLP serialization, hash, and parsing |
| `src.ts/transaction/aa-strategy.ts` | High-level builder that constructs + submits AA txs |
| `src.ts/wallet/smart-account-wallet.ts` | Drop-in replacement for EOA wallet — handles deploy + execute |
| `src.ts/providers/format.ts` | Updated to parse AA RPC responses (type `0x04` has no ECDSA sig) |

---

## 2. Smart Account Wallet

`SmartAccountWallet` is the main entry point. Usage:

```ts
import { JsonRpcProvider } from "ethers";
import { SmartAccountWallet } from "./wallet/smart-account-wallet.js";
import { MLDSAScheme } from "./schemes/mldsa-scheme.js";

const provider = new JsonRpcProvider("http://localhost:4000");
const scheme   = await MLDSAScheme.initialize(privateKeyHex);
const wallet   = new SmartAccountWallet(scheme, provider);

// First call auto-deploys via FoundationPaymaster (0x7703)
const receipt = await wallet.sendTransaction({ to: "0xRecipient", value: parseEther("0.01") });
```

- First `sendTransaction()` uses `FoundationPaymaster` for gas (free deployment)
- After the account exists on-chain, subsequent txs are **self-paid** — do not keep using `0x7703` or pool simulation will reject with `ROLE_PAYMASTER_VALIDATION did not ACCEPT_ROLE`

---

## 3. Validation Schemes

Each scheme implements the `ValidationScheme` interface: `factoryAddress`, `getOwnerData()`, `sign(txHashBytes)`, `defaultValidationGas`.

| Scheme | File | Factory | Validation Gas | Owner Data |
|---|---|---|---|---|
| **ML-DSA** | `mldsa-scheme.ts` | `0x77A1` | 400,000 | `abi.encode(bytes pubKey)` |
| **Passkey** | `passkey-scheme.ts` | `0x77A0` | 20,000 | `abi.encode(uint256 x, uint256 y, bytes32 rpIdHash)` |
| **Hybrid** | `hybrid-scheme.ts` | `0x77A2` | 420,000 | `abi.encode(address ecdsa, bytes mldsaPubKey)` |
| **Guardian** | `guardian-scheme.ts` | `0x77A3` | *measured* | `abi.encode(address primary, address[] guardians, uint256 threshold)` |
| **SLH-DSA** | `slhdsa-scheme.ts` | `0x77A4` | 500,000 | *custom* |

> Gas limits are high because PQC precompile calls (especially ML-DSA) are expensive. These are appropriate for the current devnet/fakenet configuration.

---

## 4. RPC Response Parsing

`src.ts/providers/format.ts` handles differences in what the node returns per tx type:

- **Type 0/1/2 (Legacy / EIP-2930 / EIP-1559)**: now correctly expose `v`, `r`, `s` in JSON — parsed via `Signature.from(value)`
- **Type 3 (PQC)**: `value.signature` is a raw byte blob, parsed separately
- **Type 4 (AA)**: `signature` is set to `null` explicitly — no top-level sig

---

## 5. Test Scripts

Integration tests are standalone scripts, not Mocha unit tests. Run against a live node:

```bash
# Full AA deploy + execute test (ML-DSA)
ARMCHAIN_RPC=http://localhost:4000 \
PRIVATE_KEY=0x<mldsa-key> \
TARGET_ADDR=0x<recipient> \
npx ts-node --esm src.ts/_tests/test-aa-send.ts

# Sponsored AA test (Paymaster)
ARMCHAIN_RPC=http://localhost:4000 \
SPONSORED_PAYMASTER=0x7703 \
PRIVATE_KEY=0x<mldsa-key> \
npx ts-node --esm src.ts/_tests/test-aa-sponsored-alt.ts
```

> `AA_DEBUG_TRACE=1` enables `debug_traceTransaction(callTracer)` on failed txs if the RPC supports it.

Unit tests (Mocha) run with:
```bash
npm test
```

---

## 6. Known Fixes Applied

### ML-DSA private key size validation
`Wallet` constructor now enforces 2,560-byte ML-DSA keys. Test files using 32-byte fallback keys (`0x012345...`) were updated to use valid ML-DSA key literals or `Wallet.createRandom()`.

### Mocha conflict with standalone test scripts
`test-aa-send.ts` and `test-aa-sponsored-alt.ts` call `main()` at module level, which conflicted with Mocha's test runner. Gated the invocation with:
```ts
if (typeof describe === "undefined") {
    main().catch((err) => { console.error(err); process.exit(1); });
}
```

---

## 7. Build

```bash
npm run build          # builds both ESM and CJS outputs
npm run build:esm      # ESM only
npm run build:commonjs # CJS only
```

Output lands in `lib.esm/` and `lib.commonjs/`. Package name for publishing: `@armchain-ethersv6/ethers`.

---

## 8. Next Steps

- Run `test-aa-send.ts` against devnet once `armchain-client` devnet is up
- Validate all 5 wallet schemes against their on-chain Yul implementations
- Confirm HD derivation path for ML-DSA (BIP-44 coin type registration)
