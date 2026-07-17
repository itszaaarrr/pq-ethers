# PQC Debug Functions

This directory contains debug-friendly TypeScript functions for testing PQC (Post-Quantum Cryptography) functionality. Each function corresponds to one unit test from the original Mocha test suite.

## Files

- `pqc-debug.ts` - Individual test functions for debugging
- `run-pqc-debug.ts` - Runner script with different test categories
- `test-pqc-refactor.ts` - Original Mocha test file (for reference)

## Usage

### 1. Run Individual Functions

You can import and run individual test functions:

```typescript
import { testCreateSigningKeyWithValidMLDSAKey } from "./pqc-debug.js";

// Run a single test
await testCreateSigningKeyWithValidMLDSAKey();
```

### 2. Run All Tests

```typescript
import { runAllTests } from "./run-pqc-debug.js";

// Run all tests
await runAllTests();
```

### 3. Run Test Categories

```typescript
import { 
    runSigningKeyTests, 
    runTransactionTests, 
    runHDWalletTests 
} from "./run-pqc-debug.js";

// Run specific categories
await runSigningKeyTests();
await runTransactionTests();
await runHDWalletTests();
```

### 4. Command Line Usage

After building the project, you can run:

```bash
# Run all tests
node lib.esm/_tests/run-pqc-debug.js

# Run specific categories
node lib.esm/_tests/run-pqc-debug.js signingkey
node lib.esm/_tests/run-pqc-debug.js transaction
node lib.esm/_tests/run-pqc-debug.js hdwallet
node lib.esm/_tests/run-pqc-debug.js individual
```

## Debugging

Each function includes:
- Clear console output with test names
- Detailed error messages
- Stack traces for failures
- Individual assertions that can be stepped through

## Test Functions

### SigningKey Tests
- `testCreateSigningKeyWithValidMLDSAKey()` - Create SigningKey with valid ML-DSA private key
- `testRejectInvalidPrivateKeySizes()` - Reject invalid private key sizes
- `testGenerateValidSignatures()` - Generate valid signatures
- `testRejectInvalidDigestLengths()` - Reject invalid digest lengths
- `testComputeCorrectAddresses()` - Compute correct addresses
- `testRecoverPublicKeyFromSignature()` - Recover public key from signature
- `testGenerateRandomKeys()` - Generate random keys

### Signature Tests
- `testCreateSignatureFromPQCSignatureBlob()` - Create signature from PQC signature blob
- `testRejectInvalidSignatureBlobSizes()` - Reject invalid signature blob sizes
- `testVerifySignaturesCorrectly()` - Verify signatures correctly

### Transaction Tests
- `testCreatePQCTransaction()` - Create PQC transaction (type 3)
- `testRejectNonPQCTransactionTypes()` - Reject non-PQC transaction types
- `testSerializeAndDeserializePQCTransactions()` - Serialize and deserialize PQC transactions
- `testRejectLegacyTransactionFormats()` - Reject legacy transaction formats
- `testHandlePQCAddressRecovery()` - Handle PQC address recovery

### HDWallet Tests
- `testCreateHDWalletFromMnemonic()` - Create HD wallet from mnemonic
- `testUseCorrectArmchainCoinType()` - Use correct Armchain coin type (65536)
- `testDeriveHardenedChildAccounts()` - Derive hardened child accounts
- `testRejectNonHardenedDerivation()` - Reject non-hardened derivation

## Building and Running

1. Build the project:
   ```bash
   npm run build
   ```

2. Run the debug functions:
   ```bash
   node lib.esm/_tests/run-pqc-debug.js
   ```

## Notes 

- All functions use proper ML-DSA44 key generation with `ml_dsa44.keygen(randomBytes(32)).secretKey`
- Functions include proper error handling and detailed logging
- Each function can be run independently for focused debugging
- The original Mocha test structure is preserved for reference