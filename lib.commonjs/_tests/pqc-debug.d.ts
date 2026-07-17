/**
 *  PQC Debug Functions - Individual test functions for debugging
 *  Each function corresponds to one unit test from test-pqc-refactor.ts
 */
export declare function testCreateSigningKeyWithValidMLDSAKey(): Promise<void>;
export declare function testRejectInvalidPrivateKeySizes(): void;
export declare function testGenerateValidSignatures(): Promise<void>;
export declare function testComputeCorrectAddresses(): void;
export declare function testRecoverPublicKeyFromSignature(): Promise<void>;
export declare function testGenerateRandomKeys(): void;
export declare function testCreateSignatureFromPQCSignatureBlob(): Promise<void>;
export declare function testVerifySignaturesCorrectly(): Promise<void>;
export declare function testCreatePQCTransaction(): void;
export declare function testRejectNonPQCTransactionTypes(): void;
export declare function testSerializeAndDeserializePQCTransactions(): void;
export declare function testRejectLegacyTransactionFormats(): void;
export declare function testHandlePQCAddressRecovery(): Promise<void>;
export declare function testCreateHDWalletFromMnemonic(): void;
export declare function testUseCorrectArmchainCoinType(): void;
export declare function testDeriveHardenedChildAccounts(): void;
export declare function testRejectNonHardenedDerivation(): void;
export declare function runAllTests(): Promise<void>;
//# sourceMappingURL=pqc-debug.d.ts.map