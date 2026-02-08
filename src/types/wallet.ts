/**
 * Core data types for the Local Wallet Generator
 * Based on the design document specifications
 */

// Core wallet account interface
export interface EVMAccount {
  index: number;
  address: string;
  publicKey: string;
  privateKey: string;
  derivationPath: string;
}

// Wallet generation interface
export interface WalletGenerator {
  generateMnemonic(entropyBits: 128 | 160 | 192 | 224 | 256): string;
  validateMnemonic(mnemonic: string): boolean;
  deriveAccounts(
    mnemonic: string, 
    passphrase?: string, 
    pathBase?: string, 
    count?: number
  ): Promise<EVMAccount[]>;
}

// Encryption modes supported by the system
export type EncryptionMode = 
  | 'sodium-xchacha20poly1305' 
  | 'webcrypto-aesgcm' 
  | 'ethereum-v3';

// Wallet data structure for encryption/decryption
export interface WalletData {
  mnemonic?: string;
  privateKey?: string;
  bip39Passphrase?: string;
  pathBase: string;
  createdAt: number;
  notes?: string;
}

// Encrypted keystore structure
export interface EncryptedKeystore {
  app: string;
  version: number;
  evm: {
    pathBase: string;
    indexes: number[];
  };
  payload: {
    type: 'mnemonic' | 'privateKey';
  };
  crypto: {
    mode: EncryptionMode;
    kdf: KDFParams;
    cipher: CipherParams;
    aad?: Record<string, unknown>;
  };
}

// KDF parameter interfaces
export interface ScryptParams {
  name: 'scrypt';
  salt: string; // base64
  N: number;
  r: number;
  p: number;
  dkLen: number;
}

export interface PBKDF2Params {
  name: 'pbkdf2';
  salt: string; // base64
  iterations: number;
  hash: string;
  dkLen: number;
}

export type KDFParams = ScryptParams | PBKDF2Params;

// Cipher parameter interfaces
export interface SodiumCipherParams {
  name: 'xchacha20poly1305';
  nonce: string; // base64, 24 bytes
  ciphertext: string; // base64
}

export interface WebCryptoCipherParams {
  name: 'aes-256-gcm';
  iv: string; // base64, 12 bytes
  ciphertext: string; // base64
}

export interface EthereumV3CipherParams {
  name: 'aes-128-ctr';
  iv: string; // base64
  ciphertext: string; // base64
}

export type CipherParams = SodiumCipherParams | WebCryptoCipherParams | EthereumV3CipherParams;

// Encryption service interface
export interface EncryptionService {
  encrypt(data: WalletData, passphrase: string, mode: EncryptionMode): Promise<EncryptedKeystore>;
  decrypt(keystore: EncryptedKeystore, passphrase: string): Promise<WalletData>;
  getSupportedModes(): EncryptionMode[];
}

// Session state (in-memory only)
export interface WalletSession {
  mnemonic?: string;
  bip39Passphrase?: string;
  accounts: EVMAccount[];
  derivationPath: string;
  isLocked: boolean;
  lastActivity: number;
}

// Ethereum Keystore v3 format for compatibility
export interface EthereumV3ScryptParams {
  dklen: number;
  n: number;
  r: number;
  p: number;
  salt: string; // hex
}

export interface EthereumV3PBKDF2Params {
  dklen: number;
  c: number;
  prf: 'hmac-sha256';
  salt: string; // hex
}

export interface EthereumKeystoreV3 {
  version: 3;
  id: string;
  address: string;
  crypto: {
    ciphertext: string;
    cipherparams: { iv: string };
    cipher: 'aes-128-ctr';
    kdf: 'scrypt' | 'pbkdf2';
    kdfparams: EthereumV3ScryptParams | EthereumV3PBKDF2Params;
    mac: string;
  };
}

// Specific crypto parameter types for different encryption modes
export interface SodiumCryptoParams {
  mode: 'sodium-xchacha20poly1305';
  kdf: ScryptParams;
  cipher: SodiumCipherParams;
}

export interface WebCryptoCryptoParams {
  mode: 'webcrypto-aesgcm';
  kdf: PBKDF2Params;
  cipher: WebCryptoCipherParams;
}
