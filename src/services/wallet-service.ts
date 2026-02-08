/**
 * Wallet service for session management and account derivation orchestration.
 */

import type { EVMAccount, WalletSession } from '../types/wallet';
import { walletGenerator } from '../crypto/wallet-generator';
import { generateMnemonicFromEntropy } from '../crypto/mnemonic';
import { DEFAULT_DERIVATION_PATH, generateEVMAddress, isValidDerivationPath } from '../crypto/derivation';
import { SecurityService } from './security-service';
import * as secp256k1 from '@noble/secp256k1';
import { sha256 } from '@noble/hashes/sha2.js';

export class WalletService {
  private session: WalletSession;
  private securityService: SecurityService;
  private autoLockTimeoutMs: number;

  constructor(
    securityService: SecurityService = new SecurityService(),
    autoLockTimeoutMs: number = 3 * 60 * 1000
  ) {
    this.securityService = securityService;
    this.autoLockTimeoutMs = autoLockTimeoutMs;
    this.session = this.createEmptySession();
  }

  getSession(): WalletSession {
    return {
      ...this.session,
      accounts: [...this.session.accounts]
    };
  }

  isLocked(): boolean {
    return this.session.isLocked;
  }

  setAutoLockTimeout(timeoutMs: number): void {
    this.autoLockTimeoutMs = timeoutMs;
    this.securityService.setAutoLockTimeout(timeoutMs);
  }

  async generateNewWallet(
    entropyBits: 128 | 160 | 192 | 224 | 256,
    passphrase: string = '',
    pathBase: string = DEFAULT_DERIVATION_PATH,
    count: number = 1
  ): Promise<WalletSession> {
    const mnemonic = walletGenerator.generateMnemonic(entropyBits);
    return this.restoreFromMnemonic(mnemonic, passphrase, pathBase, count);
  }

  async generateNewWalletWithExtraEntropy(
    entropyBits: 128 | 160 | 192 | 224 | 256,
    extraEntropy: string,
    passphrase: string = '',
    pathBase: string = DEFAULT_DERIVATION_PATH,
    count: number = 1
  ): Promise<WalletSession> {
    const entropyBytes = crypto.getRandomValues(new Uint8Array(entropyBits / 8));
    if (extraEntropy.trim().length > 0) {
      const extraBytes = sha256(new TextEncoder().encode(extraEntropy));
      for (let i = 0; i < entropyBytes.length; i++) {
        entropyBytes[i] ^= extraBytes[i % extraBytes.length];
      }
    }
    const mnemonic = generateMnemonicFromEntropy(entropyBytes);
    return this.restoreFromMnemonic(mnemonic, passphrase, pathBase, count);
  }

  async restoreFromMnemonic(
    mnemonic: string,
    passphrase: string = '',
    pathBase: string = DEFAULT_DERIVATION_PATH,
    count: number = 1
  ): Promise<WalletSession> {
    if (!walletGenerator.validateMnemonic(mnemonic)) {
      throw new Error('Invalid mnemonic: checksum verification failed');
    }
    if (!isValidDerivationPath(pathBase)) {
      throw new Error(`Invalid derivation path: ${pathBase}`);
    }

    const accounts = await walletGenerator.deriveAccounts(mnemonic, passphrase, pathBase, count);

    this.session = {
      mnemonic,
      bip39Passphrase: passphrase,
      accounts,
      derivationPath: pathBase,
      isLocked: false,
      lastActivity: Date.now()
    };

    this.securityService.setAutoLockTimeout(this.autoLockTimeoutMs);
    this.securityService.startAutoLock(() => this.lockSession());

    return this.getSession();
  }

  async deriveAccounts(count: number): Promise<EVMAccount[]> {
    this.assertUnlocked();
    const mnemonic = this.session.mnemonic;

    if (!mnemonic) {
      throw new Error('No mnemonic loaded in session');
    }

    const accounts = await walletGenerator.deriveAccounts(
      mnemonic,
      this.session.bip39Passphrase || '',
      this.session.derivationPath,
      count
    );

    this.session.accounts = accounts;
    this.touch();
    return [...accounts];
  }

  loadFromPrivateKey(
    privateKey: string,
    address?: string,
    pathBase: string = DEFAULT_DERIVATION_PATH
  ): WalletSession {
    const normalized = privateKey.startsWith('0x') ? privateKey.slice(2) : privateKey;
    const keyBytes = hexToBytes(normalized);
    const publicKey = secp256k1.getPublicKey(keyBytes, true);
    const derivedAddress = address ?? generateEVMAddress(publicKey);

    this.session = {
      mnemonic: undefined,
      bip39Passphrase: undefined,
      accounts: [
        {
          index: 0,
          address: derivedAddress,
          publicKey: bytesToHex(publicKey),
          privateKey: privateKey.startsWith('0x') ? privateKey : `0x${privateKey}`,
          derivationPath: `${pathBase}/0`
        }
      ],
      derivationPath: pathBase,
      isLocked: false,
      lastActivity: Date.now()
    };

    this.securityService.setAutoLockTimeout(this.autoLockTimeoutMs);
    this.securityService.startAutoLock(() => this.lockSession());

    return this.getSession();
  }

  updateDerivationPath(pathBase: string): void {
    if (!isValidDerivationPath(pathBase)) {
      throw new Error(`Invalid derivation path: ${pathBase}`);
    }
    this.session.derivationPath = pathBase;
    this.touch();
  }

  lockSession(): void {
    this.wipeSessionData();
    this.session = {
      ...this.createEmptySession(),
      isLocked: true,
      lastActivity: Date.now()
    };
    this.securityService.stopAllTimers();
  }

  wipeSession(): void {
    this.wipeSessionData();
    this.session = this.createEmptySession();
    this.securityService.stopAllTimers();
  }

  recordActivity(): void {
    this.touch();
  }

  private assertUnlocked(): void {
    if (this.session.isLocked) {
      throw new Error('Session is locked');
    }
  }

  private touch(): void {
    if (this.session.isLocked) {
      return;
    }
    this.session.lastActivity = Date.now();
    this.securityService.recordActivity();
  }

  private createEmptySession(): WalletSession {
    return {
      mnemonic: undefined,
      bip39Passphrase: undefined,
      accounts: [],
      derivationPath: DEFAULT_DERIVATION_PATH,
      isLocked: true,
      lastActivity: Date.now()
    };
  }

  private wipeSessionData(): void {
    this.securityService.wipeObjectStrings(this.session, ['mnemonic', 'bip39Passphrase']);
    for (const account of this.session.accounts) {
      if (typeof account.privateKey === 'string') {
        account.privateKey = '';
      }
      if (typeof account.publicKey === 'string') {
        account.publicKey = '';
      }
    }
    this.session.accounts.length = 0;
  }
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}
