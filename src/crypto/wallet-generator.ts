/**
 * Wallet Generator Implementation
 * Implements the WalletGenerator interface with all required functionality
 */

import { generateMnemonic, validateMnemonic, type EntropySize } from './mnemonic';
import { deriveAccounts, DEFAULT_DERIVATION_PATH } from './derivation';
import type { WalletGenerator, EVMAccount } from '../types/wallet';

/**
 * Implementation of the WalletGenerator interface
 */
export class LocalWalletGenerator implements WalletGenerator {
  /**
   * Generate a cryptographically secure BIP39 mnemonic
   * @param entropyBits - Entropy size in bits (128, 160, 192, 224, or 256)
   * @returns BIP39 mnemonic phrase
   */
  generateMnemonic(entropyBits: 128 | 160 | 192 | 224 | 256): string {
    return generateMnemonic(entropyBits as EntropySize);
  }

  /**
   * Validate a BIP39 mnemonic phrase with checksum verification
   * @param mnemonic - The mnemonic phrase to validate
   * @returns true if valid, false otherwise
   */
  validateMnemonic(mnemonic: string): boolean {
    return validateMnemonic(mnemonic);
  }

  /**
   * Derive EVM accounts from a BIP39 mnemonic
   * @param mnemonic - BIP39 mnemonic phrase
   * @param passphrase - Optional BIP39 passphrase (25th word)
   * @param pathBase - Base derivation path (default: m/44'/60'/0'/0)
   * @param count - Number of accounts to derive (default: 1)
   * @returns Array of derived EVM accounts
   */
  async deriveAccounts(
    mnemonic: string,
    passphrase?: string,
    pathBase?: string,
    count?: number
  ): Promise<EVMAccount[]> {
    return deriveAccounts(
      mnemonic,
      passphrase || '',
      pathBase || DEFAULT_DERIVATION_PATH,
      count || 1
    );
  }
}

/**
 * Default wallet generator instance
 */
export const walletGenerator = new LocalWalletGenerator();