/**
 * BIP39 Mnemonic Generation and Validation
 * Implements secure mnemonic generation and validation with checksum verification
 */

import {
  generateMnemonic as generateBIP39,
  validateMnemonic as validateBIP39,
  entropyToMnemonic
} from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';

/**
 * Supported entropy sizes in bits
 */
export type EntropySize = 128 | 160 | 192 | 224 | 256;

/**
 * Mapping of entropy size to expected word count
 */
export const ENTROPY_TO_WORDS: Record<EntropySize, number> = {
  128: 12,  // 128 bits = 12 words
  160: 15,  // 160 bits = 15 words
  192: 18,  // 192 bits = 18 words
  224: 21,  // 224 bits = 21 words
  256: 24,  // 256 bits = 24 words
};

/**
 * Generate a cryptographically secure BIP39 mnemonic
 * @param entropyBits - Entropy size in bits (128, 160, 192, 224, or 256)
 * @returns BIP39 mnemonic phrase
 */
export function generateMnemonic(entropyBits: EntropySize): string {
  // Validate entropy size
  if (!Object.keys(ENTROPY_TO_WORDS).includes(entropyBits.toString())) {
    throw new Error(`Invalid entropy size: ${entropyBits}. Must be one of: 128, 160, 192, 224, 256`);
  }

  // Generate mnemonic using @scure/bip39
  const mnemonic = generateBIP39(wordlist, entropyBits);
  
  // Verify the generated mnemonic has the expected word count
  const wordCount = mnemonic.split(' ').length;
  const expectedWordCount = ENTROPY_TO_WORDS[entropyBits];
  
  if (wordCount !== expectedWordCount) {
    throw new Error(`Generated mnemonic has ${wordCount} words, expected ${expectedWordCount}`);
  }

  return mnemonic;
}

/**
 * Generate a BIP39 mnemonic from explicit entropy bytes.
 */
export function generateMnemonicFromEntropy(entropy: Uint8Array): string {
  if (!(entropy instanceof Uint8Array)) {
    throw new Error('Entropy must be a Uint8Array');
  }
  const entropyBits = (entropy.length * 8) as EntropySize;
  if (!Object.keys(ENTROPY_TO_WORDS).includes(entropyBits.toString())) {
    throw new Error(`Invalid entropy length: ${entropy.length} bytes`);
  }
  return entropyToMnemonic(entropy, wordlist);
}

/**
 * Validate a BIP39 mnemonic phrase with checksum verification
 * @param mnemonic - The mnemonic phrase to validate
 * @returns true if valid, false otherwise
 */
export function validateMnemonic(mnemonic: string): boolean {
  if (!mnemonic || typeof mnemonic !== 'string') {
    return false;
  }

  // Trim and normalize whitespace
  const normalizedMnemonic = mnemonic.trim().replace(/\s+/g, ' ');
  
  // Check if empty after normalization
  if (!normalizedMnemonic) {
    return false;
  }

  // Validate using @scure/bip39 which includes checksum verification
  return validateBIP39(normalizedMnemonic, wordlist);
}

/**
 * Get the expected word count for a given entropy size
 * @param entropyBits - Entropy size in bits
 * @returns Expected number of words
 */
export function getWordCount(entropyBits: EntropySize): number {
  return ENTROPY_TO_WORDS[entropyBits];
}

/**
 * Get the entropy size from a mnemonic word count
 * @param wordCount - Number of words in the mnemonic
 * @returns Entropy size in bits, or null if invalid word count
 */
export function getEntropySize(wordCount: number): EntropySize | null {
  const entropySize = Object.entries(ENTROPY_TO_WORDS).find(([, count]) => count === wordCount)?.[0];
  return entropySize ? parseInt(entropySize) as EntropySize : null;
}
