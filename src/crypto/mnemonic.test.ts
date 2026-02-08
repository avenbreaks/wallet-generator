/**
 * Tests for BIP39 mnemonic generation and validation
 */

import { describe, it, expect } from 'vitest';
import { generateMnemonic, validateMnemonic, getWordCount, getEntropySize, ENTROPY_TO_WORDS } from './mnemonic';

describe('Mnemonic Generation and Validation', () => {
  describe('generateMnemonic', () => {
    it('should generate valid mnemonics for all supported entropy sizes', () => {
      const entropySizes = [128, 160, 192, 224, 256] as const;
      
      entropySizes.forEach(entropyBits => {
        const mnemonic = generateMnemonic(entropyBits);
        
        // Should be a non-empty string
        expect(mnemonic).toBeTruthy();
        expect(typeof mnemonic).toBe('string');
        
        // Should have correct word count
        const wordCount = mnemonic.split(' ').length;
        expect(wordCount).toBe(ENTROPY_TO_WORDS[entropyBits]);
        
        // Should be valid according to BIP39
        expect(validateMnemonic(mnemonic)).toBe(true);
      });
    });

    it('should generate different mnemonics on each call', () => {
      const mnemonic1 = generateMnemonic(128);
      const mnemonic2 = generateMnemonic(128);
      
      expect(mnemonic1).not.toBe(mnemonic2);
    });

    it('should throw error for invalid entropy sizes', () => {
      expect(() => generateMnemonic(64 as any)).toThrow('Invalid entropy size');
      expect(() => generateMnemonic(512 as any)).toThrow('Invalid entropy size');
    });
  });

  describe('validateMnemonic', () => {
    it('should validate correct mnemonics', () => {
      // Known valid test vectors
      const validMnemonics = [
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
        'legal winner thank year wave sausage worth useful legal winner thank yellow',
        'letter advice cage absurd amount doctor acoustic avoid letter advice cage above'
      ];

      validMnemonics.forEach(mnemonic => {
        expect(validateMnemonic(mnemonic)).toBe(true);
      });
    });

    it('should reject invalid mnemonics', () => {
      const invalidMnemonics = [
        '', // empty
        'invalid mnemonic phrase', // invalid words
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon', // wrong checksum
        'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon', // wrong length
      ];

      invalidMnemonics.forEach(mnemonic => {
        expect(validateMnemonic(mnemonic)).toBe(false);
      });
    });

    it('should handle whitespace normalization', () => {
      const mnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
      
      // Should handle extra spaces
      expect(validateMnemonic(`  ${mnemonic}  `)).toBe(true);
      expect(validateMnemonic(mnemonic.replace(/ /g, '  '))).toBe(true);
    });

    it('should reject non-string inputs', () => {
      expect(validateMnemonic(null as any)).toBe(false);
      expect(validateMnemonic(undefined as any)).toBe(false);
      expect(validateMnemonic(123 as any)).toBe(false);
    });
  });

  describe('utility functions', () => {
    it('should return correct word counts for entropy sizes', () => {
      expect(getWordCount(128)).toBe(12);
      expect(getWordCount(160)).toBe(15);
      expect(getWordCount(192)).toBe(18);
      expect(getWordCount(224)).toBe(21);
      expect(getWordCount(256)).toBe(24);
    });

    it('should return correct entropy sizes for word counts', () => {
      expect(getEntropySize(12)).toBe(128);
      expect(getEntropySize(15)).toBe(160);
      expect(getEntropySize(18)).toBe(192);
      expect(getEntropySize(21)).toBe(224);
      expect(getEntropySize(24)).toBe(256);
      expect(getEntropySize(10)).toBe(null);
    });
  });
});