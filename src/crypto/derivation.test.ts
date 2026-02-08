/**
 * Tests for HD key derivation functions
 */

import { describe, it, expect } from 'vitest';
import { 
  deriveAccounts, 
  generateEVMAddress, 
  isValidDerivationPath, 
  parseDerivationPath,
  DEFAULT_DERIVATION_PATH 
} from './derivation';

describe('HD Key Derivation', () => {
  const testMnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

  describe('deriveAccounts', () => {
    it('should derive accounts from a valid mnemonic', async () => {
      const accounts = await deriveAccounts(testMnemonic);
      
      expect(accounts).toHaveLength(1);
      expect(accounts[0]).toMatchObject({
        index: 0,
        address: expect.stringMatching(/^0x[a-fA-F0-9]{40}$/),
        publicKey: expect.stringMatching(/^[a-fA-F0-9]{66}$/),
        privateKey: expect.stringMatching(/^[a-fA-F0-9]{64}$/),
        derivationPath: `${DEFAULT_DERIVATION_PATH}/0`
      });
    });

    it('should derive multiple accounts', async () => {
      const accounts = await deriveAccounts(testMnemonic, '', DEFAULT_DERIVATION_PATH, 3);
      
      expect(accounts).toHaveLength(3);
      accounts.forEach((account, index) => {
        expect(account.index).toBe(index);
        expect(account.derivationPath).toBe(`${DEFAULT_DERIVATION_PATH}/${index}`);
        expect(account.address).toMatch(/^0x[a-fA-F0-9]{40}$/);
      });

      // All accounts should have different addresses
      const addresses = accounts.map(a => a.address);
      const uniqueAddresses = new Set(addresses);
      expect(uniqueAddresses.size).toBe(3);
    });

    it('should be deterministic for same inputs', async () => {
      const accounts1 = await deriveAccounts(testMnemonic);
      const accounts2 = await deriveAccounts(testMnemonic);
      
      expect(accounts1[0]).toEqual(accounts2[0]);
    });

    it('should handle BIP39 passphrase', async () => {
      const accountsWithoutPassphrase = await deriveAccounts(testMnemonic);
      const accountsWithPassphrase = await deriveAccounts(testMnemonic, 'test-passphrase');
      
      // Different passphrase should produce different accounts
      expect(accountsWithoutPassphrase[0].address).not.toBe(accountsWithPassphrase[0].address);
    });

    it('should handle custom derivation paths', async () => {
      const customPath = "m/44'/60'/1'/0";
      const accounts = await deriveAccounts(testMnemonic, '', customPath);
      
      expect(accounts[0].derivationPath).toBe(`${customPath}/0`);
    });

    it('should reject invalid inputs', async () => {
      await expect(deriveAccounts('')).rejects.toThrow('Invalid mnemonic');
      await expect(deriveAccounts(testMnemonic, '', DEFAULT_DERIVATION_PATH, 0)).rejects.toThrow('Invalid count');
      await expect(deriveAccounts(testMnemonic, '', DEFAULT_DERIVATION_PATH, 101)).rejects.toThrow('Invalid count');
      await expect(deriveAccounts(testMnemonic, '', 'invalid-path')).rejects.toThrow('Invalid derivation path');
    });
  });

  describe('generateEVMAddress', () => {
    it('should generate valid EVM addresses from public keys', () => {
      // Use a valid compressed public key (this is a real secp256k1 point)
      const compressedPubKey = new Uint8Array([
        0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98
      ]);

      const address = generateEVMAddress(compressedPubKey);
      expect(address).toMatch(/^0x[a-fA-F0-9]{40}$/);
    });

    it('should handle compressed public keys', () => {
      // Use a valid compressed public key
      const compressedKey = new Uint8Array([
        0x03, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b,
        0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98
      ]);

      // Should work without throwing
      expect(() => generateEVMAddress(compressedKey)).not.toThrow();
      const address = generateEVMAddress(compressedKey);
      expect(address).toMatch(/^0x[a-fA-F0-9]{40}$/);
    });

    it('should reject invalid public key lengths', () => {
      const invalidKey = new Uint8Array(32); // Wrong length
      expect(() => generateEVMAddress(invalidKey)).toThrow('Invalid public key length');
    });
  });

  describe('isValidDerivationPath', () => {
    it('should validate correct derivation paths', () => {
      const validPaths = [
        "m/44'/60'/0'/0",
        "m/44'/60'/0'/0/0",
        "m/0",
        "m/0/1/2",
        "m/44'/60'/0'"
      ];

      validPaths.forEach(path => {
        expect(isValidDerivationPath(path)).toBe(true);
      });
    });

    it('should reject invalid derivation paths', () => {
      const invalidPaths = [
        '',
        'invalid',
        '44/60/0/0', // missing 'm'
        'm/-1', // negative number
        'm/2147483648' // too large number
      ];

      invalidPaths.forEach(path => {
        expect(isValidDerivationPath(path)).toBe(false);
      });
    });
  });

  describe('parseDerivationPath', () => {
    it('should parse BIP44 paths correctly', () => {
      const parsed = parseDerivationPath("m/44'/60'/0'/0/5");
      
      expect(parsed).toEqual({
        purpose: 44,
        coinType: 60,
        account: 0,
        change: 0,
        addressIndex: 5
      });
    });

    it('should handle partial paths', () => {
      const parsed = parseDerivationPath("m/44'/60'");
      
      expect(parsed).toEqual({
        purpose: 44,
        coinType: 60
      });
    });

    it('should throw for invalid paths', () => {
      expect(() => parseDerivationPath('invalid')).toThrow('Invalid derivation path');
    });
  });
});