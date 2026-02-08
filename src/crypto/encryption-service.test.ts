/**
 * Tests for the encryption service
 * Focuses on core functionality and round-trip consistency
 */

import { describe, it, expect } from 'vitest';
import { WalletEncryptionService } from './encryption-service';
import type { WalletData } from '../types/wallet';

describe('WalletEncryptionService', () => {
  const encryptionService = new WalletEncryptionService();
  const testPassphrase = 'test-passphrase-123';
  
  const testWalletData: WalletData = {
    mnemonic: 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about',
    bip39Passphrase: '',
    pathBase: "m/44'/60'/0'/0",
    createdAt: Date.now(),
    notes: 'Test wallet'
  };

  const testPrivateKeyData: WalletData = {
    privateKey: '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318',
    pathBase: "m/44'/60'/0'/0",
    createdAt: Date.now()
  };

  it('should return supported encryption modes', () => {
    const modes = encryptionService.getSupportedModes();
    expect(modes).toContain('sodium-xchacha20poly1305');
    expect(modes).toContain('webcrypto-aesgcm');
    expect(modes).toContain('ethereum-v3');
  });

  it('should encrypt and decrypt with libsodium XChaCha20-Poly1305', async () => {
    const encrypted = await encryptionService.encrypt(
      testWalletData,
      testPassphrase,
      'sodium-xchacha20poly1305'
    );

    expect(encrypted.crypto.mode).toBe('sodium-xchacha20poly1305');
    expect(encrypted.app).toBe('LocalWalletGenerator');
    expect(encrypted.version).toBe(1);

    const decrypted = await encryptionService.decrypt(encrypted, testPassphrase);
    expect(decrypted.mnemonic).toBe(testWalletData.mnemonic);
    expect(decrypted.pathBase).toBe(testWalletData.pathBase);
    expect(decrypted.notes).toBe(testWalletData.notes);
  });

  it('should encrypt and decrypt with WebCrypto AES-256-GCM', async () => {
    const encrypted = await encryptionService.encrypt(
      testWalletData,
      testPassphrase,
      'webcrypto-aesgcm'
    );

    expect(encrypted.crypto.mode).toBe('webcrypto-aesgcm');
    expect(encrypted.app).toBe('LocalWalletGenerator');
    expect(encrypted.version).toBe(1);

    const decrypted = await encryptionService.decrypt(encrypted, testPassphrase);
    expect(decrypted.mnemonic).toBe(testWalletData.mnemonic);
    expect(decrypted.pathBase).toBe(testWalletData.pathBase);
    expect(decrypted.notes).toBe(testWalletData.notes);
  });

  it('should fail decryption with wrong passphrase for libsodium', async () => {
    const encrypted = await encryptionService.encrypt(
      testWalletData,
      testPassphrase,
      'sodium-xchacha20poly1305'
    );

    await expect(
      encryptionService.decrypt(encrypted, 'wrong-passphrase')
    ).rejects.toThrow('Decryption failed');
  });

  it('should fail decryption with wrong passphrase for WebCrypto', async () => {
    const encrypted = await encryptionService.encrypt(
      testWalletData,
      testPassphrase,
      'webcrypto-aesgcm'
    );

    await expect(
      encryptionService.decrypt(encrypted, 'wrong-passphrase')
    ).rejects.toThrow('Decryption failed');
  });

  it('should encrypt and decrypt Ethereum v3 keystore with scrypt', async () => {
    const privateKey = '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
    const address = '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23';

    const encrypted = await encryptionService.encryptEthereumV3(
      privateKey,
      testPassphrase,
      address,
      true // use scrypt
    );

    expect(encrypted.version).toBe(3);
    expect(encrypted.crypto.kdf).toBe('scrypt');
    expect(encrypted.address).toBe(address.slice(2).toLowerCase());

    const decrypted = await encryptionService.decryptEthereumV3(encrypted, testPassphrase);
    expect(decrypted.privateKey).toBe(privateKey);
    expect(decrypted.address.toLowerCase()).toBe(address.toLowerCase());
  });

  it('should encrypt and decrypt Ethereum v3 keystore with PBKDF2', async () => {
    const privateKey = '0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318';
    const address = '0x2c7536E3605D9C16a7a3D7b1898e529396a65c23';

    const encrypted = await encryptionService.encryptEthereumV3(
      privateKey,
      testPassphrase,
      address,
      false // use PBKDF2
    );

    expect(encrypted.version).toBe(3);
    expect(encrypted.crypto.kdf).toBe('pbkdf2');
    expect(encrypted.address).toBe(address.slice(2).toLowerCase());

    const decrypted = await encryptionService.decryptEthereumV3(encrypted, testPassphrase);
    expect(decrypted.privateKey).toBe(privateKey);
    expect(decrypted.address.toLowerCase()).toBe(address.toLowerCase());
  });

  it('should detect keystore formats correctly', () => {
    const localWalletKeystore = {
      app: 'LocalWalletGenerator',
      version: 1,
      crypto: { mode: 'sodium-xchacha20poly1305' }
    };

    const ethereumV3Keystore = {
      version: 3,
      crypto: { kdf: 'scrypt' },
      address: '2c7536e3605d9c16a7a3d7b1898e529396a65c23'
    };

    const unknownFormat = {
      someField: 'value'
    };

    expect(encryptionService.detectKeystoreFormat(localWalletKeystore)).toBe('local-wallet');
    expect(encryptionService.detectKeystoreFormat(ethereumV3Keystore)).toBe('ethereum-v3');
    expect(encryptionService.detectKeystoreFormat(unknownFormat)).toBe('unknown');
    expect(encryptionService.detectKeystoreFormat(null)).toBe('unknown');
  });

  it('should throw error for ethereum-v3 mode in general encrypt method', async () => {
    await expect(
      encryptionService.encrypt(testWalletData, testPassphrase, 'ethereum-v3')
    ).rejects.toThrow('Ethereum v3 format requires a private key');
  });

  it('should throw error for unsupported encryption mode', async () => {
    await expect(
      encryptionService.encrypt(testWalletData, testPassphrase, 'unsupported' as any)
    ).rejects.toThrow('Unsupported encryption mode');
  });
});