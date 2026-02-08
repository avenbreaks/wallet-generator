/**
 * Unified encryption service that supports all three encryption modes:
 * - libsodium XChaCha20-Poly1305
 * - WebCrypto AES-256-GCM  
 * - Ethereum Keystore v3
 */

import type { 
  WalletData, 
  EncryptedKeystore, 
  EncryptionMode, 
  EncryptionService,
  EthereumKeystoreV3 
} from '../types/wallet';

import { encryptSodium, decryptSodium } from './encryption-sodium';
import { encryptWebCrypto, decryptWebCrypto } from './encryption-webcrypto';
import { 
  encryptEthereumV3Scrypt, 
  encryptEthereumV3PBKDF2, 
  decryptEthereumV3 
} from './encryption-ethereum-v3';

/**
 * Main encryption service implementation
 */
export class WalletEncryptionService implements EncryptionService {
  /**
   * Encrypts wallet data using the specified encryption mode
   */
  async encrypt(
    data: WalletData,
    passphrase: string,
    mode: EncryptionMode
  ): Promise<EncryptedKeystore> {
    switch (mode) {
      case 'sodium-xchacha20poly1305':
        return await encryptSodium(data, passphrase);
      
      case 'webcrypto-aesgcm':
        return await encryptWebCrypto(data, passphrase);
      
      case 'ethereum-v3':
        // For Ethereum v3, we need a private key, not a mnemonic
        if (!data.privateKey) {
          throw new Error('Ethereum v3 format requires a private key, not a mnemonic');
        }
        
        // We need to derive the address from the private key for v3 format
        // This will be handled by the service layer that calls this function
        throw new Error('Ethereum v3 encryption must be handled through specialized functions');
      
      default:
        throw new Error(`Unsupported encryption mode: ${mode}`);
    }
  }

  /**
   * Decrypts wallet data from an encrypted keystore
   */
  async decrypt(
    keystore: EncryptedKeystore,
    passphrase: string
  ): Promise<WalletData> {
    switch (keystore.crypto.mode) {
      case 'sodium-xchacha20poly1305':
        return await decryptSodium(keystore, passphrase);
      
      case 'webcrypto-aesgcm':
        return await decryptWebCrypto(keystore, passphrase);
      
      case 'ethereum-v3':
        throw new Error('Ethereum v3 decryption must be handled through specialized functions');
      
      default:
        throw new Error(`Unsupported encryption mode: ${keystore.crypto.mode}`);
    }
  }

  /**
   * Returns the list of supported encryption modes
   */
  getSupportedModes(): EncryptionMode[] {
    return ['sodium-xchacha20poly1305', 'webcrypto-aesgcm', 'ethereum-v3'];
  }

  /**
   * Encrypts a single private key using Ethereum Keystore v3 format with scrypt
   */
  async encryptEthereumV3(
    privateKey: string,
    passphrase: string,
    address: string,
    useScrypt: boolean = true
  ): Promise<EthereumKeystoreV3> {
    if (useScrypt) {
      return await encryptEthereumV3Scrypt(privateKey, passphrase, address);
    } else {
      return await encryptEthereumV3PBKDF2(privateKey, passphrase, address);
    }
  }

  /**
   * Decrypts an Ethereum Keystore v3 file
   */
  async decryptEthereumV3(
    keystore: EthereumKeystoreV3,
    passphrase: string
  ): Promise<{ privateKey: string; address: string }> {
    return await decryptEthereumV3(keystore, passphrase);
  }

  /**
   * Detects the format of a keystore file
   */
  detectKeystoreFormat(keystoreData: unknown): 'local-wallet' | 'ethereum-v3' | 'unknown' {
    if (typeof keystoreData !== 'object' || keystoreData === null) {
      return 'unknown';
    }

    const data = keystoreData as Record<string, unknown>;

    const hasCryptoObject = typeof data.crypto === 'object' && data.crypto !== null;

    // Check for LocalWalletGenerator format
    if (data.app === 'LocalWalletGenerator' && data.version === 1 && hasCryptoObject) {
      return 'local-wallet';
    }

    // Check for Ethereum v3 format
    if (data.version === 3 && hasCryptoObject && typeof data.address === 'string') {
      return 'ethereum-v3';
    }

    return 'unknown';
  }
}

// Export a singleton instance
export const encryptionService = new WalletEncryptionService();
