/**
 * libsodium XChaCha20-Poly1305 encryption implementation
 * Uses scrypt KDF with N=32768, r=8, p=1 parameters
 * Supports AAD for integrity binding
 */

import sodium from 'libsodium-wrappers';
import scrypt from 'scrypt-js';
import type { WalletData, EncryptedKeystore, SodiumCryptoParams } from '../types/wallet';

// Ensure sodium is ready
let sodiumReady = false;

async function ensureSodiumReady(): Promise<void> {
  if (!sodiumReady) {
    await sodium.ready;
    sodiumReady = true;
  }
}

/**
 * Encrypts wallet data using libsodium XChaCha20-Poly1305 with scrypt KDF
 */
export async function encryptSodium(
  data: WalletData,
  passphrase: string
): Promise<EncryptedKeystore> {
  await ensureSodiumReady();

  // Generate random salt (32 bytes)
  const salt = sodium.randombytes_buf(32);
  
  // Scrypt parameters as specified in requirements
  const N = 32768; // 2^15
  const r = 8;
  const p = 1;
  const dkLen = 32;

  // Derive key using scrypt
  const passphraseBytes = new TextEncoder().encode(passphrase);
  const key = await scrypt.scrypt(passphraseBytes, salt, N, r, p, dkLen);

  // Generate random nonce (24 bytes for XChaCha20)
  const nonce = sodium.randombytes_buf(24);

  // Prepare plaintext
  const plaintext = JSON.stringify(data);

  // Prepare AAD (Additional Authenticated Data) for integrity binding
  const aad = {
    app: 'LocalWalletGenerator',
    version: 1,
    mode: 'sodium-xchacha20poly1305' as const
  };
  const aadString = JSON.stringify(aad);

  // Encrypt using XChaCha20-Poly1305
  const ciphertext = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    plaintext,
    aadString,
    null, // nsec (not used)
    nonce,
    new Uint8Array(key)
  );

  // Build the encrypted keystore structure
  const keystore: EncryptedKeystore = {
    app: 'LocalWalletGenerator',
    version: 1,
    evm: {
      pathBase: data.pathBase,
      indexes: [] // Will be populated by the service layer
    },
    payload: {
      type: data.mnemonic ? 'mnemonic' : 'privateKey'
    },
    crypto: {
      mode: 'sodium-xchacha20poly1305',
      kdf: {
        name: 'scrypt',
        salt: sodium.to_base64(salt),
        N,
        r,
        p,
        dkLen
      },
      cipher: {
        name: 'xchacha20poly1305',
        nonce: sodium.to_base64(nonce),
        ciphertext: sodium.to_base64(ciphertext)
      },
      aad
    }
  };

  return keystore;
}

/**
 * Decrypts wallet data from libsodium XChaCha20-Poly1305 encrypted keystore
 */
export async function decryptSodium(
  keystore: EncryptedKeystore,
  passphrase: string
): Promise<WalletData> {
  await ensureSodiumReady();

  if (keystore.crypto.mode !== 'sodium-xchacha20poly1305') {
    throw new Error('Invalid encryption mode for sodium decryption');
  }

  const cryptoParams = keystore.crypto as SodiumCryptoParams;
  
  // Extract parameters
  const salt = sodium.from_base64(cryptoParams.kdf.salt);
  const nonce = sodium.from_base64(cryptoParams.cipher.nonce);
  const ciphertext = sodium.from_base64(cryptoParams.cipher.ciphertext);

  // Derive key using same scrypt parameters
  const passphraseBytes = new TextEncoder().encode(passphrase);
  const key = await scrypt.scrypt(
    passphraseBytes,
    salt,
    cryptoParams.kdf.N,
    cryptoParams.kdf.r,
    cryptoParams.kdf.p,
    cryptoParams.kdf.dkLen
  );

  // Prepare AAD for verification
  const aadString = keystore.crypto.aad ? JSON.stringify(keystore.crypto.aad) : null;

  try {
    // Decrypt using XChaCha20-Poly1305
    const decrypted = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null, // nsec (not used)
      ciphertext,
      aadString,
      nonce,
      new Uint8Array(key)
    );

    // Parse the decrypted data
    const plaintextStr = sodium.to_string(decrypted);
    const walletData = JSON.parse(plaintextStr) as WalletData;

    return walletData;
  } catch (error) {
    throw new Error('Decryption failed: Invalid passphrase or corrupted data');
  }
}
