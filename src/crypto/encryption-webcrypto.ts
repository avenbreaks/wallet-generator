/**
 * WebCrypto AES-256-GCM encryption implementation
 * Uses PBKDF2 with 210000+ iterations
 * Generates random salts and IVs
 * Handles WebCrypto API promises
 */

import type { WalletData, EncryptedKeystore, WebCryptoCryptoParams } from '../types/wallet';

/**
 * Encrypts wallet data using WebCrypto AES-256-GCM with PBKDF2
 */
export async function encryptWebCrypto(
  data: WalletData,
  passphrase: string
): Promise<EncryptedKeystore> {
  // Generate random salt (32 bytes)
  const salt = crypto.getRandomValues(new Uint8Array(32));
  
  // Generate random IV (12 bytes for GCM)
  const iv = crypto.getRandomValues(new Uint8Array(12));

  // PBKDF2 parameters as specified in requirements
  const iterations = 210000; // Minimum as per requirements
  const keyLength = 256; // 256 bits = 32 bytes

  // Import passphrase as key material
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  // Derive AES-GCM key using PBKDF2
  const key = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: iterations,
      hash: 'SHA-256'
    },
    keyMaterial,
    {
      name: 'AES-GCM',
      length: keyLength
    },
    false,
    ['encrypt']
  );

  // Prepare plaintext
  const plaintext = JSON.stringify(data);
  const plaintextBytes = new TextEncoder().encode(plaintext);

  const aad = {
    app: 'LocalWalletGenerator',
    version: 1,
    mode: 'webcrypto-aesgcm'
  };
  const aadBytes = new TextEncoder().encode(JSON.stringify(aad));

  // Encrypt using AES-256-GCM
  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      additionalData: aadBytes
    },
    key,
    plaintextBytes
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
      mode: 'webcrypto-aesgcm',
      kdf: {
        name: 'pbkdf2',
        salt: arrayBufferToBase64(salt),
        iterations,
        hash: 'SHA-256',
        dkLen: 32
      },
      cipher: {
        name: 'aes-256-gcm',
        iv: arrayBufferToBase64(iv),
        ciphertext: arrayBufferToBase64(ciphertext)
      },
      aad
    }
  };

  return keystore;
}

/**
 * Decrypts wallet data from WebCrypto AES-256-GCM encrypted keystore
 */
export async function decryptWebCrypto(
  keystore: EncryptedKeystore,
  passphrase: string
): Promise<WalletData> {
  if (keystore.crypto.mode !== 'webcrypto-aesgcm') {
    throw new Error('Invalid encryption mode for WebCrypto decryption');
  }

  const cryptoParams = keystore.crypto as WebCryptoCryptoParams;
  
  // Extract parameters
  const salt = base64ToArrayBuffer(cryptoParams.kdf.salt);
  const iv = base64ToArrayBuffer(cryptoParams.cipher.iv);
  const ciphertext = base64ToArrayBuffer(cryptoParams.cipher.ciphertext);

  // Import passphrase as key material
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  // Derive AES-GCM key using same PBKDF2 parameters
  const key = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: cryptoParams.kdf.iterations,
      hash: cryptoParams.kdf.hash
    },
    keyMaterial,
    {
      name: 'AES-GCM',
      length: cryptoParams.kdf.dkLen * 8 // Convert bytes to bits
    },
    false,
    ['decrypt']
  );

  const aadBytes = keystore.crypto.aad
    ? new TextEncoder().encode(JSON.stringify(keystore.crypto.aad))
    : undefined;

  try {
    // Decrypt using AES-256-GCM
    const decrypted = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: iv,
        ...(aadBytes ? { additionalData: aadBytes } : {})
      },
      key,
      ciphertext
    );

    // Parse the decrypted data
    const plaintextStr = new TextDecoder().decode(decrypted);
    const walletData = JSON.parse(plaintextStr) as WalletData;

    return walletData;
  } catch (error) {
    throw new Error('Decryption failed: Invalid passphrase or corrupted data');
  }
}

/**
 * Utility function to convert ArrayBuffer to base64 string
 */
function arrayBufferToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Utility function to convert base64 string to ArrayBuffer
 */
function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}
