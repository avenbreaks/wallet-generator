/**
 * Ethereum Keystore v3 implementation
 * Uses scrypt/PBKDF2 KDF with AES-128-CTR cipher and keccak256 MAC
 * Generates proper v3 JSON structure
 * Supports single private key export only
 */

import { keccak_256 } from '@noble/hashes/sha3.js';
import scrypt from 'scrypt-js';
import type {
  EthereumKeystoreV3,
  EthereumV3ScryptParams,
  EthereumV3PBKDF2Params
} from '../types/wallet';

/**
 * Encrypts a single private key using Ethereum Keystore v3 format with scrypt
 */
export async function encryptEthereumV3Scrypt(
  privateKey: string,
  passphrase: string,
  address: string
): Promise<EthereumKeystoreV3> {
  // Remove '0x' prefix if present
  const cleanPrivateKey = privateKey.startsWith('0x') ? privateKey.slice(2) : privateKey;
  const cleanAddress = address.startsWith('0x') ? address.slice(2).toLowerCase() : address.toLowerCase();
  
  // Generate random salt (32 bytes)
  const salt = crypto.getRandomValues(new Uint8Array(32));
  
  // Generate random IV (16 bytes for AES-128-CTR)
  const iv = crypto.getRandomValues(new Uint8Array(16));

  // Scrypt parameters for Ethereum v3 (standard values)
  const N = 262144; // 2^18
  const r = 8;
  const p = 1;
  const dkLen = 32;

  // Derive key using scrypt
  const passphraseBytes = new TextEncoder().encode(passphrase);
  const derivedKey = await scrypt.scrypt(passphraseBytes, salt, N, r, p, dkLen);

  // Split derived key: first 16 bytes for encryption, last 16 bytes for MAC
  const encryptionKey = new Uint8Array(derivedKey.slice(0, 16));
  const macKey = new Uint8Array(derivedKey.slice(16, 32));

  // Encrypt private key using AES-128-CTR
  const ciphertext = await encryptAES128CTR(hexToBytes(cleanPrivateKey), encryptionKey, iv);

  // Calculate MAC: keccak256(macKey + ciphertext)
  const mac = keccak_256(concatBytes(macKey, ciphertext));

  // Generate UUID v4 for keystore ID
  const id = generateUUIDv4();

  // Build Ethereum v3 keystore structure
  const keystore: EthereumKeystoreV3 = {
    version: 3,
    id,
    address: cleanAddress,
    crypto: {
      ciphertext: bytesToHex(ciphertext),
      cipherparams: {
        iv: bytesToHex(iv)
      },
      cipher: 'aes-128-ctr',
      kdf: 'scrypt',
      kdfparams: {
        dklen: dkLen,
        n: N,
        r,
        p,
        salt: bytesToHex(salt)
      },
      mac: bytesToHex(mac)
    }
  };

  return keystore;
}

/**
 * Encrypts a single private key using Ethereum Keystore v3 format with PBKDF2
 */
export async function encryptEthereumV3PBKDF2(
  privateKey: string,
  passphrase: string,
  address: string
): Promise<EthereumKeystoreV3> {
  // Remove '0x' prefix if present
  const cleanPrivateKey = privateKey.startsWith('0x') ? privateKey.slice(2) : privateKey;
  const cleanAddress = address.startsWith('0x') ? address.slice(2).toLowerCase() : address.toLowerCase();
  
  // Generate random salt (32 bytes)
  const salt = crypto.getRandomValues(new Uint8Array(32));
  
  // Generate random IV (16 bytes for AES-128-CTR)
  const iv = crypto.getRandomValues(new Uint8Array(16));

  // PBKDF2 parameters for Ethereum v3
  const iterations = 262144; // Standard value for Ethereum v3
  const dkLen = 32;

  // Derive key using PBKDF2
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveBits']
  );

  const derivedKeyBuffer = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: iterations,
      hash: 'SHA-256'
    },
    keyMaterial,
    dkLen * 8 // Convert bytes to bits
  );

  const derivedKey = new Uint8Array(derivedKeyBuffer);

  // Split derived key: first 16 bytes for encryption, last 16 bytes for MAC
  const encryptionKey = derivedKey.slice(0, 16);
  const macKey = derivedKey.slice(16, 32);

  // Encrypt private key using AES-128-CTR
  const ciphertext = await encryptAES128CTR(hexToBytes(cleanPrivateKey), encryptionKey, iv);

  // Calculate MAC: keccak256(macKey + ciphertext)
  const mac = keccak_256(concatBytes(macKey, ciphertext));

  // Generate UUID v4 for keystore ID
  const id = generateUUIDv4();

  // Build Ethereum v3 keystore structure
  const keystore: EthereumKeystoreV3 = {
    version: 3,
    id,
    address: cleanAddress,
    crypto: {
      ciphertext: bytesToHex(ciphertext),
      cipherparams: {
        iv: bytesToHex(iv)
      },
      cipher: 'aes-128-ctr',
      kdf: 'pbkdf2',
      kdfparams: {
        dklen: dkLen,
        c: iterations,
        prf: 'hmac-sha256',
        salt: bytesToHex(salt)
      },
      mac: bytesToHex(mac)
    }
  };

  return keystore;
}

/**
 * Decrypts an Ethereum Keystore v3 file
 */
export async function decryptEthereumV3(
  keystore: EthereumKeystoreV3,
  passphrase: string
): Promise<{ privateKey: string; address: string }> {
  if (keystore.version !== 3) {
    throw new Error('Unsupported keystore version');
  }

  const { crypto: keystoreCrypto } = keystore;
  const salt = hexToBytes(keystoreCrypto.kdfparams.salt);
  const iv = hexToBytes(keystoreCrypto.cipherparams.iv);
  const ciphertext = hexToBytes(keystoreCrypto.ciphertext);
  const expectedMac = hexToBytes(keystoreCrypto.mac);

  let derivedKey: Uint8Array;

  // Derive key based on KDF type
  if (keystoreCrypto.kdf === 'scrypt') {
    const params = keystoreCrypto.kdfparams as EthereumV3ScryptParams;
    const derivedKeyBuffer = await scrypt.scrypt(
      new TextEncoder().encode(passphrase),
      salt,
      params.n,
      params.r,
      params.p,
      params.dklen
    );
    derivedKey = new Uint8Array(derivedKeyBuffer);
  } else if (keystoreCrypto.kdf === 'pbkdf2') {
    const params = keystoreCrypto.kdfparams as EthereumV3PBKDF2Params;
    if (params.prf !== 'hmac-sha256') {
      throw new Error(`Unsupported PBKDF2 PRF: ${params.prf}`);
    }
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(passphrase),
      'PBKDF2',
      false,
      ['deriveBits']
    );

    const derivedKeyBuffer = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: salt,
        iterations: params.c,
        hash: 'SHA-256'
      },
      keyMaterial,
      params.dklen * 8
    );
    derivedKey = new Uint8Array(derivedKeyBuffer);
  } else {
    throw new Error(`Unsupported KDF: ${keystoreCrypto.kdf}`);
  }

  // Split derived key
  const encryptionKey = derivedKey.slice(0, 16);
  const macKey = derivedKey.slice(16, 32);

  // Verify MAC
  const calculatedMac = keccak_256(concatBytes(macKey, ciphertext));

  if (!bytesEqual(calculatedMac, expectedMac)) {
    throw new Error('MAC verification failed: Invalid passphrase or corrupted keystore');
  }

  // Decrypt private key
  const decryptedKey = await decryptAES128CTR(ciphertext, encryptionKey, iv);

  return {
    privateKey: '0x' + bytesToHex(decryptedKey),
    address: '0x' + keystore.address
  };
}

/**
 * AES-128-CTR encryption (manual implementation since WebCrypto doesn't support CTR mode directly)
 */
async function encryptAES128CTR(
  plaintext: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array
): Promise<Uint8Array> {
  // Import key for AES
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'AES-CTR' },
    false,
    ['encrypt']
  );

  // Encrypt using AES-CTR
  const encrypted = await crypto.subtle.encrypt(
    {
      name: 'AES-CTR',
      counter: iv,
      length: 128
    },
    cryptoKey,
    plaintext
  );

  return new Uint8Array(encrypted);
}

/**
 * AES-128-CTR decryption
 */
async function decryptAES128CTR(
  ciphertext: Uint8Array,
  key: Uint8Array,
  iv: Uint8Array
): Promise<Uint8Array> {
  // Import key for AES
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    key,
    { name: 'AES-CTR' },
    false,
    ['decrypt']
  );

  // Decrypt using AES-CTR
  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-CTR',
      counter: iv,
      length: 128
    },
    cryptoKey,
    ciphertext
  );

  return new Uint8Array(decrypted);
}

/**
 * Generate UUID v4
 */
function generateUUIDv4(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  
  // Set version (4) and variant bits
  bytes[6] = (bytes[6] & 0x0f) | 0x40; // Version 4
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // Variant 10

  const hex = bytesToHex(bytes);

  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32)
  ].join('-');
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const combined = new Uint8Array(a.length + b.length);
  combined.set(a);
  combined.set(b, a.length);
  return combined;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error('Invalid hex string length');
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}
