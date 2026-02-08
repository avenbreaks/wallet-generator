/**
 * HD Key Derivation Functions
 * Implements BIP32/BIP44 hierarchical deterministic key derivation for EVM accounts
 */

import { mnemonicToSeed } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import * as secp256k1 from '@noble/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3.js';
import type { EVMAccount } from '../types/wallet';

/**
 * Default derivation path for EVM accounts (Ethereum mainnet)
 * m/44'/60'/0'/0 - BIP44 standard for Ethereum
 */
export const DEFAULT_DERIVATION_PATH = "m/44'/60'/0'/0";

/**
 * Derive EVM accounts from a BIP39 mnemonic
 * @param mnemonic - BIP39 mnemonic phrase
 * @param passphrase - Optional BIP39 passphrase (25th word)
 * @param pathBase - Base derivation path (default: m/44'/60'/0'/0)
 * @param count - Number of accounts to derive (default: 1)
 * @returns Array of derived EVM accounts
 */
export async function deriveAccounts(
  mnemonic: string,
  passphrase: string = '',
  pathBase: string = DEFAULT_DERIVATION_PATH,
  count: number = 1
): Promise<EVMAccount[]> {
  // Validate inputs
  if (!mnemonic || typeof mnemonic !== 'string') {
    throw new Error('Invalid mnemonic: must be a non-empty string');
  }

  if (count < 1 || count > 100) {
    throw new Error('Invalid count: must be between 1 and 100');
  }

  if (!isValidDerivationPath(pathBase)) {
    throw new Error(`Invalid derivation path: ${pathBase}`);
  }

  try {
    // Generate seed from mnemonic and passphrase
    const seed = await mnemonicToSeed(mnemonic, passphrase);
    
    // Create master HD key from seed
    const masterKey = HDKey.fromMasterSeed(seed);
    
    // Derive accounts
    const accounts: EVMAccount[] = [];
    
    for (let i = 0; i < count; i++) {
      const accountPath = `${pathBase}/${i}`;
      const derivedKey = masterKey.derive(accountPath);
      
      if (!derivedKey.privateKey || !derivedKey.publicKey) {
        throw new Error(`Failed to derive keys for path: ${accountPath}`);
      }

      // Generate EVM address from public key
      const address = generateEVMAddress(derivedKey.publicKey);
      
      accounts.push({
        index: i,
        address,
        publicKey: bytesToHex(derivedKey.publicKey),
        privateKey: bytesToHex(derivedKey.privateKey),
        derivationPath: accountPath,
      });
    }

    return accounts;
  } catch (error) {
    throw new Error(`Failed to derive accounts: ${error instanceof Error ? error.message : 'Unknown error'}`);
  }
}

/**
 * Generate EVM address from a public key
 * @param publicKey - 33-byte compressed public key from HDKey
 * @returns EVM address (0x prefixed hex string)
 */
export function generateEVMAddress(publicKey: Uint8Array): string {
  // HDKey provides compressed public keys (33 bytes)
  // We need to get the uncompressed form for Ethereum address generation
  
  if (publicKey.length !== 33) {
    throw new Error(`Invalid public key length: ${publicKey.length}. Expected 33 bytes (compressed).`);
  }

  try {
    // Get the uncompressed public key (65 bytes) from compressed (33 bytes)
    const point = secp256k1.Point.fromHex(bytesToHex(publicKey));
    const uncompressedKey = point.toBytes(false); // false = uncompressed format
    
    // Remove the 0x04 prefix for uncompressed keys (first byte)
    const keyWithoutPrefix = uncompressedKey.slice(1);
    
    // Hash the public key (without prefix) using Keccak-256
    const hash = keccak_256(keyWithoutPrefix);
    
    // Take the last 20 bytes as the address
    const address = hash.slice(-20);
    
    // Return as 0x-prefixed hex string
    return '0x' + bytesToHex(address);
  } catch (error) {
    throw new Error(`Failed to generate EVM address: ${error instanceof Error ? error.message : 'Unknown error'}`);
  }
}

/**
 * Validate a BIP44 derivation path
 * @param path - Derivation path to validate
 * @returns true if valid, false otherwise
 */
export function isValidDerivationPath(path: string): boolean {
  if (!path || typeof path !== 'string') {
    return false;
  }

  // BIP44 path format: m/purpose'/coin_type'/account'/change/address_index
  // For our use case, we expect: m/44'/60'/0'/0 (base path)
  const pathRegex = /^m(\/\d+'?)*$/;
  
  if (!pathRegex.test(path)) {
    return false;
  }

  // Split and validate each component
  const components = path.split('/');
  
  // Must start with 'm'
  if (components[0] !== 'm') {
    return false;
  }

  // Validate each path component
  for (let i = 1; i < components.length; i++) {
    const component = components[i];
    
    // Check if it's a hardened derivation (ends with ')
    const isHardened = component.endsWith("'");
    const numberPart = isHardened ? component.slice(0, -1) : component;
    
    // Must be a valid number
    const num = parseInt(numberPart, 10);
    if (isNaN(num) || num < 0 || num >= 2**31) {
      return false;
    }
  }

  return true;
}

/**
 * Convert bytes to hex string
 * @param bytes - Uint8Array to convert
 * @returns Hex string without 0x prefix
 */
function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Parse a derivation path into its components
 * @param path - Derivation path to parse
 * @returns Object with parsed components
 */
export function parseDerivationPath(path: string): {
  purpose?: number;
  coinType?: number;
  account?: number;
  change?: number;
  addressIndex?: number;
} {
  if (!isValidDerivationPath(path)) {
    throw new Error(`Invalid derivation path: ${path}`);
  }

  const components = path.split('/').slice(1); // Remove 'm'
  const result: {
    purpose?: number;
    coinType?: number;
    account?: number;
    change?: number;
    addressIndex?: number;
  } = {};

  if (components.length >= 1) {
    result.purpose = parseInt(components[0].replace("'", ""), 10);
  }
  if (components.length >= 2) {
    result.coinType = parseInt(components[1].replace("'", ""), 10);
  }
  if (components.length >= 3) {
    result.account = parseInt(components[2].replace("'", ""), 10);
  }
  if (components.length >= 4) {
    result.change = parseInt(components[3].replace("'", ""), 10);
  }
  if (components.length >= 5) {
    result.addressIndex = parseInt(components[4].replace("'", ""), 10);
  }

  return result;
}