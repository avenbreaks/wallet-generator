/**
 * Property tests for keystore format detection.
 */

import { describe, it, expect } from 'vitest';
import fc from 'fast-check';
import { encryptionService } from './encryption-service';

describe('keystore format detection (property-based)', () => {
  it('detects LocalWalletGenerator format for valid shapes', () => {
    const localWalletArb = fc.record({
      app: fc.constant('LocalWalletGenerator'),
      version: fc.constant(1),
      crypto: fc.object()
    });

    fc.assert(
      fc.property(localWalletArb, (keystore) => {
        expect(encryptionService.detectKeystoreFormat(keystore)).toBe('local-wallet');
      })
    );
  });

  it('detects Ethereum v3 format for valid shapes', () => {
    const ethereumV3Arb = fc.record({
      version: fc.constant(3),
      crypto: fc.object(),
      address: fc.string({ minLength: 1 })
    });

    fc.assert(
      fc.property(ethereumV3Arb, (keystore) => {
        expect(encryptionService.detectKeystoreFormat(keystore)).toBe('ethereum-v3');
      })
    );
  });

  it('returns unknown for non-matching data', () => {
    const nonObjectArb = fc.anything().filter((value) => typeof value !== 'object' || value === null);

    const localWalletMismatchArb = fc.record({
      app: fc.string().filter((value) => value !== 'LocalWalletGenerator'),
      version: fc.integer(),
      crypto: fc.object()
    });

    const localWalletWrongVersionArb = fc.record({
      app: fc.constant('LocalWalletGenerator'),
      version: fc.integer().filter((value) => value !== 1),
      crypto: fc.object()
    });

    const ethereumV3MismatchArb = fc.record({
      version: fc.constant(3),
      crypto: fc.object(),
      address: fc.oneof(
        fc.integer(),
        fc.boolean(),
        fc.constant(null)
      )
    });

    const unknownArb = fc.oneof(
      nonObjectArb,
      localWalletMismatchArb,
      localWalletWrongVersionArb,
      ethereumV3MismatchArb
    );

    fc.assert(
      fc.property(unknownArb, (keystore) => {
        expect(encryptionService.detectKeystoreFormat(keystore)).toBe('unknown');
      })
    );
  });
});
