/**
 * Test setup configuration for Vitest
 */

import { afterEach } from 'vitest';
import { cleanup } from '@testing-library/react';

// Cleanup after each test case
afterEach(() => {
  cleanup();
});

// Extend expect with custom matchers if needed
// This can be expanded later for wallet-specific assertions