/**
 * File service for keystore upload/download handling.
 */

import type { EncryptedKeystore, EthereumKeystoreV3 } from '../types/wallet';
import { encryptionService } from '../crypto/encryption-service';

export type KeystoreFormat = 'local-wallet' | 'ethereum-v3' | 'unknown';

export class FileService {
  detectFormat(keystoreData: unknown): KeystoreFormat {
    return encryptionService.detectKeystoreFormat(keystoreData);
  }

  async readKeystoreFile(file: File): Promise<unknown> {
    const contents = await file.text();
    try {
      return JSON.parse(contents);
    } catch (error) {
      throw new Error('Invalid keystore file: JSON parsing failed');
    }
  }

  serializeKeystore(keystore: EncryptedKeystore | EthereumKeystoreV3): string {
    return JSON.stringify(keystore, null, 2);
  }

  createKeystoreBlob(keystore: EncryptedKeystore | EthereumKeystoreV3): Blob {
    return new Blob([this.serializeKeystore(keystore)], { type: 'application/json' });
  }

  getSuggestedFileName(keystore: EncryptedKeystore | EthereumKeystoreV3): string {
    const timestamp = this.formatTimestamp();

    if (this.isEthereumV3(keystore)) {
      return `UTC--${timestamp}--${keystore.address}.json`;
    }

    return `local-wallet-${timestamp}.json`;
  }

  downloadKeystore(keystore: EncryptedKeystore | EthereumKeystoreV3, fileName?: string): void {
    const name = fileName ?? this.getSuggestedFileName(keystore);
    const blob = this.createKeystoreBlob(keystore);
    const url = URL.createObjectURL(blob);

    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    anchor.rel = 'noopener';
    anchor.click();

    URL.revokeObjectURL(url);
  }

  private isEthereumV3(keystore: EncryptedKeystore | EthereumKeystoreV3): keystore is EthereumKeystoreV3 {
    return (keystore as EthereumKeystoreV3).version === 3;
  }

  private formatTimestamp(): string {
    return new Date().toISOString().replace(/:/g, '-').replace(/\..+/, 'Z');
  }
}
