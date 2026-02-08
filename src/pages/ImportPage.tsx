import { useState } from 'react';
import type { WalletSession } from '../types/wallet';
import { AccountList, MnemonicDisplay, PassphraseInput } from '../components';
import { encryptionService } from '../crypto/encryption-service';
import { FileService } from '../services/file-service';
import { SecurityService } from '../services/security-service';
import { WalletService } from '../services/wallet-service';

interface ImportPageProps {
  session: WalletSession;
  walletService: WalletService;
  securityService: SecurityService;
  fileService: FileService;
  onSessionChange: (session: WalletSession) => void;
}

export function ImportPage({
  session,
  walletService,
  securityService,
  fileService,
  onSessionChange
}: ImportPageProps) {
  const [fileName, setFileName] = useState<string | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [status, setStatus] = useState<string | null>(null);

  const handleFile = (nextFile: File) => {
    setFile(nextFile);
    setFileName(nextFile.name);
    setStatus(null);
  };

  const handleImport = async () => {
    try {
      if (!passphrase || passphrase !== confirmPassphrase) {
        setStatus('Passphrase is missing or does not match');
        return;
      }
      if (!file) {
        setStatus('Select a keystore file');
        return;
      }

      const parsed = await fileService.readKeystoreFile(file);
      const format = fileService.detectFormat(parsed);

      if (format === 'local-wallet') {
        const decrypted = await encryptionService.decrypt(parsed as any, passphrase);
        if (decrypted.mnemonic) {
          const next = await walletService.restoreFromMnemonic(
            decrypted.mnemonic,
            decrypted.bip39Passphrase ?? '',
            decrypted.pathBase,
            1
          );
          onSessionChange(next);
        } else if (decrypted.privateKey) {
          const next = walletService.loadFromPrivateKey(decrypted.privateKey, undefined, decrypted.pathBase);
          onSessionChange(next);
        } else {
          throw new Error('Unsupported payload type');
        }
      } else if (format === 'ethereum-v3') {
        const decrypted = await encryptionService.decryptEthereumV3(parsed as any, passphrase);
        const next = walletService.loadFromPrivateKey(decrypted.privateKey, decrypted.address);
        onSessionChange(next);
      } else {
        throw new Error('Unsupported keystore format');
      }

      setStatus('Keystore imported into memory');
    } catch (error) {
      setStatus(error instanceof Error ? error.message : 'Import failed');
    }
  };

  return (
    <div className="lw-page lw-grid">
      <section className="lw-card lw-grid">
        <div className="lw-row">
          <span className="lw-pill">Import</span>
          <span className="lw-helper">Decrypt a keystore file locally</span>
        </div>

        <div
          className="lw-key-line"
          onDragOver={(event) => {
            event.preventDefault();
            event.dataTransfer.dropEffect = 'copy';
          }}
          onDrop={(event) => {
            event.preventDefault();
            const dropped = event.dataTransfer.files?.[0];
            if (dropped) {
              handleFile(dropped);
            }
          }}
        >
          <div className="lw-helper">Drag & drop keystore file here</div>
          <div className="lw-helper">or</div>
          <input
            className="lw-input"
            type="file"
            accept="application/json"
            onChange={(event) => {
              const nextFile = event.target.files?.[0];
              if (nextFile) {
                handleFile(nextFile);
              }
            }}
          />
          {fileName && <span className="lw-helper">Loaded: {fileName}</span>}
        </div>

        <PassphraseInput
          passphrase={passphrase}
          confirmPassphrase={confirmPassphrase}
          onPassphraseChange={setPassphrase}
          onConfirmChange={setConfirmPassphrase}
          requireConfirmation
        />

        <button className="lw-button" type="button" onClick={handleImport}>
          Import keystore
        </button>

        {status && <div className="lw-helper">{status}</div>}
      </section>

      <MnemonicDisplay
        mnemonic={session.mnemonic}
        onCopy={(value) => securityService.writeToClipboard(value)}
      />

      <AccountList
        accounts={session.accounts}
        onCopyAddress={(value) => securityService.writeToClipboard(value)}
        onCopyPrivateKey={(value) => securityService.writeToClipboard(value)}
      />
    </div>
  );
}
