import { useMemo, useState } from 'react';
import type { EncryptionMode, WalletData, WalletSession } from '../types/wallet';
import { EncryptionModeSelector, PassphraseInput } from '../components';
import { encryptionService } from '../crypto/encryption-service';
import { FileService } from '../services/file-service';

interface ExportPageProps {
  session: WalletSession;
  fileService: FileService;
}

export function ExportPage({ session, fileService }: ExportPageProps) {
  const [mode, setMode] = useState<EncryptionMode>('sodium-xchacha20poly1305');
  const [passphrase, setPassphrase] = useState('');
  const [confirmPassphrase, setConfirmPassphrase] = useState('');
  const [exportKeyOnly, setExportKeyOnly] = useState(false);
  const [status, setStatus] = useState<string | null>(null);

  const canExport = session.accounts.length > 0 && !session.isLocked;
  const firstAccount = session.accounts[0];

  const exportPayload = useMemo<WalletData | null>(() => {
    if (!canExport) {
      return null;
    }
    if (exportKeyOnly && firstAccount) {
      return {
        privateKey: firstAccount.privateKey,
        pathBase: session.derivationPath,
        createdAt: Date.now()
      };
    }
    if (session.mnemonic) {
      return {
        mnemonic: session.mnemonic,
        bip39Passphrase: session.bip39Passphrase,
        pathBase: session.derivationPath,
        createdAt: Date.now()
      };
    }
    return null;
  }, [canExport, exportKeyOnly, firstAccount, session]);

  const handleExport = async () => {
    if (!exportPayload || !passphrase || passphrase !== confirmPassphrase) {
      setStatus('Passphrase is missing or does not match');
      return;
    }
    if (!firstAccount) {
      setStatus('No account available to export');
      return;
    }

    try {
      setStatus(null);
      if (mode === 'ethereum-v3') {
        const v3 = await encryptionService.encryptEthereumV3(
          firstAccount.privateKey,
          passphrase,
          firstAccount.address,
          true
        );
        fileService.downloadKeystore(v3);
      } else {
        const encrypted = await encryptionService.encrypt(exportPayload, passphrase, mode);
        encrypted.evm.indexes = session.accounts.map((account) => account.index);
        encrypted.evm.pathBase = session.derivationPath;
        fileService.downloadKeystore(encrypted);
      }
      setStatus('Keystore exported');
    } catch (error) {
      setStatus(error instanceof Error ? error.message : 'Export failed');
    }
  };

  return (
    <div className="lw-page lw-grid">
      <EncryptionModeSelector mode={mode} onChange={setMode} disabled={!canExport} />

      <section className="lw-card lw-grid">
        <div className="lw-row">
          <span className="lw-pill">Export</span>
          <span className="lw-helper">Generate encrypted keystore file</span>
        </div>

        <label className="lw-row lw-helper">
          <input
            type="checkbox"
            checked={exportKeyOnly}
            onChange={(event) => setExportKeyOnly(event.target.checked)}
            disabled={!canExport || mode === 'ethereum-v3'}
          />
          Export only derived key #0 (no mnemonic)
        </label>

        <PassphraseInput
          passphrase={passphrase}
          confirmPassphrase={confirmPassphrase}
          onPassphraseChange={setPassphrase}
          onConfirmChange={setConfirmPassphrase}
          requireConfirmation
        />

        <button className="lw-button" type="button" onClick={handleExport} disabled={!canExport}>
          Export keystore
        </button>

        {!canExport && <div className="lw-helper">Unlock or generate a wallet to export</div>}
        {status && <div className="lw-helper">{status}</div>}
      </section>
    </div>
  );
}
