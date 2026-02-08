import { useState } from 'react';
import type { WalletSession } from '../types/wallet';
import { AccountList, MnemonicDisplay } from '../components';
import { WalletService } from '../services/wallet-service';
import { SecurityService } from '../services/security-service';

interface RestorePageProps {
  session: WalletSession;
  walletService: WalletService;
  securityService: SecurityService;
  onSessionChange: (session: WalletSession) => void;
}

export function RestorePage({
  session,
  walletService,
  securityService,
  onSessionChange
}: RestorePageProps) {
  const [mnemonicInput, setMnemonicInput] = useState('');
  const [passphrase, setPassphrase] = useState('');
  const [pathBase, setPathBase] = useState(session.derivationPath);
  const [count, setCount] = useState(1);
  const [error, setError] = useState<string | null>(null);

  const handleRestore = async () => {
    try {
      setError(null);
      const restored = await walletService.restoreFromMnemonic(
        mnemonicInput.trim(),
        passphrase,
        pathBase,
        count
      );
      onSessionChange(restored);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to restore wallet');
    }
  };

  return (
    <div className="lw-page lw-grid">
      <section className="lw-card lw-grid">
        <div className="lw-row">
          <span className="lw-pill">Restore</span>
          <span className="lw-helper">Paste mnemonic and verify addresses</span>
        </div>

        <label className="lw-grid">
          <span className="lw-helper">Mnemonic</span>
          <textarea
            className="lw-textarea"
            rows={4}
            value={mnemonicInput}
            onChange={(event) => setMnemonicInput(event.target.value)}
          />
        </label>

        <label className="lw-grid">
          <span className="lw-helper">BIP39 passphrase (optional)</span>
          <input
            className="lw-input"
            type="text"
            value={passphrase}
            onChange={(event) => setPassphrase(event.target.value)}
          />
        </label>

        <div className="lw-row">
          <label className="lw-grid" style={{ flex: 1 }}>
            <span className="lw-helper">Derivation path</span>
            <input
              className="lw-input"
              value={pathBase}
              onChange={(event) => setPathBase(event.target.value)}
            />
          </label>
          <label className="lw-grid" style={{ maxWidth: 160 }}>
            <span className="lw-helper">Count</span>
            <input
              className="lw-input"
              type="number"
              min={1}
              max={20}
              value={count}
              onChange={(event) => setCount(Number(event.target.value))}
            />
          </label>
        </div>

        <button className="lw-button" type="button" onClick={handleRestore}>
          Restore wallet
        </button>

        {error && <div className="lw-helper">{error}</div>}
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
