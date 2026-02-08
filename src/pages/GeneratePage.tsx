import { useState } from 'react';
import type { WalletSession } from '../types/wallet';
import { AccountList, MnemonicDisplay } from '../components';
import { WalletService } from '../services/wallet-service';
import { SecurityService } from '../services/security-service';

interface GeneratePageProps {
  session: WalletSession;
  walletService: WalletService;
  securityService: SecurityService;
  onSessionChange: (session: WalletSession) => void;
}

const ENTROPY_OPTIONS: Array<128 | 160 | 192 | 224 | 256> = [128, 160, 192, 224, 256];

export function GeneratePage({
  session,
  walletService,
  securityService,
  onSessionChange
}: GeneratePageProps) {
  const [entropyBits, setEntropyBits] = useState<128 | 160 | 192 | 224 | 256>(128);
  const [pathBase, setPathBase] = useState(session.derivationPath);
  const [count, setCount] = useState(1);
  const [extraEntropy, setExtraEntropy] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleGenerate = async () => {
    try {
      setError(null);
      const nextSession =
        extraEntropy.trim().length > 0
          ? await walletService.generateNewWalletWithExtraEntropy(
              entropyBits,
              extraEntropy,
              '',
              pathBase,
              count
            )
          : await walletService.generateNewWallet(entropyBits, '', pathBase, count);
      onSessionChange(nextSession);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate wallet');
    }
  };

  return (
    <div className="lw-page lw-grid">
      <section className="lw-card lw-grid">
        <div className="lw-row">
          <span className="lw-pill">Generate</span>
          <span className="lw-helper">Create a new mnemonic locally</span>
        </div>

        <div className="lw-grid">
          <label className="lw-grid">
            <span className="lw-helper">Entropy size (bits)</span>
            <select
              className="lw-select"
              value={entropyBits}
              onChange={(event) => setEntropyBits(Number(event.target.value) as typeof entropyBits)}
            >
              {ENTROPY_OPTIONS.map((option) => (
                <option key={option} value={option}>
                  {option} bits
                </option>
              ))}
            </select>
          </label>

          <label className="lw-grid">
            <span className="lw-helper">Derivation path</span>
            <input
              className="lw-input"
              value={pathBase}
              onChange={(event) => setPathBase(event.target.value)}
            />
          </label>

          <label className="lw-grid">
            <span className="lw-helper">Address count</span>
            <input
              className="lw-input"
              type="number"
              min={1}
              max={20}
              value={count}
              onChange={(event) => setCount(Number(event.target.value))}
            />
          </label>

          <label className="lw-grid">
            <span className="lw-helper">Extra entropy (optional)</span>
            <textarea
              className="lw-textarea"
              rows={3}
              value={extraEntropy}
              onChange={(event) => setExtraEntropy(event.target.value)}
            />
          </label>

          <button className="lw-button" type="button" onClick={handleGenerate}>
            Generate entropy
          </button>

          {error && <div className="lw-helper">{error}</div>}
        </div>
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
