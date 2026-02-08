import { useMemo, useState } from 'react';
import './components.css';
import type { EVMAccount } from '../types/wallet';

interface AccountListProps {
  accounts: EVMAccount[];
  showPublicKey?: boolean;
  confirmCopyMessage?: string;
  onCopyAddress?: (address: string) => Promise<void> | void;
  onCopyPrivateKey?: (privateKey: string) => Promise<void> | void;
}

const DEFAULT_CONFIRM =
  'I understand that copying sensitive keys exposes them to other apps. Continue?';

export function AccountList({
  accounts,
  showPublicKey = false,
  confirmCopyMessage = DEFAULT_CONFIRM,
  onCopyAddress,
  onCopyPrivateKey
}: AccountListProps) {
  const [revealed, setRevealed] = useState<Record<number, boolean>>({});
  const [copyState, setCopyState] = useState<Record<string, 'idle' | 'copied' | 'failed'>>({});

  const handleCopy = async (
    label: string,
    value: string,
    onCopy?: (val: string) => Promise<void> | void
  ) => {
    if (confirmCopyMessage && !window.confirm(confirmCopyMessage)) {
      return;
    }
    try {
      if (onCopy) {
        await onCopy(value);
      } else if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      }
      setCopyState((prev) => ({ ...prev, [label]: 'copied' }));
      window.setTimeout(() => {
        setCopyState((prev) => ({ ...prev, [label]: 'idle' }));
      }, 1500);
    } catch (error) {
      setCopyState((prev) => ({ ...prev, [label]: 'failed' }));
    }
  };

  const entries = useMemo(() => accounts ?? [], [accounts]);

  return (
    <section className="lw-card lw-grid">
      <div className="lw-row">
        <span className="lw-pill">Accounts</span>
        <span className="lw-helper">{entries.length} derived</span>
      </div>

      <div className="lw-grid">
        {entries.length === 0 ? (
          <div className="lw-helper">No accounts derived yet</div>
        ) : (
          entries.map((account) => {
            const isRevealed = !!revealed[account.index];
            const addressCopyLabel = `address-${account.index}`;
            const keyCopyLabel = `private-${account.index}`;
            return (
              <div key={account.index} className="lw-key-line">
                <div className="lw-row">
                  <span className="lw-pill">#{account.index}</span>
                  <span className="lw-helper">{account.derivationPath}</span>
                </div>

                <div className="lw-mono">{account.address}</div>

                {showPublicKey ? (
                  <div className="lw-mono lw-helper">Public: {account.publicKey}</div>
                ) : null}

                <div className="lw-mono">
                  {isRevealed ? `Priv: ${account.privateKey}` : 'Priv: [hidden]'}
                </div>

                <div className="lw-row">
                  <button
                    className="lw-button secondary"
                    type="button"
                    onClick={() =>
                      setRevealed((prev) => ({
                        ...prev,
                        [account.index]: !isRevealed
                      }))
                    }
                  >
                    {isRevealed ? 'Hide key' : 'Reveal key'}
                  </button>

                  <button
                    className="lw-button ghost"
                    type="button"
                    onClick={() => handleCopy(addressCopyLabel, account.address, onCopyAddress)}
                  >
                    {copyState[addressCopyLabel] === 'copied'
                      ? 'Address copied'
                      : 'Copy address'}
                  </button>

                  <button
                    className="lw-button ghost"
                    type="button"
                    onClick={() => handleCopy(keyCopyLabel, account.privateKey, onCopyPrivateKey)}
                  >
                    {copyState[keyCopyLabel] === 'copied'
                      ? 'Key copied'
                      : copyState[keyCopyLabel] === 'failed'
                        ? 'Copy failed'
                        : 'Copy key'}
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
