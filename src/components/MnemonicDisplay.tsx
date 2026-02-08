import { useMemo, useState } from 'react';
import './components.css';

interface MnemonicDisplayProps {
  mnemonic?: string | null;
  isHiddenByDefault?: boolean;
  confirmCopyMessage?: string;
  onCopy?: (mnemonic: string) => Promise<void> | void;
}

const DEFAULT_CONFIRM =
  'I understand that copying the mnemonic exposes sensitive data. Continue?';

export function MnemonicDisplay({
  mnemonic,
  isHiddenByDefault = true,
  confirmCopyMessage = DEFAULT_CONFIRM,
  onCopy
}: MnemonicDisplayProps) {
  const [isHidden, setIsHidden] = useState(isHiddenByDefault);
  const [copyStatus, setCopyStatus] = useState<'idle' | 'copied' | 'failed'>('idle');

  const words = useMemo(() => {
    if (!mnemonic) {
      return [];
    }
    return mnemonic.trim().split(/\s+/);
  }, [mnemonic]);

  const handleCopy = async () => {
    if (!mnemonic) {
      return;
    }
    if (confirmCopyMessage && !window.confirm(confirmCopyMessage)) {
      return;
    }
    try {
      if (onCopy) {
        await onCopy(mnemonic);
      } else if (navigator?.clipboard?.writeText) {
        await navigator.clipboard.writeText(mnemonic);
      }
      setCopyStatus('copied');
      window.setTimeout(() => setCopyStatus('idle'), 2000);
    } catch (error) {
      setCopyStatus('failed');
    }
  };

  return (
    <section className="lw-card lw-grid">
      <div className="lw-row">
        <span className="lw-pill">Mnemonic</span>
        <span className="lw-helper">{words.length ? `${words.length} words` : 'Empty'}</span>
      </div>

      <div className="lw-key-line lw-mono">
        {mnemonic ? (
          isHidden ? (
            <span aria-label="Hidden mnemonic">******** ******** ******** ******** ********</span>
          ) : (
            <span>{mnemonic}</span>
          )
        ) : (
          <span className="lw-helper">No mnemonic loaded</span>
        )}
      </div>

      <div className="lw-row">
        <button className="lw-button secondary" type="button" onClick={() => setIsHidden(!isHidden)}>
          {isHidden ? 'Reveal' : 'Hide'}
        </button>
        <button className="lw-button ghost" type="button" onClick={handleCopy} disabled={!mnemonic}>
          {copyStatus === 'copied' ? 'Copied' : copyStatus === 'failed' ? 'Copy failed' : 'Copy'}
        </button>
      </div>
    </section>
  );
}
