import './components.css';
import type { EncryptionMode } from '../types/wallet';

interface EncryptionModeSelectorProps {
  mode: EncryptionMode;
  onChange: (mode: EncryptionMode) => void;
  disabled?: boolean;
}

const MODE_DETAILS: Record<
  EncryptionMode,
  { label: string; helper: string; tradeoff: string }
> = {
  'sodium-xchacha20poly1305': {
    label: 'XChaCha20-Poly1305 (libsodium)',
    helper: 'Modern AEAD with scrypt KDF',
    tradeoff: 'Best default; strongest local protection'
  },
  'webcrypto-aesgcm': {
    label: 'AES-256-GCM (WebCrypto)',
    helper: 'Native crypto with PBKDF2',
    tradeoff: 'Fast and widely supported'
  },
  'ethereum-v3': {
    label: 'Ethereum Keystore v3',
    helper: 'Compatibility export for a single private key',
    tradeoff: 'Interoperable but not AEAD'
  }
};

export function EncryptionModeSelector({
  mode,
  onChange,
  disabled
}: EncryptionModeSelectorProps) {
  const details = MODE_DETAILS[mode];

  return (
    <section className="lw-card lw-grid">
      <div className="lw-row">
        <span className="lw-pill">Encryption</span>
        <span className="lw-helper">Choose export format</span>
      </div>

      <select
        className="lw-select"
        value={mode}
        onChange={(event) => onChange(event.target.value as EncryptionMode)}
        disabled={disabled}
      >
        {Object.entries(MODE_DETAILS).map(([value, detail]) => (
          <option key={value} value={value}>
            {detail.label}
          </option>
        ))}
      </select>

      <div className="lw-key-line">
        <div className="lw-text">{details.helper}</div>
        <div className="lw-helper">{details.tradeoff}</div>
      </div>
    </section>
  );
}
