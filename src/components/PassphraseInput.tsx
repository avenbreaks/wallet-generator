import './components.css';
import { useMemo } from 'react';

interface PassphraseInputProps {
  passphrase: string;
  confirmPassphrase?: string;
  onPassphraseChange: (value: string) => void;
  onConfirmChange?: (value: string) => void;
  requireConfirmation?: boolean;
  bip39Passphrase?: string;
  onBip39PassphraseChange?: (value: string) => void;
}

interface StrengthResult {
  label: 'weak' | 'ok' | 'strong';
  score: number;
  color: string;
}

function evaluateStrength(passphrase: string): StrengthResult {
  let score = 0;
  if (passphrase.length >= 10) score += 1;
  if (passphrase.length >= 16) score += 1;
  if (/[A-Z]/.test(passphrase)) score += 1;
  if (/[0-9]/.test(passphrase)) score += 1;
  if (/[^A-Za-z0-9]/.test(passphrase)) score += 1;

  if (score >= 4) {
    return { label: 'strong', score, color: '#2a7a5e' };
  }
  if (score >= 2) {
    return { label: 'ok', score, color: '#b06b2f' };
  }
  return { label: 'weak', score, color: '#b0342f' };
}

export function PassphraseInput({
  passphrase,
  confirmPassphrase = '',
  onPassphraseChange,
  onConfirmChange,
  requireConfirmation = true,
  bip39Passphrase = '',
  onBip39PassphraseChange
}: PassphraseInputProps) {
  const strength = useMemo(() => evaluateStrength(passphrase), [passphrase]);
  const strengthPercent = Math.min(100, (strength.score / 5) * 100);
  const shouldConfirm = requireConfirmation && typeof onConfirmChange === 'function';
  const isMatch = !shouldConfirm || (passphrase.length > 0 && passphrase === confirmPassphrase);

  return (
    <section className="lw-card lw-grid">
      <div className="lw-row">
        <span className="lw-pill">Passphrase</span>
        <span className="lw-helper">Required for encryption</span>
      </div>

      <label className="lw-grid">
        <span className="lw-helper">Passphrase</span>
        <input
          className="lw-input"
          type="password"
          value={passphrase}
          onChange={(event) => onPassphraseChange(event.target.value)}
          autoComplete="new-password"
        />
      </label>

      <div className="lw-strength">
        <span className="lw-chip">Strength: {strength.label}</span>
        <div className="lw-strength-meter">
          <div
            className="lw-strength-bar"
            style={{ width: `${strengthPercent}%`, background: strength.color }}
          />
        </div>
      </div>

      {shouldConfirm ? (
        <label className="lw-grid">
          <span className="lw-helper">Confirm passphrase</span>
          <input
            className="lw-input"
            type="password"
            value={confirmPassphrase}
            onChange={(event) => onConfirmChange?.(event.target.value)}
            autoComplete="new-password"
          />
          <span className="lw-helper">
            {confirmPassphrase.length === 0 ? 'Type again to confirm' : isMatch ? 'Match' : 'Does not match'}
          </span>
        </label>
      ) : null}

      {onBip39PassphraseChange ? (
        <>
          <div className="lw-divider" />
          <label className="lw-grid">
            <span className="lw-helper">BIP39 passphrase (25th word)</span>
            <input
              className="lw-input"
              type="text"
              value={bip39Passphrase}
              onChange={(event) => onBip39PassphraseChange(event.target.value)}
              autoComplete="off"
            />
          </label>
        </>
      ) : null}
    </section>
  );
}
