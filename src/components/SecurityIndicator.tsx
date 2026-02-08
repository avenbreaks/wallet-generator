import './components.css';

interface SecurityIndicatorProps {
  isOffline?: boolean;
  isLocked: boolean;
  autoLockMs?: number;
  lastActivity?: number;
  buildVersion?: string;
  buildHash?: string;
  instructions?: string[];
}

const DEFAULT_INSTRUCTIONS = [
  'Keep this page offline whenever possible.',
  'Avoid sharing your screen while viewing secrets.',
  'Wipe the session after exporting or copying keys.'
];

function formatDuration(ms: number): string {
  const clamped = Math.max(0, ms);
  const minutes = Math.floor(clamped / 60000);
  const seconds = Math.floor((clamped % 60000) / 1000);
  return `${minutes}:${seconds.toString().padStart(2, '0')}`;
}

export function SecurityIndicator({
  isOffline,
  isLocked,
  autoLockMs,
  lastActivity,
  buildVersion,
  buildHash,
  instructions = DEFAULT_INSTRUCTIONS
}: SecurityIndicatorProps) {
  const offlineStatus =
    isOffline ?? (typeof navigator !== 'undefined' ? !navigator.onLine : true);

  let remaining = 'n/a';
  if (autoLockMs !== undefined && lastActivity !== undefined) {
    remaining = formatDuration(autoLockMs - (Date.now() - lastActivity));
  }

  return (
    <section className="lw-card lw-grid">
      <div className="lw-row">
        <span className="lw-pill">Security</span>
        <span className="lw-helper">Local session status</span>
      </div>

      <div className="lw-status">
        <div className="lw-status-item">
          Status: {isLocked ? 'Locked' : 'Unlocked'}
        </div>
        <div className="lw-status-item">
          Offline: {offlineStatus ? 'Yes' : 'No'}
        </div>
        <div className="lw-status-item">Auto-lock: {remaining}</div>
      </div>

      {(buildVersion || buildHash) && (
        <div className="lw-key-line">
          {buildVersion && <div className="lw-helper">Version: {buildVersion}</div>}
          {buildHash && <div className="lw-helper">Build hash: {buildHash}</div>}
        </div>
      )}

      <div className="lw-divider" />
      <div className="lw-grid">
        {instructions.map((instruction, index) => (
          <div key={index} className="lw-helper">
            {instruction}
          </div>
        ))}
      </div>
    </section>
  );
}
