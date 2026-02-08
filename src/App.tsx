import { useMemo, useState } from 'react';
import './App.css';
import { GeneratePage } from './pages/GeneratePage';
import { RestorePage } from './pages/RestorePage';
import { ExportPage } from './pages/ExportPage';
import { ImportPage } from './pages/ImportPage';
import { SecurityIndicator } from './components';
import { FileService, SecurityService, WalletService } from './services';

function App() {
  const securityService = useMemo(() => new SecurityService(), []);
  const walletService = useMemo(() => new WalletService(securityService), [securityService]);
  const fileService = useMemo(() => new FileService(), []);

  const [session, setSession] = useState(() => walletService.getSession());
  const [activeTab, setActiveTab] = useState<'generate' | 'restore' | 'export' | 'import'>('generate');

  const commonProps = {
    session,
    walletService,
    securityService,
    onSessionChange: setSession
  };

  return (
    <div className="app-shell">
      <header className="app-header">
        <div>
          <p className="app-kicker">Local Wallet Generator</p>
          <h1>EVM Offline Vault</h1>
          <p className="app-subtitle">
            Generate, restore, and export keystores without leaving this device.
          </p>
        </div>
        <nav className="app-tabs">
          {[
            ['generate', 'Generate'],
            ['restore', 'Restore'],
            ['export', 'Export'],
            ['import', 'Import']
          ].map(([key, label]) => (
            <button
              key={key}
              className={`tab-button ${activeTab === key ? 'active' : ''}`}
              type="button"
              onClick={() => setActiveTab(key as typeof activeTab)}
            >
              {label}
            </button>
          ))}
        </nav>
      </header>

      <main className="app-main">
        <section className="app-content">
          {activeTab === 'generate' && <GeneratePage {...commonProps} />}
          {activeTab === 'restore' && <RestorePage {...commonProps} />}
          {activeTab === 'export' && <ExportPage session={session} fileService={fileService} />}
          {activeTab === 'import' && (
            <ImportPage
              session={session}
              walletService={walletService}
              securityService={securityService}
              fileService={fileService}
              onSessionChange={setSession}
            />
          )}
        </section>

        <aside className="app-sidebar">
          <SecurityIndicator
            isLocked={session.isLocked}
            lastActivity={session.lastActivity}
            autoLockMs={3 * 60 * 1000}
            buildVersion="v0"
          />
          <section className="lw-card lw-grid">
            <div className="lw-row">
              <span className="lw-pill">Session</span>
              <span className="lw-helper">{session.accounts.length} accounts</span>
            </div>
            <div className="lw-row">
              <button
                className="lw-button secondary"
                type="button"
                onClick={() => {
                  walletService.lockSession();
                  setSession(walletService.getSession());
                }}
              >
                Lock
              </button>
              <button
                className="lw-button ghost"
                type="button"
                onClick={() => {
                  walletService.wipeSession();
                  setSession(walletService.getSession());
                }}
              >
                Wipe session
              </button>
            </div>
          </section>
        </aside>
      </main>
    </div>
  );
}

export default App;
