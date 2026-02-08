/**
 * Security service for session protection features.
 * Handles auto-lock timer, clipboard management, and confirmations.
 */

export class SecurityService {
  private autoLockTimeoutMs: number;
  private autoLockTimer: number | null = null;
  private autoLockCallback: (() => void) | null = null;
  private clipboardTimer: number | null = null;

  constructor(autoLockTimeoutMs: number = 3 * 60 * 1000) {
    this.autoLockTimeoutMs = autoLockTimeoutMs;
  }

  setAutoLockTimeout(timeoutMs: number): void {
    this.autoLockTimeoutMs = timeoutMs;
    this.resetAutoLock();
  }

  startAutoLock(onLock: () => void): void {
    this.autoLockCallback = onLock;
    this.resetAutoLock();
  }

  recordActivity(): void {
    this.resetAutoLock();
  }

  stopAutoLock(): void {
    if (this.autoLockTimer !== null) {
      window.clearTimeout(this.autoLockTimer);
      this.autoLockTimer = null;
    }
  }

  stopAllTimers(): void {
    this.stopAutoLock();
    if (this.clipboardTimer !== null) {
      window.clearTimeout(this.clipboardTimer);
      this.clipboardTimer = null;
    }
  }

  confirmSensitiveAction(message: string): boolean {
    if (typeof window === 'undefined' || typeof window.confirm !== 'function') {
      return false;
    }
    return window.confirm(message);
  }

  isClipboardAvailable(): boolean {
    return typeof navigator !== 'undefined' && !!navigator.clipboard?.writeText;
  }

  async writeToClipboard(text: string, clearAfterMs: number = 15000): Promise<void> {
    if (!this.isClipboardAvailable()) {
      throw new Error('Clipboard API is not available');
    }
    await navigator.clipboard.writeText(text);
    this.scheduleClipboardClear(clearAfterMs);
  }

  scheduleClipboardClear(delayMs: number): void {
    if (!this.isClipboardAvailable()) {
      return;
    }
    if (this.clipboardTimer !== null) {
      window.clearTimeout(this.clipboardTimer);
    }
    this.clipboardTimer = window.setTimeout(() => {
      navigator.clipboard.writeText('').catch(() => undefined);
    }, delayMs);
  }

  clearClipboard(): void {
    if (!this.isClipboardAvailable()) {
      return;
    }
    navigator.clipboard.writeText('').catch(() => undefined);
  }

  wipeString(value: string): string {
    void value;
    return '';
  }

  wipeBytes(bytes: Uint8Array | ArrayBuffer): void {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    view.fill(0);
  }

  wipeObjectStrings(target: Record<string, unknown>, keys: string[]): void {
    for (const key of keys) {
      if (!(key in target)) {
        continue;
      }
      const value = target[key];
      if (typeof value === 'string') {
        target[key] = this.wipeString(value);
        continue;
      }
      if (value instanceof Uint8Array) {
        this.wipeBytes(value);
        target[key] = undefined;
        continue;
      }
      if (value instanceof ArrayBuffer) {
        this.wipeBytes(value);
        target[key] = undefined;
        continue;
      }
      if (Array.isArray(value)) {
        value.length = 0;
        target[key] = value;
        continue;
      }
      target[key] = undefined;
    }
  }

  private resetAutoLock(): void {
    if (!this.autoLockCallback) {
      return;
    }
    if (this.autoLockTimer !== null) {
      window.clearTimeout(this.autoLockTimer);
    }
    this.autoLockTimer = window.setTimeout(() => {
      this.autoLockCallback?.();
    }, this.autoLockTimeoutMs);
  }
}
