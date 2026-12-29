import type { LocalBridgeConfig } from '../types/audit';

export const DEFAULT_LOCAL_BRIDGE_CONFIG: Readonly<LocalBridgeConfig> = {
  enabled: false,
  host: '127.0.0.1',
  port: 0,
  token: ''
};

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/g;

function normalizeBridgePort(rawPort: unknown): number {
  if (typeof rawPort === 'number' && Number.isInteger(rawPort)) {
    if (rawPort === 0) return 0;
    if (rawPort >= 1024 && rawPort <= 65535) return rawPort;
  }
  return 0;
}

function normalizeBridgeToken(rawToken: unknown): string {
  if (typeof rawToken !== 'string') return '';
  return rawToken.replace(CONTROL_CHARS_REGEX, '').trim().slice(0, 256);
}

export class ConfigManager {
  private static readonly SHODAN_KEY = 'panoptes_shodan_api_key';
  private static readonly LOCAL_BRIDGE_KEY = 'panoptes_local_bridge_config';

  public static async getShodanKey(): Promise<string | null> {
    return new Promise((resolve) => {
      chrome.storage.local.get([this.SHODAN_KEY], (result) => {
        const key = result[this.SHODAN_KEY];
        resolve(typeof key === 'string' ? key : null);
      });
    });
  }

  public static async setShodanKey(key: string): Promise<void> {
    return new Promise((resolve) => {
      chrome.storage.local.set({ [this.SHODAN_KEY]: key }, () => {
        resolve();
      });
    });
  }

  /**
   * Contrato opcional para Ponte Local (BRG-01 a BRG-05).
   * Sempre desligada por padrão (enabled: false) e restrita a 127.0.0.1.
   * O token fica isolado em chrome.storage.local e nunca é exportado.
   */
  public static async getLocalBridgeConfig(): Promise<LocalBridgeConfig> {
    return new Promise((resolve) => {
      chrome.storage.local.get([this.LOCAL_BRIDGE_KEY], (result) => {
        const raw = result[this.LOCAL_BRIDGE_KEY] as Partial<LocalBridgeConfig> | undefined;
        if (!raw || typeof raw !== 'object') {
          resolve({ ...DEFAULT_LOCAL_BRIDGE_CONFIG });
          return;
        }
        resolve({
          enabled: raw.enabled === true,
          host: '127.0.0.1',
          port: normalizeBridgePort(raw.port),
          token: normalizeBridgeToken(raw.token)
        });
      });
    });
  }

  public static async setLocalBridgeConfig(config: Partial<LocalBridgeConfig>): Promise<LocalBridgeConfig> {
    const normalized: LocalBridgeConfig = {
      enabled: config.enabled === true,
      host: '127.0.0.1',
      port: normalizeBridgePort(config.port),
      token: normalizeBridgeToken(config.token)
    };
    await new Promise<void>((resolve) => {
      chrome.storage.local.set({ [this.LOCAL_BRIDGE_KEY]: normalized }, () => resolve());
    });
    return normalized;
  }
}
