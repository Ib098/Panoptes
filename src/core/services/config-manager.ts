import type { LocalBridgeConfig } from '../types/audit';

export const DEFAULT_LOCAL_BRIDGE_CONFIG: Readonly<LocalBridgeConfig> = {
  enabled: false,
  host: '127.0.0.1',
  port: 0
};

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
   */
  public static async getLocalBridgeConfig(): Promise<LocalBridgeConfig> {
    return new Promise((resolve) => {
      chrome.storage.local.get([this.LOCAL_BRIDGE_KEY], (result) => {
        const raw = result[this.LOCAL_BRIDGE_KEY] as Partial<LocalBridgeConfig> | undefined;
        if (!raw || typeof raw !== 'object') {
          resolve({ ...DEFAULT_LOCAL_BRIDGE_CONFIG });
          return;
        }
        const port =
          typeof raw.port === 'number' && Number.isInteger(raw.port) && raw.port >= 0 && raw.port <= 65535
            ? raw.port
            : 0;
        resolve({
          enabled: raw.enabled === true,
          host: '127.0.0.1',
          port
        });
      });
    });
  }

  public static async setLocalBridgeConfig(config: Partial<LocalBridgeConfig>): Promise<LocalBridgeConfig> {
    const port =
      typeof config.port === 'number' && Number.isInteger(config.port) && config.port >= 0 && config.port <= 65535
        ? config.port
        : 0;
    const normalized: LocalBridgeConfig = {
      enabled: config.enabled === true,
      host: '127.0.0.1',
      port
    };
    await new Promise<void>((resolve) => {
      chrome.storage.local.set({ [this.LOCAL_BRIDGE_KEY]: normalized }, () => resolve());
    });
    return normalized;
  }
}
