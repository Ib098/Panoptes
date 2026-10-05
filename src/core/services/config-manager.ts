export class ConfigManager {
  private static readonly SHODAN_KEY = 'panoptes_shodan_api_key';

  public static async getShodanKey(): Promise<string | null> {
    return new Promise((resolve) => {
      chrome.storage.local.get([this.SHODAN_KEY], (result) => {
        const key = result[this.SHODAN_KEY];
        // Validação estrita de tipo para satisfazer o compilador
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
}