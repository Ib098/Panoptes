import { TargetValidator } from '../utils/target-validator';

const REQUEST_TIMEOUT_MS = 8_000;

export class SubdomainScanner {
  public static extractRootDomain(hostname: string): string {
    return TargetValidator.extractRootDomain(hostname);
  }

  public static async scan(rootDomain: string): Promise<string[]> {
    const cleanDomain = (rootDomain || '').trim().toLowerCase().replace(/\.$/, '');
    if (
      !cleanDomain ||
      !TargetValidator.isValidHostname(cleanDomain) ||
      TargetValidator.isIpAddress(cleanDomain) ||
      TargetValidator.isLocalOrPrivateHost(cleanDomain)
    ) {
      return [];
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    try {
      const response = await fetch(
        `https://crt.sh/?q=${encodeURIComponent(`%.${cleanDomain}`)}&output=json`,
        {
          method: 'GET',
          credentials: 'omit',
          cache: 'no-store',
          signal: controller.signal
        }
      );
      if (!response.ok) return [];

      const records = (await response.json()) as Array<{ name_value?: string }>;
      const subdomainsSet = new Set<string>();

      for (const item of records) {
        if (!item.name_value) continue;
        const names = item.name_value.split('\n');
        for (let name of names) {
          name = name.trim().toLowerCase();
          if (name.startsWith('*.')) name = name.slice(2);
          if (name.endsWith(cleanDomain) && name !== cleanDomain) {
            subdomainsSet.add(name);
          }
        }
      }

      return Array.from(subdomainsSet).sort();
    } catch {
      return [];
    } finally {
      clearTimeout(timer);
    }
  }
}
