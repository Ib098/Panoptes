export class SubdomainScanner {
  public static extractRootDomain(hostname: string): string {
    const parts = hostname.toLowerCase().split('.');
    if (parts.length <= 2) return hostname;

    const twoPartTlds = ['com.br', 'gov.br', 'org.br', 'edu.br', 'net.br', 'co.uk'];
    const isCompound = twoPartTlds.some((tld) => hostname.endsWith(tld));

    if (isCompound && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  public static async scan(rootDomain: string): Promise<string[]> {
    try {
      const response = await fetch(`https://crt.sh/?q=%.${encodeURIComponent(rootDomain)}&output=json`);
      if (!response.ok) return [];

      const records = (await response.json()) as Array<{ name_value?: string }>;
      const subdomainsSet = new Set<string>();

      for (const item of records) {
        if (!item.name_value) continue;
        const names = item.name_value.split('\n');
        for (let name of names) {
          name = name.trim().toLowerCase();
          if (name.startsWith('*.')) name = name.slice(2);
          if (name.endsWith(rootDomain) && name !== rootDomain) {
            subdomainsSet.add(name);
          }
        }
      }

      return Array.from(subdomainsSet).sort();
    } catch {
      return [];
    }
  }
}