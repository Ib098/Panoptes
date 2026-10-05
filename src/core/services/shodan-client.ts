export interface ShodanHostData {
  ip_str: string;
  org: string;
  isp: string;
  asn: string;
  ports: number[];
  hostnames: string[];
  vulns?: string[];
  last_update?: string;
  source?: 'Shodan API (Premium)' | 'Shodan InternetDB (Open)';
  error?: string;
}

export class ShodanClient {
  private static readonly BASE_URL = 'https://api.shodan.io';
  private static readonly INTERNET_DB_URL = 'https://internetdb.shodan.io';

  public static async scanIp(ip: string, apiKey?: string | null): Promise<ShodanHostData> {
    // 1. Tenta a API Oficial da Shodan se houver chave configurada
    if (apiKey) {
      try {
        const response = await fetch(`${this.BASE_URL}/shodan/host/${ip}?key=${apiKey}`);
        
        if (response.ok) {
          const data = await response.json();
          return {
            ip_str: data.ip_str || ip,
            org: data.org || 'Desconhecido',
            isp: data.isp || 'Desconhecido',
            asn: data.asn || '',
            ports: data.ports || [],
            hostnames: data.hostnames || [],
            vulns: data.vulns || [],
            last_update: data.last_update,
            source: 'Shodan API (Premium)'
          };
        }

        const errData = await response.json();
        // Se o erro NÃO for de licença/créditos, propaga a mensagem
        if (!errData.error?.includes('membership') && !errData.error?.includes('credit')) {
          return { error: errData.error } as ShodanHostData;
        }
      } catch {
        // Falha de rede: avança para o fallback aberto
      }
    }

    // 2. Fallback Aberto: Shodan InternetDB + Resolução ASN/ISP
    return await this.scanOpenPipeline(ip);
  }

  private static async scanOpenPipeline(ip: string): Promise<ShodanHostData> {
    try {
      // Consulta paralela: Portas/CVEs via Shodan InternetDB + Org/ASN via IPWhois
      const [shodanDbRes, geoRes] = await Promise.allSettled([
        fetch(`${this.INTERNET_DB_URL}/${ip}`),
        fetch(`https://ipwho.is/${ip}`)
      ]);

      let ports: number[] = [];
      let hostnames: string[] = [];
      let vulns: string[] = [];

      if (shodanDbRes.status === 'fulfilled' && shodanDbRes.value.ok) {
        const dbData = await shodanDbRes.value.json();
        ports = dbData.ports || [];
        hostnames = dbData.hostnames || [];
        vulns = dbData.vulns || [];
      }

      let org = 'Desconhecido';
      let isp = 'Desconhecido';
      let asn = '';

      if (geoRes.status === 'fulfilled' && geoRes.value.ok) {
        const geoData = await geoRes.value.json();
        if (geoData.success !== false) {
          org = geoData.connection?.org || geoData.org || 'Desconhecido';
          isp = geoData.connection?.isp || geoData.isp || 'Desconhecido';
          asn = geoData.connection?.asn ? `AS${geoData.connection.asn}` : '';
        }
      }

      return {
        ip_str: ip,
        org,
        isp,
        asn,
        ports,
        hostnames,
        vulns,
        source: 'Shodan InternetDB (Open)'
      };
    } catch {
      return { error: 'Não foi possível mapear a infraestrutura deste host.' } as ShodanHostData;
    }
  }
}