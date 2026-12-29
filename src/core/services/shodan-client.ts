import { TargetValidator } from '../utils/target-validator';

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

const REQUEST_TIMEOUT_MS = 8_000;

async function fetchWithTimeout(url: string): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    return await fetch(url, {
      method: 'GET',
      credentials: 'omit',
      cache: 'no-store',
      signal: controller.signal
    });
  } finally {
    clearTimeout(timer);
  }
}

export class ShodanClient {
  private static readonly BASE_URL = 'https://api.shodan.io';
  private static readonly INTERNET_DB_URL = 'https://internetdb.shodan.io';

  public static async scanIp(ip: string, apiKey?: string | null): Promise<ShodanHostData> {
    const cleanIp = (ip || '').trim();
    if (!TargetValidator.isIpAddress(cleanIp) || TargetValidator.isLocalOrPrivateHost(cleanIp)) {
      return {
        error: 'IP inválido ou privado bloqueado para consulta OSINT externa.'
      } as ShodanHostData;
    }

    const encodedIp = encodeURIComponent(cleanIp);
    const trimmedKey = typeof apiKey === 'string' ? apiKey.trim() : '';

    // 1. Tenta a API Oficial da Shodan se houver chave configurada
    if (trimmedKey) {
      try {
        const response = await fetchWithTimeout(
          `${this.BASE_URL}/shodan/host/${encodedIp}?key=${encodeURIComponent(trimmedKey)}`
        );

        if (response.ok) {
          const data = await response.json();
          return {
            ip_str: data.ip_str || cleanIp,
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
        // Falha de rede ou timeout: avança para o fallback aberto
      }
    }

    // 2. Fallback Aberto: Shodan InternetDB + Resolução ASN/ISP
    return await this.scanOpenPipeline(cleanIp, encodedIp);
  }

  private static async scanOpenPipeline(cleanIp: string, encodedIp: string): Promise<ShodanHostData> {
    try {
      // Consulta paralela: Portas/CVEs via Shodan InternetDB + Org/ASN via IPWhois
      const [shodanDbRes, geoRes] = await Promise.allSettled([
        fetchWithTimeout(`${this.INTERNET_DB_URL}/${encodedIp}`),
        fetchWithTimeout(`https://ipwho.is/${encodedIp}`)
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
        ip_str: cleanIp,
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
