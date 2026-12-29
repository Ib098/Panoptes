import type { DorkEntry, DorksBundle, TargetContext } from '../types/audit';
import { TargetValidator } from '../utils/target-validator';

export class DorksGenerator {
  public static generate(target: TargetContext, observedIp?: string): DorksBundle {
    const safeHost = TargetValidator.sanitizeTargetToken(target.hostname);
    const safeRoot = TargetValidator.sanitizeTargetToken(target.rootDomain);

    if (target.isLocalOrPrivate || !safeHost || !safeRoot) {
      return {
        hostname: safeHost || target.hostname,
        rootDomain: safeRoot || target.rootDomain,
        generatedAt: Date.now(),
        entries: []
      };
    }

    const entries: DorkEntry[] = [];

    // NAT-07: Dorks Google (templates sincronizados com docs/01-CATALOGO-PRESETS-RECON.md)
    const googleTemplates: Array<{
      id: string;
      category: DorkEntry['category'];
      title: string;
      description: string;
      query: string;
    }> = [
      {
        id: 'google-docs',
        category: 'files-exposure',
        title: 'Documentos Públicos',
        description: 'Planilhas, PDFs e documentos indexados no domínio.',
        query: `site:${safeHost} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:csv)`
      },
      {
        id: 'google-configs',
        category: 'files-exposure',
        title: 'Arquivos de Configuração / Logs',
        description: 'Arquivos XML, JSON, logs, TXT ou .env expostos.',
        query: `site:${safeHost} (filetype:xml OR filetype:json OR filetype:log OR filetype:txt OR filetype:env)`
      },
      {
        id: 'google-dirlist',
        category: 'files-exposure',
        title: 'Listagem de Diretórios',
        description: 'Diretórios abertos com índice público.',
        query: `site:${safeHost} intitle:"index of"`
      },
      {
        id: 'google-panels',
        category: 'login-admin',
        title: 'Portais e Painéis Expostos',
        description: 'Páginas de login, admin, portal ou dashboard indexadas.',
        query: `site:${safeHost} (inurl:login OR inurl:admin OR inurl:portal OR inurl:dashboard)`
      },
      {
        id: 'google-subdomains',
        category: 'subdomains-surface',
        title: 'Subdomínios Indexados',
        description: 'Subdomínios públicos encontrados pelo buscador excluindo www.',
        query: `site:*.${safeRoot} -www.${safeRoot}`
      },
      {
        id: 'google-errors',
        category: 'api-docs',
        title: 'Erros e Stack Traces',
        description: 'Mensagens de erro de aplicação ou banco indexadas.',
        query: `site:${safeHost} ("Fatal error" OR "Warning:" OR "Stack trace" OR "SQL syntax")`
      }
    ];

    for (const tpl of googleTemplates) {
      entries.push({
        id: tpl.id,
        provider: 'google',
        category: tpl.category,
        title: tpl.title,
        description: tpl.description,
        query: tpl.query,
        launchUrl: `https://www.google.com/search?q=${encodeURIComponent(tpl.query)}`
      });
    }

    // NAT-08: Dorks Shodan
    const shodanHostnameQuery = `hostname:"${safeHost}"`;
    entries.push({
      id: 'shodan-hostname',
      provider: 'shodan',
      category: 'infra-certs',
      title: 'Shodan por Hostname',
      description: 'Serviços e portas associados ao hostname ativo.',
      query: shodanHostnameQuery,
      launchUrl: `https://www.shodan.io/search?query=${encodeURIComponent(shodanHostnameQuery)}`
    });

    const shodanSslQuery = `ssl.cert.subject.cn:"${safeRoot}"`;
    entries.push({
      id: 'shodan-ssl-cn',
      provider: 'shodan',
      category: 'infra-certs',
      title: 'Shodan por Certificado SSL',
      description: 'Hosts apresentando certificado TLS do domínio raiz.',
      query: shodanSslQuery,
      launchUrl: `https://www.shodan.io/search?query=${encodeURIComponent(shodanSslQuery)}`
    });

    const validIp =
      observedIp && TargetValidator.isIpAddress(observedIp) && !TargetValidator.isLocalOrPrivateHost(observedIp)
        ? observedIp.trim()
        : null;

    if (validIp) {
      const shodanIpQuery = `ip:"${validIp}"`;
      entries.push({
        id: 'shodan-host-ip',
        provider: 'shodan',
        category: 'infra-certs',
        title: 'Shodan por IP de Borda',
        description: 'Portas e banners associados ao IP de borda observado.',
        query: shodanIpQuery,
        launchUrl: `https://www.shodan.io/search?query=${encodeURIComponent(shodanIpQuery)}`
      });
    }

    // NAT-09: Dorks Censys
    entries.push({
      id: 'censys-hosts-domain',
      provider: 'censys',
      category: 'infra-certs',
      title: 'Censys Hosts (Domínio)',
      description: 'Infraestrutura e serviços públicos vinculados ao domínio.',
      query: safeHost,
      launchUrl: `https://search.censys.io/search?resource=hosts&q=${encodeURIComponent(safeHost)}`
    });

    const censysCertQuery = `names: "${safeRoot}"`;
    entries.push({
      id: 'censys-certs-root',
      provider: 'censys',
      category: 'infra-certs',
      title: 'Censys Certificados (CT)',
      description: 'Certificados TLS públicos emitidos para o domínio raiz.',
      query: censysCertQuery,
      launchUrl: `https://search.censys.io/certificates?q=${encodeURIComponent(censysCertQuery)}`
    });

    if (validIp) {
      entries.push({
        id: 'censys-host-ip',
        provider: 'censys',
        category: 'infra-certs',
        title: 'Censys Host por IP',
        description: 'Visão consolidada do IP de borda no Censys.',
        query: validIp,
        launchUrl: `https://search.censys.io/hosts/${encodeURIComponent(validIp)}`
      });
    }

    return {
      hostname: safeHost,
      rootDomain: safeRoot,
      generatedAt: Date.now(),
      entries
    };
  }
}
