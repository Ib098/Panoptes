import { CookieAnalyzer } from '../engines/cookie-analyzer';
import {
  REPORT_SCHEMA_VERSION,
  type ExportOptions,
  type ExportedCveFinding,
  type PanoptesExportReportV1,
  type PublicFileKind,
  type TabAuditState
} from '../types/audit';
import { TargetValidator } from '../utils/target-validator';

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/g;
const MAX_MD_PREVIEW_CHARS = 2048;

function escapeMarkdownTableCell(raw: string): string {
  return raw
    .replace(CONTROL_CHARS_REGEX, ' ')
    .replace(/\r?\n/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .replace(/\*/g, '\\*')
    .replace(/_/g, '\\_')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/</g, '\\<')
    .replace(/>/g, '\\>')
    .trim();
}

// Remove sequências ANSI (CSI) e caracteres de controle C0/C1, preservando apenas \n e \t em blocos.
const ANSI_ESCAPE_REGEX = /\u001b\[[0-?]*[ -/]*[@-~]/g;
const BLOCK_CONTROL_CHARS_REGEX = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;

function formatInlineCode(raw: string, escapePipeForTable = false): string {
  let sanitized = raw.replace(ANSI_ESCAPE_REGEX, '').replace(CONTROL_CHARS_REGEX, ' ').replace(/\r?\n/g, ' ').trim();
  if (escapePipeForTable) {
    sanitized = sanitized.replace(/\|/g, '\\|');
  }
  if (!sanitized) return '`-`';

  const matches = sanitized.match(/`+/g);
  const maxRun = matches ? Math.max(...matches.map((m) => m.length)) : 0;
  const fence = '`'.repeat(maxRun + 1);
  const needsPadding = sanitized.startsWith('`') || sanitized.endsWith('`');
  return needsPadding ? `${fence} ${sanitized} ${fence}` : `${fence}${sanitized}${fence}`;
}

function formatInlineCodeCell(raw: string): string {
  return formatInlineCode(raw, true);
}

function formatFencedBlock(raw: string, lang = 'text'): string {
  const safeLang = /^[a-z0-9_-]+$/i.test(lang) ? lang : 'text';
  const sanitized = raw
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .replace(ANSI_ESCAPE_REGEX, '')
    .replace(BLOCK_CONTROL_CHARS_REGEX, '');
  const matches = sanitized.match(/`+/g);
  const maxRun = matches ? Math.max(...matches.map((m) => m.length)) : 0;
  const fence = '`'.repeat(Math.max(3, maxRun + 1));
  return `${fence}${safeLang}\n${sanitized}\n${fence}`;
}

function toIso(ts: number): string {
  return new Date(ts).toISOString();
}

function buildConsolidatedCves(audit: TabAuditState): ExportedCveFinding[] {
  const findings: ExportedCveFinding[] = [];
  const seen = new Set<string>();

  for (const tech of audit.technologies) {
    for (const vuln of tech.vulnerabilities) {
      const key = `${vuln.cveId}|${tech.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        source: 'tech-fingerprint',
        technology: tech.name,
        version: tech.version,
        cveId: vuln.cveId,
        severity: vuln.severity,
        affectedVersions: vuln.affectedVersions,
        summary: vuln.summary
      });
    }
  }

  if (audit.osint?.vulns) {
    for (const cveId of audit.osint.vulns) {
      const key = `${cveId}|`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        source: 'shodan-osint',
        cveId
      });
    }
  }

  return findings;
}

export class ReportExporter {
  public static buildPayload(audit: TabAuditState, options: ExportOptions = {}): PanoptesExportReportV1 {
    const now = options.now ?? Date.now();
    const toolVersion = options.toolVersion ?? '0.1.0';
    const targetCtx = TargetValidator.parseTarget(audit.url);
    const hostname = targetCtx?.hostname ?? audit.origin;
    const rootDomain = targetCtx?.rootDomain ?? TargetValidator.extractRootDomain(hostname);

    const assessments = Object.values(audit.report.headers).map((h) => ({
      name: h.name,
      present: h.present,
      value: h.value,
      score: h.score,
      maxScore: h.maxScore,
      description: h.description
    }));

    const cookies = audit.cookieSecurity ?? CookieAnalyzer.emptyReport();
    const cves = buildConsolidatedCves(audit);
    const scope = audit.recon?.scope;

    return {
      schemaVersion: REPORT_SCHEMA_VERSION,
      tool: {
        name: 'Panoptes Inspector',
        version: toolVersion
      },
      exportedAt: toIso(now),
      target: {
        tabId: audit.tabId,
        url: audit.url,
        origin: audit.origin,
        hostname,
        rootDomain,
        ip: audit.ip ?? null,
        statusCode: audit.statusCode,
        auditedAt: toIso(audit.timestamp)
      },
      headers: {
        grade: audit.report.grade,
        scorePercentage: audit.report.scorePercentage,
        totalScore: audit.report.totalScore,
        maxPossibleScore: audit.report.maxPossibleScore,
        assessments
      },
      cookies,
      technologies: audit.technologies.map((t) => ({
        name: t.name,
        category: t.category,
        version: t.version,
        confidence: t.confidence,
        evidenceSources: t.evidence ? Array.from(new Set(t.evidence.map((e) => e.source))) : [],
        vulnerabilityCount: t.vulnerabilities.length
      })),
      cves,
      osint: audit.osint && !audit.osint.error
        ? {
            available: true,
            source: audit.osint.source,
            ip: audit.osint.ip_str,
            org: audit.osint.org,
            isp: audit.osint.isp,
            asn: audit.osint.asn,
            ports: [...audit.osint.ports],
            hostnames: [...audit.osint.hostnames],
            vulns: audit.osint.vulns ? [...audit.osint.vulns] : [],
            lastUpdate: audit.osint.last_update
          }
        : {
            available: false,
            ports: [],
            hostnames: [],
            vulns: []
          },
      subdomains: {
        count: audit.subdomains?.length ?? 0,
        items: audit.subdomains ? [...audit.subdomains] : []
      },
      recon: {
        scope:
          scope && scope.origin === audit.origin && scope.expiresAt > now
            ? {
                authorized: true,
                origin: scope.origin,
                confirmedAt: toIso(scope.confirmedAt),
                expiresAt: toIso(scope.expiresAt),
                ticketRef: scope.ticketRef,
                ackVersion: scope.ackVersion
              }
            : {
                authorized: false
              },
        surface: audit.recon?.surface
          ? {
              extractedAt: toIso(audit.recon.surface.extractedAt),
              pageUrl: audit.recon.surface.pageUrl,
              truncated: audit.recon.surface.truncated,
              stats: { ...audit.recon.surface.stats },
              links: audit.recon.surface.links,
              emails: audit.recon.surface.emails,
              endpoints: audit.recon.surface.endpoints
            }
          : undefined,
        jsEndpoints: audit.recon?.jsEndpoints
          ? {
              checkedAt: toIso(audit.recon.jsEndpoints.checkedAt),
              scriptsScanned: audit.recon.jsEndpoints.scriptsScanned,
              scriptsFailed: audit.recon.jsEndpoints.scriptsFailed,
              truncated: audit.recon.jsEndpoints.truncated,
              endpoints: audit.recon.jsEndpoints.endpoints
            }
          : undefined,
        publicFiles: audit.recon?.publicFiles
          ? {
              checkedAt: toIso(audit.recon.publicFiles.checkedAt),
              results: audit.recon.publicFiles.results
            }
          : undefined,
        bridgeResults: audit.recon?.bridgeResults
          ? Object.values(audit.recon.bridgeResults)
              .filter((item): item is NonNullable<typeof item> => Boolean(item))
              .map((item) => ({
                presetId: item.presetId,
                tool: item.tool,
                target: item.target,
                executedAt: toIso(item.executedAt),
                exitCode: item.exitCode,
                timedOut: item.timedOut,
                truncated: item.truncated,
                durationMs: item.durationMs,
                output: item.output,
                summary: item.summary
              }))
          : undefined
      }
    };
  }

  public static toJson(audit: TabAuditState, options: ExportOptions = {}): string {
    return JSON.stringify(this.buildPayload(audit, options), null, 2) + '\n';
  }

  public static toMarkdown(audit: TabAuditState, options: ExportOptions = {}): string {
    const p = this.buildPayload(audit, options);
    const lines: string[] = [];

    // 1. Cabeçalho e Metadados do Alvo
    lines.push(`# Relatório Panoptes Inspector`);
    lines.push('');
    lines.push(`- **Schema:** ${formatInlineCode(p.schemaVersion)}`);
    lines.push(`- **Origem:** ${formatInlineCode(p.target.origin)}`);
    lines.push(`- **Hostname:** ${formatInlineCode(p.target.hostname)}`);
    lines.push(`- **IP de Borda:** ${p.target.ip ? formatInlineCode(p.target.ip) : '_não identificado_'}`);
    lines.push(`- **Status HTTP:** ${formatInlineCode(String(p.target.statusCode))}`);
    lines.push(`- **Auditado em (UTC):** ${formatInlineCode(p.target.auditedAt)}`);
    lines.push(`- **Exportado em (UTC):** ${formatInlineCode(p.exportedAt)}`);
    lines.push(
      `- **Escopo Autorizado:** ${p.recon.scope.authorized ? 'Sim' : 'Não (somente passivo)'}${
        p.recon.scope.ticketRef ? ` | Ticket: ${formatInlineCode(p.recon.scope.ticketRef)}` : ''
      }`
    );
    lines.push('');

    // 2. Cabeçalhos HTTP
    lines.push(`## 1. Cabeçalhos de Segurança HTTP`);
    lines.push('');
    lines.push(`- **Nota:** ${formatInlineCode(p.headers.grade)} (${p.headers.scorePercentage}% — ${p.headers.totalScore}/${p.headers.maxPossibleScore})`);
    lines.push('');
    lines.push(`| Cabeçalho | Presente | Pontuação | Valor |`);
    lines.push(`| :--- | :---: | :---: | :--- |`);
    for (const h of p.headers.assessments) {
      const val = h.value ? formatInlineCodeCell(h.value.slice(0, 120)) : '—';
      lines.push(`| ${escapeMarkdownTableCell(h.name)} | ${h.present ? 'Sim' : 'Não'} | ${h.score}/${h.maxScore} | ${val} |`);
    }
    lines.push('');

    // 3. Auditoria de Flags de Cookies
    lines.push(`## 2. Auditoria de Flags de Cookies (\`Set-Cookie\`)`);
    lines.push('');
    if (p.cookies.totalObserved === 0) {
      lines.push(`_Nenhum cabeçalho \`Set-Cookie\` observado na resposta principal desta origem._`);
    } else {
      lines.push(
        `- **Resumo:** Total ${p.cookies.totalObserved} | Risco Geral: ${formatInlineCode(p.cookies.overallRisk)} | Conformes: ${p.cookies.compliantCount} | Alta: ${p.cookies.highRiskCount} | Média: ${p.cookies.mediumRiskCount} | Baixa: ${p.cookies.lowRiskCount}`
      );
      lines.push('');
      lines.push(`| Nome | HttpOnly | Secure | SameSite | Risco | Observações |`);
      lines.push(`| :--- | :---: | :---: | :---: | :---: | :--- |`);
      for (const c of p.cookies.cookies) {
        const obs = c.issues.length > 0 ? c.issues.map((i) => escapeMarkdownTableCell(i.message)).join('; ') : '—';
        lines.push(
          `| ${formatInlineCodeCell(c.name)} | ${c.httpOnly ? 'Sim' : 'Não'} | ${c.secure ? 'Sim' : 'Não'} | ${c.sameSite} | ${c.riskLevel} | ${obs} |`
        );
      }
    }
    lines.push('');

    // 4. Tecnologias Detectadas
    lines.push(`## 3. Tecnologias Detectadas`);
    lines.push('');
    if (p.technologies.length === 0) {
      lines.push(`_Nenhuma tecnologia identificada._`);
    } else {
      lines.push(`| Tecnologia | Categoria | Versão | Confiança | CVEs |`);
      lines.push(`| :--- | :--- | :---: | :---: | :---: |`);
      for (const t of p.technologies) {
        lines.push(
          `| ${escapeMarkdownTableCell(t.name)} | ${escapeMarkdownTableCell(t.category)} | ${t.version ? formatInlineCodeCell(t.version) : '—'} | ${t.confidence}% | ${t.vulnerabilityCount} |`
        );
      }
    }
    lines.push('');

    // 5. CVEs Correlacionadas
    lines.push(`## 4. Vulnerabilidades / CVEs Correlacionadas`);
    lines.push('');
    if (p.cves.length === 0) {
      lines.push(`_Nenhuma CVE correlacionada para as tecnologias ou IP observados._`);
    } else {
      lines.push(`| CVE | Severidade | Origem | Tecnologia | Resumo |`);
      lines.push(`| :--- | :---: | :--- | :--- | :--- |`);
      for (const c of p.cves) {
        lines.push(
          `| ${formatInlineCodeCell(c.cveId)} | ${c.severity ?? '—'} | ${escapeMarkdownTableCell(c.source)} | ${c.technology ? escapeMarkdownTableCell(c.technology) : '—'} | ${c.summary ? escapeMarkdownTableCell(c.summary) : '—'} |`
        );
      }
    }
    lines.push('');

    // 6. OSINT de Infraestrutura
    lines.push(`## 5. OSINT de Infraestrutura`);
    lines.push('');
    if (!p.osint.available) {
      lines.push(`_Consulta OSINT não executada ou indisponível._`);
    } else {
      lines.push(`- **Fonte:** ${escapeMarkdownTableCell(p.osint.source ?? '—')}`);
      lines.push(`- **Organização:** ${formatInlineCode(p.osint.org ?? 'Desconhecido')}`);
      lines.push(`- **ISP:** ${formatInlineCode(p.osint.isp ?? 'Desconhecido')}`);
      lines.push(`- **ASN:** ${formatInlineCode(p.osint.asn || '—')}`);
      lines.push(`- **Portas Abertas:** ${p.osint.ports.length > 0 ? p.osint.ports.map((port) => formatInlineCode(String(port))).join(', ') : '—'}`);
      if (p.osint.hostnames.length > 0) {
        lines.push(`- **Hostnames:** ${p.osint.hostnames.map((h) => formatInlineCode(h)).join(', ')}`);
      }
    }
    lines.push('');

    // 7. Subdomínios
    lines.push(`## 6. Subdomínios (\`crt.sh\`)`);
    lines.push('');
    if (p.subdomains.count === 0) {
      lines.push(`_Nenhum subdomínio coletado._`);
    } else {
      lines.push(`Total: **${p.subdomains.count}**`);
      lines.push('');
      lines.push(formatFencedBlock(p.subdomains.items.join('\n'), 'text'));
    }
    lines.push('');

    // 8. Reconhecimento (RECON)
    lines.push(`## 7. Reconhecimento (\`RECON\`)`);
    lines.push('');

    if (p.recon.surface) {
      const s = p.recon.surface;
      lines.push(`### 7.1 Superfície do DOM`);
      lines.push(
        `- Internos: ${s.stats.internalLinks} | Subdomínios: ${s.stats.subdomainLinks} | Externos: ${s.stats.externalLinks} | E-mails: ${s.stats.emails} | Endpoints Inline: ${s.stats.endpoints}${s.truncated ? ' _(truncado)_' : ''}`
      );
      if (s.emails.length > 0) {
        lines.push(`- E-mails: ${s.emails.map((e) => formatInlineCode(e.email)).join(', ')}`);
      }
      if (s.endpoints.length > 0) {
        lines.push('');
        lines.push(formatFencedBlock(s.endpoints.map((ep) => ep.endpoint).join('\n'), 'text'));
      }
      lines.push('');
    }

    if (p.recon.jsEndpoints) {
      const js = p.recon.jsEndpoints;
      lines.push(`### 7.2 Endpoints em JS (Mesma Origem)`);
      lines.push(`- Scripts analisados: ${js.scriptsScanned} | Falhas: ${js.scriptsFailed} | Endpoints: ${js.endpoints.length}${js.truncated ? ' _(truncado)_' : ''}`);
      if (js.endpoints.length > 0) {
        lines.push('');
        lines.push(formatFencedBlock(js.endpoints.map((ep) => ep.endpoint).join('\n'), 'text'));
      }
      lines.push('');
    }

    if (p.recon.publicFiles) {
      lines.push(`### 7.3 Arquivos Públicos`);
      lines.push('');
      const kinds: PublicFileKind[] = ['robots', 'sitemap', 'security_txt'];
      for (const kind of kinds) {
        const res = p.recon.publicFiles.results[kind];
        if (!res) continue;
        lines.push(
          `- ${formatInlineCode(res.path)}: **${res.status}**${res.httpStatus ? ` (HTTP ${res.httpStatus})` : ''}${res.fallbackUsed ? ' _(fallback /security.txt)_' : ''}`
        );
        if (res.preview) {
          const truncatedPreview = res.preview.length > MAX_MD_PREVIEW_CHARS;
          const body = truncatedPreview ? `${res.preview.slice(0, MAX_MD_PREVIEW_CHARS)}\n... [truncado]` : res.preview;
          lines.push('');
          lines.push(formatFencedBlock(body, 'text'));
          lines.push('');
        }
      }
    }

    if (p.recon.bridgeResults && p.recon.bridgeResults.length > 0) {
      lines.push(`### 7.4 Ponte Local Opcional (BRG)`);
      lines.push('');
      for (const br of p.recon.bridgeResults) {
        lines.push(
          `- ${formatInlineCode(br.presetId)} (${formatInlineCode(br.tool)}) | alvo: ${formatInlineCode(br.target)} | exitCode: ${br.exitCode}${br.timedOut ? ' _(timeout)_' : ''}${br.truncated ? ' _(truncado)_' : ''}`
        );
        if (br.output) {
          const capped = br.output.length > MAX_MD_PREVIEW_CHARS
            ? `${br.output.slice(0, MAX_MD_PREVIEW_CHARS)}\n... [truncado]`
            : br.output;
          lines.push('');
          lines.push(formatFencedBlock(capped, 'text'));
          lines.push('');
        }
      }
    }

    if (!p.recon.surface && !p.recon.jsEndpoints && !p.recon.publicFiles && (!p.recon.bridgeResults || p.recon.bridgeResults.length === 0)) {
      lines.push(`_Nenhuma coleta da aba RECON executada para esta aba._`);
    }

    return lines.join('\n').trimEnd() + '\n';
  }
}
