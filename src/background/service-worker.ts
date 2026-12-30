import { CookieAnalyzer } from '../core/engines/cookie-analyzer';
import { HeadersAnalyzer } from '../core/engines/headers-analyzer';
import { collectSurfaceSnapshot, SurfaceExtractor } from '../core/engines/surface-extractor';
import { TechFingerprintEngine, type PageProbePayload } from '../core/engines/tech-fingerprint';
import { AuditLogDB } from '../core/services/audit-log-db';
import { BridgeClient } from '../core/services/bridge-client';
import { ConfigManager } from '../core/services/config-manager';
import { PublicFilesChecker } from '../core/services/public-files-checker';
import { ScopeManager } from '../core/services/scope-manager';
import { ShodanClient } from '../core/services/shodan-client';
import { SubdomainScanner } from '../core/services/subdomain-scanner';
import type {
  ActionResponse,
  BridgeRunResult,
  BridgeStatusReport,
  JsEndpointsReport,
  LocalBridgePresetId,
  PublicFilesReport,
  RuntimeMessage,
  ScopeAuditLogEntry,
  ScopeAuthorization,
  ScopeRevokeReason,
  SurfaceReport,
  TabAuditState
} from '../core/types/audit';
import { TargetValidator } from '../core/utils/target-validator';

export type { TabAuditState };

const auditCache = new Map<number, TabAuditState>();
const pendingScopeClears = new Map<number, Promise<void>>();

chrome.runtime.onInstalled.addListener(() => {
  console.log('Panoptes Inspector inicializado com sucesso.');
});

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((error: unknown) => console.error(error));

function scheduleScopeClear(tabId: number, reason: ScopeRevokeReason): Promise<void> {
  const previous = pendingScopeClears.get(tabId) ?? Promise.resolve();
  const next = previous
    .catch(() => undefined)
    .then(async () => {
      const revokedScope = await ScopeManager.clearTab(tabId);
      if (revokedScope) {
        await AuditLogDB.record({
          timestamp: Date.now(),
          action: reason === 'user_action' ? 'REVOKED' : 'AUTO_REVOKED',
          origin: revokedScope.origin,
          hostname: revokedScope.hostname,
          tabId: revokedScope.tabId,
          ticketRef: revokedScope.ticketRef,
          reason,
          ackVersion: 'v1'
        });
      }
    })
    .catch(() => undefined)
    .finally(() => {
      if (pendingScopeClears.get(tabId) === next) {
        pendingScopeClears.delete(tabId);
      }
    });
  pendingScopeClears.set(tabId, next);
  return next;
}

async function waitPendingScopeClear(tabId: number): Promise<void> {
  const pending = pendingScopeClears.get(tabId);
  if (pending) {
    await pending;
  }
}

async function clearTabState(tabId: number, reason: ScopeRevokeReason = 'restricted_url'): Promise<void> {
  auditCache.delete(tabId);
  await scheduleScopeClear(tabId, reason);
}

function getOrResetRecon(audit: TabAuditState, origin: string) {
  if (!audit.recon || audit.recon.origin !== origin) {
    audit.recon = {
      origin,
      scope: null,
      lastUpdated: Date.now()
    };
  }
  return audit.recon;
}

function ensureOriginStillCurrent(tabId: number, expectedOrigin: string): boolean {
  const current = auditCache.get(tabId);
  if (!current) return false;
  return current.origin === expectedOrigin;
}

// 1. Interceptação Passiva de Cabeçalhos (com sanitização de Set-Cookie e reset por mudança de origin)
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.type !== 'main_frame' || !details.tabId || details.tabId < 0) {
      return undefined;
    }

    const rawHeaders: Record<string, string> = {};
    const setCookieHeaders: string[] = [];

    if (details.responseHeaders) {
      for (const h of details.responseHeaders) {
        if (!h.name || !h.value) continue;
        const lowerName = h.name.toLowerCase();
        if (lowerName === 'set-cookie') {
          setCookieHeaders.push(h.value);
          continue; // Nunca persiste valores sensíveis de cookies em rawHeaders
        }
        rawHeaders[lowerName] = h.value;
      }
    }

    const target = TargetValidator.parseTarget(details.url);
    const newOrigin = target?.origin || '';
    const isHttpsOrigin = target?.protocol === 'https:';
    const report = HeadersAnalyzer.analyze(rawHeaders);
    const existing = auditCache.get(details.tabId);
    const sameOrigin = Boolean(existing && newOrigin && existing.origin === newOrigin);
    const parsedCookies = CookieAnalyzer.analyze(setCookieHeaders, isHttpsOrigin);
    const cookieSecurity = sameOrigin
      ? CookieAnalyzer.mergeReports(existing?.cookieSecurity, parsedCookies)
      : parsedCookies;
    const cookieNames = cookieSecurity.cookies.map((c) => c.name);

    if (!sameOrigin) {
      // QA-05: fila determinística aguardada por qualquer leitura/escrita de escopo na aba
      void scheduleScopeClear(details.tabId, 'origin_changed');
      auditCache.set(details.tabId, {
        tabId: details.tabId,
        navigationId: (existing?.navigationId ?? 0) + 1,
        url: details.url,
        origin: newOrigin,
        statusCode: details.statusCode,
        report,
        technologies: [],
        rawHeaders,
        cookieNames,
        cookieSecurity,
        timestamp: Date.now()
      });
    } else if (existing) {
      auditCache.set(details.tabId, {
        tabId: details.tabId,
        navigationId: existing.navigationId + 1,
        url: details.url,
        origin: newOrigin,
        ip: existing.ip,
        statusCode: details.statusCode,
        report,
        technologies: existing.technologies,
        rawHeaders,
        cookieNames,
        cookieSecurity,
        osint: existing.osint,
        subdomains: existing.subdomains,
        recon: existing.recon,
        timestamp: Date.now()
      });
    }

    return undefined;
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders', 'extraHeaders']
);

// 2. Interceptação Passiva do IP da Conexão
chrome.webRequest.onResponseStarted.addListener(
  (details) => {
    if (details.type !== 'main_frame' || !details.tabId || details.tabId < 0) {
      return;
    }

    const existing = auditCache.get(details.tabId);
    const target = TargetValidator.parseTarget(details.url);
    if (existing && details.ip && (!target || existing.origin === target.origin)) {
      existing.ip = details.ip;
    }
  },
  { urls: ['<all_urls>'] }
);

// 3. Sonda Expandida de DOM e Runtime (MAIN world apenas para leitura de window.*)
function runtimeProbeWorker(): PageProbePayload {
  const metaTags: Record<string, string> = {};
  document.querySelectorAll('meta').forEach((m) => {
    const name = m.getAttribute('name') || m.getAttribute('property');
    const content = m.getAttribute('content');
    if (name && content) metaTags[name.toLowerCase()] = content;
  });

  const scriptSrcs: string[] = [];
  const inlinePatterns: string[] = [];
  document.querySelectorAll('script').forEach((s) => {
    if (s.src) scriptSrcs.push(s.src);
    else if (s.textContent) inlinePatterns.push(s.textContent.slice(0, 1000));
  });

  const linkHrefs: string[] = [];
  document.querySelectorAll('link').forEach((l) => {
    if (l.href) linkHrefs.push(l.href);
  });

  const win = window as unknown as Record<string, unknown>;
  const getObjVersion = (obj: unknown, path: string): string | undefined => {
    if (!obj || typeof obj !== 'object') return undefined;
    const val = (obj as Record<string, unknown>)[path];
    return typeof val === 'string' ? val : undefined;
  };

  const runtimeVars: Record<string, string | boolean | undefined> = {
    react: !!win.React || !!win.__REACT_DEVTOOLS_GLOBAL_HOOK__,
    reactVersion: getObjVersion(win.React, 'version'),
    vue: !!win.Vue || !!win.__VUE__,
    vueVersion: getObjVersion(win.Vue, 'version'),
    angular: !!win.angular || !!win.ng,
    angularVersion: document.querySelector('[ng-version]')?.getAttribute('ng-version') || undefined,
    nextjs: !!win.__NEXT_DATA__,
    nuxt: !!win.__NUXT__,
    jquery: !!win.jQuery || !!win.$,
    jqueryVersion: (win.jQuery as { fn?: { jquery?: string } })?.fn?.jquery || (win.$ as { fn?: { jquery?: string } })?.fn?.jquery,
    vite: !!win.__vite_plugin_react_preamble_installed__,
    bootstrap: !!win.bootstrap,

    lodash: !!win._ && typeof (win._ as { VERSION?: string }).VERSION === 'string',
    lodashVersion: (win._ as { VERSION?: string })?.VERSION,
    katex: !!win.katex,
    katexVersion: getObjVersion(win.katex, 'version'),
    quill: !!win.Quill,
    quillVersion: getObjVersion(win.Quill, 'version'),
    marked: !!win.marked,
    litHtml: !!win.litHtml || !!win.litHtmlVersions,
    litHtmlVersion: Array.isArray(win.litHtmlVersions) ? (win.litHtmlVersions[0] as string) : undefined,
    xregexp: !!win.XRegExp,
    xregexpVersion: getObjVersion(win.XRegExp, 'version'),
    closureLibrary: !!win.goog && typeof (win.goog as { isDef?: unknown }).isDef === 'function',

    gtm: !!win.google_tag_manager,
    ga: !!win.ga || !!win.gtag,
    fbPixel: !!win.fbq
  };

  const domFlags: Record<string, boolean> = {
    reactRoot: !!document.querySelector('#root') || !!document.querySelector('[data-reactroot]'),
    nextScript: !!document.querySelector('script#__NEXT_DATA__'),
    vueAttr: !!document.querySelector('[data-v-]') || !!document.querySelector('#app'),
    ngVersion: !!document.querySelector('[ng-version]'),
    astro: !!document.querySelector('[data-astro-cid]') || !!document.querySelector('astro-island'),
    webflow: document.documentElement.hasAttribute('data-wf-page') || document.documentElement.hasAttribute('data-wf-site'),
    framer: !!document.querySelector('[data-framer-root]') || !!document.querySelector('[data-framer-generated]'),
    elementor: !!document.querySelector('.elementor') || !!document.querySelector('[data-elementor-type]'),
    tailwind:
      !!document.querySelector('[class*="flex"], [class*="grid"], [class*="bg-"]') &&
      (document.documentElement.className.includes('tw-') ||
        !!document.querySelector('[class*="text-"]') ||
        !!document.querySelector('[class*="hover:"]')),
    lucide: !!document.querySelector('[data-lucide]') || !!document.querySelector('svg.lucide'),

    pwa: !!document.querySelector('link[rel="manifest"]'),
    openGraph: !!document.querySelector('meta[property^="og:"]'),
    priorityHints: !!document.querySelector('[fetchpriority]'),
    quill: !!document.querySelector('.ql-editor') || !!document.querySelector('.ql-container'),
    whatsappChat: !!document.querySelector('a[href*="whatsapp.com"], a[href*="wa.me"]'),
    leadster: !!document.querySelector('[id*="leadster"], [class*="leadster"]')
  };

  return { metaTags, scriptSrcs, linkHrefs, domFlags, runtimeVars, inlinePatterns };
}

// 4. Execução da Extração Passiva de Tecnologias
async function runTechExtraction(tabId: number): Promise<void> {
  try {
    const tab = await chrome.tabs.get(tabId);
    const target = tab.url ? TargetValidator.parseTarget(tab.url) : null;
    if (!target) {
      // APPSEC-04: limpa cache e revoga escopo em páginas restritas (chrome://, about:blank, file://)
      await clearTabState(tabId);
      return;
    }

    const results = await chrome.scripting.executeScript({
      target: { tabId },
      world: 'MAIN',
      func: runtimeProbeWorker
    });
    const probeData = results[0]?.result as PageProbePayload | undefined;
    if (!probeData) return;

    await waitPendingScopeClear(tabId);
    const currentAudit = auditCache.get(tabId);
    const sameOrigin = Boolean(currentAudit && currentAudit.origin === target.origin);
    const headers = sameOrigin && currentAudit ? currentAudit.rawHeaders : {};
    const cookieNames = sameOrigin && currentAudit ? currentAudit.cookieNames : undefined;

    const enrichedProbe: PageProbePayload = {
      ...probeData,
      cookieNames
    };

    const technologies = TechFingerprintEngine.analyze(enrichedProbe, headers, target.url);
    const scope = await ScopeManager.getValidScope(tabId, target.origin);

    if (sameOrigin && currentAudit) {
      currentAudit.url = target.url;
      currentAudit.technologies = technologies;
      const recon = getOrResetRecon(currentAudit, target.origin);
      recon.scope = scope;
    } else {
      await scheduleScopeClear(tabId, 'origin_changed');
      const cookieSecurity = CookieAnalyzer.emptyReport();
      auditCache.set(tabId, {
        tabId,
        navigationId: (currentAudit?.navigationId ?? 0) + 1,
        url: target.url,
        origin: target.origin,
        statusCode: 200,
        report: HeadersAnalyzer.analyze(headers),
        technologies,
        rawHeaders: headers,
        cookieNames: [],
        cookieSecurity,
        recon: {
          origin: target.origin,
          scope: null,
          lastUpdated: Date.now()
        },
        timestamp: Date.now()
      });
    }
  } catch {
    // Tratamento silencioso de páginas restritas pelo navegador
  }
}

async function handleGetTabAudit(tabId: number): Promise<TabAuditState | null> {
  // APPSEC-04: se a aba atual estiver em página restrita, limpa cache e revoga escopo antes de responder
  try {
    const tab = await chrome.tabs.get(tabId);
    const tabTarget = tab.url ? TargetValidator.parseTarget(tab.url) : null;
    if (!tabTarget) {
      await clearTabState(tabId);
      return null;
    }
  } catch {
    await clearTabState(tabId);
    return null;
  }

  await waitPendingScopeClear(tabId);
  const cached = auditCache.get(tabId);
  if (!cached) return null;
  if (cached.origin) {
    const scope = await ScopeManager.getValidScope(tabId, cached.origin);
    const recon = getOrResetRecon(cached, cached.origin);
    recon.scope = scope;
  }
  return cached;
}

async function handleSurfaceExtract(
  tabId: number,
  expectedOrigin: string
): Promise<ActionResponse<SurfaceReport>> {
  try {
    const tab = await chrome.tabs.get(tabId);
    const target = tab.url ? TargetValidator.parseTarget(tab.url) : null;
    if (!target) {
      await clearTabState(tabId);
      return { ok: false, error: 'Página restrita ou não auditável.' };
    }
    if (target.origin !== expectedOrigin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem antes da extração.' };
    }

    const results = await chrome.scripting.executeScript({
      target: { tabId },
      world: 'ISOLATED',
      func: collectSurfaceSnapshot
    });
    const snapshot = results[0]?.result;
    if (!snapshot) {
      return { ok: false, error: 'Não foi possível coletar o DOM desta página.' };
    }

    const refreshedTab = await chrome.tabs.get(tabId);
    const refreshedTarget = refreshedTab.url ? TargetValidator.parseTarget(refreshedTab.url) : null;
    if (!refreshedTarget || refreshedTarget.origin !== expectedOrigin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem durante a extração.' };
    }

    const report = SurfaceExtractor.analyze(snapshot, target);
    const current = auditCache.get(tabId);
    if (current && current.origin === expectedOrigin) {
      const recon = getOrResetRecon(current, expectedOrigin);
      recon.surface = report;
      recon.lastUpdated = Date.now();
    }

    return { ok: true, data: report };
  } catch {
    return { ok: false, error: 'Falha ao inspecionar o DOM da aba ativa.' };
  }
}

async function handleJsEndpointsExtract(
  tabId: number,
  expectedOrigin: string
): Promise<ActionResponse<JsEndpointsReport>> {
  await waitPendingScopeClear(tabId);

  const parsedExpected = TargetValidator.parsePublicTarget(expectedOrigin);
  if (!parsedExpected) {
    return {
      ok: false,
      error: 'Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).'
    };
  }

  const scope = await ScopeManager.getValidScope(tabId, parsedExpected.origin);
  if (!scope) {
    return {
      ok: false,
      requiresScope: true,
      error: 'Confirme o escopo autorizado para esta origem antes de mapear endpoints JS.'
    };
  }

  try {
    const tab = await chrome.tabs.get(tabId);
    const target = tab.url ? TargetValidator.parsePublicTarget(tab.url) : null;
    if (!target) {
      await clearTabState(tabId);
      return { ok: false, error: 'Página restrita ou alvo privado/local bloqueado (anti-SSRF).' };
    }
    if (target.origin !== parsedExpected.origin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem antes da leitura de scripts.' };
    }

    const results = await chrome.scripting.executeScript({
      target: { tabId },
      world: 'ISOLATED',
      func: () => Array.from(document.querySelectorAll('script[src]')).map((s) => (s as HTMLScriptElement).src)
    });
    const scriptSrcs = (results[0]?.result as string[] | undefined) || [];
    const report = await SurfaceExtractor.scanSameOriginScripts(scriptSrcs, target);

    if (!ensureOriginStillCurrent(tabId, parsedExpected.origin)) {
      return { ok: false, stale: true, error: 'A aba mudou de origem durante o mapeamento JS.' };
    }

    const current = auditCache.get(tabId);
    if (current && current.origin === parsedExpected.origin) {
      const recon = getOrResetRecon(current, parsedExpected.origin);
      recon.jsEndpoints = report;
      recon.lastUpdated = Date.now();
    }

    return { ok: true, data: report };
  } catch {
    return { ok: false, error: 'Falha ao mapear endpoints em scripts da mesma origem.' };
  }
}

async function handleCheckPublicFiles(
  tabId: number,
  expectedOrigin: string
): Promise<ActionResponse<PublicFilesReport>> {
  await waitPendingScopeClear(tabId);

  const parsed = TargetValidator.parseTarget(expectedOrigin);
  if (!parsed) {
    return { ok: false, error: 'Origem inválida para verificação de arquivos públicos.' };
  }
  if (parsed.isLocalOrPrivate) {
    return {
      ok: false,
      error: 'Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).'
    };
  }

  // APPSEC-03: confirma a URL real da aba ANTES de disparar o fetch
  try {
    const tabBefore = await chrome.tabs.get(tabId);
    const currentBefore = tabBefore.url ? TargetValidator.parsePublicTarget(tabBefore.url) : null;
    if (!currentBefore) {
      await clearTabState(tabId);
      return { ok: false, error: 'Página restrita ou alvo privado/local bloqueado (anti-SSRF).' };
    }
    if (currentBefore.origin !== parsed.origin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem antes da checagem.' };
    }
  } catch {
    return { ok: false, error: 'Não foi possível validar a aba ativa.' };
  }

  const scope = await ScopeManager.getValidScope(tabId, parsed.origin);
  if (!scope) {
    return {
      ok: false,
      requiresScope: true,
      error: 'Confirme o escopo autorizado para esta origem antes de checar arquivos públicos.'
    };
  }

  try {
    const report = await PublicFilesChecker.checkOrigin(parsed.origin);

    const tabAfter = await chrome.tabs.get(tabId);
    const currentAfter = tabAfter.url ? TargetValidator.parseTarget(tabAfter.url) : null;
    if (!currentAfter || currentAfter.origin !== parsed.origin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem durante a checagem.' };
    }

    const current = auditCache.get(tabId);
    if (current && current.origin === parsed.origin) {
      const recon = getOrResetRecon(current, parsed.origin);
      recon.publicFiles = report;
      recon.lastUpdated = Date.now();
    }

    return { ok: true, data: report };
  } catch {
    return { ok: false, error: 'Falha ao consultar arquivos públicos da origem.' };
  }
}

async function handleRunBridgePreset(
  tabId: number,
  expectedOrigin: string,
  presetId: LocalBridgePresetId
): Promise<ActionResponse<BridgeRunResult>> {
  await waitPendingScopeClear(tabId);

  if (!BridgeClient.isValidPresetId(presetId)) {
    return { ok: false, error: 'Preset da Ponte Local inválido.' };
  }

  const config = await ConfigManager.getLocalBridgeConfig();
  if (!BridgeClient.isConfigured(config)) {
    return {
      ok: false,
      error: 'Ponte Local desabilitada ou não configurada (configure porta e token nas Configurações).'
    };
  }

  const parsedExpected = TargetValidator.parsePublicTarget(expectedOrigin);
  if (!parsedExpected) {
    return {
      ok: false,
      error: 'Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).'
    };
  }

  let tabTarget;
  try {
    const tabBefore = await chrome.tabs.get(tabId);
    tabTarget = tabBefore.url ? TargetValidator.parsePublicTarget(tabBefore.url) : null;
    if (!tabTarget) {
      await clearTabState(tabId, 'restricted_url');
      return { ok: false, error: 'Página restrita ou alvo privado/local bloqueado (anti-SSRF).' };
    }
    if (tabTarget.origin !== parsedExpected.origin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem antes da execução na Ponte Local.' };
    }
  } catch {
    return { ok: false, error: 'Não foi possível validar a aba ativa.' };
  }

  const scope = await ScopeManager.getValidScope(tabId, tabTarget.origin);
  if (!scope) {
    return {
      ok: false,
      requiresScope: true,
      error: 'Confirme o escopo autorizado para esta origem antes de acionar a Ponte Local.'
    };
  }

  let targetArg = tabTarget.origin;
  if (presetId === 'BRG-01' || presetId === 'BRG-04' || presetId === 'BRG-06' || presetId === 'BRG-08') {
    targetArg = tabTarget.hostname;
  } else if (presetId === 'BRG-03' || presetId === 'BRG-07') {
    targetArg = tabTarget.rootDomain;
  }

  try {
    const result = await BridgeClient.runPreset(config, {
      presetId,
      target: targetArg,
      origin: tabTarget.origin,
      rootDomain: tabTarget.rootDomain
    });

    await AuditLogDB.record({
      timestamp: result.executedAt,
      action: 'BRIDGE_RUN',
      origin: tabTarget.origin,
      hostname: tabTarget.hostname,
      tabId,
      ticketRef: scope.ticketRef,
      presetId,
      ackVersion: 'v1'
    });

    const tabAfter = await chrome.tabs.get(tabId);
    const afterTarget = tabAfter.url ? TargetValidator.parseTarget(tabAfter.url) : null;
    if (!afterTarget || afterTarget.origin !== tabTarget.origin) {
      return { ok: false, stale: true, error: 'A aba mudou de origem durante a execução na Ponte Local.' };
    }

    const current = auditCache.get(tabId);
    if (current && current.origin === tabTarget.origin) {
      const recon = getOrResetRecon(current, tabTarget.origin);
      recon.bridgeResults = {
        ...(recon.bridgeResults ?? {}),
        [presetId]: result
      };
      recon.lastUpdated = Date.now();
    }

    return { ok: true, data: result };
  } catch (err: unknown) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Falha ao executar preset na Ponte Local.'
    };
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // APPSEC-04: ao detectar navegação para página restrita, limpa cache e revoga escopo imediatamente
  const candidateUrl = changeInfo.url ?? tab?.url;
  if (candidateUrl && !TargetValidator.parseTarget(candidateUrl)) {
    void clearTabState(tabId);
    return;
  }
  if (changeInfo.status === 'complete') {
    void runTechExtraction(tabId);
  }
});

// 5. Mensageria com a Interface
chrome.runtime.onMessage.addListener((message: RuntimeMessage, sender, sendResponse) => {
  // APPSEC-03: aceita mensagens apenas da própria extensão (nunca de content scripts ou extensões externas)
  if (sender.id !== chrome.runtime.id || sender.tab) {
    return false;
  }

  if (message.type === 'GET_TAB_AUDIT') {
    void handleGetTabAudit(message.tabId).then((res) => sendResponse(res));
    return true;
  }

  if (message.type === 'FORCE_EXTRACT') {
    runTechExtraction(message.tabId)
      .then(() => handleGetTabAudit(message.tabId))
      .then((res) => sendResponse(res));
    return true;
  }

  if (message.type === 'FETCH_OSINT') {
    (async () => {
      const apiKey = await ConfigManager.getShodanKey();
      const cleanIp = (message.ip || '').trim();
      if (!cleanIp) {
        sendResponse({ error: 'IP de borda não identificado para esta aba.' });
        return;
      }
      // APPSEC-05: impede vazamento de IPs privados/locais para serviços OSINT externos
      if (!TargetValidator.isIpAddress(cleanIp) || TargetValidator.isLocalOrPrivateHost(cleanIp)) {
        sendResponse({ error: 'IP inválido ou privado bloqueado para consulta OSINT externa.' });
        return;
      }
      if (message.expectedOrigin && !ensureOriginStillCurrent(message.tabId, message.expectedOrigin)) {
        sendResponse({ error: 'A aba mudou de origem.', stale: true });
        return;
      }
      const data = await ShodanClient.scanIp(cleanIp, apiKey);
      const existing = auditCache.get(message.tabId);
      if (
        existing &&
        !data.error &&
        (!message.expectedOrigin || existing.origin === message.expectedOrigin)
      ) {
        existing.osint = data;
      }
      sendResponse(data);
    })();
    return true;
  }

  if (message.type === 'FETCH_SUBDOMAINS') {
    (async () => {
      const rawHost = (message.hostname || '').trim().toLowerCase();
      if (!rawHost) {
        sendResponse({ subdomains: [], error: 'Hostname não disponível.' });
        return;
      }
      // APPSEC-05: impede envio de hostnames privados/locais/IPs para crt.sh
      if (
        !TargetValidator.isValidHostname(rawHost) ||
        TargetValidator.isIpAddress(rawHost) ||
        TargetValidator.isLocalOrPrivateHost(rawHost)
      ) {
        sendResponse({ subdomains: [], error: 'Hostname inválido ou privado bloqueado para crt.sh.' });
        return;
      }
      if (message.expectedOrigin && !ensureOriginStillCurrent(message.tabId, message.expectedOrigin)) {
        sendResponse({ subdomains: [], error: 'A aba mudou de origem.', stale: true });
        return;
      }
      const rootDomain = SubdomainScanner.extractRootDomain(rawHost);
      const subdomains = await SubdomainScanner.scan(rootDomain);
      const existing = auditCache.get(message.tabId);
      if (existing && (!message.expectedOrigin || existing.origin === message.expectedOrigin)) {
        existing.subdomains = subdomains;
      }
      sendResponse({ subdomains, rootDomain });
    })();
    return true;
  }

  if (message.type === 'CONFIRM_SCOPE') {
    (async (): Promise<void> => {
      try {
        await waitPendingScopeClear(message.tabId);

        const parsedExpected = TargetValidator.parseTarget(message.expectedOrigin);
        if (!parsedExpected) {
          const resp: ActionResponse<ScopeAuthorization> = {
            ok: false,
            error: 'Origem inválida para confirmação de escopo.'
          };
          sendResponse(resp);
          return;
        }
        if (parsedExpected.isLocalOrPrivate) {
          const resp: ActionResponse<ScopeAuthorization> = {
            ok: false,
            error: 'Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).'
          };
          sendResponse(resp);
          return;
        }

        // QA-01 & APPSEC-03: confirma que a URL real da aba corresponde a expectedOrigin
        const tab = await chrome.tabs.get(message.tabId);
        const tabTarget = tab.url ? TargetValidator.parsePublicTarget(tab.url) : null;
        if (!tabTarget || tabTarget.origin !== parsedExpected.origin) {
          const resp: ActionResponse<ScopeAuthorization> = {
            ok: false,
            stale: true,
            error: 'A URL atual da aba não corresponde à origem informada para confirmação.'
          };
          sendResponse(resp);
          return;
        }

        const auth = await ScopeManager.confirmScope(message.tabId, tabTarget.origin, message.ticketRef);
        await AuditLogDB.record({
          timestamp: auth.confirmedAt,
          action: 'CONFIRMED',
          origin: auth.origin,
          hostname: auth.hostname,
          tabId: auth.tabId,
          ticketRef: auth.ticketRef,
          expiresAt: auth.expiresAt,
          ackVersion: 'v1'
        });
        const current = auditCache.get(message.tabId);
        if (current && current.origin === auth.origin) {
          const recon = getOrResetRecon(current, auth.origin);
          recon.scope = auth;
          recon.lastUpdated = Date.now();
        }
        const resp: ActionResponse<ScopeAuthorization> = { ok: true, data: auth };
        sendResponse(resp);
      } catch (err: unknown) {
        const resp: ActionResponse<ScopeAuthorization> = {
          ok: false,
          error: err instanceof Error ? err.message : 'Origem inválida para confirmação de escopo.'
        };
        sendResponse(resp);
      }
    })();
    return true;
  }

  if (message.type === 'REVOKE_SCOPE') {
    (async (): Promise<void> => {
      await scheduleScopeClear(message.tabId, 'user_action');
      const current = auditCache.get(message.tabId);
      if (current && current.origin === message.expectedOrigin) {
        const recon = getOrResetRecon(current, message.expectedOrigin);
        recon.scope = null;
        recon.lastUpdated = Date.now();
      }
      const resp: ActionResponse<null> = { ok: true, data: null };
      sendResponse(resp);
    })();
    return true;
  }

  if (message.type === 'GET_AUDIT_LOG') {
    (async (): Promise<void> => {
      const entries = await AuditLogDB.query({
        origin: message.origin,
        limit: message.limit
      });
      const resp: ActionResponse<ScopeAuditLogEntry[]> = { ok: true, data: entries };
      sendResponse(resp);
    })();
    return true;
  }

  if (message.type === 'RUN_SURFACE_EXTRACT') {
    void handleSurfaceExtract(message.tabId, message.expectedOrigin).then((res) => sendResponse(res));
    return true;
  }

  if (message.type === 'RUN_JS_ENDPOINTS') {
    void handleJsEndpointsExtract(message.tabId, message.expectedOrigin).then((res) => sendResponse(res));
    return true;
  }

  if (message.type === 'CHECK_PUBLIC_FILES') {
    void handleCheckPublicFiles(message.tabId, message.expectedOrigin).then((res) => sendResponse(res));
    return true;
  }

  if (message.type === 'GET_BRIDGE_STATUS') {
    (async (): Promise<void> => {
      const config = await ConfigManager.getLocalBridgeConfig();
      const status = await BridgeClient.checkStatus(config);
      const resp: ActionResponse<BridgeStatusReport> = { ok: true, data: status };
      sendResponse(resp);
    })();
    return true;
  }

  if (message.type === 'RUN_BRIDGE_PRESET') {
    (async (): Promise<void> => {
      const resp = await handleRunBridgePreset(message.tabId, message.expectedOrigin, message.presetId);
      sendResponse(resp);
    })();
    return true;
  }

  return false;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  void clearTabState(tabId, 'tab_closed');
});
