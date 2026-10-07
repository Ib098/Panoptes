import { HeadersAnalyzer, SecurityReport } from '../core/engines/headers-analyzer';
import { TechFingerprintEngine, TechMatch, PageProbePayload } from '../core/engines/tech-fingerprint';
import { ConfigManager } from '../core/services/config-manager';
import { ShodanClient, ShodanHostData } from '../core/services/shodan-client';
import { SubdomainScanner } from '../core/services/subdomain-scanner';

export interface TabAuditState {
  url: string;
  ip?: string;
  statusCode: number;
  report: SecurityReport;
  technologies: TechMatch[];
  rawHeaders: Record<string, string>;
  osint?: ShodanHostData;
  subdomains?: string[];
  timestamp: number;
}

const auditCache = new Map<number, TabAuditState>();

chrome.runtime.onInstalled.addListener(() => {
  console.log('Panoptes Inspector inicializado com sucesso.');
});

chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((error: unknown) => console.error(error));

// 1. Interceptação Passiva de Cabeçalhos
chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.type !== 'main_frame' || !details.tabId || details.tabId < 0) {
      return undefined;
    }

    const rawHeaders: Record<string, string> = {};
    if (details.responseHeaders) {
      for (const h of details.responseHeaders) {
        if (h.name && h.value) {
          rawHeaders[h.name.toLowerCase()] = h.value;
        }
      }
    }

    const report = HeadersAnalyzer.analyze(rawHeaders);
    const existing = auditCache.get(details.tabId);

    auditCache.set(details.tabId, {
      url: details.url,
      ip: existing?.ip,
      statusCode: details.statusCode,
      report,
      technologies: existing ? existing.technologies : [],
      rawHeaders,
      osint: existing?.osint,
      subdomains: existing?.subdomains,
      timestamp: Date.now()
    });

    return undefined;
  },
  { urls: ['<all_urls>'] },
  ['responseHeaders']
);

// 2. Interceptação Passiva do IP da Conexão
chrome.webRequest.onResponseStarted.addListener(
  (details) => {
    if (details.type !== 'main_frame' || !details.tabId || details.tabId < 0) {
      return;
    }

    const existing = auditCache.get(details.tabId);
    if (existing && details.ip) {
      existing.ip = details.ip;
    }
  },
  { urls: ['<all_urls>'] }
);

// 3. Sonda Expandida de DOM e Runtime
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
    // Frameworks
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
    
    // Utilitários & Bibliotecas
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

    // Analytics & Tags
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
    tailwind: (
      !!document.querySelector('[class*="flex"], [class*="grid"], [class*="bg-"]') &&
      (document.documentElement.className.includes('tw-') || !!document.querySelector('[class*="text-"]') || !!document.querySelector('[class*="hover:"]'))
    ),
    lucide: !!document.querySelector('[data-lucide]') || !!document.querySelector('svg.lucide'),
    
    // Otimizações, Protocolos e Terceiros
    pwa: !!document.querySelector('link[rel="manifest"]'),
    openGraph: !!document.querySelector('meta[property^="og:"]'),
    priorityHints: !!document.querySelector('[fetchpriority]'),
    quill: !!document.querySelector('.ql-editor') || !!document.querySelector('.ql-container'),
    whatsappChat: !!document.querySelector('a[href*="whatsapp.com"], a[href*="wa.me"]'),
    leadster: !!document.querySelector('[id*="leadster"], [class*="leadster"]')
  };

  return { metaTags, scriptSrcs, linkHrefs, domFlags, runtimeVars, inlinePatterns };
}

// 4. Execução da Extração
async function runTechExtraction(tabId: number) {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (!tab.url || tab.url.startsWith('chrome://') || tab.url.startsWith('chrome-extension://')) return;

    const results = await chrome.scripting.executeScript({ target: { tabId }, world: 'MAIN', func: runtimeProbeWorker });
    const probeData = results[0]?.result as PageProbePayload | undefined;
    if (!probeData) return;

    const currentAudit = auditCache.get(tabId);
    const headers = currentAudit?.rawHeaders || {};
    const technologies = TechFingerprintEngine.analyze(probeData, headers, tab.url);

    if (currentAudit) {
      currentAudit.technologies = technologies;
    } else {
      auditCache.set(tabId, {
        url: tab.url,
        statusCode: 200,
        report: HeadersAnalyzer.analyze(headers),
        technologies,
        rawHeaders: headers,
        timestamp: Date.now()
      });
    }
  } catch (err) {
    // Tratamento de páginas restritas pelo navegador
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'complete') runTechExtraction(tabId);
});

// 5. Mensageria com a Interface
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message.type === 'GET_TAB_AUDIT') {
    const tabId = message.tabId as number;
    sendResponse(auditCache.get(tabId) || null);
  } else if (message.type === 'FORCE_EXTRACT') {
    const tabId = message.tabId as number;
    runTechExtraction(tabId).then(() => sendResponse(auditCache.get(tabId) || null));
    return true;
  } else if (message.type === 'FETCH_OSINT') {
    (async () => {
      const apiKey = await ConfigManager.getShodanKey();
      if (!message.ip) {
        sendResponse({ error: 'IP de borda não identificado para esta aba.' });
        return;
      }
      const data = await ShodanClient.scanIp(message.ip, apiKey);
      if (message.tabId) {
        const existing = auditCache.get(message.tabId);
        if (existing && !data.error) {
          existing.osint = data;
        }
      }
      sendResponse(data);
    })();
    return true;
  } else if (message.type === 'FETCH_SUBDOMAINS') {
    (async () => {
      if (!message.hostname) {
        sendResponse({ subdomains: [], error: 'Hostname não disponível.' });
        return;
      }
      const rootDomain = SubdomainScanner.extractRootDomain(message.hostname);
      const subdomains = await SubdomainScanner.scan(rootDomain);
      if (message.tabId) {
        const existing = auditCache.get(message.tabId);
        if (existing) {
          existing.subdomains = subdomains;
        }
      }
      sendResponse({ subdomains, rootDomain });
    })();
    return true;
  }
  return true;
});

chrome.tabs.onRemoved.addListener((tabId) => {
  auditCache.delete(tabId);
});