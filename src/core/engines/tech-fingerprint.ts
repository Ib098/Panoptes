import { CVEScanner, Vulnerability } from './cve-scanner';

export type TechCategory =
  | 'Framework JavaScript'
  | 'UI & Estilos'
  | 'CMS & Plataformas'
  | 'Build & Ferramental'
  | 'Web Servers & CDN'
  | 'Analytics & Tags'
  | 'Backend & Linguagens'
  | 'Bibliotecas & Utilitários'
  | 'Protocolos & Otimizações'
  | 'Marketing & Suporte';

export interface TechMatch {
  name: string;
  category: TechCategory;
  version?: string;
  confidence: number;
  vulnerabilities: Vulnerability[];
}

export interface PageProbePayload {
  metaTags: Record<string, string>;
  scriptSrcs: string[];
  linkHrefs: string[];
  domFlags: Record<string, boolean>;
  runtimeVars: Record<string, string | boolean | undefined>;
  inlinePatterns: string[];
}

interface TechRule {
  name: string;
  category: TechCategory;
  domFlags?: string[];
  scripts?: RegExp[];
  links?: RegExp[];
  headers?: Record<string, RegExp>;
  runtimeKeys?: string[];
  url?: RegExp;
  meta?: Record<string, RegExp>;
  implies?: string[];
  versionExtractor?: (probe: PageProbePayload, headers: Record<string, string>) => string | undefined;
}

const TECH_CATALOG: TechRule[] = [
  // --- PROTOCOLOS & DESEMPENHO ---
  {
    name: 'HTTP/3',
    category: 'Protocolos & Otimizações',
    headers: { 'alt-svc': /h3(?:-\d+)?/i }
  },
  {
    name: 'PWA (Progressive Web App)',
    category: 'Protocolos & Otimizações',
    domFlags: ['pwa']
  },
  {
    name: 'Open Graph',
    category: 'Protocolos & Otimizações',
    domFlags: ['openGraph']
  },
  {
    name: 'Priority Hints',
    category: 'Protocolos & Otimizações',
    domFlags: ['priorityHints']
  },

  // --- BIBLIOTECAS UTILITÁRIAS & COMPONENTES JAVASCRIPT ---
  {
    name: 'Lodash',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['lodash'],
    scripts: [/lodash(?:[\.-](\d+\.\d+\.\d+))?/i],
    versionExtractor: (p) => (typeof p.runtimeVars.lodashVersion === 'string' ? p.runtimeVars.lodashVersion : undefined)
  },
  {
    name: 'KaTeX',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['katex'],
    scripts: [/katex(?:[\.-](\d+\.\d+\.\d+))?/i],
    versionExtractor: (p) => (typeof p.runtimeVars.katexVersion === 'string' ? p.runtimeVars.katexVersion : undefined)
  },
  {
    name: 'Quill',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['quill'],
    domFlags: ['quill'],
    versionExtractor: (p) => (typeof p.runtimeVars.quillVersion === 'string' ? p.runtimeVars.quillVersion : undefined)
  },
  {
    name: 'Marked',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['marked'],
    scripts: [/marked(?:\.min)?\.js/i]
  },
  {
    name: 'lit-html',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['litHtml'],
    scripts: [/lit-html/i],
    versionExtractor: (p) => (typeof p.runtimeVars.litHtmlVersion === 'string' ? p.runtimeVars.litHtmlVersion : undefined)
  },
  {
    name: 'XRegExp',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['xregexp'],
    scripts: [/xregexp/i],
    versionExtractor: (p) => (typeof p.runtimeVars.xregexpVersion === 'string' ? p.runtimeVars.xregexpVersion : undefined)
  },
  {
    name: 'Closure Library',
    category: 'Bibliotecas & Utilitários',
    runtimeKeys: ['closureLibrary']
  },

  // --- MARKETING, FONTES & SUPORTE ---
  {
    name: 'Google Font API',
    category: 'UI & Estilos',
    links: [/fonts\.googleapis\.com/i, /fonts\.gstatic\.com/i]
  },
  {
    name: 'WhatsApp Business Chat',
    category: 'Marketing & Suporte',
    domFlags: ['whatsappChat']
  },
  {
    name: 'Leadster',
    category: 'Marketing & Suporte',
    domFlags: ['leadster'],
    scripts: [/leadster/i]
  },

  // --- FRAMEWORKS JAVASCRIPT & TIPAGEM ---
  {
    name: 'Angular',
    category: 'Framework JavaScript',
    runtimeKeys: ['angular'],
    domFlags: ['ngVersion'],
    implies: ['TypeScript'],
    versionExtractor: (p) => (typeof p.runtimeVars.angularVersion === 'string' ? p.runtimeVars.angularVersion : undefined)
  },
  {
    name: 'TypeScript',
    category: 'Backend & Linguagens'
  },
  {
    name: 'React',
    category: 'Framework JavaScript',
    runtimeKeys: ['react'],
    domFlags: ['reactRoot'],
    scripts: [/react(-dom)?[\.-]/i],
    versionExtractor: (p) => (typeof p.runtimeVars.reactVersion === 'string' ? p.runtimeVars.reactVersion : undefined)
  },
  {
    name: 'Next.js',
    category: 'Framework JavaScript',
    runtimeKeys: ['nextjs'],
    domFlags: ['nextScript'],
    scripts: [/\/_next\/static\//i],
    implies: ['React']
  },
  {
    name: 'Vue.js',
    category: 'Framework JavaScript',
    runtimeKeys: ['vue'],
    domFlags: ['vueAttr'],
    scripts: [/vue(\.runtime)?[\.-]/i],
    versionExtractor: (p) => (typeof p.runtimeVars.vueVersion === 'string' ? p.runtimeVars.vueVersion : undefined)
  },
  {
    name: 'Nuxt.js',
    category: 'Framework JavaScript',
    runtimeKeys: ['nuxt'],
    scripts: [/\/_nuxt\//i],
    implies: ['Vue.js']
  },
  {
    name: 'Astro',
    category: 'Framework JavaScript',
    domFlags: ['astro'],
    scripts: [/_astro\//i]
  },
  {
    name: 'jQuery',
    category: 'Framework JavaScript',
    runtimeKeys: ['jquery'],
    scripts: [/jquery[-.]/i],
    versionExtractor: (p) => {
      if (typeof p.runtimeVars.jqueryVersion === 'string') return p.runtimeVars.jqueryVersion;
      const src = p.scriptSrcs.find((s) => /jquery[-.]/i.test(s));
      const m = src?.match(/jquery[-.](\d+\.\d+\.\d+)/i);
      return m ? m[1] : undefined;
    }
  },

  // --- CMS & PLATAFORMAS ---
  {
    name: 'WordPress',
    category: 'CMS & Plataformas',
    scripts: [/\/wp-content\//i, /\/wp-includes\//i],
    meta: { generator: /wordpress\s*([\d.]+)?/i },
    versionExtractor: (p) => {
      const gen = p.metaTags['generator'] || '';
      const m = gen.match(/WordPress\s*([\d.]+)/i);
      return m ? m[1] : undefined;
    }
  },
  {
    name: 'Webflow',
    category: 'CMS & Plataformas',
    domFlags: ['webflow'],
    scripts: [/webflow\.com/i]
  },
  {
    name: 'Framer',
    category: 'CMS & Plataformas',
    domFlags: ['framer'],
    scripts: [/framer\.com/i, /framerstatic\.com/i]
  },
  {
    name: 'Elementor',
    category: 'CMS & Plataformas',
    domFlags: ['elementor'],
    scripts: [/elementor/i]
  },

  // --- BUILD & FERRAMENTAL ---
  {
    name: 'Vite',
    category: 'Build & Ferramental',
    runtimeKeys: ['vite'],
    scripts: [/@vite\/client/i, /\/assets\/index-[a-zA-Z0-9_-]+\.js/i]
  },
  {
    name: 'Webpack',
    category: 'Build & Ferramental',
    scripts: [/webpack/i]
  },

  // --- UI, CSS & ESTILOS ---
  {
    name: 'Tailwind CSS',
    category: 'UI & Estilos',
    domFlags: ['tailwind'],
    links: [/tailwind/i]
  },
  {
    name: 'Bootstrap',
    category: 'UI & Estilos',
    runtimeKeys: ['bootstrap'],
    links: [/bootstrap/i],
    scripts: [/bootstrap(\.bundle)?(\.min)?\.js/i],
    versionExtractor: (p) => {
      const src = p.scriptSrcs.find((s) => /bootstrap(\.bundle)?(\.min)?\.js/i.test(s));
      const m = src?.match(/bootstrap(?:[-.](\d+\.\d+\.\d+))?/i);
      return m ? m[1] : undefined;
    }
  },
  {
    name: 'Lucide Icons',
    category: 'UI & Estilos',
    domFlags: ['lucide']
  },

  // --- WEB SERVERS, CLOUD & CDN ---
  {
    name: 'Cloudflare',
    category: 'Web Servers & CDN',
    headers: { 'cf-ray': /.+/, server: /cloudflare/i }
  },
  {
    name: 'Hostinger CDN',
    category: 'Web Servers & CDN',
    headers: { server: /hostinger/i, 'x-hsh-cache': /.+/ }
  },
  {
    name: 'Hostinger',
    category: 'Web Servers & CDN',
    headers: { server: /hostinger/i },
    implies: ['Hostinger CDN']
  },
  {
    name: 'Nginx',
    category: 'Web Servers & CDN',
    headers: { server: /nginx/i }
  },
  {
    name: 'Apache HTTP Server',
    category: 'Web Servers & CDN',
    headers: { server: /apache/i }
  },
  {
    name: 'Vercel',
    category: 'Web Servers & CDN',
    headers: { 'x-vercel-id': /.+/ },
    scripts: [/\.vercel\.app/i]
  },

  // --- ANALYTICS & TAGS ---
  {
    name: 'Google Analytics',
    category: 'Analytics & Tags',
    runtimeKeys: ['ga'],
    scripts: [/google-analytics\.com/i]
  },
  {
    name: 'Google Tag Manager',
    category: 'Analytics & Tags',
    runtimeKeys: ['gtm'],
    scripts: [/googletagmanager\.com/i]
  },
  {
    name: 'Meta Pixel',
    category: 'Analytics & Tags',
    runtimeKeys: ['fbPixel'],
    scripts: [/connect\.facebook\.net/i]
  },
  {
    name: 'Hotmart Checkout',
    category: 'Analytics & Tags',
    scripts: [/hotmart\.com/i, /hotmart\.js/i]
  },

  // --- BACKEND & LINGUAGENS ---
  {
    name: 'PHP',
    category: 'Backend & Linguagens',
    url: /\.php(\?|$)/i,
    headers: { 'x-powered-by': /php/i, 'set-cookie': /phpsessid/i },
    versionExtractor: (_p, headers) => {
      const match = (headers['x-powered-by'] || '').match(/php\/([\d.]+)/i);
      return match ? match[1] : undefined;
    }
  },
  {
    name: 'ASP.NET',
    category: 'Backend & Linguagens',
    url: /\.aspx?(\?|$)/i,
    headers: { 'x-powered-by': /asp\.net/i, 'set-cookie': /asp\.net_sessionid/i }
  },
  {
    name: 'Python / Django',
    category: 'Backend & Linguagens',
    headers: { 'set-cookie': /(csrftoken|sessionid)/i }
  }
];

export class TechFingerprintEngine {
  public static analyze(
    probe: PageProbePayload,
    headers: Record<string, string>,
    pageUrl: string = ''
  ): TechMatch[] {
    const matches: Map<string, TechMatch> = new Map();
    const impliedList: string[] = [];

    const addMatch = (name: string, category: TechCategory, version?: string) => {
      if (!matches.has(name)) {
        const vulns = CVEScanner.scan(name, version);
        matches.set(name, { name, category, version, confidence: 100, vulnerabilities: vulns });
      } else if (version && !matches.get(name)?.version) {
        const existing = matches.get(name)!;
        existing.version = version;
        existing.vulnerabilities = CVEScanner.scan(name, version);
      }
    };

    for (const rule of TECH_CATALOG) {
      let isMatch = false;

      // 1. DOM Flags
      if (rule.domFlags && rule.domFlags.some((f) => probe.domFlags[f])) {
        isMatch = true;
      }

      // 2. Runtime Globals
      if (!isMatch && rule.runtimeKeys && rule.runtimeKeys.some((k) => !!probe.runtimeVars[k])) {
        isMatch = true;
      }

      // 3. Scripts
      if (!isMatch && rule.scripts && probe.scriptSrcs.some((src) => rule.scripts!.some((rgx) => rgx.test(src)))) {
        isMatch = true;
      }

      // 4. Links
      if (!isMatch && rule.links && probe.linkHrefs.some((href) => rule.links!.some((rgx) => rgx.test(href)))) {
        isMatch = true;
      }

      // 5. URL
      if (!isMatch && rule.url && rule.url.test(pageUrl)) {
        isMatch = true;
      }

      // 6. Headers
      if (!isMatch && rule.headers) {
        for (const [hKey, hRgx] of Object.entries(rule.headers)) {
          const val = headers[hKey.toLowerCase()];
          if (val && hRgx.test(val)) {
            isMatch = true;
            break;
          }
        }
      }

      // 7. Metas
      if (!isMatch && rule.meta) {
        for (const [mKey, mRgx] of Object.entries(rule.meta)) {
          const val = probe.metaTags[mKey.toLowerCase()];
          if (val && mRgx.test(val)) {
            isMatch = true;
            break;
          }
        }
      }

      if (isMatch) {
        const version = rule.versionExtractor ? rule.versionExtractor(probe, headers) : undefined;
        addMatch(rule.name, rule.category, version);

        if (rule.implies) {
          impliedList.push(...rule.implies);
        }
      }
    }

    // Processa dependências inferidas (ex: Angular -> TypeScript)
    for (const impliedName of impliedList) {
      const rule = TECH_CATALOG.find((r) => r.name === impliedName);
      if (rule) {
        addMatch(rule.name, rule.category);
      }
    }

    return Array.from(matches.values());
  }
}