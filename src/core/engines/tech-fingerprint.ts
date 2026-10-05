import { CVEScanner, Vulnerability } from './cve-scanner';

export interface TechMatch {
  name: string;
  category: 'Framework JavaScript' | 'UI & Estilos' | 'CMS & Plataformas' | 'Build & Ferramental' | 'Web Servers & CDN' | 'Analytics & Tags' | 'Backend & Linguagens';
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

export class TechFingerprintEngine {
  public static analyze(probe: PageProbePayload, headers: Record<string, string>, pageUrl: string = ''): TechMatch[] {
    const matches: Map<string, TechMatch> = new Map();

    const addTech = (
      name: string,
      category: TechMatch['category'],
      version?: string,
      confidence = 100
    ) => {
      if (!matches.has(name)) {
        const vulns = CVEScanner.scan(name, version);
        matches.set(name, { name, category, version, confidence, vulnerabilities: vulns });
      } else if (version && !matches.get(name)?.version) {
        const existing = matches.get(name)!;
        existing.version = version;
        existing.vulnerabilities = CVEScanner.scan(name, version);
      }
    };

    // 1. Frameworks JavaScript (Runtime e Bundles Estáticos)
    if (probe.runtimeVars.react || probe.domFlags.reactRoot || probe.scriptSrcs.some(s => /react(-dom)?[\.-]/i.test(s))) {
      addTech('React', 'Framework JavaScript', typeof probe.runtimeVars.reactVersion === 'string' ? probe.runtimeVars.reactVersion : undefined);
    }

    if (probe.runtimeVars.nextjs || probe.domFlags.nextScript || probe.scriptSrcs.some(s => s.includes('/_next/static/'))) {
      addTech('Next.js', 'Framework JavaScript');
      addTech('React', 'Framework JavaScript');
    }

    if (probe.runtimeVars.vue || probe.domFlags.vueAttr || probe.scriptSrcs.some(s => /vue(\.runtime)?[\.-]/i.test(s))) {
      addTech('Vue.js', 'Framework JavaScript', typeof probe.runtimeVars.vueVersion === 'string' ? probe.runtimeVars.vueVersion : undefined);
    }

    if (probe.runtimeVars.nuxt || probe.scriptSrcs.some(s => s.includes('/_nuxt/'))) {
      addTech('Nuxt.js', 'Framework JavaScript');
      addTech('Vue.js', 'Framework JavaScript');
    }

    if (probe.runtimeVars.angular || probe.domFlags.ngVersion) {
      addTech('Angular', 'Framework JavaScript', typeof probe.runtimeVars.angularVersion === 'string' ? probe.runtimeVars.angularVersion : undefined);
    }

    if (probe.domFlags.astro || probe.scriptSrcs.some(s => s.includes('_astro/'))) {
      addTech('Astro', 'Framework JavaScript');
    }

    if (probe.runtimeVars.jquery || probe.scriptSrcs.some(s => /jquery[-.]/i.test(s))) {
      let ver = typeof probe.runtimeVars.jqueryVersion === 'string' ? probe.runtimeVars.jqueryVersion : undefined;
      if (!ver) {
        const s = probe.scriptSrcs.find(src => /jquery[-.]/i.test(src));
        const m = s?.match(/jquery[-.](\d+\.\d+\.\d+)/i);
        if (m) ver = m[1];
      }
      addTech('jQuery', 'Framework JavaScript', ver);
    }

    // 2. Construtores de Landing Pages & CMS
    if (probe.domFlags.webflow || probe.scriptSrcs.some(s => s.includes('webflow.com') || s.includes('uploads-ssl.webflow.com'))) {
      addTech('Webflow', 'CMS & Plataformas');
    }

    if (probe.domFlags.framer || probe.scriptSrcs.some(s => s.includes('framer.com') || s.includes('framerstatic.com'))) {
      addTech('Framer', 'CMS & Plataformas');
    }

    const generator = probe.metaTags['generator'] || '';
    if (generator.toLowerCase().includes('wordpress') || probe.scriptSrcs.some(s => s.includes('/wp-content/') || s.includes('/wp-includes/'))) {
      const match = generator.match(/WordPress\s*([\d.]+)/i);
      addTech('WordPress', 'CMS & Plataformas', match ? match[1] : undefined);
    }

    if (probe.domFlags.elementor || probe.scriptSrcs.some(s => s.includes('elementor'))) {
      addTech('Elementor', 'CMS & Plataformas');
    }

    // 3. Build & Bundlers
    if (probe.runtimeVars.vite || probe.scriptSrcs.some(s => s.includes('@vite/client') || /\/assets\/index-[a-zA-Z0-9_-]+\.js/.test(s))) {
      addTech('Vite', 'Build & Ferramental');
    }

    if (probe.scriptSrcs.some(s => /webpack/i.test(s)) || probe.inlinePatterns.some(p => p.includes('webpackChunk'))) {
      addTech('Webpack', 'Build & Ferramental');
    }

    // 4. UI, CSS & Estilos
    if (probe.domFlags.tailwind || probe.linkHrefs.some(l => l.includes('tailwind')) || probe.inlinePatterns.some(p => p.includes('tailwindcss'))) {
      addTech('Tailwind CSS', 'UI & Estilos');
    }

    if (probe.runtimeVars.bootstrap || probe.linkHrefs.some(l => l.includes('bootstrap')) || probe.scriptSrcs.some(s => /bootstrap(\.bundle)?(\.min)?\.js/i.test(s))) {
      let bVer: string | undefined;
      const bSrc = probe.scriptSrcs.find(s => /bootstrap(\.bundle)?(\.min)?\.js/i.test(s));
      const bMatch = bSrc?.match(/bootstrap(?:[-.](\d+\.\d+\.\d+))?/i);
      if (bMatch && bMatch[1]) bVer = bMatch[1];
      addTech('Bootstrap', 'UI & Estilos', bVer);
    }

    if (probe.domFlags.lucide) {
      addTech('Lucide Icons', 'UI & Estilos');
    }

    // 5. Infraestrutura & CDNs (Headers e Redes)
    const serverHeader = (headers['server'] || '').toLowerCase();
    if (headers['cf-ray'] || serverHeader.includes('cloudflare')) {
      addTech('Cloudflare', 'Web Servers & CDN');
    }

    if (serverHeader.includes('nginx')) {
      addTech('Nginx', 'Web Servers & CDN');
    } else if (serverHeader.includes('apache')) {
      addTech('Apache HTTP Server', 'Web Servers & CDN');
    }

    if (headers['x-vercel-id'] || probe.scriptSrcs.some(s => s.includes('.vercel.app'))) {
      addTech('Vercel', 'Web Servers & CDN');
    }

    // 6. Analytics & Marketing
    if (probe.runtimeVars.gtm || probe.runtimeVars.ga || probe.scriptSrcs.some(s => s.includes('googletagmanager.com') || s.includes('google-analytics.com'))) {
      addTech('Google Analytics / GTM', 'Analytics & Tags');
    }

    if (probe.runtimeVars.fbPixel || probe.scriptSrcs.some(s => s.includes('connect.facebook.net'))) {
      addTech('Meta Pixel', 'Analytics & Tags');
    }

    if (probe.scriptSrcs.some(s => s.includes('hotmart.com') || s.includes('hotmart.js'))) {
      addTech('Hotmart Checkout', 'Analytics & Tags');
    }

    // 7. Linguagens & Ambientes de Backend (URL, Headers e Cookies)
    const setCookie = (headers['set-cookie'] || '').toLowerCase();
    const xPoweredBy = (headers['x-powered-by'] || '').toLowerCase();

    // Detecção de PHP
    if (/\.php(\?|$)/i.test(pageUrl) || xPoweredBy.includes('php') || setCookie.includes('phpsessid')) {
      let phpVer: string | undefined;
      const match = xPoweredBy.match(/php\/([\d.]+)/i);
      if (match) phpVer = match[1];
      addTech('PHP', 'Backend & Linguagens', phpVer);
    }

    // Detecção de ASP.NET
    if (/\.aspx?(\?|$)/i.test(pageUrl) || xPoweredBy.includes('asp.net') || setCookie.includes('asp.net_sessionid')) {
      addTech('ASP.NET', 'Backend & Linguagens');
    }

    // Detecção de Python / Django
    if (setCookie.includes('csrftoken') || setCookie.includes('sessionid')) {
      addTech('Python / Django', 'Backend & Linguagens');
    }

    return Array.from(matches.values());
  }
}