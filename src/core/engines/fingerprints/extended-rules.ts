import type { TechRule } from './types';

export const EXTENDED_RULES: TechRule[] = [
  {
    name: 'Next.js',
    category: 'Framework JavaScript',
    inlinePatterns: [/__NEXT_DATA__/i, /self\.__next_f\.push/i],
    implies: ['React']
  },
  {
    name: 'Nuxt.js',
    category: 'Framework JavaScript',
    inlinePatterns: [/window\.__NUXT__/i],
    implies: ['Vue.js']
  },
  {
    name: 'Google Tag Manager',
    category: 'Analytics & Tags',
    inlinePatterns: [/googletagmanager\.com\/gtm\.js/i, /dataLayer\s*=\s*window\.dataLayer/i]
  },
  {
    name: 'PHP',
    category: 'Backend & Linguagens',
    cookieNames: [/^phpsessid$/i]
  },
  {
    name: 'ASP.NET',
    category: 'Backend & Linguagens',
    cookieNames: [/^asp\.net_sessionid$/i, /^\.aspxauth$/i]
  },
  {
    name: 'Python / Django',
    category: 'Backend & Linguagens',
    cookieNames: [/^(csrftoken|sessionid)$/i]
  },
  {
    name: 'Cloudflare',
    category: 'Segurança & WAF',
    cookieNames: [/^(__cf_bm|cf_clearance|__cfruid)$/i]
  }
];
