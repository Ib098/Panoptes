import type { Vulnerability } from '../cve-scanner';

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
  | 'Marketing & Suporte'
  | 'Segurança & WAF';

export type TechEvidenceSource =
  | 'dom'
  | 'runtime'
  | 'script'
  | 'link'
  | 'url'
  | 'header'
  | 'meta'
  | 'inline'
  | 'cookie'
  | 'implied';

export interface TechEvidence {
  source: TechEvidenceSource;
  detail: string;
  weight: number;
}

export interface TechMatch {
  name: string;
  category: TechCategory;
  version?: string;
  confidence: number;
  vulnerabilities: Vulnerability[];
  evidence?: TechEvidence[];
}

export interface PageProbePayload {
  metaTags: Record<string, string>;
  scriptSrcs: string[];
  linkHrefs: string[];
  domFlags: Record<string, boolean>;
  runtimeVars: Record<string, string | boolean | undefined>;
  inlinePatterns: string[];
  cookieNames?: string[];
}

export interface TechRule {
  name: string;
  category: TechCategory;
  domFlags?: string[];
  scripts?: RegExp[];
  links?: RegExp[];
  headers?: Record<string, RegExp>;
  runtimeKeys?: string[];
  url?: RegExp;
  meta?: Record<string, RegExp>;
  inlinePatterns?: RegExp[];
  cookieNames?: RegExp[];
  implies?: string[];
  versionExtractor?: (probe: PageProbePayload, headers: Record<string, string>) => string | undefined;
}

export interface AnalyzeOptions {
  minConfidence?: number;
}
