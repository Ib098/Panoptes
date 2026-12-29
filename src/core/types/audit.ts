import type { SecurityReport } from '../engines/headers-analyzer';
import type { TechMatch } from '../engines/tech-fingerprint';
import type { ShodanHostData } from '../services/shodan-client';

export type AllowedProtocol = 'http:' | 'https:';

export interface TargetContext {
  url: string;
  origin: string;
  hostname: string;
  rootDomain: string;
  protocol: AllowedProtocol;
  isLocalOrPrivate: boolean;
}

export interface ScopeAuthorization {
  tabId: number;
  origin: string;
  hostname: string;
  confirmedAt: number;
  expiresAt: number;
  ackVersion: 'v1';
}

export interface LocalBridgeConfig {
  enabled: boolean;
  host: '127.0.0.1';
  port: number;
}

export type LocalBridgePresetId = 'BRG-01' | 'BRG-02' | 'BRG-03' | 'BRG-04' | 'BRG-05';

export interface SurfaceSnapshot {
  pageUrl: string;
  anchors: Array<{ href: string; text?: string }>;
  formActions: string[];
  scriptSrcs: string[];
  inlineScriptChunks: string[];
  textSample: string;
  mailtoHrefs: string[];
  truncated: boolean;
}

export interface SurfaceLink {
  url: string;
  origin: string;
  pathname: string;
  scope: 'internal' | 'subdomain' | 'external';
  source: 'anchor' | 'form' | 'script';
}

export interface SurfaceEmail {
  email: string;
  source: 'mailto' | 'text' | 'inline-script';
}

export type EndpointKind = 'api' | 'graphql' | 'websocket' | 'path' | 'asset-config';

export interface SurfaceEndpoint {
  endpoint: string;
  kind: EndpointKind;
  source: 'inline-script' | 'script-src' | 'form' | 'anchor' | 'external-js';
  sameOrigin: boolean;
}

export interface SurfaceReport {
  origin: string;
  pageUrl: string;
  extractedAt: number;
  truncated: boolean;
  stats: {
    internalLinks: number;
    subdomainLinks: number;
    externalLinks: number;
    emails: number;
    endpoints: number;
  };
  links: SurfaceLink[];
  emails: SurfaceEmail[];
  endpoints: SurfaceEndpoint[];
}

export interface JsEndpointsReport {
  origin: string;
  checkedAt: number;
  scriptsScanned: number;
  scriptsFailed: number;
  truncated: boolean;
  endpoints: SurfaceEndpoint[];
}

export type PublicFileKind = 'robots' | 'sitemap' | 'security_txt';

export type PublicFileStatus =
  | 'found'
  | 'not_found'
  | 'soft_404'
  | 'redirected_external'
  | 'timeout'
  | 'error';

export interface PublicFileParsedHighlights {
  disallowPaths?: string[];
  allowPaths?: string[];
  sitemaps?: string[];
  urlCount?: number;
  isSitemapIndex?: boolean;
  sampleUrls?: string[];
  contacts?: string[];
  policy?: string;
  expires?: string;
  expiresExpired?: boolean;
  encryption?: string;
}

export interface PublicFileResult {
  kind: PublicFileKind;
  path: '/robots.txt' | '/sitemap.xml' | '/.well-known/security.txt';
  requestedUrl: string;
  finalUrl?: string;
  fallbackUsed?: boolean;
  status: PublicFileStatus;
  httpStatus?: number;
  contentType?: string;
  byteLength: number;
  truncated: boolean;
  preview?: string;
  highlights?: PublicFileParsedHighlights;
  durationMs: number;
  errorMessage?: string;
}

export interface PublicFilesReport {
  origin: string;
  checkedAt: number;
  results: Record<PublicFileKind, PublicFileResult>;
}

export type DorkProvider = 'google' | 'shodan' | 'censys';

export type DorkCategory =
  | 'files-exposure'
  | 'login-admin'
  | 'subdomains-surface'
  | 'api-docs'
  | 'infra-certs';

export interface DorkEntry {
  id: string;
  provider: DorkProvider;
  category: DorkCategory;
  title: string;
  description: string;
  query: string;
  launchUrl: string;
}

export interface DorksBundle {
  hostname: string;
  rootDomain: string;
  generatedAt: number;
  entries: DorkEntry[];
}

export interface TabReconState {
  origin: string;
  scope: ScopeAuthorization | null;
  surface?: SurfaceReport;
  jsEndpoints?: JsEndpointsReport;
  publicFiles?: PublicFilesReport;
  lastUpdated: number;
}

export interface TabAuditState {
  tabId: number;
  navigationId: number;
  url: string;
  origin: string;
  ip?: string;
  statusCode: number;
  report: SecurityReport;
  technologies: TechMatch[];
  rawHeaders: Record<string, string>;
  cookieNames?: string[];
  osint?: ShodanHostData;
  subdomains?: string[];
  recon?: TabReconState;
  timestamp: number;
}

export type RuntimeMessage =
  | { type: 'GET_TAB_AUDIT'; tabId: number }
  | { type: 'FORCE_EXTRACT'; tabId: number }
  | { type: 'FETCH_OSINT'; tabId: number; expectedOrigin: string; ip: string }
  | { type: 'FETCH_SUBDOMAINS'; tabId: number; expectedOrigin: string; hostname: string }
  | { type: 'CONFIRM_SCOPE'; tabId: number; expectedOrigin: string }
  | { type: 'REVOKE_SCOPE'; tabId: number; expectedOrigin: string }
  | { type: 'RUN_SURFACE_EXTRACT'; tabId: number; expectedOrigin: string }
  | { type: 'RUN_JS_ENDPOINTS'; tabId: number; expectedOrigin: string }
  | { type: 'CHECK_PUBLIC_FILES'; tabId: number; expectedOrigin: string };

export interface ActionResponse<T> {
  ok: boolean;
  stale?: boolean;
  requiresScope?: boolean;
  data?: T;
  error?: string;
}
