import type { SecurityReport } from '../engines/headers-analyzer';
import type { TechCategory, TechMatch } from '../engines/tech-fingerprint';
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

export type ScopeAuditAction = 'CONFIRMED' | 'REVOKED' | 'AUTO_REVOKED' | 'EXPIRED' | 'BRIDGE_RUN';

export type ScopeRevokeReason =
  | 'user_action'
  | 'origin_changed'
  | 'tab_closed'
  | 'restricted_url'
  | 'ttl_expired';

export interface ScopeAuthorization {
  tabId: number;
  origin: string;
  hostname: string;
  confirmedAt: number;
  expiresAt: number;
  ackVersion: 'v1';
  ticketRef?: string;
}

export interface ScopeAuditLogEntry {
  id?: number;
  timestamp: number;
  action: ScopeAuditAction;
  origin: string;
  hostname: string;
  tabId: number;
  ticketRef?: string;
  reason?: ScopeRevokeReason;
  expiresAt?: number;
  presetId?: LocalBridgePresetId;
  ackVersion: 'v1';
}

export interface AuditLogQueryOptions {
  origin?: string;
  limit?: number;
}

export type CookieSameSite = 'Strict' | 'Lax' | 'None' | 'Missing' | 'Invalid';
export type CookieRiskLevel = 'OK' | 'BAIXA' | 'MÉDIA' | 'ALTA';

export type CookieIssueCode =
  | 'SAMESITE_NONE_WITHOUT_SECURE'
  | 'MISSING_SECURE'
  | 'MISSING_HTTPONLY'
  | 'MISSING_SAMESITE'
  | 'INVALID_SAMESITE'
  | 'INVALID_SECURITY_PREFIX';

export interface CookieIssue {
  code: CookieIssueCode;
  severity: Exclude<CookieRiskLevel, 'OK'>;
  message: string;
}

export interface CookieSecurityAssessment {
  name: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: CookieSameSite;
  isLikelySession: boolean;
  riskLevel: CookieRiskLevel;
  issues: CookieIssue[];
}

export type CookieSecurityEntry = CookieSecurityAssessment;

export interface CookieSecurityReport {
  totalObserved: number;
  compliantCount: number;
  highRiskCount: number;
  mediumRiskCount: number;
  lowRiskCount: number;
  overallRisk: CookieRiskLevel;
  cookies: CookieSecurityAssessment[];
}

export type CookieSecuritySummary = CookieSecurityReport;

export const REPORT_SCHEMA_VERSION = '1.0.0' as const;

export interface ExportedCveFinding {
  source: 'tech-fingerprint' | 'shodan-osint';
  technology?: string;
  version?: string;
  cveId: string;
  severity?: 'BAIXA' | 'MÉDIA' | 'ALTA' | 'CRÍTICA';
  affectedVersions?: string;
  summary?: string;
}

export interface PanoptesExportReportV1 {
  schemaVersion: typeof REPORT_SCHEMA_VERSION;
  tool: {
    name: 'Panoptes Inspector';
    version: string;
  };
  exportedAt: string;
  target: {
    tabId: number;
    url: string;
    origin: string;
    hostname: string;
    rootDomain: string;
    ip: string | null;
    statusCode: number;
    auditedAt: string;
  };
  headers: {
    grade: SecurityReport['grade'];
    scorePercentage: number;
    totalScore: number;
    maxPossibleScore: number;
    assessments: Array<{
      name: string;
      present: boolean;
      value: string | null;
      score: number;
      maxScore: number;
      description: string;
    }>;
  };
  cookies: CookieSecurityReport;
  technologies: Array<{
    name: string;
    category: TechCategory;
    version?: string;
    confidence: number;
    evidenceSources: string[];
    vulnerabilityCount: number;
  }>;
  cves: ExportedCveFinding[];
  osint: {
    available: boolean;
    source?: ShodanHostData['source'];
    ip?: string;
    org?: string;
    isp?: string;
    asn?: string;
    ports: number[];
    hostnames: string[];
    vulns: string[];
    lastUpdate?: string;
  };
  subdomains: {
    count: number;
    items: string[];
  };
  recon: {
    scope: {
      authorized: boolean;
      origin?: string;
      confirmedAt?: string;
      expiresAt?: string;
      ticketRef?: string;
      ackVersion?: 'v1';
    };
    surface?: {
      extractedAt: string;
      pageUrl: string;
      truncated: boolean;
      stats: SurfaceReport['stats'];
      links: SurfaceLink[];
      emails: SurfaceEmail[];
      endpoints: SurfaceEndpoint[];
    };
    jsEndpoints?: {
      checkedAt: string;
      scriptsScanned: number;
      scriptsFailed: number;
      truncated: boolean;
      endpoints: SurfaceEndpoint[];
    };
    publicFiles?: {
      checkedAt: string;
      results: Record<PublicFileKind, Omit<PublicFileResult, 'preview'> & { preview?: string }>;
    };
    bridgeResults?: Array<{
      presetId: LocalBridgePresetId;
      tool: BridgeToolName;
      target: string;
      executedAt: string;
      exitCode: number;
      timedOut: boolean;
      truncated: boolean;
      durationMs: number;
      output: string;
      summary?: Record<string, string | number | boolean | null>;
    }>;
  };
}

export type ExportReportPayload = PanoptesExportReportV1;

export interface ExportOptions {
  toolVersion?: string;
  now?: number;
}

export interface LocalBridgeConfig {
  enabled: boolean;
  host: '127.0.0.1';
  port: number;
  token?: string;
}

export type LocalBridgePresetId =
  | 'BRG-01'
  | 'BRG-02'
  | 'BRG-03'
  | 'BRG-04'
  | 'BRG-05'
  | 'BRG-06'
  | 'BRG-07'
  | 'BRG-08';
export type BridgePresetId = LocalBridgePresetId;

export type BridgeToolName =
  | 'nmap'
  | 'whatweb'
  | 'whois'
  | 'dig'
  | 'curl'
  | 'sslyze'
  | 'dnstwist'
  | 'tcptraceroute';

export interface BridgePresetCapability {
  id: LocalBridgePresetId;
  tool: BridgeToolName;
  label: string;
  available: boolean;
  timeoutSec: number;
  maxOutputBytes: number;
}

export interface BridgeStatusReport {
  enabled: boolean;
  configured: boolean;
  online: boolean;
  host: '127.0.0.1';
  port: number;
  version?: string;
  platform?: string;
  maxConcurrency?: number;
  activeJobs?: number;
  presets?: Record<LocalBridgePresetId, BridgePresetCapability>;
  checkedAt: number;
  error?: string;
}

export type BridgeStatus = BridgeStatusReport;

export interface BridgeRunResult {
  presetId: LocalBridgePresetId;
  tool: BridgeToolName;
  target: string;
  origin: string;
  executedAt: number;
  exitCode: number;
  timedOut: boolean;
  truncated: boolean;
  durationMs: number;
  output: string;
  stderr?: string;
  summary?: Record<string, string | number | boolean | null>;
  error?: string;
}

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
  bridgeResults?: Partial<Record<LocalBridgePresetId, BridgeRunResult>>;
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
  cookieSecurity?: CookieSecurityReport;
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
  | { type: 'CONFIRM_SCOPE'; tabId: number; expectedOrigin: string; ticketRef?: string }
  | { type: 'REVOKE_SCOPE'; tabId: number; expectedOrigin: string }
  | { type: 'RUN_SURFACE_EXTRACT'; tabId: number; expectedOrigin: string }
  | { type: 'RUN_JS_ENDPOINTS'; tabId: number; expectedOrigin: string }
  | { type: 'CHECK_PUBLIC_FILES'; tabId: number; expectedOrigin: string }
  | { type: 'GET_AUDIT_LOG'; origin?: string; limit?: number }
  | { type: 'GET_BRIDGE_STATUS' }
  | { type: 'RUN_BRIDGE_PRESET'; tabId: number; expectedOrigin: string; presetId: LocalBridgePresetId };

export interface ActionResponse<T> {
  ok: boolean;
  stale?: boolean;
  requiresScope?: boolean;
  data?: T;
  error?: string;
}
