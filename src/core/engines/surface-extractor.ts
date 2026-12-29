import type {
  EndpointKind,
  JsEndpointsReport,
  SurfaceEmail,
  SurfaceEndpoint,
  SurfaceLink,
  SurfaceReport,
  SurfaceSnapshot,
  TargetContext
} from '../types/audit';
import { TargetValidator } from '../utils/target-validator';

const MAX_LINKS_OUTPUT = 500;
const MAX_EMAILS_OUTPUT = 100;
const MAX_ENDPOINTS_OUTPUT = 150;
const MAX_EXTERNAL_JS_ENDPOINTS = 300;
const MAX_JS_SCRIPTS = 15;
const MAX_JS_BYTES = 524_288; // 512 KB
const PER_SCRIPT_TIMEOUT_MS = 3_000;
const GLOBAL_JS_TIMEOUT_MS = 12_000;
const MAX_JS_REDIRECTS = 3;

const EMAIL_REGEX = /\b[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]{1,253}\.[a-zA-Z]{2,24}\b/g;
const ASSET_FALSE_POSITIVE_EXT = /\.(png|jpe?g|webp|svg|gif|css|js|mjs|woff2?|ico|map)$/i;
const RETINA_FALSE_POSITIVE = /@[234]x\b/i;

const ENDPOINT_PATTERNS = [
  /["'`]((?:\/(?:api|v\d+|graphql|auth|oauth|rest|internal|admin|webhooks?|rpc)\/[a-zA-Z0-9._\-/{}:?&=%]*))["'`]/gi,
  /["'`]((?:\/(?:graphql|swagger\.json|openapi\.json|\.well-known\/[a-zA-Z0-9._\-/]+)))["'`]/gi,
  /["'`]((?:wss?:\/\/[a-zA-Z0-9.\-:]+\/[a-zA-Z0-9._\-/{}:?&=%]*))["'`]/gi,
  /["'`]((?:https?:\/\/[a-zA-Z0-9.\-:]+\/(?:api|v\d+|graphql|auth|oauth|rest|webhooks?)\/[a-zA-Z0-9._\-/{}:?&=%]*))["'`]/gi,
  /["'`]((?:\/[a-zA-Z0-9._\-/]+\.json(?:\?[a-zA-Z0-9._\-=&%]*)?))["'`]/gi
];

/**
 * Função serializável injetada em world: 'ISOLATED' via chrome.scripting.executeScript.
 * Não acessa senhas, localStorage, sessionStorage ou document.cookie.
 */
export function collectSurfaceSnapshot(): SurfaceSnapshot {
  const MAX_ANCHORS = 500;
  const MAX_SCRIPTS = 100;
  const MAX_INLINE_CHUNKS = 40;
  const MAX_INLINE_CHARS = 8_192;
  const MAX_TEXT_CHARS = 120_000;

  let truncated = false;

  const anchorNodes = Array.from(document.querySelectorAll('a[href]'));
  if (anchorNodes.length > MAX_ANCHORS) truncated = true;

  const anchors: Array<{ href: string; text?: string }> = [];
  const mailtoHrefs: string[] = [];

  for (const node of anchorNodes.slice(0, MAX_ANCHORS)) {
    const rawHref = node.getAttribute('href') || '';
    if (!rawHref || rawHref.startsWith('#') || rawHref.toLowerCase().startsWith('javascript:')) {
      continue;
    }
    if (rawHref.toLowerCase().startsWith('mailto:')) {
      mailtoHrefs.push(rawHref.slice(0, 320));
      continue;
    }
    if (rawHref.toLowerCase().startsWith('tel:')) {
      continue;
    }
    try {
      const resolved = new URL(rawHref, document.baseURI).href;
      const text = (node.textContent || '').trim().slice(0, 80);
      anchors.push(text ? { href: resolved, text } : { href: resolved });
    } catch {
      // ignora URLs malformadas
    }
  }

  const formActions: string[] = [];
  const formNodes = Array.from(document.querySelectorAll('form[action]'));
  for (const form of formNodes.slice(0, 100)) {
    const action = form.getAttribute('action') || '';
    if (!action || action.toLowerCase().startsWith('javascript:')) continue;
    try {
      formActions.push(new URL(action, document.baseURI).href);
    } catch {
      // ignora action inválido
    }
  }

  const scriptNodes = Array.from(document.querySelectorAll('script'));
  if (scriptNodes.length > MAX_SCRIPTS) truncated = true;

  const scriptSrcs: string[] = [];
  const inlineScriptChunks: string[] = [];

  for (const script of scriptNodes.slice(0, MAX_SCRIPTS)) {
    if (script.src) {
      scriptSrcs.push(script.src);
    } else if (script.textContent) {
      if (inlineScriptChunks.length < MAX_INLINE_CHUNKS) {
        const text = script.textContent;
        if (text.length > MAX_INLINE_CHARS) truncated = true;
        inlineScriptChunks.push(text.slice(0, MAX_INLINE_CHARS));
      } else {
        truncated = true;
      }
    }
  }

  const rawText = (document.body?.innerText || '').replace(/\s+/g, ' ').trim();
  if (rawText.length > MAX_TEXT_CHARS) truncated = true;
  const textSample = rawText.slice(0, MAX_TEXT_CHARS);

  return {
    pageUrl: location.href,
    anchors,
    formActions,
    scriptSrcs,
    inlineScriptChunks,
    textSample,
    mailtoHrefs,
    truncated
  };
}

function classifyEndpointKind(raw: string): EndpointKind {
  const lower = raw.toLowerCase();
  if (lower.startsWith('ws://') || lower.startsWith('wss://')) return 'websocket';
  if (lower.includes('graphql')) return 'graphql';
  if (lower.endsWith('.json') || lower.includes('swagger') || lower.includes('openapi') || lower.includes('/.well-known/')) {
    return 'asset-config';
  }
  if (/\/(api|v\d+|rest|rpc|webhooks?|oauth|auth)\b/i.test(lower)) return 'api';
  return 'path';
}

function isValidEmailCandidate(email: string): boolean {
  const clean = email.toLowerCase().trim();
  if (clean.length > 254 || clean.length < 6) return false;
  if (ASSET_FALSE_POSITIVE_EXT.test(clean)) return false;
  if (RETINA_FALSE_POSITIVE.test(clean)) return false;
  return true;
}

function decodeSimpleEntities(input: string): string {
  return input.replace(/&#64;|&#x40;/gi, '@').replace(/&#46;|&#x2e;/gi, '.');
}

function isSameOriginEndpoint(endpoint: string, targetOrigin: string): boolean {
  if (endpoint.startsWith('/') && !endpoint.startsWith('//')) return true;
  try {
    return new URL(endpoint).origin === targetOrigin;
  } catch {
    return false;
  }
}

export class SurfaceExtractor {
  public static extractEndpointsFromText(
    text: string,
    targetOrigin: string,
    source: SurfaceEndpoint['source'],
    limit: number
  ): SurfaceEndpoint[] {
    const found = new Map<string, SurfaceEndpoint>();

    for (const pattern of ENDPOINT_PATTERNS) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(text)) !== null) {
        if (found.size >= limit) break;
        const candidate = (match[1] || '').trim();
        if (!candidate || candidate.length > 240) continue;
        if (candidate.startsWith('//')) continue;

        if (!found.has(candidate)) {
          found.set(candidate, {
            endpoint: candidate,
            kind: classifyEndpointKind(candidate),
            source,
            sameOrigin: isSameOriginEndpoint(candidate, targetOrigin)
          });
        }
      }
      if (found.size >= limit) break;
    }

    return Array.from(found.values());
  }

  public static analyze(snapshot: SurfaceSnapshot, target: TargetContext): SurfaceReport {
    const linkMap = new Map<string, SurfaceLink>();
    const emailMap = new Map<string, SurfaceEmail>();
    const endpointMap = new Map<string, SurfaceEndpoint>();
    let truncated = snapshot.truncated;

    const addLink = (rawUrl: string, source: SurfaceLink['source']) => {
      if (linkMap.size >= MAX_LINKS_OUTPUT) {
        truncated = true;
        return;
      }
      let parsed: URL;
      try {
        parsed = new URL(rawUrl, target.url);
      } catch {
        return;
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;

      const normalized = parsed.href;
      if (linkMap.has(normalized)) return;

      const host = parsed.hostname.toLowerCase();
      let scope: SurfaceLink['scope'] = 'external';
      if (parsed.origin === target.origin) {
        scope = 'internal';
      } else if (
        target.rootDomain &&
        (host === target.rootDomain || host.endsWith(`.${target.rootDomain}`))
      ) {
        scope = 'subdomain';
      }

      linkMap.set(normalized, {
        url: normalized,
        origin: parsed.origin,
        pathname: parsed.pathname,
        scope,
        source
      });
    };

    const addEmail = (rawEmail: string, source: SurfaceEmail['source']) => {
      if (emailMap.size >= MAX_EMAILS_OUTPUT) {
        truncated = true;
        return;
      }
      const clean = decodeSimpleEntities(rawEmail).toLowerCase().trim();
      if (!isValidEmailCandidate(clean)) return;
      if (!emailMap.has(clean)) {
        emailMap.set(clean, { email: clean, source });
      }
    };

    const addEndpoint = (ep: SurfaceEndpoint) => {
      if (endpointMap.size >= MAX_ENDPOINTS_OUTPUT) {
        truncated = true;
        return;
      }
      if (!endpointMap.has(ep.endpoint)) {
        endpointMap.set(ep.endpoint, ep);
      }
    };

    // 1. Links e forms
    for (const anchor of snapshot.anchors) {
      addLink(anchor.href, 'anchor');
    }
    for (const action of snapshot.formActions) {
      addLink(action, 'form');
      try {
        const parsed = new URL(action, target.url);
        if (parsed.origin === target.origin && parsed.pathname !== '/') {
          addEndpoint({
            endpoint: parsed.pathname,
            kind: classifyEndpointKind(parsed.pathname),
            source: 'form',
            sameOrigin: true
          });
        }
      } catch {
        // ignora
      }
    }
    for (const src of snapshot.scriptSrcs) {
      addLink(src, 'script');
    }

    // 2. E-mails (mailto + texto visível + scripts inline)
    for (const mailto of snapshot.mailtoHrefs) {
      const addressPart = mailto.replace(/^mailto:/i, '').split('?')[0] || '';
      for (const candidate of addressPart.split(/[,;]/)) {
        const trimmed = candidate.trim();
        if (!trimmed) continue;
        let decoded = trimmed;
        try {
          decoded = decodeURIComponent(trimmed);
        } catch {
          decoded = trimmed;
        }
        addEmail(decoded, 'mailto');
      }
    }

    const decodedText = decodeSimpleEntities(snapshot.textSample);
    EMAIL_REGEX.lastIndex = 0;
    let emailMatch: RegExpExecArray | null;
    while ((emailMatch = EMAIL_REGEX.exec(decodedText)) !== null) {
      addEmail(emailMatch[0], 'text');
    }

    // 3. Endpoints em scripts inline
    for (const chunk of snapshot.inlineScriptChunks) {
      const eps = this.extractEndpointsFromText(chunk, target.origin, 'inline-script', MAX_ENDPOINTS_OUTPUT);
      for (const ep of eps) addEndpoint(ep);

      const decodedChunk = decodeSimpleEntities(chunk);
      EMAIL_REGEX.lastIndex = 0;
      while ((emailMatch = EMAIL_REGEX.exec(decodedChunk)) !== null) {
        addEmail(emailMatch[0], 'inline-script');
      }
    }

    // Ordenação priorizando internal -> subdomain -> external
    const scopeOrder: Record<SurfaceLink['scope'], number> = {
      internal: 0,
      subdomain: 1,
      external: 2
    };
    const links = Array.from(linkMap.values()).sort(
      (a, b) => scopeOrder[a.scope] - scopeOrder[b.scope] || a.url.localeCompare(b.url)
    );
    const emails = Array.from(emailMap.values()).sort((a, b) => a.email.localeCompare(b.email));
    const endpoints = Array.from(endpointMap.values()).sort((a, b) => a.endpoint.localeCompare(b.endpoint));

    let internalLinks = 0;
    let subdomainLinks = 0;
    let externalLinks = 0;
    for (const l of links) {
      if (l.scope === 'internal') internalLinks += 1;
      else if (l.scope === 'subdomain') subdomainLinks += 1;
      else externalLinks += 1;
    }

    return {
      origin: target.origin,
      pageUrl: snapshot.pageUrl,
      extractedAt: Date.now(),
      truncated,
      stats: {
        internalLinks,
        subdomainLinks,
        externalLinks,
        emails: emails.length,
        endpoints: endpoints.length
      },
      links,
      emails,
      endpoints
    };
  }

  /**
   * NAT-02: Mapeamento controlado de endpoints em arquivos JS da mesma origem.
   * Nunca executa eval ou código JS baixado. Exige escopo autorizado pelo Service Worker.
   */
  public static async scanSameOriginScripts(
    scriptSrcs: string[],
    target: TargetContext
  ): Promise<JsEndpointsReport> {
    if (target.isLocalOrPrivate || !TargetValidator.parsePublicTarget(target.origin)) {
      return {
        origin: target.origin,
        checkedAt: Date.now(),
        scriptsScanned: 0,
        scriptsFailed: 0,
        truncated: false,
        endpoints: []
      };
    }

    const startedAt = Date.now();
    const sameOriginUrls = Array.from(
      new Set(
        scriptSrcs.filter((src) => {
          if (!TargetValidator.isSameOrigin(src, target.origin)) return false;
          try {
            const parsed = new URL(src);
            return parsed.protocol === 'http:' || parsed.protocol === 'https:';
          } catch {
            return false;
          }
        })
      )
    );

    const truncated = sameOriginUrls.length > MAX_JS_SCRIPTS;
    const queue = sameOriginUrls.slice(0, MAX_JS_SCRIPTS);
    const endpointMap = new Map<string, SurfaceEndpoint>();
    let scriptsScanned = 0;
    let scriptsFailed = 0;
    let limitHit = truncated;

    for (const url of queue) {
      if (Date.now() - startedAt > GLOBAL_JS_TIMEOUT_MS) {
        limitHit = true;
        break;
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), PER_SCRIPT_TIMEOUT_MS);

      try {
        let currentUrl = url;
        let response: Response | null = null;

        for (let hop = 0; hop <= MAX_JS_REDIRECTS; hop += 1) {
          const hopTarget = TargetValidator.parsePublicTarget(currentUrl);
          if (!hopTarget || hopTarget.origin !== target.origin) {
            response = null;
            break;
          }

          const res = await fetch(currentUrl, {
            method: 'GET',
            credentials: 'omit',
            cache: 'no-store',
            redirect: 'manual',
            signal: controller.signal
          });

          const isRedirect =
            res.type === 'opaqueredirect' ||
            res.status === 301 ||
            res.status === 302 ||
            res.status === 303 ||
            res.status === 307 ||
            res.status === 308;

          if (!isRedirect) {
            response = res;
            break;
          }

          const locationHeader = res.headers.get('location');
          if (!locationHeader || hop === MAX_JS_REDIRECTS) {
            response = null;
            break;
          }

          let resolvedNext: string;
          try {
            resolvedNext = new URL(locationHeader, currentUrl).href;
          } catch {
            response = null;
            break;
          }

          const nextTarget = TargetValidator.parsePublicTarget(resolvedNext);
          if (!nextTarget || nextTarget.origin !== target.origin) {
            response = null;
            break;
          }

          currentUrl = nextTarget.url;
        }

        const finalUrl = response?.url || currentUrl;
        const finalTarget = TargetValidator.parsePublicTarget(finalUrl);
        if (!response || !response.ok || !finalTarget || finalTarget.origin !== target.origin) {
          scriptsFailed += 1;
          continue;
        }

        const reader = response.body?.getReader();
        if (!reader) {
          scriptsFailed += 1;
          continue;
        }

        const chunks: Uint8Array[] = [];
        let totalBytes = 0;
        while (totalBytes < MAX_JS_BYTES) {
          const { done, value } = await reader.read();
          if (done || !value) break;
          const remaining = MAX_JS_BYTES - totalBytes;
          if (value.byteLength > remaining) {
            chunks.push(value.subarray(0, remaining));
            totalBytes += remaining;
            limitHit = true;
            await reader.cancel().catch(() => undefined);
            break;
          }
          chunks.push(value);
          totalBytes += value.byteLength;
        }

        const combined = new Uint8Array(totalBytes);
        let offset = 0;
        for (const chunk of chunks) {
          combined.set(chunk, offset);
          offset += chunk.byteLength;
        }

        const text = new TextDecoder('utf-8', { fatal: false }).decode(combined);
        const found = this.extractEndpointsFromText(
          text,
          target.origin,
          'external-js',
          MAX_EXTERNAL_JS_ENDPOINTS
        );

        for (const ep of found) {
          if (endpointMap.size >= MAX_EXTERNAL_JS_ENDPOINTS) {
            limitHit = true;
            break;
          }
          if (!endpointMap.has(ep.endpoint)) {
            endpointMap.set(ep.endpoint, ep);
          }
        }
        scriptsScanned += 1;
      } catch {
        scriptsFailed += 1;
      } finally {
        clearTimeout(timer);
      }
    }

    return {
      origin: target.origin,
      checkedAt: Date.now(),
      scriptsScanned,
      scriptsFailed,
      truncated: limitHit,
      endpoints: Array.from(endpointMap.values()).sort((a, b) => a.endpoint.localeCompare(b.endpoint))
    };
  }
}
