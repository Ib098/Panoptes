import type {
  PublicFileKind,
  PublicFileParsedHighlights,
  PublicFileResult,
  PublicFilesReport
} from '../types/audit';
import { TargetValidator } from '../utils/target-validator';

const MAX_BYTES = 131_072; // 128 KB
const MAX_PREVIEW_CHARS = 4_096;
const TIMEOUT_MS = 5_000;
const MAX_REDIRECTS = 3;

interface PublicFileSpec {
  kind: PublicFileKind;
  path: '/robots.txt' | '/sitemap.xml' | '/.well-known/security.txt';
  fallbackPath?: '/security.txt';
}

const PUBLIC_FILE_SPECS: readonly PublicFileSpec[] = [
  { kind: 'robots', path: '/robots.txt' },
  { kind: 'sitemap', path: '/sitemap.xml' },
  { kind: 'security_txt', path: '/.well-known/security.txt', fallbackPath: '/security.txt' }
];

function isSoft404(contentType: string, body: string): boolean {
  const lowerType = contentType.toLowerCase();
  if (lowerType.includes('text/html')) return true;
  const trimmed = body.trimStart().toLowerCase();
  return trimmed.startsWith('<!doctype html') || trimmed.startsWith('<html');
}

function parseRobotsHighlights(text: string): PublicFileParsedHighlights {
  const disallowPaths: string[] = [];
  const allowPaths: string[] = [];
  const sitemaps: string[] = [];

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;

    const directive = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (!value) continue;

    if (directive === 'disallow' && disallowPaths.length < 50) {
      disallowPaths.push(value);
    } else if (directive === 'allow' && allowPaths.length < 20) {
      allowPaths.push(value);
    } else if (directive === 'sitemap' && sitemaps.length < 20) {
      sitemaps.push(value);
    }
  }

  return { disallowPaths, allowPaths, sitemaps };
}

function parseSitemapHighlights(text: string): PublicFileParsedHighlights {
  const isSitemapIndex = /<sitemapindex\b/i.test(text);
  const locRegex = /<loc>\s*([^<\s]+)\s*<\/loc>/gi;
  const sampleUrls: string[] = [];
  let urlCount = 0;
  let match: RegExpExecArray | null;

  while ((match = locRegex.exec(text)) !== null) {
    urlCount += 1;
    if (sampleUrls.length < 15) {
      sampleUrls.push(match[1].trim());
    }
  }

  return { urlCount, isSitemapIndex, sampleUrls };
}

function parseSecurityTxtHighlights(text: string): PublicFileParsedHighlights {
  const contacts: string[] = [];
  let policy: string | undefined;
  let expires: string | undefined;
  let expiresExpired: boolean | undefined;
  let encryption: string | undefined;

  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;

    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    if (!value) continue;

    if (key === 'contact' && contacts.length < 20) {
      contacts.push(value);
    } else if (key === 'policy' && !policy) {
      policy = value;
    } else if (key === 'expires' && !expires) {
      expires = value;
      const parsedDate = Date.parse(value);
      if (!Number.isNaN(parsedDate)) {
        expiresExpired = parsedDate < Date.now();
      }
    } else if (key === 'encryption' && !encryption) {
      encryption = value;
    }
  }

  return { contacts, policy, expires, expiresExpired, encryption };
}

function parseHighlights(kind: PublicFileKind, text: string): PublicFileParsedHighlights {
  if (kind === 'robots') return parseRobotsHighlights(text);
  if (kind === 'sitemap') return parseSitemapHighlights(text);
  return parseSecurityTxtHighlights(text);
}

async function readBodyCapped(response: Response): Promise<{ text: string; byteLength: number; truncated: boolean }> {
  const reader = response.body?.getReader();
  if (!reader) {
    const fallback = await response.text();
    const encoded = new TextEncoder().encode(fallback);
    const truncated = encoded.byteLength > MAX_BYTES;
    const slice = truncated ? encoded.subarray(0, MAX_BYTES) : encoded;
    return {
      text: new TextDecoder('utf-8', { fatal: false }).decode(slice),
      byteLength: slice.byteLength,
      truncated
    };
  }

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done || !value) break;

    if (totalBytes + value.byteLength > MAX_BYTES) {
      const remaining = MAX_BYTES - totalBytes;
      if (remaining > 0) {
        chunks.push(value.subarray(0, remaining));
        totalBytes += remaining;
      }
      truncated = true;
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

  return {
    text: new TextDecoder('utf-8', { fatal: false }).decode(combined),
    byteLength: totalBytes,
    truncated
  };
}

export class PublicFilesChecker {
  private static async fetchSingle(
    origin: string,
    kind: PublicFileKind,
    canonicalPath: PublicFileSpec['path'],
    requestPath: string
  ): Promise<PublicFileResult> {
    const startedAt = Date.now();
    const requestedUrl = `${origin}${requestPath}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

    try {
      let currentUrl = requestedUrl;
      let response: Response | null = null;

      for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
        const currentTarget = TargetValidator.parsePublicTarget(currentUrl);
        if (!currentTarget || currentTarget.origin !== origin) {
          return {
            kind,
            path: canonicalPath,
            requestedUrl,
            finalUrl: currentUrl,
            status: 'redirected_external',
            byteLength: 0,
            truncated: false,
            durationMs: Date.now() - startedAt
          };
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
        if (!locationHeader || hop === MAX_REDIRECTS) {
          return {
            kind,
            path: canonicalPath,
            requestedUrl,
            finalUrl: locationHeader || res.url || currentUrl,
            status: 'redirected_external',
            httpStatus: res.status || undefined,
            byteLength: 0,
            truncated: false,
            durationMs: Date.now() - startedAt
          };
        }

        let resolvedNext: string;
        try {
          resolvedNext = new URL(locationHeader, currentUrl).href;
        } catch {
          return {
            kind,
            path: canonicalPath,
            requestedUrl,
            finalUrl: currentUrl,
            status: 'redirected_external',
            httpStatus: res.status || undefined,
            byteLength: 0,
            truncated: false,
            durationMs: Date.now() - startedAt
          };
        }

        const nextTarget = TargetValidator.parsePublicTarget(resolvedNext);
        if (!nextTarget || nextTarget.origin !== origin) {
          return {
            kind,
            path: canonicalPath,
            requestedUrl,
            finalUrl: resolvedNext,
            status: 'redirected_external',
            httpStatus: res.status || undefined,
            byteLength: 0,
            truncated: false,
            durationMs: Date.now() - startedAt
          };
        }

        currentUrl = nextTarget.url;
      }

      if (!response) {
        return {
          kind,
          path: canonicalPath,
          requestedUrl,
          finalUrl: currentUrl,
          status: 'redirected_external',
          byteLength: 0,
          truncated: false,
          durationMs: Date.now() - startedAt
        };
      }

      const finalUrl = response.url || currentUrl;
      const durationMs = Date.now() - startedAt;

      const finalTarget = TargetValidator.parsePublicTarget(finalUrl);
      if (!finalTarget || finalTarget.origin !== origin) {
        return {
          kind,
          path: canonicalPath,
          requestedUrl,
          finalUrl,
          status: 'redirected_external',
          httpStatus: response.status,
          contentType: response.headers.get('content-type') || undefined,
          byteLength: 0,
          truncated: false,
          durationMs
        };
      }

      const contentType = response.headers.get('content-type') || '';

      if (!response.ok) {
        return {
          kind,
          path: canonicalPath,
          requestedUrl,
          finalUrl,
          status: 'not_found',
          httpStatus: response.status,
          contentType: contentType || undefined,
          byteLength: 0,
          truncated: false,
          durationMs
        };
      }

      const { text, byteLength, truncated } = await readBodyCapped(response);

      if (isSoft404(contentType, text)) {
        return {
          kind,
          path: canonicalPath,
          requestedUrl,
          finalUrl,
          status: 'soft_404',
          httpStatus: response.status,
          contentType: contentType || undefined,
          byteLength,
          truncated,
          durationMs
        };
      }

      return {
        kind,
        path: canonicalPath,
        requestedUrl,
        finalUrl,
        status: 'found',
        httpStatus: response.status,
        contentType: contentType || undefined,
        byteLength,
        truncated,
        preview: text.slice(0, MAX_PREVIEW_CHARS),
        highlights: parseHighlights(kind, text),
        durationMs
      };
    } catch (err: unknown) {
      const isTimeout = err instanceof DOMException && err.name === 'AbortError';
      return {
        kind,
        path: canonicalPath,
        requestedUrl,
        status: isTimeout ? 'timeout' : 'error',
        byteLength: 0,
        truncated: false,
        durationMs: Date.now() - startedAt,
        errorMessage: isTimeout ? 'Timeout de 5s excedido.' : 'Falha de rede ao consultar arquivo público.'
      };
    } finally {
      clearTimeout(timer);
    }
  }

  public static async checkOrigin(origin: string): Promise<PublicFilesReport> {
    const parsed = TargetValidator.parseTarget(origin);
    if (!parsed) {
      throw new Error('Origem inválida para verificação de arquivos públicos.');
    }
    if (parsed.isLocalOrPrivate) {
      throw new Error('Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).');
    }

    const entries = await Promise.all(
      PUBLIC_FILE_SPECS.map(async (spec) => {
        const primary = await this.fetchSingle(parsed.origin, spec.kind, spec.path, spec.path);

        if (
          spec.fallbackPath &&
          (primary.status === 'not_found' || primary.status === 'soft_404')
        ) {
          const fallback = await this.fetchSingle(parsed.origin, spec.kind, spec.path, spec.fallbackPath);
          if (fallback.status === 'found') {
            return { ...fallback, fallbackUsed: true };
          }
          return primary;
        }

        return primary;
      })
    );

    const results = entries.reduce(
      (acc, item) => {
        acc[item.kind] = item;
        return acc;
      },
      {} as Record<PublicFileKind, PublicFileResult>
    );

    return {
      origin: parsed.origin,
      checkedAt: Date.now(),
      results
    };
  }
}
