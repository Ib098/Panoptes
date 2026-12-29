import type {
  CookieIssue,
  CookieRiskLevel,
  CookieSameSite,
  CookieSecurityAssessment,
  CookieSecurityReport
} from '../types/audit';

const MAX_COOKIES = 50;
const MAX_COOKIE_NAME_LENGTH = 128;

const SESSION_NAME_REGEX =
  /(sess|sid|token|auth|jwt|login|account|remember|phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|laravel_session)/i;
const CSRF_NAME_REGEX = /(csrf|xsrf)/i;
const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/g;

const RISK_ORDER: Record<CookieRiskLevel, number> = {
  OK: 0,
  BAIXA: 1,
  MÉDIA: 2,
  ALTA: 3
};

function maxRisk(a: CookieRiskLevel, b: CookieRiskLevel): CookieRiskLevel {
  return RISK_ORDER[a] >= RISK_ORDER[b] ? a : b;
}

function parseSingleSetCookie(rawLine: string, isHttpsOrigin: boolean): CookieSecurityAssessment | null {
  if (!rawLine || typeof rawLine !== 'string') return null;

  const segments = rawLine.split(';');
  const firstSegment = segments[0] || '';
  const eqIdx = firstSegment.indexOf('=');
  if (eqIdx <= 0) return null;

  // Regra inegociável: o valor após "=" nunca é lido, armazenado ou logado.
  const name = firstSegment.slice(0, eqIdx).replace(CONTROL_CHARS_REGEX, '').trim().slice(0, MAX_COOKIE_NAME_LENGTH);
  if (!name) return null;

  let httpOnly = false;
  let secure = false;
  let sameSite: CookieSameSite = 'Missing';
  let hasDomainAttr = false;
  let pathIsRoot = false;

  for (let i = 1; i < segments.length; i += 1) {
    const attr = segments[i].trim();
    if (!attr) continue;

    const attrEq = attr.indexOf('=');
    const attrName = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
    const attrVal = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();

    if (attrName === 'httponly') {
      httpOnly = true;
    } else if (attrName === 'secure') {
      secure = true;
    } else if (attrName === 'samesite') {
      const normalized = attrVal.toLowerCase();
      if (normalized === 'strict') sameSite = 'Strict';
      else if (normalized === 'lax') sameSite = 'Lax';
      else if (normalized === 'none') sameSite = 'None';
      else sameSite = 'Invalid';
    } else if (attrName === 'domain') {
      hasDomainAttr = true;
    } else if (attrName === 'path') {
      pathIsRoot = attrVal === '/';
    }
  }

  const isCsrf = CSRF_NAME_REGEX.test(name);
  const isLikelySession = SESSION_NAME_REGEX.test(name) && !isCsrf;
  const issues: CookieIssue[] = [];

  if (sameSite === 'None' && !secure) {
    issues.push({
      code: 'SAMESITE_NONE_WITHOUT_SECURE',
      severity: 'ALTA',
      message: 'SameSite=None exige a flag Secure em navegadores modernos.'
    });
  }

  if (name.startsWith('__Host-') && (!secure || hasDomainAttr || !pathIsRoot)) {
    issues.push({
      code: 'INVALID_SECURITY_PREFIX',
      severity: 'ALTA',
      message: 'Prefixo __Host- exige Secure, Path=/ e ausência do atributo Domain.'
    });
  } else if (name.startsWith('__Secure-') && !secure) {
    issues.push({
      code: 'INVALID_SECURITY_PREFIX',
      severity: 'ALTA',
      message: 'Prefixo __Secure- exige a flag Secure.'
    });
  }

  if (!secure && (isLikelySession || isHttpsOrigin)) {
    issues.push({
      code: 'MISSING_SECURE',
      severity: isLikelySession ? 'ALTA' : 'MÉDIA',
      message: isLikelySession
        ? 'Cookie de sessão sem flag Secure (exposto em requisições HTTP).'
        : 'Cookie sem flag Secure em origem HTTPS.'
    });
  }

  if (!httpOnly) {
    if (isLikelySession) {
      issues.push({
        code: 'MISSING_HTTPONLY',
        severity: 'ALTA',
        message: 'Cookie de sessão sem flag HttpOnly (acessível via JavaScript/XSS).'
      });
    } else if (isCsrf) {
      issues.push({
        code: 'MISSING_HTTPONLY',
        severity: 'BAIXA',
        message: 'Cookie anti-CSRF sem HttpOnly (comum em padrão double-submit).'
      });
    } else {
      issues.push({
        code: 'MISSING_HTTPONLY',
        severity: 'MÉDIA',
        message: 'Cookie sem flag HttpOnly (acessível via document.cookie).'
      });
    }
  }

  if (sameSite === 'Missing') {
    issues.push({
      code: 'MISSING_SAMESITE',
      severity: 'MÉDIA',
      message: 'Atributo SameSite ausente (recomendado Lax ou Strict).'
    });
  } else if (sameSite === 'Invalid') {
    issues.push({
      code: 'INVALID_SAMESITE',
      severity: 'MÉDIA',
      message: 'Valor de SameSite inválido ou não reconhecido.'
    });
  }

  let riskLevel: CookieRiskLevel = 'OK';
  for (const issue of issues) {
    riskLevel = maxRisk(riskLevel, issue.severity);
  }

  return {
    name,
    httpOnly,
    secure,
    sameSite,
    isLikelySession,
    riskLevel,
    issues
  };
}

function summarize(cookies: CookieSecurityAssessment[]): CookieSecurityReport {
  let compliantCount = 0;
  let highRiskCount = 0;
  let mediumRiskCount = 0;
  let lowRiskCount = 0;
  let overallRisk: CookieRiskLevel = 'OK';

  for (const c of cookies) {
    overallRisk = maxRisk(overallRisk, c.riskLevel);
    if (c.riskLevel === 'OK') compliantCount += 1;
    else if (c.riskLevel === 'ALTA') highRiskCount += 1;
    else if (c.riskLevel === 'MÉDIA') mediumRiskCount += 1;
    else lowRiskCount += 1;
  }

  return {
    totalObserved: cookies.length,
    compliantCount,
    highRiskCount,
    mediumRiskCount,
    lowRiskCount,
    overallRisk,
    cookies
  };
}

export class CookieAnalyzer {
  public static emptyReport(): CookieSecurityReport {
    return summarize([]);
  }

  public static analyze(setCookieHeaders: string[], isHttpsOrigin: boolean): CookieSecurityReport {
    const byName = new Map<string, CookieSecurityAssessment>();

    for (const rawLine of setCookieHeaders) {
      const parsed = parseSingleSetCookie(rawLine, isHttpsOrigin);
      if (!parsed) continue;
      if (!byName.has(parsed.name) && byName.size >= MAX_COOKIES) {
        continue;
      }
      byName.set(parsed.name, parsed);
    }

    return summarize(Array.from(byName.values()));
  }

  public static mergeReports(
    previous: CookieSecurityReport | undefined,
    incoming: CookieSecurityReport
  ): CookieSecurityReport {
    if (!previous || previous.cookies.length === 0) {
      return incoming;
    }
    if (incoming.cookies.length === 0) {
      return previous;
    }

    const byName = new Map<string, CookieSecurityAssessment>();
    for (const c of previous.cookies) {
      byName.set(c.name, c);
    }
    for (const c of incoming.cookies) {
      if (!byName.has(c.name) && byName.size >= MAX_COOKIES) {
        continue;
      }
      byName.set(c.name, c);
    }

    return summarize(Array.from(byName.values()));
  }
}
