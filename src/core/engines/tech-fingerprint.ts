import { CVEScanner } from './cve-scanner';
import {
  TECH_CATALOG,
  type AnalyzeOptions,
  type PageProbePayload,
  type TechCategory,
  type TechEvidence,
  type TechEvidenceSource,
  type TechMatch,
  type TechRule
} from './fingerprints';

export type {
  AnalyzeOptions,
  PageProbePayload,
  TechCategory,
  TechEvidence,
  TechEvidenceSource,
  TechMatch,
  TechRule
};

const SOURCE_WEIGHTS: Record<TechEvidenceSource, number> = {
  runtime: 90,
  header: 85,
  meta: 85,
  script: 75,
  dom: 65,
  link: 60,
  inline: 55,
  cookie: 55,
  url: 50,
  implied: 60
};

function evaluateRule(
  rule: TechRule,
  probe: PageProbePayload,
  headers: Record<string, string>,
  pageUrl: string
): TechEvidence[] {
  const evidences: TechEvidence[] = [];

  if (rule.domFlags) {
    for (const flag of rule.domFlags) {
      if (probe.domFlags[flag]) {
        evidences.push({ source: 'dom', detail: `domFlags.${flag}`, weight: SOURCE_WEIGHTS.dom });
      }
    }
  }

  if (rule.runtimeKeys) {
    for (const key of rule.runtimeKeys) {
      if (probe.runtimeVars[key]) {
        evidences.push({ source: 'runtime', detail: `window.${key}`, weight: SOURCE_WEIGHTS.runtime });
      }
    }
  }

  if (rule.scripts) {
    for (const src of probe.scriptSrcs) {
      if (rule.scripts.some((rgx) => rgx.test(src))) {
        evidences.push({ source: 'script', detail: src.slice(0, 120), weight: SOURCE_WEIGHTS.script });
        break;
      }
    }
  }

  if (rule.links) {
    for (const href of probe.linkHrefs) {
      if (rule.links.some((rgx) => rgx.test(href))) {
        evidences.push({ source: 'link', detail: href.slice(0, 120), weight: SOURCE_WEIGHTS.link });
        break;
      }
    }
  }

  if (rule.url && rule.url.test(pageUrl)) {
    evidences.push({ source: 'url', detail: pageUrl.slice(0, 120), weight: SOURCE_WEIGHTS.url });
  }

  if (rule.headers) {
    for (const [hKey, hRgx] of Object.entries(rule.headers)) {
      const val = headers[hKey.toLowerCase()];
      if (val && hRgx.test(val)) {
        evidences.push({ source: 'header', detail: hKey.toLowerCase(), weight: SOURCE_WEIGHTS.header });
      }
    }
  }

  if (rule.meta) {
    for (const [mKey, mRgx] of Object.entries(rule.meta)) {
      const val = probe.metaTags[mKey.toLowerCase()];
      if (val && mRgx.test(val)) {
        evidences.push({ source: 'meta', detail: `meta:${mKey.toLowerCase()}`, weight: SOURCE_WEIGHTS.meta });
      }
    }
  }

  if (rule.inlinePatterns && probe.inlinePatterns.length > 0) {
    for (const rgx of rule.inlinePatterns) {
      if (probe.inlinePatterns.some((chunk) => rgx.test(chunk))) {
        evidences.push({ source: 'inline', detail: rgx.source.slice(0, 60), weight: SOURCE_WEIGHTS.inline });
        break;
      }
    }
  }

  if (rule.cookieNames && probe.cookieNames && probe.cookieNames.length > 0) {
    for (const name of probe.cookieNames) {
      if (rule.cookieNames.some((rgx) => rgx.test(name))) {
        evidences.push({ source: 'cookie', detail: name, weight: SOURCE_WEIGHTS.cookie });
        break;
      }
    }
  }

  return evidences;
}

export class TechFingerprintEngine {
  public static analyze(
    probe: PageProbePayload,
    headers: Record<string, string>,
    pageUrl: string = '',
    options: AnalyzeOptions = {}
  ): TechMatch[] {
    const minConfidence = options.minConfidence ?? 50;
    const matches = new Map<string, TechMatch>();
    const ruleIndex = new Map<string, TechRule>();

    for (const rule of TECH_CATALOG) {
      if (!ruleIndex.has(rule.name)) {
        ruleIndex.set(rule.name, rule);
      }
    }

    const impliesQueue: string[] = [];
    const queuedNames = new Set<string>();

    const enqueueImplies = (names?: string[]) => {
      if (!names) return;
      for (const n of names) {
        if (!queuedNames.has(n)) {
          queuedNames.add(n);
          impliesQueue.push(n);
        }
      }
    };

    const mergeMatch = (
      name: string,
      category: TechCategory,
      evidences: TechEvidence[],
      version?: string
    ) => {
      const addedWeight = evidences.reduce((sum, e) => sum + e.weight, 0);
      const existing = matches.get(name);

      if (!existing) {
        const confidence = Math.min(100, addedWeight);
        const vulnerabilities = CVEScanner.scan(name, version);
        matches.set(name, {
          name,
          category,
          version,
          confidence,
          vulnerabilities,
          evidence: evidences
        });
      } else {
        existing.confidence = Math.min(100, existing.confidence + addedWeight);
        if (!existing.evidence) existing.evidence = [];
        existing.evidence.push(...evidences);
        if (version && !existing.version) {
          existing.version = version;
          existing.vulnerabilities = CVEScanner.scan(name, version);
        }
      }
    };

    for (const rule of TECH_CATALOG) {
      const evidences = evaluateRule(rule, probe, headers, pageUrl);
      if (evidences.length === 0) continue;

      const version = rule.versionExtractor ? rule.versionExtractor(probe, headers) : undefined;
      mergeMatch(rule.name, rule.category, evidences, version);
      enqueueImplies(rule.implies);
    }

    // Resolução transitiva de implies via BFS com proteção contra ciclos
    const visitedImplies = new Set<string>();
    while (impliesQueue.length > 0) {
      const impliedName = impliesQueue.shift()!;
      if (visitedImplies.has(impliedName)) continue;
      visitedImplies.add(impliedName);

      const rule = ruleIndex.get(impliedName);
      if (!rule) continue;

      if (!matches.has(rule.name)) {
        mergeMatch(rule.name, rule.category, [
          { source: 'implied', detail: `implied:${rule.name}`, weight: SOURCE_WEIGHTS.implied }
        ]);
      }

      enqueueImplies(rule.implies);
    }

    return Array.from(matches.values()).filter((m) => m.confidence >= minConfidence);
  }
}
