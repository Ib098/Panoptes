import { EXTENDED_RULES } from './extended-rules';
import { LEGACY_CATALOG } from './legacy-catalog';
import type { TechRule } from './types';

export const TECH_CATALOG: TechRule[] = [...LEGACY_CATALOG, ...EXTENDED_RULES];

export { LEGACY_CATALOG, EXTENDED_RULES };
export type {
  AnalyzeOptions,
  PageProbePayload,
  TechCategory,
  TechEvidence,
  TechEvidenceSource,
  TechMatch,
  TechRule
} from './types';
