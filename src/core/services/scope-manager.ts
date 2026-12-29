import type { ScopeAuthorization } from '../types/audit';
import { TargetValidator } from '../utils/target-validator';

const SCOPE_TTL_MS = 30 * 60 * 1000; // 30 minutos
const KEY_PREFIX = 'panoptes_scope_tab_';

function storageKey(tabId: number): string {
  return `${KEY_PREFIX}${tabId}`;
}

export class ScopeManager {
  public static async confirmScope(tabId: number, expectedOrigin: string): Promise<ScopeAuthorization> {
    const parsed = TargetValidator.parseTarget(expectedOrigin);
    if (!parsed) {
      throw new Error('Origem inválida para confirmação de escopo.');
    }
    if (parsed.isLocalOrPrivate) {
      throw new Error('Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).');
    }

    const now = Date.now();
    const auth: ScopeAuthorization = {
      tabId,
      origin: parsed.origin,
      hostname: parsed.hostname,
      confirmedAt: now,
      expiresAt: now + SCOPE_TTL_MS,
      ackVersion: 'v1'
    };

    await chrome.storage.session.set({ [storageKey(tabId)]: auth });
    return auth;
  }

  public static async getValidScope(tabId: number, origin: string): Promise<ScopeAuthorization | null> {
    const parsed = TargetValidator.parsePublicTarget(origin);
    const key = storageKey(tabId);
    const result = await chrome.storage.session.get([key]);
    const auth = result[key] as ScopeAuthorization | undefined;

    if (!auth) return null;
    if (!parsed || auth.tabId !== tabId || auth.origin !== parsed.origin || auth.expiresAt <= Date.now()) {
      await chrome.storage.session.remove(key);
      return null;
    }

    return auth;
  }

  public static async clearTab(tabId: number): Promise<void> {
    await chrome.storage.session.remove(storageKey(tabId));
  }
}
