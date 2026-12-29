import type { ScopeAuthorization } from '../types/audit';
import { TargetValidator } from '../utils/target-validator';
import { AuditLogDB, sanitizeTicketRef } from './audit-log-db';

const SCOPE_TTL_MS = 30 * 60 * 1000; // 30 minutos
const KEY_PREFIX = 'panoptes_scope_tab_';

function storageKey(tabId: number): string {
  return `${KEY_PREFIX}${tabId}`;
}

export class ScopeManager {
  public static async confirmScope(
    tabId: number,
    expectedOrigin: string,
    ticketRef?: string
  ): Promise<ScopeAuthorization> {
    const parsed = TargetValidator.parseTarget(expectedOrigin);
    if (!parsed) {
      throw new Error('Origem inválida para confirmação de escopo.');
    }
    if (parsed.isLocalOrPrivate) {
      throw new Error('Alvos locais ou privados são bloqueados por padrão (proteção anti-SSRF).');
    }

    const now = Date.now();
    const sanitizedTicket = sanitizeTicketRef(ticketRef);
    const auth: ScopeAuthorization = {
      tabId,
      origin: parsed.origin,
      hostname: parsed.hostname,
      confirmedAt: now,
      expiresAt: now + SCOPE_TTL_MS,
      ackVersion: 'v1',
      ...(sanitizedTicket ? { ticketRef: sanitizedTicket } : {})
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

    if (auth.expiresAt <= Date.now()) {
      await chrome.storage.session.remove(key);
      await AuditLogDB.record({
        timestamp: Date.now(),
        action: 'EXPIRED',
        origin: auth.origin,
        hostname: auth.hostname,
        tabId: auth.tabId,
        ticketRef: auth.ticketRef,
        reason: 'ttl_expired',
        ackVersion: 'v1'
      });
      return null;
    }

    if (!parsed || auth.tabId !== tabId || auth.origin !== parsed.origin) {
      await chrome.storage.session.remove(key);
      return null;
    }

    return auth;
  }

  public static async clearTab(tabId: number): Promise<ScopeAuthorization | null> {
    const key = storageKey(tabId);
    const result = await chrome.storage.session.get([key]);
    const previous = (result[key] as ScopeAuthorization | undefined) ?? null;

    await chrome.storage.session.remove(key);

    if (!previous) return null;

    if (previous.expiresAt <= Date.now()) {
      await AuditLogDB.record({
        timestamp: Date.now(),
        action: 'EXPIRED',
        origin: previous.origin,
        hostname: previous.hostname,
        tabId: previous.tabId,
        ticketRef: previous.ticketRef,
        reason: 'ttl_expired',
        ackVersion: 'v1'
      });
      return null;
    }

    return previous;
  }
}
