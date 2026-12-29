import Dexie, { type Table } from 'dexie';
import type { AuditLogQueryOptions, ScopeAuditLogEntry } from '../types/audit';
import { TargetValidator } from '../utils/target-validator';

export const AUDIT_LOG_DB_NAME = 'PanoptesAuditLogDB';
export const MAX_AUDIT_LOG_ENTRIES = 500;
export const AUDIT_LOG_RETENTION_MS = 90 * 24 * 60 * 60 * 1000; // 90 dias
export const MAX_TICKET_REF_LENGTH = 80;

const CONTROL_CHARS_REGEX = /[\u0000-\u001F\u007F]/g;

class PanoptesAuditDatabase extends Dexie {
  public scopeEvents!: Table<ScopeAuditLogEntry, number>;

  public constructor() {
    super(AUDIT_LOG_DB_NAME);
    this.version(1).stores({
      scopeEvents: '++id, timestamp, origin, action, tabId'
    });
  }
}

let dbInstance: PanoptesAuditDatabase | null = null;

function getDb(): PanoptesAuditDatabase {
  if (!dbInstance) {
    dbInstance = new PanoptesAuditDatabase();
  }
  return dbInstance;
}

export function sanitizeTicketRef(raw?: string): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const cleaned = raw.replace(CONTROL_CHARS_REGEX, '').replace(/\s+/g, ' ').trim().slice(0, MAX_TICKET_REF_LENGTH);
  return cleaned || undefined;
}

export class AuditLogDB {
  public static async record(entry: Omit<ScopeAuditLogEntry, 'id' | 'ticketRef'> & { ticketRef?: string }): Promise<void> {
    try {
      const target = TargetValidator.parseTarget(entry.origin);
      if (!target) return;

      const sanitizedEntry: ScopeAuditLogEntry = {
        timestamp: typeof entry.timestamp === 'number' ? entry.timestamp : Date.now(),
        action: entry.action,
        origin: target.origin,
        hostname: target.hostname,
        tabId: entry.tabId,
        ticketRef: sanitizeTicketRef(entry.ticketRef),
        reason: entry.reason,
        expiresAt: entry.expiresAt,
        presetId: entry.presetId,
        ackVersion: 'v1'
      };

      const db = getDb();
      await db.scopeEvents.add(sanitizedEntry);
      await this.prune(db);
    } catch {
      // Degradação graciosa: falhas no IndexedDB nunca bloqueiam a confirmação/revogação de escopo.
    }
  }

  public static async query(options: AuditLogQueryOptions = {}): Promise<ScopeAuditLogEntry[]> {
    try {
      const rawLimit = typeof options.limit === 'number' ? Math.trunc(options.limit) : 50;
      const limit = Math.min(Math.max(rawLimit, 1), 200);
      const db = getDb();

      if (options.origin) {
        const target = TargetValidator.parseTarget(options.origin);
        if (!target) return [];
        const items = await db.scopeEvents.where('origin').equals(target.origin).toArray();
        return items.sort((a, b) => b.timestamp - a.timestamp).slice(0, limit);
      }

      return await db.scopeEvents.orderBy('timestamp').reverse().limit(limit).toArray();
    } catch {
      return [];
    }
  }

  private static async prune(db: PanoptesAuditDatabase): Promise<void> {
    try {
      const cutoff = Date.now() - AUDIT_LOG_RETENTION_MS;
      await db.scopeEvents.where('timestamp').below(cutoff).delete();

      const total = await db.scopeEvents.count();
      if (total > MAX_AUDIT_LOG_ENTRIES) {
        const excess = total - MAX_AUDIT_LOG_ENTRIES;
        const oldestIds = await db.scopeEvents.orderBy('timestamp').limit(excess).primaryKeys();
        if (oldestIds.length > 0) {
          await db.scopeEvents.bulkDelete(oldestIds);
        }
      }
    } catch {
      // Ignora erro na poda para não afetar gravação principal.
    }
  }
}
