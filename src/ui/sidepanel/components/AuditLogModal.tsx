import React, { useCallback, useEffect, useState } from 'react';
import { X, History, RefreshCw, Clock } from 'lucide-react';
import type {
  ActionResponse,
  ScopeAuditAction,
  ScopeAuditLogEntry,
  ScopeRevokeReason
} from '../../../core/types/audit';

interface AuditLogModalProps {
  currentOrigin?: string;
  onClose: () => void;
}

function getActionMeta(action: ScopeAuditAction): { label: string; color: string } {
  switch (action) {
    case 'CONFIRMED':
      return { label: 'CONFIRMED', color: '#10b981' };
    case 'REVOKED':
      return { label: 'REVOKED', color: '#eab308' };
    case 'AUTO_REVOKED':
      return { label: 'AUTO_REVOKED', color: '#f97316' };
    case 'EXPIRED':
      return { label: 'EXPIRED', color: '#94a3b8' };
    case 'BRIDGE_RUN':
      return { label: 'BRIDGE_RUN', color: '#38bdf8' };
  }
}

function translateReason(reason?: ScopeRevokeReason): string | null {
  switch (reason) {
    case 'user_action':
      return 'Revogado pelo usuário';
    case 'origin_changed':
      return 'Origem alterada na aba';
    case 'tab_closed':
      return 'Aba fechada';
    case 'restricted_url':
      return 'Navegação para página restrita';
    case 'ttl_expired':
      return 'TTL de 30 min expirado';
    default:
      return null;
  }
}

function formatDateTime(ts: number): string {
  try {
    return new Date(ts).toLocaleString([], {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  } catch {
    return String(ts);
  }
}

export const AuditLogModal: React.FC<AuditLogModalProps> = ({ currentOrigin, onClose }) => {
  const [filterMode, setFilterMode] = useState<'current' | 'all'>(currentOrigin ? 'current' : 'all');
  const [entries, setEntries] = useState<ScopeAuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEntries = useCallback((mode: 'current' | 'all') => {
    setLoading(true);
    setError(null);
    const origin = mode === 'current' && currentOrigin ? currentOrigin : undefined;

    chrome.runtime.sendMessage(
      { type: 'GET_AUDIT_LOG', origin, limit: 50 },
      (res: ActionResponse<ScopeAuditLogEntry[]> | undefined) => {
        setLoading(false);
        if (chrome.runtime.lastError) {
          setError('Falha ao consultar o histórico local.');
          setEntries([]);
          return;
        }
        if (!res || !res.ok || !Array.isArray(res.data)) {
          setError(res?.error || 'Não foi possível carregar o Audit Log.');
          setEntries([]);
          return;
        }
        setEntries(res.data);
      }
    );
  }, [currentOrigin]);

  useEffect(() => {
    loadEntries(filterMode);
  }, [filterMode, loadEntries]);

  return (
    <div
      style={{
        position: 'fixed',
        top: 0,
        left: 0,
        right: 0,
        bottom: 0,
        backgroundColor: 'rgba(15, 23, 42, 0.9)',
        zIndex: 50,
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: '0.75rem'
      }}
    >
      <div
        style={{
          backgroundColor: '#1e293b',
          border: '1px solid #334155',
          borderRadius: '0.375rem',
          padding: '0.875rem',
          width: '100%',
          maxHeight: '530px',
          overflow: 'hidden',
          display: 'flex',
          flexDirection: 'column',
          boxSizing: 'border-box'
        }}
      >
        {/* Cabeçalho */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.625rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem' }}>
            <History style={{ width: '0.875rem', height: '0.875rem', color: '#38bdf8' }} />
            <span style={{ fontWeight: 700, fontSize: '0.8125rem', color: '#f8fafc' }}>
              Audit Log Local
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
            <button
              type="button"
              onClick={() => loadEntries(filterMode)}
              style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '0.125rem' }}
              title="Atualizar"
            >
              <RefreshCw style={{ width: '0.8125rem', height: '0.8125rem' }} />
            </button>
            <button
              type="button"
              onClick={onClose}
              style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '0.125rem' }}
              title="Fechar"
            >
              <X style={{ width: '1rem', height: '1rem' }} />
            </button>
          </div>
        </div>

        {/* Filtro */}
        <div style={{ display: 'flex', gap: '0.25rem', marginBottom: '0.625rem' }}>
          <button
            type="button"
            disabled={!currentOrigin}
            onClick={() => setFilterMode('current')}
            style={{
              flex: 1,
              padding: '0.3125rem 0.25rem',
              backgroundColor: filterMode === 'current' ? '#0284c7' : '#0f172a',
              color: !currentOrigin ? '#475569' : filterMode === 'current' ? '#fff' : '#94a3b8',
              border: '1px solid #334155',
              borderRadius: '0.25rem',
              fontSize: '0.625rem',
              fontWeight: 700,
              cursor: currentOrigin ? 'pointer' : 'not-allowed'
            }}
          >
            Origem atual
          </button>
          <button
            type="button"
            onClick={() => setFilterMode('all')}
            style={{
              flex: 1,
              padding: '0.3125rem 0.25rem',
              backgroundColor: filterMode === 'all' ? '#0284c7' : '#0f172a',
              color: filterMode === 'all' ? '#fff' : '#94a3b8',
              border: '1px solid #334155',
              borderRadius: '0.25rem',
              fontSize: '0.625rem',
              fontWeight: 700,
              cursor: 'pointer'
            }}
          >
            Todos (últimos 50)
          </button>
        </div>

        {/* Corpo */}
        <div style={{ overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '0.375rem', flex: 1 }}>
          {loading ? (
            <div style={{ padding: '1.5rem 0', textAlign: 'center', fontSize: '0.6875rem', color: '#94a3b8' }}>
              Carregando histórico local...
            </div>
          ) : error ? (
            <div
              style={{
                backgroundColor: '#450a0a',
                border: '1px solid #7f1d1d',
                borderRadius: '0.25rem',
                padding: '0.5rem',
                fontSize: '0.625rem',
                color: '#fca5a5'
              }}
            >
              {error}
            </div>
          ) : entries.length === 0 ? (
            <div style={{ padding: '1.5rem 0', textAlign: 'center', fontSize: '0.625rem', color: '#64748b' }}>
              Nenhum evento de escopo registrado{filterMode === 'current' ? ' para esta origem' : ''}.
            </div>
          ) : (
            entries.map((entry, idx) => {
              const meta = getActionMeta(entry.action);
              const reasonLabel = translateReason(entry.reason);
              return (
                <div
                  key={entry.id ?? `${entry.timestamp}-${entry.tabId}-${idx}`}
                  style={{
                    backgroundColor: '#0f172a',
                    border: '1px solid #334155',
                    borderLeft: `3px solid ${meta.color}`,
                    borderRadius: '0.25rem',
                    padding: '0.5rem',
                    fontSize: '0.625rem'
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
                    <span
                      style={{
                        fontSize: '0.5625rem',
                        fontWeight: 700,
                        color: meta.color
                      }}
                    >
                      {meta.label}
                    </span>
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.1875rem', fontSize: '0.5625rem', color: '#64748b' }}>
                      <Clock style={{ width: '0.5625rem', height: '0.5625rem' }} />
                      {formatDateTime(entry.timestamp)}
                    </span>
                  </div>
                  <div style={{ color: '#38bdf8', fontWeight: 700, marginTop: '0.1875rem', wordBreak: 'break-all' }}>
                    {entry.origin}
                  </div>
                  <div style={{ color: '#94a3b8', fontSize: '0.5625rem', marginTop: '0.125rem' }}>
                    aba #{entry.tabId}
                    {reasonLabel ? ` • ${reasonLabel}` : ''}
                  </div>
                  {entry.presetId && (
                    <div style={{ color: '#38bdf8', fontSize: '0.5625rem', marginTop: '0.125rem', fontWeight: 700 }}>
                      Preset: {entry.presetId}
                    </div>
                  )}
                  {entry.ticketRef && (
                    <div style={{ color: '#cbd5e1', fontSize: '0.5625rem', marginTop: '0.125rem', wordBreak: 'break-all' }}>
                      Ticket: {entry.ticketRef}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>

        <div style={{ marginTop: '0.625rem', fontSize: '0.5625rem', color: '#64748b', textAlign: 'center' }}>
          Trilha local append-only (retenção automática: 90 dias / máx. 500 registros).
        </div>
      </div>
    </div>
  );
};
