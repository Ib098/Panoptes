import React, { useEffect, useState } from 'react';
import { ShieldCheck, ShieldAlert, Lock, Unlock, Clock, RefreshCw } from 'lucide-react';
import type { ScopeAuthorization, TargetContext } from '../../../../core/types/audit';

interface ScopeGuardBannerProps {
  tabId: number;
  target: TargetContext;
  observedIp?: string;
  scope: ScopeAuthorization | null;
  loading: boolean;
  error: string | null;
  highlighted?: boolean;
  onConfirm: (ticketRef?: string) => void;
  onRevoke: () => void;
}

function formatExpirationTime(expiresAt: number): string {
  try {
    return new Date(expiresAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  } catch {
    return '--:--';
  }
}

export const ScopeGuardBanner: React.FC<ScopeGuardBannerProps> = ({
  tabId,
  target,
  observedIp,
  scope,
  loading,
  error,
  highlighted = false,
  onConfirm,
  onRevoke
}) => {
  const [checked, setChecked] = useState(false);
  const [ticketRef, setTicketRef] = useState('');

  useEffect(() => {
    setChecked(false);
    setTicketRef('');
  }, [tabId, target.origin]);

  const isAuthorized = Boolean(
    scope &&
      scope.tabId === tabId &&
      scope.origin === target.origin &&
      scope.expiresAt > Date.now()
  );

  const borderColor = isAuthorized
    ? '#10b981'
    : highlighted
      ? '#f59e0b'
      : '#334155';

  return (
    <div
      style={{
        backgroundColor: '#1e293b',
        border: `1px solid ${borderColor}`,
        borderLeft: `3px solid ${isAuthorized ? '#10b981' : '#f59e0b'}`,
        borderRadius: '0.375rem',
        padding: '0.625rem',
        marginBottom: '0.625rem',
        fontSize: '0.6875rem'
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', minWidth: 0 }}>
          {isAuthorized ? (
            <ShieldCheck style={{ width: '0.875rem', height: '0.875rem', color: '#10b981', flexShrink: 0 }} />
          ) : (
            <ShieldAlert style={{ width: '0.875rem', height: '0.875rem', color: '#f59e0b', flexShrink: 0 }} />
          )}
          <span style={{ fontWeight: 700, color: isAuthorized ? '#6ee7b7' : '#fcd34d', fontSize: '0.625rem', letterSpacing: '0.03em' }}>
            {isAuthorized ? 'ESCOPO AUTORIZADO' : 'PASSIVO APENAS'}
          </span>
        </div>
        <span style={{ fontSize: '0.5625rem', color: '#64748b', flexShrink: 0 }}>
          aba #{tabId}
        </span>
      </div>

      <div style={{ marginTop: '0.375rem', color: '#cbd5e1', fontSize: '0.625rem', lineHeight: 1.4, wordBreak: 'break-all' }}>
        <div>
          <span style={{ color: '#64748b' }}>Origem: </span>
          <strong style={{ color: '#38bdf8' }}>{target.origin}</strong>
        </div>
        {observedIp && (
          <div>
            <span style={{ color: '#64748b' }}>IP observado: </span>
            <span>{observedIp}</span>
          </div>
        )}
      </div>

      {isAuthorized && scope ? (
        <div style={{ marginTop: '0.5rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.5rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.25rem', color: '#6ee7b7', fontSize: '0.625rem' }}>
              <Clock style={{ width: '0.75rem', height: '0.75rem' }} />
              <span>Válido até {formatExpirationTime(scope.expiresAt)}</span>
            </div>
            <button
              type="button"
              onClick={onRevoke}
              disabled={loading}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.25rem',
                padding: '0.25rem 0.5rem',
                backgroundColor: '#334155',
                color: '#f8fafc',
                border: '1px solid #475569',
                borderRadius: '0.25rem',
                fontSize: '0.625rem',
                fontWeight: 700,
                cursor: loading ? 'not-allowed' : 'pointer',
                opacity: loading ? 0.6 : 1
              }}
            >
              <Lock style={{ width: '0.625rem', height: '0.625rem' }} />
              Revogar Escopo
            </button>
          </div>
          {scope.ticketRef && (
            <div style={{ marginTop: '0.375rem', fontSize: '0.5625rem', color: '#94a3b8', wordBreak: 'break-all' }}>
              Ticket: <span style={{ color: '#cbd5e1' }}>{scope.ticketRef}</span>
            </div>
          )}
        </div>
      ) : (
        <div style={{ marginTop: '0.5rem' }}>
          {highlighted && (
            <div
              style={{
                backgroundColor: 'rgba(245, 158, 11, 0.12)',
                border: '1px solid rgba(245, 158, 11, 0.35)',
                borderRadius: '0.25rem',
                padding: '0.375rem',
                marginBottom: '0.5rem',
                fontSize: '0.625rem',
                color: '#fde68a'
              }}
            >
              Ações ativas leves (Nível 1) exigem confirmação de escopo para esta origem.
            </div>
          )}

          <label
            style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: '0.375rem',
              cursor: 'pointer',
              fontSize: '0.625rem',
              color: '#e2e8f0',
              lineHeight: 1.4
            }}
          >
            <input
              type="checkbox"
              checked={checked}
              onChange={(e) => setChecked(e.target.checked)}
              style={{ marginTop: '0.125rem', cursor: 'pointer', accentColor: '#0284c7' }}
            />
            <span>
              Confirmo que sou proprietário ou possuo autorização formal e documentada para executar verificações defensivas neste alvo ({target.hostname}).
            </span>
          </label>

          <input
            type="text"
            value={ticketRef}
            onChange={(e) => setTicketRef(e.target.value)}
            placeholder="Referência/ticket opcional (ex.: Chamado #142)"
            maxLength={80}
            style={{
              width: '100%',
              marginTop: '0.5rem',
              padding: '0.375rem 0.5rem',
              backgroundColor: '#0f172a',
              border: '1px solid #334155',
              borderRadius: '0.25rem',
              color: '#f8fafc',
              fontFamily: 'monospace',
              fontSize: '0.625rem',
              boxSizing: 'border-box'
            }}
          />

          <button
            type="button"
            onClick={() => onConfirm(ticketRef.trim() || undefined)}
            disabled={!checked || loading}
            style={{
              width: '100%',
              marginTop: '0.5rem',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '0.375rem',
              padding: '0.4375rem 0.5rem',
              backgroundColor: checked && !loading ? '#0284c7' : '#334155',
              color: checked && !loading ? '#ffffff' : '#94a3b8',
              border: 'none',
              borderRadius: '0.25rem',
              fontSize: '0.625rem',
              fontWeight: 700,
              cursor: checked && !loading ? 'pointer' : 'not-allowed'
            }}
          >
            {loading ? (
              <RefreshCw style={{ width: '0.75rem', height: '0.75rem' }} />
            ) : (
              <Unlock style={{ width: '0.75rem', height: '0.75rem' }} />
            )}
            {loading ? 'Confirmando...' : 'Autorizar por 30 min'}
          </button>
        </div>
      )}

      {error && (
        <div
          style={{
            marginTop: '0.5rem',
            padding: '0.375rem',
            backgroundColor: '#450a0a',
            border: '1px solid #7f1d1d',
            borderRadius: '0.25rem',
            color: '#fca5a5',
            fontSize: '0.625rem'
          }}
        >
          {error}
        </div>
      )}
    </div>
  );
};
