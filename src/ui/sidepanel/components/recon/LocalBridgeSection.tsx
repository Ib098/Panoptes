import React, { useState } from 'react';
import {
  Terminal,
  Lock,
  RefreshCw,
  Settings,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  PowerOff
} from 'lucide-react';
import type {
  BridgeRunResult,
  BridgeStatusReport,
  BridgeToolName,
  LocalBridgePresetId
} from '../../../../core/types/audit';

interface LocalBridgeSectionProps {
  status: BridgeStatusReport | null;
  loadingStatus: boolean;
  results?: Partial<Record<LocalBridgePresetId, BridgeRunResult>>;
  loadingPreset: LocalBridgePresetId | null;
  error: string | null;
  hasScope: boolean;
  onRefreshStatus: () => void;
  onRunPreset: (presetId: LocalBridgePresetId) => void;
  onRequireScope: () => void;
  onOpenSettings: () => void;
}

interface PresetMeta {
  id: LocalBridgePresetId;
  tool: BridgeToolName;
  title: string;
  description: string;
}

const PRESETS: PresetMeta[] = [
  {
    id: 'BRG-01',
    tool: 'nmap',
    title: 'Portas Top 100',
    description: 'nmap -sT -Pn --top-ports 100 -sV --version-light'
  },
  {
    id: 'BRG-02',
    tool: 'whatweb',
    title: 'Fingerprint HTTP',
    description: 'whatweb -a 1 (agressividade baixa)'
  },
  {
    id: 'BRG-03',
    tool: 'whois',
    title: 'WHOIS',
    description: 'Consulta WHOIS do domínio alvo'
  },
  {
    id: 'BRG-04',
    tool: 'dig',
    title: 'DNS (6 consultas)',
    description: 'A, AAAA, MX, NS, TXT e _dmarc'
  },
  {
    id: 'BRG-05',
    tool: 'curl',
    title: 'Headers / Redirects',
    description: 'Inspeção HTTP (máx. 5 saltos anti-SSRF)'
  },
  {
    id: 'BRG-06',
    tool: 'sslyze',
    title: 'Inspeção TLS',
    description: 'sslyze: certificado, protocolos e cifras (porta 443)'
  },
  {
    id: 'BRG-07',
    tool: 'dnstwist',
    title: 'Typosquatting',
    description: 'dnstwist --registered --format list (domínio raiz)'
  },
  {
    id: 'BRG-08',
    tool: 'tcptraceroute',
    title: 'Rota TCP 443',
    description: 'tcptraceroute -m 20 -q 1 <ip público> 443'
  }
];

function formatTime(ts: number): string {
  try {
    return new Date(ts).toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    });
  } catch {
    return String(ts);
  }
}

const BridgeResultCard: React.FC<{ result: BridgeRunResult }> = ({ result }) => {
  const [showStderr, setShowStderr] = useState(false);
  const failed = result.exitCode !== 0 || result.timedOut || Boolean(result.error);
  const borderColor = result.timedOut ? '#eab308' : failed ? '#ef4444' : '#10b981';

  return (
    <div
      style={{
        backgroundColor: '#1e293b',
        border: '1px solid #334155',
        borderLeft: `3px solid ${borderColor}`,
        borderRadius: '0.25rem',
        padding: '0.5rem',
        fontSize: '0.625rem'
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
        <span style={{ fontWeight: 700, color: '#f8fafc' }}>
          {result.presetId} • {result.tool}
        </span>
        <span
          style={{
            padding: '0.0625rem 0.375rem',
            borderRadius: '0.125rem',
            backgroundColor: '#0f172a',
            color: borderColor,
            border: `1px solid ${borderColor}`,
            fontSize: '0.5625rem',
            fontWeight: 700
          }}
        >
          {result.timedOut ? 'TIMEOUT' : `exit ${result.exitCode}`}
        </span>
      </div>

      <div style={{ color: '#94a3b8', fontSize: '0.5625rem', marginTop: '0.25rem', wordBreak: 'break-all' }}>
        Alvo: {result.target}
      </div>
      <div style={{ color: '#64748b', fontSize: '0.5625rem', marginTop: '0.125rem' }}>
        {formatTime(result.executedAt)} • {result.durationMs} ms
      </div>

      {result.truncated && (
        <div
          style={{
            marginTop: '0.375rem',
            padding: '0.25rem 0.375rem',
            backgroundColor: '#422006',
            border: '1px solid #a16207',
            borderRadius: '0.25rem',
            color: '#fde047',
            fontSize: '0.5625rem',
            display: 'flex',
            alignItems: 'center',
            gap: '0.25rem'
          }}
        >
          <AlertTriangle style={{ width: '0.625rem', height: '0.625rem', flexShrink: 0 }} />
          Saída truncada pelo limite de tamanho da Ponte Local.
        </div>
      )}

      {result.error && (
        <div style={{ color: '#fca5a5', fontSize: '0.5625rem', marginTop: '0.25rem' }}>
          {result.error}
        </div>
      )}

      <pre
        style={{
          marginTop: '0.375rem',
          padding: '0.5rem',
          backgroundColor: '#0f172a',
          border: '1px solid #334155',
          borderRadius: '0.25rem',
          color: '#cbd5e1',
          fontSize: '0.5625rem',
          lineHeight: 1.4,
          maxHeight: '220px',
          overflow: 'auto',
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-word',
          marginBottom: 0
        }}
      >
        {result.output || '(sem saída em stdout)'}
      </pre>

      {result.stderr && (
        <div style={{ marginTop: '0.375rem' }}>
          <button
            type="button"
            onClick={() => setShowStderr((prev) => !prev)}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '0.25rem',
              padding: '0.1875rem 0.375rem',
              backgroundColor: '#0f172a',
              color: '#94a3b8',
              border: '1px solid #334155',
              borderRadius: '0.25rem',
              fontSize: '0.5625rem',
              cursor: 'pointer'
            }}
          >
            {showStderr ? (
              <ChevronUp style={{ width: '0.625rem', height: '0.625rem' }} />
            ) : (
              <ChevronDown style={{ width: '0.625rem', height: '0.625rem' }} />
            )}
            {showStderr ? 'Ocultar stderr' : 'Ver stderr'}
          </button>
          {showStderr && (
            <pre
              style={{
                marginTop: '0.25rem',
                padding: '0.5rem',
                backgroundColor: '#0f172a',
                border: '1px solid #7f1d1d',
                borderRadius: '0.25rem',
                color: '#fca5a5',
                fontSize: '0.5625rem',
                lineHeight: 1.4,
                maxHeight: '140px',
                overflow: 'auto',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                marginBottom: 0
              }}
            >
              {result.stderr}
            </pre>
          )}
        </div>
      )}
    </div>
  );
};

export const LocalBridgeSection: React.FC<LocalBridgeSectionProps> = ({
  status,
  loadingStatus,
  results,
  loadingPreset,
  error,
  hasScope,
  onRefreshStatus,
  onRunPreset,
  onRequireScope,
  onOpenSettings
}) => {
  const isEnabled = status?.enabled === true;
  const isConfigured = isEnabled && status?.configured === true;
  const isOnline = isConfigured && status?.online === true;

  const statusLabel = !isEnabled
    ? 'DESLIGADA'
    : !isConfigured
      ? 'INCOMPLETA'
      : isOnline
        ? 'ONLINE'
        : 'OFFLINE';

  const statusColor = !isEnabled
    ? '#94a3b8'
    : !isConfigured
      ? '#eab308'
      : isOnline
        ? '#10b981'
        : '#ef4444';

  const resultEntries = PRESETS.map((p) => results?.[p.id]).filter(
    (item): item is BridgeRunResult => Boolean(item)
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
      {/* Cartão de status da Ponte Local */}
      <div
        style={{
          backgroundColor: '#1e293b',
          border: '1px solid #334155',
          borderLeft: `3px solid ${statusColor}`,
          borderRadius: '0.25rem',
          padding: '0.5rem',
          fontSize: '0.625rem'
        }}
      >
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.3125rem' }}>
            {!isEnabled ? (
              <PowerOff style={{ width: '0.75rem', height: '0.75rem', color: statusColor }} />
            ) : isOnline ? (
              <CheckCircle2 style={{ width: '0.75rem', height: '0.75rem', color: statusColor }} />
            ) : (
              <XCircle style={{ width: '0.75rem', height: '0.75rem', color: statusColor }} />
            )}
            <span style={{ fontWeight: 700, color: '#f8fafc' }}>Ponte Local (127.0.0.1)</span>
          </div>
          <span
            style={{
              padding: '0.0625rem 0.375rem',
              borderRadius: '0.125rem',
              backgroundColor: '#0f172a',
              color: statusColor,
              border: `1px solid ${statusColor}`,
              fontSize: '0.5625rem',
              fontWeight: 700
            }}
          >
            {loadingStatus ? 'VERIFICANDO...' : statusLabel}
          </span>
        </div>

        {!isEnabled ? (
          <div style={{ color: '#94a3b8', fontSize: '0.5625rem', marginTop: '0.375rem', lineHeight: 1.4 }}>
            Recurso opcional desligado por padrão (zero chamadas de rede locais). Ative nas Configurações se desejar usar <code>nmap</code>, <code>whatweb</code>, <code>whois</code>, <code>dig</code>, <code>curl</code>, <code>sslyze</code>, <code>dnstwist</code> ou <code>tcptraceroute</code>.
          </div>
        ) : !isConfigured ? (
          <div style={{ color: '#fde047', fontSize: '0.5625rem', marginTop: '0.375rem', lineHeight: 1.4 }}>
            Defina uma porta válida (1024–65535) e o token exibido no terminal do servidor local.
          </div>
        ) : isOnline ? (
          <div style={{ color: '#cbd5e1', fontSize: '0.5625rem', marginTop: '0.375rem', lineHeight: 1.4 }}>
            <code>127.0.0.1:{status.port}</code>
            {status.version ? ` • v${status.version}` : ''}
            {status.platform ? ` • ${status.platform}` : ''}
            {typeof status.activeJobs === 'number' && typeof status.maxConcurrency === 'number'
              ? ` • jobs ${status.activeJobs}/${status.maxConcurrency}`
              : ''}
          </div>
        ) : (
          <div style={{ color: '#fca5a5', fontSize: '0.5625rem', marginTop: '0.375rem', lineHeight: 1.4 }}>
            {status?.error || 'Servidor local não respondeu em 127.0.0.1. Inicie bridge/server.py e verifique porta/token.'}
          </div>
        )}

        <div style={{ display: 'flex', gap: '0.375rem', marginTop: '0.5rem' }}>
          <button
            type="button"
            onClick={onOpenSettings}
            style={{
              flex: 1,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '0.25rem',
              padding: '0.3125rem',
              backgroundColor: '#0f172a',
              color: '#cbd5e1',
              border: '1px solid #334155',
              borderRadius: '0.25rem',
              fontSize: '0.5625rem',
              fontWeight: 700,
              cursor: 'pointer'
            }}
          >
            <Settings style={{ width: '0.625rem', height: '0.625rem' }} />
            Configurar
          </button>
          <button
            type="button"
            onClick={onRefreshStatus}
            disabled={loadingStatus}
            style={{
              flex: 1,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              gap: '0.25rem',
              padding: '0.3125rem',
              backgroundColor: '#0f172a',
              color: '#38bdf8',
              border: '1px solid #334155',
              borderRadius: '0.25rem',
              fontSize: '0.5625rem',
              fontWeight: 700,
              cursor: loadingStatus ? 'wait' : 'pointer',
              opacity: loadingStatus ? 0.7 : 1
            }}
          >
            <RefreshCw style={{ width: '0.625rem', height: '0.625rem' }} />
            Atualizar Status
          </button>
        </div>
      </div>

      {/* Ferramentas detectadas */}
      {isOnline && (
        <div
          style={{
            backgroundColor: '#1e293b',
            border: '1px solid #334155',
            borderRadius: '0.25rem',
            padding: '0.5rem'
          }}
        >
          <div style={{ fontSize: '0.5625rem', color: '#94a3b8', fontWeight: 700, marginBottom: '0.375rem' }}>
            FERRAMENTAS DETECTADAS (/capabilities)
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
            {PRESETS.map((preset) => {
              const cap = status?.presets?.[preset.id];
              const available = cap?.available === true;
              return (
                <span
                  key={preset.id}
                  style={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: '0.1875rem',
                    padding: '0.125rem 0.375rem',
                    borderRadius: '0.125rem',
                    backgroundColor: '#0f172a',
                    border: `1px solid ${available ? '#10b981' : '#475569'}`,
                    color: available ? '#10b981' : '#64748b',
                    fontSize: '0.5625rem',
                    fontWeight: 700
                  }}
                >
                  {available ? (
                    <CheckCircle2 style={{ width: '0.5625rem', height: '0.5625rem' }} />
                  ) : (
                    <XCircle style={{ width: '0.5625rem', height: '0.5625rem' }} />
                  )}
                  {preset.tool}
                </span>
              );
            })}
          </div>
        </div>
      )}

      {/* Aviso de escopo */}
      {!hasScope && (
        <div style={{ fontSize: '0.5625rem', color: '#94a3b8', textAlign: 'center' }}>
          Presets <code>BRG-01</code> a <code>BRG-08</code> bloqueados até a confirmação de escopo autorizado para esta origem.
        </div>
      )}

      {/* Erro global da Ponte */}
      {error && (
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
      )}

      {/* Botões 1-clique BRG-01..05 */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.375rem' }}>
        {PRESETS.map((preset) => {
          const cap = status?.presets?.[preset.id];
          const toolAvailable = !isOnline || cap === undefined || cap.available === true;
          const isRunning = loadingPreset === preset.id;
          const blockedByBridge = !isOnline || !toolAvailable;
          const disabled = (hasScope && blockedByBridge) || (loadingPreset !== null && !isRunning);

          return (
            <button
              key={preset.id}
              type="button"
              disabled={disabled}
              onClick={hasScope ? () => onRunPreset(preset.id) : onRequireScope}
              style={{
                width: '100%',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: '0.5rem',
                padding: '0.5rem',
                backgroundColor: hasScope && !blockedByBridge ? '#1e293b' : '#0f172a',
                color: hasScope && !blockedByBridge ? '#f8fafc' : '#94a3b8',
                border: `1px solid ${isRunning ? '#38bdf8' : hasScope && !blockedByBridge ? '#0284c7' : '#334155'}`,
                borderRadius: '0.25rem',
                fontSize: '0.625rem',
                textAlign: 'left',
                cursor: disabled ? 'not-allowed' : isRunning ? 'wait' : 'pointer',
                opacity: disabled ? 0.6 : 1
              }}
              title={
                !hasScope
                  ? 'Confirme o escopo autorizado acima para liberar este preset'
                  : !isOnline
                    ? 'Ative e conecte a Ponte Local para executar'
                    : !toolAvailable
                      ? `Ferramenta ${preset.tool} não encontrada no host`
                      : preset.description
              }
            >
              <div style={{ minWidth: 0 }}>
                <div style={{ fontWeight: 700, color: hasScope && !blockedByBridge ? '#38bdf8' : '#cbd5e1' }}>
                  {preset.id} • {preset.tool} — {preset.title}
                </div>
                <div style={{ fontSize: '0.5625rem', color: '#64748b', marginTop: '0.125rem' }}>
                  {!toolAvailable && isOnline ? `${preset.tool} ausente no PATH` : preset.description}
                </div>
              </div>
              <div style={{ flexShrink: 0, display: 'flex', alignItems: 'center', gap: '0.25rem' }}>
                {isRunning ? (
                  <RefreshCw style={{ width: '0.75rem', height: '0.75rem', color: '#38bdf8' }} />
                ) : hasScope ? (
                  <Terminal style={{ width: '0.75rem', height: '0.75rem', color: blockedByBridge ? '#475569' : '#38bdf8' }} />
                ) : (
                  <Lock style={{ width: '0.75rem', height: '0.75rem', color: '#94a3b8' }} />
                )}
              </div>
            </button>
          );
        })}
      </div>

      {/* Saídas executadas */}
      {resultEntries.length > 0 && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', marginTop: '0.25rem' }}>
          <div style={{ fontSize: '0.5625rem', color: '#94a3b8', fontWeight: 700 }}>
            RESULTADOS NESTA ORIGEM
          </div>
          {resultEntries.map((item) => (
            <BridgeResultCard key={item.presetId} result={item} />
          ))}
        </div>
      )}
    </div>
  );
};
