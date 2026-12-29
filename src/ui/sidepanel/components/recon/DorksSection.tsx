import React, { useMemo, useState } from 'react';
import { ExternalLink, Copy, Check, Globe } from 'lucide-react';
import type { DorkEntry, DorkProvider, DorksBundle } from '../../../../core/types/audit';

interface DorksSectionProps {
  bundle: DorksBundle;
  isLocalOrPrivate: boolean;
  observedIp?: string;
}

type ProviderFilter = 'all' | DorkProvider;

const PROVIDER_META: Record<DorkProvider, { label: string; color: string; preset: string }> = {
  google: { label: 'Google', color: '#38bdf8', preset: 'NAT-07' },
  shodan: { label: 'Shodan', color: '#f97316', preset: 'NAT-08' },
  censys: { label: 'Censys', color: '#a855f7', preset: 'NAT-09' }
};

const ALLOWED_DORK_HOSTS = new Set<string>([
  'google.com',
  'www.google.com',
  'shodan.io',
  'www.shodan.io',
  'search.censys.io',
  'censys.io'
]);

function isAllowedDorkUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' && ALLOWED_DORK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

export const DorksSection: React.FC<DorksSectionProps> = ({
  bundle,
  isLocalOrPrivate,
  observedIp
}) => {
  const [provider, setProvider] = useState<ProviderFilter>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const visibleEntries = useMemo(() => {
    if (provider === 'all') return bundle.entries;
    return bundle.entries.filter((entry) => entry.provider === provider);
  }, [bundle.entries, provider]);

  const handleCopy = async (entry: DorkEntry) => {
    try {
      await navigator.clipboard.writeText(entry.query);
      setCopiedId(entry.id);
      setTimeout(() => setCopiedId((curr) => (curr === entry.id ? null : curr)), 1500);
    } catch {
      // Clipboard indisponível no contexto atual
    }
  };

  const handleOpen = (entry: DorkEntry) => {
    if (!isAllowedDorkUrl(entry.launchUrl)) return;
    chrome.tabs.create({ url: entry.launchUrl, active: true });
  };

  if (isLocalOrPrivate || bundle.entries.length === 0) {
    return (
      <div
        style={{
          backgroundColor: '#1e293b',
          border: '1px solid #334155',
          borderRadius: '0.25rem',
          padding: '1rem',
          textAlign: 'center',
          color: '#94a3b8',
          fontSize: '0.6875rem',
          lineHeight: 1.5
        }}
      >
        <Globe style={{ width: '1.25rem', height: '1.25rem', color: '#64748b', margin: '0 auto 0.5rem' }} />
        <div>Dorks públicos desabilitados para endereços locais ou privados ({bundle.hostname || 'host inválido'}).</div>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
      <div style={{ fontSize: '0.5625rem', color: '#94a3b8', lineHeight: 1.4 }}>
        Consultas passivas externas para <strong style={{ color: '#38bdf8' }}>{bundle.hostname}</strong>
        {observedIp ? ` (IP: ${observedIp})` : ''}. Cada clique abre apenas 1 aba.
      </div>

      {/* Filtro de provedor */}
      <div style={{ display: 'flex', gap: '0.25rem' }}>
        {(['all', 'google', 'shodan', 'censys'] as ProviderFilter[]).map((key) => (
          <button
            key={key}
            type="button"
            onClick={() => setProvider(key)}
            style={{
              flex: 1,
              padding: '0.3125rem 0.25rem',
              backgroundColor: provider === key ? '#0284c7' : '#1e293b',
              color: provider === key ? '#fff' : '#94a3b8',
              border: 'none',
              borderRadius: '0.25rem',
              fontSize: '0.5625rem',
              fontWeight: 700,
              cursor: 'pointer',
              textTransform: 'uppercase'
            }}
          >
            {key === 'all' ? `Todos (${bundle.entries.length})` : PROVIDER_META[key].label}
          </button>
        ))}
      </div>

      {/* Cards de dorks */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '0.375rem', maxHeight: '320px', overflowY: 'auto' }}>
        {visibleEntries.map((entry) => {
          const meta = PROVIDER_META[entry.provider];
          const isCopied = copiedId === entry.id;
          return (
            <div
              key={entry.id}
              style={{
                backgroundColor: '#1e293b',
                border: '1px solid #334155',
                borderLeft: `3px solid ${meta.color}`,
                borderRadius: '0.25rem',
                padding: '0.5rem'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.25rem' }}>
                <span style={{ fontSize: '0.6875rem', fontWeight: 700, color: '#f8fafc' }}>{entry.title}</span>
                <span style={{ fontSize: '0.5rem', color: meta.color, fontWeight: 700, flexShrink: 0 }}>
                  {meta.preset}
                </span>
              </div>
              <div style={{ fontSize: '0.5625rem', color: '#94a3b8', marginTop: '0.1875rem' }}>
                {entry.description}
              </div>
              <div
                style={{
                  marginTop: '0.375rem',
                  padding: '0.3125rem 0.375rem',
                  backgroundColor: '#0f172a',
                  border: '1px solid #334155',
                  borderRadius: '0.25rem',
                  fontSize: '0.5625rem',
                  color: '#a5f3fc',
                  wordBreak: 'break-all'
                }}
              >
                {entry.query}
              </div>
              <div style={{ display: 'flex', gap: '0.375rem', marginTop: '0.375rem' }}>
                <button
                  type="button"
                  onClick={() => handleOpen(entry)}
                  style={{
                    flex: 1,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '0.25rem',
                    padding: '0.3125rem',
                    backgroundColor: '#0284c7',
                    color: '#fff',
                    border: 'none',
                    borderRadius: '0.25rem',
                    fontSize: '0.5625rem',
                    fontWeight: 700,
                    cursor: 'pointer'
                  }}
                >
                  <ExternalLink style={{ width: '0.625rem', height: '0.625rem' }} />
                  Abrir no {meta.label}
                </button>
                <button
                  type="button"
                  onClick={() => handleCopy(entry)}
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    gap: '0.25rem',
                    padding: '0.3125rem 0.5rem',
                    backgroundColor: '#0f172a',
                    color: isCopied ? '#10b981' : '#cbd5e1',
                    border: '1px solid #334155',
                    borderRadius: '0.25rem',
                    fontSize: '0.5625rem',
                    fontWeight: 700,
                    cursor: 'pointer'
                  }}
                  title="Copiar query"
                >
                  {isCopied ? <Check style={{ width: '0.625rem', height: '0.625rem' }} /> : <Copy style={{ width: '0.625rem', height: '0.625rem' }} />}
                  {isCopied ? 'Copiado' : 'Copiar'}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
