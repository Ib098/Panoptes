import React, { useMemo, useState } from 'react';
import {
  Link2,
  Mail,
  Code2,
  Copy,
  Check,
  Search,
  AlertTriangle,
  RefreshCw,
  Lock
} from 'lucide-react';
import type {
  JsEndpointsReport,
  SurfaceEndpoint,
  SurfaceReport
} from '../../../../core/types/audit';

interface SurfaceSectionProps {
  pageUrl: string;
  surface?: SurfaceReport;
  jsEndpoints?: JsEndpointsReport;
  loadingSurface: boolean;
  surfaceError: string | null;
  loadingJsEndpoints: boolean;
  jsEndpointsError: string | null;
  hasScope: boolean;
  onRunSurface: () => void;
  onRunJsEndpoints: () => void;
  onRequireScope: () => void;
}

type SurfaceFilter = 'links' | 'emails' | 'endpoints';

function getScopeBadgeColor(scope: 'internal' | 'subdomain' | 'external'): string {
  switch (scope) {
    case 'internal':
      return '#10b981';
    case 'subdomain':
      return '#38bdf8';
    default:
      return '#94a3b8';
  }
}

function getEndpointKindColor(kind: SurfaceEndpoint['kind']): string {
  switch (kind) {
    case 'api':
      return '#38bdf8';
    case 'graphql':
      return '#c084fc';
    case 'websocket':
      return '#f59e0b';
    case 'asset-config':
      return '#f97316';
    default:
      return '#94a3b8';
  }
}

export const SurfaceSection: React.FC<SurfaceSectionProps> = ({
  pageUrl,
  surface,
  jsEndpoints,
  loadingSurface,
  surfaceError,
  loadingJsEndpoints,
  jsEndpointsError,
  hasScope,
  onRunSurface,
  onRunJsEndpoints,
  onRequireScope
}) => {
  const [filter, setFilter] = useState<SurfaceFilter>('links');
  const [query, setQuery] = useState('');
  const [copied, setCopied] = useState(false);

  const normalizedQuery = query.trim().toLowerCase();

  const mergedEndpoints = useMemo(() => {
    const map = new Map<string, SurfaceEndpoint>();
    for (const item of surface?.endpoints ?? []) {
      map.set(`${item.endpoint}|${item.source}`, item);
    }
    for (const item of jsEndpoints?.endpoints ?? []) {
      const key = `${item.endpoint}|${item.source}`;
      if (!map.has(key)) {
        map.set(key, item);
      }
    }
    return Array.from(map.values());
  }, [surface?.endpoints, jsEndpoints?.endpoints]);

  const filteredLinks = useMemo(() => {
    const list = surface?.links ?? [];
    if (!normalizedQuery) return list;
    return list.filter((l) => l.url.toLowerCase().includes(normalizedQuery) || l.scope.includes(normalizedQuery));
  }, [surface?.links, normalizedQuery]);

  const filteredEmails = useMemo(() => {
    const list = surface?.emails ?? [];
    if (!normalizedQuery) return list;
    return list.filter((e) => e.email.toLowerCase().includes(normalizedQuery));
  }, [surface?.emails, normalizedQuery]);

  const filteredEndpoints = useMemo(() => {
    if (!normalizedQuery) return mergedEndpoints;
    return mergedEndpoints.filter(
      (ep) =>
        ep.endpoint.toLowerCase().includes(normalizedQuery) ||
        ep.kind.toLowerCase().includes(normalizedQuery) ||
        ep.source.toLowerCase().includes(normalizedQuery)
    );
  }, [mergedEndpoints, normalizedQuery]);

  const copyVisibleList = async () => {
    let lines: string[] = [];
    if (filter === 'links') {
      lines = filteredLinks.map((l) => l.url);
    } else if (filter === 'emails') {
      lines = filteredEmails.map((e) => e.email);
    } else {
      lines = filteredEndpoints.map((ep) => ep.endpoint);
    }
    if (lines.length === 0) return;
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard indisponível no contexto atual
    }
  };

  const pageChangedSinceExtract = Boolean(surface && surface.pageUrl !== pageUrl);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
      {/* Ações 1-clique */}
      <div style={{ display: 'flex', gap: '0.375rem' }}>
        <button
          type="button"
          onClick={onRunSurface}
          disabled={loadingSurface}
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.25rem',
            padding: '0.4375rem 0.5rem',
            backgroundColor: '#0284c7',
            color: '#fff',
            border: 'none',
            borderRadius: '0.25rem',
            fontSize: '0.625rem',
            fontWeight: 700,
            cursor: loadingSurface ? 'wait' : 'pointer',
            opacity: loadingSurface ? 0.7 : 1
          }}
          title="NAT-01: Extração passiva local no DOM (sem requisições extras)"
        >
          <RefreshCw style={{ width: '0.6875rem', height: '0.6875rem' }} />
          {loadingSurface ? 'Extraindo...' : 'Extrair Links e E-mails'}
        </button>

        <button
          type="button"
          onClick={hasScope ? onRunJsEndpoints : onRequireScope}
          disabled={loadingJsEndpoints}
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.25rem',
            padding: '0.4375rem 0.5rem',
            backgroundColor: hasScope ? '#0f766e' : '#334155',
            color: hasScope ? '#fff' : '#cbd5e1',
            border: hasScope ? 'none' : '1px solid #475569',
            borderRadius: '0.25rem',
            fontSize: '0.625rem',
            fontWeight: 700,
            cursor: loadingJsEndpoints ? 'wait' : 'pointer',
            opacity: loadingJsEndpoints ? 0.7 : 1
          }}
          title={
            hasScope
              ? 'NAT-02: Mapeia endpoints em até 15 scripts JS da mesma origem'
              : 'Requer confirmação de escopo acima'
          }
        >
          {hasScope ? (
            <Code2 style={{ width: '0.6875rem', height: '0.6875rem' }} />
          ) : (
            <Lock style={{ width: '0.6875rem', height: '0.6875rem' }} />
          )}
          {loadingJsEndpoints ? 'Mapeando...' : 'Mapear Endpoints JS'}
        </button>
      </div>

      {pageChangedSinceExtract && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.375rem',
            backgroundColor: 'rgba(234, 179, 8, 0.12)',
            border: '1px solid rgba(234, 179, 8, 0.35)',
            borderRadius: '0.25rem',
            padding: '0.375rem 0.5rem',
            fontSize: '0.625rem',
            color: '#fde047'
          }}
        >
          <AlertTriangle style={{ width: '0.75rem', height: '0.75rem', flexShrink: 0 }} />
          <span>Outra rota desta origem foi carregada. Re-extraia para atualizar o DOM atual.</span>
        </div>
      )}

      {(surfaceError || jsEndpointsError) && (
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
          {surfaceError && <div>{surfaceError}</div>}
          {jsEndpointsError && <div>{jsEndpointsError}</div>}
        </div>
      )}

      {(surface?.truncated || jsEndpoints?.truncated) && (
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: '0.375rem',
            backgroundColor: '#1e293b',
            border: '1px solid #475569',
            borderRadius: '0.25rem',
            padding: '0.375rem 0.5rem',
            fontSize: '0.625rem',
            color: '#cbd5e1'
          }}
        >
          <AlertTriangle style={{ width: '0.75rem', height: '0.75rem', color: '#f59e0b', flexShrink: 0 }} />
          <span>Coleta truncada pelos limites de segurança da extensão.</span>
        </div>
      )}

      {/* Estatísticas */}
      {surface && (
        <div style={{ display: 'flex', gap: '0.25rem', fontSize: '0.5625rem', color: '#cbd5e1' }}>
          <div style={{ flex: 1, backgroundColor: '#1e293b', padding: '0.375rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
            <div style={{ color: '#10b981', fontWeight: 800, fontSize: '0.75rem' }}>{surface.stats.internalLinks}</div>
            <div>Internos</div>
          </div>
          <div style={{ flex: 1, backgroundColor: '#1e293b', padding: '0.375rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
            <div style={{ color: '#38bdf8', fontWeight: 800, fontSize: '0.75rem' }}>{surface.stats.subdomainLinks}</div>
            <div>Subdoms</div>
          </div>
          <div style={{ flex: 1, backgroundColor: '#1e293b', padding: '0.375rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
            <div style={{ color: '#94a3b8', fontWeight: 800, fontSize: '0.75rem' }}>{surface.stats.externalLinks}</div>
            <div>Externos</div>
          </div>
          <div style={{ flex: 1, backgroundColor: '#1e293b', padding: '0.375rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
            <div style={{ color: '#f59e0b', fontWeight: 800, fontSize: '0.75rem' }}>{surface.stats.emails}</div>
            <div>E-mails</div>
          </div>
        </div>
      )}

      {jsEndpoints && (
        <div style={{ fontSize: '0.5625rem', color: '#94a3b8', padding: '0 0.125rem' }}>
          Scripts JS analisados: <strong style={{ color: '#cbd5e1' }}>{jsEndpoints.scriptsScanned}</strong>
          {jsEndpoints.scriptsFailed > 0 ? ` (${jsEndpoints.scriptsFailed} falhas)` : ''} • Endpoints JS: <strong style={{ color: '#38bdf8' }}>{jsEndpoints.endpoints.length}</strong>
        </div>
      )}

      {!surface && !jsEndpoints ? (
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
          Clique em <strong>Extrair Links e E-mails</strong> para analisar o DOM já carregado desta aba sem enviar requisições extras.
        </div>
      ) : (
        <>
          {/* Filtros de tipo */}
          <div style={{ display: 'flex', gap: '0.25rem' }}>
            <button
              type="button"
              onClick={() => setFilter('links')}
              style={{
                flex: 1,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '0.25rem',
                padding: '0.3125rem',
                backgroundColor: filter === 'links' ? '#0284c7' : '#1e293b',
                color: filter === 'links' ? '#fff' : '#94a3b8',
                border: 'none',
                borderRadius: '0.25rem',
                fontSize: '0.625rem',
                fontWeight: 700,
                cursor: 'pointer'
              }}
            >
              <Link2 style={{ width: '0.625rem', height: '0.625rem' }} />
              Links ({surface?.links.length ?? 0})
            </button>
            <button
              type="button"
              onClick={() => setFilter('emails')}
              style={{
                flex: 1,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '0.25rem',
                padding: '0.3125rem',
                backgroundColor: filter === 'emails' ? '#0284c7' : '#1e293b',
                color: filter === 'emails' ? '#fff' : '#94a3b8',
                border: 'none',
                borderRadius: '0.25rem',
                fontSize: '0.625rem',
                fontWeight: 700,
                cursor: 'pointer'
              }}
            >
              <Mail style={{ width: '0.625rem', height: '0.625rem' }} />
              E-mails ({surface?.emails.length ?? 0})
            </button>
            <button
              type="button"
              onClick={() => setFilter('endpoints')}
              style={{
                flex: 1,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '0.25rem',
                padding: '0.3125rem',
                backgroundColor: filter === 'endpoints' ? '#0284c7' : '#1e293b',
                color: filter === 'endpoints' ? '#fff' : '#94a3b8',
                border: 'none',
                borderRadius: '0.25rem',
                fontSize: '0.625rem',
                fontWeight: 700,
                cursor: 'pointer'
              }}
            >
              <Code2 style={{ width: '0.625rem', height: '0.625rem' }} />
              Rotas ({mergedEndpoints.length})
            </button>
          </div>

          {/* Busca + Copiar */}
          <div style={{ display: 'flex', gap: '0.25rem' }}>
            <div style={{ position: 'relative', flex: 1 }}>
              <Search
                style={{
                  position: 'absolute',
                  left: '0.4375rem',
                  top: '50%',
                  transform: 'translateY(-50%)',
                  width: '0.6875rem',
                  height: '0.6875rem',
                  color: '#64748b'
                }}
              />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filtrar resultados..."
                style={{
                  width: '100%',
                  padding: '0.3125rem 0.5rem 0.3125rem 1.375rem',
                  backgroundColor: '#0f172a',
                  border: '1px solid #334155',
                  borderRadius: '0.25rem',
                  color: '#f8fafc',
                  fontFamily: 'monospace',
                  fontSize: '0.625rem',
                  boxSizing: 'border-box'
                }}
              />
            </div>
            <button
              type="button"
              onClick={copyVisibleList}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.25rem',
                padding: '0.3125rem 0.5rem',
                backgroundColor: '#1e293b',
                border: '1px solid #334155',
                borderRadius: '0.25rem',
                color: copied ? '#10b981' : '#cbd5e1',
                fontSize: '0.625rem',
                cursor: 'pointer'
              }}
              title="Copiar lista visível"
            >
              {copied ? <Check style={{ width: '0.6875rem', height: '0.6875rem' }} /> : <Copy style={{ width: '0.6875rem', height: '0.6875rem' }} />}
              {copied ? 'Copiado' : 'Copiar'}
            </button>
          </div>

          {/* Lista */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', maxHeight: '280px', overflowY: 'auto' }}>
            {filter === 'links' && (
              filteredLinks.length === 0 ? (
                <div style={{ padding: '1rem', textAlign: 'center', color: '#64748b', fontSize: '0.625rem' }}>
                  Nenhum link encontrado para este filtro.
                </div>
              ) : (
                filteredLinks.map((item, idx) => (
                  <div
                    key={`${item.url}-${idx}`}
                    style={{
                      backgroundColor: '#1e293b',
                      padding: '0.375rem 0.5rem',
                      borderRadius: '0.25rem',
                      borderLeft: `2px solid ${getScopeBadgeColor(item.scope)}`,
                      fontSize: '0.625rem',
                      wordBreak: 'break-all'
                    }}
                  >
                    <div style={{ color: '#f8fafc' }}>{item.url}</div>
                    <div style={{ color: '#64748b', fontSize: '0.5625rem', marginTop: '0.125rem' }}>
                      {item.scope} • {item.source}
                    </div>
                  </div>
                ))
              )
            )}

            {filter === 'emails' && (
              filteredEmails.length === 0 ? (
                <div style={{ padding: '1rem', textAlign: 'center', color: '#64748b', fontSize: '0.625rem' }}>
                  Nenhum e-mail encontrado para este filtro.
                </div>
              ) : (
                filteredEmails.map((item) => (
                  <div
                    key={item.email}
                    style={{
                      backgroundColor: '#1e293b',
                      padding: '0.375rem 0.5rem',
                      borderRadius: '0.25rem',
                      borderLeft: '2px solid #f59e0b',
                      fontSize: '0.625rem',
                      wordBreak: 'break-all'
                    }}
                  >
                    <div style={{ color: '#fde68a' }}>{item.email}</div>
                    <div style={{ color: '#64748b', fontSize: '0.5625rem', marginTop: '0.125rem' }}>
                      origem: {item.source}
                    </div>
                  </div>
                ))
              )
            )}

            {filter === 'endpoints' && (
              filteredEndpoints.length === 0 ? (
                <div style={{ padding: '1rem', textAlign: 'center', color: '#64748b', fontSize: '0.625rem' }}>
                  Nenhum endpoint encontrado para este filtro.
                </div>
              ) : (
                filteredEndpoints.map((ep, idx) => (
                  <div
                    key={`${ep.endpoint}-${ep.source}-${idx}`}
                    style={{
                      backgroundColor: '#1e293b',
                      padding: '0.375rem 0.5rem',
                      borderRadius: '0.25rem',
                      borderLeft: `2px solid ${getEndpointKindColor(ep.kind)}`,
                      fontSize: '0.625rem',
                      wordBreak: 'break-all'
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
                      <span style={{ color: '#f8fafc' }}>{ep.endpoint}</span>
                      <span
                        style={{
                          fontSize: '0.5rem',
                          padding: '0.0625rem 0.25rem',
                          borderRadius: '0.125rem',
                          backgroundColor: '#0f172a',
                          color: getEndpointKindColor(ep.kind),
                          border: '1px solid #334155',
                          flexShrink: 0,
                          textTransform: 'uppercase'
                        }}
                      >
                        {ep.kind}
                      </span>
                    </div>
                    <div style={{ color: '#64748b', fontSize: '0.5625rem', marginTop: '0.125rem' }}>
                      {ep.source === 'external-js' ? 'JS mesma origem' : ep.source} • {ep.sameOrigin ? 'same-origin' : 'externo'}
                    </div>
                  </div>
                ))
              )
            )}
          </div>
        </>
      )}
    </div>
  );
};
