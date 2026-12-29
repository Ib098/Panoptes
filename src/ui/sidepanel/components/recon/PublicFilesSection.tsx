import React, { useState } from 'react';
import {
  FileText,
  Lock,
  RefreshCw,
  ChevronDown,
  ChevronUp,
  AlertTriangle,
  CheckCircle2,
  XCircle
} from 'lucide-react';
import type {
  PublicFileKind,
  PublicFileResult,
  PublicFilesReport,
  PublicFileStatus
} from '../../../../core/types/audit';

interface PublicFilesSectionProps {
  report?: PublicFilesReport;
  loading: boolean;
  error: string | null;
  hasScope: boolean;
  onCheck: () => void;
  onRequireScope: () => void;
}

const FILE_ORDER: PublicFileKind[] = ['robots', 'sitemap', 'security_txt'];

function getStatusMeta(status: PublicFileStatus): { label: string; color: string } {
  switch (status) {
    case 'found':
      return { label: 'Encontrado', color: '#10b981' };
    case 'not_found':
      return { label: 'Ausente', color: '#64748b' };
    case 'soft_404':
      return { label: 'Soft-404 (HTML)', color: '#eab308' };
    case 'redirected_external':
      return { label: 'Redirect Externo', color: '#f97316' };
    case 'timeout':
      return { label: 'Timeout', color: '#ef4444' };
    default:
      return { label: 'Erro', color: '#ef4444' };
  }
}

function getFileLabel(kind: PublicFileKind): string {
  switch (kind) {
    case 'robots':
      return 'NAT-03 • /robots.txt';
    case 'sitemap':
      return 'NAT-04 • /sitemap.xml';
    case 'security_txt':
      return 'NAT-05 • /.well-known/security.txt';
  }
}

const FileCard: React.FC<{ result: PublicFileResult }> = ({ result }) => {
  const [expanded, setExpanded] = useState(false);
  const meta = getStatusMeta(result.status);
  const highlights = result.highlights;

  return (
    <div
      style={{
        backgroundColor: '#1e293b',
        border: '1px solid #334155',
        borderLeft: `3px solid ${meta.color}`,
        borderRadius: '0.25rem',
        padding: '0.5rem',
        fontSize: '0.625rem'
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.3125rem', minWidth: 0 }}>
          {result.status === 'found' ? (
            <CheckCircle2 style={{ width: '0.75rem', height: '0.75rem', color: meta.color, flexShrink: 0 }} />
          ) : result.status === 'not_found' ? (
            <XCircle style={{ width: '0.75rem', height: '0.75rem', color: meta.color, flexShrink: 0 }} />
          ) : (
            <AlertTriangle style={{ width: '0.75rem', height: '0.75rem', color: meta.color, flexShrink: 0 }} />
          )}
          <span style={{ fontWeight: 700, color: '#f8fafc', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {getFileLabel(result.kind)}
          </span>
        </div>
        <span
          style={{
            padding: '0.0625rem 0.375rem',
            borderRadius: '0.125rem',
            backgroundColor: '#0f172a',
            color: meta.color,
            border: `1px solid ${meta.color}`,
            fontSize: '0.5625rem',
            fontWeight: 700,
            flexShrink: 0
          }}
        >
          {meta.label}
          {result.httpStatus ? ` (${result.httpStatus})` : ''}
        </span>
      </div>

      <div style={{ color: '#64748b', fontSize: '0.5625rem', marginTop: '0.25rem' }}>
        {result.durationMs} ms • {result.byteLength} bytes
        {result.truncated ? ' • truncado' : ''}
      </div>

      {result.fallbackUsed && (
        <div style={{ color: '#fde047', fontSize: '0.5625rem', marginTop: '0.25rem' }}>
          Encontrado no fallback /security.txt (fora de /.well-known/).
        </div>
      )}

      {result.errorMessage && (
        <div style={{ color: '#fca5a5', fontSize: '0.5625rem', marginTop: '0.25rem' }}>
          {result.errorMessage}
        </div>
      )}

      {/* Destaques parseados */}
      {highlights && result.status === 'found' && (
        <div style={{ marginTop: '0.375rem', display: 'flex', flexDirection: 'column', gap: '0.25rem' }}>
          {result.kind === 'robots' && (
            <>
              {highlights.disallowPaths && highlights.disallowPaths.length > 0 && (
                <div>
                  <span style={{ color: '#94a3b8' }}>Disallow ({highlights.disallowPaths.length}): </span>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.1875rem', marginTop: '0.1875rem' }}>
                    {highlights.disallowPaths.slice(0, 12).map((p) => (
                      <span
                        key={p}
                        style={{
                          backgroundColor: '#0f172a',
                          color: '#fca5a5',
                          border: '1px solid #334155',
                          padding: '0.0625rem 0.25rem',
                          borderRadius: '0.125rem',
                          fontSize: '0.5625rem',
                          wordBreak: 'break-all'
                        }}
                      >
                        {p}
                      </span>
                    ))}
                  </div>
                </div>
              )}
              {highlights.sitemaps && highlights.sitemaps.length > 0 && (
                <div style={{ color: '#38bdf8', fontSize: '0.5625rem', wordBreak: 'break-all' }}>
                  Sitemaps declarados: {highlights.sitemaps.length}
                </div>
              )}
            </>
          )}

          {result.kind === 'sitemap' && (
            <div style={{ color: '#cbd5e1', fontSize: '0.5625rem' }}>
              Tipo: <strong>{highlights.isSitemapIndex ? 'Índice (sitemapindex)' : 'URLs (urlset)'}</strong>
              {typeof highlights.urlCount === 'number' ? ` • ${highlights.urlCount} entrada(s)` : ''}
              {highlights.sampleUrls && highlights.sampleUrls.length > 0 && (
                <div style={{ marginTop: '0.25rem', display: 'flex', flexDirection: 'column', gap: '0.125rem' }}>
                  {highlights.sampleUrls.slice(0, 5).map((u) => (
                    <div key={u} style={{ color: '#94a3b8', wordBreak: 'break-all' }}>
                      {u}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {result.kind === 'security_txt' && (
            <div style={{ color: '#cbd5e1', fontSize: '0.5625rem', display: 'flex', flexDirection: 'column', gap: '0.125rem' }}>
              {highlights.contacts && highlights.contacts.length > 0 && (
                <div style={{ wordBreak: 'break-all' }}>
                  <span style={{ color: '#94a3b8' }}>Contact: </span>
                  {highlights.contacts.join(', ')}
                </div>
              )}
              {highlights.policy && (
                <div style={{ wordBreak: 'break-all' }}>
                  <span style={{ color: '#94a3b8' }}>Policy: </span>
                  {highlights.policy}
                </div>
              )}
              {highlights.expires && (
                <div style={{ color: highlights.expiresExpired ? '#f87171' : '#6ee7b7' }}>
                  <span style={{ color: '#94a3b8' }}>Expires: </span>
                  {highlights.expires}
                  {highlights.expiresExpired ? ' (EXPIRADO)' : ''}
                </div>
              )}
              {highlights.encryption && (
                <div style={{ wordBreak: 'break-all' }}>
                  <span style={{ color: '#94a3b8' }}>Encryption: </span>
                  {highlights.encryption}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Preview em texto puro */}
      {result.preview && (
        <div style={{ marginTop: '0.375rem' }}>
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            style={{
              display: 'flex',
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
            {expanded ? <ChevronUp style={{ width: '0.625rem', height: '0.625rem' }} /> : <ChevronDown style={{ width: '0.625rem', height: '0.625rem' }} />}
            {expanded ? 'Ocultar prévia' : 'Ver prévia (texto puro)'}
          </button>
          {expanded && (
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
                maxHeight: '160px',
                overflow: 'auto',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
                marginBottom: 0
              }}
            >
              {result.preview}
            </pre>
          )}
        </div>
      )}
    </div>
  );
};

export const PublicFilesSection: React.FC<PublicFilesSectionProps> = ({
  report,
  loading,
  error,
  hasScope,
  onCheck,
  onRequireScope
}) => {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
      <button
        type="button"
        onClick={hasScope ? onCheck : onRequireScope}
        disabled={loading}
        style={{
          width: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          gap: '0.375rem',
          padding: '0.5rem',
          backgroundColor: hasScope ? '#0284c7' : '#334155',
          color: hasScope ? '#ffffff' : '#cbd5e1',
          border: hasScope ? 'none' : '1px solid #475569',
          borderRadius: '0.25rem',
          fontSize: '0.625rem',
          fontWeight: 700,
          cursor: loading ? 'wait' : 'pointer',
          opacity: loading ? 0.7 : 1
        }}
        title={
          hasScope
            ? 'NAT-06: Audita /robots.txt, /sitemap.xml e /.well-known/security.txt'
            : 'Confirme o escopo autorizado acima para liberar esta checagem'
        }
      >
        {loading ? (
          <RefreshCw style={{ width: '0.75rem', height: '0.75rem' }} />
        ) : hasScope ? (
          <FileText style={{ width: '0.75rem', height: '0.75rem' }} />
        ) : (
          <Lock style={{ width: '0.75rem', height: '0.75rem' }} />
        )}
        {loading ? 'Consultando arquivos públicos...' : 'Auditar Arquivos Públicos (1-Clique)'}
      </button>

      {!hasScope && (
        <div style={{ fontSize: '0.5625rem', color: '#94a3b8', textAlign: 'center' }}>
          Bloqueado até a confirmação de escopo para esta origem (requisições GET sem cookies).
        </div>
      )}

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

      {!report ? (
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
          Verifica apenas 3 arquivos padronizados: <code>robots.txt</code>, <code>sitemap.xml</code> e <code>security.txt</code>.
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {FILE_ORDER.map((kind) => {
            const item = report.results[kind];
            return item ? <FileCard key={kind} result={item} /> : null;
          })}
        </div>
      )}
    </div>
  );
};
