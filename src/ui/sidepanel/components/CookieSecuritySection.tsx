import React from 'react';
import { Cookie, CheckCircle2, XCircle, ShieldAlert } from 'lucide-react';
import type {
  CookieRiskLevel,
  CookieSameSite,
  CookieSecurityReport
} from '../../../core/types/audit';

interface CookieSecuritySectionProps {
  report?: CookieSecurityReport;
}

function getRiskColor(risk: CookieRiskLevel): string {
  switch (risk) {
    case 'OK':
      return '#10b981';
    case 'BAIXA':
      return '#38bdf8';
    case 'MÉDIA':
      return '#eab308';
    case 'ALTA':
      return '#ef4444';
  }
}

function formatSameSite(sameSite: CookieSameSite): string {
  switch (sameSite) {
    case 'Missing':
      return 'Ausente';
    case 'Invalid':
      return 'Inválido';
    default:
      return sameSite;
  }
}

export const CookieSecuritySection: React.FC<CookieSecuritySectionProps> = ({ report }) => {
  const overallRisk: CookieRiskLevel = report?.overallRisk ?? 'OK';
  const overallColor = getRiskColor(overallRisk);

  return (
    <div style={{ marginTop: '0.875rem' }}>
      {/* Cartão de resumo */}
      <div
        style={{
          backgroundColor: '#1e293b',
          border: '1px solid #334155',
          borderRadius: '0.375rem',
          padding: '0.625rem',
          marginBottom: '0.5rem'
        }}
      >
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '0.375rem'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', minWidth: 0 }}>
            <Cookie style={{ width: '0.875rem', height: '0.875rem', color: '#38bdf8', flexShrink: 0 }} />
            <span style={{ fontSize: '0.625rem', fontWeight: 700, color: '#cbd5e1', letterSpacing: '0.03em' }}>
              AUDITORIA DE COOKIES (SET-COOKIE)
            </span>
          </div>
          <span
            style={{
              fontSize: '0.5625rem',
              fontWeight: 700,
              padding: '0.125rem 0.375rem',
              borderRadius: '0.25rem',
              backgroundColor: '#0f172a',
              color: overallColor,
              border: `1px solid ${overallColor}`,
              flexShrink: 0
            }}
          >
            {overallRisk}
          </span>
        </div>

        {report && report.totalObserved > 0 && (
          <div style={{ display: 'flex', gap: '0.25rem', marginTop: '0.5rem', fontSize: '0.5625rem' }}>
            <div style={{ flex: 1, backgroundColor: '#0f172a', padding: '0.25rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
              <div style={{ fontWeight: 800, color: '#f8fafc', fontSize: '0.6875rem' }}>{report.totalObserved}</div>
              <div style={{ color: '#94a3b8' }}>Total</div>
            </div>
            <div style={{ flex: 1, backgroundColor: '#0f172a', padding: '0.25rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
              <div style={{ fontWeight: 800, color: '#10b981', fontSize: '0.6875rem' }}>{report.compliantCount}</div>
              <div style={{ color: '#94a3b8' }}>OK</div>
            </div>
            <div style={{ flex: 1, backgroundColor: '#0f172a', padding: '0.25rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
              <div style={{ fontWeight: 800, color: '#ef4444', fontSize: '0.6875rem' }}>{report.highRiskCount}</div>
              <div style={{ color: '#94a3b8' }}>Alto</div>
            </div>
            <div style={{ flex: 1, backgroundColor: '#0f172a', padding: '0.25rem', borderRadius: '0.25rem', textAlign: 'center', border: '1px solid #334155' }}>
              <div style={{ fontWeight: 800, color: '#eab308', fontSize: '0.6875rem' }}>{report.mediumRiskCount}</div>
              <div style={{ color: '#94a3b8' }}>Médio</div>
            </div>
          </div>
        )}
      </div>

      {/* Estado vazio ou lista */}
      {!report || report.totalObserved === 0 ? (
        <div
          style={{
            backgroundColor: '#1e293b',
            border: '1px solid #334155',
            borderRadius: '0.25rem',
            padding: '0.75rem',
            fontSize: '0.625rem',
            color: '#94a3b8',
            lineHeight: 1.5,
            textAlign: 'center'
          }}
        >
          Nenhum cabeçalho <code>Set-Cookie</code> observado na resposta principal desta origem (pressione F5 caso a página já estivesse carregada).
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {report.cookies.map((cookie) => {
            const riskColor = getRiskColor(cookie.riskLevel);
            const sameSiteOk = cookie.sameSite === 'Strict' || cookie.sameSite === 'Lax';

            return (
              <div
                key={cookie.name}
                style={{
                  backgroundColor: '#1e293b',
                  border: '1px solid #334155',
                  borderLeft: `3px solid ${riskColor}`,
                  borderRadius: '0.25rem',
                  padding: '0.5rem 0.625rem'
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', minWidth: 0 }}>
                    <span
                      style={{
                        fontSize: '0.6875rem',
                        fontWeight: 700,
                        color: '#f8fafc',
                        wordBreak: 'break-all'
                      }}
                    >
                      {cookie.name}
                    </span>
                    {cookie.isLikelySession && (
                      <span
                        style={{
                          fontSize: '0.5rem',
                          fontWeight: 700,
                          padding: '0.0625rem 0.25rem',
                          borderRadius: '0.125rem',
                          backgroundColor: '#0f172a',
                          color: '#a855f7',
                          border: '1px solid #7e22ce',
                          flexShrink: 0
                        }}
                      >
                        SESSÃO
                      </span>
                    )}
                  </div>
                  <span
                    style={{
                      fontSize: '0.5625rem',
                      fontWeight: 700,
                      color: riskColor,
                      flexShrink: 0
                    }}
                  >
                    {cookie.riskLevel}
                  </span>
                </div>

                {/* Pílulas de flags */}
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem', marginTop: '0.375rem' }}>
                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.1875rem',
                      padding: '0.125rem 0.375rem',
                      borderRadius: '0.125rem',
                      backgroundColor: '#0f172a',
                      border: `1px solid ${cookie.httpOnly ? '#10b981' : '#475569'}`,
                      color: cookie.httpOnly ? '#6ee7b7' : '#94a3b8',
                      fontSize: '0.5625rem'
                    }}
                  >
                    {cookie.httpOnly ? (
                      <CheckCircle2 style={{ width: '0.625rem', height: '0.625rem', color: '#10b981' }} />
                    ) : (
                      <XCircle style={{ width: '0.625rem', height: '0.625rem', color: '#ef4444' }} />
                    )}
                    HttpOnly
                  </span>

                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.1875rem',
                      padding: '0.125rem 0.375rem',
                      borderRadius: '0.125rem',
                      backgroundColor: '#0f172a',
                      border: `1px solid ${cookie.secure ? '#10b981' : '#475569'}`,
                      color: cookie.secure ? '#6ee7b7' : '#94a3b8',
                      fontSize: '0.5625rem'
                    }}
                  >
                    {cookie.secure ? (
                      <CheckCircle2 style={{ width: '0.625rem', height: '0.625rem', color: '#10b981' }} />
                    ) : (
                      <XCircle style={{ width: '0.625rem', height: '0.625rem', color: '#ef4444' }} />
                    )}
                    Secure
                  </span>

                  <span
                    style={{
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '0.1875rem',
                      padding: '0.125rem 0.375rem',
                      borderRadius: '0.125rem',
                      backgroundColor: '#0f172a',
                      border: `1px solid ${sameSiteOk ? '#10b981' : '#475569'}`,
                      color: sameSiteOk ? '#6ee7b7' : '#fcd34d',
                      fontSize: '0.5625rem'
                    }}
                  >
                    SameSite: {formatSameSite(cookie.sameSite)}
                  </span>
                </div>

                {/* Achados */}
                {cookie.issues.length > 0 && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '0.1875rem', marginTop: '0.375rem' }}>
                    {cookie.issues.map((issue, idx) => (
                      <div
                        key={`${issue.code}-${idx}`}
                        style={{
                          display: 'flex',
                          alignItems: 'flex-start',
                          gap: '0.25rem',
                          fontSize: '0.5625rem',
                          color: getRiskColor(issue.severity),
                          lineHeight: 1.35
                        }}
                      >
                        <ShieldAlert style={{ width: '0.625rem', height: '0.625rem', marginTop: '0.0625rem', flexShrink: 0 }} />
                        <span>{issue.message}</span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
