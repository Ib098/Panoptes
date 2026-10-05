import React, { useEffect, useState } from 'react';
import ReactDOM from 'react-dom/client';
import {
  Shield, ShieldCheck, ShieldAlert, RefreshCw, Globe, Radio, Server,
  Cpu, Layers, Code, Settings, X, Activity, Key, Network
} from 'lucide-react';
import { SecurityReport } from '../../core/engines/headers-analyzer';
import { TechMatch } from '../../core/engines/tech-fingerprint';
import { Vulnerability } from '../../core/engines/cve-scanner';
import { ShodanHostData } from '../../core/services/shodan-client';
import { ConfigManager } from '../../core/services/config-manager';

interface TabAuditState {
  url: string;
  ip?: string;
  statusCode: number;
  report: SecurityReport;
  technologies: TechMatch[];
  rawHeaders: Record<string, string>;
  osint?: ShodanHostData;
  subdomains?: string[];
  timestamp: number;
}

function getRootDomainFromUrl(rawUrl: string): string {
  try {
    const hostname = new URL(rawUrl).hostname.toLowerCase();
    const parts = hostname.split('.');
    if (parts.length <= 2) return hostname;

    const twoPartTlds = ['com.br', 'gov.br', 'org.br', 'edu.br', 'net.br', 'co.uk'];
    const isCompound = twoPartTlds.some((tld) => hostname.endsWith(tld));

    if (isCompound && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  } catch {
    return rawUrl;
  }
}

const App: React.FC = () => {
  const [audit, setAudit] = useState<TabAuditState | null>(null);
  const [activeTabId, setActiveTabId] = useState<number | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [activeTab, setActiveTab] = useState<'tech' | 'security' | 'osint' | 'subs'>('tech');

  // Estado OSINT
  const [loadingOsint, setLoadingOsint] = useState<boolean>(false);
  const [osintError, setOsintError] = useState<string | null>(null);

  // Estado Subdomínios
  const [loadingSubs, setLoadingSubs] = useState<boolean>(false);

  // Estado Configurações
  const [showSettings, setShowSettings] = useState(false);
  const [shodanKeyInput, setShodanKeyInput] = useState('');

  useEffect(() => {
    ConfigManager.getShodanKey().then((key) => {
      if (key) setShodanKeyInput(key);
    });
  }, []);

  const saveSettings = async () => {
    await ConfigManager.setShodanKey(shodanKeyInput.trim());
    setShowSettings(false);
    if (audit?.ip && activeTabId) {
      triggerOsintScan(audit.ip, activeTabId);
    }
  };

  const triggerOsintScan = (ip: string, tabId: number) => {
    setLoadingOsint(true);
    setOsintError(null);
    chrome.runtime.sendMessage({ type: 'FETCH_OSINT', ip, tabId }, (response: ShodanHostData) => {
      if (response && response.error) {
        setOsintError(response.error);
      } else {
        setAudit((prev) => (prev ? { ...prev, osint: response } : null));
      }
      setLoadingOsint(false);
    });
  };

  const triggerSubdomainScan = (hostname: string, tabId: number) => {
    setLoadingSubs(true);
    chrome.runtime.sendMessage({ type: 'FETCH_SUBDOMAINS', hostname, tabId }, (res: { subdomains: string[]; rootDomain: string }) => {
      if (res) {
        setAudit((prev) => (prev ? { ...prev, subdomains: res.subdomains } : null));
      }
      setLoadingSubs(false);
    });
  };

  const requestActiveTabAudit = (forceExtract = false) => {
    setLoading(true);
    setOsintError(null);
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const currentTab = tabs[0];
      if (currentTab?.id) {
        setActiveTabId(currentTab.id);
        const msgType = forceExtract ? 'FORCE_EXTRACT' : 'GET_TAB_AUDIT';
        chrome.runtime.sendMessage({ type: msgType, tabId: currentTab.id }, (response: TabAuditState | null) => {
          setAudit(response);
          setLoading(false);

          if (response?.ip && activeTab === 'osint' && !response.osint) {
            triggerOsintScan(response.ip, currentTab.id!);
          }
          if (response?.url && activeTab === 'subs' && !response.subdomains) {
            triggerSubdomainScan(new URL(response.url).hostname, currentTab.id!);
          }
        });
      } else {
        setLoading(false);
      }
    });
  };

  useEffect(() => {
    requestActiveTabAudit(true);
    const onTabActivated = () => requestActiveTabAudit(true);
    const onTabUpdated = (_tabId: number, changeInfo: { status?: string }) => {
      if (changeInfo.status === 'complete') requestActiveTabAudit(true);
    };

    chrome.tabs.onActivated.addListener(onTabActivated);
    chrome.tabs.onUpdated.addListener(onTabUpdated);

    return () => {
      chrome.tabs.onActivated.removeListener(onTabActivated);
      chrome.tabs.onUpdated.removeListener(onTabUpdated);
    };
  }, []);

  useEffect(() => {
    if (activeTab === 'osint' && audit?.ip && activeTabId && !audit.osint && !loadingOsint && !osintError) {
      triggerOsintScan(audit.ip, activeTabId);
    } else if (activeTab === 'subs' && audit?.url && activeTabId && !audit.subdomains && !loadingSubs) {
      triggerSubdomainScan(new URL(audit.url).hostname, activeTabId);
    }
  }, [activeTab, audit?.ip, audit?.url, activeTabId]);

  const getGradeColor = (grade?: string) => {
    switch (grade) {
      case 'A+': case 'A': return '#10b981';
      case 'B': return '#06b6d4';
      case 'C': return '#eab308';
      case 'D': return '#f97316';
      default: return '#ef4444';
    }
  };

  const totalVulns = audit?.technologies?.reduce((acc: number, t: TechMatch) => acc + (t.vulnerabilities?.length || 0), 0) || 0;

  return (
    <div style={{ padding: '0.875rem', fontFamily: 'monospace', color: '#f8fafc', boxSizing: 'border-box' }}>
      {/* Cabeçalho */}
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #334155', paddingBottom: '0.625rem', marginBottom: '0.75rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Shield style={{ width: '1.25rem', height: '1.25rem', color: '#22d3ee' }} />
          <span style={{ fontWeight: 800, letterSpacing: '0.08em', fontSize: '1rem' }}>PANOPTES</span>
        </div>
        <div style={{ display: 'flex', gap: '0.5rem' }}>
          <button onClick={() => setShowSettings(true)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '0.25rem' }} title="Configurações (BYOK)">
            <Settings style={{ width: '0.875rem', height: '0.875rem' }} />
          </button>
          <button onClick={() => requestActiveTabAudit(true)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '0.25rem' }} title="Forçar Reavaliação">
            <RefreshCw style={{ width: '0.875rem', height: '0.875rem' }} />
          </button>
        </div>
      </header>

      {/* Modal de Configurações */}
      {showSettings && (
        <div style={{ position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, backgroundColor: 'rgba(15, 23, 42, 0.9)', zIndex: 50, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '1rem' }}>
          <div style={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '0.375rem', padding: '1rem', width: '100%' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <span style={{ fontWeight: 700, fontSize: '0.875rem' }}>Configurações (BYOK)</span>
              <button onClick={() => setShowSettings(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '1rem', height: '1rem' }} />
              </button>
            </div>
            <div style={{ marginBottom: '1rem' }}>
              <label style={{ display: 'block', fontSize: '0.6875rem', color: '#94a3b8', marginBottom: '0.25rem' }}>Shodan API Key</label>
              <input
                type="password"
                value={shodanKeyInput}
                onChange={(e) => setShodanKeyInput(e.target.value)}
                style={{ width: '100%', padding: '0.5rem', backgroundColor: '#0f172a', border: '1px solid #334155', color: '#f8fafc', borderRadius: '0.25rem', fontFamily: 'monospace', fontSize: '0.75rem', boxSizing: 'border-box' }}
                placeholder="Insira a sua chave do Shodan..."
              />
            </div>
            <button onClick={saveSettings} style={{ width: '100%', padding: '0.5rem', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '0.25rem', fontWeight: 700, cursor: 'pointer', fontSize: '0.75rem' }}>
              Guardar Chave
            </button>
          </div>
        </div>
      )}

      {/* Card de Identificação de Domínio e IP */}
      {audit && (
        <div style={{ backgroundColor: '#1e293b', padding: '0.625rem', borderRadius: '0.375rem', marginBottom: '0.75rem', border: '1px solid #334155', fontSize: '0.6875rem' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', color: '#38bdf8' }}>
            <Globe style={{ width: '0.75rem', height: '0.75rem' }} />
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontWeight: 700 }}>
              {new URL(audit.url).hostname}
            </span>
          </div>
          {audit.ip ? (
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', color: '#cbd5e1', marginTop: '0.25rem' }}>
              <Server style={{ width: '0.75rem', height: '0.75rem' }} />
              <span>IP Remoto: <strong>{audit.ip}</strong></span>
            </div>
          ) : (
            <div style={{ color: '#64748b', fontSize: '0.625rem', marginTop: '0.25rem' }}>
              IP pendente (pressione F5 para capturar)
            </div>
          )}
        </div>
      )}

      {/* Navegação por Separadores */}
      <nav style={{ display: 'flex', gap: '0.25rem', marginBottom: '0.75rem' }}>
        <button onClick={() => setActiveTab('tech')} style={{ flex: 1, padding: '0.5rem 0.125rem', backgroundColor: activeTab === 'tech' ? '#0284c7' : '#1e293b', color: activeTab === 'tech' ? '#ffffff' : '#94a3b8', border: 'none', borderRadius: '0.25rem', cursor: 'pointer', fontSize: '0.5625rem', fontWeight: 700, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.125rem' }}>
          <Cpu style={{ width: '0.625rem', height: '0.625rem' }} />
          TECHS
        </button>
        <button onClick={() => setActiveTab('security')} style={{ flex: 1, padding: '0.5rem 0.125rem', backgroundColor: activeTab === 'security' ? '#0284c7' : '#1e293b', color: activeTab === 'security' ? '#ffffff' : '#94a3b8', border: 'none', borderRadius: '0.25rem', cursor: 'pointer', fontSize: '0.5625rem', fontWeight: 700, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.125rem' }}>
          <Shield style={{ width: '0.625rem', height: '0.625rem' }} />
          HEADERS
        </button>
        <button onClick={() => setActiveTab('osint')} style={{ flex: 1, padding: '0.5rem 0.125rem', backgroundColor: activeTab === 'osint' ? '#0284c7' : '#1e293b', color: activeTab === 'osint' ? '#ffffff' : '#94a3b8', border: 'none', borderRadius: '0.25rem', cursor: 'pointer', fontSize: '0.5625rem', fontWeight: 700, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.125rem' }}>
          <Activity style={{ width: '0.625rem', height: '0.625rem' }} />
          OSINT
        </button>
        <button onClick={() => setActiveTab('subs')} style={{ flex: 1, padding: '0.5rem 0.125rem', backgroundColor: activeTab === 'subs' ? '#0284c7' : '#1e293b', color: activeTab === 'subs' ? '#ffffff' : '#94a3b8', border: 'none', borderRadius: '0.25rem', cursor: 'pointer', fontSize: '0.5625rem', fontWeight: 700, display: 'flex', alignItems: 'center', justifyContent: 'center', gap: '0.125rem' }}>
          <Network style={{ width: '0.625rem', height: '0.625rem' }} />
          SUBS ({audit?.subdomains?.length ?? 0})
        </button>
      </nav>

      {/* Conteúdo */}
      {loading ? (
        <p style={{ color: '#94a3b8', fontSize: '0.75rem' }}>A analisar runtime, DOM e ativos...</p>
      ) : !audit ? (
        <div style={{ textAlign: 'center', padding: '2.5rem 0' }}>
          <Radio style={{ width: '2rem', height: '2rem', color: '#475569', margin: '0 auto 0.5rem' }} />
          <p style={{ color: '#94a3b8', fontSize: '0.75rem', lineHeight: 1.5 }}>
            Nenhum dado auditado nesta aba.<br />Atualize a página no navegador (F5).
          </p>
        </div>
      ) : activeTab === 'tech' ? (
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {!audit.technologies || audit.technologies.length === 0 ? (
            <div style={{ textAlign: 'center', padding: '2rem 0', color: '#64748b', fontSize: '0.75rem' }}>Nenhuma assinatura identificada.</div>
          ) : (
            audit.technologies.map((t: TechMatch) => {
              const hasVulns = (t.vulnerabilities?.length || 0) > 0;
              return (
                <div key={t.name} style={{ backgroundColor: '#1e293b', padding: '0.625rem', borderRadius: '0.25rem', borderLeft: `3px solid ${hasVulns ? '#ef4444' : '#38bdf8'}` }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem' }}>
                        <Layers style={{ width: '0.875rem', height: '0.875rem', color: hasVulns ? '#ef4444' : '#38bdf8' }} />
                        <span style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#f8fafc' }}>{t.name}</span>
                      </div>
                      <div style={{ fontSize: '0.625rem', color: '#94a3b8', marginTop: '0.125rem' }}>{t.category}</div>
                    </div>
                    {t.version ? <span style={{ fontSize: '0.625rem', backgroundColor: '#0f172a', color: '#a5f3fc', padding: '0.125rem 0.375rem', borderRadius: '0.25rem', border: '1px solid #334155' }}>v{t.version}</span> : <Code style={{ width: '0.75rem', height: '0.75rem', color: '#64748b' }} />}
                  </div>
                </div>
              );
            })
          )}
        </div>
      ) : activeTab === 'security' ? (
        <div>
          <div style={{ backgroundColor: '#1e293b', padding: '0.75rem', borderRadius: '0.375rem', marginBottom: '0.625rem', display: 'flex', justifyContent: 'space-between', alignItems: 'center', border: '1px solid #334155' }}>
            <div><div style={{ fontSize: '0.625rem', color: '#94a3b8' }}>CONFORMIDADE HTTP</div><div style={{ fontSize: '1.25rem', fontWeight: 800 }}>{audit.report?.scorePercentage ?? 0}%</div></div>
            <div style={{ fontSize: '1.75rem', fontWeight: 900, color: getGradeColor(audit.report?.grade) }}>{audit.report?.grade ?? 'F'}</div>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {audit.report?.headers && Object.values(audit.report.headers).map((h) => (
              <div key={h.name} style={{ backgroundColor: '#1e293b', padding: '0.625rem', borderRadius: '0.25rem', borderLeft: `3px solid ${h.present ? '#10b981' : '#ef4444'}` }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span style={{ fontSize: '0.75rem', fontWeight: 700, color: '#f1f5f9' }}>{h.name}</span>
                  {h.present ? <ShieldCheck style={{ width: '0.875rem', height: '0.875rem', color: '#10b981' }} /> : <ShieldAlert style={{ width: '0.875rem', height: '0.875rem', color: '#ef4444' }} />}
                </div>
                <div style={{ fontSize: '0.625rem', color: '#94a3b8', marginTop: '0.25rem' }}>{h.description}</div>
              </div>
            ))}
          </div>
        </div>
      ) : activeTab === 'osint' ? (
        /* Painel OSINT */
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {!audit.ip ? (
            <div style={{ backgroundColor: '#1e293b', border: '1px solid #334155', padding: '1rem', borderRadius: '0.25rem', textAlign: 'center' }}>
              <Server style={{ width: '1.5rem', height: '1.5rem', color: '#64748b', margin: '0 auto 0.5rem' }} />
              <div style={{ fontSize: '0.75rem', color: '#cbd5e1', fontWeight: 700 }}>IP Não Intercetado</div>
              <div style={{ fontSize: '0.6875rem', color: '#94a3b8', marginTop: '0.25rem' }}>
                Atualize a página (F5) para capturar o IP da conexão.
              </div>
            </div>
          ) : loadingOsint ? (
            <div style={{ textAlign: 'center', padding: '2rem 0', color: '#94a3b8', fontSize: '0.75rem' }}>
              <Activity style={{ width: '1.25rem', height: '1.25rem', color: '#38bdf8', margin: '0 auto 0.5rem', animation: 'spin 1s linear infinite' }} />
              A consultar infraestrutura no Shodan...
            </div>
          ) : osintError ? (
            <div style={{ backgroundColor: '#450a0a', border: '1px solid #7f1d1d', padding: '0.75rem', borderRadius: '0.25rem', fontSize: '0.6875rem', color: '#fca5a5' }}>
              <div style={{ fontWeight: 700, marginBottom: '0.25rem' }}>{osintError}</div>
              {osintError.includes('não configurada') && (
                <button
                  onClick={() => setShowSettings(true)}
                  style={{ marginTop: '0.5rem', display: 'flex', alignItems: 'center', gap: '0.25rem', padding: '0.375rem 0.625rem', backgroundColor: '#dc2626', color: '#fff', border: 'none', borderRadius: '0.25rem', fontSize: '0.6875rem', fontWeight: 700, cursor: 'pointer' }}
                >
                  <Key style={{ width: '0.75rem', height: '0.75rem' }} />
                  Inserir Shodan API Key
                </button>
              )}
            </div>
          ) : audit.osint ? (
            <div style={{ backgroundColor: '#1e293b', padding: '0.75rem', borderRadius: '0.25rem', border: '1px solid #334155' }}>
              <div style={{ marginBottom: '0.75rem', borderBottom: '1px solid #334155', paddingBottom: '0.5rem' }}>
                <div style={{ fontSize: '0.625rem', color: '#94a3b8' }}>ORGANIZAÇÃO / ASN</div>
                <div style={{ fontSize: '0.8125rem', fontWeight: 700, color: '#f8fafc' }}>{audit.osint.org || audit.osint.isp || 'Desconhecido'}</div>
                <div style={{ fontSize: '0.6875rem', color: '#a855f7', marginTop: '0.125rem' }}>{audit.osint.asn}</div>
              </div>
              <div>
                <div style={{ fontSize: '0.625rem', color: '#94a3b8', marginBottom: '0.375rem' }}>PORTAS ABERTAS (WAN)</div>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.25rem' }}>
                  {audit.osint.ports?.map((p) => (
                    <span key={p} style={{ backgroundColor: '#0284c7', color: '#fff', padding: '0.125rem 0.375rem', borderRadius: '0.125rem', fontSize: '0.625rem', fontWeight: 700 }}>
                      {p}
                    </span>
                  ))}
                  {(!audit.osint.ports || audit.osint.ports.length === 0) && <span style={{ fontSize: '0.6875rem', color: '#64748b' }}>Nenhuma porta pública mapeada.</span>}
                </div>
              </div>
            </div>
          ) : (
            <div style={{ textAlign: 'center', padding: '1.5rem 0' }}>
              <button
                onClick={() => activeTabId && triggerOsintScan(audit.ip!, activeTabId)}
                style={{ padding: '0.5rem 1rem', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '0.25rem', fontSize: '0.6875rem', fontWeight: 700, cursor: 'pointer' }}
              >
                Consultar Shodan ({audit.ip})
              </button>
            </div>
          )}
        </div>
      ) : (
        /* Painel de Subdomínios (Certificate Transparency) */
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {loadingSubs ? (
            <div style={{ textAlign: 'center', padding: '2rem 0', color: '#94a3b8', fontSize: '0.75rem' }}>
              <Network style={{ width: '1.25rem', height: '1.25rem', color: '#38bdf8', margin: '0 auto 0.5rem', animation: 'spin 1s linear infinite' }} />
              A consultar Certificate Transparency (crt.sh)...
            </div>
          ) : !audit.subdomains || audit.subdomains.length === 0 ? (
            <div style={{ backgroundColor: '#1e293b', border: '1px solid #334155', padding: '1rem', borderRadius: '0.25rem', textAlign: 'center' }}>
              <Network style={{ width: '1.5rem', height: '1.5rem', color: '#64748b', margin: '0 auto 0.5rem' }} />
              <div style={{ fontSize: '0.75rem', color: '#cbd5e1', fontWeight: 700 }}>Nenhum Subdomínio Encontrado</div>
              <div style={{ fontSize: '0.6875rem', color: '#94a3b8', marginTop: '0.25rem' }}>
                Clique no botão abaixo para forçar a consulta de CT Logs para o domínio raiz.
              </div>
              <button
                onClick={() => activeTabId && triggerSubdomainScan(new URL(audit.url).hostname, activeTabId)}
                style={{ marginTop: '0.75rem', padding: '0.375rem 0.75rem', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '0.25rem', fontSize: '0.6875rem', fontWeight: 700, cursor: 'pointer' }}
              >
                Buscar Subdomínios
              </button>
            </div>
          ) : (
            <div>
              <div style={{ fontSize: '0.625rem', color: '#94a3b8', marginBottom: '0.375rem' }}>
                DOMÍNIO RAIZ: <span style={{ color: '#38bdf8', fontWeight: 700 }}>{getRootDomainFromUrl(audit.url)}</span>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.25rem', maxHeight: '350px', overflowY: 'auto' }}>
                {audit.subdomains.map((sub) => (
                  <div
                    key={sub}
                    style={{
                      backgroundColor: '#1e293b',
                      padding: '0.375rem 0.5rem',
                      borderRadius: '0.25rem',
                      borderLeft: '2px solid #0284c7',
                      fontSize: '0.6875rem',
                      color: '#f8fafc',
                      wordBreak: 'break-all'
                    }}
                  >
                    {sub}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

ReactDOM.createRoot(document.getElementById('root')!).render(<React.StrictMode><App /></React.StrictMode>);