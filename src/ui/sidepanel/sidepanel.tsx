import React, { useCallback, useEffect, useRef, useState } from 'react';
import ReactDOM from 'react-dom/client';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  RefreshCw,
  Globe,
  Radio,
  Server,
  Cpu,
  Layers,
  Code,
  Settings,
  X,
  Activity,
  Key,
  Network,
  Radar,
  History,
  Download
} from 'lucide-react';
import type { TechMatch } from '../../core/engines/tech-fingerprint';
import type { ShodanHostData } from '../../core/services/shodan-client';
import { ConfigManager } from '../../core/services/config-manager';
import { ReportExporter } from '../../core/services/report-exporter';
import { TargetValidator } from '../../core/utils/target-validator';
import type {
  ActionResponse,
  BridgeRunResult,
  BridgeStatusReport,
  JsEndpointsReport,
  LocalBridgePresetId,
  PublicFilesReport,
  ScopeAuthorization,
  SurfaceReport,
  TabAuditState
} from '../../core/types/audit';
import { createEmptyTabSlice, useAuditStore } from './store/useAuditStore';
import { ReconTab } from './components/recon/ReconTab';
import { CookieSecuritySection } from './components/CookieSecuritySection';
import { AuditLogModal } from './components/AuditLogModal';
import {
  buildSafeExportFilename,
  triggerReportDownload,
  type ExportFormat
} from './utils/download-report';

const App: React.FC = () => {
  const activeTabId = useAuditStore((s) => s.activeTabId);
  const activeSection = useAuditStore((s) => s.activeSection);
  const setActiveSection = useAuditStore((s) => s.setActiveSection);
  const slice = useAuditStore((s) => (s.activeTabId !== null ? s.byTabId[s.activeTabId] : undefined));

  const audit = slice?.audit ?? null;
  const loading = slice?.loadingAudit ?? (activeTabId === null);
  const loadingOsint = slice?.loadingOsint ?? false;
  const osintError = slice?.osintError ?? null;
  const loadingSubs = slice?.loadingSubs ?? false;

  const activeTabIdRef = useRef<number | null>(activeTabId);
  const activeSectionRef = useRef(activeSection);

  useEffect(() => {
    activeTabIdRef.current = activeTabId;
  }, [activeTabId]);

  useEffect(() => {
    activeSectionRef.current = activeSection;
  }, [activeSection]);

  // Estado Configurações e Modais
  const [showSettings, setShowSettings] = useState(false);
  const [showAuditLog, setShowAuditLog] = useState(false);
  const [shodanKeyInput, setShodanKeyInput] = useState('');
  const [bridgeEnabledInput, setBridgeEnabledInput] = useState(false);
  const [bridgePortInput, setBridgePortInput] = useState('8765');
  const [bridgeTokenInput, setBridgeTokenInput] = useState('');
  const [bridgeConfigError, setBridgeConfigError] = useState<string | null>(null);
  const [bridgeStatus, setBridgeStatus] = useState<BridgeStatusReport | null>(null);
  const [loadingBridgeStatus, setLoadingBridgeStatus] = useState(false);
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const refreshBridgeStatus = useCallback(() => {
    setLoadingBridgeStatus(true);
    chrome.runtime.sendMessage(
      { type: 'GET_BRIDGE_STATUS' },
      (res: ActionResponse<BridgeStatusReport> | undefined) => {
        setLoadingBridgeStatus(false);
        if (chrome.runtime.lastError || !res || !res.ok || !res.data) {
          setBridgeStatus({
            enabled: false,
            configured: false,
            online: false,
            host: '127.0.0.1',
            port: 0,
            checkedAt: Date.now(),
            error: res?.error || 'Falha ao consultar status da Ponte Local.'
          });
          return;
        }
        setBridgeStatus(res.data);
      }
    );
  }, []);

  useEffect(() => {
    ConfigManager.getShodanKey().then((key) => {
      if (key) setShodanKeyInput(key);
    });
    ConfigManager.getLocalBridgeConfig().then((cfg) => {
      setBridgeEnabledInput(cfg.enabled);
      setBridgePortInput(cfg.port > 0 ? String(cfg.port) : '8765');
      setBridgeTokenInput(cfg.token ?? '');
    });
  }, []);

  const triggerOsintScan = useCallback((ip: string, tabId: number, expectedOrigin: string) => {
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingOsint', true);
    store.setTabError(tabId, 'osintError', null);

    chrome.runtime.sendMessage(
      { type: 'FETCH_OSINT', ip, tabId, expectedOrigin },
      (response: (ShodanHostData & { stale?: boolean }) | undefined) => {
        const s = useAuditStore.getState();
        if (!response || response.stale) {
          s.setTabLoading(tabId, 'loadingOsint', false);
          return;
        }
        const currentAudit = s.byTabId[tabId]?.audit;
        if (!currentAudit || currentAudit.origin !== expectedOrigin) {
          s.setTabLoading(tabId, 'loadingOsint', false);
          return;
        }
        if (response.error) {
          s.setTabError(tabId, 'osintError', response.error);
        } else {
          s.patchTabOsint(tabId, expectedOrigin, response);
        }
        s.setTabLoading(tabId, 'loadingOsint', false);
      }
    );
  }, []);

  const triggerSubdomainScan = useCallback((hostname: string, tabId: number, expectedOrigin: string) => {
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingSubs', true);

    chrome.runtime.sendMessage(
      { type: 'FETCH_SUBDOMAINS', hostname, tabId, expectedOrigin },
      (res: { subdomains?: string[]; rootDomain?: string; stale?: boolean } | undefined) => {
        const s = useAuditStore.getState();
        if (!res || res.stale) {
          s.setTabLoading(tabId, 'loadingSubs', false);
          return;
        }
        if (Array.isArray(res.subdomains)) {
          s.patchTabSubdomains(tabId, expectedOrigin, res.subdomains);
        }
        s.setTabLoading(tabId, 'loadingSubs', false);
      }
    );
  }, []);

  const requestActiveTabAudit = useCallback(
    (forceExtract = false) => {
      chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
        const currentTab = tabs[0];
        const tabId = currentTab?.id;
        const store = useAuditStore.getState();

        if (typeof tabId !== 'number') {
          store.setActiveTabId(null);
          return;
        }

        store.setActiveTabId(tabId);
        const seq = store.beginRequest(tabId);
        const msgType = forceExtract ? 'FORCE_EXTRACT' : 'GET_TAB_AUDIT';

        chrome.runtime.sendMessage({ type: msgType, tabId }, (response: TabAuditState | null) => {
          const s = useAuditStore.getState();
          s.setTabAudit(tabId, seq, response ?? null);

          if (!response || seq < (s.byTabId[tabId]?.requestSeq ?? 0)) {
            return;
          }

          if (response.ip && activeSectionRef.current === 'osint' && !response.osint && response.origin) {
            triggerOsintScan(response.ip, tabId, response.origin);
          }
          if (response.url && activeSectionRef.current === 'subs' && !response.subdomains && response.origin) {
            const parsed = TargetValidator.parseTarget(response.url);
            if (parsed) {
              triggerSubdomainScan(parsed.hostname, tabId, response.origin);
            }
          }
        });
      });
    },
    [triggerOsintScan, triggerSubdomainScan]
  );

  const saveSettings = async () => {
    setBridgeConfigError(null);
    const parsedPort = Number.parseInt(bridgePortInput.trim(), 10);
    const trimmedToken = bridgeTokenInput.trim();

    if (bridgeEnabledInput) {
      if (!Number.isInteger(parsedPort) || parsedPort < 1024 || parsedPort > 65535) {
        setBridgeConfigError('Informe uma porta válida entre 1024 e 65535.');
        return;
      }
      if (!trimmedToken) {
        setBridgeConfigError('Informe o token X-Panoptes-Token exibido no terminal da Ponte Local.');
        return;
      }
    }

    const safePort =
      Number.isInteger(parsedPort) && parsedPort >= 1024 && parsedPort <= 65535 ? parsedPort : 0;

    await ConfigManager.setShodanKey(shodanKeyInput.trim());
    await ConfigManager.setLocalBridgeConfig({
      enabled: bridgeEnabledInput,
      host: '127.0.0.1',
      port: bridgeEnabledInput ? parsedPort : safePort,
      token: trimmedToken
    });
    refreshBridgeStatus();
    setShowSettings(false);
    if (audit?.ip && activeTabId !== null && audit.origin) {
      triggerOsintScan(audit.ip, activeTabId, audit.origin);
    }
  };

  useEffect(() => {
    requestActiveTabAudit(true);

    const onTabActivated = () => {
      requestActiveTabAudit(true);
    };

    const onTabUpdated = (tabId: number, changeInfo: { status?: string }) => {
      if (tabId !== activeTabIdRef.current) return;
      if (changeInfo.status === 'complete') {
        requestActiveTabAudit(true);
      }
    };

    const onTabRemoved = (tabId: number) => {
      useAuditStore.getState().removeTab(tabId);
    };

    chrome.tabs.onActivated.addListener(onTabActivated);
    chrome.tabs.onUpdated.addListener(onTabUpdated);
    chrome.tabs.onRemoved.addListener(onTabRemoved);

    return () => {
      chrome.tabs.onActivated.removeListener(onTabActivated);
      chrome.tabs.onUpdated.removeListener(onTabUpdated);
      chrome.tabs.onRemoved.removeListener(onTabRemoved);
    };
  }, [requestActiveTabAudit]);

  useEffect(() => {
    if (
      activeSection === 'osint' &&
      audit?.ip &&
      audit.origin &&
      activeTabId !== null &&
      !audit.osint &&
      !loadingOsint &&
      !osintError
    ) {
      triggerOsintScan(audit.ip, activeTabId, audit.origin);
    } else if (
      activeSection === 'subs' &&
      audit?.url &&
      audit.origin &&
      activeTabId !== null &&
      !audit.subdomains &&
      !loadingSubs
    ) {
      const parsed = TargetValidator.parseTarget(audit.url);
      if (parsed) {
        triggerSubdomainScan(parsed.hostname, activeTabId, audit.origin);
      }
    }
  }, [
    activeSection,
    audit?.ip,
    audit?.url,
    audit?.origin,
    audit?.osint,
    audit?.subdomains,
    activeTabId,
    loadingOsint,
    osintError,
    loadingSubs,
    triggerOsintScan,
    triggerSubdomainScan
  ]);

  const handleConfirmScope = useCallback((expectedOrigin: string, ticketRef?: string) => {
    const tabId = activeTabIdRef.current;
    if (tabId === null) return;
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingScope', true);
    store.setTabError(tabId, 'scopeError', null);

    chrome.runtime.sendMessage(
      { type: 'CONFIRM_SCOPE', tabId, expectedOrigin, ticketRef },
      (res: ActionResponse<ScopeAuthorization> | undefined) => {
        const s = useAuditStore.getState();
        s.setTabLoading(tabId, 'loadingScope', false);
        if (!res || res.stale) return;
        if (!res.ok || !res.data) {
          s.setTabError(tabId, 'scopeError', res.error || 'Falha ao confirmar escopo.');
          return;
        }
        const auth = res.data;
        s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
          origin: expectedOrigin,
          scope: auth,
          surface: prev?.surface,
          jsEndpoints: prev?.jsEndpoints,
          publicFiles: prev?.publicFiles,
          bridgeResults: prev?.bridgeResults,
          lastUpdated: Date.now()
        }));
      }
    );
  }, []);

  const handleRevokeScope = useCallback((expectedOrigin: string) => {
    const tabId = activeTabIdRef.current;
    if (tabId === null) return;
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingScope', true);
    store.setTabError(tabId, 'scopeError', null);

    chrome.runtime.sendMessage(
      { type: 'REVOKE_SCOPE', tabId, expectedOrigin },
      (res: ActionResponse<null> | undefined) => {
        const s = useAuditStore.getState();
        s.setTabLoading(tabId, 'loadingScope', false);
        if (!res || res.stale) return;
        s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
          origin: expectedOrigin,
          scope: null,
          surface: prev?.surface,
          jsEndpoints: prev?.jsEndpoints,
          publicFiles: prev?.publicFiles,
          bridgeResults: prev?.bridgeResults,
          lastUpdated: Date.now()
        }));
      }
    );
  }, []);

  const handleRunSurface = useCallback((expectedOrigin: string) => {
    const tabId = activeTabIdRef.current;
    if (tabId === null) return;
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingSurface', true);
    store.setTabError(tabId, 'surfaceError', null);

    chrome.runtime.sendMessage(
      { type: 'RUN_SURFACE_EXTRACT', tabId, expectedOrigin },
      (res: ActionResponse<SurfaceReport> | undefined) => {
        const s = useAuditStore.getState();
        s.setTabLoading(tabId, 'loadingSurface', false);
        if (!res || res.stale) return;
        if (!res.ok || !res.data) {
          s.setTabError(tabId, 'surfaceError', res.error || 'Falha ao extrair superfície do DOM.');
          return;
        }
        const report = res.data;
        s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
          origin: expectedOrigin,
          scope: prev?.scope ?? null,
          surface: report,
          jsEndpoints: prev?.jsEndpoints,
          publicFiles: prev?.publicFiles,
          bridgeResults: prev?.bridgeResults,
          lastUpdated: Date.now()
        }));
      }
    );
  }, []);

  const handleRunJsEndpoints = useCallback((expectedOrigin: string) => {
    const tabId = activeTabIdRef.current;
    if (tabId === null) return;
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingJsEndpoints', true);
    store.setTabError(tabId, 'jsEndpointsError', null);

    chrome.runtime.sendMessage(
      { type: 'RUN_JS_ENDPOINTS', tabId, expectedOrigin },
      (res: ActionResponse<JsEndpointsReport> | undefined) => {
        const s = useAuditStore.getState();
        s.setTabLoading(tabId, 'loadingJsEndpoints', false);
        if (!res || res.stale) return;
        if (res.requiresScope) {
          s.setTabError(tabId, 'jsEndpointsError', res.error || 'Confirme o escopo autorizado acima.');
          s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
            origin: expectedOrigin,
            scope: null,
            surface: prev?.surface,
            jsEndpoints: prev?.jsEndpoints,
            publicFiles: prev?.publicFiles,
            lastUpdated: Date.now()
          }));
          return;
        }
        if (!res.ok || !res.data) {
          s.setTabError(tabId, 'jsEndpointsError', res.error || 'Falha ao mapear endpoints JS.');
          return;
        }
        const report = res.data;
        s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
          origin: expectedOrigin,
          scope: prev?.scope ?? null,
          surface: prev?.surface,
          jsEndpoints: report,
          publicFiles: prev?.publicFiles,
          bridgeResults: prev?.bridgeResults,
          lastUpdated: Date.now()
        }));
      }
    );
  }, []);

  const handleRunBridgePreset = useCallback((expectedOrigin: string, presetId: LocalBridgePresetId) => {
    const tabId = activeTabIdRef.current;
    if (tabId === null) return;
    const store = useAuditStore.getState();
    store.setTabBridgeLoading(tabId, presetId);
    store.setTabError(tabId, 'bridgeError', null);

    chrome.runtime.sendMessage(
      { type: 'RUN_BRIDGE_PRESET', tabId, expectedOrigin, presetId },
      (res: ActionResponse<BridgeRunResult> | undefined) => {
        const s = useAuditStore.getState();
        s.setTabBridgeLoading(tabId, null);
        if (!res || res.stale) return;
        if (res.requiresScope) {
          s.setTabError(tabId, 'bridgeError', res.error || 'Confirme o escopo autorizado acima.');
          s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
            origin: expectedOrigin,
            scope: null,
            surface: prev?.surface,
            jsEndpoints: prev?.jsEndpoints,
            publicFiles: prev?.publicFiles,
            bridgeResults: prev?.bridgeResults,
            lastUpdated: Date.now()
          }));
          return;
        }
        if (!res.ok || !res.data) {
          s.setTabError(tabId, 'bridgeError', res.error || 'Falha ao executar preset na Ponte Local.');
          return;
        }
        const runResult = res.data;
        s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
          origin: expectedOrigin,
          scope: prev?.scope ?? null,
          surface: prev?.surface,
          jsEndpoints: prev?.jsEndpoints,
          publicFiles: prev?.publicFiles,
          bridgeResults: {
            ...(prev?.bridgeResults ?? {}),
            [presetId]: runResult
          },
          lastUpdated: Date.now()
        }));
      }
    );
  }, []);

  const handleCheckPublicFiles = useCallback((expectedOrigin: string) => {
    const tabId = activeTabIdRef.current;
    if (tabId === null) return;
    const store = useAuditStore.getState();
    store.setTabLoading(tabId, 'loadingPublicFiles', true);
    store.setTabError(tabId, 'publicFilesError', null);

    chrome.runtime.sendMessage(
      { type: 'CHECK_PUBLIC_FILES', tabId, expectedOrigin },
      (res: ActionResponse<PublicFilesReport> | undefined) => {
        const s = useAuditStore.getState();
        s.setTabLoading(tabId, 'loadingPublicFiles', false);
        if (!res || res.stale) return;
        if (res.requiresScope) {
          s.setTabError(tabId, 'publicFilesError', res.error || 'Confirme o escopo autorizado acima.');
          s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
            origin: expectedOrigin,
            scope: null,
            surface: prev?.surface,
            jsEndpoints: prev?.jsEndpoints,
            publicFiles: prev?.publicFiles,
            lastUpdated: Date.now()
          }));
          return;
        }
        if (!res.ok || !res.data) {
          s.setTabError(tabId, 'publicFilesError', res.error || 'Falha ao consultar arquivos públicos.');
          return;
        }
        const report = res.data;
        s.patchTabRecon(tabId, expectedOrigin, (prev) => ({
          origin: expectedOrigin,
          scope: prev?.scope ?? null,
          surface: prev?.surface,
          jsEndpoints: prev?.jsEndpoints,
          publicFiles: report,
          bridgeResults: prev?.bridgeResults,
          lastUpdated: Date.now()
        }));
      }
    );
  }, []);

  const getGradeColor = (grade?: string) => {
    switch (grade) {
      case 'A+':
      case 'A':
        return '#10b981';
      case 'B':
        return '#06b6d4';
      case 'C':
        return '#eab308';
      case 'D':
        return '#f97316';
      default:
        return '#ef4444';
    }
  };

  const parsedTarget = audit?.url ? TargetValidator.parseTarget(audit.url) : null;
  const hostnameLabel = parsedTarget?.hostname || audit?.url || '';
  const rootDomainLabel = parsedTarget?.rootDomain || hostnameLabel;
  const currentSlice = activeTabId !== null ? (slice ?? createEmptyTabSlice(activeTabId)) : null;

  const handleExport = (format: ExportFormat) => {
    if (!audit) return;
    setExportError(null);
    try {
      const content =
        format === 'json' ? ReportExporter.toJson(audit) : ReportExporter.toMarkdown(audit);
      const filename = buildSafeExportFilename(hostnameLabel, format);
      triggerReportDownload(content, filename, format);
      setExportStatus(`Exportado (${format.toUpperCase()})!`);
      window.setTimeout(() => {
        setExportStatus(null);
      }, 2000);
    } catch {
      setExportError(`Falha ao exportar relatório ${format.toUpperCase()}.`);
    }
  };

  const navButtonStyle = (isActive: boolean): React.CSSProperties => ({
    flex: 1,
    minWidth: 0,
    padding: '0.4375rem 0.125rem',
    backgroundColor: isActive ? '#0284c7' : '#1e293b',
    color: isActive ? '#ffffff' : '#94a3b8',
    border: 'none',
    borderRadius: '0.25rem',
    cursor: 'pointer',
    fontSize: '0.5rem',
    fontWeight: 700,
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '0.125rem',
    whiteSpace: 'nowrap',
    overflow: 'hidden'
  });

  return (
    <div style={{ width: '420px', minHeight: '480px', maxHeight: '580px', overflowY: 'auto', overflowX: 'hidden', padding: '0.875rem', fontFamily: 'monospace', color: '#f8fafc', boxSizing: 'border-box' }}>
      {/* Cabeçalho */}
      <header style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid #334155', paddingBottom: '0.625rem', marginBottom: '0.75rem' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <Shield style={{ width: '1.25rem', height: '1.25rem', color: '#22d3ee' }} />
          <span style={{ fontWeight: 800, letterSpacing: '0.08em', fontSize: '1rem' }}>PANOPTES</span>
        </div>
        <div style={{ display: 'flex', gap: '0.375rem' }}>
          <button onClick={() => setShowAuditLog(true)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', padding: '0.25rem' }} title="Audit Log Local">
            <History style={{ width: '0.875rem', height: '0.875rem' }} />
          </button>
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
        <div style={{ position: 'fixed', top: 0, left: 0, right: 0, bottom: 0, backgroundColor: 'rgba(15, 23, 42, 0.9)', zIndex: 50, display: 'flex', alignItems: 'center', justifyContent: 'center', padding: '0.75rem', boxSizing: 'border-box' }}>
          <div style={{ backgroundColor: '#1e293b', border: '1px solid #334155', borderRadius: '0.375rem', padding: '0.875rem', width: '100%', maxHeight: '530px', overflowY: 'auto', boxSizing: 'border-box' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1rem' }}>
              <span style={{ fontWeight: 700, fontSize: '0.875rem' }}>Configurações</span>
              <button onClick={() => setShowSettings(false)} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer' }}>
                <X style={{ width: '1rem', height: '1rem' }} />
              </button>
            </div>
            <div style={{ marginBottom: '1rem' }}>
              <label style={{ display: 'block', fontSize: '0.6875rem', color: '#94a3b8', marginBottom: '0.25rem' }}>Shodan API Key (BYOK)</label>
              <input
                type="password"
                value={shodanKeyInput}
                onChange={(e) => setShodanKeyInput(e.target.value)}
                style={{ width: '100%', padding: '0.5rem', backgroundColor: '#0f172a', border: '1px solid #334155', color: '#f8fafc', borderRadius: '0.25rem', fontFamily: 'monospace', fontSize: '0.75rem', boxSizing: 'border-box' }}
                placeholder="Insira a sua chave do Shodan..."
              />
            </div>

            <div style={{ borderTop: '1px solid #334155', paddingTop: '0.75rem', marginBottom: '0.75rem' }}>
              <div style={{ fontSize: '0.6875rem', fontWeight: 700, color: '#f8fafc', marginBottom: '0.25rem' }}>
                Ponte Local Opcional (127.0.0.1)
              </div>
              <div style={{ fontSize: '0.5625rem', color: '#94a3b8', marginBottom: '0.5rem', lineHeight: 1.4 }}>
                Desligada por padrão. O token fica apenas em <code>chrome.storage.local</code> e nunca é exportado.
              </div>
              <label style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', fontSize: '0.6875rem', color: '#cbd5e1', marginBottom: '0.5rem', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={bridgeEnabledInput}
                  onChange={(e) => {
                    setBridgeEnabledInput(e.target.checked);
                    setBridgeConfigError(null);
                  }}
                />
                Ativar Ponte Local (127.0.0.1)
              </label>

              <div style={{ marginBottom: '0.5rem' }}>
                <label style={{ display: 'block', fontSize: '0.625rem', color: '#94a3b8', marginBottom: '0.25rem' }}>
                  Porta (1024–65535)
                </label>
                <input
                  type="number"
                  min={1024}
                  max={65535}
                  disabled={!bridgeEnabledInput}
                  value={bridgePortInput}
                  onChange={(e) => {
                    setBridgePortInput(e.target.value);
                    setBridgeConfigError(null);
                  }}
                  style={{ width: '100%', padding: '0.4375rem', backgroundColor: '#0f172a', border: '1px solid #334155', color: bridgeEnabledInput ? '#f8fafc' : '#64748b', borderRadius: '0.25rem', fontFamily: 'monospace', fontSize: '0.75rem', boxSizing: 'border-box' }}
                  placeholder="8765"
                />
              </div>

              <div style={{ marginBottom: '0.5rem' }}>
                <label style={{ display: 'block', fontSize: '0.625rem', color: '#94a3b8', marginBottom: '0.25rem' }}>
                  Token (X-Panoptes-Token)
                </label>
                <input
                  type="password"
                  disabled={!bridgeEnabledInput}
                  value={bridgeTokenInput}
                  onChange={(e) => {
                    setBridgeTokenInput(e.target.value);
                    setBridgeConfigError(null);
                  }}
                  style={{ width: '100%', padding: '0.4375rem', backgroundColor: '#0f172a', border: '1px solid #334155', color: bridgeEnabledInput ? '#f8fafc' : '#64748b', borderRadius: '0.25rem', fontFamily: 'monospace', fontSize: '0.75rem', boxSizing: 'border-box' }}
                  placeholder="Cole o token exibido no terminal..."
                />
              </div>

              {bridgeConfigError && (
                <div style={{ backgroundColor: '#450a0a', border: '1px solid #7f1d1d', borderRadius: '0.25rem', padding: '0.375rem 0.5rem', fontSize: '0.625rem', color: '#fca5a5', marginBottom: '0.5rem' }}>
                  {bridgeConfigError}
                </div>
              )}
            </div>

            <button onClick={saveSettings} style={{ width: '100%', padding: '0.5rem', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '0.25rem', fontWeight: 700, cursor: 'pointer', fontSize: '0.75rem' }}>
              Guardar Configurações
            </button>
          </div>
        </div>
      )}

      {/* Modal de Audit Log Local */}
      {showAuditLog && (
        <AuditLogModal
          currentOrigin={audit?.origin}
          onClose={() => setShowAuditLog(false)}
        />
      )}

      {/* Card de Identificação de Domínio e IP */}
      {audit && (
        <div style={{ backgroundColor: '#1e293b', padding: '0.625rem', borderRadius: '0.375rem', marginBottom: '0.75rem', border: '1px solid #334155', fontSize: '0.6875rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '0.375rem' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.375rem', color: '#38bdf8', minWidth: 0 }}>
              <Globe style={{ width: '0.75rem', height: '0.75rem', flexShrink: 0 }} />
              <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontWeight: 700 }}>
                {hostnameLabel}
              </span>
            </div>
            <div style={{ display: 'flex', gap: '0.25rem', flexShrink: 0 }}>
              <button
                type="button"
                onClick={() => handleExport('json')}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.1875rem',
                  padding: '0.1875rem 0.375rem',
                  backgroundColor: '#0f172a',
                  color: '#cbd5e1',
                  border: '1px solid #334155',
                  borderRadius: '0.25rem',
                  fontSize: '0.5625rem',
                  fontWeight: 700,
                  cursor: 'pointer'
                }}
                title="Exportar relatório em JSON"
              >
                <Download style={{ width: '0.625rem', height: '0.625rem' }} />
                JSON
              </button>
              <button
                type="button"
                onClick={() => handleExport('md')}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.1875rem',
                  padding: '0.1875rem 0.375rem',
                  backgroundColor: '#0f172a',
                  color: '#cbd5e1',
                  border: '1px solid #334155',
                  borderRadius: '0.25rem',
                  fontSize: '0.5625rem',
                  fontWeight: 700,
                  cursor: 'pointer'
                }}
                title="Exportar relatório em Markdown"
              >
                <Download style={{ width: '0.625rem', height: '0.625rem' }} />
                MD
              </button>
            </div>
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
          {exportStatus && (
            <div style={{ color: '#10b981', fontSize: '0.5625rem', marginTop: '0.25rem', fontWeight: 700 }}>
              {exportStatus}
            </div>
          )}
          {exportError && (
            <div style={{ color: '#fca5a5', fontSize: '0.5625rem', marginTop: '0.25rem' }}>
              {exportError}
            </div>
          )}
        </div>
      )}

      {/* Navegação por Separadores (5 abas) */}
      <nav style={{ display: 'flex', gap: '0.25rem', marginBottom: '0.75rem' }}>
        <button onClick={() => setActiveSection('tech')} style={navButtonStyle(activeSection === 'tech')}>
          <Cpu style={{ width: '0.625rem', height: '0.625rem', flexShrink: 0 }} />
          TECHS
        </button>
        <button onClick={() => setActiveSection('security')} style={navButtonStyle(activeSection === 'security')}>
          <Shield style={{ width: '0.625rem', height: '0.625rem', flexShrink: 0 }} />
          HDRS
        </button>
        <button onClick={() => setActiveSection('osint')} style={navButtonStyle(activeSection === 'osint')}>
          <Activity style={{ width: '0.625rem', height: '0.625rem', flexShrink: 0 }} />
          OSINT
        </button>
        <button onClick={() => setActiveSection('subs')} style={navButtonStyle(activeSection === 'subs')}>
          <Network style={{ width: '0.625rem', height: '0.625rem', flexShrink: 0 }} />
          SUBS({audit?.subdomains?.length ?? 0})
        </button>
        <button onClick={() => setActiveSection('recon')} style={navButtonStyle(activeSection === 'recon')}>
          <Radar style={{ width: '0.625rem', height: '0.625rem', flexShrink: 0 }} />
          RECON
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
      ) : activeSection === 'tech' ? (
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
      ) : activeSection === 'security' ? (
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
          <CookieSecuritySection report={audit.cookieSecurity} />
        </div>
      ) : activeSection === 'osint' ? (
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
              <Activity style={{ width: '1.25rem', height: '1.25rem', color: '#38bdf8', margin: '0 auto 0.5rem' }} />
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
                onClick={() => activeTabId !== null && audit.origin && triggerOsintScan(audit.ip!, activeTabId, audit.origin)}
                style={{ padding: '0.5rem 1rem', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '0.25rem', fontSize: '0.6875rem', fontWeight: 700, cursor: 'pointer' }}
              >
                Consultar Shodan ({audit.ip})
              </button>
            </div>
          )}
        </div>
      ) : activeSection === 'subs' ? (
        /* Painel de Subdomínios (Certificate Transparency) */
        <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
          {loadingSubs ? (
            <div style={{ textAlign: 'center', padding: '2rem 0', color: '#94a3b8', fontSize: '0.75rem' }}>
              <Network style={{ width: '1.25rem', height: '1.25rem', color: '#38bdf8', margin: '0 auto 0.5rem' }} />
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
                onClick={() => activeTabId !== null && parsedTarget && audit.origin && triggerSubdomainScan(parsedTarget.hostname, activeTabId, audit.origin)}
                style={{ marginTop: '0.75rem', padding: '0.375rem 0.75rem', backgroundColor: '#0284c7', color: '#fff', border: 'none', borderRadius: '0.25rem', fontSize: '0.6875rem', fontWeight: 700, cursor: 'pointer' }}
              >
                Buscar Subdomínios
              </button>
            </div>
          ) : (
            <div>
              <div style={{ fontSize: '0.625rem', color: '#94a3b8', marginBottom: '0.375rem' }}>
                DOMÍNIO RAIZ: <span style={{ color: '#38bdf8', fontWeight: 700 }}>{rootDomainLabel}</span>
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
      ) : activeTabId !== null && currentSlice ? (
        <ReconTab
          tabId={activeTabId}
          audit={audit}
          slice={currentSlice}
          onConfirmScope={handleConfirmScope}
          onRevokeScope={handleRevokeScope}
          onRunSurface={handleRunSurface}
          onRunJsEndpoints={handleRunJsEndpoints}
          onCheckPublicFiles={handleCheckPublicFiles}
          bridgeStatus={bridgeStatus}
          loadingBridgeStatus={loadingBridgeStatus}
          onRefreshBridgeStatus={refreshBridgeStatus}
          onRunBridgePreset={handleRunBridgePreset}
          onOpenSettings={() => setShowSettings(true)}
        />
      ) : null}
    </div>
  );
};

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
