import React, { useEffect, useMemo, useState } from 'react';
import { Ban, FolderSearch, FileText, Globe, Terminal } from 'lucide-react';
import { TargetValidator } from '../../../../core/utils/target-validator';
import { DorksGenerator } from '../../../../core/services/dorks-generator';
import type { BridgeStatusReport, LocalBridgePresetId, TabAuditState } from '../../../../core/types/audit';
import type { TabPanelSlice } from '../../store/useAuditStore';
import { ScopeGuardBanner } from './ScopeGuardBanner';
import { SurfaceSection } from './SurfaceSection';
import { PublicFilesSection } from './PublicFilesSection';
import { DorksSection } from './DorksSection';
import { LocalBridgeSection } from './LocalBridgeSection';

interface ReconTabProps {
  tabId: number;
  audit: TabAuditState;
  slice: TabPanelSlice;
  onConfirmScope: (origin: string, ticketRef?: string) => void;
  onRevokeScope: (origin: string) => void;
  onRunSurface: (origin: string) => void;
  onRunJsEndpoints: (origin: string) => void;
  onCheckPublicFiles: (origin: string) => void;
  bridgeStatus: BridgeStatusReport | null;
  loadingBridgeStatus: boolean;
  onRefreshBridgeStatus: () => void;
  onRunBridgePreset: (origin: string, presetId: LocalBridgePresetId) => void;
  onOpenSettings: () => void;
}

type ReconSubTab = 'surface' | 'files' | 'dorks' | 'bridge';

export const ReconTab: React.FC<ReconTabProps> = ({
  tabId,
  audit,
  slice,
  onConfirmScope,
  onRevokeScope,
  onRunSurface,
  onRunJsEndpoints,
  onCheckPublicFiles,
  bridgeStatus,
  loadingBridgeStatus,
  onRefreshBridgeStatus,
  onRunBridgePreset,
  onOpenSettings
}) => {
  const [subTab, setSubTab] = useState<ReconSubTab>('surface');
  const [highlightScope, setHighlightScope] = useState(false);

  const target = useMemo(() => TargetValidator.parseTarget(audit.url), [audit.url]);

  const dorksBundle = useMemo(() => {
    if (!target) return null;
    return DorksGenerator.generate(target, audit.ip);
  }, [target, audit.ip]);

  const recon =
    target && audit.recon && audit.recon.origin === target.origin ? audit.recon : undefined;

  const validScope =
    target &&
    recon?.scope &&
    recon.scope.tabId === tabId &&
    recon.scope.origin === target.origin &&
    recon.scope.expiresAt > Date.now()
      ? recon.scope
      : null;

  useEffect(() => {
    if (validScope) {
      setHighlightScope(false);
    }
  }, [validScope]);

  useEffect(() => {
    setHighlightScope(false);
  }, [tabId, target?.origin]);

  useEffect(() => {
    if (subTab === 'bridge') {
      onRefreshBridgeStatus();
    }
  }, [subTab, onRefreshBridgeStatus]);

  if (!target || !dorksBundle) {
    return (
      <div
        style={{
          backgroundColor: '#1e293b',
          border: '1px solid #334155',
          borderRadius: '0.375rem',
          padding: '1.25rem',
          textAlign: 'center',
          color: '#94a3b8',
          fontSize: '0.6875rem',
          lineHeight: 1.5
        }}
      >
        <Ban style={{ width: '1.5rem', height: '1.5rem', color: '#64748b', margin: '0 auto 0.5rem' }} />
        <div style={{ fontWeight: 700, color: '#cbd5e1', marginBottom: '0.25rem' }}>
          Página não auditável
        </div>
        <div>
          A aba <code>RECON</code> suporta apenas URLs <code>http://</code> e <code>https://</code>.
        </div>
      </div>
    );
  }

  return (
    <div>
      <ScopeGuardBanner
        tabId={tabId}
        target={target}
        observedIp={audit.ip}
        scope={validScope}
        loading={slice.loadingScope}
        error={slice.scopeError}
        highlighted={highlightScope}
        onConfirm={(ticketRef) => onConfirmScope(target.origin, ticketRef)}
        onRevoke={() => onRevokeScope(target.origin)}
      />

      {/* Sub-abas internas da aba RECON */}
      <div style={{ display: 'flex', gap: '0.25rem', marginBottom: '0.625rem' }}>
        <button
          type="button"
          onClick={() => setSubTab('surface')}
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.25rem',
            padding: '0.375rem 0.25rem',
            backgroundColor: subTab === 'surface' ? '#0284c7' : '#1e293b',
            color: subTab === 'surface' ? '#fff' : '#94a3b8',
            border: '1px solid #334155',
            borderRadius: '0.25rem',
            fontSize: '0.625rem',
            fontWeight: 700,
            cursor: 'pointer'
          }}
        >
          <FolderSearch style={{ width: '0.6875rem', height: '0.6875rem' }} />
          Superfície
        </button>
        <button
          type="button"
          onClick={() => setSubTab('files')}
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.25rem',
            padding: '0.375rem 0.25rem',
            backgroundColor: subTab === 'files' ? '#0284c7' : '#1e293b',
            color: subTab === 'files' ? '#fff' : '#94a3b8',
            border: '1px solid #334155',
            borderRadius: '0.25rem',
            fontSize: '0.625rem',
            fontWeight: 700,
            cursor: 'pointer'
          }}
        >
          <FileText style={{ width: '0.6875rem', height: '0.6875rem' }} />
          Arquivos
        </button>
        <button
          type="button"
          onClick={() => setSubTab('dorks')}
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.25rem',
            padding: '0.375rem 0.25rem',
            backgroundColor: subTab === 'dorks' ? '#0284c7' : '#1e293b',
            color: subTab === 'dorks' ? '#fff' : '#94a3b8',
            border: '1px solid #334155',
            borderRadius: '0.25rem',
            fontSize: '0.625rem',
            fontWeight: 700,
            cursor: 'pointer'
          }}
        >
          <Globe style={{ width: '0.6875rem', height: '0.6875rem' }} />
          Dorks ({dorksBundle.entries.length})
        </button>
        <button
          type="button"
          onClick={() => setSubTab('bridge')}
          style={{
            flex: 1,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            gap: '0.25rem',
            padding: '0.375rem 0.25rem',
            backgroundColor: subTab === 'bridge' ? '#0284c7' : '#1e293b',
            color: subTab === 'bridge' ? '#fff' : '#94a3b8',
            border: '1px solid #334155',
            borderRadius: '0.25rem',
            fontSize: '0.625rem',
            fontWeight: 700,
            cursor: 'pointer'
          }}
        >
          <Terminal style={{ width: '0.6875rem', height: '0.6875rem' }} />
          Ponte
        </button>
      </div>

      {subTab === 'surface' && (
        <SurfaceSection
          pageUrl={audit.url}
          surface={recon?.surface}
          jsEndpoints={recon?.jsEndpoints}
          loadingSurface={slice.loadingSurface}
          surfaceError={slice.surfaceError}
          loadingJsEndpoints={slice.loadingJsEndpoints}
          jsEndpointsError={slice.jsEndpointsError}
          hasScope={Boolean(validScope)}
          onRunSurface={() => onRunSurface(target.origin)}
          onRunJsEndpoints={() => onRunJsEndpoints(target.origin)}
          onRequireScope={() => setHighlightScope(true)}
        />
      )}

      {subTab === 'files' && (
        <PublicFilesSection
          report={recon?.publicFiles}
          loading={slice.loadingPublicFiles}
          error={slice.publicFilesError}
          hasScope={Boolean(validScope)}
          onCheck={() => onCheckPublicFiles(target.origin)}
          onRequireScope={() => setHighlightScope(true)}
        />
      )}

      {subTab === 'dorks' && (
        <DorksSection
          bundle={dorksBundle}
          isLocalOrPrivate={target.isLocalOrPrivate}
          observedIp={audit.ip}
        />
      )}

      {subTab === 'bridge' && (
        <LocalBridgeSection
          status={bridgeStatus}
          loadingStatus={loadingBridgeStatus}
          results={recon?.bridgeResults}
          loadingPreset={slice.loadingBridgePreset}
          error={slice.bridgeError}
          hasScope={Boolean(validScope)}
          onRefreshStatus={onRefreshBridgeStatus}
          onRunPreset={(presetId) => onRunBridgePreset(target.origin, presetId)}
          onRequireScope={() => setHighlightScope(true)}
          onOpenSettings={onOpenSettings}
        />
      )}
    </div>
  );
};
