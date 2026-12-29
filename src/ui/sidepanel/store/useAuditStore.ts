import { create } from 'zustand';
import type { LocalBridgePresetId, TabAuditState, TabReconState } from '../../../core/types/audit';
import type { ShodanHostData } from '../../../core/services/shodan-client';

export type SidepanelTabKey = 'tech' | 'security' | 'osint' | 'subs' | 'recon';

export type LoadingField =
  | 'loadingAudit'
  | 'loadingOsint'
  | 'loadingSubs'
  | 'loadingSurface'
  | 'loadingJsEndpoints'
  | 'loadingPublicFiles'
  | 'loadingScope';

export type ErrorField =
  | 'osintError'
  | 'surfaceError'
  | 'jsEndpointsError'
  | 'publicFilesError'
  | 'scopeError'
  | 'bridgeError';

export interface TabPanelSlice {
  tabId: number;
  audit: TabAuditState | null;
  loadingAudit: boolean;
  loadingOsint: boolean;
  osintError: string | null;
  loadingSubs: boolean;
  loadingSurface: boolean;
  surfaceError: string | null;
  loadingJsEndpoints: boolean;
  jsEndpointsError: string | null;
  loadingPublicFiles: boolean;
  publicFilesError: string | null;
  loadingScope: boolean;
  scopeError: string | null;
  loadingBridgePreset: LocalBridgePresetId | null;
  bridgeError: string | null;
  requestSeq: number;
}

export function createEmptyTabSlice(tabId: number): TabPanelSlice {
  return {
    tabId,
    audit: null,
    loadingAudit: false,
    loadingOsint: false,
    osintError: null,
    loadingSubs: false,
    loadingSurface: false,
    surfaceError: null,
    loadingJsEndpoints: false,
    jsEndpointsError: null,
    loadingPublicFiles: false,
    publicFilesError: null,
    loadingScope: false,
    scopeError: null,
    loadingBridgePreset: null,
    bridgeError: null,
    requestSeq: 0
  };
}

export interface AuditStoreState {
  activeTabId: number | null;
  activeSection: SidepanelTabKey;
  byTabId: Record<number, TabPanelSlice>;

  setActiveTabId: (tabId: number | null) => void;
  setActiveSection: (section: SidepanelTabKey) => void;
  beginRequest: (tabId: number) => number;
  setTabAudit: (tabId: number, requestSeq: number, audit: TabAuditState | null) => void;
  patchTabOsint: (tabId: number, expectedOrigin: string, osint: ShodanHostData) => void;
  patchTabSubdomains: (tabId: number, expectedOrigin: string, subdomains: string[]) => void;
  patchTabRecon: (
    tabId: number,
    expectedOrigin: string,
    updater: (prev: TabReconState | undefined) => TabReconState
  ) => void;
  setTabLoading: (tabId: number, field: LoadingField, value: boolean) => void;
  setTabBridgeLoading: (tabId: number, presetId: LocalBridgePresetId | null) => void;
  setTabError: (tabId: number, field: ErrorField, message: string | null) => void;
  removeTab: (tabId: number) => void;
}

export const useAuditStore = create<AuditStoreState>((set, get) => ({
  activeTabId: null,
  activeSection: 'tech',
  byTabId: {},

  setActiveTabId: (tabId) => {
    set((state) => {
      if (tabId === null) {
        return { activeTabId: null };
      }
      if (state.byTabId[tabId]) {
        return { activeTabId: tabId };
      }
      return {
        activeTabId: tabId,
        byTabId: {
          ...state.byTabId,
          [tabId]: createEmptyTabSlice(tabId)
        }
      };
    });
  },

  setActiveSection: (section) => set({ activeSection: section }),

  beginRequest: (tabId) => {
    const existing = get().byTabId[tabId] ?? createEmptyTabSlice(tabId);
    const nextSeq = existing.requestSeq + 1;
    set((state) => ({
      byTabId: {
        ...state.byTabId,
        [tabId]: {
          ...existing,
          requestSeq: nextSeq,
          loadingAudit: true,
          osintError: null
        }
      }
    }));
    return nextSeq;
  },

  setTabAudit: (tabId, requestSeq, audit) => {
    set((state) => {
      const existing = state.byTabId[tabId] ?? createEmptyTabSlice(tabId);
      if (requestSeq < existing.requestSeq) {
        return state;
      }

      const originChanged =
        Boolean(existing.audit?.origin) &&
        Boolean(audit?.origin) &&
        existing.audit?.origin !== audit?.origin;

      const shouldReset = originChanged || audit === null;

      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            audit,
            loadingAudit: false,
            osintError: shouldReset ? null : existing.osintError,
            surfaceError: shouldReset ? null : existing.surfaceError,
            jsEndpointsError: shouldReset ? null : existing.jsEndpointsError,
            publicFilesError: shouldReset ? null : existing.publicFilesError,
            scopeError: shouldReset ? null : existing.scopeError,
            bridgeError: shouldReset ? null : existing.bridgeError,
            loadingBridgePreset: shouldReset ? null : existing.loadingBridgePreset,
            loadingSurface: shouldReset ? false : existing.loadingSurface,
            loadingJsEndpoints: shouldReset ? false : existing.loadingJsEndpoints,
            loadingPublicFiles: shouldReset ? false : existing.loadingPublicFiles,
            loadingOsint: shouldReset ? false : existing.loadingOsint,
            loadingSubs: shouldReset ? false : existing.loadingSubs,
            loadingScope: shouldReset ? false : existing.loadingScope
          }
        }
      };
    });
  },

  patchTabOsint: (tabId, expectedOrigin, osint) => {
    set((state) => {
      const existing = state.byTabId[tabId];
      if (!existing?.audit || existing.audit.origin !== expectedOrigin) {
        return state;
      }
      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            audit: {
              ...existing.audit,
              osint
            }
          }
        }
      };
    });
  },

  patchTabSubdomains: (tabId, expectedOrigin, subdomains) => {
    set((state) => {
      const existing = state.byTabId[tabId];
      if (!existing?.audit || existing.audit.origin !== expectedOrigin) {
        return state;
      }
      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            audit: {
              ...existing.audit,
              subdomains
            }
          }
        }
      };
    });
  },

  patchTabRecon: (tabId, expectedOrigin, updater) => {
    set((state) => {
      const existing = state.byTabId[tabId];
      if (!existing?.audit || existing.audit.origin !== expectedOrigin) {
        return state;
      }
      const prevRecon =
        existing.audit.recon && existing.audit.recon.origin === expectedOrigin
          ? existing.audit.recon
          : undefined;
      const nextRecon = updater(prevRecon);
      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            audit: {
              ...existing.audit,
              recon: nextRecon
            }
          }
        }
      };
    });
  },

  setTabLoading: (tabId, field, value) => {
    set((state) => {
      const existing = state.byTabId[tabId] ?? createEmptyTabSlice(tabId);
      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            [field]: value
          }
        }
      };
    });
  },

  setTabBridgeLoading: (tabId, presetId) => {
    set((state) => {
      const existing = state.byTabId[tabId] ?? createEmptyTabSlice(tabId);
      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            loadingBridgePreset: presetId
          }
        }
      };
    });
  },

  setTabError: (tabId, field, message) => {
    set((state) => {
      const existing = state.byTabId[tabId] ?? createEmptyTabSlice(tabId);
      return {
        byTabId: {
          ...state.byTabId,
          [tabId]: {
            ...existing,
            [field]: message
          }
        }
      };
    });
  },

  removeTab: (tabId) => {
    set((state) => {
      if (!(tabId in state.byTabId)) {
        return state;
      }
      const nextByTabId = { ...state.byTabId };
      delete nextByTabId[tabId];
      return {
        byTabId: nextByTabId,
        activeTabId: state.activeTabId === tabId ? null : state.activeTabId
      };
    });
  }
}));
