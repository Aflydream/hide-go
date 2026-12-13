import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { api, ApiError } from './lib/api';
import { usePoll, useRoute, type Route } from './lib/hooks';
import { useI18n } from './lib/i18n';
import type {
  ConflictResolutionAction, GatewayStatus, HarnessProfile, HideConfig, RuntimeHealthResponse,
  TrafficSummary, UpdateCheckResult, UpdateDownloadResult, VaultEntry,
} from './types';
import { useToast } from './components/ui';

interface Store {
  config: HideConfig | null;
  refreshConfig: () => Promise<HideConfig | null>;
  saveConfig: (next: HideConfig, successMessage?: string) => Promise<boolean>;
  saving: boolean;
  status: GatewayStatus | null;
  statusError: Error | null;
  logs: TrafficSummary[];
  logsLoading: boolean;
  refreshLogs: () => Promise<unknown>;
  harnesses: HarnessProfile[];
  refreshHarnesses: () => Promise<unknown>;
  vault: VaultEntry[];
  vaultLoading: boolean;
  refreshVault: () => Promise<unknown>;
  runtimeHealth: RuntimeHealthResponse | null;
  refreshRuntimeHealth: () => Promise<unknown>;
  resolveConflict: (conflictId: string, action: ConflictResolutionAction) => Promise<boolean>;
  updateInfo: UpdateCheckResult | null;
  updateError: string | null;
  checkingUpdates: boolean;
  checkForUpdates: (force?: boolean) => Promise<UpdateCheckResult | null>;
  downloadingUpdate: boolean;
  downloadedUpdate: UpdateDownloadResult | null;
  downloadUpdateError: string | null;
  downloadUpdate: () => Promise<UpdateDownloadResult | null>;
  route: Route;
  params: URLSearchParams;
  navigate: (route: Route, params?: Record<string, string>) => void;
  openSimulator: () => void;
  simulatorOpen: boolean;
  closeSimulator: () => void;
}

const StoreContext = createContext<Store | null>(null);
const EMPTY_LOGS: TrafficSummary[] = [], EMPTY_HARNESSES: HarnessProfile[] = [], EMPTY_VAULT: VaultEntry[] = [];

export function useStore(): Store {
  const s = useContext(StoreContext);
  if (!s) throw new Error('StoreProvider missing');
  return s;
}

export function StoreProvider({ children }: { children: ReactNode }) {
  const toast = useToast();
  const { syncPrefFromConfig, t } = useI18n();
  const { route, params, navigate } = useRoute();
  const [config, setConfig] = useState<HideConfig | null>(null);
  const [saving, setSaving] = useState(false);
  const [simulatorOpen, setSimulatorOpen] = useState(false);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [downloadingUpdate, setDownloadingUpdate] = useState(false);
  const [downloadedUpdate, setDownloadedUpdate] = useState<UpdateDownloadResult | null>(null);
  const [downloadUpdateError, setDownloadUpdateError] = useState<string | null>(null);
  const confirmedConfig = useRef<HideConfig | null>(null), syncedLang = useRef(false), autoCheckDone = useRef(false);
  const saveChain = useRef<Promise<unknown>>(Promise.resolve()), pendingSaveCount = useRef(0);

  const openSimulator = useCallback(() => setSimulatorOpen(true), []);
  const closeSimulator = useCallback(() => setSimulatorOpen(false), []);

  const checkForUpdates = useCallback(async (force = false) => {
    setCheckingUpdates(true);
    setUpdateError(null);
    try {
      const res = await api.checkUpdates(force);
      setUpdateInfo((prev) => {
        if (prev?.latestVersion !== res.latestVersion || !res.updateAvailable) {
          setDownloadedUpdate(null);
          setDownloadUpdateError(null);
        }
        return res;
      });
      if (force) {
        toast.push({
          tone: 'brand',
          title: res.updateAvailable ? t('settings.updatesToastAvailable', { version: res.latestVersion }) : t('settings.updatesToastLatest', { version: res.currentVersion }),
        });
      }
      return res;
    } catch (e) {
      const msg = (e as Error).message;
      setUpdateError(msg);
      if (force) toast.push({ tone: 'danger', title: t('settings.updatesToastFailed'), body: msg });
      return null;
    } finally {
      setCheckingUpdates(false);
    }
  }, [toast, t]);

  const downloadUpdate = useCallback(async () => {
    setDownloadingUpdate(true);
    setDownloadUpdateError(null);
    setDownloadedUpdate(null);
    try {
      const res = await api.downloadUpdate(false, true);
      setDownloadedUpdate(res);
      toast.push({
        tone: 'brand',
        title: t(res.launched ? 'settings.updatesDownloadLaunchedTitle' : 'settings.updatesDownloadSavedTitle', { version: res.version }),
        body: res.filePath,
      });
      return res;
    } catch (e) {
      const msg = (e as Error).message;
      setDownloadUpdateError(msg);
      toast.push({ tone: 'danger', title: t('settings.updatesDownloadFailedTitle'), body: msg });
      return null;
    } finally {
      setDownloadingUpdate(false);
    }
  }, [toast, t]);

  const status = usePoll(api.status, 2500);
  const logs = usePoll(api.logsIfChanged, route === 'overview' || route === 'traffic' ? 2500 : 10000);
  const harnesses = usePoll(api.harnesses, route === 'integrations' ? 8000 : 15000, route === 'integrations' || route === 'overview');
  const vault = usePoll(api.vaultIfChanged, 5000, route === 'vault' || route === 'traffic');
  const runtimeHealth = usePoll(api.runtimeHealth, 8000);

  const { refresh: refreshStatus } = status;
  const { refresh: refreshRuntimeHealth } = runtimeHealth;

  const refreshConfig = useCallback(async () => {
    try {
      const next = await api.config();
      confirmedConfig.current = next;
      setConfig(next);
      return next;
    } catch { return null; }
  }, []);

  const resolveConflict = useCallback(async (conflictId: string, action: ConflictResolutionAction) => {
    try {
      const res = await api.resolveConflict(conflictId, action);
      if (action === 'switch-hidego-audit') await refreshConfig();
      void refreshRuntimeHealth().catch(() => {});
      void refreshStatus().catch(() => {});
      if (action !== 'dismiss') {
        toast.push({
          tone: res.ok ? 'brand' : 'warn',
          title: action === 'stop-peer' ? t(res.ok ? 'conflict.toastStoppedPeer' : 'conflict.toastStopFailed') : t('conflict.toastSwitchedAudit'),
          body: res.message,
        });
      }
      return res.ok;
    } catch (e) {
      toast.push({ tone: 'danger', title: t('conflict.toastFailed'), body: (e as Error).message });
      return false;
    }
  }, [refreshConfig, refreshRuntimeHealth, refreshStatus, toast, t]);

  useEffect(() => {
    let cancelled = false, timerId: number | undefined;
    const load = () =>
      api.config().then((c) => {
        if (cancelled) return;
        confirmedConfig.current = c;
        if (!syncedLang.current) { syncedLang.current = true; syncPrefFromConfig(c.language); }
        setConfig(c);
      }).catch(() => { if (!cancelled) timerId = window.setTimeout(load, 2000); });
    load();
    return () => { cancelled = true; if (timerId !== undefined) window.clearTimeout(timerId); };
  }, [syncPrefFromConfig]);

  useEffect(() => {
    if (config && !autoCheckDone.current && config.autoCheckUpdates !== false) {
      autoCheckDone.current = true;
      void checkForUpdates(false);
    }
  }, [config, checkForUpdates]);

  const saveConfig = useCallback((next: HideConfig, successMessage?: string): Promise<boolean> => {
    pendingSaveCount.current += 1;
    setConfig(next);
    setSaving(true);
    const task = saveChain.current.catch(() => {}).then(async () => {
      try {
        const saved = await api.saveConfig(next);
        confirmedConfig.current = saved;
        if (pendingSaveCount.current === 1) setConfig(saved);
        void refreshStatus().catch(() => {});
        toast.push({ tone: 'brand', title: successMessage ?? t('store.saved') });
        return true;
      } catch (e) {
        if (pendingSaveCount.current === 1) setConfig(confirmedConfig.current);
        toast.push({ tone: 'danger', title: t('store.saveFailed'), body: (e as Error).message });
        return false;
      } finally {
        pendingSaveCount.current = Math.max(0, pendingSaveCount.current - 1);
        if (pendingSaveCount.current === 0) setSaving(false);
      }
    });
    saveChain.current = task;
    return task;
  }, [refreshStatus, toast, t]);

  const value = useMemo<Store>(() => ({
    config, refreshConfig, saveConfig, saving, status: status.data, statusError: status.error,
    logs: logs.data ?? EMPTY_LOGS, logsLoading: logs.loading, refreshLogs: logs.refresh,
    harnesses: harnesses.data ?? EMPTY_HARNESSES, refreshHarnesses: harnesses.refresh,
    vault: vault.data ?? EMPTY_VAULT, vaultLoading: vault.loading, refreshVault: vault.refresh,
    runtimeHealth: runtimeHealth.data, refreshRuntimeHealth: runtimeHealth.refresh, resolveConflict,
    updateInfo, updateError, checkingUpdates, checkForUpdates,
    downloadingUpdate, downloadedUpdate, downloadUpdateError, downloadUpdate,
    route, params, navigate, openSimulator, simulatorOpen, closeSimulator,
  }), [config, refreshConfig, saveConfig, saving, status.data, status.error, logs.data, logs.loading, logs.refresh, harnesses.data, harnesses.refresh, vault.data, vault.loading, vault.refresh, runtimeHealth.data, runtimeHealth.refresh, resolveConflict, updateInfo, updateError, checkingUpdates, checkForUpdates, downloadingUpdate, downloadedUpdate, downloadUpdateError, downloadUpdate, route, params, navigate, openSimulator, simulatorOpen, closeSimulator]);

  return <StoreContext.Provider value={value}>{children}</StoreContext.Provider>;
}

export const isAuthError = (e: Error | null) => e instanceof ApiError && e.status === 401;
