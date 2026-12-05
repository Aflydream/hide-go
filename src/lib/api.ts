import { getActiveLocale, translate } from './i18n';
import type {
  CaStatus,
  ConflictResolutionAction,
  ConflictResolutionResult,
  GatewayStatus,
  HarnessActionResult,
  HarnessKind,
  HarnessProfile,
  HideConfig,
  MitmHostsResponse,
  RuleValidation,
  RuntimeHealthResponse,
  TrafficAuditRecord,
  TrafficCategory,
  TrafficSummary,
  UpdateCheckResult,
  UpdateDownloadResult,
  VaultEntry,
} from '../types';

declare global {
  interface Window {
    __HIDE_GO_TOKEN__?: string;
  }
}

const TOKEN_KEY = 'hg-session-token';

/**
 * The desktop runtime injects the management token on initial bootstrap and removes it
 * from `window` on first read, storing it in `sessionStorage` so reloads within the same
 * window keep the session active. During `npm run dev`, `?token=…` is also accepted once.
 */
function resolveToken(): string {
  const url = new URL(window.location.href);
  if (url.searchParams.has('bootstrap')) {
    url.searchParams.delete('bootstrap');
    window.history.replaceState(null, '', url.toString());
  }
  const injected = window.__HIDE_GO_TOKEN__;
  if (injected) {
    delete window.__HIDE_GO_TOKEN__;
    try {
      sessionStorage.setItem(TOKEN_KEY, injected);
    } catch {
      /* sessionStorage unavailable */
    }
    return injected;
  }
  if (import.meta.env.DEV) {
    const fromQuery = url.searchParams.get('token');
    if (fromQuery) {
      try {
        sessionStorage.setItem(TOKEN_KEY, fromQuery);
      } catch {
        /* sessionStorage unavailable */
      }
      url.searchParams.delete('token');
      window.history.replaceState(null, '', url.toString());
      return fromQuery;
    }
  }
  try {
    return sessionStorage.getItem(TOKEN_KEY) ?? '';
  } catch {
    return '';
  }
}

const token = resolveToken();

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function authorizedFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (token) headers.set('X-Hide-Go-Token', token);
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json');
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers, credentials: 'omit', cache: 'no-store' });
  } catch {
    throw new ApiError(0, translate(getActiveLocale(), 'api.unreachable'));
  }
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      message = body.message ?? body.error ?? message;
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401) message = translate(getActiveLocale(), 'api.invalidToken');
    throw new ApiError(res.status, message);
  }
  return res;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await authorizedFetch(path, init);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const NOT_MODIFIED = Symbol('NOT_MODIFIED');

const etagCache = new Map<string, string>();

async function conditionalRequest<T>(path: string): Promise<T | typeof NOT_MODIFIED> {
  const headers = new Headers();
  if (token) headers.set('X-Hide-Go-Token', token);
  const prevEtag = etagCache.get(path);
  if (prevEtag) headers.set('If-None-Match', prevEtag);
  let res: Response;
  try {
    res = await fetch(path, { headers, credentials: 'omit', cache: 'no-store' });
  } catch {
    throw new ApiError(0, translate(getActiveLocale(), 'api.unreachable'));
  }
  if (res.status === 304) return NOT_MODIFIED;
  if (!res.ok) {
    let message = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      message = body.message ?? body.error ?? message;
    } catch {
      /* non-JSON error body */
    }
    if (res.status === 401) message = translate(getActiveLocale(), 'api.invalidToken');
    throw new ApiError(res.status, message);
  }
  const nextEtag = res.headers.get('ETag');
  if (nextEtag) etagCache.set(path, nextEtag);
  return (await res.json()) as T;
}

export const api = {
  hasToken: () => token.length > 0,
  status: () => request<GatewayStatus>('/api/status'),
  config: () => request<HideConfig>('/api/config'),
  saveConfig: (cfg: HideConfig) => request<HideConfig>('/api/config', { method: 'POST', body: JSON.stringify(cfg) }),
  logs: () => request<TrafficSummary[]>('/api/logs'),
  logsIfChanged: () => conditionalRequest<TrafficSummary[]>('/api/logs'),
  log: (id: string) => request<TrafficAuditRecord>(`/api/logs/${encodeURIComponent(id)}`),
  clearLogs: async () => {
    etagCache.delete('/api/logs');
    await request<void>('/api/logs', { method: 'DELETE' });
  },
  harnesses: () => request<HarnessProfile[]>('/api/harnesses'),
  connectHarness: (kind: HarnessKind) =>
    request<HarnessActionResult>(`/api/harnesses/${encodeURIComponent(kind)}/connect`, { method: 'POST' }),
  disconnectHarness: (kind: HarnessKind) =>
    request<HarnessActionResult>(`/api/harnesses/${encodeURIComponent(kind)}/disconnect`, { method: 'POST' }),
  connectAllHarnesses: () => request<HarnessActionResult[]>('/api/harnesses/connect-all', { method: 'POST' }),
  getCaStatus: () => request<CaStatus>('/api/ca/status'),
  trustCa: () => request<CaStatus>('/api/ca/trust', { method: 'POST' }),
  untrustCa: () => request<CaStatus>('/api/ca/trust', { method: 'DELETE' }),
  downloadCaCert: async () => {
    const res = await authorizedFetch('/api/ca/cert');
    return await res.blob();
  },
  getMitmHosts: () => request<MitmHostsResponse>('/api/mitm/hosts'),
  vault: () => request<VaultEntry[]>('/api/vault'),
  vaultIfChanged: () => conditionalRequest<VaultEntry[]>('/api/vault'),
  clearVault: async () => {
    etagCache.delete('/api/vault');
    await request<void>('/api/vault', { method: 'DELETE' });
  },
  simulate: (harness: HarnessKind, category: TrafficCategory, customPayload?: string) =>
    request<TrafficAuditRecord>('/api/simulate', {
      method: 'POST',
      body: JSON.stringify({ harness, category, customPayload: customPayload || null }),
    }),
  validateRule: (pattern: string, sample?: string) =>
    request<RuleValidation>('/api/rules/validate', { method: 'POST', body: JSON.stringify({ pattern, sample }) }),
  checkUpdates: (force = false) =>
    request<UpdateCheckResult>(`/api/updates/check${force ? '?force=true' : ''}`),
  downloadUpdate: (force = false, launch = true) =>
    request<UpdateDownloadResult>('/api/updates/download', {
      method: 'POST',
      body: JSON.stringify({ force, launch }),
    }),
  runtimeHealth: () => request<RuntimeHealthResponse>('/api/runtime/health'),
  resolveConflict: (conflictId: string, action: ConflictResolutionAction) =>
    request<ConflictResolutionResult>('/api/runtime/conflict/resolve', {
      method: 'POST',
      body: JSON.stringify({ conflictId, action }),
    }),
  quitDesktop: () => request<void>('/api/quit', { method: 'POST' }),
};
