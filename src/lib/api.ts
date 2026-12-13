import { ApiError, createJsonClient, NOT_MODIFIED, takeBootstrapToken } from './http';
import type {
  CaStatus, ConflictResolutionAction, ConflictResolutionResult, GatewayStatus, HarnessActionResult,
  HarnessKind, HarnessProfile, HideConfig, MitmHostsResponse, RuleValidation, RuntimeHealthResponse,
  TrafficAuditRecord, TrafficCategory, TrafficSummary, UpdateCheckResult, UpdateDownloadResult, VaultEntry,
} from '../types';

export { ApiError, NOT_MODIFIED };

const token = takeBootstrapToken('__HIDE_GO_TOKEN__', 'hg-session-token', true);
const http = createJsonClient(token, 'X-Hide-Go-Token');
const post = <T>(path: string, body?: unknown) =>
  http.request<T>(path, { method: 'POST', ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });

export const api = {
  hasToken: () => token.length > 0,
  status: () => http.request<GatewayStatus>('/api/status'),
  config: () => http.request<HideConfig>('/api/config'),
  saveConfig: (cfg: HideConfig) => post<HideConfig>('/api/config', cfg),
  logs: () => http.request<TrafficSummary[]>('/api/logs'),
  logsIfChanged: () => http.conditional<TrafficSummary[]>('/api/logs'),
  log: (id: string) => http.request<TrafficAuditRecord>(`/api/logs/${encodeURIComponent(id)}`),
  clearLogs: async () => { await http.request<void>('/api/logs', { method: 'DELETE' }); http.clearEtag('/api/logs'); },
  harnesses: () => http.request<HarnessProfile[]>('/api/harnesses'),
  connectHarness: (kind: HarnessKind) => post<HarnessActionResult>(`/api/harnesses/${encodeURIComponent(kind)}/connect`),
  disconnectHarness: (kind: HarnessKind) => post<HarnessActionResult>(`/api/harnesses/${encodeURIComponent(kind)}/disconnect`),
  connectAllHarnesses: () => post<HarnessActionResult[]>('/api/harnesses/connect-all'),
  getCaStatus: () => http.request<CaStatus>('/api/ca/status'),
  trustCa: () => post<CaStatus>('/api/ca/trust'),
  untrustCa: () => http.request<CaStatus>('/api/ca/trust', { method: 'DELETE' }),
  downloadCaCert: async () => (await http.raw('/api/ca/cert')).blob(),
  getMitmHosts: () => http.request<MitmHostsResponse>('/api/mitm/hosts'),
  vault: () => http.request<VaultEntry[]>('/api/vault'),
  vaultIfChanged: () => http.conditional<VaultEntry[]>('/api/vault'),
  clearVault: async () => { await http.request<void>('/api/vault', { method: 'DELETE' }); http.clearEtag('/api/vault'); },
  simulate: (harness: HarnessKind, category: TrafficCategory, customPayload?: string) =>
    post<TrafficAuditRecord>('/api/simulate', { harness, category, customPayload: customPayload || null }),
  validateRule: (pattern: string, sample?: string) => post<RuleValidation>('/api/rules/validate', { pattern, sample }),
  checkUpdates: (force = false) => http.request<UpdateCheckResult>(`/api/updates/check${force ? '?force=true' : ''}`),
  downloadUpdate: (force = false, launch = true) => post<UpdateDownloadResult>('/api/updates/download', { force, launch }),
  runtimeHealth: () => http.request<RuntimeHealthResponse>('/api/runtime/health'),
  resolveConflict: (conflictId: string, action: ConflictResolutionAction) =>
    post<ConflictResolutionResult>('/api/runtime/conflict/resolve', { conflictId, action }),
  quitDesktop: () => post<void>('/api/quit'),
};
