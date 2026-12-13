import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ArrowsLeftRight, Crosshair, FileArchive, Funnel, MagnifyingGlass, PaperPlaneTilt, Pause, Play, Trash, WarningCircle } from '@phosphor-icons/react';
import { useStore } from '../store';
import { api } from '../lib/api';
import { useDebounced } from '../lib/hooks';
import {
  HARNESS_ORDER, PURPOSE_ORDER, SEVERITY_RANK, describeAction, formatBytes, formatLatency,
  getAuditSignalLabel, getCategoryLabel, getFindingLabel, getHarnessLabel, getModeLabel,
  getPurposeLabel, getPurposeTone, getSeverityLabel,
} from '../lib/format';
import { useI18n } from '../lib/i18n';
import type { AuditSignal, HarnessKind, RequestPurpose, Severity, TrafficAuditRecord, TrafficSummary, UploadedFileEntry } from '../types';
import { Badge, Button, Callout, ConfirmDialog, CopyButton, EmptyState, IconButton, Skeleton, Switch, Tabs, cx, inputClass, useToast } from '../components/ui';
import { HarnessIcon } from '../components/HarnessIcon';
import { CodeView, buildMatcher } from '../components/CodeView';

const severityTone = (s: Severity | null): 'danger' | 'warn' | 'neutral' => (s === 'critical' || s === 'high' ? 'danger' : s === 'medium' ? 'warn' : 'neutral');

export function SeverityBadge({ severity, count }: { severity: Severity | null; count: number }) {
  const { locale, t } = useI18n();
  return (
    <Badge tone={severityTone(severity)} className="tabular">
      {count}
      <span className="sr-only">{t('traffic.severitySr', { severity: severity ? getSeverityLabel(severity, locale) : '' })}</span>
    </Badge>
  );
}

type DetailTab = 'request' | 'response' | 'findings' | 'files' | 'meta';
type ActionFilter = 'all' | 'masked' | 'blocked' | 'passed' | 'telemetry' | 'bulk-upload' | 'error';

const ACTION_FILTERS: Array<{ value: ActionFilter; key: 'traffic.allActions' | 'traffic.actionMasked' | 'traffic.actionBlocked' | 'traffic.actionPassed' | 'traffic.actionTelemetry' | 'traffic.actionBulkUpload' | 'traffic.actionError' }> = [
  { value: 'all', key: 'traffic.allActions' },
  { value: 'masked', key: 'traffic.actionMasked' },
  { value: 'blocked', key: 'traffic.actionBlocked' },
  { value: 'passed', key: 'traffic.actionPassed' },
  { value: 'telemetry', key: 'traffic.actionTelemetry' },
  { value: 'bulk-upload', key: 'traffic.actionBulkUpload' },
  { value: 'error', key: 'traffic.actionError' },
];
const TELEMETRY_SIGNALS = new Set(['telemetry-endpoint', 'telemetry-payload', 'telemetry-header', 'feature-flag-tracking', 'crash-diagnostics']);
const BULK_SIGNALS = new Set(['archive-upload', 'bulk-codebase-upload', 'large-outbound-payload']);

const hasTelemetrySignal = (r: Pick<TrafficSummary, 'category' | 'purpose' | 'auditSignals'>) =>
  r.category === 'telemetry' || r.purpose === 'telemetry' || r.purpose === 'feature-flags' || r.purpose === 'crash-report' ||
  Boolean(r.auditSignals?.some((s) => TELEMETRY_SIGNALS.has(s.kind)));

const hasBulkUploadSignal = (r: Pick<TrafficSummary, 'category' | 'purpose' | 'auditSignals' | 'uploadedFileCount'>) =>
  r.category === 'codebase-indexing' || r.purpose === 'codebase-indexing' || r.purpose === 'file-upload' ||
  (r.uploadedFileCount ?? 0) > 0 || Boolean(r.auditSignals?.some((s) => BULK_SIGNALS.has(s.kind)));

const signalTone = (sig: AuditSignal): 'danger' | 'warn' | 'info' => (sig.severity === 'high' ? 'danger' : sig.severity === 'warn' ? 'warn' : 'info');

function matchesAction(r: TrafficSummary, filter: ActionFilter) {
  const action = r.actionTaken;
  const tone = describeAction(action, 'en').tone;
  if (filter === 'all') return true;
  if (filter === 'masked') return tone === 'brand';
  if (filter === 'blocked') return action === 'telemetry-blocked' || action === 'chaff-injected';
  if (filter === 'passed') return action === 'passed' || action === 'protobuf-passed' || action === 'protobuf-audited';
  if (filter === 'telemetry') return hasTelemetrySignal(r);
  if (filter === 'bulk-upload') return hasBulkUploadSignal(r);
  return tone === 'danger';
}

const VALID_ACTIONS = new Set<string>(['masked', 'blocked', 'passed', 'telemetry', 'bulk-upload', 'error']);
const TRAFFIC_HARNESS_OPTIONS: HarnessKind[] = [...HARNESS_ORDER, 'generic'];
const selectClass = cx(inputClass, 'h-8 cursor-pointer pr-7');
const isLocatableToken = (tok: string) => Boolean(tok) && !tok.startsWith('<<CHAFF') && !/[一-鿿]/.test(tok);

export function Traffic() {
  const { config, status, logs, logsLoading, params, navigate, refreshLogs, openSimulator, vault } = useStore();
  const { locale, t } = useI18n();
  const toast = useToast();
  const [urlTool, urlAction, urlPurpose, selectedId] = [params.get('tool'), params.get('action'), params.get('purpose'), params.get('id')];

  const [query, setQuery] = useState('');
  const debouncedQuery = useDebounced(query, 120);
  const [harness, setHarness] = useState<HarnessKind | 'all'>(() => (urlTool && TRAFFIC_HARNESS_OPTIONS.includes(urlTool as HarnessKind) ? (urlTool as HarnessKind) : 'all'));
  const [purpose, setPurpose] = useState<RequestPurpose | 'all'>(() => (urlPurpose && PURPOSE_ORDER.includes(urlPurpose as RequestPurpose) ? (urlPurpose as RequestPurpose) : 'all'));
  const [action, setAction] = useState<ActionFilter>(() => (urlAction && VALID_ACTIONS.has(urlAction) ? (urlAction as ActionFilter) : 'all'));
  const [hideSimulated, setHideSimulated] = useState(false);
  const [paused, setPaused] = useState(false);
  const [frozenLogs, setFrozenLogs] = useState<TrafficSummary[] | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const [tab, setTab] = useState<DetailTab>('request');
  const [pinnedId, setPinnedId] = useState<string | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLTableSectionElement>(null);

  useEffect(() => { if (urlTool && TRAFFIC_HARNESS_OPTIONS.includes(urlTool as HarnessKind)) setHarness(urlTool as HarnessKind); }, [urlTool]);
  useEffect(() => { if (urlPurpose && PURPOSE_ORDER.includes(urlPurpose as RequestPurpose)) setPurpose(urlPurpose as RequestPurpose); }, [urlPurpose]);
  useEffect(() => { if (urlAction && VALID_ACTIONS.has(urlAction)) setAction(urlAction as ActionFilter); }, [urlAction]);

  const activeLogs = paused && frozenLogs ? frozenLogs : logs;
  const pendingNewCount = useMemo(() => {
    if (!paused || !frozenLogs) return 0;
    const headId = frozenLogs[0]?.id;
    if (!headId) return logs.length;
    const idx = logs.findIndex((l) => l.id === headId);
    return idx === -1 ? logs.length : idx;
  }, [paused, frozenLogs, logs]);

  const togglePause = useCallback(() => {
    if (paused) {
      setPaused(false);
      setFrozenLogs(null);
    } else {
      setFrozenLogs(logs);
      setPaused(true);
    }
  }, [paused, logs]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return;
      const el = e.target as HTMLElement | null;
      if (el && (['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName) || el.isContentEditable)) return;
      e.preventDefault();
      searchRef.current?.focus();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const rows = useMemo(() => {
    const q = debouncedQuery.trim().toLowerCase();
    return activeLogs.filter((r) =>
      (harness === 'all' || r.harness === harness) &&
      (purpose === 'all' || r.purpose === purpose) &&
      (!hideSimulated || !r.simulated) &&
      matchesAction(r, action) &&
      (!q || r.endpoint.toLowerCase().includes(q) || getHarnessLabel(r.harness, locale).toLowerCase().includes(q) ||
        (r.clientProcess?.toLowerCase().includes(q) ?? false) || getPurposeLabel(r.purpose, locale, r.category).toLowerCase().includes(q) ||
        (r.purposeDetail?.toLowerCase().includes(q) ?? false) || Boolean(r.uploadedFilesPreview?.some((f) => f.toLowerCase().includes(q))) || r.id.startsWith(q)),
    );
  }, [activeLogs, debouncedQuery, harness, purpose, action, hideSimulated, locale]);

  const select = useCallback((id: string) => { setPinnedId(id); navigate('traffic', { id }); }, [navigate]);
  const filtersActive = Boolean(query || harness !== 'all' || purpose !== 'all' || action !== 'all' || hideSimulated);
  const selectedStillPresent = selectedId !== null && (!filtersActive || rows.some((r) => r.id === selectedId));
  const pinnedStillPresent = pinnedId !== null && rows.some((r) => r.id === pinnedId);
  const effectiveId = (selectedStillPresent ? selectedId : null) ?? (pinnedStillPresent ? pinnedId : rows[0]?.id ?? null);
  useEffect(() => { if (!selectedStillPresent && !pinnedStillPresent && rows[0]?.id) setPinnedId(rows[0].id); }, [selectedStillPresent, pinnedStillPresent, rows]);
  const hasSelectedRow = effectiveId !== null && rows.some((r) => r.id === effectiveId);

  const onListKey = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const i = rows.findIndex((r) => r.id === effectiveId);
    const next = rows[Math.min(rows.length - 1, Math.max(0, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (next) {
      select(next.id);
      listRef.current?.querySelector<HTMLElement>(`[data-id="${next.id}"]`)?.focus();
    }
  };

  const clear = async () => {
    try {
      await api.clearLogs();
      await refreshLogs();
      setPaused(false);
      setFrozenLogs(null);
      setPinnedId(null);
      navigate('traffic');
      toast.push({ tone: 'brand', title: t('traffic.clearSuccess') });
    } catch (e) {
      toast.push({ tone: 'danger', title: t('traffic.clearFailed'), body: (e as Error).message });
    }
    setConfirmClear(false);
  };

  const hasAuditEvents = (status?.telemetryDetected ?? 0) > 0 || (status?.bulkUploadDetected ?? 0) > 0;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface px-6 py-2.5">
        <div className="relative">
          <MagnifyingGlass aria-hidden="true" size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-fg-subtle" />
          <input ref={searchRef} type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t('traffic.searchPlaceholder')} aria-label={t('traffic.searchAria')} className={cx(inputClass, 'h-8 w-56 pl-8')} />
        </div>
        <select aria-label={t('traffic.filterToolAria')} value={harness} onChange={(e) => setHarness(e.target.value as HarnessKind | 'all')} className={selectClass}>
          <option value="all">{t('traffic.allTools')}</option>
          {TRAFFIC_HARNESS_OPTIONS.map((h) => <option key={h} value={h}>{getHarnessLabel(h, locale)}</option>)}
        </select>
        <select aria-label={t('traffic.filterPurposeAria')} value={purpose} onChange={(e) => setPurpose(e.target.value as RequestPurpose | 'all')} className={selectClass}>
          <option value="all">{t('traffic.allPurposes')}</option>
          {PURPOSE_ORDER.map((p) => <option key={p} value={p}>{getPurposeLabel(p, locale)}</option>)}
        </select>
        <select aria-label={t('traffic.filterActionAria')} value={action} onChange={(e) => setAction(e.target.value as ActionFilter)} className={selectClass}>
          {ACTION_FILTERS.map((f) => <option key={f.value} value={f.value}>{t(f.key)}</option>)}
        </select>
        <label className="ml-1 flex cursor-pointer items-center gap-2 text-xs text-fg-muted">
          <Switch checked={hideSimulated} onChange={setHideSimulated} label={t('traffic.hideSimulated')} />
          {t('traffic.hideSimulated')}
        </label>
        {filtersActive && (
          <Button size="sm" variant="ghost" onClick={() => { setQuery(''); setHarness('all'); setPurpose('all'); setAction('all'); setHideSimulated(false); navigate('traffic'); }}>
            {t('common.resetFilters')}
          </Button>
        )}
        <div className="ml-auto flex items-center gap-2">
          <span className="tabular text-xs text-fg-subtle" role="status">{t('traffic.countSummary', { rows: rows.length, total: activeLogs.length })}</span>
          <Button size="sm" variant={paused ? 'secondary' : 'ghost'} icon={paused ? <Play size={13} weight="fill" /> : <Pause size={13} />} onClick={togglePause}>
            {t(paused ? 'traffic.resumeLive' : 'traffic.pauseLive')}
            {pendingNewCount > 0 && <Badge tone="brand" className="ml-1">{t('traffic.pausedPending', { count: pendingNewCount })}</Badge>}
          </Button>
          <Button size="sm" icon={<PaperPlaneTilt size={14} />} onClick={openSimulator}>{t('shell.simulate')}</Button>
          <Button size="sm" variant="ghost" icon={<Trash size={14} />} disabled={!logs.length} onClick={() => setConfirmClear(true)}>{t('common.clear')}</Button>
        </div>
      </div>

      {(config?.mode === 'audit-only' || hasAuditEvents) && (
        <div className="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2 px-6 py-1.5 text-xs">
          <span className={cx('font-medium', hasAuditEvents ? 'text-warn' : 'text-fg-muted')}>
            {hasAuditEvents ? t('traffic.auditStripSummary', { telemetry: status?.telemetryDetected ?? 0, uploads: status?.bulkUploadDetected ?? 0 }) : t('traffic.auditStripClean')}
          </span>
          {status?.harnessAudit?.filter((h) => h.telemetryEvents > 0 || h.bulkUploadEvents > 0 || h.sensitiveExfilEvents > 0).map((h) => (
            <button key={h.harness} type="button" onClick={() => setHarness(h.harness)} className="inline-flex cursor-pointer items-center gap-1 rounded border border-line bg-surface px-2 py-0.5 text-2xs text-fg-muted hover:border-line-strong hover:text-fg">
              <HarnessIcon kind={h.harness} size={12} />
              <span className="font-medium text-fg">{getHarnessLabel(h.harness, locale)}</span>
              {h.telemetryEvents > 0 && <Badge tone="warn">{t('traffic.actionTelemetry')} {h.telemetryEvents}</Badge>}
              {h.bulkUploadEvents > 0 && <Badge tone="warn">{t('traffic.actionBulkUpload')} {h.bulkUploadEvents}</Badge>}
              {h.sensitiveExfilEvents > 0 && <Badge tone="danger">{getAuditSignalLabel('sensitive-data-exfil', locale)} {h.sensitiveExfilEvents}</Badge>}
            </button>
          ))}
        </div>
      )}

      <div className="grid min-h-0 flex-1 grid-cols-[minmax(420px,5fr)_minmax(0,7fr)]">
        <div className="min-h-0 overflow-y-auto border-r border-line/75 bg-surface-2/30">
          {logsLoading && !logs.length ? (
            <div className="space-y-2 p-4"><Skeleton count={8} className="h-9" /></div>
          ) : rows.length === 0 ? (
            filtersActive ? (
              <EmptyState icon={<Funnel size={20} />} title={t('traffic.noMatchesTitle')}>{t('traffic.noMatchesBody')}</EmptyState>
            ) : (
              <EmptyState icon={<ArrowsLeftRight size={20} />} title={t('traffic.emptyTitle')} action={<Button size="sm" variant="primary" onClick={() => navigate('integrations')}>{t('overview.integrationGuide')}</Button>}>
                {t('traffic.emptyBody')}
              </EmptyState>
            )
          ) : (
            <table className="w-full table-fixed text-left text-xs">
              <caption className="sr-only">{t('traffic.tableCaption')}</caption>
              <thead className="sticky top-0 z-10 bg-surface-2">
                <tr className="border-b border-line text-2xs text-fg-subtle">
                  <th scope="col" className="w-[76px] py-2 pl-4 font-medium">{t('traffic.colTime')}</th>
                  <th scope="col" className="py-2 pl-2 font-medium">{t('traffic.colToolEndpoint')}</th>
                  <th scope="col" className="w-[104px] py-2 pl-2 font-medium">{t('traffic.colAction')}</th>
                  <th scope="col" className="w-12 py-2 pl-2 text-right font-medium">{t('traffic.colStatus')}</th>
                  <th scope="col" className="w-14 py-2 pl-2 pr-4 text-right font-medium">{t('traffic.colFindings')}</th>
                </tr>
              </thead>
              <tbody ref={listRef} onKeyDown={onListKey} className="divide-y divide-line">
                {rows.map((r, idx) => {
                  const active = r.id === effectiveId;
                  const act = describeAction(r.actionTaken, locale);
                  const lastSig = r.auditSignals?.[r.auditSignals.length - 1];
                  return (
                    <tr
                      key={r.id}
                      data-id={r.id}
                      tabIndex={active || (!hasSelectedRow && idx === 0) ? 0 : -1}
                      aria-current={active ? 'true' : undefined}
                      onClick={() => select(r.id)}
                      onKeyDown={(e) => e.key === 'Enter' && select(r.id)}
                      className={cx('relative cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus', active ? 'bg-surface shadow-[inset_2px_0_0_rgb(var(--fg))]' : 'hover:bg-surface/70')}
                    >
                      <td className="tabular relative py-2.5 pl-4 align-top font-mono text-fg-muted">{r.timestamp.slice(0, 8)}</td>
                      <td className="min-w-0 py-2 pl-2">
                        <div className="flex min-w-0 items-center gap-1.5 overflow-hidden">
                          <HarnessIcon kind={r.harness} size={14} />
                          <span className="truncate font-medium text-fg">{getHarnessLabel(r.harness, locale)}</span>
                          <span className="truncate text-2xs text-fg-subtle" title={r.purposeDetail || undefined}>{getPurposeLabel(r.purpose, locale, r.category)}</span>
                          {lastSig && <Badge tone={signalTone(lastSig)} className="shrink-0">{getAuditSignalLabel(lastSig.kind, locale)}</Badge>}
                          {(r.uploadedFileCount ?? 0) > 0 && (
                            <button
                              type="button"
                              onClick={(e) => { e.stopPropagation(); select(r.id); setTab('files'); }}
                              className="shrink-0 cursor-pointer"
                              title={r.uploadedFilesPreview?.join(', ') || undefined}
                            >
                              <Badge tone={(r.sensitiveFileCount ?? 0) > 0 ? 'danger' : 'warn'} className="tabular">
                                {t('traffic.uploadedFilesBadge', { count: r.uploadedFileCount ?? 0 })}
                              </Badge>
                            </button>
                          )}
                          {r.simulated && <span className="shrink-0 text-2xs text-info">{t('overview.simulatedTag')}</span>}
                        </div>
                        <p className="truncate font-mono text-2xs text-fg-subtle" title={r.clientProcess ? `${r.method} ${r.endpoint} · ${r.clientProcess}` : r.endpoint}>
                          {r.method} {r.endpoint}{r.clientProcess ? ` · ${r.clientProcess}` : ''}
                        </p>
                      </td>
                      <td className="py-2 pl-2 align-top"><Badge tone={act.tone}>{act.label}</Badge></td>
                      <td className={cx('tabular py-2 pl-2 text-right align-top font-mono', r.status >= 400 || r.status === 0 ? 'text-danger' : 'text-fg-muted')}>{r.status || t('common.none')}</td>
                      <td className="py-2 pl-2 pr-4 text-right align-top">
                        {r.findingCount > 0 ? <SeverityBadge severity={r.topSeverity} count={r.findingCount} /> : <span className="text-fg-subtle">{t('common.none')}</span>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="min-h-0 min-w-0 bg-surface">
          {effectiveId ? (
            <RecordDetail key={effectiveId} id={effectiveId} vaultTokens={vault} tab={tab} onTabChange={setTab} />
          ) : (
            <EmptyState icon={<ArrowsLeftRight size={20} />} title={t('traffic.selectPromptTitle')}>{t('traffic.selectPromptBody')}</EmptyState>
          )}
        </div>
      </div>

      <ConfirmDialog open={confirmClear} onClose={() => setConfirmClear(false)} onConfirm={clear} title={t('traffic.confirmClearTitle')} description={t('traffic.confirmClearDesc')} confirmLabel={t('traffic.confirmClearBtn')} />
    </div>
  );
}

function RecordDetail({ id, vaultTokens, tab, onTabChange }: {
  id: string; vaultTokens: { token: string; originalRaw: string; secret: boolean }[]; tab: DetailTab; onTabChange: (tab: DetailTab) => void;
}) {
  const { locale, t } = useI18n();
  const [record, setRecord] = useState<TrafficAuditRecord | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [focusVendor, setFocusVendor] = useState<{ term: string; seq: number } | null>(null);
  const [focusLocal, setFocusLocal] = useState<{ term: string; seq: number } | null>(null);
  const focusSeq = useRef(0);

  useEffect(() => {
    let cancelled = false;
    setError(null);
    setFocusVendor(null);
    setFocusLocal(null);
    api.log(id).then((r) => { if (!cancelled) { setRecord(r); setError(null); } }).catch((e) => !cancelled && setError((e as Error).message));
    return () => { cancelled = true; };
  }, [id]);

  const locateFinding = useCallback((replacementToken: string) => {
    const seq = ++focusSeq.current;
    const entry = vaultTokens.find((v) => v.token === replacementToken);
    setFocusVendor({ term: replacementToken, seq });
    setFocusLocal(entry ? { term: entry.originalRaw, seq } : null);
    onTabChange('request');
  }, [vaultTokens, onTabChange]);

  const matchers = useMemo(() => {
    if (!record) return null;
    const esc = (s: string) => JSON.stringify(s).slice(1, -1);
    const vendorText = record.vendorVisiblePayload + record.vendorRawResponse;
    const presentTokens: string[] = [], presentOriginals: string[] = [];
    for (const v of vaultTokens) {
      const escapedToken = esc(v.token);
      if (vendorText.includes(v.token) || vendorText.includes(escapedToken)) {
        presentTokens.push(v.token, escapedToken);
        presentOriginals.push(v.originalRaw, esc(v.originalRaw));
      }
    }
    const findingTokens = record.findings.map((f) => f.replacementToken).filter(isLocatableToken);
    return { vendor: buildMatcher([...findingTokens, ...presentTokens], true), local: buildMatcher(presentOriginals, false) };
  }, [record, vaultTokens]);

  if (error) {
    return (
      <div className="p-6">
        <Callout tone="warn" title={t('traffic.recordUnavailable')}>
          {error === 'record has expired from the audit window' ? t('traffic.recordExpired') : error}
        </Callout>
      </div>
    );
  }
  if (!record || !matchers) {
    return (
      <div className="space-y-3 p-6" aria-busy="true">
        <Skeleton className="h-6 w-1/2" /><Skeleton className="h-4 w-1/3" /><Skeleton className="h-64" />
      </div>
    );
  }

  const act = describeAction(record.actionTaken, locale);
  const findingsTotal = record.findings.reduce((n, f) => n + f.count, 0);
  const uploadedFiles = record.uploadedFiles ?? [];
  const uploadedFileTotal = Math.max(record.uploadedFileTotal ?? 0, uploadedFiles.length);
  const showFilesTab = uploadedFileTotal > 0 || hasBulkUploadSignal({
    category: record.category,
    purpose: record.purpose,
    auditSignals: record.auditSignals,
    uploadedFileCount: uploadedFileTotal,
  });
  const effectiveTab: DetailTab = tab === 'files' && !showFilesTab ? 'request' : tab;
  const blockedLocally = record.actionTaken === 'telemetry-blocked';
  const summaryStats: Array<[string, React.ReactNode, string?]> = [
    [
      t('traffic.labelTool'),
      <span className="inline-flex items-center gap-1.5 text-fg-muted">
        <HarnessIcon kind={record.harness} size={13} />
        <span>{getHarnessLabel(record.harness, locale)}</span>
      </span>,
    ],
    ...(record.clientProcess ? [[t('traffic.labelProcess'), record.clientProcess, 'font-mono'] as [string, React.ReactNode, string]] : []),
    [t('traffic.labelUpstream'), blockedLocally ? t('traffic.blockedLocally') : record.upstreamVendor],
    [t('traffic.labelStatus'), record.status || t('common.none'), cx('tabular font-mono', record.status >= 400 || record.status === 0 ? 'text-danger' : 'text-fg-muted')],
    [t('traffic.labelLatency'), formatLatency(record.latencyMs), 'tabular font-mono'],
    [t('traffic.labelRestored'), record.restoredCount, 'tabular font-mono'],
  ];

  return (
    <div className="flex h-full min-h-0 flex-col">
      <header className="border-b border-line px-5 py-3">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={act.tone}>{act.label}</Badge>
          <Badge tone={getPurposeTone(record.purpose)} title={record.purposeDetail || undefined}>
            {getPurposeLabel(record.purpose, locale, record.category)}
            {record.purposeConfidence && record.purposeConfidence > 0 ? ` · ${Math.round(record.purposeConfidence * 100)}%` : ''}
          </Badge>
          <Badge>{getModeLabel(record.appliedMode, locale)}</Badge>
          {uploadedFileTotal > 0 && (
            <button type="button" onClick={() => onTabChange('files')} className="cursor-pointer">
              <Badge tone={uploadedFiles.some((f) => f.risk === 'sensitive') ? 'danger' : 'warn'} className="tabular">
                <FileArchive aria-hidden="true" size={11} />
                {t('traffic.filesViewLink', { count: uploadedFileTotal })}
              </Badge>
            </button>
          )}
          {record.simulated && <Badge tone="info">{t('overview.simulatedTag')}</Badge>}
          <span className="tabular ml-auto font-mono text-2xs text-fg-subtle">{record.timestamp}</span>
        </div>
        <p className="mt-2 truncate font-mono text-sm text-fg" title={record.endpoint}>
          <span className="text-fg-subtle">{record.method}</span> {record.endpoint}
        </p>
        {record.purposeDetail && <p className="mt-0.5 truncate text-xs text-fg-muted" title={record.purposeDetail}>{record.purposeDetail}</p>}
        <dl className="mt-1.5 flex flex-wrap gap-x-5 gap-y-1 text-xs text-fg-subtle">
          {summaryStats.map(([label, val, cls]) => (
            <div key={label} className="flex gap-1.5"><dt>{label}</dt><dd className={cls ?? 'text-fg-muted'}>{val}</dd></div>
          ))}
        </dl>
        {record.auditSignals && record.auditSignals.length > 0 && (
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            <span className="text-2xs text-fg-subtle">{t('traffic.auditSignalsLabel')}:</span>
            {record.auditSignals.map((sig, idx) => (
              <Badge key={`${sig.kind}-${idx}`} tone={signalTone(sig)} title={sig.detail}>{getAuditSignalLabel(sig.kind, locale)}</Badge>
            ))}
          </div>
        )}
      </header>

      <Tabs
        idPrefix="detail"
        label={t('traffic.detailTabsAria')}
        value={effectiveTab}
        onChange={onTabChange}
        tabs={[
          { value: 'request', label: t('traffic.tabRequest') },
          { value: 'response', label: t('traffic.tabResponse') },
          { value: 'findings', label: t('traffic.tabFindings'), count: findingsTotal },
          ...(showFilesTab ? [{ value: 'files' as const, label: t('traffic.tabFiles'), count: uploadedFileTotal }] : []),
          { value: 'meta', label: t('traffic.tabMeta') },
        ]}
      />

      <div id="detail-panel" role="tabpanel" aria-labelledby={`detail-tab-${effectiveTab}`} className="flex min-h-0 flex-1 flex-col">
        {(record.truncated || record.withheldCount > 0) && (effectiveTab === 'request' || effectiveTab === 'response') && (
          <div className="space-y-2 border-b border-line px-4 py-2.5">
            {record.truncated && <p className="text-xs text-fg-subtle">{t('traffic.truncatedNotice')}</p>}
            {record.withheldCount > 0 && effectiveTab === 'response' && (
              <p className="flex items-center gap-1.5 text-xs text-warn">
                <WarningCircle aria-hidden="true" size={13} weight="bold" />
                {t('traffic.withheldNotice', { count: record.withheldCount })}
              </p>
            )}
          </div>
        )}
        {effectiveTab === 'request' && (
          <div className="grid min-h-0 flex-1 grid-rows-2 divide-y divide-line 2xl:grid-cols-2 2xl:grid-rows-1 2xl:divide-x 2xl:divide-y-0">
            <CodeView title={t('traffic.codeLocalOut')} caption={t('traffic.codeLocalOutCaption')} text={record.localRequestPayload} bytes={record.requestBytes} matcher={matchers.local} focusTerm={focusLocal} mark="secret" />
            <CodeView title={t('traffic.codeVendorIn')} caption={blockedLocally ? t('traffic.codeVendorBlockedCaption') : t('traffic.codeVendorSanitizedCaption')} text={record.vendorVisiblePayload} matcher={matchers.vendor} focusTerm={focusVendor} emptyText={t('traffic.codeVendorBlockedEmpty')} />
          </div>
        )}
        {effectiveTab === 'response' && (
          <div className="grid min-h-0 flex-1 grid-rows-2 divide-y divide-line 2xl:grid-cols-2 2xl:grid-rows-1 2xl:divide-x 2xl:divide-y-0">
            <CodeView title={t('traffic.codeVendorRaw')} caption={t('traffic.codeVendorRawCaption')} text={record.vendorRawResponse} matcher={matchers.vendor} emptyText={t('traffic.codeVendorRawEmpty')} />
            <CodeView title={t('traffic.codeLocalRestored')} caption={t('traffic.codeLocalRestoredCaption')} text={record.localRestoredResponse} bytes={record.responseBytes} matcher={matchers.local} mark="secret" />
          </div>
        )}
        {effectiveTab === 'findings' && <FindingsTable record={record} onLocate={locateFinding} />}
        {effectiveTab === 'files' && <UploadedFilesTable files={uploadedFiles} total={uploadedFileTotal} />}
        {effectiveTab === 'meta' && <MetaList record={record} />}
      </div>
    </div>
  );
}

function FindingsTable({ record, onLocate }: { record: TrafficAuditRecord; onLocate: (token: string) => void }) {
  const { locale, t } = useI18n();
  const sorted = useMemo(() => [...record.findings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]), [record.findings]);
  if (!sorted.length) {
    return <EmptyState icon={<MagnifyingGlass size={20} />} title={t('traffic.findingsEmptyTitle')}>{t('traffic.findingsEmptyBody')}</EmptyState>;
  }
  return (
    <div className="min-h-0 overflow-auto">
      <table className="w-full text-left text-xs">
        <thead className="sticky top-0 bg-surface-2">
          <tr className="border-b border-line text-2xs text-fg-subtle">
            <th scope="col" className="px-4 py-2 font-medium">{t('traffic.findingsColSeverity')}</th>
            <th scope="col" className="px-2 py-2 font-medium">{t('traffic.findingsColType')}</th>
            <th scope="col" className="px-2 py-2 font-medium">{t('traffic.findingsColOriginal')}</th>
            <th scope="col" className="px-2 py-2 font-medium">{t('traffic.findingsColReplacement')}</th>
            <th scope="col" className="px-4 py-2 text-right font-medium">{t('traffic.findingsColCount')}</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {sorted.map((f, i) => {
            const locatable = isLocatableToken(f.replacementToken);
            const displayReplacement = f.replacementToken === '未脱敏（仅审计）'
              ? t('traffic.replacementAuditOnly')
              : f.replacementToken === '已拦截（未出境）'
                ? t('traffic.replacementBlocked')
                : f.replacementToken;
            return (
              <tr key={i} className={cx(locatable && 'cursor-pointer transition-colors hover:bg-surface-2')} onClick={locatable ? () => onLocate(f.replacementToken) : undefined}>
                <td className="px-4 py-2"><Badge tone={severityTone(f.severity)}>{getSeverityLabel(f.severity, locale)}</Badge></td>
                <td className="px-2 py-2"><p className="text-fg">{getFindingLabel(f.kind, locale)}</p><p className="text-2xs text-fg-subtle">{f.label}</p></td>
                <td className="px-2 py-2 font-mono text-danger">{f.originalPreview}</td>
                <td className="max-w-[280px] px-2 py-2">
                  <div className="flex items-center gap-1" onClick={(e) => e.stopPropagation()}>
                    <span className="min-w-0 truncate font-mono text-info" title={displayReplacement}>{displayReplacement}</span>
                    {locatable && (
                      <>
                        <CopyButton compact text={f.replacementToken} label={t('traffic.copyReplacement')} />
                        <IconButton label={t('traffic.locateFinding')} icon={<Crosshair size={13} />} onClick={() => onLocate(f.replacementToken)} />
                      </>
                    )}
                  </div>
                </td>
                <td className="tabular px-4 py-2 text-right font-mono text-fg-muted">{f.count}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function UploadedFilesTable({ files, total }: { files: UploadedFileEntry[]; total: number }) {
  const { t } = useI18n();
  const sensitiveCount = useMemo(() => files.filter((f) => f.risk === 'sensitive').length, [files]);
  if (!files.length) {
    return <EmptyState icon={<FileArchive size={20} />} title={t('traffic.filesEmptyTitle')}>{t('traffic.filesEmptyBody')}</EmptyState>;
  }
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {(sensitiveCount > 0 || total > files.length) && (
        <div className="space-y-1.5 border-b border-line px-4 py-2.5 text-xs">
          {sensitiveCount > 0 && (
            <p className="flex items-center gap-1.5 font-medium text-danger">
              <WarningCircle aria-hidden="true" size={13} weight="bold" />
              {t('traffic.filesSensitiveNotice', { count: sensitiveCount })}
            </p>
          )}
          {total > files.length && <p className="text-fg-subtle">{t('traffic.filesCappedNotice', { shown: files.length, total })}</p>}
        </div>
      )}
      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full table-fixed text-left text-xs">
          <thead className="sticky top-0 bg-surface-2">
            <tr className="border-b border-line text-2xs text-fg-subtle">
              <th scope="col" className="w-24 px-4 py-2 font-medium">{t('traffic.filesColRisk')}</th>
              <th scope="col" className="px-2 py-2 font-medium">{t('traffic.filesColPath')}</th>
              <th scope="col" className="w-36 px-2 py-2 font-medium">{t('traffic.filesColSource')}</th>
              <th scope="col" className="w-24 px-4 py-2 text-right font-medium">{t('traffic.filesColSize')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {files.map((f, idx) => (
              <tr key={`${f.container ?? ''}:${f.path}:${idx}`} className="hover:bg-surface-2/60">
                <td className="px-4 py-2 align-top">
                  <Badge tone={f.risk === 'sensitive' ? 'danger' : f.risk === 'config' ? 'warn' : 'neutral'}>
                    {t(f.risk === 'sensitive' ? 'traffic.fileRiskSensitive' : f.risk === 'config' ? 'traffic.fileRiskConfig' : 'traffic.fileRiskNormal')}
                  </Badge>
                </td>
                <td className="min-w-0 px-2 py-2 align-top">
                  <div className="flex items-center gap-1">
                    <span className={cx('min-w-0 break-all font-mono', f.risk === 'sensitive' ? 'text-danger' : 'text-fg')} title={f.path}>{f.path}</span>
                    <CopyButton compact text={f.path} label={t('traffic.copyFilePath')} />
                  </div>
                  {f.container && <p className="mt-0.5 truncate font-mono text-2xs text-fg-subtle" title={f.container}>← {f.container}</p>}
                </td>
                <td className="px-2 py-2 align-top">
                  <span className="font-mono text-fg-muted">{f.source}</span>
                  {f.contentType && <p className="truncate font-mono text-2xs text-fg-subtle">{f.contentType}</p>}
                </td>
                <td className="tabular px-4 py-2 text-right align-top font-mono text-fg-muted">{f.sizeBytes != null ? formatBytes(f.sizeBytes) : t('common.none')}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function MetaList({ record }: { record: TrafficAuditRecord }) {
  const { locale, t } = useI18n();
  const rows: Array<[string, React.ReactNode]> = [
    [t('traffic.metaId'), <code className="font-mono">{record.id}</code>],
    [t('traffic.metaTime'), record.timestamp],
    [
      t('traffic.metaTool'),
      <span className="inline-flex items-center gap-1.5">
        <HarnessIcon kind={record.harness} size={13} />
        <span>{getHarnessLabel(record.harness, locale)}</span>
      </span>,
    ],
    ...(record.clientProcess ? [[t('traffic.metaClientProcess'), <code className="font-mono">{record.clientProcess}</code>] as [string, React.ReactNode]] : []),
    [
      t('traffic.metaPurpose'),
      <span className="inline-flex flex-wrap items-center gap-2">
        <Badge tone={getPurposeTone(record.purpose)}>{getPurposeLabel(record.purpose, locale, record.category)}</Badge>
        {record.purposeDetail && <span className="text-fg-muted">{record.purposeDetail}</span>}
      </span>,
    ],
    [t('traffic.metaCategory'), getCategoryLabel(record.category, locale)],
    [t('traffic.metaMode'), getModeLabel(record.appliedMode, locale)],
    [t('traffic.metaAction'), <code className="font-mono">{record.actionTaken}</code>],
    [t('traffic.metaUpstream'), record.upstreamVendor],
    [t('traffic.metaStatus'), record.status || t('common.notSent')],
    [t('traffic.metaReqSize'), formatBytes(record.requestBytes)],
    [t('traffic.metaRespSize'), formatBytes(record.responseBytes)],
    [t('traffic.metaRestored'), record.restoredCount],
    [t('traffic.metaWithheld'), record.withheldCount],
    [t('traffic.metaTruncated'), t(record.truncated ? 'traffic.metaTruncatedYes' : 'traffic.metaTruncatedNo')],
    [t('traffic.metaSource'), t(record.simulated ? 'traffic.metaSourceSim' : 'traffic.metaSourceLive')],
  ];
  if (record.auditSignals?.length) {
    rows.push([
      t('traffic.metaAuditSignals'),
      <ul className="space-y-1">
        {record.auditSignals.map((sig, idx) => (
          <li key={`${sig.kind}-${idx}`} className="flex flex-wrap items-center gap-1.5">
            <Badge tone={signalTone(sig)}>{getAuditSignalLabel(sig.kind, locale)}</Badge>
            <span className="text-fg-muted">{sig.detail}</span>
          </li>
        ))}
      </ul>,
    ]);
  }
  const fileTotal = Math.max(record.uploadedFileTotal ?? 0, record.uploadedFiles?.length ?? 0);
  if (fileTotal > 0) {
    const preview = (record.uploadedFiles ?? []).slice(0, 6).map((f) => f.path);
    rows.push([
      t('traffic.metaUploadedFiles'),
      <span>{t('traffic.uploadedFilesBadge', { count: fileTotal })}{preview.length > 0 ? `: ${preview.join(', ')}${fileTotal > preview.length ? ', …' : ''}` : ''}</span>,
    ]);
  }
  return (
    <dl className="min-h-0 divide-y divide-line overflow-auto text-xs">
      {rows.map(([k, v]) => (
        <div key={k} className="grid grid-cols-[160px_1fr] gap-4 px-5 py-2.5">
          <dt className="text-fg-subtle">{k}</dt>
          <dd className="tabular break-all text-fg">{v}</dd>
        </div>
      ))}
    </dl>
  );
}
