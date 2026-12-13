import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { ArrowsClockwise, ArrowRight, CheckCircle, DownloadSimple, LinkBreak, LinkSimple, Play, Plus, ShieldCheck, Terminal, X } from '@phosphor-icons/react';
import { useStore } from '../store';
import { api } from '../lib/api';
import { Badge, Button, Callout, CopyButton, Segmented, Skeleton, Switch, cx, inputClass, useToast } from '../components/ui';
import { HarnessIcon } from '../components/HarnessIcon';
import { formatCount, getPurposeLabel, getPurposeTone, joinList, proxyBase } from '../lib/format';
import { localizeHarnessIntegrationNote, localizeHarnessTargets, translate, useI18n, type Locale } from '../lib/i18n';
import type { CaStatus, HarnessConfigDrift, HarnessKind, HarnessProfile, MitmHostsResponse, PeerRelayInfo, RunningHarnessNotice } from '../types';
import { useSimulate } from './SimulateDialog';

type Shell = 'bash' | 'powershell';

const MITM_DEFAULT_HOSTS = [
  'api.openai.com', 'api.anthropic.com', 'generativelanguage.googleapis.com', 'cloudcode-pa.googleapis.com',
  'api2.cursor.sh', '*.qoder.*', 'api.x.ai', 'api.openkodo.dev',
];

const FALLBACK_TARGETS: Partial<Record<HarnessProfile['kind'], string[]>> = {
  'claude-code': ['~/.claude/settings.json'],
  codex: ['~/.codex/config.toml ([model_providers.*].base_url)', '环境变量 OPENAI_BASE_URL'],
  antigravity: ['系统代理链（运行期接管，退出自动还原）', 'Antigravity User/settings.json', '环境变量 HTTPS_PROXY / NODE_EXTRA_CA_CERTS'],
  zcode: ['环境变量 ZCODE_HTTP_PROXY / ZCODE_AGENT_CA_CERT / HTTPS_PROXY / NODE_EXTRA_CA_CERTS'],
  qoder: ['Qoder/User/settings.json', 'QoderCN/User/settings.json', '环境变量 NODE_EXTRA_CA_CERTS'],
  cursor: ['Grok Build / Cursor User/settings.json', '环境变量 NODE_EXTRA_CA_CERTS'],
  'grok-build': ['环境变量 GROK_XAI_API_BASE_URL / HTTPS_PROXY / NODE_EXTRA_CA_CERTS'],
  pi: ['~/.pi/agent/models.json', '环境变量 HTTPS_PROXY / NODE_EXTRA_CA_CERTS'],
  openkodo: ['~/.config/opencode/opencode.json', '环境变量 HTTPS_PROXY / NODE_EXTRA_CA_CERTS'],
};

function describeAutoConnectMode(profile: HarnessProfile, locale: Locale): string {
  const raw = profile.autoConnectTargets?.length ? profile.autoConnectTargets : (FALLBACK_TARGETS[profile.kind] ?? []);
  const targets = joinList(localizeHarnessTargets(raw, locale), locale);
  if (profile.autoConnectMode === 'configFile') {
    return targets ? translate(locale, 'integrations.modeConfig', { targets }) : translate(locale, 'integrations.modeConfigGeneric');
  }
  if (profile.autoConnectMode === 'envVar') {
    return targets ? translate(locale, 'integrations.modeEnv', { targets }) : translate(locale, 'integrations.modeEnvGeneric');
  }
  return translate(locale, 'integrations.modeManual');
}

function CopyCodeRow({ label, value, copyLabel }: { label: string; value: string; copyLabel: string }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <span className="shrink-0 text-fg-subtle">{label}</span>
      <div className="flex min-w-0 items-center gap-1">
        <code className="truncate font-mono text-fg-muted" title={value}>{value}</code>
        <CopyButton compact text={value} label={copyLabel} />
      </div>
    </div>
  );
}

function KvRow({ label, children, bordered = true }: { label: string; children: ReactNode; bordered?: boolean }) {
  return (
    <div className={cx('flex items-start justify-between gap-4', bordered && 'border-t border-line/75 pt-3')}>
      <span className="shrink-0 text-fg-subtle">{label}</span>
      {children}
    </div>
  );
}

function CaTrustCard({
  caStatus, caError, mitmHosts, savingConfig, busy, exporting,
  onTrust, onUntrust, onExport, onRetry, onToggleSystemProxy, onAddMitmHost, onRemoveMitmHost,
}: {
  caStatus: CaStatus | null; caError: string | null; mitmHosts: MitmHostsResponse | null;
  savingConfig: boolean; busy: boolean; exporting: boolean;
  onTrust: () => void; onUntrust: () => void; onExport: () => void; onRetry: () => void;
  onToggleSystemProxy: (enabled: boolean) => void; onAddMitmHost: (host: string) => void; onRemoveMitmHost: (host: string) => void;
}) {
  const { locale, t } = useI18n();
  const [hostInput, setHostInput] = useState('');
  const extraHosts = mitmHosts?.mitmExtraHosts ?? [];
  const observedHosts = mitmHosts?.observedHosts ?? [];

  const submitHost = () => {
    const clean = hostInput.trim().toLowerCase();
    if (!clean) return;
    onAddMitmHost(clean);
    setHostInput('');
  };

  return (
    <section aria-label={t('integrations.caSectionAria')} className="mx-auto max-w-3xl px-8 pt-6">
      <div className="hg-card rounded-xl border border-line/85 bg-surface-2/50 px-5 py-4 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-2">
            <ShieldCheck aria-hidden="true" size={18} weight={caStatus?.installedInOsStore ? 'fill' : 'regular'} className={caStatus?.installedInOsStore ? 'shrink-0 text-ok' : 'shrink-0 text-warn'} />
            <h2 className="truncate text-sm font-semibold text-fg">{t('integrations.caTitle')}</h2>
            {!caStatus ? (
              caError ? <Badge tone="danger" dot>{t('integrations.caFetchFailed')}</Badge> : <Skeleton className="h-5 w-24" />
            ) : !caStatus.ready ? (
              <Badge tone="danger" dot>{t('integrations.caNotReady')}</Badge>
            ) : (
              <Badge tone={caStatus.installedInOsStore ? 'brand' : 'warn'} dot>
                {t(caStatus.installedInOsStore ? 'integrations.caTrusted' : 'integrations.caNeedsTrust')}
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {caError && <Button size="sm" variant="ghost" onClick={onRetry}>{t('common.retry')}</Button>}
            {caStatus && !caStatus.installedInOsStore && (
              <Button size="sm" variant="primary" icon={<ShieldCheck size={14} />} disabled={busy || !caStatus.ready || !caStatus.osTrustSupported} onClick={onTrust}>
                {t('integrations.caTrustBtn')}
              </Button>
            )}
            {caStatus?.installedInOsStore && (
              <Button size="sm" variant="secondary" icon={<LinkBreak size={14} />} disabled={busy} onClick={onUntrust}>
                {t('integrations.caUntrustBtn')}
              </Button>
            )}
            <Button size="sm" variant="secondary" icon={<DownloadSimple size={14} />} disabled={exporting || !caStatus?.ready} onClick={onExport}>
              {t('integrations.caExportBtn')}
            </Button>
          </div>
        </div>

        {caError ? (
          <p role="alert" className="mt-2.5 text-xs text-danger">{caError}</p>
        ) : caStatus && (!caStatus.installedInOsStore || !caStatus.osTrustSupported) ? (
          <div className="mt-3 space-y-1.5 border-t border-line pt-2.5 text-xs">
            <CopyCodeRow label={t('integrations.caPathLabel')} value={caStatus.caCertPath} copyLabel={t('integrations.caCopyPath')} />
            {!caStatus.osTrustSupported && <p className="text-warn">{caStatus.osTrustDetail || t('integrations.caManualFallback')}</p>}
          </div>
        ) : null}

        <details className="mt-2.5 border-t border-line pt-2 text-2xs text-fg-subtle">
          <summary className="cursor-pointer select-none hover:text-fg-muted">{t('integrations.caSummary')}</summary>
          <div className="mt-2 space-y-1.5">
            <p className="leading-5">
              {t('integrations.caHostsBefore')}
              {MITM_DEFAULT_HOSTS.map((host, i) => (
                <span key={host}>
                  {i > 0 && ', '}
                  <code className="font-mono text-fg-muted">{host}</code>
                </span>
              ))}
              {t('integrations.caHostsAfter')}
            </p>
            {mitmHosts?.systemProxySupported && (
              <div className="flex items-center justify-between gap-3 border-t border-line pt-2 text-xs">
                <div className="flex min-w-0 items-center gap-2">
                  <span className="truncate text-fg-muted">{t('integrations.sysProxyLabel')}</span>
                  <Badge tone={mitmHosts.systemProxyActive ? 'brand' : 'neutral'} dot>
                    {t(mitmHosts.systemProxyActive ? 'integrations.sysProxyActive' : 'integrations.sysProxyInactive')}
                  </Badge>
                </div>
                <Switch checked={mitmHosts.systemProxyChain} disabled={savingConfig} label={t('integrations.sysProxyLabel')} onChange={onToggleSystemProxy} />
              </div>
            )}
            <div className="space-y-2 border-t border-line pt-2 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-fg-subtle">{t('integrations.customMitmHostsLabel')}</span>
                <div className="flex items-center gap-1.5">
                  <input
                    type="text"
                    aria-label={t('integrations.customMitmHostsLabel')}
                    value={hostInput}
                    onChange={(e) => setHostInput(e.target.value)}
                    onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); submitHost(); } }}
                    placeholder={t('integrations.customMitmHostPlaceholder')}
                    className={cx(inputClass, 'h-7 w-56 font-mono text-xs')}
                  />
                  <Button size="sm" variant="secondary" icon={<Plus size={12} />} disabled={savingConfig || !hostInput.trim()} onClick={submitHost}>
                    {t('integrations.addHostBtn')}
                  </Button>
                </div>
              </div>
              {extraHosts.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {extraHosts.map((h) => (
                    <span key={h} className="inline-flex items-center gap-1 rounded border border-line bg-surface px-2 py-0.5 font-mono text-2xs text-fg">
                      {h}
                      <button type="button" aria-label={t('integrations.removeHostAria', { host: h })} onClick={() => onRemoveMitmHost(h)} disabled={savingConfig} className="cursor-pointer text-fg-subtle hover:text-danger disabled:opacity-50">
                        <X size={11} />
                      </button>
                    </span>
                  ))}
                </div>
              )}
              <div className="space-y-1.5 border-t border-line pt-2">
                <span className="text-fg-subtle">{t('integrations.observedHostsLabel')}</span>
                {observedHosts.length === 0 ? (
                  <p className="text-2xs text-fg-subtle">{t('integrations.observedEmpty')}</p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {observedHosts.slice(0, 12).map((item) => {
                      const alreadyExtra = extraHosts.some((e) => e.toLowerCase() === item.host.toLowerCase());
                      return (
                        <span key={`${item.host}:${item.port}`} className="inline-flex items-center gap-1.5 rounded border border-line bg-surface px-2 py-0.5 text-2xs">
                          <code className="font-mono text-fg-muted">{item.host}</code>
                          {item.purpose && item.purpose !== 'other-api' && item.purpose !== 'chat-inference' && (
                            <Badge tone={getPurposeTone(item.purpose)}>{getPurposeLabel(item.purpose, locale)}</Badge>
                          )}
                          {!item.purpose && item.riskKind === 'telemetry' && <Badge tone="warn">{t('integrations.observedTelemetryBadge')}</Badge>}
                          {!item.purpose && item.riskKind === 'upload-storage' && <Badge tone="warn">{t('integrations.observedUploadBadge')}</Badge>}
                          {item.tlsFailed ? (
                            <Badge tone="danger">{t('integrations.observedTlsFailed')}</Badge>
                          ) : item.mitm ? (
                            <Badge tone="brand">{t('integrations.observedMitmBadge')}</Badge>
                          ) : !alreadyExtra ? (
                            <button type="button" disabled={savingConfig} onClick={() => onAddMitmHost(item.host)} className="inline-flex cursor-pointer items-center gap-0.5 font-medium text-brand hover:underline disabled:opacity-50">
                              <Plus size={10} />
                              {t('integrations.observedAddMitm')}
                            </button>
                          ) : null}
                        </span>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
            {caStatus && (
              <div className="space-y-1 border-t border-line pt-2 text-xs">
                <CopyCodeRow label={t('integrations.caFingerprintLabel')} value={caStatus.fingerprintSha256} copyLabel={t('integrations.caCopyFingerprint')} />
                {caStatus.installedInOsStore && caStatus.osTrustSupported && (
                  <CopyCodeRow label={t('integrations.caPathLabel')} value={caStatus.caCertPath} copyLabel={t('integrations.caCopyPath')} />
                )}
              </div>
            )}
          </div>
        </details>
      </div>
    </section>
  );
}

function Block({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="border-t border-line/75 py-6">
      <div className="mb-3 flex min-h-7 items-center gap-3">
        <h3 className="text-sm font-semibold tracking-tight text-fg">{title}</h3>
        {aside && <div className="ml-auto">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

function ToolDetail({
  profile, port, liveCount, runningNotice, peerRelays, configDrift, shell, caStatus, caBusy, onTrustCa, onShell, onRefresh,
}: {
  profile: HarnessProfile; port: number; liveCount: number; runningNotice: RunningHarnessNotice | null;
  peerRelays: PeerRelayInfo[]; configDrift: HarnessConfigDrift | null; shell: Shell;
  caStatus: CaStatus | null; caBusy: boolean; onTrustCa: () => void; onShell: (s: Shell) => void; onRefresh: () => Promise<unknown>;
}) {
  const { navigate } = useStore();
  const { locale, t } = useI18n();
  const toast = useToast();
  const { run, busy: simBusy } = useSimulate();
  const [connecting, setConnecting] = useState(false);

  const entry = `${proxyBase(port)}${profile.localProxyRoute}`;
  const snippet = shell === 'bash' ? profile.envSetupBash : profile.envSetupPowershell;
  const effectiveTraffic = Math.max(liveCount, profile.trafficCount);
  const integrationNote = localizeHarnessIntegrationNote(profile.kind, profile.integrationNote, locale);
  const chainedRelay = peerRelays.find((r) => r.status === 'chained' && r.affectedHarnesses.includes(profile.kind)) ?? null;
  const overwrittenRelay = peerRelays.find((r) => r.status === 'overwrote-harness' && r.affectedHarnesses.includes(profile.kind)) ?? null;

  const runAction = async (mode: 'connect' | 'disconnect') => {
    setConnecting(true);
    try {
      const res = await (mode === 'connect' ? api.connectHarness(profile.kind) : api.disconnectHarness(profile.kind));
      toast.push({
        tone: res.ok ? 'brand' : mode === 'connect' ? 'warn' : 'danger',
        title: res.ok
          ? t(mode === 'connect' ? 'integrations.connectedToast' : 'integrations.disconnectedToast', { name: profile.name })
          : t(mode === 'connect' ? 'integrations.cannotAutoToast' : 'integrations.disconnectFailedToast'),
        body: res.message,
      });
      await onRefresh();
    } catch (e) {
      toast.push({ tone: 'danger', title: t(mode === 'connect' ? 'integrations.connectFailedToast' : 'integrations.disconnectFailedToast'), body: (e as Error).message });
    } finally {
      setConnecting(false);
    }
  };

  const timeSuffix = profile.lastSeenAt ? (locale === 'zh-CN' ? `（${profile.lastSeenAt}）` : ` (${profile.lastSeenAt})`) : '';

  return (
    <article className="mx-auto max-w-3xl px-8 pb-10 pt-5">
      <header className="pb-5">
        <div className="flex flex-wrap items-center gap-2">
          <HarnessIcon kind={profile.kind} size={20} />
          <h2 className="text-lg font-semibold text-fg">{profile.name}</h2>
          {profile.autoConnectMode === 'manual' ? (
            <Badge tone="neutral">{t('integrations.transportLimited')}</Badge>
          ) : profile.requiresCaTrust ? (
            <Badge tone={caStatus?.installedInOsStore ? 'brand' : 'warn'}>
              {t(caStatus?.installedInOsStore ? 'integrations.transportMitmTrusted' : 'integrations.transportMitmUntrusted')}
            </Badge>
          ) : (
            <Badge tone="brand">{t('integrations.transportBaseUrl')}</Badge>
          )}
          <Badge tone={profile.installed ? 'brand' : 'neutral'}>{t(profile.installed ? 'integrations.badgeInstalled' : 'integrations.badgeNotInstalled')}</Badge>
          <Badge tone={profile.configured ? 'brand' : 'neutral'} dot>{t(profile.configured ? 'integrations.badgeConfigured' : 'integrations.badgeNotConfigured')}</Badge>
          {profile.detectedActive && <Badge tone="info" dot>{t('integrations.badgeLiveTraffic', { count: formatCount(effectiveTraffic, locale) })}</Badge>}
          {runningNotice?.needsRestart && <Badge tone="warn" dot>{t('integrations.statusNeedsRestart')}</Badge>}
        </div>
        <p className="mt-1 text-xs text-fg-subtle">{profile.protocolFamily}</p>

        <div className="mt-4 space-y-3 empty:hidden">
          {runningNotice?.needsRestart && (
            <Callout tone="warn" title={t('integrations.restartCalloutTitle', { name: profile.name })}>
              {t('integrations.restartCalloutBody', { pids: runningNotice.runningPids.slice(0, 4).join(', ') })}
            </Callout>
          )}
          {overwrittenRelay && (
            <Callout
              tone="warn"
              title={t('integrations.relayDriftTitle', { relay: overwrittenRelay.processName ? `${overwrittenRelay.processName} (127.0.0.1:${overwrittenRelay.port})` : `127.0.0.1:${overwrittenRelay.port}` })}
              action={profile.autoConnectMode !== 'manual' ? <Button size="sm" variant="primary" disabled={connecting} onClick={() => runAction('connect')}>{t('integrations.relayDriftRechainBtn')}</Button> : undefined}
            >
              {t('integrations.relayDriftBody')}
            </Callout>
          )}
          {!overwrittenRelay && configDrift && (
            <Callout
              tone="warn"
              title={configDrift.currentTarget ? t('integrations.directDriftTitle', { target: configDrift.currentTarget }) : t('integrations.directDriftOfficialTitle')}
              action={profile.autoConnectMode !== 'manual' ? <Button size="sm" variant="primary" disabled={connecting} onClick={() => runAction('connect')}>{t('integrations.directDriftReconnectBtn')}</Button> : undefined}
            >
              {t('integrations.directDriftBody')}
            </Callout>
          )}
          {integrationNote && (
            <Callout tone={profile.autoConnectMode === 'manual' ? 'warn' : 'info'} title={t(profile.autoConnectMode === 'manual' ? 'integrations.calloutManual' : 'integrations.calloutAuto')}>
              {integrationNote}
            </Callout>
          )}
          {profile.configured && profile.requiresCaTrust && caStatus && !caStatus.installedInOsStore && (
            <Callout
              tone="warn"
              title={t('integrations.caWarnTitle')}
              action={<Button size="sm" variant="primary" icon={<ShieldCheck size={14} />} disabled={caBusy || !caStatus.ready || !caStatus.osTrustSupported} onClick={onTrustCa}>{t('integrations.caWarnInstallBtn')}</Button>}
            >
              {caStatus.osTrustSupported ? t('integrations.caWarnBodySupported', { name: profile.name }) : t('integrations.caWarnBodyUnsupported')}
            </Callout>
          )}
        </div>
      </header>

      <Block
        title={t('integrations.blockConnectTitle')}
        aside={(profile.autoConnectMode !== 'manual' || profile.configured) && (
          <div className="flex items-center gap-2">
            {profile.autoConnectMode !== 'manual' && (
              <Button size="sm" variant={profile.configured ? 'secondary' : 'primary'} icon={<LinkSimple size={14} />} disabled={connecting} onClick={() => runAction('connect')}>
                {t(profile.configured ? 'integrations.reapplyConfig' : 'integrations.autoConnect')}
              </Button>
            )}
            {profile.configured && (
              <Button size="sm" icon={<LinkBreak size={14} />} disabled={connecting} onClick={() => runAction('disconnect')}>
                {t('integrations.disconnect')}
              </Button>
            )}
          </div>
        )}
      >
        <div className="space-y-3 rounded-xl border border-line/85 bg-surface-2/50 px-5 py-4 text-xs">
          <KvRow label={t('integrations.connectMethod')} bordered={false}>
            <span className="text-right text-fg">{describeAutoConnectMode(profile, locale)}</span>
          </KvRow>
          {profile.requiresCaTrust && (
            <KvRow label={t('integrations.tlsCertLabel')}>
              <span className={cx('text-right font-mono', caStatus?.installedInOsStore ? 'text-ok' : 'text-warn')}>
                {caStatus?.installedInOsStore ? t('integrations.caTrusted') : caStatus && !caStatus.osTrustSupported ? t('integrations.tlsCertManual') : t('integrations.tlsCertUntrusted')}
              </span>
            </KvRow>
          )}
          <KvRow label={t('integrations.currentStateLabel')}>
            <span className={cx('text-right font-mono', profile.configured ? 'text-ok' : 'text-fg-muted')}>
              {profile.configured ? t('integrations.stateActiveVia', { via: profile.configuredVia ?? entry }) : t('integrations.stateNotRouted')}
            </span>
          </KvRow>
          <KvRow label={t('integrations.detectedPathsLabel')}>
            <div className="min-w-0 text-right font-mono text-fg-muted">
              {profile.installPaths.length > 0 ? profile.installPaths.map((p) => <div key={p} className="truncate" title={p}>{p}</div>) : <span>{t('integrations.noDetectedPaths')}</span>}
            </div>
          </KvRow>
          {chainedRelay && (
            <KvRow label={t('integrations.chainedRelayLabel')}>
              <span className="text-right font-mono text-fg-muted">
                {chainedRelay.processName ? `${chainedRelay.processName} · 127.0.0.1:${chainedRelay.port}` : `127.0.0.1:${chainedRelay.port}`}
              </span>
            </KvRow>
          )}
          {runningNotice && runningNotice.companions.length > 0 && (
            <KvRow label={t('integrations.companionsLabel')}>
              <div className="flex flex-wrap justify-end gap-1.5">
                {runningNotice.companions.slice(0, 6).map((c) => (
                  <Badge key={`${c.pid}-${c.name}`} tone="neutral">
                    {c.name} ({t(c.relation === 'child' ? 'integrations.companionChild' : 'integrations.companionSibling')})
                  </Badge>
                ))}
              </div>
            </KvRow>
          )}
        </div>
      </Block>

      <Block title={t('integrations.blockRouteTitle')}>
        <div className="grid grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] items-stretch rounded-xl border border-line/85 bg-surface-2/40">
          <div className="min-w-0 py-3.5 pl-4 pr-2">
            <p className="label-caps">{t('integrations.localEntryLabel')}</p>
            <div className="mt-1 flex items-center gap-1">
              <code className="min-w-0 truncate font-mono text-sm text-info" title={entry}>{entry}</code>
              <CopyButton compact text={entry} label={t('integrations.copyEntry')} />
            </div>
          </div>
          <span aria-hidden="true" className="flex items-center px-2 text-fg-subtle"><ArrowRight size={16} /></span>
          <div className="min-w-0 border-l border-line/75 px-4 py-3.5">
            <p className="label-caps">{t('integrations.forwardToLabel')}</p>
            <code className="mt-1 block truncate py-1 font-mono text-sm text-fg-muted" title={profile.defaultUpstream}>{profile.defaultUpstream}</code>
          </div>
        </div>
        <p className="mt-2 text-xs leading-5 text-fg-subtle">
          {t('integrations.customUpstreamHintBefore')}<code className="font-mono text-fg-muted">HIDE_GO_UPSTREAM_URL</code>
          {t('integrations.customUpstreamHintMid')}<code className="font-mono text-fg-muted">X-Hide-Go-Upstream</code>
        </p>
      </Block>

      <Block
        title={t('integrations.blockEnvTitle')}
        aside={<Segmented size="sm" label={t('integrations.shellTypeAria')} value={shell} onChange={onShell} options={[{ value: 'bash', label: 'Bash / Zsh' }, { value: 'powershell', label: 'PowerShell' }]} />}
      >
        <div className="overflow-hidden rounded-xl border border-line/85">
          <div className="flex h-9 items-center gap-2 border-b border-line/75 bg-surface-2/70 pl-3.5 pr-1.5">
            <Terminal aria-hidden="true" size={14} className="shrink-0 text-fg-subtle" />
            <span className="truncate text-xs text-fg-subtle">{t('integrations.currentShellOnly')}</span>
            <span className="ml-auto"><CopyButton compact text={snippet} label={t('integrations.copySnippet')} /></span>
          </div>
          <pre tabIndex={0} className="overflow-x-auto px-4 py-3 font-mono text-xs leading-6 text-fg">{snippet}</pre>
        </div>
      </Block>

      <Block title={t('integrations.blockVerifyTitle')}>
        {effectiveTraffic > 0 ? (
          <Callout
            tone="brand"
            title={t('integrations.capturedTrafficTitle', { count: formatCount(effectiveTraffic, locale), time: timeSuffix })}
            action={<Button size="sm" onClick={() => navigate('traffic')}>{t('integrations.viewTraffic')}</Button>}
          >
            {t('integrations.capturedTrafficBody')}
          </Callout>
        ) : (
          <p className="text-sm leading-6 text-fg-muted">{t('integrations.verifyHint', { name: profile.name })}</p>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button size="sm" icon={<Play size={13} weight="fill" />} disabled={simBusy} onClick={() => run(profile.kind, 'interactive-prompt')}>{t('integrations.simChat')}</Button>
          <Button size="sm" icon={<Play size={13} weight="fill" />} disabled={simBusy} onClick={() => run(profile.kind, 'codebase-indexing')}>{t('integrations.simIndex')}</Button>
          <span className="text-xs text-fg-subtle">{t('integrations.simOfflineNote')}</span>
        </div>
      </Block>
    </article>
  );
}

export function Integrations() {
  const { harnesses, refreshHarnesses, runtimeHealth, refreshRuntimeHealth, config, refreshConfig, saveConfig, saving, logs, params, navigate } = useStore();
  const { t } = useI18n();
  const toast = useToast();
  const [shell, setShell] = useState<Shell>(() => (/win/i.test(navigator.platform) ? 'powershell' : 'bash'));
  const [busyKeys, setBusyKeys] = useState<Set<string>>(() => new Set());
  const isBusy = (key: string) => busyKeys.has(key);
  const [caStatus, setCaStatus] = useState<CaStatus | null>(null);
  const [caError, setCaError] = useState<string | null>(null);
  const [mitmHosts, setMitmHosts] = useState<MitmHostsResponse | null>(null);
  const selected = harnesses.find((h) => h.kind === params.get('tool')) ?? harnesses[0] ?? null;

  const refreshCaStatus = useCallback(async () => {
    try {
      const [nextCa, nextHosts] = await Promise.all([api.getCaStatus(), api.getMitmHosts().catch(() => null)]);
      setCaStatus(nextCa);
      if (nextHosts) setMitmHosts(nextHosts);
      setCaError(null);
    } catch (e) {
      setCaError((e as Error).message);
    }
  }, []);

  useEffect(() => { void refreshCaStatus(); }, [refreshCaStatus]);

  const refreshAll = useCallback(async () => {
    await Promise.all([refreshHarnesses(), refreshCaStatus(), refreshRuntimeHealth(), refreshConfig()]);
  }, [refreshHarnesses, refreshCaStatus, refreshRuntimeHealth, refreshConfig]);

  const runningByKind = useMemo(() => new Map((runtimeHealth?.runningHarnesses ?? []).map((item) => [item.kind, item])), [runtimeHealth]);
  const liveCounts = useMemo(() => {
    const m = new Map<HarnessKind, number>();
    for (const l of logs) if (!l.simulated) m.set(l.harness, (m.get(l.harness) ?? 0) + 1);
    return m;
  }, [logs]);
  const { installedCount, configuredCount } = useMemo(() => ({
    installedCount: harnesses.filter((h) => h.installed).length,
    configuredCount: harnesses.filter((h) => h.configured).length,
  }), [harnesses]);

  if (!selected || !config) {
    return (
      <div className="grid h-full min-h-0 grid-cols-[280px_minmax(0,1fr)]" aria-busy="true">
        <div className="space-y-2 border-r border-line bg-surface p-4"><Skeleton count={7} className="h-11" /></div>
        <div className="space-y-4 bg-surface p-8"><Skeleton className="h-7 w-1/3" /><Skeleton className="h-4 w-2/3" /><Skeleton className="h-40" /></div>
      </div>
    );
  }

  const withBusy = async (key: string, errTitle: string, fn: () => Promise<void>) => {
    setBusyKeys((prev) => new Set(prev).add(key));
    try { await fn(); } catch (e) { toast.push({ tone: 'danger', title: errTitle, body: (e as Error).message }); } finally {
      setBusyKeys((prev) => {
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
    }
  };

  const handleScan = () => withBusy('scan', t('integrations.scanFailed'), async () => {
    await refreshAll();
    toast.push({ tone: 'brand', title: t('integrations.scanDone') });
  });

  const handleConnectAll = () => withBusy('connectAll', t('integrations.connectAllFailed'), async () => {
    const results = await api.connectAllHarnesses();
    await refreshAll();
    const okCount = results.filter((r) => r.ok).length;
    toast.push({
      tone: okCount > 0 ? 'brand' : 'warn',
      title: okCount > 0 ? t('integrations.connectAllOkTitle', { count: okCount }) : t('integrations.connectAllNoneTitle'),
      body: t(okCount > 0 ? 'integrations.connectAllOkBody' : 'integrations.connectAllNoneBody'),
    });
  });

  const handleCaTrustToggle = (trust: boolean) => withBusy('ca', t(trust ? 'integrations.caTrustFailed' : 'integrations.caUntrustFailed'), async () => {
    const next = await (trust ? api.trustCa() : api.untrustCa());
    setCaStatus(next);
    setCaError(null);
    const ok = trust ? next.installedInOsStore : !next.installedInOsStore;
    toast.push({
      tone: ok ? 'brand' : 'warn',
      title: t(trust ? (ok ? 'integrations.caTrustedToast' : 'integrations.caNotEffectiveToast') : (ok ? 'integrations.caUntrustedToast' : 'integrations.caStillPresentToast')),
      body: next.osTrustDetail,
    });
  });

  const handleExportCert = () => withBusy('export', t('integrations.caExportFailed'), async () => {
    const url = URL.createObjectURL(await api.downloadCaCert());
    const a = Object.assign(document.createElement('a'), { href: url, download: 'hide-go-ca.crt' });
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast.push({ tone: 'brand', title: t('integrations.caExportedTitle'), body: t('integrations.caExportedBody') });
  });

  const updateMitmConfig = async (patch: Partial<typeof config>, msg?: string) => {
    if (await saveConfig({ ...config, ...patch }, msg)) await refreshCaStatus();
  };

  const handleAddMitmHost = (rawHost: string) => {
    const clean = rawHost.trim().toLowerCase().replace(/^https?:\/\//, '').split('/')[0]?.split(':')[0] ?? '';
    const prev = config.mitmExtraHosts ?? [];
    if (!clean || prev.some((h) => h.toLowerCase() === clean)) return;
    void updateMitmConfig({ mitmExtraHosts: [...prev, clean] }, t('integrations.mitmHostAdded', { host: clean }));
  };

  const handleRemoveMitmHost = (host: string) => {
    const prev = config.mitmExtraHosts ?? [];
    void updateMitmConfig({ mitmExtraHosts: prev.filter((h) => h.toLowerCase() !== host.toLowerCase()) }, t('integrations.mitmHostRemoved', { host }));
  };

  const compatEndpoints = [
    { label: t('integrations.compatOpenAi'), url: `${proxyBase(config.proxyPort)}/codex/v1` },
    { label: t('integrations.compatAnthropic'), url: `${proxyBase(config.proxyPort)}/claude-code` },
  ];

  return (
    <div className="grid h-full min-h-0 grid-cols-[264px_minmax(0,1fr)]">
      <nav aria-label={t('integrations.navAria')} className="flex min-h-0 flex-col border-r border-line/75 bg-surface-2/40">
        <div className="border-b border-line/75 p-3.5">
          <div className="flex items-center justify-between gap-2">
            <span className="label-caps">{t('integrations.summaryCount', { installed: installedCount, total: harnesses.length, configured: configuredCount })}</span>
            <button
              type="button"
              onClick={handleScan}
              disabled={isBusy('scan')}
              title={t('integrations.scanBtnTitle')}
              className="inline-flex cursor-pointer items-center gap-1 rounded-md px-2 py-1 text-2xs text-fg-muted hover:bg-surface-3 hover:text-fg focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus/40 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <ArrowsClockwise size={13} className={isBusy('scan') ? 'animate-spin' : undefined} />
              {t('integrations.scanBtn')}
            </button>
          </div>
          <Button size="sm" variant="primary" className="mt-2.5 w-full justify-center" icon={<CheckCircle size={14} />} disabled={isBusy('connectAll') || installedCount === 0} onClick={handleConnectAll}>
            {t('integrations.connectAllBtn')}
          </Button>
        </div>
        <ul className="min-h-0 flex-1 space-y-0.5 overflow-y-auto p-2">
          {harnesses.map((h) => {
            const active = h.kind === selected.kind;
            const running = runningByKind.get(h.kind);
            const [statusText, dotTone] = h.detectedActive
              ? [t('integrations.statusActive'), 'bg-ok']
              : running?.needsRestart
                ? [t('integrations.statusNeedsRestart'), 'bg-warn']
                : h.configured
                  ? [t('integrations.statusConfigured'), 'bg-ok']
                  : h.installed
                    ? [t('integrations.statusInstalled'), 'bg-warn']
                    : [t('integrations.statusMissing'), 'bg-line-strong'];
            return (
              <li key={h.kind}>
                <button
                  type="button"
                  onClick={() => navigate('integrations', { tool: h.kind })}
                  aria-current={active ? 'true' : undefined}
                  className={cx(
                    'flex w-full cursor-pointer items-center gap-2.5 rounded-lg px-3 py-2 text-left transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-focus/40',
                    active ? 'hg-nav-active bg-surface font-medium text-fg shadow-control' : 'text-fg-muted hover:bg-surface-3/60 hover:text-fg',
                  )}
                >
                  <HarnessIcon kind={h.kind} size={16} />
                  <span className="min-w-0 flex-1 truncate text-sm text-fg">{h.name}</span>
                  <span className="inline-flex shrink-0 items-center gap-1.5 text-2xs text-fg-subtle">
                    <span aria-hidden="true" className={cx('h-1.5 w-1.5 rounded-full', dotTone)} />
                    {statusText}
                  </span>
                </button>
              </li>
            );
          })}
        </ul>
      </nav>
      <div className="min-h-0 overflow-y-auto bg-surface">
        <CaTrustCard
          caStatus={caStatus}
          caError={caError}
          mitmHosts={mitmHosts}
          savingConfig={saving}
          busy={isBusy('ca')}
          exporting={isBusy('export')}
          onTrust={() => handleCaTrustToggle(true)}
          onUntrust={() => handleCaTrustToggle(false)}
          onExport={handleExportCert}
          onRetry={refreshCaStatus}
          onToggleSystemProxy={(enabled) => void updateMitmConfig({ systemProxyChain: enabled })}
          onAddMitmHost={handleAddMitmHost}
          onRemoveMitmHost={handleRemoveMitmHost}
        />
        <section aria-label={t('integrations.compatTitle')} className="mx-auto max-w-3xl px-8 pt-3">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-line/85 bg-surface-2/50 px-5 py-3 text-xs">
            <span className="font-medium text-fg">{t('integrations.compatTitle')}</span>
            <div className="flex flex-wrap items-center gap-3">
              {compatEndpoints.map((ep) => (
                <span key={ep.url} className="inline-flex items-center gap-1.5">
                  <span className="text-fg-subtle">{ep.label}</span>
                  <code className="font-mono text-info">{ep.url}</code>
                  <CopyButton compact text={ep.url} label={t('integrations.copyEntry')} />
                </span>
              ))}
            </div>
          </div>
        </section>
        <ToolDetail
          key={selected.kind}
          profile={selected}
          port={config.proxyPort}
          liveCount={liveCounts.get(selected.kind) ?? 0}
          runningNotice={runningByKind.get(selected.kind) ?? null}
          peerRelays={runtimeHealth?.peerRelays ?? []}
          configDrift={(runtimeHealth?.configDrifts ?? []).find((d) => d.kind === selected.kind) ?? null}
          shell={shell}
          caStatus={caStatus}
          caBusy={isBusy('ca')}
          onTrustCa={() => handleCaTrustToggle(true)}
          onShell={setShell}
          onRefresh={refreshAll}
        />
      </div>
    </div>
  );
}
