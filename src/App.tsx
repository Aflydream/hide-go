import { useEffect, useMemo, useRef, useState, type ComponentType, type ReactNode } from 'react';
import {
  ArrowsClockwise, ArrowsLeftRight, BracketsAngle, ChartLineUp, Eye, EyeSlash, Gear,
  Lightning, PaperPlaneTilt, Plugs, ShieldCheck, Vault as VaultIcon, WarningCircle, WifiSlash,
} from '@phosphor-icons/react';
import { StoreProvider, isAuthError, useStore } from './store';
import { api } from './lib/api';
import { Badge, Button, Dialog, Segmented, ToastProvider, cx, useToast, type SegmentTone } from './components/ui';
import { ColorSchemeProvider, WindowFrame } from './components/WindowFrame';
import type { Route } from './lib/hooks';
import { formatCount, formatDuration, getHarnessLabel, getModeLabel, joinList } from './lib/format';
import { I18nProvider, translate, useI18n, type Locale, type MessageKey } from './lib/i18n';
import type { PrivacyMode } from './types';
import { Overview } from './views/Overview';
import { Traffic } from './views/Traffic';
import { Policy } from './views/Policy';
import { Integrations } from './views/Integrations';
import { VaultView } from './views/Vault';
import { Rules } from './views/Rules';
import { Settings } from './views/Settings';
import { SimulateDialog } from './views/SimulateDialog';

const NAV_SPECS: Array<{ route: Route; icon: ReactNode; view: ComponentType }> = [
  { route: 'overview', icon: <ChartLineUp size={18} />, view: Overview },
  { route: 'traffic', icon: <ArrowsLeftRight size={18} />, view: Traffic },
  { route: 'policy', icon: <ShieldCheck size={18} />, view: Policy },
  { route: 'rules', icon: <BracketsAngle size={18} />, view: Rules },
  { route: 'vault', icon: <VaultIcon size={18} />, view: VaultView },
  { route: 'integrations', icon: <Plugs size={18} />, view: Integrations },
  { route: 'settings', icon: <Gear size={18} />, view: Settings },
];

const MODE_SPECS: Array<[PrivacyMode, ReactNode, MessageKey, SegmentTone]> = [
  ['audit-only', <Eye size={14} />, 'mode.auditOnlyDesc', 'warn'],
  ['auto-desensitize', <ShieldCheck size={14} />, 'mode.autoDesensitizeDesc', 'brand'],
  ['all-hide', <EyeSlash size={14} />, 'mode.allHideDesc', 'ink'],
];

const getNavItems = (locale: Locale) =>
  NAV_SPECS.map((s) => ({
    ...s,
    label: translate(locale, `nav.${s.route}` as MessageKey),
    title: translate(locale, `nav.${s.route}Title` as MessageKey),
    description: translate(locale, `nav.${s.route}Desc` as MessageKey),
  }));

type NavItem = ReturnType<typeof getNavItems>[number];

function StatusBanner({ tone, role, icon, title, body, actions }: {
  tone: 'danger' | 'warn'; role?: 'alert' | 'status'; icon: ReactNode; title: string; body: string; actions?: ReactNode;
}) {
  return (
    <div role={role} className={cx('mx-5 mt-3 flex items-center gap-2.5 rounded-xl border px-4 py-2 text-xs', tone === 'danger' ? 'border-danger/25 bg-danger/10 py-2.5 text-danger' : 'border-warn/25 bg-warn/10')}>
      <span aria-hidden="true" className={cx('flex shrink-0', tone === 'warn' && 'text-warn')}>{icon}</span>
      <span className={cx('font-semibold', tone === 'warn' && 'text-warn')}>{title}</span>
      <span className="truncate text-fg-muted">{body}</span>
      {actions && <div className="ml-auto flex shrink-0 items-center gap-3">{actions}</div>}
    </div>
  );
}

function Sidebar({ navItems }: { navItems: NavItem[] }) {
  const { route, navigate, logs, vault, status, config, statusError, updateInfo } = useStore();
  const { locale, t } = useI18n();
  const liveCount = useMemo(() => logs.reduce((n, l) => n + (l.simulated ? 0 : 1), 0), [logs]);
  const online = !!status && !statusError;
  const counts: Partial<Record<Route, number>> = { traffic: liveCount, vault: status?.activeVaultTokens ?? vault.length, rules: config?.customRules.length };
  return (
    <aside className="flex w-[212px] shrink-0 flex-col bg-bg px-2.5 pb-2.5 pt-1 max-[1180px]:w-14 max-[1180px]:px-1.5" aria-label={t('shell.navAria')}>
      <nav className="flex-1 space-y-0.5" aria-label={t('shell.viewsAria')}>
        {navItems.map((item) => {
          const active = item.route === route, count = counts[item.route];
          return (
            <button
              key={item.route}
              type="button"
              onClick={() => navigate(item.route)}
              aria-current={active ? 'page' : undefined}
              title={item.label}
              className={cx(
                'relative flex h-9 w-full cursor-pointer items-center gap-2.5 rounded-lg px-2.5 text-[13px] transition-all max-[1180px]:justify-center max-[1180px]:px-0',
                active ? 'hg-nav-active bg-surface font-medium text-fg shadow-control' : 'text-fg-muted hover:bg-surface-3/70 hover:text-fg',
              )}
            >
              <span aria-hidden="true" className={cx('flex shrink-0', active ? 'text-fg' : 'text-fg-subtle')}>{item.icon}</span>
              <span className="flex-1 truncate text-left max-[1180px]:sr-only">{item.label}</span>
              {item.route === 'settings' && !!updateInfo?.updateAvailable && (
                <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full bg-info max-[1180px]:absolute max-[1180px]:right-2 max-[1180px]:top-2" />
              )}
              {count !== undefined && count > 0 && (
                <span className="tabular rounded-full bg-surface-3 px-1.5 py-px font-mono text-2xs text-fg-subtle max-[1180px]:hidden">{formatCount(count, locale)}</span>
              )}
            </button>
          );
        })}
      </nav>
      <div className="mt-2 rounded-xl border border-line/80 bg-surface/90 px-3 py-2.5 shadow-control max-[1180px]:hidden">
        <div role="status" aria-live="polite">
          <div className="flex items-center gap-2 text-xs">
            <span aria-hidden="true" className={cx('h-2 w-2 rounded-full', online ? 'bg-ok' : 'bg-danger')} />
            <span className="font-medium text-fg">{t(online ? 'shell.online' : 'shell.offline')}</span>
            {config && <span className="tabular ml-auto font-mono text-2xs text-fg-subtle">:{config.proxyPort}</span>}
          </div>
          {status && <p className="tabular mt-1 pl-4 text-2xs text-fg-subtle">{t('shell.uptime', { duration: formatDuration(status.uptimeSecs, locale) })}</p>}
        </div>
      </div>
    </aside>
  );
}

function TopBar({ navItems }: { navItems: NavItem[] }) {
  const { route, config, saveConfig, openSimulator } = useStore();
  const { locale, t } = useI18n();
  const item = navItems.find((n) => n.route === route) ?? navItems[0];
  const modeOptions = useMemo(() => MODE_SPECS.map(([value, icon, descKey, tone]) => ({
    value, label: getModeLabel(value, locale), icon, title: translate(locale, descKey), tone,
  })), [locale]);
  return (
    <header className="flex h-[54px] shrink-0 items-center justify-between gap-4 border-b border-line/75 bg-surface px-6">
      <div className="flex min-w-0 items-baseline gap-2.5">
        <h1 id="view-title" tabIndex={-1} className="w-fit shrink-0 text-[15px] font-semibold tracking-tight text-fg focus:outline-none">{item.title}</h1>
        <p className="truncate text-xs text-fg-subtle max-[1120px]:hidden">{item.description}</p>
      </div>
      <div role="toolbar" aria-label={t('shell.quickControlsAria')} className="flex shrink-0 items-center gap-2.5">
        <div role="group" aria-label={t('shell.requestTestAria')}>
          <Button size="sm" variant="secondary" icon={<PaperPlaneTilt size={13} />} onClick={openSimulator}>{t('shell.simulate')}</Button>
        </div>
        {config ? (
          <Segmented label={t('shell.globalModeAria')} value={config.mode} onChange={(mode) => mode !== config.mode && saveConfig({ ...config, mode }, t('shell.modeSwitched', { mode: getModeLabel(mode, locale) }))} options={modeOptions} />
        ) : (
          <span className="h-8 w-[260px] animate-pulse rounded-lg bg-surface-3" aria-hidden="true" />
        )}
      </div>
    </header>
  );
}

function ShellBanners() {
  const { statusError, config, route, runtimeHealth, navigate, refreshHarnesses, refreshRuntimeHealth, refreshConfig } = useStore();
  const { locale, t } = useI18n();
  const toast = useToast();
  const [reconnecting, setReconnecting] = useState(false);

  const drifts = runtimeHealth?.configDrifts ?? [];
  const pendingRestart = runtimeHealth?.runningHarnesses.filter((h) => h.needsRestart) ?? [];

  const reconnectAll = async () => {
    setReconnecting(true);
    try {
      const results = await Promise.all(drifts.map((d) => api.connectHarness(d.kind)));
      await Promise.all([refreshHarnesses(), refreshRuntimeHealth(), refreshConfig()]);
      const ok = results.filter((r) => r.ok).length;
      toast.push({ tone: ok === results.length ? 'brand' : 'warn', title: t('shell.driftReconnectDone', { count: ok }) });
    } catch (e) {
      toast.push({ tone: 'danger', title: t('integrations.connectFailedToast'), body: (e as Error).message });
    } finally { setReconnecting(false); }
  };

  return (
    <>
      {statusError && (
        <StatusBanner tone="danger" role="alert" icon={<WifiSlash size={15} weight="bold" />} title={t(isAuthError(statusError) ? 'shell.invalidTokenTitle' : 'shell.unreachableTitle')} body={t(isAuthError(statusError) ? 'shell.invalidTokenBody' : 'shell.unreachableBody')} />
      )}
      {config?.mode === 'audit-only' && route !== 'policy' && (
        <StatusBanner tone="warn" icon={<Lightning size={14} weight="fill" />} title={t('shell.auditBannerTitle')} body={t('shell.auditBannerBody')} actions={
          <button type="button" onClick={() => navigate('policy')} className="cursor-pointer font-medium text-fg underline-offset-2 hover:underline">{t('shell.auditBannerAction')}</button>
        } />
      )}
      {drifts.length > 0 && (
        <StatusBanner tone="warn" role="status" icon={<WarningCircle size={14} weight="bold" />} title={t('shell.driftBannerTitle', { tools: joinList(drifts.map((d) => getHarnessLabel(d.kind, locale)), locale) })} body={t('shell.driftBannerBody')} actions={
          <>
            <button type="button" onClick={() => navigate('integrations', { tool: drifts[0]!.kind })} className="cursor-pointer font-medium text-fg-muted underline-offset-2 hover:text-fg hover:underline">{t('shell.driftBannerInspect')}</button>
            <button type="button" disabled={reconnecting} onClick={() => void reconnectAll()} className="cursor-pointer font-medium text-fg underline-offset-2 hover:underline disabled:opacity-50">{t('shell.driftBannerReconnect')}</button>
          </>
        } />
      )}
      {pendingRestart.length > 0 && (
        <StatusBanner tone="warn" role="status" icon={<ArrowsClockwise size={14} weight="bold" />} title={t('shell.restartBannerTitle', { tools: joinList(pendingRestart.map((h) => getHarnessLabel(h.kind, locale)), locale) })} body={t('shell.restartBannerBody')} actions={
          <button type="button" onClick={() => navigate('integrations', { tool: pendingRestart[0]!.kind })} className="cursor-pointer font-medium text-fg underline-offset-2 hover:underline">{t('shell.restartBannerAction')}</button>
        } />
      )}
    </>
  );
}

function ConflictResolutionModal() {
  const { config, runtimeHealth, resolveConflict } = useStore();
  const { t } = useI18n();
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);
  const conflict = config?.mode !== 'audit-only' ? (runtimeHealth?.conflicts[0] ?? null) : null;

  const run = async (key: string, fn: () => Promise<unknown>) => {
    setBusy(key);
    try { await fn(); } finally { setBusy(null); }
  };

  return (
    <Dialog
      open={Boolean(conflict)}
      dismissible={busy === null}
      onClose={() => { if (busy !== null || !conflict) return; void run('dismiss', () => resolveConflict(conflict.id, 'dismiss')); }}
      title={t('conflict.title')}
      description={t('conflict.description')}
      width="max-w-lg"
      footer={conflict && (
        <div className="flex w-full flex-wrap items-center justify-end gap-2">
          <Button size="sm" variant="ghost" disabled={busy !== null} onClick={() => void run('dismiss', () => resolveConflict(conflict.id, 'dismiss'))}>{t('conflict.actionIgnore')}</Button>
          <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run('switch', () => resolveConflict(conflict.id, 'switch-hidego-audit'))}>{t('conflict.actionSwitchAudit')}</Button>
          <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run('quit', () => api.quitDesktop().catch(() => toast.push({ tone: 'warn', title: t('conflict.quitUnsupportedTitle'), body: t('conflict.quitUnsupportedBody') })))}>{t('conflict.actionQuitHideGo')}</Button>
          {conflict.canStopPeer && <Button size="sm" variant="danger" disabled={busy !== null} onClick={() => void run('stop', () => resolveConflict(conflict.id, 'stop-peer'))}>{t('conflict.actionStopPeer', { peer: conflict.peerName })}</Button>}
        </div>
      )}
    >
      {conflict && (
        <div className="space-y-3 text-xs">
          <div className="flex items-start gap-2.5 rounded-md border border-warn/40 bg-warn/10 p-3">
            <WarningCircle aria-hidden="true" size={16} weight="bold" className="mt-0.5 shrink-0 text-warn" />
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-semibold text-fg">{conflict.peerName}</span>
                {conflict.port ? <Badge tone="warn">127.0.0.1:{conflict.port}</Badge> : null}
                {conflict.pid ? <Badge tone="neutral">PID {conflict.pid}</Badge> : null}
              </div>
              <p className="break-all leading-5 text-fg-muted">{conflict.detail}</p>
            </div>
          </div>
          <p className="leading-5 text-fg-muted">{t('conflict.guidance')}</p>
        </div>
      )}
    </Dialog>
  );
}

function Main() {
  const { route } = useStore();
  const mainRef = useRef<HTMLElement>(null);
  useEffect(() => { mainRef.current?.scrollTo({ top: 0 }); }, [route]);
  const ActiveView = (NAV_SPECS.find((s) => s.route === route) ?? NAV_SPECS[0]).view;
  return <main ref={mainRef} id="main" tabIndex={-1} className="min-h-0 flex-1 overflow-y-auto focus:outline-none"><ActiveView /></main>;
}

function Shell() {
  const { simulatorOpen, closeSimulator, status, statusError, config } = useStore();
  const { locale, t } = useI18n();
  const navItems = useMemo(() => getNavItems(locale), [locale]);
  useEffect(() => { document.title = status ? t('shell.requestsTitle', { count: formatCount(status.totalRequests, locale) }) : t('shell.consoleTitle'); }, [status, locale, t]);
  const online = !!status && !statusError;
  const statusChip = (
    <span className={cx('inline-flex items-center gap-1.5 rounded-full border px-2 py-px font-mono text-2xs max-[1000px]:hidden', online ? 'border-line bg-surface text-fg-muted shadow-control' : 'border-line bg-surface-2 text-fg-subtle')}>
      <span aria-hidden="true" className={cx('h-1.5 w-1.5 rounded-full', online ? 'bg-ok' : 'bg-danger')} />127.0.0.1:{config?.proxyPort ?? 18787}
    </span>
  );
  return (
    <WindowFrame title={t('shell.appName')} badge={status ? `v${status.version}` : undefined} statusSlot={statusChip} minWidthClass="min-w-[960px]">
      <a href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main')?.focus(); }} className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-12 focus:z-[70] focus:rounded-lg focus:border focus:border-line-strong focus:bg-surface focus:px-3 focus:py-2 focus:text-sm">{t('shell.skipToContent')}</a>
      <div className="flex min-h-0 flex-1 bg-bg">
        <Sidebar navItems={navItems} />
        <div className="flex min-w-0 flex-1 flex-col pb-2.5 pr-2.5">
          <div className="hg-sheet flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-line/85 bg-surface shadow-sheet">
            <TopBar navItems={navItems} />
            <ShellBanners />
            <Main />
          </div>
        </div>
      </div>
      <SimulateDialog open={simulatorOpen} onClose={closeSimulator} />
      <ConflictResolutionModal />
    </WindowFrame>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <ColorSchemeProvider>
        <ToastProvider>
          <StoreProvider><Shell /></StoreProvider>
        </ToastProvider>
      </ColorSchemeProvider>
    </I18nProvider>
  );
}
