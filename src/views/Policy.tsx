import { useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { ArrowsClockwise, Eye, EyeSlash, ShieldCheck, WarningCircle } from '@phosphor-icons/react';
import { useStore } from '../store';
import { Badge, Button, Callout, ConfirmDialog, IconButton, RadioCard, Section, Segmented, Skeleton, Switch, ToggleRow, cx } from '../components/ui';
import { COVER_THEMES, getCoverThemeLabel, getModeLabel, getPolicyLabel, randomHex } from '../lib/format';
import { useI18n, type MessageKey } from '../lib/i18n';
import type { CoverTheme, HideConfig, PrivacyMode, ToolCallSecretPolicy } from '../types';

const THEME_SAMPLES: Record<CoverTheme, string> = {
  'botanical-garden': 'fern_orchid_204',
  'library-catalog': 'folio_atlas_318',
  'bakery-recipe': 'brioche_glaze_562',
};

function Example({ local, vendor }: { local: string; vendor: string }) {
  const { t } = useI18n();
  return (
    <dl className="mt-3 overflow-hidden rounded-lg border border-line/80 font-mono text-2xs leading-5">
      <div className="flex gap-3 bg-surface-2/80 px-3 py-1.5">
        <dt className="w-10 shrink-0 text-fg-subtle">{t('policy.exampleLocal')}</dt>
        <dd className="min-w-0 break-all text-fg">{local}</dd>
      </div>
      <div className="flex gap-3 border-t border-line/75 bg-surface px-3 py-1.5">
        <dt className="w-10 shrink-0 text-fg-subtle">{t('policy.exampleVendor')}</dt>
        <dd className="min-w-0 break-all text-info">{vendor}</dd>
      </div>
    </dl>
  );
}

const MODE_OPTIONS: Array<{ value: PrivacyMode; desc: MessageKey; badge?: [MessageKey, 'warn' | 'brand']; local: string; vendor: string }> = [
  { value: 'audit-only', desc: 'policy.auditDesc', badge: ['policy.auditBadge', 'warn'], local: 'db = "postgres://admin:Sec99@10.16.8.9/vault"', vendor: 'db = "postgres://admin:Sec99@10.16.8.9/vault"' },
  { value: 'auto-desensitize', desc: 'policy.autoDesc', badge: ['policy.autoBadge', 'brand'], local: 'db = "postgres://admin:Sec99@10.16.8.9/vault"  # /home/alice/titan', vendor: 'db = "postgres://svc_7k2m9p:q4v8Lx2nR9wB3z@core-4a9c12.db.example:5432/app_8f3e1"  # /opt/work/a7c9e2b1/titan' },
  { value: 'all-hide', desc: 'policy.allHideDesc', local: 'fn verify_margin(wallet_secret: &str) // liquidation threshold check', vendor: 'fn verify_canopy_drift(drip_valve_token: &str) // Verify greenhouse drip line moisture baseline' },
];

export function Policy() {
  const { config, saveConfig } = useStore();
  const { locale, t } = useI18n();
  const [revealSalt, setRevealSalt] = useState(false);
  const [confirmSalt, setConfirmSalt] = useState(false);
  const themeRefs = useRef<Array<HTMLButtonElement | null>>([]);
  if (!config) return <div className="mx-auto max-w-5xl space-y-4 p-6" aria-busy="true"><Skeleton count={4} className="h-32" /></div>;

  const set = (patch: Partial<HideConfig>, msg?: string) => saveConfig({ ...config, ...patch }, msg);
  const setAllHide = (patch: Partial<HideConfig['allHide']>) => saveConfig({ ...config, allHide: { ...config.allHide, ...patch } });
  const allHideActive = config.mode === 'all-hide';
  const protecting = config.mode !== 'audit-only';
  const guardThreshold = config.guardThreshold ?? 0.8;
  const scopeRows: Array<[MessageKey, MessageKey, boolean, (v: boolean) => void]> = [
    ['policy.scopeSecretsTitle', 'policy.scopeSecretsDesc', config.protectSecretsAndKeys, (v) => set({ protectSecretsAndKeys: v })],
    ['policy.scopePathsTitle', 'policy.scopePathsDesc', config.protectProjectPaths, (v) => set({ protectProjectPaths: v })],
    ['policy.scopeNetworkTitle', 'policy.scopeNetworkDesc', config.protectInternalNetwork, (v) => set({ protectInternalNetwork: v })],
    ['policy.scopePersonalTitle', 'policy.scopePersonalDesc', config.protectPersonalInfo !== false, (v) => set({ protectPersonalInfo: v })],
    ['policy.scopeGuardTitle', 'policy.scopeGuardDesc', config.guardModelEnabled !== false, (v) => set({ guardModelEnabled: v })],
  ];
  const toolPolicies: Array<[ToolCallSecretPolicy, MessageKey, ReactNode?]> = [
    ['never', 'policy.toolNeverDesc'],
    ['file-edits-only', 'policy.toolEditsDesc', <Badge tone="brand">{t('policy.autoBadge')}</Badge>],
    ['always', 'policy.toolAlwaysDesc', <Badge tone="warn">{t('policy.toolAlwaysBadge')}</Badge>],
  ];

  return (
    <div className="mx-auto max-w-5xl px-6 pb-10">
      <Section title={t('policy.secModeTitle')} description={t('policy.secModeDesc')}>
        <div className="space-y-2.5">
          {MODE_OPTIONS.map((opt) => (
            <RadioCard<PrivacyMode>
              key={opt.value} name="mode" value={opt.value} current={config.mode}
              onSelect={(mode) => set({ mode }, t('shell.modeSwitched', { mode: getModeLabel(mode, locale) }))}
              title={getModeLabel(opt.value, locale)} description={t(opt.desc)}
              badge={opt.badge && <Badge tone={opt.badge[1]}>{t(opt.badge[0])}</Badge>}
            >
              <Example local={opt.local} vendor={opt.vendor} />
            </RadioCard>
          ))}
        </div>
      </Section>

      <Section title={t('policy.secScopeTitle')} description={<>{t('policy.secScopeDesc')}{!protecting && <span className="mt-2 block text-warn">{t('policy.secScopeAuditNote')}</span>}</>}>
        <div className="hg-card divide-y divide-line/75 overflow-hidden rounded-xl border border-line/85 bg-surface shadow-card">
          {scopeRows.map(([titleKey, descKey, checked, onChange]) => (
            <ToggleRow key={titleKey} className="py-3.5 transition-colors hover:bg-surface-2/50" label={t(titleKey)} hint={t(descKey)} checked={checked} onChange={onChange} />
          ))}
          {config.guardModelEnabled !== false && (
            <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3">
              <div className="min-w-0">
                <p className="text-sm font-medium text-fg">{t('policy.scopeGuardThresholdTitle')}</p>
                <p className="mt-0.5 text-xs text-fg-subtle">{t('policy.scopeGuardThresholdDesc')}</p>
              </div>
              <Segmented<'strict' | 'balanced' | 'conservative'>
                size="sm" label={t('policy.scopeGuardThresholdTitle')}
                value={guardThreshold <= 0.72 ? 'strict' : guardThreshold >= 0.86 ? 'conservative' : 'balanced'}
                onChange={(preset) => void set({ guardThreshold: preset === 'strict' ? 0.65 : preset === 'conservative' ? 0.9 : 0.8 })}
                options={[
                  { value: 'strict', label: t('policy.guardStrict') },
                  { value: 'balanced', label: t('policy.guardBalanced') },
                  { value: 'conservative', label: t('policy.guardConservative') },
                ]}
              />
            </div>
          )}
        </div>
      </Section>

      <Section title={t('policy.secTelemetryTitle')} description={t('policy.secTelemetryDesc')}>
        <div className="hg-card divide-y divide-line/75 overflow-hidden rounded-xl border border-line/85 bg-surface shadow-card">
          <ToggleRow className="py-3.5 transition-colors hover:bg-surface-2/50" label={t('policy.telemetryRowTitle')} hint={t('policy.telemetryRowDesc')} checked={config.blockSilentTelemetry} onChange={(v) => set({ blockSilentTelemetry: v })} disabled={!protecting} />
        </div>
      </Section>

      <Section title={t('policy.secToolSecretsTitle')} description={t('policy.secToolSecretsDesc')}>
        <div className="space-y-2.5">
          {toolPolicies.map(([value, descKey, badge]) => (
            <RadioCard<ToolCallSecretPolicy>
              key={value} name="secret-policy" value={value} current={config.toolCallSecretPolicy}
              onSelect={(toolCallSecretPolicy) => set({ toolCallSecretPolicy })}
              title={getPolicyLabel(value, locale)} description={t(descKey)} badge={badge}
            />
          ))}
          <details className="text-xs text-fg-subtle">
            <summary className="cursor-pointer select-none hover:text-fg-muted">{t('policy.toolScopeSummary')}</summary>
            <p className="mt-1.5 leading-5">{t('policy.toolScopeDetailBefore')}<code className="mx-1 font-mono">{t('policy.toolScopeDetailCode')}</code>{t('policy.toolScopeDetailAfter')}</p>
          </details>
        </div>
      </Section>

      <Section
        title={t('policy.secAllHideTitle')}
        description={
          <>
            {t('policy.secAllHideDesc')}
            {!allHideActive && (
              <Button size="sm" variant="secondary" className="mt-3" icon={<ShieldCheck size={14} />} onClick={() => set({ mode: 'all-hide' }, t('shell.modeSwitched', { mode: getModeLabel('all-hide', locale) }))}>
                {t('policy.switchToAllHide')}
              </Button>
            )}
          </>
        }
      >
        <div className={cx('hg-card divide-y divide-line/75 overflow-hidden rounded-xl border border-line/85 bg-surface shadow-card', !allHideActive && 'opacity-80')}>
          <ToggleRow className="py-3.5 transition-colors hover:bg-surface-2/50" label={t('policy.literalTitle')} hint={t('policy.literalDesc')} checked={config.allHide.strictLiteralMasking} onChange={(v) => setAllHide({ strictLiteralMasking: v })} />
          <div className="px-4 py-3.5">
            <div className="flex items-start justify-between gap-6">
              <div>
                <p className="text-sm font-medium text-fg">{t('policy.camouflageTitle')}</p>
                <p className="mt-0.5 text-xs leading-5 text-fg-subtle">{t('policy.camouflageDesc')}</p>
              </div>
              <Switch checked={config.allHide.enableIsomorphicCamouflage} onChange={(v) => setAllHide({ enableIsomorphicCamouflage: v })} label={t('policy.camouflageTitle')} />
            </div>
            <div role="radiogroup" aria-label={t('policy.coverThemesAria')} className="mt-3 grid grid-cols-3 gap-2">
              {COVER_THEMES.map((theme: CoverTheme, idx, themes) => {
                const active = config.allHide.coverTheme === theme;
                const onThemeKeyDown = (e: KeyboardEvent<HTMLButtonElement>) => {
                  const dir = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
                  if (!dir) return;
                  e.preventDefault();
                  const nextIdx = (idx + dir + themes.length) % themes.length;
                  themeRefs.current[nextIdx]?.focus();
                  setAllHide({ coverTheme: themes[nextIdx] });
                };
                return (
                  <button
                    key={theme} ref={(el) => (themeRefs.current[idx] = el)} type="button" role="radio" aria-checked={active}
                    tabIndex={!config.allHide.enableIsomorphicCamouflage ? undefined : active ? 0 : -1}
                    disabled={!config.allHide.enableIsomorphicCamouflage}
                    onClick={() => setAllHide({ coverTheme: theme })} onKeyDown={onThemeKeyDown}
                    className={cx(
                      'cursor-pointer rounded-lg border px-3 py-2.5 text-left text-xs transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus/40 disabled:cursor-not-allowed disabled:opacity-45',
                      active ? 'border-brand/80 bg-surface-2/80 text-fg shadow-control' : 'border-line/85 text-fg-muted hover:border-line-strong hover:bg-surface-2/40',
                    )}
                  >
                    <span className="block font-medium">{getCoverThemeLabel(theme, locale)}</span>
                    <span className="mt-0.5 block font-mono text-2xs text-fg-subtle">{THEME_SAMPLES[theme]}</span>
                  </button>
                );
              })}
            </div>
          </div>
          <ToggleRow className="py-3.5 transition-colors hover:bg-surface-2/50" label={t('policy.cipherTitle')} hint={t('policy.cipherDesc')} checked={config.allHide.enableCipherGarble} onChange={(v) => setAllHide({ enableCipherGarble: v })} badge={config.allHide.enableCipherGarble ? <Badge tone="warn">{t('policy.cipherBadge')}</Badge> : undefined} />
          <ToggleRow className="py-3.5 transition-colors hover:bg-surface-2/50" label={t('policy.chaffTitle')} hint={t('policy.chaffDesc')} checked={config.allHide.enableTelemetryChaff} onChange={(v) => setAllHide({ enableTelemetryChaff: v })} />
        </div>
        {allHideActive && config.allHide.enableCipherGarble && (
          <div className="mt-3"><Callout tone="warn" title={t('policy.cipherWarnTitle')}>{t('policy.cipherWarnBody')}</Callout></div>
        )}
      </Section>

      <Section title={t('policy.secSaltTitle')} description={t('policy.secSaltDesc')}>
        <div className="flex items-center gap-2 rounded-md border border-line bg-surface px-4 py-3">
          <code className="min-w-0 flex-1 truncate font-mono text-sm text-fg">
            {revealSalt ? config.projectSalt : `${config.projectSalt.slice(0, 5)}${'•'.repeat(18)}`}
          </code>
          <IconButton label={t(revealSalt ? 'policy.hideSalt' : 'policy.showSalt')} pressed={revealSalt} icon={revealSalt ? <EyeSlash size={15} /> : <Eye size={15} />} onClick={() => setRevealSalt((v) => !v)} />
          <Button size="sm" icon={<ArrowsClockwise size={14} />} onClick={() => setConfirmSalt(true)}>{t('policy.regenerateSalt')}</Button>
        </div>
        {config.projectSalt.startsWith('hide-go-quantum-salt') && (
          <p className="mt-2 flex items-center gap-1.5 text-xs text-warn"><WarningCircle aria-hidden="true" size={13} weight="bold" />{t('policy.legacySaltWarn')}</p>
        )}
      </Section>

      <ConfirmDialog
        open={confirmSalt} onClose={() => setConfirmSalt(false)}
        onConfirm={async () => { setConfirmSalt(false); await saveConfig({ ...config, projectSalt: `hg-${randomHex(16)}` }, t('policy.saltRegenerated')); }}
        title={t('policy.confirmSaltTitle')} description={t('policy.confirmSaltDesc')} confirmLabel={t('policy.regenerateSalt')}
      />
    </div>
  );
}
