import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import { DEFAULT_FALLBACK_LOCALE, LOCALE_META, MESSAGES, SUPPORTED_LOCALES, type Locale, type MessageKey } from '../locales';
import type { HarnessKind, UiLanguage } from '../types';
import { useStoredPref } from './hooks';

export { LOCALE_META, SUPPORTED_LOCALES };
export type { Locale, MessageKey };
export type LocalePref = UiLanguage;

const LOCALE_STORAGE_KEY = 'hide-go-locale';
const VALID_PREFS = ['system', 'zh-CN', 'en'] as const;

export const normalizeLocale = (raw?: string | null): Locale =>
  raw && /^zh(?:$|[-_])/i.test(raw.trim()) ? 'zh-CN' : DEFAULT_FALLBACK_LOCALE;

export function detectSystemLocale(): Locale {
  if (typeof document !== 'undefined') {
    const meta = document.querySelector<HTMLMetaElement>('meta[name="hide-go-locale"]')?.content?.trim();
    if (meta && meta in MESSAGES) return meta as Locale;
  }
  if (typeof navigator !== 'undefined') {
    const candidate = (Array.isArray(navigator.languages) ? navigator.languages.find(Boolean) : undefined) ?? navigator.language;
    return normalizeLocale(candidate);
  }
  return DEFAULT_FALLBACK_LOCALE;
}

export function translate(locale: Locale, key: MessageKey, params?: Record<string, string | number>): string {
  const template = (MESSAGES[locale] ?? MESSAGES[DEFAULT_FALLBACK_LOCALE])[key] ?? MESSAGES[DEFAULT_FALLBACK_LOCALE][key] ?? key;
  if (!params) return template;
  return template.replace(/\{([A-Za-z0-9_]+)\}/g, (m, k) => (k in params && params[k] !== undefined ? String(params[k]) : m));
}

export function getActiveLocale(): Locale {
  try {
    const raw = localStorage.getItem(LOCALE_STORAGE_KEY);
    if (raw === 'zh-CN' || raw === 'en') return raw;
  } catch { /* ignore */ }
  return detectSystemLocale();
}

interface I18nContextValue {
  pref: LocalePref;
  locale: Locale;
  systemLocale: Locale;
  setPref: (next: LocalePref) => void;
  syncPrefFromConfig: (next?: LocalePref) => void;
  t: (key: MessageKey, params?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [pref, setPref] = useStoredPref<LocalePref>(LOCALE_STORAGE_KEY, VALID_PREFS, 'system');
  const [systemLocale, setSystemLocale] = useState<Locale>(detectSystemLocale);

  useEffect(() => {
    const onLang = () => setSystemLocale(detectSystemLocale());
    window.addEventListener('languagechange', onLang);
    return () => window.removeEventListener('languagechange', onLang);
  }, []);

  const locale: Locale = pref === 'system' ? systemLocale : pref;
  useEffect(() => { if (typeof document !== 'undefined') document.documentElement.lang = locale; }, [locale]);

  const syncPrefFromConfig = useCallback((next?: LocalePref) => {
    if (next && (VALID_PREFS as readonly string[]).includes(next)) setPref(next);
  }, [setPref]);

  const t = useCallback((key: MessageKey, params?: Record<string, string | number>) => translate(locale, key, params), [locale]);
  const value = useMemo(() => ({ pref, locale, systemLocale, setPref, syncPrefFromConfig, t }), [pref, locale, systemLocale, setPref, syncPrefFromConfig, t]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error('I18nProvider missing');
  return ctx;
}

export function localizeHarnessIntegrationNote(kind: HarnessKind, rawNote: string | null | undefined, locale: Locale) {
  if (locale === 'zh-CN' || !rawNote) return rawNote;
  const key = `harness.note.${kind}` as MessageKey;
  return key in MESSAGES[DEFAULT_FALLBACK_LOCALE] ? translate(locale, key) : rawNote;
}

export function localizeHarnessTargets(targets: string[], locale: Locale): string[] {
  if (locale === 'zh-CN') return targets;
  const [chain, shell, env] = [
    translate(locale, 'integrations.systemProxyChainTarget'),
    translate(locale, 'integrations.shellProfile'),
    translate(locale, 'integrations.envVars'),
  ];
  return targets.map((t) =>
    t.replace(/系统代理链（运行期接管，退出自动还原）/g, chain).replace(/Shell 配置文件/g, shell).replace(/环境变量/g, env),
  );
}

export function localizeSetupStepLabel(id: string, fallback: string, locale: Locale): string {
  if (locale === 'zh-CN') return fallback;
  if (id === 'dir') {
    return translate(locale, fallback.includes('校验') ? 'setup.step.dirValidate' : fallback.includes('创建') ? 'setup.step.dirCreate' : 'setup.step.dirPrepare');
  }
  if (id === 'sys') {
    return translate(locale, fallback.includes('移除') ? 'setup.step.sysUninstall' : fallback.includes('清单') ? 'setup.step.sysManifest' : 'setup.step.sysInstall');
  }
  const key = `setup.step.${id}` as MessageKey;
  return key in MESSAGES[DEFAULT_FALLBACK_LOCALE] ? translate(locale, key) : fallback;
}

const EXACT_DETAIL_KEYS: Record<string, MessageKey> = {
  完成: 'setup.detail.done', 已完成: 'setup.detail.done', 已清理: 'setup.detail.removed',
  目录不存在: 'setup.detail.dirNotFound', 主程序与后台服务: 'setup.detail.binaries',
  '主程序、运行库与资源文件': 'setup.detail.binaries',
  失败: 'setup.stepDetailFailed', '处理中…': 'setup.stepDetailWorking',
  等待中: 'setup.stepDetailPending', 已中止: 'setup.stepDetailAborted',
};

export function localizeSetupStepDetail(detail: string | null | undefined, locale: Locale): string | undefined {
  if (!detail || locale === 'zh-CN') return detail ?? undefined;
  const keptSuffix = '（已保留目录内其他文件）';
  if (detail.endsWith(keptSuffix)) {
    const head = detail.slice(0, -keptSuffix.length);
    return `${localizeSetupStepDetail(head, locale) ?? head}${translate(locale, 'setup.detail.keptOtherFiles')}`;
  }
  if (detail in EXACT_DETAIL_KEYS) return translate(locale, EXACT_DETAIL_KEYS[detail]);
  let m = /^发现\s+(\d+)\s+个$/.exec(detail);
  if (m) return translate(locale, 'setup.detail.foundCount', { count: m[1] });
  m = /^已创建\s+(\d+)\s+个快捷方式(.*)$/.exec(detail);
  if (m) return translate(locale, m[2].includes('PATH') ? 'setup.detail.shortcutsAndPath' : 'setup.detail.shortcutsOnly', { count: m[1] });
  m = /^已还原\s+(\d+)\s+项配置$/.exec(detail);
  if (m) return translate(locale, 'setup.detail.restoredConfigs', { count: m[1] });
  if (detail.startsWith('提示:') || detail.startsWith('提示：')) return translate(locale, 'setup.detail.note', { text: detail.slice(3).trim() });
  return detail;
}
