import zhCN from './zh-CN.json';
import en from './en.json';

export type Locale = 'zh-CN' | 'en';
export type Messages = typeof zhCN;
export type MessageKey = keyof Messages;

export const DEFAULT_FALLBACK_LOCALE: Locale = 'en';
export const MESSAGES: Record<Locale, Messages> = { 'zh-CN': zhCN, en };

export interface LocaleMeta {
  code: Locale;
  nativeName: string;
  intlTag: string;
}

export const SUPPORTED_LOCALES: LocaleMeta[] = [
  { code: 'zh-CN', nativeName: '简体中文', intlTag: 'zh-CN' },
  { code: 'en', nativeName: 'English', intlTag: 'en-US' },
];

export const LOCALE_META: Record<Locale, LocaleMeta> = {
  'zh-CN': SUPPORTED_LOCALES[0],
  en: SUPPORTED_LOCALES[1],
};
