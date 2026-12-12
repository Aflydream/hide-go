import { DEFAULT_FALLBACK_LOCALE, MESSAGES } from '../locales';
import type {
  AuditSignalKind, CoverTheme, FindingKind, HarnessKind, PrivacyMode,
  RequestPurpose, Severity, ToolCallSecretPolicy, TrafficCategory,
} from '../types';
import { LOCALE_META, translate, type Locale, type MessageKey } from './i18n';

export const HARNESS_ORDER: HarnessKind[] = ['claude-code', 'codex', 'antigravity', 'zcode', 'qoder', 'cursor', 'grok-build', 'pi', 'openkodo'];
export const PURPOSE_ORDER: RequestPurpose[] = [
  'chat-inference', 'tool-result-sync', 'inline-completion', 'token-count', 'codebase-indexing',
  'file-upload', 'telemetry', 'feature-flags', 'crash-report', 'model-catalog',
  'auth-account', 'realtime-sync', 'update-extension', 'other-api',
];
export const COVER_THEMES: CoverTheme[] = ['botanical-garden', 'library-catalog', 'bakery-recipe'];
export const SEVERITY_RANK: Record<Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };

const lookup = (prefix: string, value: string, locale: Locale): string => {
  const key = `${prefix}.${value}` as MessageKey;
  return key in MESSAGES[DEFAULT_FALLBACK_LOCALE] ? translate(locale, key) : value;
};
const kebabToCamel = (s: string) => s.replace(/-([a-z])/g, (_, c: string) => c.toUpperCase());

export const getHarnessLabel = (kind: HarnessKind, locale: Locale) => lookup('harness', kind, locale);
export const getCategoryLabel = (cat: TrafficCategory, locale: Locale) => lookup('category', cat, locale);
export const getModeLabel = (mode: PrivacyMode, locale: Locale) => lookup('mode', kebabToCamel(mode), locale);
export const getCoverThemeLabel = (theme: CoverTheme, locale: Locale) => lookup('coverTheme', theme, locale);
export const getPolicyLabel = (policy: ToolCallSecretPolicy, locale: Locale) => lookup('toolPolicy', policy, locale);
export const getFindingLabel = (kind: FindingKind, locale: Locale) => lookup('finding', kind, locale);
export const getVaultCategoryLabel = (cat: string, locale: Locale) => lookup('vaultCategory', cat, locale);
export const getSeverityLabel = (sev: Severity, locale: Locale) => lookup('severity', sev, locale);
export const getAuditSignalLabel = (kind: AuditSignalKind, locale: Locale) => lookup('auditSignal', kebabToCamel(kind), locale);
export const getPurposeLabel = (purpose: RequestPurpose | undefined, locale: Locale, fallbackCategory?: TrafficCategory) =>
  purpose ? lookup('purpose', purpose, locale) : fallbackCategory ? getCategoryLabel(fallbackCategory, locale) : translate(locale, 'purpose.other-api');

export const joinList = (items: string[], locale: Locale) => items.join(locale === 'zh-CN' ? '、' : ', ');

export function randomHex(byteLen: number): string {
  const buf = new Uint8Array(byteLen);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function getPurposeTone(purpose: RequestPurpose | undefined): 'brand' | 'warn' | 'danger' | 'info' | 'neutral' {
  if (purpose === 'telemetry' || purpose === 'crash-report' || purpose === 'codebase-indexing' || purpose === 'file-upload') return 'warn';
  if (purpose === 'feature-flags' || purpose === 'realtime-sync' || purpose === 'token-count' || purpose === 'model-catalog') return 'info';
  if (purpose === 'chat-inference' || purpose === 'tool-result-sync' || purpose === 'inline-completion') return 'brand';
  return 'neutral';
}

const ACTION_EXACT: Record<string, [MessageKey, 'brand' | 'warn' | 'danger' | 'neutral' | 'info']> = {
  'tls-handshake-failed': ['action.tlsFailed', 'danger'],
  'telemetry-blocked': ['action.telemetryBlocked', 'warn'],
  'telemetry-audited': ['action.telemetryAudited', 'warn'],
  'upload-audited': ['action.uploadAudited', 'warn'],
  'chaff-injected': ['action.chaffInjected', 'warn'],
  passed: ['action.passed', 'neutral'],
  'protobuf-passed': ['action.passed', 'neutral'],
  'protobuf-audited': ['action.passed', 'neutral'],
  desensitized: ['action.desensitized', 'brand'],
  'protobuf-desensitized': ['action.desensitized', 'brand'],
};

export function describeAction(action: string, locale: Locale): { label: string; tone: 'brand' | 'warn' | 'danger' | 'neutral' | 'info' } {
  const exact = ACTION_EXACT[action];
  if (exact) return { label: translate(locale, exact[0]), tone: exact[1] };
  if (/stream-error|upstream_|failed|rejected|invalid_upstream|transformation_breaks/.test(action)) {
    return { label: translate(locale, 'action.failed'), tone: 'danger' };
  }
  if (action.includes('all-hide') || action.includes('strict-literal')) return { label: translate(locale, 'action.allHide'), tone: 'brand' };
  return { label: action, tone: 'neutral' };
}

export const formatBytes = (n: number) =>
  n < 1024 ? `${n} B` : n < 1024 * 1024 ? `${(n / 1024).toFixed(n < 10240 ? 1 : 0)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`;

const numberFormatters = new Map<Locale, Intl.NumberFormat>();
export function formatCount(n: number, locale: Locale): string {
  let fmt = numberFormatters.get(locale);
  if (!fmt) { fmt = new Intl.NumberFormat(LOCALE_META[locale].intlTag); numberFormatters.set(locale, fmt); }
  return fmt.format(n);
}

export function formatDuration(totalSecs: number, locale: Locale): string {
  const d = Math.floor(totalSecs / 86400), h = Math.floor((totalSecs % 86400) / 3600), m = Math.floor((totalSecs % 3600) / 60);
  if (d > 0) return translate(locale, 'time.daysHours', { d, h });
  if (h > 0) return translate(locale, 'time.hoursMinutes', { h, m });
  if (m > 0) return translate(locale, 'time.minutes', { m });
  return translate(locale, 'time.seconds', { s: totalSecs });
}

export const formatLatency = (ms: number) => (ms >= 1000 ? `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)} s` : `${ms} ms`);

export function prettyJson(text: string): string {
  const t = text.trim();
  if (!t.startsWith('{') && !t.startsWith('[')) return text;
  try { return JSON.stringify(JSON.parse(t), null, 2); } catch { return text; }
}

type Rec = Record<string, unknown>;
const asObj = (v: unknown): Rec | null => (v && typeof v === 'object' && !Array.isArray(v) ? (v as Rec) : null);

export function extractSseReadableText(text: string): string | null {
  if (!text) return null;
  const isSse = text.includes('data: {') || text.includes('data:{');
  const isNdjson = !isSse && text.trim().startsWith('{') && text.includes('\n{');
  if (!isSse && !isNdjson) return null;

  const thoughts: string[] = [], reply: string[] = [];
  let parsed = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    const payload = isSse ? (line.startsWith('data:') ? line.slice(5).trim() : '') : line;
    if (!payload || payload === '[DONE]' || !payload.startsWith('{')) continue;
    try {
      const obj = JSON.parse(payload) as Rec;
      parsed++;
      if (isNdjson) {
        const msg = asObj(obj.message);
        if (typeof msg?.thinking === 'string' && msg.thinking) thoughts.push(msg.thinking);
        if (typeof msg?.content === 'string' && msg.content) reply.push(msg.content);
        if (typeof obj.response === 'string' && obj.response) reply.push(obj.response);
        continue;
      }
      if (Array.isArray(obj.choices)) {
        for (const c of obj.choices) {
          const d = asObj(asObj(c)?.delta);
          if (typeof d?.reasoning_content === 'string') thoughts.push(d.reasoning_content);
          if (typeof d?.content === 'string') reply.push(d.content);
        }
      }
      const evType = typeof obj.type === 'string' ? obj.type : '';
      if (typeof obj.delta === 'string') {
        if (evType.includes('reasoning')) thoughts.push(obj.delta);
        else if (evType.endsWith('.delta')) reply.push(obj.delta);
      } else if (evType === 'content_block_delta') {
        const d = asObj(obj.delta);
        if (typeof d?.thinking === 'string') thoughts.push(d.thinking);
        if (typeof d?.text === 'string') reply.push(d.text);
        if (typeof d?.partial_json === 'string') reply.push(d.partial_json);
      }
      const cands = Array.isArray(obj.candidates) ? obj.candidates : Array.isArray(asObj(obj.response)?.candidates) ? (asObj(obj.response)!.candidates as unknown[]) : null;
      if (cands) {
        for (const cand of cands) {
          const parts = asObj(asObj(cand)?.content)?.parts;
          if (!Array.isArray(parts)) continue;
          for (const part of parts) {
            const p = asObj(part);
            if (typeof p?.text === 'string' && p.text) (p.thought === true ? thoughts : reply).push(p.text);
          }
        }
      }
    } catch { /* skip partial event */ }
  }
  if (!parsed || (!thoughts.length && !reply.length)) return null;
  const [ts, rs] = [thoughts.join(''), reply.join('')];
  return ts && rs ? `[Thinking]\n${ts}\n\n${rs}` : rs || `[Thinking]\n${ts}`;
}

const ROLE_LABELS: Record<string, string> = { user: 'User', assistant: 'Assistant', model: 'Assistant', system: 'System', developer: 'System', tool: 'Tool', function: 'Tool' };
const formatRole = (role: unknown) => {
  const r = typeof role === 'string' ? role.toLowerCase() : 'message';
  return ROLE_LABELS[r] ?? (r.charAt(0).toUpperCase() + r.slice(1));
};

function collectContentBlocks(content: unknown): string[] {
  if (typeof content === 'string') return content ? [content] : [];
  if (!Array.isArray(content)) return [];
  const out: string[] = [];
  for (const item of content) {
    if (typeof item === 'string') { if (item) out.push(item); continue; }
    const b = asObj(item);
    if (!b) continue;
    if (b.type === 'thinking' && typeof b.thinking === 'string') out.push(`[Thinking]\n${b.thinking}`);
    else if (typeof b.text === 'string' && b.text) out.push(b.thought === true ? `[Thinking]\n${b.text}` : b.text);
    else if (b.type === 'tool_use') out.push(`[Tool Call: ${typeof b.name === 'string' ? b.name : 'tool'}]\n${JSON.stringify(b.input ?? {}, null, 2)}`);
    else if (b.type === 'tool_result') {
      const inner = typeof b.content === 'string' ? b.content : collectContentBlocks(b.content).join('\n');
      if (inner) out.push(`[Tool Result]\n${inner}`);
    } else if (asObj(b.functionCall)) {
      const fc = b.functionCall as Rec;
      out.push(`[Tool Call: ${typeof fc.name === 'string' ? fc.name : 'function'}]\n${JSON.stringify(fc.args ?? {}, null, 2)}`);
    } else if (asObj(b.functionResponse)) {
      const fr = b.functionResponse as Rec;
      out.push(`[Tool Result: ${typeof fr.name === 'string' ? fr.name : 'function'}]\n${JSON.stringify(fr.response ?? {}, null, 2)}`);
    }
  }
  return out;
}

export function extractRequestReadableText(text: string): string | null {
  const trimmed = text.trim();
  if (!trimmed.startsWith('{')) return null;
  let obj: Rec | null;
  try { obj = asObj(JSON.parse(trimmed)); } catch { return null; }
  if (!obj) return null;

  const turns: string[] = [], systemBlocks: string[] = [];
  const inner = asObj(obj.request) ?? obj;
  const sysInstr = asObj(inner.systemInstruction);
  if (sysInstr && Array.isArray(sysInstr.parts)) {
    const s = collectContentBlocks(sysInstr.parts).join('\n');
    if (s) systemBlocks.push(s);
  }
  if (Array.isArray(inner.contents)) {
    for (const entry of inner.contents) {
      const e = asObj(entry);
      const body = e ? collectContentBlocks(e.parts).join('\n\n') : '';
      if (e && body) turns.push(`[${formatRole(e.role)}]\n${body}`);
    }
  }
  if (typeof obj.instructions === 'string' && obj.instructions.trim()) systemBlocks.push(obj.instructions);
  if (typeof obj.system === 'string' && obj.system.trim()) systemBlocks.push(obj.system);
  else if (Array.isArray(obj.system)) {
    const s = collectContentBlocks(obj.system).join('\n');
    if (s) systemBlocks.push(s);
  }
  if (Array.isArray(obj.messages)) {
    for (const entry of obj.messages) {
      const e = asObj(entry);
      if (!e) continue;
      const parts = collectContentBlocks(e.content);
      if (Array.isArray(e.tool_calls)) {
        for (const tc of e.tool_calls) {
          const fn = asObj(asObj(tc)?.function);
          if (fn && typeof fn.name === 'string') {
            parts.push(`[Tool Call: ${fn.name}]\n${typeof fn.arguments === 'string' ? fn.arguments : JSON.stringify(fn.arguments ?? {})}`);
          }
        }
      }
      const body = parts.join('\n\n');
      if (!body) continue;
      if (e.role === 'system' || e.role === 'developer') systemBlocks.push(body);
      else turns.push(`[${formatRole(e.role)}]\n${body}`);
    }
  }
  if (!turns.length && obj.input !== undefined) {
    if (typeof obj.input === 'string' && obj.input.trim()) turns.push(`[User]\n${obj.input}`);
    else if (Array.isArray(obj.input)) {
      for (const item of obj.input) {
        if (typeof item === 'string' && item.trim()) { turns.push(`[User]\n${item}`); continue; }
        const it = asObj(item);
        if (!it) continue;
        if (it.type === 'function_call' && typeof it.name === 'string') {
          turns.push(`[Tool Call: ${it.name}]\n${typeof it.arguments === 'string' ? it.arguments : JSON.stringify(it.arguments ?? {})}`);
        } else if (it.type === 'function_call_output' && typeof it.output === 'string') {
          turns.push(`[Tool Result]\n${it.output}`);
        } else {
          const body = collectContentBlocks(it.content).join('\n\n');
          if (body) turns.push(`[${formatRole(it.role)}]\n${body}`);
        }
      }
    }
  }
  if (!turns.length) return null;
  if (systemBlocks.length) turns.push(`[System]\n${systemBlocks.join('\n\n')}`);
  return turns.join('\n\n---\n\n');
}

export const proxyBase = (port: number) => `http://127.0.0.1:${port}`;
