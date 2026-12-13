import type { HarnessKind } from '../types';
import { cx } from './ui';

interface HarnessIconProps {
  kind: HarnessKind;
  size?: number;
  className?: string;
}

const TONE: Record<HarnessKind, string> = {
  'claude-code': 'text-[#D97757]',
  codex: 'text-[#10A37F]',
  antigravity: 'text-[#4285F4]',
  zcode: 'text-[#8B5CF6]',
  qoder: 'text-[#0EA5E9]',
  cursor: 'text-fg',
  'grok-build': 'text-fg',
  pi: 'text-[#D97706]',
  openkodo: 'text-[#6366F1]',
  generic: 'text-fg-subtle',
};

function HarnessGlyph({ kind }: { kind: HarnessKind }) {
  switch (kind) {
    case 'claude-code':
      return (
        <>
          <path d="M8 1.75v3.1M8 11.15v3.1M1.75 8h3.1M11.15 8h3.1M3.58 3.58l2.2 2.2M10.22 10.22l2.2 2.2M12.42 3.58l-2.2 2.2M5.78 10.22l-2.2 2.2" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" />
          <circle cx="8" cy="8" r="1.4" fill="currentColor" />
        </>
      );
    case 'codex':
      return (
        <>
          <path d="M8 2.1 13.1 5v6L8 13.9 2.9 11V5L8 2.1Z" stroke="currentColor" strokeWidth="1.45" strokeLinejoin="round" />
          <path d="M8 5.2 10.5 6.65v2.7L8 10.8 5.5 9.35v-2.7L8 5.2Z" stroke="currentColor" strokeWidth="1.25" strokeLinejoin="round" />
        </>
      );
    case 'antigravity':
      return (
        <>
          <path d="M8 2.3 12.6 13H10.3L8 7.5 5.7 13H3.4L8 2.3Z" fill="currentColor" />
          <path d="M2.6 10.4c2.8 1.5 8 1.5 10.8 0" stroke="currentColor" strokeWidth="1.35" strokeLinecap="round" opacity="0.65" />
        </>
      );
    case 'zcode':
      return (
        <path d="M3.2 3.6h9.6L4.2 12.4h8.6" stroke="currentColor" strokeWidth="1.85" strokeLinecap="round" strokeLinejoin="round" />
      );
    case 'qoder':
      return (
        <>
          <circle cx="7.7" cy="7.7" r="4.6" stroke="currentColor" strokeWidth="1.6" />
          <path d="M9.6 9.6 13.2 13.2" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" />
        </>
      );
    case 'cursor':
      return (
        <>
          <path d="M8 2 13.2 5v6L8 14 2.8 11V5L8 2Z" stroke="currentColor" strokeWidth="1.45" strokeLinejoin="round" />
          <path d="M3.2 5.2 8 8l4.8-2.8M8 8v5.8" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round" />
        </>
      );
    case 'grok-build':
      return (
        <>
          <rect x="2" y="2.8" width="12" height="10.4" rx="2.1" stroke="currentColor" strokeWidth="1.4" />
          <path d="M4.8 6.4 7.1 8.2 4.8 10" stroke="currentColor" strokeWidth="1.45" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M8.6 10h2.8" stroke="currentColor" strokeWidth="1.45" strokeLinecap="round" />
        </>
      );
    case 'pi':
      return (
        <path d="M3 4.3h10M6 4.3v7.5M10.4 4.3v5.7c0 1.1.5 1.8 1.5 1.8" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" />
      );
    case 'openkodo':
      return (
        <>
          <path d="M5.4 4.2 2.4 8l3 3.8M10.6 4.2l3 3.8-3 3.8" stroke="currentColor" strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M9 3.5 7 12.5" stroke="currentColor" strokeWidth="1.45" strokeLinecap="round" />
        </>
      );
    default:
      return (
        <>
          <circle cx="8" cy="8" r="5.3" stroke="currentColor" strokeWidth="1.4" />
          <path d="M2.9 8h10.2M8 2.7c1.6 1.6 1.6 9 0 10.6M8 2.7c-1.6 1.6-1.6 9 0 10.6" stroke="currentColor" strokeWidth="1.15" />
        </>
      );
  }
}

export function HarnessIcon({ kind, size = 15, className }: HarnessIconProps) {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="none"
      className={cx('shrink-0', TONE[kind] ?? TONE.generic, className)}
    >
      <HarnessGlyph kind={kind} />
    </svg>
  );
}
