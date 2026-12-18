import React from 'react';

export type StatusVariant = 'done' | 'active' | 'moved' | 'idle' | 'alert' | 'neutral';

/**
 * Legacy alias compatibility for any existing callers during uniform migration.
 */
export type StatusBadgeVariant =
  | StatusVariant
  | 'completed'
  | 'in_custody'
  | 'transferred'
  | 'in_progress'
  | 'pending'
  | 'not_started'
  | 'tag'
  | 'hash';

export type StatusType = string;

interface StatusBadgeProps {
  /** Preferred unified semantic variant: done | active | moved | idle | alert */
  variant?: StatusBadgeVariant;
  /** Short badge text rendered in sentence case */
  label?: string;
  /** Optional status string used for automatic label & variant resolution when variant/label omitted */
  status?: StatusType;
  /** Optional icon override; pass `null` to omit icon cleanly */
  icon?: React.ReactNode | null;
  /** Full wording / details shown on hover tooltip */
  title?: string;
  size?: 'sm' | 'md';
  className?: string;
  /** Deprecated: kept only for backwards type compatibility; badges render in sentence case */
  uppercase?: boolean;
}

const VARIANT_CLASSES: Record<StatusVariant, string> = {
  done: 'bg-[var(--status-done-bg)] text-[var(--status-done-fg)] border border-[var(--status-done-border)]',
  active: 'bg-[#f5c542]/10 text-[#f5c542] border border-[#6b5820]',
  moved: 'bg-[var(--status-moved-bg)] text-[var(--status-moved-fg)] border border-[var(--status-moved-border)]',
  idle: 'bg-[#151518] text-[#a8a8b0] border border-[#2c2c31]',
  alert: 'bg-[#1C1011] text-[var(--alert-fg)] border border-[var(--alert-fg)]/50',
  neutral: 'bg-[#1E1E22] text-[#CFC9BB] border border-[#2c2c31]',
};

const LEGACY_VARIANT_MAP: Record<StatusBadgeVariant, StatusVariant> = {
  done: 'done',
  completed: 'done',
  active: 'active',
  in_custody: 'active',
  in_progress: 'active',
  moved: 'moved',
  transferred: 'moved',
  idle: 'idle',
  pending: 'idle',
  not_started: 'idle',
  tag: 'idle',
  hash: 'idle',
  alert: 'alert',
  neutral: 'neutral',
};

/**
 * Maps arbitrary backend/UI status labels to one of the 5 semantic variants:
 * done | active | moved | idle | alert
 */
export function resolveStatusVariant(raw?: string): StatusVariant {
  const s = (raw || '').trim().toUpperCase();
  if (!s) return 'idle';

  // Critical security/integrity alerts or explicit rejections/failures ONLY
  if (
    s.includes('TAMPER') ||
    s.includes('MISMATCH') ||
    s.includes('BROKEN') ||
    s.includes('CUSTODY BREAK') ||
    s.includes('COMPROMIS') ||
    s.includes('INTEGRITY FAIL') ||
    s.includes('FAILED VERIF') ||
    s.includes('NON_REPRODUCIBLE') ||
    s.includes('NON-REPRODUCIBLE') ||
    s.includes('ARTIFACT_DIVERGENT') ||
    s === 'REJECTED' ||
    s === 'FAILED' ||
    s === 'CRITICAL' ||
    s === 'INVALID' ||
    s === 'INVALID SEAL' ||
    s === 'MISSING' ||
    s === 'OFFLINE' ||
    s === 'RETURN_FOR_CORRECTION' ||
    s === 'REVOKED'
  ) {
    return 'alert';
  }

  // Done (completed, verified, approved, accepted, deterministic)
  if (
    s === 'COMPLETED' ||
    s === 'VERIFIED' ||
    s === 'VERIFIED_AUTHENTIC' ||
    s === 'APPROVED' ||
    s === 'ACCEPTED' ||
    s === 'ACKNOWLEDGED' ||
    s === 'CERTIFIED' ||
    s === 'AUTHENTIC' ||
    s === 'SECURED' ||
    s === 'ENFORCED' ||
    s === 'BASELINE VERIFIED' ||
    s === 'DETERMINISTIC_REPRODUCIBLE' ||
    s === 'DETERMINISTIC' ||
    s === 'ONLINE' ||
    s === 'HEALTHY' ||
    s === 'MATCH' ||
    s === 'SUBMITTED' ||
    s === 'FINALIZED' ||
    s === 'IN_SYNC'
  ) {
    return 'done';
  }

  // Moved (transferred, handed over, shared, returned, superseded)
  if (
    s.includes('TRANSFERRED') ||
    s.includes('HANDED OVER') ||
    s.includes('SHARED') ||
    s.includes('RETURNED') ||
    s === 'STRUCTURALLY_REPRODUCIBLE' ||
    s === 'PARAMETER_DIVERGENT' ||
    s === 'SUPERSEDED' ||
    s === 'EXPIRED' ||
    s === 'CANCELLED'
  ) {
    return 'moved';
  }

  // Active (in custody, in progress, under examination, active)
  if (
    s.includes('IN CUSTODY') ||
    s.includes('IN LAB CUSTODY') ||
    s.includes('IN LABORATORY CUSTODY') ||
    s.includes('IN DOCTOR CUSTODY') ||
    s.includes('IN HOSPITAL CUSTODY') ||
    s.includes('IN STATION CUSTODY') ||
    s === 'IN_PROGRESS' ||
    s === 'IN PROGRESS' ||
    s === 'UNDER EXAMINATION' ||
    s === 'ACTIVE' ||
    s === 'FUNCTIONALLY_REPRODUCIBLE' ||
    s === 'FUNCTIONAL' ||
    s === 'ANCHORED' ||
    s === 'READY_FOR_REVIEW'
  ) {
    return 'active';
  }

  // Idle (not started, pending, draft, awaiting, assigned)
  return 'idle';
}

export function resolveLabBadgeVariant(status?: string): StatusVariant {
  return resolveStatusVariant(status);
}

/**
 * Formats an uppercase / snake_case status into concise sentence case.
 */
export function toSentenceCaseLabel(raw: string): string {
  const clean = raw.replace(/_/g, ' ').trim();
  if (!clean) return 'Pending';
  // Preserve short acronyms if explicitly passed (e.g. "MLC"), otherwise sentence case
  const lower = clean.toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({
  variant,
  label,
  status,
  title,
  size = 'md',
  className = '',
}) => {
  const rawText = (label ?? status ?? '').trim();
  const normalizedVariant: StatusVariant = variant
    ? LEGACY_VARIANT_MAP[variant] ?? 'idle'
    : resolveStatusVariant(rawText);

  const displayLabel = label
    ? (label === label.toUpperCase() && label.length > 3 ? toSentenceCaseLabel(label) : label)
    : toSentenceCaseLabel(rawText);

  const sizeClasses =
    size === 'sm'
      ? 'h-[24px] px-2.5 text-[11px]'
      : 'h-[26px] px-2.5 text-[11.5px]';

  return (
    <span
      title={title || rawText || displayLabel}
      className={`inline-flex items-center justify-center rounded-md font-medium tracking-[0.01em] leading-none whitespace-nowrap select-none ${sizeClasses} ${VARIANT_CLASSES[normalizedVariant]} ${className}`}
    >
      <span>{displayLabel}</span>
    </span>
  );
};

export default StatusBadge;
