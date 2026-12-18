/**
 * Canonical evidence identifier formatter for CIPHORA.
 * Standardizes display across Police, Hospital, Laboratory, and Admin dashboards.
 * Example: 50 -> "EV-0050", 1234 -> "EV-1234"
 */
export function formatEvidenceId(id: number | string | null | undefined): string {
  if (id === null || id === undefined || id === '') return 'EV-0000';
  const cleanId = String(id).replace(/^[#\s]*EV-?/i, '');
  const num = parseInt(cleanId, 10);
  if (isNaN(num)) return `EV-${cleanId}`;
  return `EV-${String(num).padStart(4, '0')}`;
}

/**
 * Canonical UTC timestamp parser & formatter for CIPHORA.
 * Safely parses ISO-8601 strings (both with and without 'Z' suffix) as UTC,
 * and renders them in the user's localized display timezone.
 */
export function formatDateTime(
  dateInput: string | number | Date | null | undefined,
  options?: Intl.DateTimeFormatOptions
): string {
  if (!dateInput) return '—';
  try {
    let d: Date;
    if (typeof dateInput === 'string') {
      const clean = dateInput.trim();
      if (!clean) return '—';
      // If naive ISO format (no 'Z' and no +/- offset), treat as UTC
      if (clean.includes('T') && !clean.endsWith('Z') && !/[+-]\d{2}:\d{2}$/.test(clean)) {
        d = new Date(`${clean}Z`);
      } else {
        d = new Date(clean);
      }
    } else {
      d = new Date(dateInput);
    }
    if (isNaN(d.getTime())) return String(dateInput);
    return d.toLocaleString(undefined, options || {
      dateStyle: 'short',
      timeStyle: 'medium'
    });
  } catch {
    return String(dateInput);
  }
}

/**
 * Normalizes custodian labels by removing redundant parenthesized duplicates
 * (e.g. "hospital 1 (hospital1)" -> "hospital 1", "lab 1 (lab1)" -> "lab 1").
 */
export function cleanCustodianLabel(raw?: string | null): string {
  if (!raw) return '';
  let text = raw
    .trim()
    .replace(/^Held\s+by\s+/i, '')
    .replace(/^Currently\s+with\s+/i, '')
    .trim();
  const match = text.match(/^(.+?)\s*\(([^()]+)\)\s*$/);
  if (match) {
    const mainNorm = match[1].toLowerCase().replace(/[^a-z0-9]/g, '');
    const parenNorm = match[2].toLowerCase().replace(/[^a-z0-9]/g, '');
    if (mainNorm && parenNorm && (mainNorm === parenNorm || mainNorm.includes(parenNorm) || parenNorm.includes(mainNorm))) {
      text = match[1].trim();
    }
  }
  return text;
}



