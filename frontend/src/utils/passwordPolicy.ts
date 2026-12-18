export interface PasswordCheckResult {
  valid: boolean;
  error: string;
  score: number; // 0..5
  label: 'Empty' | 'Weak' | 'Fair' | 'Strong';
  checks: {
    minLength: boolean;
    maxLength: boolean;
    uppercase: boolean;
    lowercase: boolean;
    digit: boolean;
    special: boolean;
    matchesConfirm?: boolean;
  };
}

export function evaluatePasswordPolicy(
  password: string,
  confirmPassword?: string
): PasswordCheckResult {
  const pw = password || '';
  const checks = {
    minLength: pw.length >= 8,
    maxLength: pw.length <= 128,
    uppercase: /[A-Z]/.test(pw),
    lowercase: /[a-z]/.test(pw),
    digit: /\d/.test(pw),
    special: /[^A-Za-z0-9\s]/.test(pw),
    ...(confirmPassword !== undefined ? { matchesConfirm: pw.length > 0 && pw === confirmPassword } : {}),
  };

  let error = '';
  if (!checks.minLength) {
    error = 'Password must be at least 8 characters long.';
  } else if (!checks.maxLength) {
    error = 'Password must not exceed 128 characters.';
  } else if (!checks.uppercase) {
    error = 'Password must contain at least one uppercase letter.';
  } else if (!checks.lowercase) {
    error = 'Password must contain at least one lowercase letter.';
  } else if (!checks.digit) {
    error = 'Password must contain at least one numeric digit.';
  } else if (!checks.special) {
    error = 'Password must contain at least one special character.';
  } else if (confirmPassword !== undefined && !checks.matchesConfirm) {
    error = 'Password confirmation does not match.';
  }

  const passedCore = [
    checks.minLength && checks.maxLength,
    checks.uppercase,
    checks.lowercase,
    checks.digit,
    checks.special,
  ].filter(Boolean).length;

  let label: PasswordCheckResult['label'] = 'Empty';
  if (pw.length > 0) {
    if (passedCore <= 2) label = 'Weak';
    else if (passedCore < 5) label = 'Fair';
    else label = 'Strong';
  }

  return {
    valid: error === '',
    error,
    score: passedCore,
    label,
    checks,
  };
}
