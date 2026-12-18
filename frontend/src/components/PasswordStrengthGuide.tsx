import { Check, Circle } from 'lucide-react';
import { evaluatePasswordPolicy } from '../utils/passwordPolicy';

interface PasswordStrengthGuideProps {
  password: string;
  confirmPassword?: string;
  showConfirmCheck?: boolean;
}

export default function PasswordStrengthGuide({
  password,
  confirmPassword,
  showConfirmCheck = false,
}: PasswordStrengthGuideProps) {
  const result = evaluatePasswordPolicy(password, showConfirmCheck ? confirmPassword ?? '' : undefined);

  const barColors = [
    'bg-[#343438]',
    'bg-[#E5484D]',
    'bg-[#E5484D]',
    'bg-[#C9A86A]',
    'bg-[#C9A86A]',
    'bg-[#F5C542]',
  ];

  const rules = [
    { key: 'len', ok: result.checks.minLength && result.checks.maxLength, text: '8–128 characters' },
    { key: 'upper', ok: result.checks.uppercase, text: 'Uppercase letter (A–Z)' },
    { key: 'lower', ok: result.checks.lowercase, text: 'Lowercase letter (a–z)' },
    { key: 'digit', ok: result.checks.digit, text: 'Numeric digit (0–9)' },
    { key: 'special', ok: result.checks.special, text: 'Special character (!@#$...)' },
  ];

  if (showConfirmCheck) {
    rules.push({
      key: 'confirm',
      ok: Boolean(result.checks.matchesConfirm),
      text: 'Confirmation matches',
    });
  }

  return (
    <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] space-y-2.5 text-[11px]">
      <div className="flex items-center justify-between">
        <span className="font-semibold text-[#A3A3A3]">Password Strength</span>
        <span
          className={`font-bold uppercase tracking-wider text-[10px] ${
            result.label === 'Strong'
              ? 'text-[#F5C542]'
              : result.label === 'Fair'
              ? 'text-[#C9A86A]'
              : result.label === 'Weak'
              ? 'text-[#E5484D]'
              : 'text-[#8A8A92]'
          }`}
        >
          {result.label}
        </span>
      </div>

      <div className="grid grid-cols-5 gap-1.5">
        {[1, 2, 3, 4, 5].map((idx) => (
          <div
            key={idx}
            className={`h-1.5 rounded-full transition-colors ${
              result.score >= idx ? barColors[result.score] : 'bg-[#222225]'
            }`}
          />
        ))}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 pt-0.5">
        {rules.map((r) => (
          <div
            key={r.key}
            className={`flex items-center gap-1.5 ${r.ok ? 'text-[#e8dcc0]' : 'text-[#8A857A]'}`}
          >
            {r.ok ? (
              <Check className="w-3 h-3 text-[#F5C542] shrink-0" />
            ) : (
              <Circle className="w-2.5 h-2.5 text-[#55524b] shrink-0" />
            )}
            <span>{r.text}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
