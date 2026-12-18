import { useState, useEffect } from 'react';
import type { FormEvent, KeyboardEvent } from 'react';
import { useReducedMotion } from 'framer-motion';
import { Check } from 'lucide-react';
import axios from 'axios';
import { useNavigate, Link } from 'react-router-dom';
import { CiphoraFingerprintLogo } from '../../components/BrandGraphics';
import { clearAuthSession, getAuthToken, getAuthTokenRole, getAuthUser, saveAuthSession } from '../../utils/auth';
import PasswordStrengthGuide from '../../components/PasswordStrengthGuide';
import { evaluatePasswordPolicy } from '../../utils/passwordPolicy';

type LoginRole = 'police' | 'hospital' | 'lab' | 'doctor';

const ROLE_OPTIONS: { id: LoginRole; label: string }[] = [
  { id: 'police', label: 'Police' },
  { id: 'hospital', label: 'Hospital' },
  { id: 'lab', label: 'Lab' },
  { id: 'doctor', label: 'Doctor' },
];

const ROLE_DASHBOARD: Record<string, string> = {
  admin: '/admin/dashboard',
  police: '/police/dashboard',
  hospital: '/hospital/dashboard',
  lab: '/lab/dashboard',
  doctor: '/doctor/dashboard',
};

const PLATFORM_FEATURES = [
  {
    title: 'Chain of custody',
    description: 'Tamper-evident transfer records',
  },
  {
    title: 'Evidence integrity',
    description: 'Hash checks on every upload',
  },
  {
    title: 'Blockchain verification',
    description: 'Independent proof of records',
  },
  {
    title: 'Forensic examination',
    description: 'Full audit trail for each step',
  },
];

export default function UserLogin() {
  const [selectedRole, setSelectedRole] = useState<LoginRole>('police');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [fieldErrors, setFieldErrors] = useState<{ username?: string; password?: string }>({});
  const [shake, setShake] = useState(false);
  const [lockedUntil, setLockedUntil] = useState<number | null>(null);
  const [countdown, setCountdown] = useState(0);

  // Password reset on first login state
  const [showResetModal, setShowResetModal] = useState(false);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [resetError, setResetError] = useState('');
  const [resetSuccess, setResetSuccess] = useState('');
  const [pendingAuthData, setPendingAuthData] = useState<{ token: string; user: any } | null>(null);

  const navigate = useNavigate();
  const prefersReducedMotion = useReducedMotion();

  useEffect(() => {
    if (!lockedUntil) return;
    const interval = setInterval(() => {
      const remaining = Math.max(0, lockedUntil - Date.now());
      setCountdown(Math.ceil(remaining / 1000));
      if (remaining <= 0) {
        setLockedUntil(null);
        setError('');
        clearInterval(interval);
      }
    }, 1000);
    return () => clearInterval(interval);
  }, [lockedUntil]);

  useEffect(() => {
    const token = getAuthToken();
    const user = getAuthUser();
    const tokenRole = getAuthTokenRole(token);
    if (token && user?.role) {
      if (tokenRole && tokenRole !== user.role.trim().toLowerCase()) {
        clearAuthSession();
        return;
      }
      const effectiveRole = tokenRole || user.role.trim().toLowerCase();
      if (ROLE_DASHBOARD[effectiveRole]) {
        navigate(ROLE_DASHBOARD[effectiveRole], { replace: true });
      }
    }
  }, [navigate]);

  const triggerShake = () => {
    if (prefersReducedMotion) return;
    setShake(true);
    setTimeout(() => setShake(false), 500);
  };

  const handleRoleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      e.preventDefault();
      const next = ROLE_OPTIONS[(idx + 1) % ROLE_OPTIONS.length];
      setSelectedRole(next.id);
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = ROLE_OPTIONS[(idx - 1 + ROLE_OPTIONS.length) % ROLE_OPTIONS.length];
      setSelectedRole(prev.id);
    }
  };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    if (lockedUntil) return;

    const nextFieldErrors: { username?: string; password?: string } = {};
    if (!username.trim()) nextFieldErrors.username = 'Username or email is required.';
    if (!password.trim()) nextFieldErrors.password = 'Password is required.';

    if (nextFieldErrors.username || nextFieldErrors.password) {
      setFieldErrors(nextFieldErrors);
      setError('Please enter your username and password.');
      triggerShake();
      return;
    }

    setFieldErrors({});
    setLoading(true);
    setError('');

    try {
      const response = await axios.post('/api/auth/user/login', {
        username: username.trim(),
        password: password.trim(),
        role: selectedRole,
        remember_me: rememberMe,
      });

      if (response.data.token) {
        const returnedRole = String(response.data.user?.role || '').trim().toLowerCase();
        if (!returnedRole || returnedRole !== selectedRole) {
          triggerShake();
          setError('Invalid username or password. Please check your credentials and try again.');
          return;
        }

        if (response.data.user?.must_change_password) {
          setPendingAuthData({
            token: response.data.token,
            user: response.data.user,
          });
          setShowResetModal(true);
          return;
        }

        saveAuthSession(response.data.token, response.data.user, rememberMe);
        const destination = ROLE_DASHBOARD[returnedRole] || '/user/login';
        navigate(destination, { replace: true });
      } else {
        setError('Invalid username or password. Please check your credentials and try again.');
      }
    } catch (err: any) {
      triggerShake();
      const status = err.response?.status;
      const errMsg = err.response?.data?.error;
      if (status === 403 && errMsg?.includes('locked')) {
        setLockedUntil(Date.now() + 15 * 60 * 1000);
        setCountdown(15 * 60);
        setError('Account locked due to too many failed attempts.');
      } else if (status === 429 && errMsg) {
        setError(errMsg);
      } else if (status === 503) {
        setError(errMsg || 'Service temporarily unavailable. Please try again later.');
      } else if (err.response) {
        setError('Invalid username or password. Please check your credentials and try again.');
      } else if (err.request) {
        setError('Cannot reach server. Ensure the backend service is running.');
      } else {
        setError('Invalid username or password. Please check your credentials and try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  const handlePasswordUpdate = async (e: FormEvent) => {
    e.preventDefault();
    if (!newPassword || !confirmPassword) {
      setResetError('Please enter and confirm your new password.');
      return;
    }
    const pwRes = evaluatePasswordPolicy(newPassword, confirmPassword);
    if (!pwRes.valid) {
      setResetError(pwRes.error);
      return;
    }
    if (!pendingAuthData?.token) return;

    try {
      setLoading(true);
      setResetError('');
      await axios.post(
        '/api/auth/change-password',
        {
          current_password: password.trim(),
          new_password: newPassword.trim(),
          confirm_password: confirmPassword.trim(),
        },
        {
          headers: { Authorization: `Bearer ${pendingAuthData.token}` },
        }
      );

      setResetSuccess('Password updated successfully. Redirecting...');
      saveAuthSession(
        pendingAuthData.token,
        { ...pendingAuthData.user, must_change_password: false },
        rememberMe
      );
      setTimeout(() => {
        const role = pendingAuthData.user?.role;
        const destination = ROLE_DASHBOARD[role] || '/user/login';
        navigate(destination, { replace: true });
      }, 900);
    } catch (err: any) {
      setResetError(err.response?.data?.error || 'Failed to update password.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      className="relative min-h-[100dvh] w-full bg-[#0A0A0B] text-[#F5F5F5] flex flex-col font-sans overflow-x-clip"
      style={{
        paddingLeft: 'env(safe-area-inset-left)',
        paddingRight: 'env(safe-area-inset-right)',
        paddingTop: 'env(safe-area-inset-top)',
        paddingBottom: 'env(safe-area-inset-bottom)',
      }}
    >
      {/* Main Vertically Centered Content */}
      <main className="flex-1 flex items-center justify-center w-full py-4 lg:py-5">
        <div className="w-full max-w-[1440px] mx-auto px-5 sm:px-8 lg:px-16 xl:px-[96px] grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_440px] gap-6 lg:gap-16 xl:gap-[96px] items-center">
          {/* Left Panel (Brand + Headline; Subtitle, Divider & 2x2 Features hidden below 1024px) */}
          <section
            aria-label="CIPHORA Platform Overview"
            className="min-w-0 flex flex-col items-center text-center lg:items-start lg:text-left"
          >
            <CiphoraFingerprintLogo
              className="w-10 h-10 lg:w-11 lg:h-11"
              showText
              textClassName="text-[20px] lg:text-[22px]"
            />

            <h1 className="mt-5 lg:mt-10 text-[34px] sm:text-[40px] lg:text-[54px] xl:text-[58px] font-extrabold leading-[1.08] tracking-[-0.025em] text-[#F5F5F5]">
              Every Evidence.<br />
              Every Action.<br />
              <span className="text-[var(--gold)]">Accounted For.</span>
            </h1>

            {/* Subtitle (hidden below 1024px) */}
            <p className="hidden lg:block mt-4 text-[17px] leading-[1.45] text-[#9A9AA4] font-normal">
              A trusted platform for forensic evidence integrity.
            </p>

            {/* Subtle Section Divider (hidden below 1024px) */}
            <div
              aria-hidden="true"
              className="hidden lg:block w-full my-7 border-t border-white/[0.08]"
            />

            {/* 2x2 Feature Grid (hidden below 1024px) */}
            <div className="hidden lg:grid grid-cols-2 gap-x-8 gap-y-5 w-full">
              {PLATFORM_FEATURES.map((feature) => (
                <div key={feature.title} className="min-w-0">
                  <div className="text-[13.5px] font-semibold text-[#F5F5F5] leading-snug">
                    {feature.title}
                  </div>
                  <div className="text-[12.5px] text-[#8E8E98] leading-snug mt-0.5">
                    {feature.description}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Right Column: Sign-In Card */}
          <div className="w-full max-w-[480px] lg:max-w-[440px] mx-auto lg:mx-0">
            <div
              className={`w-full bg-[#111113] border border-[#232329] rounded-[16px] p-6 sm:p-7 ${
                shake ? 'animate-shake' : ''
              }`}
            >
              {/* Heading & Subtitle */}
              <div>
                <h2 className="text-[25px] leading-[1.2] font-bold tracking-[-0.02em] text-[#F5F5F5]">
                  Sign in to CIPHORA
                </h2>
                <p className="mt-1 text-[13.5px] leading-[1.45] text-[#9A9AA4]">
                  Access the Digital Forensic Evidence Integrity Platform
                </p>
              </div>

              {/* Error Banner (role="alert") */}
              <div aria-live="polite">
                {(error || countdown > 0) && (
                  <div
                    role="alert"
                    className="mt-3.5 px-3 py-2.5 rounded-[8px] bg-[#E5484D]/10 border border-[#E5484D]/45 text-[12.5px] text-[#FCA5A5] leading-snug"
                  >
                    {countdown > 0 ? `Account locked. Try again in ${countdown}s.` : error}
                  </div>
                )}
              </div>

              {/* Form */}
              <form onSubmit={handleLogin} noValidate className="mt-4">
                {/* LOGIN AS Role Selector */}
                <div>
                  <span
                    id="login-role-label"
                    className="block text-[11px] font-semibold uppercase tracking-[0.06em] text-[#9A9AA4] mb-2"
                  >
                    LOGIN AS
                  </span>
                  <div
                    role="radiogroup"
                    aria-labelledby="login-role-label"
                    className="grid grid-cols-4 gap-2"
                  >
                    {ROLE_OPTIONS.map((role, idx) => {
                      const isActive = selectedRole === role.id;
                      return (
                        <button
                          key={role.id}
                          type="button"
                          role="radio"
                          aria-checked={isActive}
                          onClick={() => setSelectedRole(role.id)}
                          onKeyDown={(e) => handleRoleKeyDown(e, idx)}
                          disabled={loading || Boolean(lockedUntil)}
                          className={`flex items-center justify-center h-[38px] px-2 rounded-[8px] border text-[12px] font-medium transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]/45 disabled:opacity-50 ${
                            isActive
                              ? 'border-[var(--gold)] bg-[#F5C542]/[0.08] text-[var(--gold)]'
                              : 'border-[#26262C] bg-[#0C0C0E] text-[#D4D4D8] hover:border-white/20 hover:text-[#F5F5F5]'
                          }`}
                        >
                          <span>{role.label}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                {/* Username or email */}
                <div className="mt-3.5">
                  <label
                    htmlFor="login-username"
                    className="block text-[12.5px] font-semibold text-[#E4E4E7] mb-1.5"
                  >
                    Username or email
                  </label>
                  <div className="relative flex items-center">
                    <input
                      id="login-username"
                      type="text"
                      value={username}
                      onChange={(e) => {
                        setUsername(e.target.value);
                        if (fieldErrors.username) {
                          setFieldErrors((prev) => ({ ...prev, username: undefined }));
                        }
                      }}
                      placeholder="Enter your username or email"
                      autoComplete="username"
                      aria-invalid={Boolean(fieldErrors.username)}
                      aria-describedby={fieldErrors.username ? 'login-username-error' : undefined}
                      disabled={loading || Boolean(lockedUntil)}
                      className={`w-full h-[42px] px-3.5 rounded-[10px] bg-[#0C0C0E] border text-[13.5px] text-[#F5F5F5] placeholder:text-[#71717A] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]/35 focus-visible:border-[#F5C542] disabled:opacity-50 disabled:cursor-not-allowed ${
                        fieldErrors.username ? 'border-[#E5484D]' : 'border-[#26262C]'
                      }`}
                    />
                  </div>
                  {fieldErrors.username && (
                    <p id="login-username-error" aria-live="polite" className="mt-1 text-[12px] text-[#FCA5A5]">
                      {fieldErrors.username}
                    </p>
                  )}
                </div>

                {/* Password */}
                <div className="mt-3.5">
                  <div className="flex items-center justify-between mb-1.5">
                    <label
                      htmlFor="login-password"
                      className="text-[12.5px] font-semibold text-[#E4E4E7]"
                    >
                      Password
                    </label>
                    <button
                      type="button"
                      onClick={() => {
                        setFieldErrors({});
                        setError('Password reset requires system administrator assistance.');
                      }}
                      className="text-[12.5px] font-medium text-[var(--gold)] hover:underline rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] cursor-pointer"
                    >
                      Forgot password?
                    </button>
                  </div>
                  <div className="relative flex items-center">
                    <input
                      id="login-password"
                      type={showPassword ? 'text' : 'password'}
                      value={password}
                      onChange={(e) => {
                        setPassword(e.target.value);
                        if (fieldErrors.password) {
                          setFieldErrors((prev) => ({ ...prev, password: undefined }));
                        }
                      }}
                      placeholder="Enter your password"
                      autoComplete="current-password"
                      aria-invalid={Boolean(fieldErrors.password)}
                      aria-describedby={fieldErrors.password ? 'login-password-error' : undefined}
                      disabled={loading || Boolean(lockedUntil)}
                      className={`w-full h-[42px] pl-3.5 pr-14 rounded-[10px] bg-[#0C0C0E] border text-[13.5px] text-[#F5F5F5] placeholder:text-[#71717A] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]/35 focus-visible:border-[#F5C542] disabled:opacity-50 disabled:cursor-not-allowed ${
                        fieldErrors.password ? 'border-[#E5484D]' : 'border-[#26262C]'
                      }`}
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((prev) => !prev)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      aria-pressed={showPassword}
                      disabled={loading || Boolean(lockedUntil)}
                      className="absolute right-2 px-2 h-8 flex items-center justify-center rounded-[6px] text-[12px] font-medium text-[#A3A3A3] hover:text-[#F5F5F5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] cursor-pointer"
                    >
                      {showPassword ? 'Hide' : 'Show'}
                    </button>
                  </div>
                  {fieldErrors.password && (
                    <p id="login-password-error" aria-live="polite" className="mt-1 text-[12px] text-[#FCA5A5]">
                      {fieldErrors.password}
                    </p>
                  )}
                </div>

                {/* Keep me signed in */}
                <div className="mt-3.5">
                  <label
                    htmlFor="login-remember"
                    className="inline-flex items-center gap-2.5 cursor-pointer select-none"
                  >
                    <input
                      id="login-remember"
                      type="checkbox"
                      checked={rememberMe}
                      onChange={(e) => setRememberMe(e.target.checked)}
                      className="sr-only peer"
                    />
                    <span
                      aria-hidden="true"
                      className={`w-[18px] h-[18px] shrink-0 rounded-[5px] border flex items-center justify-center transition-colors peer-focus-visible:ring-2 peer-focus-visible:ring-[#F5C542] peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-[#111113] ${
                        rememberMe
                          ? 'bg-[var(--gold)] border-[var(--gold)] text-[var(--gold-ink)]'
                          : 'bg-[#0C0C0E] border-[#26262C] text-transparent hover:border-[#F5C542]/60'
                      }`}
                    >
                      <Check className="w-3.5 h-3.5 stroke-[3]" />
                    </span>
                    <span className="text-[12.5px] font-medium text-[#D4D4D8]">
                      Keep me signed in
                    </span>
                  </label>
                </div>

                {/* Sign In CTA */}
                <button
                  type="submit"
                  disabled={loading || Boolean(lockedUntil)}
                  className="mt-3.5 w-full h-[44px] rounded-[10px] bg-[var(--gold)] hover:bg-[#FFD84D] text-[var(--gold-ink)] text-[14px] font-semibold flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FFD84D] focus-visible:ring-offset-2 focus-visible:ring-offset-[#111113] disabled:opacity-50 disabled:cursor-not-allowed cursor-pointer"
                >
                  {loading ? 'Signing in...' : 'Sign in'}
                </button>
              </form>

              {/* Request Access */}
              <p className="mt-3.5 text-center text-[13px] text-[#9A9AA4]">
                No account?{' '}
                <Link
                  to="/register"
                  className="text-[var(--gold)] font-medium hover:underline rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                >
                  Request access
                </Link>
              </p>

              {/* Divider */}
              <div aria-hidden="true" className="my-3.5 border-t border-white/[0.08]" />

              {/* Verify a court dossier */}
              <Link
                to="/verify-exhibit"
                className="w-full h-[42px] px-4 rounded-[10px] bg-[#0C0C0E] border border-[#26262C] hover:border-white/20 hover:bg-white/[0.03] flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
              >
                <span className="text-[13.5px] font-semibold text-[#F5F5F5]">
                  Verify a court dossier
                </span>
              </Link>

              {/* Security Note */}
              <p className="mt-3.5 text-[12px] leading-[1.45] text-[#8E8E98]">
                Authorized personnel only. All activity is logged and monitored.
              </p>
            </div>
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="w-full max-w-[1440px] mx-auto px-5 sm:px-8 lg:px-16 xl:px-[96px]">
        <div className="border-t border-[#232329] min-h-[64px] py-3 flex flex-col sm:flex-row items-center justify-between gap-2.5 text-[12px] text-[#7E7E88]">
          <div>
            <span>&copy; 2026 CIPHORA</span>
          </div>
          <nav aria-label="Footer Navigation" className="flex flex-wrap items-center justify-center gap-6">
            <Link
              to="/privacy"
              className="text-[#7E7E88] no-underline hover:underline underline-offset-4 hover:text-[#F5F5F5] transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Privacy
            </Link>
            <Link
              to="/terms"
              className="text-[#7E7E88] no-underline hover:underline underline-offset-4 hover:text-[#F5F5F5] transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Terms
            </Link>
            <Link
              to="/help"
              className="text-[#7E7E88] no-underline hover:underline underline-offset-4 hover:text-[#F5F5F5] transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Help
            </Link>
            <Link
              to="/admin/login"
              className="text-[#7E7E88] no-underline hover:underline underline-offset-4 hover:text-[#F5F5F5] transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Administrator access
            </Link>
          </nav>
        </div>
      </footer>

      {/* Mandatory Password Reset Modal on First Login */}
      {showResetModal && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-modal-title"
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
        >
          <div className="w-full max-w-md bg-[#19191C] rounded-[12px] p-6 space-y-4 border border-[#343438] shadow-2xl">
            <div className="border-b border-[#343438] pb-3">
              <h2 id="reset-modal-title" className="text-sm font-bold text-[#F5F5F5]">
                Password reset required
              </h2>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                An administrator has issued a temporary password for your account
              </p>
            </div>

            <p className="text-xs text-[#D4D4D8] leading-relaxed">
              Please choose a new, secure password to continue accessing your CIPHORA dashboard.
            </p>

            {resetError && (
              <div
                role="alert"
                className="p-3 rounded-[8px] bg-[#EF4444]/15 border border-[#EF4444]/40 text-xs text-[#FCA5A5]"
              >
                {resetError}
              </div>
            )}
            {resetSuccess && (
              <div className="p-3 rounded-[8px] bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)]">
                {resetSuccess}
              </div>
            )}

            <form onSubmit={handlePasswordUpdate} className="space-y-4">
              <div>
                <label
                  htmlFor="reset-new-password"
                  className="block text-xs font-semibold text-[#D4D4D8] mb-1.5"
                >
                  New Password <span className="text-[#EF4444]">*</span>
                </label>
                <input
                  id="reset-new-password"
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="At least 8 chars, mixed case & numbers"
                  autoComplete="new-password"
                  className="w-full h-12 px-4 rounded-[8px] bg-[#101012] border border-[#343438] text-sm text-[#F5F5F5] placeholder:text-[#9A9AA2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]/40 focus-visible:border-[#F5C542]"
                  required
                />
              </div>

              <div>
                <label
                  htmlFor="reset-confirm-password"
                  className="block text-xs font-semibold text-[#D4D4D8] mb-1.5"
                >
                  Confirm New Password <span className="text-[#EF4444]">*</span>
                </label>
                <input
                  id="reset-confirm-password"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  autoComplete="new-password"
                  className="w-full h-12 px-4 rounded-[8px] bg-[#101012] border border-[#343438] text-sm text-[#F5F5F5] placeholder:text-[#9A9AA2] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]/40 focus-visible:border-[#F5C542]"
                  required
                />
              </div>

              <PasswordStrengthGuide
                password={newPassword}
                confirmPassword={confirmPassword}
                showConfirmCheck
              />

              <div className="pt-2 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setShowResetModal(false);
                    setPendingAuthData(null);
                  }}
                  className="h-10 px-4 rounded-[8px] bg-[#222225] border border-[#343438] text-xs font-medium text-[#D4D4D8] hover:text-[#F5F5F5] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="h-10 px-4 rounded-[8px] bg-[#F5C542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-bold flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FFD84D] disabled:opacity-50"
                >
                  {loading ? 'Saving...' : 'Save password & sign in'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
