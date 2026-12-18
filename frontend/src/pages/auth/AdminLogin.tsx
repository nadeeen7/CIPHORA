import { useState, useEffect } from 'react';
import type { FormEvent } from 'react';
import { motion } from 'framer-motion';
import { Lock, User, Eye, EyeOff, Loader2, AlertCircle, ArrowRight } from 'lucide-react';
import axios from 'axios';
import { useNavigate, Link } from 'react-router-dom';
import { CiphoraFingerprintLogo } from '../../components/BrandGraphics';
import { getAuthToken, getAuthUser, saveAuthSession } from '../../utils/auth';

export default function AdminLogin() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [shake, setShake] = useState(false);
  const [rememberMe, setRememberMe] = useState(true);
  const [lockedUntil, setLockedUntil] = useState<number | null>(null);
  const [countdown, setCountdown] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    if (!lockedUntil) return;
    const interval = setInterval(() => {
      const remaining = Math.max(0, lockedUntil - Date.now());
      setCountdown(Math.ceil(remaining / 1000));
      if (remaining <= 0) { setLockedUntil(null); setError(''); clearInterval(interval); }
    }, 1000);
    return () => clearInterval(interval);
  }, [lockedUntil]);

  useEffect(() => {
    const token = getAuthToken();
    const user = getAuthUser();
    if (token && user && user.role === 'admin') {
      navigate('/admin/dashboard');
    }
  }, [navigate]);

  const triggerShake = () => { setShake(true); setTimeout(() => setShake(false), 600); };

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    if (lockedUntil) return;
    if (!username.trim() || !password.trim()) {
      setError('Please enter your administrator username and password.');
      triggerShake();
      return;
    }
    setLoading(true);
    setError('');

    try {
      const response = await axios.post('/api/auth/admin/login', {
        username: username.trim(),
        password: password.trim(),
        role: 'admin',
        remember_me: rememberMe,
      });

      if (response.data.token) {
        const returnedRole = String(response.data.user?.role || '').trim().toLowerCase();
        if (returnedRole !== 'admin') {
          triggerShake();
          setError('Invalid username or password. Please check your credentials and try again.');
          return;
        }
        saveAuthSession(response.data.token, response.data.user, rememberMe);
        navigate('/admin/dashboard', { replace: true });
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
        setError('Account locked due to consecutive failed attempts.');
      } else if (status === 429 && errMsg) {
        setError(errMsg);
      } else if (status === 503) {
        setError(errMsg || 'Database service is unreachable. Please verify PostgreSQL.');
      } else if (err.response) {
        setError('Invalid username or password. Please check your credentials and try again.');
      } else if (err.request) {
        setError('Cannot reach server. Ensure Flask backend is running on port 5000.');
      } else {
        setError('Invalid username or password. Please check your credentials and try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B0B0D] flex items-center justify-center p-4 md:p-8 relative overflow-hidden font-sans">
      <div className="w-full max-w-md z-10 my-auto">
        <motion.div
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3 }}
          className={`ciphora-card p-6 sm:p-8 bg-[#19191C] border border-[#343438] shadow-2xl rounded-2xl ${
            shake ? 'animate-shake' : ''
          }`}
        >
          {/* Header */}
          <div className="flex flex-col items-center mb-6 text-center">
            <CiphoraFingerprintLogo className="w-14 h-14 mb-3" />
            <h1 className="text-xl sm:text-2xl font-extrabold tracking-wide text-[#F5F5F5]">
              CIPHORA Administrator Portal
            </h1>
            <p className="text-xs text-[#A3A3A3] mt-1.5">
              Secure access to forensic system administration.
            </p>

            <div className="mt-3 inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[#222225] border border-[#343438] text-[11px] font-semibold text-[#A3A3A3]">
              <Lock className="w-3.5 h-3.5 text-[#F5C542]" />
              <span>Enterprise Security System · Restricted Access</span>
            </div>
          </div>

          {/* Error Message */}
          {(error || countdown > 0) && (
            <div className="mb-5 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 flex items-start gap-2.5 text-xs text-[#EF4444]">
              <AlertCircle className="w-4 h-4 flex-shrink-0 mt-0.5" />
              <span className="flex-1 leading-relaxed">
                {error || `Account locked. Try again in ${countdown}s.`}
              </span>
            </div>
          )}

          {/* Form */}
          <form onSubmit={handleLogin} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider mb-1.5">
                Username
              </label>
              <div className="input-icon-wrapper">
                <span className="input-icon-left">
                  <User className="w-4 h-4 text-[#8A8A92]" />
                </span>
                <input
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="Enter administrator username"
                  className="input-field input-with-icon-left placeholder:text-[#6A6A72]"
                  disabled={loading || Boolean(lockedUntil)}
                  autoComplete="username"
                />
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <label className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">
                  Password
                </label>
                <button
                  type="button"
                  onClick={() => setError('Contact platform administrator or run python create_admin.py to reset.')}
                  className="text-xs text-[#F5C542] hover:underline"
                >
                  Forgot password?
                </button>
              </div>
              <div className="input-icon-wrapper">
                <span className="input-icon-left">
                  <Lock className="w-4 h-4 text-[#8A8A92]" />
                </span>
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter administrator password"
                  className="input-field input-with-icon-left input-with-icon-right placeholder:text-[#6A6A72]"
                  disabled={loading || Boolean(lockedUntil)}
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="input-icon-right"
                  tabIndex={-1}
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>

            <div className="flex items-center gap-2 pt-1 text-xs text-[#A3A3A3]">
              <input
                type="checkbox"
                checked={rememberMe}
                onChange={(e) => setRememberMe(e.target.checked)}
                className="w-4 h-4 rounded border-[#343438] bg-[#101012] text-[#F5C542] focus:ring-0 cursor-pointer"
              />
              <span>Keep me signed in</span>
            </div>

            <button
              type="submit"
              disabled={loading || Boolean(lockedUntil)}
              className="btn-yellow w-full h-11 text-sm mt-3"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Authenticating...</span>
                </>
              ) : (
                <>
                  <ArrowRight className="w-4 h-4" />
                  <span>Sign In to Admin Portal</span>
                </>
              )}
            </button>
          </form>

          {/* Footer Link returning to Staff Portal */}
          <div className="mt-6 pt-5 border-t border-[#343438] text-center space-y-3">
            <Link
              to="/user/login"
              className="btn-dark w-full text-xs h-10 flex items-center justify-center gap-2"
            >
              <span>&larr;</span>
              <span>Return to Staff Sign In</span>
            </Link>

            <div className="pt-1">
              <Link to="/verify-exhibit" className="text-[11px] text-[#A3A3A3] hover:text-[#F5C542] transition-colors inline-flex items-center gap-1">
                <span>Public Evidence Verification</span>
                <span>&#8599;</span>
              </Link>
            </div>
          </div>
        </motion.div>
      </div>
    </div>
  );
}
