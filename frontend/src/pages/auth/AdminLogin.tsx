import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import { Shield, Lock, User, Eye, EyeOff, Loader2, AlertCircle, Clock } from 'lucide-react';
import axios from 'axios';
import { useNavigate, Link } from 'react-router-dom';

export default function AdminLogin() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [shake, setShake] = useState(false);
  const [rememberMe, setRememberMe] = useState(false);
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
    const token = localStorage.getItem('token');
    const user = localStorage.getItem('user');
    if (token && user) {
      try {
        const parsed = JSON.parse(user);
        if (parsed.role === 'admin') navigate('/admin/dashboard');
      } catch { /* ignore */ }
    }
  }, [navigate]);

  const triggerShake = () => { setShake(true); setTimeout(() => setShake(false), 600); };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (lockedUntil) return;
    if (!username.trim() || !password.trim()) {
      setError('Please enter your username and password.');
      triggerShake();
      return;
    }
    setLoading(true);
    setError('');
    console.log('[Auth] Admin login attempt:', username.trim());
    try {
      const response = await axios.post('/api/auth/admin/login', {
        username: username.trim(),
        password: password.trim(),
      });
      console.log('[Auth] Admin login response:', response.status, response.data);
      if (response.data.token) {
        localStorage.setItem('token', response.data.token);
        localStorage.setItem('user', JSON.stringify(response.data.user));
        if (rememberMe) localStorage.setItem('remembered_admin', username.trim());
        console.log('[Auth] Admin JWT saved. Redirecting to /admin/dashboard');
        navigate('/admin/dashboard');
      } else {
        setError('Authentication token missing from server response.');
      }
    } catch (err: any) {
      console.error('[Auth] Admin login failed:', err);
      triggerShake();
      const errMsg = err.response?.data?.error;
      if (err.response?.status === 403 && errMsg?.includes('locked')) {
        setLockedUntil(Date.now() + 15 * 60 * 1000);
        setCountdown(15 * 60);
        setError('Account locked due to too many failed attempts.');
      } else if (err.response?.status === 401) {
        setError(errMsg || 'Invalid username or password.');
      } else if (err.request) {
        setError('Cannot reach backend server. Please verify Flask server status.');
      } else {
        setError('Authentication service error. Please try again.');
      }
    } finally {
      setLoading(false);
    }
  };

  const formatCountdown = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${s.toString().padStart(2, '0')}`;
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4 md:p-8 relative overflow-hidden bg-[#050913]">
      <div className="w-full max-w-[420px] z-10 my-auto">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, ease: 'easeOut' }}
          className={`glass-card p-6 md:p-8 ${shake ? 'animate-shake' : ''}`}
          style={{ boxShadow: '0 0 60px rgba(14, 165, 233, 0.08), 0 20px 60px rgba(0,0,0,0.6)' }}
        >
          {/* Header */}
          <div className="flex flex-col items-center mb-5">
            <motion.div
              initial={{ scale: 0.8, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: 0.1, duration: 0.3 }}
              className="p-3 rounded-xl bg-sky-500/10 border border-sky-500/20 mb-3 animate-pulse-glow"
            >
              <Shield className="w-8 h-8 text-sky-400" />
            </motion.div>
            <h1 className="text-xl font-bold tracking-tight text-white text-center">Forensic Security</h1>
            <p className="text-xs text-slate-400 mt-1 text-center leading-relaxed">
              Blockchain Evidence Management Platform ·{' '}
              <span className="text-sky-400 font-semibold">Admin Portal</span>
            </p>
            <div className="mt-2.5 px-3 py-1 rounded-full bg-sky-500/10 border border-sky-500/20 text-xs text-sky-400 font-medium flex items-center gap-1.5">
              <span>🔒 Enterprise Security System</span>
            </div>
          </div>

          {/* Error Alert */}
          <AnimatePresence>
            {error && (
              <motion.div
                initial={{ opacity: 0, height: 0, marginBottom: 0 }}
                animate={{ opacity: 1, height: 'auto', marginBottom: 24 }}
                exit={{ opacity: 0, height: 0, marginBottom: 0 }}
                className="alert-error flex items-start gap-2.5"
              >
                <AlertCircle className="w-4 h-4 flex-shrink-0 mt-0.5" />
                <div className="text-sm">
                  <p>{error}</p>
                  {lockedUntil && countdown > 0 && (
                    <p className="mt-1 flex items-center gap-1 font-mono font-semibold text-red-300">
                      <Clock className="w-3.5 h-3.5" /> Retry available in {formatCountdown(countdown)}
                    </p>
                  )}
                </div>
              </motion.div>
            )}
          </AnimatePresence>

          {/* Form */}
          <form onSubmit={handleLogin} className="space-y-3.5">
            {/* Username */}
            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wide mb-1.5">Username</label>
              <div className="input-icon-wrapper">
                <User className="input-icon-left w-[18px] h-[18px]" />
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => { setUsername(e.target.value); setError(''); }}
                  disabled={!!lockedUntil || loading}
                  className="input-field input-with-icon-left rounded-xl text-sm"
                  placeholder="Enter Username"
                  autoComplete="username"
                />
              </div>
            </div>

            {/* Password */}
            <div>
              <div className="flex justify-between items-center mb-1.5">
                <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wide">Password</label>
                <button type="button" tabIndex={-1} className="text-xs text-sky-400 hover:text-sky-300 transition-colors">
                  Forgot password?
                </button>
              </div>
              <div className="input-icon-wrapper">
                <Lock className="input-icon-left w-[18px] h-[18px]" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={(e) => { setPassword(e.target.value); setError(''); }}
                  disabled={!!lockedUntil || loading}
                  className="input-field input-with-icon-left input-with-icon-right rounded-xl text-sm"
                  placeholder="Enter Password"
                  autoComplete="current-password"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword(!showPassword)}
                  className="input-icon-right"
                >
                  {showPassword ? <EyeOff className="w-[18px] h-[18px]" /> : <Eye className="w-[18px] h-[18px]" />}
                </button>
              </div>
            </div>

            {/* Remember me */}
            <div className="flex items-center gap-3">
              <div className="relative flex items-center">
                <input
                  id="remember-me"
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                  className="peer h-4 w-4 cursor-pointer appearance-none rounded-md border border-slate-600 bg-slate-800/50 checked:border-sky-500 checked:bg-sky-500 focus:outline-none focus:ring-2 focus:ring-sky-500/30 transition-all"
                />
                <svg className="absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 w-3 h-3 pointer-events-none opacity-0 peer-checked:opacity-100 text-white transition-opacity" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={3}>
                  <path strokeLinecap="round" strokeLinejoin="round" d="M5 13l4 4L19 7" />
                </svg>
              </div>
              <label htmlFor="remember-me" className="text-sm font-medium text-slate-400 select-none cursor-pointer hover:text-slate-300 transition-colors">
                Keep me signed in
              </label>
            </div>

            {/* Submit */}
            <motion.button
              whileHover={{ scale: loading || !!lockedUntil ? 1 : 1.01 }}
              whileTap={{ scale: loading || !!lockedUntil ? 1 : 0.99 }}
              type="submit"
              disabled={loading || !!lockedUntil}
              className="btn-primary w-full h-12 text-sm font-semibold rounded-xl"
            >
              {loading ? (
                <Loader2 className="animate-spin h-5 w-5" />
              ) : lockedUntil ? (
                <><Clock className="h-4 w-4" /> Locked — {formatCountdown(countdown)}</>
              ) : (
                'Sign In to Admin Portal'
              )}
            </motion.button>
          </form>

          {/* Divider */}
          <div className="relative my-4">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-slate-800" />
            </div>
            <div className="relative flex justify-center text-xs">
              <span className="px-3 bg-[#0d1526] text-slate-500 font-medium">Not an admin?</span>
            </div>
          </div>

          <Link to="/user/login">
            <motion.div
              whileHover={{ scale: 1.01 }}
              whileTap={{ scale: 0.99 }}
              className="btn-secondary w-full h-12 justify-center rounded-xl text-sm"
            >
              Sign in as User / Officer
            </motion.div>
          </Link>
        </motion.div>

        {/* Footer */}
        <div className="mt-6 flex justify-center gap-4 text-xs text-slate-600">
          <a href="#" className="hover:text-slate-400 transition-colors">Privacy Policy</a>
          <span>•</span>
          <a href="#" className="hover:text-slate-400 transition-colors">Terms of Service</a>
          <span>•</span>
          <a href="#" className="hover:text-slate-400 transition-colors">Support</a>
          <span>•</span>
          <span>v2.0.0</span>
        </div>
      </div>
    </div>
  );
}
