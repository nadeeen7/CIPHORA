import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, Lock, User, Eye, EyeOff, Loader2, AlertCircle, Clock,
  Stethoscope, FlaskConical, Building2, Badge
} from 'lucide-react';
import axios from 'axios';
import { useNavigate, Link } from 'react-router-dom';

const ROLE_INFO: Record<string, { label: string; color: string; icon: React.ReactNode }> = {
  police: { label: 'Police Officer', color: 'blue', icon: <Badge className="w-4 h-4" /> },
  hospital: { label: 'Hospital Admin', color: 'green', icon: <Building2 className="w-4 h-4" /> },
  lab: { label: 'Lab Technician', color: 'purple', icon: <FlaskConical className="w-4 h-4" /> },
  doctor: { label: 'Medical Doctor', color: 'cyan', icon: <Stethoscope className="w-4 h-4" /> },
};

const ROLE_DASHBOARD: Record<string, string> = {
  police: '/police/dashboard',
  hospital: '/hospital/dashboard',
  lab: '/lab/dashboard',
  doctor: '/doctor/dashboard',
};

export default function UserLogin() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [selectedRole, setSelectedRole] = useState<string | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [shake, setShake] = useState(false);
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
        if (parsed.role && ROLE_DASHBOARD[parsed.role]) navigate(ROLE_DASHBOARD[parsed.role]);
      } catch { /* ignore */ }
    }
  }, [navigate]);

  const triggerShake = () => { setShake(true); setTimeout(() => setShake(false), 600); };

  const formatCountdown = (secs: number) => {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${m}:${s.toString().padStart(2, '0')}`;
  };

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
    console.log('[Auth] User login attempt:', username.trim(), 'Role:', selectedRole || 'Auto-detect');
    try {
      const response = await axios.post('/api/auth/user/login', {
        username: username.trim(),
        password: password.trim(),
      });
      console.log('[Auth] User login response:', response.status, response.data);
      if (response.data.token) {
        localStorage.setItem('token', response.data.token);
        localStorage.setItem('user', JSON.stringify(response.data.user));
        const role = response.data.user?.role;
        const destination = ROLE_DASHBOARD[role] || '/user/dashboard';
        console.log(`[Auth] Success for role '${role}'. Redirecting to ${destination}`);
        navigate(destination);
      } else {
        setError('Authentication token missing from server response.');
      }
    } catch (err: any) {
      console.error('[Auth] User login error:', err);
      triggerShake();
      const status = err.response?.status;
      const errMsg = err.response?.data?.error;
      if (status === 403 && errMsg?.includes('locked')) {
        setLockedUntil(Date.now() + 15 * 60 * 1000);
        setCountdown(15 * 60);
        setError('Account locked due to too many failed attempts.');
      } else if (status === 403 && errMsg?.includes('pending')) {
        setError('Your account registration is pending administrator approval.');
      } else if (status === 403 && errMsg?.includes('rejected')) {
        setError('Your account registration has been rejected. Contact admin.');
      } else if (status === 401) {
        setError(errMsg || 'Invalid username or password.');
      } else if (err.request) {
        setError('Cannot reach server. Ensure Flask backend is running on port 5000.');
      } else {
        setError('Authentication failed. Please try again.');
      }
    } finally {
      setLoading(false);
    }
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
          <div className="flex flex-col items-center mb-4">
            <motion.div
              initial={{ scale: 0.8, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: 0.1, duration: 0.3 }}
              className="p-3 rounded-xl bg-sky-500/10 border border-sky-500/20 mb-3 animate-pulse-glow"
            >
              <Shield className="w-8 h-8 text-sky-400" />
            </motion.div>
            <h1 className="text-xl font-bold text-white text-center">Forensic Security</h1>
            <p className="text-xs text-slate-400 mt-1 text-center leading-relaxed">
              Blockchain Evidence Management Platform ·{' '}
              <span className="text-sky-400 font-semibold">Officer / Staff Portal</span>
            </p>
          </div>

          {/* Role Selector */}
          <div className="mb-4">
            <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wide mb-1.5">
              Login as
            </label>
            <div className="grid grid-cols-2 gap-1.5 bg-[#080e1c] p-1 rounded-xl border border-white/10">
              {Object.entries(ROLE_INFO).map(([key, info]) => {
                const isSelected = selectedRole === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setSelectedRole(isSelected ? null : key)}
                    className={`flex items-center justify-center gap-1.5 px-2 py-2 rounded-lg text-xs font-semibold transition-all duration-200 ${
                      isSelected
                        ? 'bg-sky-500/20 text-sky-400 border border-sky-500/40 shadow-sm'
                        : 'text-slate-400 hover:text-slate-200 hover:bg-white/5 border border-transparent'
                    }`}
                  >
                    {info.icon}
                    <span>{info.label}</span>
                  </button>
                );
              })}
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
                  onChange={e => { setUsername(e.target.value); setError(''); }}
                  disabled={!!lockedUntil || loading}
                  className="input-field input-with-icon-left rounded-xl text-sm"
                  placeholder="Enter Username"
                  autoComplete="username"
                />
              </div>
            </div>

            {/* Password */}
            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wide mb-1.5">Password</label>
              <div className="input-icon-wrapper">
                <Lock className="input-icon-left w-[18px] h-[18px]" />
                <input
                  type={showPassword ? 'text' : 'password'}
                  required
                  value={password}
                  onChange={e => { setPassword(e.target.value); setError(''); }}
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
                  {showPassword
                    ? <EyeOff className="w-[18px] h-[18px]" />
                    : <Eye className="w-[18px] h-[18px]" />}
                </button>
              </div>
            </div>

            <motion.button
              whileHover={{ scale: loading || !!lockedUntil ? 1 : 1.01 }}
              whileTap={{ scale: loading || !!lockedUntil ? 1 : 0.99 }}
              type="submit"
              disabled={loading || !!lockedUntil}
              className="btn-primary w-full h-12 text-sm font-semibold rounded-xl"
            >
              {loading
                ? <Loader2 className="animate-spin h-5 w-5" />
                : lockedUntil
                  ? <><Clock className="h-4 w-4" /> Locked — {formatCountdown(countdown)}</>
                  : 'Sign In →'
              }
            </motion.button>
          </form>

          <div className="relative my-6">
            <div className="absolute inset-0 flex items-center">
              <div className="w-full border-t border-slate-800" />
            </div>
            <div className="relative flex justify-center text-xs">
              <span className="px-3 bg-[#0d1526] text-slate-500 font-medium">or</span>
            </div>
          </div>

          <Link to="/register">
            <motion.div
              whileHover={{ scale: 1.01 }}
              whileTap={{ scale: 0.99 }}
              className="btn-secondary w-full h-12 justify-center rounded-xl text-sm"
            >
              Request Access / Create Account
            </motion.div>
          </Link>

          <p className="text-center text-xs text-slate-500 mt-6">
            Admin?{' '}
            <Link to="/admin/login" className="text-sky-400 font-medium hover:text-sky-300 transition-colors">
              Go to Admin Login
            </Link>
          </p>

          <div className="mt-6 pt-5 border-t border-slate-800/60 flex items-center justify-center gap-1.5 text-xs text-slate-600">
            <Lock className="w-3 h-3" />
            <span>Trusted Digital Evidence Platform</span>
          </div>
        </motion.div>

        <div className="mt-4 flex justify-center gap-4 text-xs text-slate-600">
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
