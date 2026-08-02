import { useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, User, Lock, Eye, EyeOff, Loader2, Mail,
  Phone, Building2, Briefcase, ChevronRight, AlertCircle, CheckCircle2
} from 'lucide-react';
import axios from 'axios';
import { useNavigate, Link } from 'react-router-dom';

const ROLES = [
  { value: 'police', label: 'Police Officer', icon: '🚔' },
  { value: 'hospital', label: 'Hospital Admin', icon: '🏥' },
  { value: 'lab', label: 'Laboratory', icon: '🔬' },
  { value: 'doctor', label: 'Doctor / Medical Expert', icon: '👨‍⚕️' },
];

export default function Register() {
  const navigate = useNavigate();
  const [step, setStep] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);

  const [form, setForm] = useState({
    firstName: '',
    lastName: '',
    username: '',
    email: '',
    phone: '',
    organization: '',
    department: '',
    role: '',
    password: '',
    confirmPassword: '',
  });

  const update = (field: string, value: string) => {
    setForm(prev => ({ ...prev, [field]: value }));
    setError('');
  };

  const validateStep1 = () => {
    if (!form.firstName || !form.lastName || !form.username || !form.email) {
      setError('Please fill in all required fields.');
      return false;
    }
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(form.email)) {
      setError('Please enter a valid email address.');
      return false;
    }
    if (form.username.length < 3) {
      setError('Username must be at least 3 characters.');
      return false;
    }
    return true;
  };

  const validateStep2 = () => {
    if (!form.role || !form.organization) {
      setError('Please select a role and enter your organization.');
      return false;
    }
    return true;
  };

  const validateStep3 = () => {
    if (!form.password || !form.confirmPassword) {
      setError('Please enter and confirm your password.');
      return false;
    }
    if (form.password.length < 8) {
      setError('Password must be at least 8 characters.');
      return false;
    }
    if (form.password !== form.confirmPassword) {
      setError('Passwords do not match.');
      return false;
    }
    return true;
  };

  const nextStep = () => {
    setError('');
    if (step === 1 && !validateStep1()) return;
    if (step === 2 && !validateStep2()) return;
    setStep(prev => Math.min(prev + 1, 3));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!validateStep3()) return;

    setLoading(true);
    setError('');

    try {
      await axios.post('/api/auth/register', {
        username: form.username,
        password: form.password,
        role: form.role,
        name: `${form.firstName} ${form.lastName}`,
        email_id: form.email,
        phone_no: form.phone,
        department: form.department || form.organization,
      });

      setSuccess(true);
      setTimeout(() => navigate('/user/login'), 3000);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Registration failed. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  if (success) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <motion.div
          initial={{ opacity: 0, scale: 0.8 }}
          animate={{ opacity: 1, scale: 1 }}
          className="glass-card p-12 text-center max-w-md w-full mx-4"
        >
          <motion.div
            initial={{ scale: 0 }}
            animate={{ scale: 1 }}
            transition={{ delay: 0.2, type: 'spring' }}
            className="w-20 h-20 bg-green-500/20 rounded-full flex items-center justify-center mx-auto mb-6 border border-green-500/30"
          >
            <CheckCircle2 className="w-10 h-10 text-green-400" />
          </motion.div>
          <h2 className="text-2xl font-bold text-white mb-3">Registration Successful!</h2>
          <p className="text-slate-400 mb-2">Your account is pending admin approval.</p>
          <p className="text-slate-500 text-sm">Redirecting to login page...</p>
          <div className="mt-6 h-1 bg-slate-800 rounded-full overflow-hidden">
            <motion.div
              initial={{ width: 0 }}
              animate={{ width: '100%' }}
              transition={{ duration: 3 }}
              className="h-full bg-gradient-to-r from-sky-500 to-cyan-400"
            />
          </div>
        </motion.div>
      </div>
    );
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-4 md:p-8 relative overflow-hidden bg-[#050913]">
      <div className="w-full max-w-[540px] z-10 my-auto">
        <motion.div
          initial={{ opacity: 0, y: 20 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4 }}
        >
          {/* Header */}
          <div className="text-center mb-8">
            <motion.div
              initial={{ scale: 0.8, opacity: 0 }}
              animate={{ scale: 1, opacity: 1 }}
              transition={{ delay: 0.1, duration: 0.3 }}
              className="inline-flex p-4 rounded-2xl bg-sky-500/10 border border-sky-500/20 mb-4 animate-pulse-glow"
            >
              <Shield className="w-10 h-10 text-sky-400" />
            </motion.div>
            <h1 className="text-2xl font-bold text-white">Create Account</h1>
            <p className="text-slate-400 text-sm mt-1.5">Forensic Security — Request Access</p>
          </div>

          {/* Step Indicator */}
          <div className="flex items-center justify-center gap-2 mb-8">
            {[1, 2, 3].map((s) => (
              <div key={s} className="flex items-center gap-2">
                <div className={`w-8 h-8 rounded-full flex items-center justify-center text-sm font-bold transition-all duration-300 ${
                  step === s ? 'bg-sky-500 text-white shadow-lg shadow-sky-500/30' :
                  step > s ? 'bg-sky-500/20 text-sky-400 border border-sky-500/40' :
                  'bg-slate-800 text-slate-500 border border-slate-700'
                }`}>
                  {step > s ? '✓' : s}
                </div>
                {s < 3 && (
                  <div className={`w-12 h-px transition-colors duration-300 ${step > s ? 'bg-sky-500/50' : 'bg-slate-700'}`} />
                )}
              </div>
            ))}
          </div>

          <div className="glass-card p-8 md:p-10">
            <AnimatePresence mode="wait">
              {error && (
                <motion.div
                  key="error"
                  initial={{ opacity: 0, height: 0 }}
                  animate={{ opacity: 1, height: 'auto' }}
                  exit={{ opacity: 0, height: 0 }}
                  className="alert-error flex items-center gap-2 mb-6"
                >
                  <AlertCircle className="w-4 h-4 flex-shrink-0" />
                  <span className="text-sm">{error}</span>
                </motion.div>
              )}
            </AnimatePresence>

            <form onSubmit={step === 3 ? handleSubmit : (e) => { e.preventDefault(); nextStep(); }}>
              <AnimatePresence mode="wait">
                {/* Step 1: Personal Info */}
                {step === 1 && (
                  <motion.div key="step1" initial={{ opacity: 0, x: 20 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -20 }} className="space-y-4">
                    <h3 className="text-white font-semibold mb-4">Personal Information</h3>
                    <div className="grid grid-cols-2 gap-4">
                      <div>
                        <label className="block text-sm font-medium text-slate-400 mb-1.5">First Name <span className="text-red-400">*</span></label>
                        <div className="input-icon-wrapper">
                          <User className="input-icon-left w-[16px] h-[16px]" />
                          <input type="text" value={form.firstName} onChange={e => update('firstName', e.target.value)}
                            className="input-field input-with-icon-left rounded-xl text-sm"
                            placeholder="First name" />
                        </div>
                      </div>
                      <div>
                        <label className="block text-sm font-medium text-slate-400 mb-1.5">Last Name <span className="text-red-400">*</span></label>
                        <input type="text" value={form.lastName} onChange={e => update('lastName', e.target.value)}
                          className="input-field rounded-xl text-sm"
                          placeholder="Last name" />
                      </div>
                    </div>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Username <span className="text-red-400">*</span></label>
                      <div className="input-icon-wrapper">
                        <span className="input-icon-left text-slate-500 text-sm font-bold">@</span>
                        <input type="text" value={form.username} onChange={e => update('username', e.target.value)}
                          className="input-field input-with-icon-left rounded-xl text-sm"
                          placeholder="Enter Username" />
                      </div>
                    </div>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Email Address <span className="text-red-400">*</span></label>
                      <div className="input-icon-wrapper">
                        <Mail className="input-icon-left w-[16px] h-[16px]" />
                        <input type="email" value={form.email} onChange={e => update('email', e.target.value)}
                          className="input-field input-with-icon-left rounded-xl text-sm"
                          placeholder="you@organization.com" />
                      </div>
                    </div>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Phone Number</label>
                      <div className="input-icon-wrapper">
                        <Phone className="input-icon-left w-[16px] h-[16px]" />
                        <input type="tel" value={form.phone} onChange={e => update('phone', e.target.value)}
                          className="input-field input-with-icon-left rounded-xl text-sm"
                          placeholder="+91 9876543210" />
                      </div>
                    </div>
                  </motion.div>
                )}

                {/* Step 2: Role & Organization */}
                {step === 2 && (
                  <motion.div key="step2" initial={{ opacity: 0, x: 20 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -20 }} className="space-y-4">
                    <h3 className="text-white font-semibold mb-4">Role & Organization</h3>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-3">Select Role <span className="text-red-400">*</span></label>
                      <div className="grid grid-cols-2 gap-3">
                        {ROLES.map(r => (
                          <button key={r.value} type="button" onClick={() => update('role', r.value)}
                            className={`p-3 rounded-xl border text-left transition-all duration-200 ${
                              form.role === r.value
                                ? 'border-sky-500/60 bg-sky-500/10 text-sky-300'
                                : 'border-slate-700 bg-slate-800/50 text-slate-400 hover:border-slate-600'
                            }`}>
                            <div className="text-xl mb-1">{r.icon}</div>
                            <div className="text-sm font-medium">{r.label}</div>
                          </button>
                        ))}
                      </div>
                    </div>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Organization / Station Name <span className="text-red-400">*</span></label>
                      <div className="input-icon-wrapper">
                        <Building2 className="input-icon-left w-[16px] h-[16px]" />
                        <input type="text" value={form.organization} onChange={e => update('organization', e.target.value)}
                          className="input-field input-with-icon-left rounded-xl text-sm"
                          placeholder="Your organization name" />
                      </div>
                    </div>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Department</label>
                      <div className="input-icon-wrapper">
                        <Briefcase className="input-icon-left w-[16px] h-[16px]" />
                        <input type="text" value={form.department} onChange={e => update('department', e.target.value)}
                          className="input-field input-with-icon-left rounded-xl text-sm"
                          placeholder="e.g. Forensics, Pathology" />
                      </div>
                    </div>
                  </motion.div>
                )}

                {/* Step 3: Password */}
                {step === 3 && (
                  <motion.div key="step3" initial={{ opacity: 0, x: 20 }} animate={{ opacity: 1, x: 0 }} exit={{ opacity: 0, x: -20 }} className="space-y-4">
                    <h3 className="text-white font-semibold mb-4">Set Password</h3>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Password <span className="text-red-400">*</span></label>
                      <div className="input-icon-wrapper">
                        <Lock className="input-icon-left w-[16px] h-[16px]" />
                        <input type={showPassword ? 'text' : 'password'} value={form.password}
                          onChange={e => update('password', e.target.value)}
                          className="input-field input-with-icon-left input-with-icon-right rounded-xl text-sm"
                          placeholder="Enter Password" />
                        <button type="button" onClick={() => setShowPassword(!showPassword)}
                          className="input-icon-right">
                          {showPassword ? <EyeOff className="w-[16px] h-[16px]" /> : <Eye className="w-[16px] h-[16px]" />}
                        </button>
                      </div>
                      {form.password && (
                        <div className="mt-2 flex gap-1">
                          {[1,2,3,4].map(i => (
                            <div key={i} className={`h-1 flex-1 rounded-full transition-colors ${
                              form.password.length >= i * 2 + 2
                                ? i <= 1 ? 'bg-red-500' : i <= 2 ? 'bg-yellow-500' : i <= 3 ? 'bg-blue-500' : 'bg-green-500'
                                : 'bg-slate-700'
                            }`} />
                          ))}
                        </div>
                      )}
                    </div>
                    <div>
                      <label className="block text-sm font-medium text-slate-400 mb-1.5">Confirm Password <span className="text-red-400">*</span></label>
                      <div className="input-icon-wrapper">
                        <Lock className="input-icon-left w-[16px] h-[16px]" />
                        <input type={showConfirmPassword ? 'text' : 'password'} value={form.confirmPassword}
                          onChange={e => update('confirmPassword', e.target.value)}
                          className="input-field input-with-icon-left input-with-icon-right rounded-xl text-sm"
                          placeholder="Confirm Password" />
                        <button type="button" onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                          className="input-icon-right">
                          {showConfirmPassword ? <EyeOff className="w-[16px] h-[16px]" /> : <Eye className="w-[16px] h-[16px]" />}
                        </button>
                      </div>
                      {form.confirmPassword && form.password !== form.confirmPassword && (
                        <p className="text-red-400 text-xs mt-1">Passwords do not match</p>
                      )}
                    </div>
                    <div className="glass rounded-xl p-4 text-sm text-slate-400">
                      <p className="font-medium text-slate-300 mb-2">Review your details:</p>
                      <p>Name: <span className="text-white">{form.firstName} {form.lastName}</span></p>
                      <p>Username: <span className="text-white">@{form.username}</span></p>
                      <p>Role: <span className="text-sky-400">{ROLES.find(r => r.value === form.role)?.label}</span></p>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>

              <div className="flex items-center justify-between mt-8">
                {step > 1 ? (
                  <button type="button" onClick={() => setStep(prev => prev - 1)} className="btn-secondary">
                    Back
                  </button>
                ) : (
                  <Link to="/admin/login" className="text-sm text-slate-500 hover:text-slate-300 transition-colors">
                    ← Back to Login
                  </Link>
                )}

                <motion.button
                  whileHover={{ scale: 1.02 }} whileTap={{ scale: 0.98 }}
                  type="submit"
                  disabled={loading}
                  className="btn-primary"
                >
                  {loading ? <Loader2 className="animate-spin w-4 h-4" /> :
                    step < 3 ? <><span>Continue</span><ChevronRight className="w-4 h-4" /></> :
                    'Create Account'
                  }
                </motion.button>
              </div>
            </form>
          </div>

          <p className="text-center text-sm text-slate-500 mt-6">
            Already have an account?{' '}
            <Link to="/user/login" className="text-sky-400 hover:text-sky-300 font-medium transition-colors">Sign In</Link>
          </p>
        </motion.div>
      </div>
    </div>
  );
}
