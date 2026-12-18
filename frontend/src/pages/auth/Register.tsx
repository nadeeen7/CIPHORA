import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import {
  User, Lock, Eye, EyeOff, Loader2, Mail,
  Phone, Building2, Briefcase, AlertCircle, CheckCircle2,
  ArrowRight, ArrowLeft
} from 'lucide-react';
import axios from 'axios';
import { useNavigate, Link } from 'react-router-dom';
import { CiphoraLogo } from '../../components/BrandGraphics';
import PasswordStrengthGuide from '../../components/PasswordStrengthGuide';
import { evaluatePasswordPolicy } from '../../utils/passwordPolicy';
import { STANDARD_DEPARTMENTS, type DepartmentItem } from '../../constants/departments';

const ROLES = [
  { value: 'police', label: 'Police Officer', desc: 'Case creation, evidence registration & custody' },
  { value: 'hospital', label: 'Hospital Admin', desc: 'Clinical evidence intake & medical handover' },
  { value: 'lab', label: 'Laboratory Analyst', desc: 'Forensic examination & tool reproducibility' },
  { value: 'doctor', label: 'Medical Doctor', desc: 'Medical examination, reporting & opinion' },
];

export default function Register() {
  const navigate = useNavigate();
  const [step, setStep] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [emailError, setEmailError] = useState('');
  const [success, setSuccess] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [hospitals, setHospitals] = useState<Array<{ hospital_id: number; name: string; district?: string }>>([]);
  const [departments, setDepartments] = useState<DepartmentItem[]>(
    STANDARD_DEPARTMENTS.map((name, idx) => ({ department_id: idx + 1, name }))
  );

  const [form, setForm] = useState({
    firstName: '',
    lastName: '',
    username: '',
    email: '',
    phone: '',
    organization: '',
    department: '',
    district: '',
    hospitalId: '',
    role: 'police',
    password: '',
    confirmPassword: '',
  });

  useEffect(() => {
    axios.get('/api/auth/hospitals')
      .then((res) => {
        if (Array.isArray(res.data?.hospitals)) setHospitals(res.data.hospitals);
      })
      .catch(() => {});
    axios.get('/api/auth/departments')
      .then((res) => {
        if (Array.isArray(res.data?.departments) && res.data.departments.length > 0) {
          setDepartments(res.data.departments);
        }
      })
      .catch(() => {});
  }, []);

  const update = (field: string, value: string) => {
    setForm(prev => ({ ...prev, [field]: value }));
    setError('');
    if (field === 'email') setEmailError('');
  };

  const validateStep1 = () => {
    if (!form.firstName.trim() || !form.lastName.trim() || !form.username.trim() || !form.email.trim()) {
      setError('Please fill in all required identity fields.');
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
    if (!form.role || !form.organization.trim()) {
      setError('Please select an authorized role and enter your organization/agency.');
      return false;
    }
    if (!form.department.trim()) {
      setError('Please select a standardized department.');
      return false;
    }
    return true;
  };

  const validateStep3 = () => {
    if (!form.password || !form.confirmPassword) {
      setError('Please enter and confirm your password.');
      return false;
    }
    const pwRes = evaluatePasswordPolicy(form.password, form.confirmPassword);
    if (!pwRes.valid) {
      setError(pwRes.error);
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
        username: form.username.trim(),
        password: form.password.trim(),
        confirm_password: form.confirmPassword.trim(),
        role: form.role,
        name: `${form.firstName.trim()} ${form.lastName.trim()}`,
        organization: form.organization.trim(),
        email_id: form.email.trim(),
        phone_no: form.phone.trim(),
        department: form.department.trim(),
        district: form.district.trim() || undefined,
        hospital_id: form.hospitalId ? Number(form.hospitalId) : undefined,
      });

      setSuccess(true);
      setTimeout(() => navigate('/user/login'), 3500);
    } catch (err: any) {
      const apiMsg = err.response?.data?.error || 'Registration failed. Please verify fields and try again.';
      const field = err.response?.data?.field;
      if (err.response?.status === 409 && (field === 'email_id' || apiMsg.toLowerCase().includes('email'))) {
        setEmailError(apiMsg);
        setStep(1);
      }
      setError(apiMsg);
    } finally {
      setLoading(false);
    }
  };

  if (success) {
    return (
      <div className="min-h-screen bg-[#0B0B0D] flex items-center justify-center p-4">
        <motion.div
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          className="ciphora-card max-w-md w-full p-8 text-center bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl"
        >
          <div className="w-14 h-14 rounded-full bg-[var(--status-done-bg)] border border-[var(--status-done-border)] flex items-center justify-center mx-auto mb-4 text-[var(--gold)]">
            <CheckCircle2 className="w-8 h-8" />
          </div>
          <h2 className="text-xl font-bold text-[#F5F5F5] mb-2">Registration Submitted</h2>
          <p className="text-xs text-[#A3A3A3] mb-4 leading-relaxed">
            Your account request has been registered in the CIPHORA custody network.
            It is currently pending administrator verification.
          </p>
          <div className="p-3 rounded-lg bg-[#222225] border border-[#343438] text-xs text-[#A3A3A3] mb-6">
            Username: <strong className="text-[#F5F5F5]">{form.username}</strong> · Role:{' '}
            <strong className="text-[#F5C542] uppercase">{form.role}</strong>
          </div>
          <p className="text-xs text-[#8A8A92]">Redirecting to login portal in 3 seconds...</p>
        </motion.div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#0B0B0D] flex items-center justify-center p-4 md:p-8 font-sans">
      <div className="w-full max-w-xl my-auto">
        <motion.div
          initial={{ opacity: 0, y: 15 }}
          animate={{ opacity: 1, y: 0 }}
          className="ciphora-card p-6 sm:p-8 bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl"
        >
          {/* Header */}
          <div className="flex flex-col items-center mb-6 text-center">
            <CiphoraLogo className="w-10 h-12 mb-2" />
            <h1 className="text-xl font-extrabold text-[#F5F5F5]">
              Agency Account Registration
            </h1>
            <p className="text-xs text-[#A3A3A3] mt-1">
              Join the CIPHORA Cryptographic Forensic Evidence Integrity Network. Accounts require administrator approval.
            </p>
          </div>

          {/* Stepper Header */}
          <div className="flex items-center justify-between mb-6 px-4">
            {[1, 2, 3].map((s) => (
              <div key={s} className="flex items-center gap-2">
                <div
                  className={`w-7 h-7 rounded-full flex items-center justify-center text-xs font-bold transition-all ${
                    step === s
                      ? 'bg-[#F5C542] text-black shadow-sm'
                      : step > s
                      ? 'bg-[var(--status-done-bg)] text-[var(--gold)] border border-[var(--status-done-border)]'
                      : 'bg-[#222225] border border-[#343438] text-[#8A8A92]'
                  }`}
                >
                  {step > s ? '✓' : s}
                </div>
                <span className={`text-xs font-semibold hidden sm:inline ${step === s ? 'text-[#F5F5F5]' : 'text-[#8A8A92]'}`}>
                  {s === 1 ? 'Identity' : s === 2 ? 'Agency' : 'Security'}
                </span>
                {s < 3 && <div className="w-8 sm:w-16 h-0.5 bg-[#343438] mx-1" />}
              </div>
            ))}
          </div>

          {/* Error Message */}
          {error && (
            <div className="mb-4 p-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 flex items-start gap-2.5 text-xs text-[#EF4444]">
              <AlertCircle className="w-4 h-4 flex-shrink-0 mt-0.5" />
              <span className="flex-1 leading-relaxed">{error}</span>
            </div>
          )}

          {/* Step 1: Personal Identity */}
          {step === 1 && (
            <div className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">First Name <span className="text-[#EF4444] ml-1">*</span></label>
                  <input
                    type="text"
                    value={form.firstName}
                    onChange={(e) => update('firstName', e.target.value)}
                    placeholder="Officer"
                    className="input-field"
                  />
                </div>
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">Last Name <span className="text-[#EF4444] ml-1">*</span></label>
                  <input
                    type="text"
                    value={form.lastName}
                    onChange={(e) => update('lastName', e.target.value)}
                    placeholder="Smith"
                    className="input-field"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Username *</label>
                <div className="input-icon-wrapper">
                  <span className="input-icon-left"><User className="w-4 h-4 text-[#8A8A92]" /></span>
                  <input
                    type="text"
                    value={form.username}
                    onChange={(e) => update('username', e.target.value)}
                    placeholder="unique_username"
                    className="input-field input-with-icon-left"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Official Email *</label>
                <div className="input-icon-wrapper">
                  <span className="input-icon-left"><Mail className="w-4 h-4 text-[#8A8A92]" /></span>
                  <input
                    type="email"
                    value={form.email}
                    onChange={(e) => update('email', e.target.value)}
                    placeholder="officer@agency.gov"
                    className={`input-field input-with-icon-left ${emailError ? 'border-[#E5484D] focus:border-[#E5484D]' : ''}`}
                    aria-invalid={Boolean(emailError)}
                  />
                </div>
                {emailError && (
                  <p className="mt-1 text-[11px] text-[#E5484D]" role="alert">{emailError}</p>
                )}
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Official Phone</label>
                <div className="input-icon-wrapper">
                  <span className="input-icon-left"><Phone className="w-4 h-4 text-[#8A8A92]" /></span>
                  <input
                    type="tel"
                    value={form.phone}
                    onChange={(e) => update('phone', e.target.value)}
                    placeholder="+1 555-0192"
                    className="input-field input-with-icon-left"
                  />
                </div>
              </div>

              <button
                type="button"
                onClick={nextStep}
                className="btn-yellow w-full h-11 text-sm mt-3"
              >
                <span>Continue to Agency Details</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          )}

          {/* Step 2: Role & Agency */}
          {step === 2 && (
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider mb-2">
                  Select Agency Role *
                </label>
                <div className="space-y-2">
                  {ROLES.map((r) => {
                    const isSelected = form.role === r.value;
                    return (
                      <div
                        key={r.value}
                        onClick={() => update('role', r.value)}
                        className={`p-3 rounded-xl border cursor-pointer transition-all ${
                          isSelected
                            ? 'bg-[#222225] border-[#F5C542] shadow-sm'
                            : 'bg-[#101012] border-[#343438] hover:border-[#4A4A50]'
                        }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className={`text-sm font-bold ${isSelected ? 'text-[#F5C542]' : 'text-[#F5F5F5]'}`}>
                            {r.label}
                          </span>
                          <span className={`w-4 h-4 rounded-full border flex items-center justify-center ${
                            isSelected ? 'border-[#F5C542] bg-[#F5C542]' : 'border-[#343438]'
                          }`}>
                            {isSelected && <span className="w-1.5 h-1.5 rounded-full bg-black" />}
                          </span>
                        </div>
                        <p className="text-xs text-[#A3A3A3] mt-0.5">{r.desc}</p>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Organisation / Hospital / Station Name *</label>
                <div className="input-icon-wrapper">
                  <span className="input-icon-left"><Building2 className="w-4 h-4 text-[#8A8A92]" /></span>
                  <input
                    type="text"
                    value={form.organization}
                    onChange={(e) => update('organization', e.target.value)}
                    placeholder="Central Cyber Police Station / General Hospital"
                    className="input-field input-with-icon-left"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Department / Unit *</label>
                  <select
                    value={form.department}
                    onChange={(e) => update('department', e.target.value)}
                    className="input-field text-xs w-full"
                    required
                  >
                    <option value="">-- Select Department --</option>
                    {departments.map((d) => (
                      <option key={d.name} value={d.name}>{d.name}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Geographical District</label>
                  <div className="input-icon-wrapper">
                    <span className="input-icon-left"><Briefcase className="w-4 h-4 text-[#8A8A92]" /></span>
                    <input
                      type="text"
                      value={form.district}
                      onChange={(e) => update('district', e.target.value)}
                      placeholder="e.g., Central District"
                      className="input-field input-with-icon-left"
                    />
                  </div>
                </div>
              </div>

              {(form.role === 'doctor' || form.role === 'lab') && (
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">
                    Associated Hospital Facility (Optional — Admin can assign)
                  </label>
                  <select
                    value={form.hospitalId}
                    onChange={(e) => update('hospitalId', e.target.value)}
                    className="input-field text-xs w-full"
                  >
                    <option value="">-- Select Hospital (or assign later by Admin) --</option>
                    {hospitals.map((h) => (
                      <option key={h.hospital_id} value={String(h.hospital_id)}>
                        {h.name}{h.district && h.district !== 'N/A' ? ` (${h.district})` : ''}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              <div className="flex items-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setStep(1)}
                  className="btn-dark w-1/3 h-11 text-xs"
                >
                  <ArrowLeft className="w-4 h-4" />
                  <span>Back</span>
                </button>
                <button
                  type="button"
                  onClick={nextStep}
                  className="btn-yellow flex-1 h-11 text-sm"
                >
                  <span>Continue to Password</span>
                  <ArrowRight className="w-4 h-4" />
                </button>
              </div>
            </div>
          )}

          {/* Step 3: Password & Confirmation */}
          {step === 3 && (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Password * (Min 8 characters)</label>
                <div className="input-icon-wrapper">
                  <span className="input-icon-left"><Lock className="w-4 h-4 text-[#8A8A92]" /></span>
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={form.password}
                    onChange={(e) => update('password', e.target.value)}
                    placeholder="••••••••"
                    className="input-field input-with-icon-left input-with-icon-right"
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

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Confirm Password *</label>
                <div className="input-icon-wrapper">
                  <span className="input-icon-left"><Lock className="w-4 h-4 text-[#8A8A92]" /></span>
                  <input
                    type={showConfirmPassword ? 'text' : 'password'}
                    value={form.confirmPassword}
                    onChange={(e) => update('confirmPassword', e.target.value)}
                    placeholder="Re-enter password to confirm"
                    className="input-field input-with-icon-left input-with-icon-right"
                  />
                  <button
                    type="button"
                    onClick={() => setShowConfirmPassword(!showConfirmPassword)}
                    className="input-icon-right"
                    tabIndex={-1}
                  >
                    {showConfirmPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <PasswordStrengthGuide
                password={form.password}
                confirmPassword={form.confirmPassword}
                showConfirmCheck
              />

              <div className="p-3 rounded-lg bg-[#222225] border border-[#343438] text-xs text-[#A3A3A3] space-y-1">
                <p className="font-semibold text-[#F5F5F5]">Security Notice:</p>
                <p>New account requests must be verified and approved by the System Administrator before custody access is authorized.</p>
              </div>

              <div className="flex items-center gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setStep(2)}
                  className="btn-dark w-1/3 h-11 text-xs"
                >
                  <ArrowLeft className="w-4 h-4" />
                  <span>Back</span>
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="btn-yellow flex-1 h-11 text-sm"
                >
                  {loading ? (
                    <>
                      <Loader2 className="w-4 h-4 animate-spin" />
                      <span>Submitting Registration...</span>
                    </>
                  ) : (
                    <>
                      <CheckCircle2 className="w-4 h-4" />
                      <span>Register Account</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          )}

          {/* Footer */}
          <div className="mt-6 pt-4 border-t border-[#343438] text-center">
            <p className="text-xs text-[#A3A3A3]">
              Already have an authorized account?{' '}
              <Link to="/user/login" className="text-[#F5C542] font-semibold hover:underline">
                Sign In
              </Link>
            </p>
          </div>
        </motion.div>
      </div>
    </div>
  );
}
