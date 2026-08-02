import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import axios from 'axios';
import {
  LayoutDashboard, Bell, User, FileText, CheckCircle, Clock, Loader2,
  AlertCircle, RefreshCw, Link2, Shield, Eye, ThumbsUp, ThumbsDown, Copy, Check,
  Stethoscope
} from 'lucide-react';
import Sidebar from '../../components/Sidebar';
import { useNavigate, useLocation } from 'react-router-dom';

const navItems = [
  { label: 'Dashboard', path: '/doctor/dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
  { label: 'My Reports', path: '/doctor/reports', icon: <FileText className="w-4 h-4" /> },
  { label: 'Blockchain Records', path: '/doctor/blockchain', icon: <Link2 className="w-4 h-4" /> },
  { label: 'Notifications', path: '/doctor/notifications', icon: <Bell className="w-4 h-4" /> },
  { label: 'Profile', path: '/doctor/profile', icon: <User className="w-4 h-4" /> },
];

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  return (
    <button onClick={copy} className="p-1 text-slate-500 hover:text-sky-400 transition-colors">
      {copied ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
    </button>
  );
}

export default function DoctorDashboard() {
  const navigate = useNavigate();
  const location = useLocation();
  const currentPath = location.pathname;

  const [dashData, setDashData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [bcRecords, setBcRecords] = useState<any[]>([]);
  const [bcLoading, setBcLoading] = useState(false);
  const [bcError, setBcError] = useState('');
  const [verifyLoading, setVerifyLoading] = useState<number | null>(null);
  const [selectedReport, setSelectedReport] = useState<any>(null);

  const userStr = localStorage.getItem('user');
  const user = userStr ? JSON.parse(userStr) : { username: 'Doctor', role: 'doctor' };
  const token = localStorage.getItem('token');
  const authHeader = { headers: { Authorization: `Bearer ${token}` } };

  const fetchData = async () => {
    if (!dashData) setLoading(true);
    try {
      const res = await axios.get('/api/doctor/dashboard', authHeader);
      setDashData(res.data);
    } catch (err: any) {
      if (err.response?.status === 401 || err.response?.status === 403) {
        localStorage.clear(); navigate('/user/login');
      }
      setError('Failed to load dashboard data.');
    } finally {
      setLoading(false);
    }
  };

  const fetchBlockchain = async () => {
    setBcLoading(true);
    setBcError('');
    try {
      const res = await axios.get('/api/doctor/blockchain-verify', authHeader);
      setBcRecords(res.data.records || []);
    } catch (err: any) {
      setBcError(err.response?.data?.error || 'Failed to load blockchain records. Ensure Ganache is running on port 7545.');
    } finally {
      setBcLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    if (currentPath.includes('/doctor/blockchain')) {
      fetchBlockchain();
    }
  }, [currentPath]);

  const handleVerify = async (report: any, status: 'verified' | 'rejected') => {
    setVerifyLoading(report.allocated_report_id);
    try {
      await axios.post(`/api/doctor/verify-report/${report.allocated_report_id}`, { status }, authHeader);
      setSelectedReport(null);
      fetchData();
    } catch (err: any) {
      alert(err.response?.data?.error || 'Verification failed');
    } finally {
      setVerifyLoading(null);
    }
  };

  if (loading && !dashData) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#050913]">
        <Loader2 className="w-10 h-10 text-sky-400 animate-spin" />
      </div>
    );
  }

  const metrics = dashData?.metrics || {};
  const reports = dashData?.allocated_reports || [];
  const doctor = dashData?.doctor || {};

  const getPageTitle = () => {
    if (currentPath.includes('/doctor/reports')) return 'Allocated Evidence Reports';
    if (currentPath.includes('/doctor/blockchain')) return 'Blockchain Verification Records';
    if (currentPath.includes('/doctor/notifications')) return 'Doctor Notifications';
    if (currentPath.includes('/doctor/profile')) return 'Doctor Profile';
    return 'Doctor Dashboard';
  };

  return (
    <div className="min-h-screen flex bg-[#050913]">
      <Sidebar navItems={navItems} role={user.role} username={user.username} />

      <main className="flex-1 lg:ml-[260px] min-h-screen">
        {/* Top Bar */}
        <div className="sticky top-0 z-30 glass border-b border-white/5 px-6 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-bold text-white">{getPageTitle()}</h1>
              <p className="text-xs text-slate-500">Dr. {doctor.name || user.username}</p>
            </div>
            <button
              onClick={() => { fetchData(); if (currentPath.includes('/doctor/blockchain')) fetchBlockchain(); }}
              className="p-2 rounded-lg glass border border-white/10 text-slate-400 hover:text-white transition-colors"
            >
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-6 space-y-6">
          {error && (
            <div className="alert-error flex items-center gap-2">
              <AlertCircle className="w-4 h-4" />{error}
            </div>
          )}

          {/* View: Overview Dashboard */}
          {(currentPath === '/doctor/dashboard' || currentPath === '/doctor' || currentPath === '/doctor/') && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                {[
                  { title: 'Total Reports', value: metrics.total_reports || 0, icon: <FileText className="w-5 h-5 text-blue-400" />, color: 'bg-blue-500/10' },
                  { title: 'Pending Review', value: metrics.pending_review || 0, icon: <Clock className="w-5 h-5 text-yellow-400" />, color: 'bg-yellow-500/10' },
                  { title: 'Verified Reports', value: metrics.verified_reports || 0, icon: <CheckCircle className="w-5 h-5 text-green-400" />, color: 'bg-green-500/10' },
                ].map(card => (
                  <motion.div key={card.title} initial={{ opacity: 0, y: 15 }} animate={{ opacity: 1, y: 0 }}
                    whileHover={{ y: -2 }} className="metric-card">
                    <div className={`p-2.5 rounded-xl ${card.color} w-fit mb-3`}>{card.icon}</div>
                    <p className="text-2xl font-bold text-white">{card.value}</p>
                    <p className="text-sm text-slate-400 mt-1">{card.title}</p>
                  </motion.div>
                ))}
              </div>

              <div className="glass-card p-6">
                <div className="flex items-center justify-between mb-5">
                  <h2 className="text-base font-semibold text-white flex items-center gap-2">
                    <FileText className="w-4 h-4 text-sky-400" /> Recent Allocated Reports
                  </h2>
                  <button onClick={() => navigate('/doctor/reports')} className="text-xs text-sky-400 hover:text-sky-300 transition-colors">
                    View all
                  </button>
                </div>

                {reports.length === 0 ? (
                  <div className="text-center py-12 text-slate-500">
                    <FileText className="w-12 h-12 mx-auto mb-3 text-slate-700" />
                    <p>No reports allocated yet</p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {reports.slice(0, 5).map((r: any) => (
                      <motion.div
                        key={r.allocated_report_id}
                        whileHover={{ scale: 1.005 }}
                        className="flex items-center justify-between p-4 rounded-xl bg-white/3 border border-white/5 hover:border-sky-500/20 transition-all cursor-pointer"
                        onClick={() => setSelectedReport(r)}
                      >
                        <div className="flex items-start gap-3">
                          <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/20">
                            <FileText className="w-4 h-4 text-blue-400" />
                          </div>
                          <div>
                            <p className="text-sm font-medium text-white">{r.crime_type}</p>
                            <p className="text-xs text-slate-500">FIR #{r.fir_no} • {r.file_name}</p>
                            <p className="text-xs text-slate-600 mt-0.5">
                              Allocated: {new Date(r.allocated_date).toLocaleDateString()}
                            </p>
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className={`badge badge-${r.status === 'pending' ? 'pending' : r.status === 'verified' ? 'verified' : 'rejected'}`}>
                            {r.status}
                          </span>
                          <Eye className="w-4 h-4 text-slate-600" />
                        </div>
                      </motion.div>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}

          {/* View: My Reports */}
          {currentPath.includes('/doctor/reports') && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                <FileText className="w-4.5 h-4.5 text-sky-400" /> All Allocated Evidence Reports
              </h2>
              {reports.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <FileText className="w-12 h-12 mx-auto mb-3 text-slate-700" />
                  <p>No reports allocated yet</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {reports.map((r: any) => (
                    <motion.div
                      key={r.allocated_report_id}
                      whileHover={{ scale: 1.005 }}
                      className="flex items-center justify-between p-4 rounded-xl bg-white/3 border border-white/5 hover:border-sky-500/20 transition-all cursor-pointer"
                      onClick={() => setSelectedReport(r)}
                    >
                      <div className="flex items-start gap-3">
                        <div className="p-2 rounded-lg bg-blue-500/10 border border-blue-500/20">
                          <FileText className="w-4 h-4 text-blue-400" />
                        </div>
                        <div>
                          <p className="text-sm font-medium text-white">{r.crime_type}</p>
                          <p className="text-xs text-slate-500">FIR #{r.fir_no} • <span className="font-mono">{r.file_name}</span></p>
                          <p className="text-xs text-slate-600 mt-0.5">
                            Allocated: {new Date(r.allocated_date).toLocaleDateString()}
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-3">
                        <span className={`badge badge-${r.status === 'pending' ? 'pending' : r.status === 'verified' ? 'verified' : 'rejected'}`}>
                          {r.status}
                        </span>
                        {r.status === 'pending' && (
                          <span className="text-xs text-sky-400 hover:text-sky-300">Review →</span>
                        )}
                      </div>
                    </motion.div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* View: Blockchain Records */}
          {currentPath.includes('/doctor/blockchain') && (
            <div className="glass-card p-6">
              <div className="flex items-center justify-between mb-5">
                <div>
                  <h2 className="text-base font-semibold text-white flex items-center gap-2">
                    <Shield className="w-4.5 h-4.5 text-sky-400" /> On-Chain Verification Ledger
                  </h2>
                  <p className="text-xs text-slate-400 mt-1">Immutable SHA256 proofs stored on Ethereum (Ganache) network</p>
                </div>
                <button onClick={fetchBlockchain} className="btn-secondary text-xs py-1.5">
                  <RefreshCw className="w-3 h-3" /> Refresh
                </button>
              </div>

              {bcError && <div className="alert-error mb-4">{bcError}</div>}

              {bcLoading ? (
                <div className="flex justify-center py-12">
                  <Loader2 className="w-8 h-8 text-sky-400 animate-spin" />
                </div>
              ) : bcRecords.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <Shield className="w-12 h-12 mx-auto mb-3 text-slate-700" />
                  <p>No blockchain records found</p>
                  <p className="text-xs mt-1 text-slate-600">Ensure Ganache is running on port 7545</p>
                </div>
              ) : (
                <div className="space-y-3">
                  {bcRecords.map((r, i) => (
                    <div key={i} className="p-4 rounded-xl bg-white/3 border border-white/5 space-y-3">
                      <div className="flex items-center justify-between text-xs">
                        <div className="flex items-center gap-4">
                          <div>
                            <span className="text-slate-500">File ID: </span>
                            <span className="text-white font-mono font-semibold">#{r.fileid}</span>
                          </div>
                          <div>
                            <span className="text-slate-500">Date: </span>
                            <span className="text-slate-300">{r.date}</span>
                          </div>
                        </div>
                        <span className={`badge badge-${r.status === 'verified' ? 'verified' : 'pending'}`}>
                          {r.status}
                        </span>
                      </div>

                      <div className="space-y-1">
                        <div className="flex items-center gap-2 text-xs">
                          <span className="text-slate-500 flex-shrink-0">SHA256:</span>
                          <span className="text-sky-400 font-mono truncate">{r.description}</span>
                          <CopyButton text={r.description} />
                        </div>
                        {r.timestamp && (
                          <div className="flex items-center gap-2 text-xs">
                            <span className="text-slate-500">Timestamp:</span>
                            <span className="text-slate-400">{r.timestamp}</span>
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* View: Notifications */}
          {currentPath.includes('/doctor/notifications') && (
            <div className="glass-card p-6 max-w-xl mx-auto">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Bell className="w-4.5 h-4.5 text-sky-400" /> Pending Report Notifications
              </h2>
              <div className="space-y-3">
                {reports.filter((r: any) => r.status === 'pending').length === 0 ? (
                  <div className="text-center py-10 text-slate-500">
                    <Bell className="w-10 h-10 mx-auto mb-2 text-slate-700" />
                    <p className="text-sm">No pending notifications</p>
                  </div>
                ) : (
                  reports
                    .filter((r: any) => r.status === 'pending')
                    .map((r: any) => (
                      <div
                        key={r.allocated_report_id}
                        className="p-3.5 rounded-xl bg-white/3 border border-yellow-500/20 cursor-pointer hover:border-yellow-500/40 transition-all"
                        onClick={() => { setSelectedReport(r); navigate('/doctor/reports'); }}
                      >
                        <div className="flex justify-between items-start">
                          <div>
                            <p className="font-semibold text-white text-sm">Evidence Review Required</p>
                            <p className="text-xs text-slate-400 mt-0.5">
                              {r.crime_type} — FIR #{r.fir_no}
                            </p>
                          </div>
                          <span className="badge badge-pending">Pending</span>
                        </div>
                      </div>
                    ))
                )}
              </div>
            </div>
          )}

          {/* View: Profile */}
          {currentPath.includes('/doctor/profile') && (
            <div className="glass-card p-6 max-w-lg mx-auto space-y-4">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Stethoscope className="w-4.5 h-4.5 text-sky-400" /> Doctor Profile
              </h2>
              <div className="space-y-3 text-sm">
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Full Name</span>
                  <span className="text-white font-medium">Dr. {doctor.name || user.username}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Hospital</span>
                  <span className="text-white">{doctor.hospital_name || 'Affiliated Hospital'}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Specialization</span>
                  <span className="text-sky-400">{doctor.specialization || 'Forensic Pathology'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Contact</span>
                  <span className="text-white">{doctor.phone_no || 'N/A'}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* Report Review Modal */}
      {selectedReport && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
          <motion.div initial={{ opacity: 0, scale: 0.95 }} animate={{ opacity: 1, scale: 1 }}
            className="glass-card p-6 w-full max-w-md">
            <h2 className="text-lg font-bold text-white mb-4 flex items-center gap-2">
              <FileText className="w-5 h-5 text-sky-400" /> Review Evidence Report
            </h2>
            <div className="space-y-2 text-sm mb-6 glass p-4 rounded-xl border border-white/5">
              <div className="flex justify-between">
                <span className="text-slate-400">Crime Type</span>
                <span className="text-white font-medium">{selectedReport.crime_type}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">FIR No.</span>
                <span className="text-white font-mono">#{selectedReport.fir_no}</span>
              </div>
              <div className="flex justify-between items-center gap-2">
                <span className="text-slate-400">File</span>
                <span className="text-sky-400 font-mono text-xs truncate max-w-[200px]">{selectedReport.file_name}</span>
              </div>
              <div className="flex justify-between items-center">
                <span className="text-slate-400">Status</span>
                <span className={`badge badge-${selectedReport.status}`}>{selectedReport.status}</span>
              </div>
            </div>

            {selectedReport.status === 'pending' ? (
              <div className="flex gap-3">
                <motion.button whileTap={{ scale: 0.98 }}
                  onClick={() => handleVerify(selectedReport, 'verified')}
                  disabled={verifyLoading === selectedReport.allocated_report_id}
                  className="btn-success flex-1">
                  {verifyLoading === selectedReport.allocated_report_id
                    ? <Loader2 className="w-4 h-4 animate-spin" />
                    : <ThumbsUp className="w-4 h-4" />}
                  Verify & Commit to Blockchain
                </motion.button>
                <motion.button whileTap={{ scale: 0.98 }}
                  onClick={() => handleVerify(selectedReport, 'rejected')}
                  disabled={verifyLoading === selectedReport.allocated_report_id}
                  className="btn-danger px-4">
                  <ThumbsDown className="w-4 h-4" />
                </motion.button>
              </div>
            ) : (
              <div className="alert-info text-center text-sm">
                Report already <strong>{selectedReport.status}</strong> — no further action needed.
              </div>
            )}

            <button onClick={() => setSelectedReport(null)} className="btn-secondary w-full mt-3">Close</button>
          </motion.div>
        </div>
      )}
    </div>
  );
}
