import { useState, useEffect } from 'react';
import { motion, AnimatePresence } from 'framer-motion';
import axios from 'axios';
import {
  LayoutDashboard, Users, FolderOpen, FileText, Link2, ScrollText,
  Settings, Shield, CheckCircle, Clock, Activity, Database, TrendingUp,
  Loader2, RefreshCw, UserCheck, UserX, Trash2, Search, Filter, AlertCircle,
  ExternalLink, Server, Key, Lock, Check
} from 'lucide-react';
import Sidebar from '../../components/Sidebar';
import { useNavigate, useLocation } from 'react-router-dom';

interface Metrics {
  total_users: number;
  pending_approvals: number;
  total_cases: number;
  total_reports: number;
  verified_reports: number;
  blockchain_status: string;
  blockchain_transactions: number;
}

interface Log {
  log_id: number;
  user_name: string;
  role: string;
  action: string;
  ip_address?: string;
  created_at: string;
}

const navItems = [
  { label: 'Dashboard', path: '/admin/dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
  { label: 'User Management', path: '/admin/users', icon: <Users className="w-4 h-4" /> },
  { label: 'All Cases', path: '/admin/cases', icon: <FolderOpen className="w-4 h-4" /> },
  { label: 'Evidence & Reports', path: '/admin/reports', icon: <FileText className="w-4 h-4" /> },
  { label: 'Blockchain', path: '/admin/blockchain', icon: <Link2 className="w-4 h-4" /> },
  { label: 'Audit Logs', path: '/admin/audit', icon: <ScrollText className="w-4 h-4" /> },
  { label: 'Settings', path: '/admin/settings', icon: <Settings className="w-4 h-4" /> },
];

function MetricCard({ title, value, icon, color, subtitle }: {
  title: string; value: number | string; icon: React.ReactNode; color: string; subtitle?: string;
}) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 15 }} animate={{ opacity: 1, y: 0 }}
      whileHover={{ y: -2 }}
      className="metric-card"
    >
      <div className="flex items-start justify-between mb-4">
        <div className={`p-2.5 rounded-xl ${color}`}>
          {icon}
        </div>
        <TrendingUp className="w-4 h-4 text-slate-600" />
      </div>
      <p className="text-3xl font-bold text-white mb-1">{value}</p>
      <p className="text-sm font-medium text-slate-400">{title}</p>
      {subtitle && <p className="text-xs text-slate-600 mt-1">{subtitle}</p>}
    </motion.div>
  );
}

export default function AdminDashboard() {
  const navigate = useNavigate();
  const location = useLocation();
  const currentPath = location.pathname;

  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [logs, setLogs] = useState<Log[]>([]);
  const [pendingUsers, setPendingUsers] = useState<any[]>([]);
  const [allUsers, setAllUsers] = useState<any[]>([]);
  const [cases, setCases] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [blockchainData, setBlockchainData] = useState<any>(null);
  const [fullAuditLogs, setFullAuditLogs] = useState<Log[]>([]);

  const [loading, setLoading] = useState(true);
  const [tabLoading, setTabLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState<number | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [roleFilter, setRoleFilter] = useState('all');

  const userStr = localStorage.getItem('user');
  const user = userStr ? JSON.parse(userStr) : { username: 'Admin', role: 'admin' };
  const token = localStorage.getItem('token');
  const authHeader = { headers: { Authorization: `Bearer ${token}` } };

  const fetchOverview = async () => {
    try {
      const [dashRes, pendingRes] = await Promise.all([
        axios.get('/api/admin/dashboard', authHeader),
        axios.get('/api/admin/users/pending', authHeader),
      ]);
      setMetrics(dashRes.data.metrics);
      setLogs(dashRes.data.recent_activity || []);
      setPendingUsers(pendingRes.data.pending || []);
    } catch (err: any) {
      if (err.response?.status === 401 || err.response?.status === 403) {
        localStorage.clear();
        navigate('/admin/login');
      }
    }
  };

  const fetchTabContent = async () => {
    setTabLoading(true);
    try {
      if (currentPath.includes('/admin/users')) {
        const res = await axios.get('/api/admin/users', authHeader);
        setAllUsers(res.data.users || []);
      } else if (currentPath.includes('/admin/cases')) {
        const res = await axios.get('/api/admin/cases', authHeader);
        setCases(res.data.cases || []);
      } else if (currentPath.includes('/admin/reports')) {
        const res = await axios.get('/api/admin/reports', authHeader);
        setReports(res.data.reports || []);
      } else if (currentPath.includes('/admin/blockchain')) {
        const res = await axios.get('/api/admin/blockchain', authHeader);
        setBlockchainData(res.data);
      } else if (currentPath.includes('/admin/audit')) {
        const res = await axios.get('/api/admin/audit-logs', authHeader);
        setFullAuditLogs(res.data.logs || []);
      }
    } catch (err: any) {
      console.error('Error fetching tab data:', err);
    } finally {
      setTabLoading(false);
    }
  };

  useEffect(() => {
    const init = async () => {
      if (!metrics) setLoading(true);
      await Promise.all([
        !metrics ? fetchOverview() : Promise.resolve(),
        fetchTabContent()
      ]);
      setLoading(false);
    };
    init();
  }, [currentPath]);

  const handleApprove = async (login_id: number) => {
    setActionLoading(login_id);
    try {
      await axios.post(`/api/admin/users/approve/${login_id}`, {}, authHeader);
      setPendingUsers(prev => prev.filter(u => u.login_id !== login_id));
      setAllUsers(prev => prev.map(u => u.login_id === login_id ? { ...u, status: 'approved' } : u));
      fetchOverview();
    } catch (e) { console.error(e); }
    finally { setActionLoading(null); }
  };

  const handleReject = async (login_id: number) => {
    setActionLoading(login_id);
    try {
      await axios.post(`/api/admin/users/reject/${login_id}`, {}, authHeader);
      setPendingUsers(prev => prev.filter(u => u.login_id !== login_id));
      setAllUsers(prev => prev.map(u => u.login_id === login_id ? { ...u, status: 'rejected' } : u));
      fetchOverview();
    } catch (e) { console.error(e); }
    finally { setActionLoading(null); }
  };

  const handleDeleteUser = async (login_id: number) => {
    if (!window.confirm('Are you sure you want to delete this user?')) return;
    setActionLoading(login_id);
    try {
      await axios.delete(`/api/admin/users/delete/${login_id}`, authHeader);
      setAllUsers(prev => prev.filter(u => u.login_id !== login_id));
      fetchOverview();
    } catch (e) { console.error(e); }
    finally { setActionLoading(null); }
  };

  if (loading && !metrics) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#050913]">
        <div className="flex flex-col items-center gap-4">
          <Loader2 className="w-10 h-10 text-sky-400 animate-spin" />
          <p className="text-slate-400 text-sm font-medium">Loading Control Center...</p>
        </div>
      </div>
    );
  }

  const filteredUsers = allUsers.filter(u => {
    const matchesSearch = u.user_name.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesRole = roleFilter === 'all' || u.type === roleFilter;
    return matchesSearch && matchesRole;
  });

  const getTitle = () => {
    if (currentPath.includes('/admin/users')) return 'User Management';
    if (currentPath.includes('/admin/cases')) return 'All Registered Cases';
    if (currentPath.includes('/admin/reports')) return 'Forensic Evidence & Reports';
    if (currentPath.includes('/admin/blockchain')) return 'Blockchain Network Explorer';
    if (currentPath.includes('/admin/audit')) return 'Security Audit Logs';
    if (currentPath.includes('/admin/settings')) return 'System & Security Settings';
    return 'Admin Dashboard';
  };

  return (
    <div className="min-h-screen flex bg-[#050913]">
      <Sidebar navItems={navItems} role={user.role} username={user.username} />

      <main className="flex-1 lg:ml-[260px] min-h-screen">
        {/* Top Bar */}
        <div className="sticky top-0 z-30 glass border-b border-white/5 px-6 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-bold text-white">{getTitle()}</h1>
              <p className="text-xs text-slate-500">Forensic Security Control Center</p>
            </div>
            <div className="flex items-center gap-3">
              <div className={`badge ${metrics?.blockchain_status === 'online' ? 'badge-online' : 'badge-offline'}`}>
                <span className={`w-1.5 h-1.5 rounded-full ${metrics?.blockchain_status === 'online' ? 'bg-green-400' : 'bg-red-400'}`} />
                Blockchain {metrics?.blockchain_status || 'offline'}
              </div>
              <button onClick={() => { fetchOverview(); fetchTabContent(); }} className="p-2 rounded-lg glass border border-white/10 text-slate-400 hover:text-white transition-colors">
                <RefreshCw className={`w-4 h-4 ${tabLoading ? 'animate-spin' : ''}`} />
              </button>
            </div>
          </div>
        </div>

        <div className="p-6 space-y-6">
          {/* Main Overview Dashboard */}
          {(currentPath === '/admin/dashboard' || currentPath === '/admin' || currentPath === '/admin/') && (
            <>
              {/* Metric Cards */}
              <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-4 gap-4">
                <MetricCard title="Total Users" value={metrics?.total_users || 0}
                  icon={<Users className="w-5 h-5 text-sky-400" />}
                  color="bg-sky-500/10" subtitle="Active staff accounts" />
                <MetricCard title="Pending Approvals" value={metrics?.pending_approvals || 0}
                  icon={<Clock className="w-5 h-5 text-yellow-400" />}
                  color="bg-yellow-500/10" subtitle="Awaiting review" />
                <MetricCard title="Total Cases" value={metrics?.total_cases || 0}
                  icon={<FolderOpen className="w-5 h-5 text-blue-400" />}
                  color="bg-blue-500/10" subtitle="Registered FIRs" />
                <MetricCard title="Evidence Reports" value={metrics?.total_reports || 0}
                  icon={<FileText className="w-5 h-5 text-purple-400" />}
                  color="bg-purple-500/10" subtitle="Lab uploads" />
                <MetricCard title="Verified Reports" value={metrics?.verified_reports || 0}
                  icon={<CheckCircle className="w-5 h-5 text-green-400" />}
                  color="bg-green-500/10" subtitle="Doctor verified" />
                <MetricCard title="Blockchain Txns" value={metrics?.blockchain_transactions || 0}
                  icon={<Database className="w-5 h-5 text-cyan-400" />}
                  color="bg-cyan-500/10" subtitle="On-chain records" />
              </div>

              <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
                {/* Pending Approvals */}
                <div className="glass-card p-6">
                  <div className="flex items-center justify-between mb-5">
                    <h2 className="text-base font-semibold text-white flex items-center gap-2">
                      <Clock className="w-4 h-4 text-yellow-400" />
                      Pending Approvals
                    </h2>
                    <span className="badge badge-pending">{pendingUsers.length} pending</span>
                  </div>

                  {pendingUsers.length === 0 ? (
                    <div className="text-center py-8 text-slate-500">
                      <CheckCircle className="w-10 h-10 mx-auto mb-2 text-green-500/40" />
                      <p className="text-sm">No pending account approvals</p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {pendingUsers.map(u => (
                        <div key={u.login_id}
                          className="flex items-center justify-between p-3 rounded-xl bg-white/3 border border-white/5">
                          <div>
                            <p className="text-sm font-medium text-white">{u.user_name}</p>
                            <p className="text-xs text-slate-500 capitalize">{u.type}</p>
                          </div>
                          <div className="flex gap-2">
                            <button onClick={() => handleApprove(u.login_id)}
                              disabled={actionLoading === u.login_id}
                              className="btn-success text-xs py-1.5 px-3">
                              {actionLoading === u.login_id ? <Loader2 className="w-3 h-3 animate-spin" /> : <UserCheck className="w-3.5 h-3.5" />}
                              Approve
                            </button>
                            <button onClick={() => handleReject(u.login_id)}
                              disabled={actionLoading === u.login_id}
                              className="btn-danger text-xs py-1.5 px-3">
                              <UserX className="w-3.5 h-3.5" />
                              Reject
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Recent Audit Logs */}
                <div className="glass-card p-6">
                  <div className="flex items-center justify-between mb-5">
                    <h2 className="text-base font-semibold text-white flex items-center gap-2">
                      <Activity className="w-4 h-4 text-sky-400" />
                      Recent Security Activity
                    </h2>
                    <button onClick={() => navigate('/admin/audit')} className="text-xs text-sky-400 hover:text-sky-300 transition-colors">
                      View all
                    </button>
                  </div>

                  {logs.length === 0 ? (
                    <div className="text-center py-8 text-slate-500">
                      <Activity className="w-10 h-10 mx-auto mb-2 text-slate-600" />
                      <p className="text-sm">No recent activity</p>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {logs.slice(0, 8).map(log => (
                        <div key={log.log_id}
                          className="flex items-start gap-3 p-2.5 rounded-lg hover:bg-white/3 transition-colors">
                          <div className="w-7 h-7 rounded-full bg-sky-500/10 border border-sky-500/20 flex items-center justify-center flex-shrink-0 text-sky-400 text-xs font-bold">
                            {log.user_name?.charAt(0).toUpperCase() || '?'}
                          </div>
                          <div className="min-w-0 flex-1">
                            <p className="text-sm text-slate-300 truncate">{log.action}</p>
                            <div className="flex items-center gap-2 mt-0.5">
                              <span className="text-xs text-slate-500">{log.user_name || 'System'}</span>
                              <span className="text-slate-700">•</span>
                              <span className="text-xs text-slate-600">
                                {new Date(log.created_at).toLocaleString()}
                              </span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </>
          )}

          {/* User Management View */}
          {currentPath.includes('/admin/users') && (
            <div className="glass-card p-6">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 mb-6">
                <div>
                  <h2 className="text-base font-semibold text-white flex items-center gap-2">
                    <Users className="w-4.5 h-4.5 text-sky-400" /> All User Accounts
                  </h2>
                  <p className="text-xs text-slate-400 mt-1">Approve, reject, or manage system user access</p>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <div className="input-icon-wrapper flex-1 md:w-64">
                    <Search className="input-icon-left w-4 h-4" />
                    <input
                      type="text"
                      value={searchTerm}
                      onChange={e => setSearchTerm(e.target.value)}
                      placeholder="Search username..."
                      className="input-field input-with-icon-left h-10 text-xs rounded-lg"
                    />
                  </div>

                  <select
                    value={roleFilter}
                    onChange={e => setRoleFilter(e.target.value)}
                    className="input-field h-10 text-xs rounded-lg w-36"
                  >
                    <option value="all">All Roles</option>
                    <option value="police">Police</option>
                    <option value="hospital">Hospital</option>
                    <option value="lab">Lab</option>
                    <option value="doctor">Doctor</option>
                  </select>
                </div>
              </div>

              {tabLoading ? (
                <div className="flex justify-center py-12">
                  <Loader2 className="w-8 h-8 text-sky-400 animate-spin" />
                </div>
              ) : filteredUsers.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <Users className="w-10 h-10 mx-auto mb-2 text-slate-700" />
                  <p>No user accounts found matching query</p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>User ID</th>
                        <th>Username</th>
                        <th>Role</th>
                        <th>Status</th>
                        <th>Failed Attempts</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredUsers.map(u => (
                        <tr key={u.login_id}>
                          <td className="font-mono text-xs text-slate-400">#{u.login_id}</td>
                          <td className="font-semibold text-white">{u.user_name}</td>
                          <td className="capitalize text-slate-300">{u.type}</td>
                          <td>
                            <span className={`badge badge-${u.status || 'pending'}`}>
                              {u.status || 'pending'}
                            </span>
                          </td>
                          <td className="text-slate-400 font-mono text-xs">{u.failed_attempts || 0}</td>
                          <td>
                            <div className="flex items-center gap-2">
                              {u.status === 'pending' && (
                                <>
                                  <button onClick={() => handleApprove(u.login_id)}
                                    disabled={actionLoading === u.login_id}
                                    className="btn-success text-xs py-1 px-2.5">
                                    <UserCheck className="w-3.5 h-3.5" /> Approve
                                  </button>
                                  <button onClick={() => handleReject(u.login_id)}
                                    disabled={actionLoading === u.login_id}
                                    className="btn-danger text-xs py-1 px-2.5">
                                    <UserX className="w-3.5 h-3.5" /> Reject
                                  </button>
                                </>
                              )}
                              <button onClick={() => handleDeleteUser(u.login_id)}
                                disabled={actionLoading === u.login_id}
                                className="p-1.5 rounded-lg border border-red-500/20 bg-red-500/10 text-red-400 hover:bg-red-500/20 transition-colors">
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Cases View */}
          {currentPath.includes('/admin/cases') && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                <FolderOpen className="w-4.5 h-4.5 text-sky-400" /> All Registered Crime Cases
              </h2>
              {tabLoading ? (
                <div className="flex justify-center py-12">
                  <Loader2 className="w-8 h-8 text-sky-400 animate-spin" />
                </div>
              ) : cases.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <FolderOpen className="w-10 h-10 mx-auto mb-2 text-slate-700" />
                  <p>No crime cases registered yet</p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>FIR No.</th>
                        <th>Crime Type</th>
                        <th>Police Station</th>
                        <th>Date of Crime</th>
                        <th>Venue / Location</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cases.map((c: any) => (
                        <tr key={c.crime_id}>
                          <td className="font-mono text-white font-semibold">#{c.fir_no}</td>
                          <td className="text-slate-200">{c.crime_type}</td>
                          <td className="text-sky-400 font-medium">{c.station_name || 'N/A'}</td>
                          <td className="text-slate-400 text-xs">{new Date(c.date_of_crime).toLocaleDateString()}</td>
                          <td className="text-slate-400 text-xs">{c.venue_place}, {c.venue_city}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Evidence Reports View */}
          {currentPath.includes('/admin/reports') && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                <FileText className="w-4.5 h-4.5 text-sky-400" /> Evidence Reports Ledger
              </h2>
              {tabLoading ? (
                <div className="flex justify-center py-12">
                  <Loader2 className="w-8 h-8 text-sky-400 animate-spin" />
                </div>
              ) : reports.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <FileText className="w-10 h-10 mx-auto mb-2 text-slate-700" />
                  <p>No evidence reports uploaded</p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Report ID</th>
                        <th>File Name</th>
                        <th>Crime Type</th>
                        <th>FIR No.</th>
                        <th>Laboratory</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {reports.map((r: any) => (
                        <tr key={r.report_id}>
                          <td className="font-mono text-xs text-slate-500">#{r.report_id}</td>
                          <td className="font-mono text-xs text-sky-300 truncate max-w-xs">{r.file_name}</td>
                          <td className="text-slate-300">{r.crime_type}</td>
                          <td className="font-mono text-white">#{r.fir_no}</td>
                          <td className="text-slate-400">{r.lab_name}</td>
                          <td>
                            <span className={`badge badge-${r.status === 'verified' ? 'verified' : 'pending'}`}>
                              {r.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Blockchain View */}
          {currentPath.includes('/admin/blockchain') && (
            <div className="glass-card p-6 space-y-6">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-white flex items-center gap-2">
                    <Link2 className="w-4.5 h-4.5 text-sky-400" /> Ethereum Blockchain Network Explorer
                  </h2>
                  <p className="text-xs text-slate-400 mt-1">Ganache Local Network Connection Status & Ledger Records</p>
                </div>
                <div className={`badge ${blockchainData?.connected ? 'badge-online' : 'badge-offline'}`}>
                  {blockchainData?.connected ? 'Ganache Connected (7545)' : 'Ganache Disconnected'}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                <div className="glass p-4 rounded-xl border border-white/10">
                  <p className="text-xs text-slate-500">Network RPC URL</p>
                  <p className="text-sm font-mono text-sky-400 mt-1">http://127.0.0.1:7545</p>
                </div>
                <div className="glass p-4 rounded-xl border border-white/10">
                  <p className="text-xs text-slate-500">Total On-Chain Records</p>
                  <p className="text-lg font-bold text-white mt-1">{blockchainData?.count || 0}</p>
                </div>
                <div className="glass p-4 rounded-xl border border-white/10">
                  <p className="text-xs text-slate-500">Immutability Protocol</p>
                  <p className="text-sm font-medium text-green-400 mt-1">SHA256 Multi-Node Proof</p>
                </div>
              </div>

              {blockchainData?.records?.length > 0 ? (
                <div className="space-y-3">
                  <h3 className="text-sm font-semibold text-slate-300">On-Chain Evidence Transactions</h3>
                  <div className="space-y-2">
                    {blockchainData.records.map((rec: any, idx: number) => (
                      <div key={idx} className="p-4 rounded-xl bg-white/3 border border-white/5 space-y-2 text-xs font-mono">
                        <div className="flex justify-between items-center text-slate-400">
                          <span>File ID: #{rec.fileid}</span>
                          <span className="text-slate-500">{rec.timestamp || rec.date}</span>
                        </div>
                        <div className="text-sky-400 truncate">SHA256: {rec.description}</div>
                      </div>
                    ))}
                  </div>
                </div>
              ) : (
                <div className="text-center py-8 text-slate-500">
                  <Database className="w-10 h-10 mx-auto mb-2 text-slate-700" />
                  <p className="text-sm">No transactions written to blockchain yet</p>
                </div>
              )}
            </div>
          )}

          {/* Audit Logs View */}
          {currentPath.includes('/admin/audit') && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                <ScrollText className="w-4.5 h-4.5 text-sky-400" /> Security Audit Log Trail
              </h2>
              {tabLoading ? (
                <div className="flex justify-center py-12">
                  <Loader2 className="w-8 h-8 text-sky-400 animate-spin" />
                </div>
              ) : fullAuditLogs.length === 0 ? (
                <div className="text-center py-12 text-slate-500">
                  <ScrollText className="w-10 h-10 mx-auto mb-2 text-slate-700" />
                  <p>No audit log records available</p>
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Log ID</th>
                        <th>User</th>
                        <th>Role</th>
                        <th>Action Performed</th>
                        <th>IP Address</th>
                        <th>Timestamp</th>
                      </tr>
                    </thead>
                    <tbody>
                      {fullAuditLogs.map(l => (
                        <tr key={l.log_id}>
                          <td className="font-mono text-xs text-slate-500">#{l.log_id}</td>
                          <td className="font-semibold text-white">{l.user_name || 'System'}</td>
                          <td className="capitalize text-slate-400 text-xs">{l.role || 'N/A'}</td>
                          <td className="text-slate-200">{l.action}</td>
                          <td className="font-mono text-xs text-slate-500">{l.ip_address || '127.0.0.1'}</td>
                          <td className="text-xs text-slate-400">{new Date(l.created_at).toLocaleString()}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Settings View */}
          {currentPath.includes('/admin/settings') && (
            <div className="glass-card p-6 max-w-2xl mx-auto space-y-6">
              <h2 className="text-base font-semibold text-white flex items-center gap-2">
                <Settings className="w-4.5 h-4.5 text-sky-400" /> System & Security Configuration
              </h2>
              <div className="space-y-4 text-sm">
                <div className="p-4 rounded-xl bg-white/3 border border-white/5 flex items-center justify-between">
                  <div>
                    <p className="font-semibold text-white">JWT Expiration Duration</p>
                    <p className="text-xs text-slate-400">Controls active token lifespan for sessions</p>
                  </div>
                  <span className="font-mono text-sky-400 bg-sky-500/10 px-3 py-1 rounded-lg border border-sky-500/20">8 Hours</span>
                </div>

                <div className="p-4 rounded-xl bg-white/3 border border-white/5 flex items-center justify-between">
                  <div>
                    <p className="font-semibold text-white">Account Lockout Threshold</p>
                    <p className="text-xs text-slate-400">Maximum failed password attempts before 15-min lock</p>
                  </div>
                  <span className="font-mono text-yellow-400 bg-yellow-500/10 px-3 py-1 rounded-lg border border-yellow-500/20">5 Attempts</span>
                </div>

                <div className="p-4 rounded-xl bg-white/3 border border-white/5 flex items-center justify-between">
                  <div>
                    <p className="font-semibold text-white">MySQL Database Connection</p>
                    <p className="text-xs text-slate-400">Local MySQL Instance (forensic_db)</p>
                  </div>
                  <span className="font-semibold text-green-400 bg-green-500/10 px-3 py-1 rounded-lg border border-green-500/20">Connected</span>
                </div>

                <div className="p-4 rounded-xl bg-white/3 border border-white/5 flex items-center justify-between">
                  <div>
                    <p className="font-semibold text-white">Ethereum Node (Ganache)</p>
                    <p className="text-xs text-slate-400">Smart Contract Address</p>
                  </div>
                  <span className="font-mono text-xs text-slate-400 bg-black/40 px-3 py-1.5 rounded-lg border border-white/10 truncate max-w-[200px]">
                    0xDf4269c4154C619069b98d0d7F7c04eD526EcD02
                  </span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
