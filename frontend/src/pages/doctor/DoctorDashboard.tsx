import { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import {
  LayoutDashboard, ClipboardList, ShieldCheck, Stethoscope, FileText,
  ArrowRightLeft, History, Bell, Clock, CheckCircle2, AlertTriangle,
  Loader2, RefreshCw, Check, X, Play, Ban, RotateCcw, Copy, CheckCheck
} from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import AppLayout from '../../components/AppLayout';
import SearchInput from '../../components/common/SearchInput';
import StatusBadge from '../../components/common/StatusBadge';
import CustodyHandshakeModal from '../../components/CustodyHandshakeModal';
import EvidenceReviewWorkspace from '../../components/doctor/EvidenceReviewWorkspace';
import MedicalExaminationWorkspace from '../../components/doctor/MedicalExaminationWorkspace';
import MedicalReportWorkspace from '../../components/doctor/MedicalReportWorkspace';
import type { DoctorAssignment } from '../../components/doctor/doctorTypes';
import { getAuthToken, getAuthUser, clearAuthSession } from '../../utils/auth';
import { formatDateTime } from '../../utils/formatters';

export default function DoctorDashboard() {
  const navigate = useNavigate();

  const [dashData, setDashData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [loadError, setLoadError] = useState('');
  const [actionMsg, setActionMsg] = useState('');
  const [actionErr, setActionErr] = useState('');
  const [busyAllocId, setBusyAllocId] = useState<number | null>(null);

  // Navigation & Selected Record State
  const [activeTab, setActiveTab] = useState('dashboard');
  const [selectedAllocationId, setSelectedAllocationId] = useState<number | null>(null);

  // Decline Assignment Modal State
  const [declineTarget, setDeclineTarget] = useState<DoctorAssignment | null>(null);
  const [declineReason, setDeclineReason] = useState('');
  const [declineError, setDeclineError] = useState('');
  const [declining, setDeclining] = useState(false);

  // Assignment Filters
  const [assignStatusFilter, setAssignStatusFilter] = useState('ALL');
  const [assignSearch, setAssignSearch] = useState('');

  // History Filters
  const [historyStatusFilter, setHistoryStatusFilter] = useState('ALL');
  const [historySearch, setHistorySearch] = useState('');
  const [historyDateFrom, setHistoryDateFrom] = useState('');
  const [historyDateTo, setHistoryDateTo] = useState('');

  // Custody Handover State (only active if doctor has custody responsibilities)
  const [custodyData, setCustodyData] = useState<any>(null);
  const [custodyLoading, setCustodyLoading] = useState(false);
  const [handshakeModalOpen, setHandshakeModalOpen] = useState(false);
  const [handshakeMode, setHandshakeMode] = useState<'initiate' | 'acknowledge' | 'list'>('acknowledge');
  const [returnTargetReportId, setReturnTargetReportId] = useState<number | undefined>(undefined);
  const [returnNotes, setReturnNotes] = useState('');
  const [returningReportId, setReturningReportId] = useState<number | null>(null);
  const [returnTokenResult, setReturnTokenResult] = useState<any>(null);
  const [copiedCode, setCopiedCode] = useState(false);

  // Notifications & System Health State
  const [notifications, setNotifications] = useState<any[]>([]);
  const [notifLoading, setNotifLoading] = useState(false);
  const [kmsHealthStatus, setKmsHealthStatus] = useState<string>('checking');
  const [blockchainHealthStatus, setBlockchainHealthStatus] = useState<string>('checking');
  const [blockchainHealthReason, setBlockchainHealthReason] = useState<string>('');

  const user = useMemo(() => (getAuthUser() as any) || {}, []);

  const fetchData = useCallback(async () => {
    const token = getAuthToken();
    if (!token) {
      clearAuthSession();
      navigate('/user/login', { replace: true });
      return;
    }
    setLoadError('');
    try {
      const res = await axios.get('/api/doctor/dashboard', {
        headers: { Authorization: `Bearer ${token}` },
      });
      setDashData(res.data);
    } catch (err: any) {
      if (err.response?.status === 401) {
        clearAuthSession();
        navigate('/user/login', { replace: true });
        return;
      }
      setLoadError(err.response?.data?.error || 'Unable to load Doctor Dashboard. Please retry.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [navigate]);

  const fetchCustodyTransfers = useCallback(async () => {
    const token = getAuthToken();
    if (!token) return;
    setCustodyLoading(true);
    try {
      const res = await axios.get('/api/doctor/custody-transfers', {
        headers: { Authorization: `Bearer ${token}` },
      });
      setCustodyData(res.data);
    } catch {
      // Non-fatal
    } finally {
      setCustodyLoading(false);
    }
  }, []);

  const fetchNotifications = useCallback(async () => {
    const token = getAuthToken();
    if (!token) return;
    setNotifLoading(true);
    try {
      const res = await axios.get('/api/user/notifications?limit=40', {
        headers: { Authorization: `Bearer ${token}` },
      });
      setNotifications(res.data?.notifications || []);
    } catch {
      // Non-fatal
    } finally {
      setNotifLoading(false);
    }
  }, []);

  const fetchSystemHealth = useCallback(async (forceRefresh = false) => {
    const token = getAuthToken();
    if (!token) return;
    try {
      const res = await axios.get('/api/evidence/system/health', {
        headers: { Authorization: `Bearer ${token}` },
        params: forceRefresh ? { refresh: 1 } : undefined,
      });
      const kmsSt = String(res.data?.kms_status || '').toUpperCase();
      setKmsHealthStatus(kmsSt === 'HEALTHY' ? 'HEALTHY' : 'UNAVAILABLE');
      const bcSt = String(res.data?.blockchain_status || (res.data?.blockchain_connected ? 'online' : 'offline')).toLowerCase();
      setBlockchainHealthStatus(bcSt === 'online' ? 'online' : 'offline');
      setBlockchainHealthReason(String(res.data?.blockchain_reason || ''));
    } catch {
      setKmsHealthStatus('UNAVAILABLE');
      setBlockchainHealthStatus('offline');
      setBlockchainHealthReason('Unable to reach system health endpoint.');
    }
  }, []);

  useEffect(() => {
    fetchData();
    fetchSystemHealth();
  }, [fetchData, fetchSystemHealth]);

  useEffect(() => {
    if (activeTab === 'handover') fetchCustodyTransfers();
    if (activeTab === 'notifications') fetchNotifications();
  }, [activeTab, fetchCustodyTransfers, fetchNotifications]);

  const assignments: DoctorAssignment[] = useMemo(() => dashData?.allocated_reports || [], [dashData?.allocated_reports]);
  const metrics = useMemo(() => dashData?.metrics || {}, [dashData?.metrics]);
  const pendingActions: any[] = dashData?.pending_actions || [];
  const recentActivity: any[] = dashData?.recent_activity || [];
  const examTypes: string[] = dashData?.examination_types || [];
  const hasCustody = Boolean(dashData?.has_custody_responsibilities);
  const doctorInfo = dashData?.doctor || {};
  const hospitalInfo = dashData?.hospital || {};

  // Build strict Doctor-specific Sidebar (never include Lab-only features)
  const navItems = useMemo(() => {
    const items: any[] = [
      { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
      {
        id: 'assignments',
        label: 'My Assignments',
        icon: <ClipboardList className="w-4 h-4" />,
        badge: metrics.pending_assignments > 0 ? metrics.pending_assignments : undefined,
        badgeColor: 'amber' as const,
      },
      { id: 'review', label: 'Evidence Review', icon: <ShieldCheck className="w-4 h-4" /> },
      { id: 'examinations', label: 'Examinations', icon: <Stethoscope className="w-4 h-4" /> },
      {
        id: 'reports',
        label: 'Medical Reports',
        icon: <FileText className="w-4 h-4" />,
        badge: metrics.reports_awaiting_submission > 0 ? metrics.reports_awaiting_submission : undefined,
        badgeColor: 'yellow' as const,
      },
    ];
    if (hasCustody) {
      items.push({
        id: 'handover',
        label: 'Evidence Transfers',
        icon: <ArrowRightLeft className="w-4 h-4" />,
        badge: (metrics.pending_incoming_custody || metrics.pending_evidence_returns) || undefined,
        badgeColor: 'amber' as const,
      });
    }
    items.push(
      { id: 'history', label: 'Examination History', icon: <History className="w-4 h-4" /> },
      { id: 'notifications', label: 'Notifications', icon: <Bell className="w-4 h-4" /> }
    );
    return items;
  }, [hasCustody, metrics.pending_assignments, metrics.reports_awaiting_submission, metrics.pending_incoming_custody, metrics.pending_evidence_returns]);

  const handleAcceptAssignment = async (allocId: number) => {
    setBusyAllocId(allocId);
    setActionMsg('');
    setActionErr('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/assignments/${allocId}/accept`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setActionMsg(`Assignment ASG-${String(allocId).padStart(4, '0')} acknowledged and accepted.`);
      await fetchData();
    } catch (err: any) {
      setActionErr(err.response?.data?.error || 'Failed to accept assignment.');
    } finally {
      setBusyAllocId(null);
    }
  };

  const handleDeclineSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!declineTarget) return;
    if (declineReason.trim().length < 5) {
      setDeclineError('Please enter a decline reason (minimum 5 characters).');
      return;
    }
    setDeclining(true);
    setDeclineError('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/assignments/${declineTarget.allocated_report_id}/decline`,
        { reason: declineReason.trim() },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setActionMsg(`Assignment ${declineTarget.assignment_code} declined and logged.`);
      setDeclineTarget(null);
      setDeclineReason('');
      await fetchData();
    } catch (err: any) {
      setDeclineError(err.response?.data?.error || 'Failed to decline assignment.');
    } finally {
      setDeclining(false);
    }
  };

  const handleStartExamination = async (allocId: number) => {
    setBusyAllocId(allocId);
    setActionErr('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/assignments/${allocId}/start`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setSelectedAllocationId(allocId);
      setActiveTab('examinations');
      await fetchData();
    } catch (err: any) {
      setActionErr(err.response?.data?.error || 'Failed to open examination workspace.');
    } finally {
      setBusyAllocId(null);
    }
  };

  const handleReturnToHospital = async (reportId: number) => {
    setReturningReportId(reportId);
    setActionErr('');
    setReturnTokenResult(null);
    try {
      const token = getAuthToken();
      const res = await axios.post(
        `/api/doctor/custody-return/${reportId}`,
        { notes: returnNotes.trim() || undefined },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setReturnTokenResult(res.data?.data);
      setReturnNotes('');
      await Promise.all([fetchData(), fetchCustodyTransfers()]);
    } catch (err: any) {
      setActionErr(err.response?.data?.error || 'Failed to initiate evidence return to Hospital.');
    } finally {
      setReturningReportId(null);
    }
  };

  const filteredAssignments = useMemo(() => {
    return assignments.filter((a) => {
      if (assignStatusFilter !== 'ALL' && a.assignment_status !== assignStatusFilter) return false;
      if (assignSearch.trim()) {
        const q = assignSearch.toLowerCase().trim();
        const hay = `${a.assignment_code} ${a.examination_id || ''} ${a.exhibit_id} ${a.evidence_name || ''} ${a.fir_no || ''} ${a.crime_type || ''} ${a.hospital_name || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [assignments, assignStatusFilter, assignSearch]);

  const filteredHistory = useMemo(() => {
    return assignments.filter((a) => {
      if (historyStatusFilter !== 'ALL' && a.assignment_status !== historyStatusFilter) return false;
      if (historySearch.trim()) {
        const q = historySearch.toLowerCase().trim();
        const hay = `${a.examination_id || ''} ${a.assignment_code} ${a.exhibit_id} ${a.evidence_name || ''} ${a.fir_no || ''} ${a.report_ref || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const d = (a.allocated_date || '').slice(0, 10);
      if (historyDateFrom && d && d < historyDateFrom) return false;
      if (historyDateTo && d && d > historyDateTo) return false;
      return true;
    });
  }, [assignments, historyStatusFilter, historySearch, historyDateFrom, historyDateTo]);

  return (
    <AppLayout
      navItems={navItems}
      activeNavId={activeTab}
      onSelectNav={(id) => {
        setActionErr('');
        setActionMsg('');
        setActiveTab(id);
      }}
      title="Doctor Workspace"
      subtitle={
        doctorInfo?.name
          ? `${doctorInfo.name} • ${hospitalInfo?.name || 'Medical Forensic Division'}`
          : 'Medical examination, clinical findings and report verification'
      }
      role={user.role || 'doctor'}
      username={doctorInfo?.name || user.username || 'Medical Officer'}
      kmsStatus={kmsHealthStatus}
      blockchainStatus={blockchainHealthStatus}
      blockchainReason={blockchainHealthReason}
      onRetrySystemStatus={() => fetchSystemHealth(true)}
      onRefresh={() => {
        setRefreshing(true);
        fetchData();
        fetchSystemHealth(true);
        if (activeTab === 'handover') fetchCustodyTransfers();
        if (activeTab === 'notifications') fetchNotifications();
      }}
      refreshing={refreshing}
    >
      {/* Initial Loading State (Prevents Black/Blank Screen) */}
      {loading && !dashData ? (
        <div className="ciphora-card p-12 flex flex-col items-center justify-center gap-3 text-xs text-[#A3A3A3]">
          <Loader2 className="w-7 h-7 animate-spin text-[#F5C542]" />
          <p className="font-semibold text-[#F5F5F5]">Loading Doctor Forensic Workspace...</p>
          <p className="text-[11px] text-[#8A8A92]">Verifying authenticated credentials and clinical assignments</p>
        </div>
      ) : loadError && !dashData ? (
        /* Explicit Error State with Retry (Never Black Screen) */
        <div className="ciphora-card p-8 flex flex-col items-center justify-center text-center space-y-3 border-[#EF4444]/40">
          <div className="w-10 h-10 rounded-full bg-[#EF4444]/15 text-[#EF4444] flex items-center justify-center">
            <AlertTriangle className="w-5 h-5" />
          </div>
          <h3 className="text-sm font-bold text-[#F5F5F5]">Unable to Load Doctor Dashboard</h3>
          <p className="text-xs text-[#FCA5A5] max-w-md">{loadError}</p>
          <button
            type="button"
            onClick={() => { setLoading(true); fetchData(); }}
            className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Retry Connection</span>
          </button>
        </div>
      ) : (
        <div className="space-y-5">
          {/* Global Feedback Banners */}
          {loadError && (
            <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" />
                <span>{loadError}</span>
              </div>
              <button onClick={fetchData} className="btn-secondary text-xs h-7 px-2.5 rounded-md">Retry</button>
            </div>
          )}

          {actionErr && (
            <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" />
                <span>{actionErr}</span>
              </div>
              <button onClick={() => setActionErr('')} className="text-[#A3A3A3] hover:text-[#F5F5F5]"><X className="w-4 h-4" /></button>
            </div>
          )}

          {actionMsg && (
            <div className="p-3.5 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-[var(--gold)] shrink-0" />
                <span>{actionMsg}</span>
              </div>
              <button onClick={() => setActionMsg('')} className="text-[#A3A3A3] hover:text-[#F5F5F5]"><X className="w-4 h-4" /></button>
            </div>
          )}

          {/* ============================================================== */}
          {/* 1. DASHBOARD OVERVIEW                                          */}
          {/* ============================================================== */}
          {activeTab === 'dashboard' && (
            <div className="space-y-5">
              {/* Summary Metric Cards */}
              <div className={`grid grid-cols-2 md:grid-cols-3 ${hasCustody ? 'xl:grid-cols-6' : 'xl:grid-cols-5'} gap-3.5`}>
                <div className="ciphora-card p-4 flex items-center justify-between">
                  <div>
                    <p className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Assigned Exams</p>
                    <p className="text-2xl font-extrabold text-[#F5F5F5] mt-1">{metrics.total_assigned ?? 0}</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#222225] border border-[#343438] text-[#F5C542]">
                    <ClipboardList className="w-4 h-4" />
                  </div>
                </div>

                <div className="ciphora-card p-4 flex items-center justify-between">
                  <div>
                    <p className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Pending</p>
                    <p className="text-2xl font-extrabold text-[var(--status-idle-fg)] mt-1">{metrics.pending_assignments ?? 0}</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#1E1E1E] border border-dashed border-[var(--status-idle-border)] text-[var(--status-idle-fg)]">
                    <Clock className="w-4 h-4" />
                  </div>
                </div>

                <div className="ciphora-card p-4 flex items-center justify-between">
                  <div>
                    <p className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">In Progress</p>
                    <p className="text-2xl font-extrabold text-[var(--gold)] mt-1">{metrics.in_progress ?? 0}</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-transparent border border-[var(--status-active-border)] text-[var(--gold)]">
                    <Stethoscope className="w-4 h-4" />
                  </div>
                </div>

                <div className="ciphora-card p-4 flex items-center justify-between">
                  <div>
                    <p className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Completed</p>
                    <p className="text-2xl font-extrabold text-[var(--status-done-fg)] mt-1">{metrics.completed_examinations ?? 0}</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-[var(--status-done-fg)]">
                    <CheckCircle2 className="w-4 h-4" />
                  </div>
                </div>

                <div className="ciphora-card p-4 flex items-center justify-between">
                  <div>
                    <p className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Awaiting Submit</p>
                    <p className="text-2xl font-extrabold text-[#F5C542] mt-1">{metrics.reports_awaiting_submission ?? 0}</p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-[#F5C542]/10 border border-[#F5C542]/30 text-[#F5C542]">
                    <FileText className="w-4 h-4" />
                  </div>
                </div>

                {hasCustody && (
                  <div className="ciphora-card p-4 flex items-center justify-between border-[#F5C542]/30">
                    <div>
                      <p className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Custody Returns</p>
                      <p className="text-2xl font-extrabold text-[#F5C542] mt-1">{metrics.pending_evidence_returns ?? 0}</p>
                    </div>
                    <div className="p-2.5 rounded-lg bg-[#F5C542]/10 border border-[#F5C542]/30 text-[#F5C542]">
                      <ArrowRightLeft className="w-4 h-4" />
                    </div>
                  </div>
                )}
              </div>

              {/* Section A: My Recent Assignments */}
              <div className="ciphora-card p-4 sm:p-5 space-y-3">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <div>
                    <h3 className="text-sm font-bold text-[#F5F5F5]">My Recent Assignments</h3>
                    <p className="text-xs text-[#A3A3A3]">Latest medico-legal examinations allocated by {hospitalInfo?.name || 'your hospital'}</p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setActiveTab('assignments')}
                    className="btn-secondary text-xs h-8 px-3 rounded-md"
                  >
                    View All Assignments
                  </button>
                </div>

                <div className="overflow-x-auto">
                  <table className="data-table lab-table">
                    <thead>
                      <tr>
                        <th>Assignment</th>
                        <th>Evidence Item</th>
                        <th>FIR / Case</th>
                        <th>Exam Type</th>
                        <th>Status</th>
                        <th>Report</th>
                        <th className="text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {assignments.length === 0 ? (
                        <tr>
                          <td colSpan={7} className="text-center py-8 text-xs text-[#8A8A92]">
                            No medical-forensic examinations are currently assigned to {doctorInfo?.name || 'your account'}.
                          </td>
                        </tr>
                      ) : (
                        assignments.slice(0, 5).map((a) => (
                          <tr key={a.allocated_report_id} className="hover:bg-[#222225] transition-colors">
                            <td className="font-mono text-[11px] text-[var(--text-hash)] whitespace-nowrap">{a.assignment_code}</td>
                            <td>
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="font-mono text-[11px] font-semibold text-[var(--gold)] shrink-0">{a.exhibit_id}</span>
                                <span className="text-[12.5px] font-medium text-[#F5F5F5] truncate" title={a.evidence_name}>{a.evidence_name}</span>
                              </div>
                            </td>
                            <td className="font-mono text-[11px] text-[var(--text-caption)] whitespace-nowrap">{a.fir_no}</td>
                            <td className="text-xs text-[#CFC9BB] truncate max-w-[160px]" title={a.examination_type}>{a.examination_type}</td>
                            <td>
                              <StatusBadge status={a.assignment_status} />
                            </td>
                            <td>
                              <StatusBadge
                                status={a.report_status === 'NONE' ? 'NO_REPORT' : a.report_status}
                                label={a.report_status === 'NONE' ? 'No report' : undefined}
                              />
                            </td>
                            <td className="text-right whitespace-nowrap">
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedAllocationId(a.allocated_report_id);
                                  setActiveTab(a.assignment_status === 'PENDING' ? 'assignments' : 'review');
                                }}
                                className={a.assignment_status === 'PENDING' ? 'btn-row-primary' : 'btn-row-outline'}
                              >
                                {a.assignment_status === 'PENDING' ? 'Respond' : 'View'}
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Section B & C: Pending Actions & Recent Activity */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                <div className="ciphora-card p-4 sm:p-5 space-y-3">
                  <h3 className="text-sm font-bold text-[#F5F5F5]">Pending Actions</h3>
                  {pendingActions.length === 0 ? (
                    <p className="text-xs text-[#8A8A92] py-4">No pending examination or report submission actions.</p>
                  ) : (
                    <div className="space-y-2">
                      {pendingActions.slice(0, 6).map((pa) => (
                        <div
                          key={pa.id}
                          className="p-3 rounded-lg bg-[#101012] border border-[#2A2A2E] flex items-center justify-between gap-3"
                        >
                          <div className="min-w-0">
                            <p className="text-xs font-medium text-[#F5F5F5]">{pa.label}</p>
                            <p className="text-[10px] font-mono text-[#8A8A92] mt-0.5">{pa.exhibit_id} • {pa.fir_no}</p>
                          </div>
                          <button
                            type="button"
                            onClick={() => {
                              setSelectedAllocationId(pa.allocated_report_id);
                              setActiveTab(pa.target_tab || 'assignments');
                            }}
                            className="btn-secondary text-[11px] h-7 px-2.5 rounded-md shrink-0"
                          >
                            Open
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="ciphora-card p-4 sm:p-5 space-y-3">
                  <h3 className="text-sm font-bold text-[#F5F5F5]">Recent Activity (Audit Trail)</h3>
                  {recentActivity.length === 0 ? (
                    <p className="text-xs text-[#8A8A92] py-4">No doctor activity recorded yet.</p>
                  ) : (
                    <div className="space-y-2 max-h-[300px] overflow-y-auto">
                      {recentActivity.map((act) => (
                        <div key={act.log_id} className="p-2.5 rounded-lg bg-[#101012] border border-[#26262A] flex items-start justify-between gap-2 text-xs">
                          <span className="text-[#D4D4D8]">{act.action}</span>
                          <span className="font-mono text-[10px] text-[#8A8A92] whitespace-nowrap">
                            {formatDateTime(act.created_at)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* 2. MY ASSIGNMENTS                                              */}
          {/* ============================================================== */}
          {activeTab === 'assignments' && (
            <div className="space-y-4">
              <div className="ciphora-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                    <ClipboardList className="w-4 h-4 text-[#F5C542]" />
                    My Forensic Examination Assignments
                  </h3>
                  <p className="text-xs text-[#A3A3A3] mt-0.5">
                    Acknowledge assigned examinations, inspect instructions, or open the examination workspace
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => { setRefreshing(true); fetchData(); }}
                  className="btn-secondary text-xs h-9 px-3 rounded-lg inline-flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-[#F5C542]' : ''}`} />
                  <span>Refresh</span>
                </button>
              </div>

              <div className="ciphora-card p-3 flex flex-col md:flex-row md:items-center justify-between gap-2.5">
                <select
                  value={assignStatusFilter}
                  onChange={(e) => setAssignStatusFilter(e.target.value)}
                  aria-label="Filter assignments by status"
                  className="input-field lab-select w-full md:w-[210px]"
                >
                  <option value="ALL">All Assignment Statuses</option>
                  <option value="PENDING">PENDING</option>
                  <option value="ACCEPTED">ACCEPTED</option>
                  <option value="IN_PROGRESS">IN_PROGRESS</option>
                  <option value="COMPLETED">COMPLETED</option>
                  <option value="CANCELLED">CANCELLED</option>
                </select>
                <SearchInput
                  value={assignSearch}
                  onChange={setAssignSearch}
                  placeholder="Search Assignment ID, Exhibit ID, FIR, Case Title, or Hospital..."
                  className="flex-1 [&_input]:rounded-lg [&_input]:h-10"
                />
              </div>

              <div className="ciphora-card overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="data-table lab-table">
                    <thead>
                      <tr>
                        <th>Assignment / Exam</th>
                        <th>Exhibit</th>
                        <th>FIR / Case Title</th>
                        <th>Assigning Hospital</th>
                        <th>Type & Instructions</th>
                        <th>Assigned Date</th>
                        <th>Status</th>
                        <th className="text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredAssignments.length === 0 ? (
                        <tr>
                          <td colSpan={8} className="text-center py-10 text-xs text-[#8A8A92]">
                            No assignments match the active criteria.
                          </td>
                        </tr>
                      ) : (
                        filteredAssignments.map((a) => {
                          const busy = busyAllocId === a.allocated_report_id;
                          return (
                            <tr key={a.allocated_report_id} className="hover:bg-[#222225] transition-colors">
                              <td className="whitespace-nowrap">
                                <span className="font-mono text-[11px] font-semibold text-[#CFC9BB] block">{a.assignment_code}</span>
                                <span className="font-mono text-[11px] text-[var(--text-caption)]">{a.examination_id || 'Exam not started'}</span>
                              </td>
                              <td>
                                <div className="flex items-center gap-1.5 min-w-0">
                                  <span className="font-mono text-[11px] font-semibold text-[var(--gold)] shrink-0">
                                    {a.exhibit_id}
                                  </span>
                                  <p className="text-[12.5px] font-medium text-[#F5F5F5] max-w-[180px] truncate" title={a.evidence_name}>
                                    {a.evidence_name}
                                  </p>
                                </div>
                              </td>
                              <td>
                                <span className="font-mono text-[11px] text-[var(--text-caption)] block">{a.fir_no}</span>
                                <p className="text-[11px] text-[#A3A3A3] max-w-[160px] truncate" title={a.crime_type}>{a.crime_type}</p>
                              </td>
                              <td className="text-xs text-[#CFC9BB]">{a.hospital_name}</td>
                              <td>
                                <p className="text-xs font-medium text-[#F5F5F5] max-w-[190px] truncate">{a.examination_type}</p>
                                <p className="text-[11px] text-[var(--text-caption)] max-w-[190px] truncate" title={a.examination_instructions}>
                                  {a.examination_instructions || a.decline_reason || 'Standard medico-legal protocol'}
                                </p>
                              </td>
                              <td className="font-mono text-[11px] text-[var(--text-caption)] whitespace-nowrap">{a.allocated_date}</td>
                              <td>
                                <StatusBadge status={a.assignment_status} />
                              </td>
                              <td className="text-right whitespace-nowrap">
                                <div className="inline-flex items-center justify-end gap-1.5 flex-nowrap">
                                  {a.assignment_status !== 'CANCELLED' && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSelectedAllocationId(a.allocated_report_id);
                                        setActiveTab('review');
                                      }}
                                      className="btn-row-outline"
                                    >
                                      <span>View</span>
                                    </button>
                                  )}

                                  {a.assignment_status === 'PENDING' && (
                                    <>
                                      <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() => handleAcceptAssignment(a.allocated_report_id)}
                                        className="btn-row-primary"
                                      >
                                        {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                                        <span>Accept</span>
                                      </button>
                                      <button
                                        type="button"
                                        disabled={busy}
                                        onClick={() => { setDeclineTarget(a); setDeclineReason(''); setDeclineError(''); }}
                                        className="h-8 px-2.5 rounded-[6px] border border-[var(--alert-fg)]/40 text-[var(--alert-fg)] text-xs font-medium inline-flex items-center gap-1 hover:bg-[#1C1011]"
                                      >
                                        <Ban className="w-3 h-3" />
                                        <span>Decline</span>
                                      </button>
                                    </>
                                  )}

                                  {a.assignment_status === 'ACCEPTED' && (
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => handleStartExamination(a.allocated_report_id)}
                                      className="btn-row-primary"
                                    >
                                      {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                                      <span>Examine</span>
                                    </button>
                                  )}

                                  {(a.assignment_status === 'IN_PROGRESS' || a.assignment_status === 'COMPLETED') && (
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setSelectedAllocationId(a.allocated_report_id);
                                        setActiveTab('examinations');
                                      }}
                                      className={a.assignment_status === 'IN_PROGRESS' ? 'btn-row-primary' : 'btn-row-outline'}
                                    >
                                      <span>{a.assignment_status === 'COMPLETED' ? 'Exam' : 'Examine'}</span>
                                    </button>
                                  )}
                                </div>
                              </td>
                            </tr>
                          );
                        })
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* 3. EVIDENCE REVIEW WORKSPACE                                   */}
          {/* ============================================================== */}
          {activeTab === 'review' && (
            <EvidenceReviewWorkspace
              assignments={assignments}
              selectedAllocationId={selectedAllocationId}
              onSelectAllocation={setSelectedAllocationId}
              onConfirmed={fetchData}
              onProceedToExamination={(allocId) => {
                setSelectedAllocationId(allocId);
                setActiveTab('examinations');
              }}
            />
          )}

          {/* ============================================================== */}
          {/* 4. MEDICAL / FORENSIC EXAMINATIONS                             */}
          {/* ============================================================== */}
          {activeTab === 'examinations' && (
            <MedicalExaminationWorkspace
              assignments={assignments}
              examinationTypes={examTypes}
              selectedAllocationId={selectedAllocationId}
              onSelectAllocation={setSelectedAllocationId}
              onRefresh={fetchData}
              onProceedToReports={(allocId) => {
                setSelectedAllocationId(allocId);
                setActiveTab('reports');
              }}
            />
          )}

          {/* ============================================================== */}
          {/* 5. MEDICAL REPORTS & HOSPITAL SUBMISSION                       */}
          {/* ============================================================== */}
          {activeTab === 'reports' && (
            <MedicalReportWorkspace
              assignments={assignments}
              onRefresh={fetchData}
              onEditDraft={(allocId) => {
                setSelectedAllocationId(allocId);
                setActiveTab('examinations');
              }}
            />
          )}

          {/* ============================================================== */}
          {/* 6. EVIDENCE TRANSFERS (ONLY IF DOCTOR HAS CUSTODY)             */}
          {/* ============================================================== */}
          {activeTab === 'handover' && (
            <div className="space-y-4">
              <div className="ciphora-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                    <ArrowRightLeft className="w-4 h-4 text-[#F5C542]" />
                    Evidence Receipt & Return to Assigning Hospital
                  </h3>
                  <p className="text-xs text-[#A3A3A3] mt-0.5">
                    Accept explicitly transferred exhibits or return custody strictly back to {custodyData?.affiliated_hospital?.name || hospitalInfo?.name || 'your assigning Hospital'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => { setHandshakeMode('acknowledge'); setHandshakeModalOpen(true); }}
                  className="btn-yellow text-xs h-9 px-3.5 rounded-lg inline-flex items-center gap-1.5"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>Acknowledge Incoming Transfer</span>
                </button>
              </div>

              {returnTokenResult && (
                <div className="ciphora-card p-4 border-[#10B981]/40 bg-[#10B981]/5 space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-emerald-300">Return Handshake Initiated to Hospital</span>
                    <button onClick={() => setReturnTokenResult(null)} className="text-[#A3A3A3]"><X className="w-4 h-4" /></button>
                  </div>
                  <p className="text-[#D4D4D8]">
                    Transfer Code: <strong className="font-mono text-[#F5C542]">{returnTokenResult.transfer_code}</strong> • Share bearer token securely for Hospital receipt acknowledgment:
                  </p>
                  <div className="flex items-center gap-2 bg-[#101012] p-2 rounded border border-[#343438]">
                    <code className="font-mono text-[11px] text-[#F5F5F5] break-all flex-1">{returnTokenResult.raw_token}</code>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(returnTokenResult.raw_token);
                        setCopiedCode(true);
                        setTimeout(() => setCopiedCode(false), 1500);
                      }}
                      className="btn-secondary text-[11px] h-7 px-2 rounded"
                    >
                      {copiedCode ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    </button>
                  </div>
                </div>
              )}

              {/* Exhibits Currently Held by Doctor */}
              <div className="ciphora-card p-4 space-y-3">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">
                  Exhibits in Doctor Custody ({custodyData?.held_exhibits?.length || 0})
                </h4>
                {custodyLoading && !custodyData ? (
                  <div className="py-6 text-center text-xs text-[#A3A3A3]"><Loader2 className="w-5 h-5 animate-spin mx-auto text-[#F5C542]" /></div>
                ) : !(custodyData?.held_exhibits?.length) ? (
                  <p className="text-xs text-[#8A8A92] py-3">No physical evidence exhibits are currently held in Doctor custody.</p>
                ) : (
                  <div className="space-y-3">
                    {custodyData.held_exhibits.map((h: any) => (
                      <div key={h.report_id} className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="font-mono font-bold text-[#F5C542]">{h.exhibit_id}</span>
                            <span className="font-semibold text-[#F5F5F5]">{h.evidence_name}</span>
                            <span className="lab-badge badge-approved">In Doctor Custody</span>
                          </div>
                          <p className="text-[11px] text-[#8A8A92] font-mono">
                            FIR: {h.fir_no} • SHA-256: {h.sha256_hash?.slice(0, 16)}...
                          </p>
                        </div>
                        <div className="flex items-center gap-2">
                          <input
                            type="text"
                            value={returnNotes}
                            onChange={(e) => setReturnNotes(e.target.value)}
                            placeholder="Return manifest remarks..."
                            className="input-field lab-select w-48 !pr-3"
                          />
                          <button
                            type="button"
                            disabled={returningReportId === h.report_id}
                            onClick={() => handleReturnToHospital(h.report_id)}
                            className="btn-yellow text-xs h-9 px-3.5 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap"
                          >
                            {returningReportId === h.report_id ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ArrowRightLeft className="w-3.5 h-3.5" />}
                            <span>Return Evidence to Hospital</span>
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Doctor Custody Transfer Ledger */}
              <div className="ciphora-card p-4 space-y-3">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">
                  Custody Handshake History ({custodyData?.transfers?.length || 0})
                </h4>
                {!(custodyData?.transfers?.length) ? (
                  <p className="text-xs text-[#8A8A92] py-3">No custody transfer records involving this doctor profile.</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="data-table lab-table">
                      <thead>
                        <tr>
                          <th>Code</th>
                          <th>Exhibit</th>
                          <th>From → To</th>
                          <th>Timestamp</th>
                          <th>Status</th>
                        </tr>
                      </thead>
                      <tbody>
                        {custodyData.transfers.map((t: any) => (
                          <tr key={t.transfer_id}>
                            <td className="font-mono text-xs text-[var(--text-hash)]">{t.transfer_code}</td>
                            <td className="text-xs text-[#F5F5F5]"><span className="font-mono text-[11px] text-[var(--gold)] mr-1.5">EV-{String(t.report_id).padStart(4, '0')}</span>{t.evidence_name}</td>
                            <td className="text-xs text-[#CFC9BB]">{t.source_agency_name || t.source_custodian_name} → {t.destination_agency_name || t.destination_custodian_name}</td>
                            <td className="font-mono text-[11px] text-[var(--text-caption)]">{formatDateTime(t.initiated_at)}</td>
                            <td>
                              <StatusBadge status={t.status} />
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* 7. EXAMINATION HISTORY                                         */}
          {/* ============================================================== */}
          {activeTab === 'history' && (
            <div className="space-y-4">
              <div className="ciphora-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                    <History className="w-4 h-4 text-[#F5C542]" />
                    Examination History (Read-Only Ledger)
                  </h3>
                  <p className="text-xs text-[#A3A3A3] mt-0.5">
                    Chronological clinical & medico-legal examination record history for {doctorInfo?.name || 'your account'}
                  </p>
                </div>
              </div>

              <div className="ciphora-card p-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
                <select
                  value={historyStatusFilter}
                  onChange={(e) => setHistoryStatusFilter(e.target.value)}
                  className="input-field lab-select"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="COMPLETED">Completed</option>
                  <option value="IN_PROGRESS">In Progress</option>
                  <option value="PENDING">Pending</option>
                  <option value="ACCEPTED">Accepted</option>
                  <option value="CANCELLED">Cancelled</option>
                </select>
                <SearchInput
                  value={historySearch}
                  onChange={setHistorySearch}
                  placeholder="Search FIR, Evidence ID, or Exam ID..."
                  className="[&_input]:rounded-lg [&_input]:h-10"
                />
                <input
                  type="date"
                  value={historyDateFrom}
                  onChange={(e) => setHistoryDateFrom(e.target.value)}
                  aria-label="Date from"
                  className="input-field lab-select !pr-3"
                />
                <input
                  type="date"
                  value={historyDateTo}
                  onChange={(e) => setHistoryDateTo(e.target.value)}
                  aria-label="Date to"
                  className="input-field lab-select !pr-3"
                />
              </div>

              <div className="ciphora-card overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="data-table lab-table">
                    <thead>
                      <tr>
                        <th>Examination ID</th>
                        <th>Evidence</th>
                        <th>FIR / Case</th>
                        <th>Exam Date</th>
                        <th>Doctor</th>
                        <th>Exam Status</th>
                        <th>Report Status</th>
                        <th>Finalized</th>
                        <th className="text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredHistory.length === 0 ? (
                        <tr>
                          <td colSpan={9} className="text-center py-10 text-xs text-[#8A8A92]">
                            No examination history matches your search or date filters.
                            {(historySearch || historyStatusFilter !== 'ALL' || historyDateFrom || historyDateTo) && (
                              <button
                                type="button"
                                onClick={() => { setHistorySearch(''); setHistoryStatusFilter('ALL'); setHistoryDateFrom(''); setHistoryDateTo(''); }}
                                className="btn-secondary text-xs h-7 px-3 rounded-md ml-3 inline-flex items-center gap-1"
                              >
                                <RotateCcw className="w-3 h-3" /> Reset
                              </button>
                            )}
                          </td>
                        </tr>
                      ) : (
                        filteredHistory.map((h) => (
                          <tr key={h.allocated_report_id} className="hover:bg-[#222225] transition-colors">
                            <td className="font-mono text-[11px] text-[var(--text-hash)] whitespace-nowrap">{h.examination_id || h.assignment_code}</td>
                            <td>
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="font-mono text-[11px] font-semibold text-[var(--gold)] shrink-0">{h.exhibit_id}</span>
                                <span className="text-[12.5px] text-[#F5F5F5] truncate" title={h.evidence_name}>{h.evidence_name}</span>
                              </div>
                            </td>
                            <td className="font-mono text-[11px] text-[var(--text-caption)]">{h.fir_no}</td>
                            <td className="font-mono text-[11px] text-[var(--text-caption)] whitespace-nowrap">{h.allocated_date}</td>
                            <td className="text-xs text-[#CFC9BB]">{h.doctor_name}</td>
                            <td>
                              <StatusBadge status={h.assignment_status} />
                            </td>
                            <td>
                              <StatusBadge
                                status={h.report_status === 'NONE' ? 'NO_REPORT' : h.report_status}
                                label={h.report_status === 'NONE' ? 'No report' : undefined}
                              />
                            </td>
                            <td className="font-mono text-[11px] text-[var(--text-caption)] whitespace-nowrap">
                              {formatDateTime(h.report_doc?.finalized_at || h.completed_at)}
                            </td>
                            <td className="text-right">
                              <button
                                type="button"
                                onClick={() => {
                                  setSelectedAllocationId(h.allocated_report_id);
                                  setActiveTab(h.report_status !== 'NONE' ? 'reports' : 'review');
                                }}
                                className="btn-row-outline"
                              >
                                <span>View</span>
                              </button>
                            </td>
                          </tr>
                        ))
                      )}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          )}

          {/* ============================================================== */}
          {/* 8. NOTIFICATIONS                                               */}
          {/* ============================================================== */}
          {activeTab === 'notifications' && (
            <div className="ciphora-card p-4 sm:p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-[#2A2A2E] pb-3">
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                    <Bell className="w-4 h-4 text-[#F5C542]" />
                    Doctor Notifications & Hospital Alerts
                  </h3>
                  <p className="text-xs text-[#A3A3A3] mt-0.5">Live notifications from CIPHORA notification service</p>
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    const token = getAuthToken();
                    await axios.post('/api/user/notifications/read-all', {}, { headers: { Authorization: `Bearer ${token}` } });
                    fetchNotifications();
                  }}
                  className="btn-secondary text-xs h-8 px-3 rounded-md inline-flex items-center gap-1.5"
                >
                  <CheckCheck className="w-3.5 h-3.5 text-[#F5C542]" />
                  <span>Mark All Read</span>
                </button>
              </div>

              {notifLoading ? (
                <div className="py-8 text-center text-xs text-[#A3A3A3]"><Loader2 className="w-5 h-5 animate-spin mx-auto text-[#F5C542]" /></div>
              ) : notifications.length === 0 ? (
                <p className="text-xs text-[#8A8A92] py-6 text-center">No notifications recorded for this account.</p>
              ) : (
                <div className="space-y-2">
                  {notifications.map((n) => (
                    <div
                      key={n.id}
                      className={`p-3 rounded-lg border text-xs flex items-start justify-between gap-3 ${
                        n.is_read ? 'bg-[#101012] border-[#26262A]' : 'bg-[#F5C542]/5 border-[#F5C542]/30'
                      }`}
                    >
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-[#F5F5F5]">{n.title}</span>
                          <span className="lab-badge bg-[#222225] text-[#A3A3A3] border border-[#343438]">{n.category}</span>
                        </div>
                        <p className="text-[#D4D4D8]">{n.message}</p>
                        <p className="text-[10px] font-mono text-[#8A8A92]">{n.relative_time || formatDateTime(n.created_at)}</p>
                      </div>
                      {!n.is_read && (
                        <button
                          type="button"
                          onClick={async () => {
                            const token = getAuthToken();
                            await axios.post(`/api/user/notifications/${n.id}/read`, {}, { headers: { Authorization: `Bearer ${token}` } });
                            fetchNotifications();
                          }}
                          className="btn-secondary text-[11px] h-7 px-2 rounded"
                        >
                          Mark Read
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Decline Assignment Modal */}
      {declineTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-md w-full p-5 space-y-4 bg-[#141416]">
            <div className="flex items-center justify-between border-b border-[#26262A] pb-3">
              <h3 className="text-sm font-bold text-[#F5F5F5] flex items-center gap-2">
                <Ban className="w-4 h-4 text-[#EF4444]" />
                Decline Assignment {declineTarget.assignment_code}
              </h3>
              <button onClick={() => setDeclineTarget(null)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>
            <p className="text-xs text-[#A3A3A3]">
              Exhibit <strong className="text-[#F5C542]">{declineTarget.exhibit_id}</strong> ({declineTarget.fir_no}). A mandatory clinical/administrative reason must be logged.
            </p>
            {declineError && (
              <div className="p-2.5 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-400">{declineError}</div>
            )}
            <form onSubmit={handleDeclineSubmit} className="space-y-3">
              <textarea
                rows={3}
                value={declineReason}
                onChange={(e) => setDeclineReason(e.target.value)}
                required
                placeholder="Enter reason for declining examination assignment (minimum 5 characters)..."
                className="textarea-field text-xs"
              />
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setDeclineTarget(null)} className="btn-secondary text-xs h-8 px-3 rounded-md">
                  Cancel
                </button>
                <button type="submit" disabled={declining} className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5">
                  {declining && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Confirm Decline</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Custody Handshake Modal (for receiving explicit transfers or returning to Hospital) */}
      {handshakeModalOpen && (
        <CustodyHandshakeModal
          isOpen={handshakeModalOpen}
          reportId={returnTargetReportId}
          initialMode={handshakeMode}
          onClose={() => { setHandshakeModalOpen(false); setReturnTargetReportId(undefined); }}
          onSuccess={() => {
            setHandshakeModalOpen(false);
            setReturnTargetReportId(undefined);
            fetchData();
            fetchCustodyTransfers();
          }}
        />
      )}
    </AppLayout>
  );
}
