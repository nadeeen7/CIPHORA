import { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import {
  LayoutDashboard, Upload, Loader2,
  ShieldCheck, Microscope, Workflow,
  CheckCircle2, AlertTriangle, Layers, Cpu, History, ArrowRightLeft,
  Copy, Check, Eye, Clock, Ban, Plus, RefreshCw,
  X, RotateCcw, FileText, MoreVertical
} from 'lucide-react';
import AppLayout from '../../components/AppLayout';
import CustodyHandshakeModal from '../../components/CustodyHandshakeModal';
import ForensicExaminationSection from '../../components/ForensicExaminationSection';
import { SearchInput } from '../../components/common/SearchInput';
import { formatEvidenceId, cleanCustodianLabel } from '../../utils/formatters';
import { useNavigate } from 'react-router-dom';
import { getAuthUser, getAuthHeaders, clearAuthSession } from '../../utils/auth';
import { EvidenceIntakeWizard } from '../../components/EvidenceIntakeWizard';
import StatusBadge from '../../components/common/StatusBadge';

export default function LabDashboard() {
  const navigate = useNavigate();

  const [dashData, setDashData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [dashError, setDashError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [kmsHealthStatus, setKmsHealthStatus] = useState<string>('checking');
  const [blockchainHealthStatus, setBlockchainHealthStatus] = useState<string>('checking');
  const [blockchainHealthReason, setBlockchainHealthReason] = useState<string>('');
  const [handshakeModalOpen, setHandshakeModalOpen] = useState(false);
  const [handshakeMode, setHandshakeMode] = useState<'initiate' | 'acknowledge' | 'list'>('initiate');
  const [transfers, setTransfers] = useState<any[]>([]);
  const [transfersLoading, setTransfersLoading] = useState(false);
  const [transferFilter, setTransferFilter] = useState<'ALL' | 'PENDING' | 'ACCEPTED' | 'REJECTED'>('ALL');
  const [transferSearch, setTransferSearch] = useState('');
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  // Assigned Evidence search, filter, and hash copy states
  const [assignedSearch, setAssignedSearch] = useState('');
  const [assignedTypeFilter, setAssignedTypeFilter] = useState<'ALL' | 'DIGITAL' | 'PHYSICAL'>('ALL');
  const [assignedStatusFilter, setAssignedStatusFilter] = useState<string>('ALL');
  const [copiedHashId, setCopiedHashId] = useState<number | null>(null);
  const [handshakeReportId, setHandshakeReportId] = useState<number | undefined>(undefined);
  const [openActionMenu, setOpenActionMenu] = useState<{
    reportId: number;
    top: number;
    right: number;
    openUp: boolean;
  } | null>(null);

  useEffect(() => {
    if (!openActionMenu) return;
    const handleDismiss = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target?.closest('[data-row-menu-root="true"]')) return;
      setOpenActionMenu(null);
    };
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenActionMenu(null);
    };
    const handleScroll = () => setOpenActionMenu(null);

    document.addEventListener('mousedown', handleDismiss);
    document.addEventListener('keydown', handleKey);
    window.addEventListener('scroll', handleScroll, true);
    return () => {
      document.removeEventListener('mousedown', handleDismiss);
      document.removeEventListener('keydown', handleKey);
      window.removeEventListener('scroll', handleScroll, true);
    };
  }, [openActionMenu]);

  // Assigned Evidence Details Modal State
  const [assignedDetailItem, setAssignedDetailItem] = useState<any | null>(null);
  const [assignedDetailTimeline, setAssignedDetailTimeline] = useState<any[]>([]);
  const [assignedDetailExams, setAssignedDetailExams] = useState<any[]>([]);
  const [assignedDetailLoading, setAssignedDetailLoading] = useState(false);

  // Real forensic examinations state
  const [examinationsList, setExaminationsList] = useState<any[]>([]);
  const [selectedExhibitForExam, setSelectedExhibitForExam] = useState<any>(null);

  // Reproducibility dashboard states
  const [selectedReproOriginalId, setSelectedReproOriginalId] = useState<string>('');
  const [selectedReproRepeatId, setSelectedReproRepeatId] = useState<string>('');
  const [reproReport, setReproReport] = useState<any | null>(null);
  const [reproLoading, setReproLoading] = useState<boolean>(false);
  const [reproError, setReproError] = useState<string | null>(null);

  // History tab states
  const [historySearch, setHistorySearch] = useState<string>('');
  const [historyCategoryFilter, setHistoryCategoryFilter] = useState<string>('ALL');
  const [historyStatusFilter, setHistoryStatusFilter] = useState<string>('ALL');
  const [selectedHistoryExam, setSelectedHistoryExam] = useState<any | null>(null);
  const [historyDetailsOpen, setHistoryDetailsOpen] = useState<boolean>(false);
  const [copiedHistoryHash, setCopiedHistoryHash] = useState<string | null>(null);

  const handleCopyHash = (hash: string, id: number) => {
    navigator.clipboard.writeText(hash);
    setCopiedHashId(id);
    setTimeout(() => setCopiedHashId(null), 2000);
  };

  // Active view state
  const [activeTab, setActiveTab] = useState(() => {
    try {
      return new URLSearchParams(window.location.search).get('tab') || 'dashboard';
    } catch {
      return 'dashboard';
    }
  });

  const user = useMemo(() => {
    return (getAuthUser() as any) || {};
  }, []);

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
    { id: 'assigned', label: 'Assigned Evidence', icon: <Layers className="w-4 h-4" /> },
    { id: 'intake', label: 'Evidence Intake', icon: <Upload className="w-4 h-4" /> },
    { id: 'examinations', label: 'Examinations', icon: <Microscope className="w-4 h-4" /> },
    { id: 'toolchains', label: 'Toolchains & Environment', icon: <Cpu className="w-4 h-4" /> },
    { id: 'reproducibility', label: 'Reproducibility', icon: <Workflow className="w-4 h-4" /> },
    { id: 'handshakes', label: 'Custody Handshakes', icon: <ShieldCheck className="w-4 h-4" /> },
    { id: 'history', label: 'Examination History', icon: <History className="w-4 h-4" /> },
  ];

  const fetchExaminations = useCallback(async () => {
    try {
      const headers = getAuthHeaders();
      const res = await axios.get('/api/examinations', { headers }).catch(() => ({ data: null }));
      if (res?.data?.examinations) {
        setExaminationsList(res.data.examinations);
      }
    } catch {
      // ignore
    }
  }, []);

  const fetchData = useCallback(async () => {
    try {
      const headers = getAuthHeaders();
      const res = await axios.get('/api/lab/dashboard', { headers });
      if (res?.data) {
        setDashData(res.data);
        setDashError(null);
      }
    } catch (err: any) {
      if (err.response?.status === 401) {
        clearAuthSession();
        navigate('/user/login', { replace: true });
      } else {
        setDashError(err.response?.data?.error || 'Failed to retrieve laboratory assigned evidence records.');
      }
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [navigate]);

  const fetchTransfers = useCallback(async () => {
    setTransfersLoading(true);
    try {
      const headers = getAuthHeaders();
      const res = await axios.get('/api/evidence/custody/handshakes', { headers }).catch(() => ({ data: null }));
      if (res?.data?.transfers) setTransfers(res.data.transfers);
    } catch {
      // ignore
    } finally {
      setTransfersLoading(false);
    }
  }, []);

  const fetchSystemHealth = useCallback(async (forceRefresh = false) => {
    try {
      const headers = getAuthHeaders();
      const res = await axios.get('/api/evidence/system/health', {
        headers,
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
    fetchTransfers();
    fetchExaminations();
    fetchSystemHealth();
  }, [fetchData, fetchTransfers, fetchExaminations, fetchSystemHealth]);

  useEffect(() => {
    if (activeTab === 'handshakes') {
      fetchTransfers();
    }
    if (activeTab === 'dashboard' || activeTab === 'assigned' || activeTab === 'examinations' || activeTab === 'history' || activeTab === 'reproducibility') {
      fetchExaminations();
    }
    if (activeTab === 'assigned') {
      fetchData();
    }
  }, [activeTab, fetchTransfers, fetchExaminations, fetchData]);

  const openAssignedDetail = useCallback(async (item: any) => {
    setAssignedDetailItem(item);
    setAssignedDetailTimeline([]);
    setAssignedDetailExams([]);
    setAssignedDetailLoading(true);
    try {
      const headers = getAuthHeaders();
      const [tlRes, exRes] = await Promise.all([
        axios.get(`/api/continuity/timeline/${item.report_id}`, { headers }).catch(() => ({ data: null })),
        axios.get(`/api/examinations?report_id=${item.report_id}`, { headers }).catch(() => ({ data: null })),
      ]);
      if (Array.isArray(tlRes?.data?.timeline)) setAssignedDetailTimeline(tlRes.data.timeline);
      if (Array.isArray(exRes?.data?.examinations)) setAssignedDetailExams(exRes.data.examinations);
    } finally {
      setAssignedDetailLoading(false);
    }
  }, []);

  const handleFetchComparison = useCallback(async (originalId: string, repeatId: string) => {
    if (!originalId || !repeatId) return;
    setReproLoading(true);
    setReproError(null);
    try {
      const headers = getAuthHeaders();
      const res = await axios.get(`/api/examinations/reproducibility/compare/${originalId}/${repeatId}`, { headers });
      setReproReport(res.data);
    } catch (err: any) {
      setReproError(err.response?.data?.error || 'Failed to compare examination reproducibility runs.');
      setReproReport(null);
    } finally {
      setReproLoading(false);
    }
  }, []);

  const assignedCount = dashData?.metrics?.total_assigned ?? dashData?.reports?.length ?? dashData?.assigned_cases?.length ?? 0;
  const examinationsCount = examinationsList.length > 0 ? examinationsList.length : (dashData?.metrics?.total_reports ?? 0);
  const reproducibleCount = examinationsList.filter(e => ['DETERMINISTIC_REPRODUCIBLE', 'STRUCTURALLY_REPRODUCIBLE', 'FUNCTIONALLY_REPRODUCIBLE'].includes(e.reproducibility_status)).length;
  const discrepancyCount = examinationsList.filter(e => e.reproducibility_status === 'PARAMETER_DIVERGENT' || e.reproducibility_status === 'ARTIFACT_DIVERGENT' || e.reproducibility_status === 'NON_REPRODUCIBLE').length;
  const recentExaminations: any[] = examinationsList;

  const filteredHistoryExams = useMemo(() => {
    return examinationsList.filter((exam: any) => {
      const matchesStatus = historyStatusFilter === 'ALL' || exam.status === historyStatusFilter;
      const matchesCategory = historyCategoryFilter === 'ALL' || (exam.category && exam.category.toLowerCase().includes(historyCategoryFilter.toLowerCase()));
      const q = historySearch.toLowerCase().trim();
      const matchesSearch =
        !q ||
        (exam.examination_id && exam.examination_id.toLowerCase().includes(q)) ||
        (exam.exhibit_id && exam.exhibit_id.toLowerCase().includes(q)) ||
        (exam.evidence_name && exam.evidence_name.toLowerCase().includes(q)) ||
        (exam.fir_no && exam.fir_no.toLowerCase().includes(q)) ||
        (exam.category && exam.category.toLowerCase().includes(q)) ||
        (exam.tool_name && exam.tool_name.toLowerCase().includes(q)) ||
        (exam.purpose && exam.purpose.toLowerCase().includes(q)) ||
        (exam.agency_name && exam.agency_name.toLowerCase().includes(q));
      return matchesStatus && matchesCategory && matchesSearch;
    });
  }, [examinationsList, historyStatusFilter, historyCategoryFilter, historySearch]);

  const assignedEvidence = useMemo(() => {
    const list: any[] = dashData?.reports || [];
    return list.filter((item: any) => {
      // 1. Evidence Type Filter
      if (assignedTypeFilter !== 'ALL') {
        const type = (item.evidence_type || 'physical').toUpperCase();
        if (type !== assignedTypeFilter) return false;
      }

      // 2. Lifecycle Status Filter (Custody & Examination)
      if (assignedStatusFilter !== 'ALL') {
        const custStatus = (item.custody_status || '').toUpperCase();
        const examCode = (item.examination_status_code || 'NOT_STARTED').toUpperCase();
        if (assignedStatusFilter === 'IN_LABORATORY_CUSTODY' && custStatus !== 'IN LABORATORY CUSTODY') return false;
        if (assignedStatusFilter === 'PENDING_TRANSFER' && !item.is_pending_transfer) return false;
        if (assignedStatusFilter === 'ASSIGNED_TO_LABORATORY' && custStatus !== 'ASSIGNED TO LABORATORY') return false;
        if (assignedStatusFilter === 'TRANSFERRED_OUT' && custStatus !== 'TRANSFERRED TO ANOTHER CUSTODIAN') return false;
        if (assignedStatusFilter === 'RETURNED_TO_POLICE' && custStatus !== 'RETURNED TO POLICE') return false;
        if (assignedStatusFilter === 'EXAM_COMPLETED' && examCode !== 'COMPLETED') return false;
        if (assignedStatusFilter === 'EXAM_IN_PROGRESS' && examCode !== 'IN_PROGRESS') return false;
        if (assignedStatusFilter === 'EXAM_NOT_STARTED' && examCode !== 'NOT_STARTED') return false;
      }

      // 3. Multi-field Search Filter (Case-insensitive, partial matching)
      if (assignedSearch.trim()) {
        const q = assignedSearch.toLowerCase().trim();

        // Normalized Exhibit ID matching: e.g. "EV-0050", "EV-50", "ev-050", "50"
        const rawId = String(item.report_id || '');
        const formattedId = formatEvidenceId(item.report_id).toLowerCase();
        let matchesId = formattedId.includes(q) || rawId.includes(q);
        if (q.startsWith('ev-')) {
          const stripped = q.replace(/^ev-0*/, '');
          if (stripped && rawId === stripped) matchesId = true;
        }

        const matchesName = (item.evidence_name || '').toLowerCase().includes(q);
        const matchesFir = (item.fir_no || '').toLowerCase().includes(q);
        const matchesCrimeType = (item.crime_type || '').toLowerCase().includes(q);
        const matchesHash = (item.sha256_hash || '').toLowerCase().includes(q);
        const matchesFile = (item.file_name || '').toLowerCase().includes(q);
        const matchesCustody = (item.custody_status || '').toLowerCase().includes(q) || (item.canonical_custody_status || '').toLowerCase().includes(q);
        const matchesExam = (item.examination_status || '').toLowerCase().includes(q) || (item.latest_examination_id || '').toLowerCase().includes(q);
        const matchesHolder = (item.custody_holder_summary || item.custodian_name || '').toLowerCase().includes(q);
        const matchesType = (item.evidence_type || '').toLowerCase().includes(q);
        const matchesCategory = (item.category || '').toLowerCase().includes(q);
        const matchesMfr = (item.manufacturer || '').toLowerCase().includes(q);
        const matchesModel = (item.model || '').toLowerCase().includes(q);
        const matchesSerial = (item.serial_no || '').toLowerCase().includes(q);
        const matchesImei = (item.imei || '').toLowerCase().includes(q);
        const matchesOfficer = (item.officer_name || item.collected_by || '').toLowerCase().includes(q);
        const matchesLocation = (item.seizure_location || '').toLowerCase().includes(q);
        const matchesTransfer = (item.transfer_code || item.active_transfer_code || '').toLowerCase().includes(q);

        if (
          !matchesId &&
          !matchesName &&
          !matchesFir &&
          !matchesCrimeType &&
          !matchesHash &&
          !matchesFile &&
          !matchesCustody &&
          !matchesExam &&
          !matchesHolder &&
          !matchesType &&
          !matchesCategory &&
          !matchesMfr &&
          !matchesModel &&
          !matchesSerial &&
          !matchesImei &&
          !matchesOfficer &&
          !matchesLocation &&
          !matchesTransfer
        ) {
          return false;
        }
      }
      return true;
    });
  }, [dashData?.reports, assignedTypeFilter, assignedStatusFilter, assignedSearch]);

  return (
    <AppLayout
      navItems={navItems}
      activeNavId={activeTab}
      onSelectNav={(id) => setActiveTab(id)}
      title="Laboratory Dashboard"
      subtitle="Evidence analysis, examinations and reproducibility"
      role={user.role || 'lab'}
      username={user.username || 'Lab Analyst'}
      kmsStatus={kmsHealthStatus}
      blockchainStatus={blockchainHealthStatus}
      blockchainReason={blockchainHealthReason}
      onRetrySystemStatus={() => fetchSystemHealth(true)}
      onRefresh={() => { setRefreshing(true); fetchData(); fetchExaminations(); fetchTransfers(); fetchSystemHealth(true); }}
      refreshing={refreshing}
    >
      {/* View: MAIN DASHBOARD OVERVIEW matching reference image middle-left */}
      {activeTab === 'dashboard' && (
        <div className="space-y-6">
          {/* Top Metric Cards Row */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Assigned Items */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Assigned Items</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                  {assignedCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <Layers className="w-5 h-5" />
              </div>
            </div>

            {/* Examinations */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Examinations</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                  {examinationsCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <Microscope className="w-5 h-5" />
              </div>
            </div>

            {/* Reproducible */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Reproducible</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#F5C542] mt-1">
                  {reproducibleCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#F5C542]/10 border border-[#F5C542]/30 text-[#F5C542]">
                <CheckCircle2 className="w-5 h-5" />
              </div>
            </div>

            {/* Discrepancy */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between border-[#E5484D]/30">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Discrepancy</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#E5484D] mt-1">
                  {discrepancyCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D]">
                <AlertTriangle className="w-5 h-5" />
              </div>
            </div>
          </div>

          {/* Recent Examinations Table */}
          <div className="ciphora-card p-4 sm:p-5 space-y-3.5">
            <div className="flex items-center justify-between gap-3 flex-wrap">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Recent Examinations</h3>
                <p className="text-xs text-[#A3A3A3]">Forensic tool runs with input/output deterministic hash validation</p>
              </div>
              <button
                onClick={() => setActiveTab('examinations')}
                className="btn-yellow text-xs h-8 px-3 rounded-md"
              >
                <Microscope className="w-3.5 h-3.5" />
                <span>Run New Examination</span>
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="data-table lab-table fixed-table min-w-[680px] xl:min-w-full">
                <thead>
                  <tr>
                    <th className="w-[210px]">Exam ID</th>
                    <th className="w-[120px]">Evidence ID</th>
                    <th>Tool / Environment</th>
                    <th className="w-[140px]">Result</th>
                    <th className="w-[120px] text-right">Date</th>
                  </tr>
                </thead>
                <tbody>
                  {recentExaminations.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="text-center py-8 text-xs text-[var(--text-caption)]">
                        No registered forensic examinations found for this laboratory. Run a new examination on assigned evidence.
                      </td>
                    </tr>
                  ) : (
                    recentExaminations.slice(0, 5).map((ex: any) => {
                      const examId = ex.examination_id;
                      const evidenceId = ex.exhibit_id || formatEvidenceId(ex.report_id);
                      const toolEnv = `${ex.tool_name} v${ex.tool_version}`;
                      const status = ex.status;
                      const dateStr = ex.started_at ? new Date(ex.started_at).toLocaleDateString() : 'Recently';

                      return (
                        <tr key={ex.examination_id} className="hover:bg-[#222225] transition-colors">
                          <td className="font-mono text-[11px] text-[var(--text-hash)] truncate" title={examId}>{examId}</td>
                          <td className="font-mono text-[11px] text-[var(--gold)] font-semibold whitespace-nowrap">{evidenceId}</td>
                          <td className="text-[12.5px] font-medium text-[#F5F5F5] truncate" title={toolEnv}>{toolEnv}</td>
                          <td>
                            <StatusBadge status={status || 'IN_PROGRESS'} />
                          </td>
                          <td className="text-[11px] font-mono text-[var(--text-caption)] whitespace-nowrap text-right">{dateStr}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Quick Intake and Handshake Bar */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="p-4 rounded-xl bg-[#19191C] border border-[#343438] flex items-center justify-between">
              <div>
                <h4 className="text-sm font-bold text-[#F5F5F5]">Evidence Intake & SHA-256 Hashing</h4>
                <p className="text-xs text-[#A3A3A3] mt-0.5">Upload seized raw images or forensic lab reports</p>
              </div>
              <button
                onClick={() => setActiveTab('intake')}
                className="btn-dark text-xs h-8 px-3"
              >
                Intake Evidence
              </button>
            </div>

            <div className="p-4 rounded-xl bg-[#19191C] border border-[#343438] flex items-center justify-between">
              <div>
                <h4 className="text-sm font-bold text-[#F5F5F5]">Dual-Authorization Custody Handshake</h4>
                <p className="text-xs text-[#A3A3A3] mt-0.5">Acknowledge custody receipt with digital signature</p>
              </div>
              <button
                onClick={() => setHandshakeModalOpen(true)}
                className="btn-yellow text-xs h-8 px-3"
              >
                <ArrowRightLeft className="w-3.5 h-3.5" />
                <span>Handshake</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Sub-Views */}
      {activeTab === 'assigned' && (
        <div className="space-y-4">
          {/* Header Card */}
          <div className="ciphora-card p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542] shrink-0">
                <Layers className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <h3 className="text-base font-bold text-[#F5F5F5]">Assigned Forensic Evidence</h3>
                  <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-[#101012] border border-[#343438] text-[11px] font-mono text-[#A3A3A3]">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#F5C542]" />
                    <strong className="text-[#F5F5F5]">{loading ? '...' : (dashData?.reports?.length ?? 0)}</strong> Total •{' '}
                    <strong className="text-[#F5C542]">
                      {loading ? '...' : (dashData?.reports?.filter((r: any) => r.custody_status === 'In Laboratory Custody').length ?? 0)}
                    </strong> In Custody
                  </span>
                </div>
                <p className="text-xs text-[#A3A3A3] mt-0.5 truncate">
                  Seized devices and exhibits allocated or transferred to laboratory repository
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0 flex-wrap">
              <button
                onClick={() => {
                  setHandshakeReportId(undefined);
                  setHandshakeMode('acknowledge');
                  setHandshakeModalOpen(true);
                }}
                className="btn-yellow text-xs h-9 px-3.5 rounded-lg inline-flex items-center gap-1.5"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Intake Transfer</span>
              </button>
              <button
                onClick={() => {
                  setRefreshing(true);
                  fetchData();
                  fetchExaminations();
                  fetchTransfers();
                }}
                disabled={refreshing}
                className="btn-secondary text-xs h-9 px-3 rounded-lg inline-flex items-center gap-1.5"
                title="Refresh Assigned Evidence"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin text-[#F5C542]' : ''}`} />
                <span className="hidden sm:inline">Refresh</span>
              </button>
            </div>
          </div>

          {/* Error Banner */}
          {dashError && (
            <div className="p-3.5 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/40 flex items-center justify-between gap-3 text-xs text-[#EF4444]">
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{dashError}</span>
              </div>
              <button
                onClick={() => { setLoading(true); fetchData(); }}
                className="btn-secondary text-xs h-7 px-3 rounded-md"
              >
                Retry
              </button>
            </div>
          )}

          {/* Compact Horizontal Filter Toolbar */}
          <div className="ciphora-card p-3 flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
            <div className="flex flex-wrap sm:flex-nowrap items-center gap-2.5 shrink-0">
              <select
                value={assignedTypeFilter}
                onChange={(e) => setAssignedTypeFilter(e.target.value as any)}
                aria-label="Filter assigned evidence by type"
                className="input-field lab-select w-full sm:w-[170px]"
              >
                <option value="ALL">All Types</option>
                <option value="PHYSICAL">Physical Exhibits</option>
                <option value="DIGITAL">Digital Baselines</option>
              </select>
              <select
                value={assignedStatusFilter}
                onChange={(e) => setAssignedStatusFilter(e.target.value)}
                aria-label="Filter assigned evidence by status"
                className="input-field lab-select w-full sm:w-[235px]"
              >
                <option value="ALL">All Custody & Exam Statuses</option>
                <option value="IN_LABORATORY_CUSTODY">Custody: In Laboratory Custody</option>
                <option value="PENDING_TRANSFER">Custody: Pending Transfer</option>
                <option value="ASSIGNED_TO_LABORATORY">Custody: Assigned to Laboratory</option>
                <option value="TRANSFERRED_OUT">Custody: Transferred to Another Custodian</option>
                <option value="RETURNED_TO_POLICE">Custody: Returned to Police</option>
                <option value="EXAM_COMPLETED">Examination: Completed</option>
                <option value="EXAM_IN_PROGRESS">Examination: In Progress</option>
                <option value="EXAM_NOT_STARTED">Examination: Not Started</option>
              </select>
            </div>
            <SearchInput
              value={assignedSearch}
              onChange={setAssignedSearch}
              placeholder="Search EV ID, title, FIR, custody, exam ID, or SHA-256..."
              className="flex-1 min-w-[200px] [&_input]:rounded-lg [&_input]:h-10"
            />
          </div>

          {/* Evidence Table */}
          <div className="ciphora-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="data-table lab-table fixed-table min-w-[920px] xl:min-w-full">
                <thead>
                  <tr>
                    <th className="sticky left-0 z-10 bg-[#19191C] xl:static min-w-[230px] shadow-[1px_0_0_0_rgba(52,52,56,0.45)] xl:shadow-none">
                      Evidence
                    </th>
                    <th className="w-[150px]">SHA-256</th>
                    <th className="w-[190px]">Custody</th>
                    <th className="w-[210px]">Examination</th>
                    <th className="w-[140px] text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {loading ? (
                    <tr>
                      <td colSpan={5} className="text-center py-10 text-xs text-[#A3A3A3]">
                        <div className="flex flex-col items-center justify-center gap-2">
                          <Loader2 className="w-5 h-5 animate-spin text-[var(--gold)]" />
                          <span>Loading assigned evidence repository...</span>
                        </div>
                      </td>
                    </tr>
                  ) : assignedEvidence.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="text-center py-10 text-xs text-[var(--text-caption)]">
                        {dashData?.reports?.length === 0 ? (
                          <div className="space-y-1">
                            <p className="font-semibold text-[#A3A3A3]">No active evidence exhibits currently assigned to this laboratory.</p>
                            <p className="text-[11px] text-[var(--text-caption)]">Intake new exhibits via Custody Handshake or Evidence Intake.</p>
                          </div>
                        ) : (
                          <div className="space-y-2 py-2">
                            <p className="font-semibold text-[#A3A3A3]">No evidence items match your active search and filter criteria.</p>
                            <button
                              type="button"
                              onClick={() => { setAssignedSearch(''); setAssignedTypeFilter('ALL'); setAssignedStatusFilter('ALL'); }}
                              className="btn-secondary text-xs h-7 px-3 rounded-md inline-flex items-center gap-1"
                            >
                              <RotateCcw className="w-3 h-3" />
                              <span>Reset Filters</span>
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ) : (
                    assignedEvidence.map((item: any) => {
                      const isLabCustody = item.custody_status === 'In Laboratory Custody';
                      const isPending = Boolean(item.is_pending_transfer);
                      const isReturned = item.custody_status === 'Returned to Police';
                      const isTransferredOut =
                        item.custody_status === 'Transferred to Another Custodian' || isReturned;
                      const examCode = (item.examination_status_code || 'NOT_STARTED').toUpperCase();
                      const exhibitLabel = formatEvidenceId(item.report_id);
                      const evidenceTitle = item.evidence_name || item.file_name || exhibitLabel;
                      const firNo = item.fir_no || `FIR-${item.crime_id}`;
                      const typeLabel = item.evidence_type === 'digital' ? 'Digital' : 'Physical';
                      const canPrimaryExamine = isLabCustody && examCode === 'NOT_STARTED';
                      const canTransfer = item.can_initiate_transfer !== false;

                      // Secondary actionable menu items (never show impossible/greyed actions)
                      const secondaryActions: Array<{
                        key: string;
                        label: string;
                        icon: typeof Eye;
                        onClick: () => void;
                      }> = [];

                      if (canPrimaryExamine) {
                        secondaryActions.push({
                          key: 'view',
                          label: 'View details',
                          icon: Eye,
                          onClick: () => openAssignedDetail(item),
                        });
                      } else if (isLabCustody && examCode === 'IN_PROGRESS') {
                        secondaryActions.push({
                          key: 'examine',
                          label: 'Continue examination',
                          icon: Microscope,
                          onClick: () => {
                            setSelectedExhibitForExam(item);
                            setActiveTab('examinations');
                          },
                        });
                      }

                      if (canTransfer) {
                        secondaryActions.push({
                          key: 'transfer',
                          label: 'Transfer custody',
                          icon: ArrowRightLeft,
                          onClick: () => {
                            setHandshakeReportId(item.report_id);
                            setHandshakeMode('initiate');
                            setHandshakeModalOpen(true);
                          },
                        });
                      }

                      // Custody badge resolution (sentence case + shortened Transferred)
                      const custodyLabel = isPending
                        ? 'Pending transfer'
                        : isLabCustody
                        ? 'In lab custody'
                        : isReturned
                        ? 'Returned'
                        : isTransferredOut
                        ? 'Transferred'
                        : 'Assigned to lab';

                      const rawHolder = item.custody_holder_summary || item.custodian_name || '';
                      const compactHolder = cleanCustodianLabel(rawHolder);
                      const custodyTooltip = isTransferredOut
                        ? `${item.custody_status}${compactHolder ? ` — ${compactHolder}` : ''}`
                        : compactHolder || item.custody_status || custodyLabel;

                      const isIntegrityAlert =
                        item.integrity_status === 'TAMPERED' ||
                        item.status === 'tampered' ||
                        item.status === 'missing';

                      return (
                        <tr key={item.report_id} className="group hover:bg-[#222225] transition-colors">
                          {/* Evidence (Sticky <1280px, flex >=1280px) */}
                          <td className="sticky left-0 z-10 bg-[#19191C] group-hover:bg-[#222225] xl:static shadow-[1px_0_0_0_rgba(52,52,56,0.45)] xl:shadow-none transition-colors">
                            <div className="min-w-0 space-y-1 leading-tight">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="shrink-0 font-mono text-[11px] font-semibold text-[var(--gold)]">
                                  {exhibitLabel}
                                </span>
                                <span
                                  className="text-[12.5px] font-medium text-[#F5F5F5] truncate min-w-0"
                                  title={evidenceTitle}
                                >
                                  {evidenceTitle}
                                </span>
                              </div>
                              <div className="flex items-center gap-1.5 text-[11px] text-[var(--text-caption)] min-w-0">
                                <span className="font-mono shrink-0">{firNo}</span>
                                {item.crime_type && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span className="truncate min-w-0" title={item.crime_type}>
                                      {item.crime_type}
                                    </span>
                                  </>
                                )}
                                <span aria-hidden="true">·</span>
                                <span className="shrink-0" title={`${typeLabel} evidence`}>
                                  {typeLabel}
                                </span>
                              </div>
                            </div>
                          </td>

                          {/* SHA-256 Baseline (~150px) */}
                          <td>
                            {item.sha256_hash ? (
                              <div className="flex items-center gap-1 whitespace-nowrap">
                                <span
                                  className="font-mono text-[11px] text-[var(--text-hash)]"
                                  title={item.sha256_hash}
                                >
                                  {item.sha256_hash.slice(0, 6)}...{item.sha256_hash.slice(-4)}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => handleCopyHash(item.sha256_hash, item.report_id)}
                                  className="p-1 rounded hover:bg-[#2A2A2E] text-[var(--text-caption)] hover:text-[#CFC9BB] transition-colors shrink-0"
                                  title="Copy full SHA-256 hash"
                                >
                                  {copiedHashId === item.report_id ? (
                                    <Check className="w-3.5 h-3.5 text-[var(--gold)]" />
                                  ) : (
                                    <Copy className="w-3.5 h-3.5" />
                                  )}
                                </button>
                              </div>
                            ) : (
                              <span className="text-[11px] text-[var(--text-caption)] italic">Pending</span>
                            )}
                          </td>

                          {/* Custody Status (~190px) */}
                          <td>
                            <div className="space-y-1 leading-tight">
                              <StatusBadge
                                label={isIntegrityAlert ? 'Integrity alert' : custodyLabel}
                                variant={
                                  isIntegrityAlert
                                    ? 'alert'
                                    : isPending
                                    ? 'idle'
                                    : isLabCustody
                                    ? 'active'
                                    : isTransferredOut
                                    ? 'moved'
                                    : 'idle'
                                }
                                title={custodyTooltip}
                              />
                              <p
                                className="text-[11px] font-mono text-[var(--text-caption)] truncate"
                                title={rawHolder || undefined}
                              >
                                {compactHolder || '\u00A0'}
                              </p>
                            </div>
                          </td>

                          {/* Examination Status (~210px) */}
                          <td>
                            <div className="space-y-1 leading-tight">
                              <StatusBadge
                                label={
                                  examCode === 'COMPLETED'
                                    ? 'Completed'
                                    : examCode === 'IN_PROGRESS'
                                    ? 'In progress'
                                    : examCode === 'FAILED'
                                    ? 'Failed'
                                    : examCode === 'CANCELLED'
                                    ? 'Cancelled'
                                    : 'Not started'
                                }
                                variant={
                                  examCode === 'COMPLETED'
                                    ? 'done'
                                    : examCode === 'IN_PROGRESS'
                                    ? 'active'
                                    : examCode === 'FAILED'
                                    ? 'alert'
                                    : examCode === 'CANCELLED'
                                    ? 'moved'
                                    : 'idle'
                                }
                                icon={examCode === 'NOT_STARTED' ? null : undefined}
                                title={
                                  item.latest_examination_id
                                    ? `${item.examination_status || examCode} (${item.latest_examination_id})`
                                    : (item.examination_status || 'Not started')
                                }
                              />
                              <p
                                className="text-[11px] font-mono text-[var(--text-caption)] truncate"
                                title={item.latest_examination_id || undefined}
                              >
                                {item.latest_examination_id || '\u00A0'}
                              </p>
                            </div>
                          </td>

                          {/* Actions (~140px, fixed 88x32 button + reserved 28px slot) */}
                          <td className="text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-2" data-row-menu-root="true">
                              {canPrimaryExamine ? (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSelectedExhibitForExam(item);
                                    setActiveTab('examinations');
                                  }}
                                  className="btn-row-primary"
                                  title="Initialize forensic examination"
                                >
                                  <Microscope className="w-3.5 h-3.5 shrink-0" />
                                  <span>Examine</span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => openAssignedDetail(item)}
                                  className="btn-row-outline"
                                  title="View evidence details, custody owner, and timeline"
                                >
                                  <span>View</span>
                                </button>
                              )}

                              {secondaryActions.length > 0 ? (
                                <button
                                  type="button"
                                  aria-label="More row actions"
                                  aria-expanded={openActionMenu?.reportId === item.report_id}
                                  onClick={(e) => {
                                    if (openActionMenu?.reportId === item.report_id) {
                                      setOpenActionMenu(null);
                                      return;
                                    }
                                    const rect = e.currentTarget.getBoundingClientRect();
                                    const openUp = window.innerHeight - rect.bottom < 120;
                                    setOpenActionMenu({
                                      reportId: item.report_id,
                                      top: openUp ? rect.top - 4 : rect.bottom + 4,
                                      right: window.innerWidth - rect.right,
                                      openUp,
                                    });
                                  }}
                                  className={`h-8 w-7 shrink-0 rounded-[6px] inline-flex items-center justify-center transition-colors cursor-pointer ${
                                    openActionMenu?.reportId === item.report_id
                                      ? 'bg-[#26262A] text-[#F5F5F5]'
                                      : 'text-[var(--status-idle-fg)] hover:text-[#F5F5F5] hover:bg-[#222225]'
                                  }`}
                                  title="More actions"
                                >
                                  <MoreVertical className="w-4 h-4" />
                                </button>
                              ) : (
                                <span className="inline-block w-7 h-8 shrink-0" aria-hidden="true" />
                              )}

                              {openActionMenu && openActionMenu.reportId === item.report_id && secondaryActions.length > 0 && (
                                <div
                                  data-row-menu-root="true"
                                  style={{
                                    position: 'fixed',
                                    top: openActionMenu.openUp ? undefined : `${openActionMenu.top}px`,
                                    bottom: openActionMenu.openUp ? `${window.innerHeight - openActionMenu.top}px` : undefined,
                                    right: `${openActionMenu.right}px`,
                                    zIndex: 60,
                                  }}
                                  className="min-w-[168px] py-1 rounded-lg bg-[#161619] border border-[var(--btn-outline-border)] shadow-xl text-left"
                                >
                                  {secondaryActions.map((act) => {
                                    const Icon = act.icon;
                                    return (
                                      <button
                                        key={act.key}
                                        type="button"
                                        onClick={() => {
                                          setOpenActionMenu(null);
                                          act.onClick();
                                        }}
                                        className="w-full px-3 py-1.5 text-[12px] text-[var(--btn-outline-fg)] hover:text-[#F5F5F5] hover:bg-[#222225] flex items-center gap-2 transition-colors cursor-pointer"
                                      >
                                        <Icon className="w-3.5 h-3.5 text-[var(--status-idle-fg)] shrink-0" />
                                        <span>{act.label}</span>
                                      </button>
                                    );
                                  })}
                                </div>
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

      {activeTab === 'intake' && (
        <EvidenceIntakeWizard
          onSuccess={() => {
            fetchData();
          }}
          onViewAssigned={() => {
            setActiveTab('assigned');
            fetchData();
          }}
        />
      )}

      {activeTab === 'examinations' && (
        <ForensicExaminationSection
          preselectedExhibit={selectedExhibitForExam}
          onClearPreselectedExhibit={() => setSelectedExhibitForExam(null)}
          assignedEvidence={dashData?.reports || []}
          onExaminationCreated={() => {
            fetchExaminations();
            fetchData();
          }}
        />
      )}
      {activeTab === 'reproducibility' && (
        <div className="space-y-6 animate-fadeIn">
          {/* Header */}
          <div className="ciphora-card p-5 sm:p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-xl font-bold text-[#F5F5F5] flex items-center gap-2.5">
                <Workflow className="w-5 h-5 text-[#F5C542]" />
                Forensic Reproducibility & Deterministic Verification Dashboard
              </h2>
              <p className="text-xs text-[#A3A3A3] mt-1">
                Automated evidence integrity verification and multi-factor reproducibility comparison using cryptographic hashes, canonical manifests, and structural report comparison.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => { fetchExaminations(); }}
                className="btn-secondary text-xs h-9 px-3.5 flex items-center gap-2"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Refresh Runs</span>
              </button>
            </div>
          </div>

          {/* Metric Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Evaluated Reproductions</p>
              <p className="text-2xl font-bold text-[#F5F5F5] mt-1">
                {examinationsList.filter(e => e.parent_examination_id).length}
              </p>
              <p className="text-[10px] text-[#8A8A92] mt-0.5 font-mono">Secondary verification runs</p>
            </div>
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Deterministic Reproducible</p>
              <p className="text-2xl font-bold text-[#F5C542] mt-1">
                {examinationsList.filter(e => e.reproducibility_status === 'DETERMINISTIC_REPRODUCIBLE').length}
              </p>
              <p className="text-[10px] text-[#C9A86A] mt-0.5 font-mono">100% hash & artifact parity</p>
            </div>
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Functionally Reproducible</p>
              <p className="text-2xl font-bold text-[#C9A86A] mt-1">
                {examinationsList.filter(e => e.reproducibility_status === 'FUNCTIONALLY_REPRODUCIBLE').length}
              </p>
              <p className="text-[10px] text-[#9A958A] mt-0.5 font-mono">Substantive findings match</p>
            </div>
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Divergent / Discrepancies</p>
              <p className="text-2xl font-bold text-[#E5484D] mt-1">
                {examinationsList.filter(e => ['PARAMETER_DIVERGENT', 'ARTIFACT_DIVERGENT', 'NON_REPRODUCIBLE'].includes(e.reproducibility_status)).length}
              </p>
              <p className="text-[10px] text-[#9A958A] mt-0.5 font-mono">Under expert review</p>
            </div>
          </div>

          {/* Selector & Evaluation Panel */}
          <div className="ciphora-card p-5 sm:p-6 space-y-6">
            <div className="border-b border-[#2E2E32] pb-4">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-[#F5C542]" />
                Independent Reproduction Comparator & Factor Evaluator
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Select an original baseline examination and an independent secondary run to execute multi-factor cryptographic comparison.
              </p>
            </div>

            {/* Run Selection Form */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  1. Baseline Primary Examination (Run 1) <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <select
                  value={selectedReproOriginalId}
                  onChange={(e) => {
                    const origId = e.target.value;
                    setSelectedReproOriginalId(origId);
                    const matchingRepeat = examinationsList.find(ex => ex.parent_examination_id === origId);
                    if (matchingRepeat) {
                      setSelectedReproRepeatId(matchingRepeat.examination_id);
                      handleFetchComparison(origId, matchingRepeat.examination_id);
                    } else {
                      setSelectedReproRepeatId('');
                      setReproReport(null);
                    }
                  }}
                  className="input-field lab-select w-full"
                >
                  <option value="">— Select Primary Baseline Examination —</option>
                  {examinationsList.filter(e => !e.parent_examination_id).map(e => (
                    <option key={e.examination_id} value={e.examination_id}>
                      {e.examination_id} — {e.evidence_name || formatEvidenceId(e.report_id)} [{e.tool_name} v{e.tool_version}] ({e.status})
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  2. Secondary Reproduction Run (Run 2) <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <select
                  value={selectedReproRepeatId}
                  onChange={(e) => {
                    const repId = e.target.value;
                    setSelectedReproRepeatId(repId);
                    if (selectedReproOriginalId && repId) {
                      handleFetchComparison(selectedReproOriginalId, repId);
                    }
                  }}
                  className="input-field lab-select w-full"
                >
                  <option value="">— Select Independent Secondary Run —</option>
                  {examinationsList.filter(e => e.parent_examination_id === selectedReproOriginalId).map(e => (
                    <option key={e.examination_id} value={e.examination_id}>
                      {e.examination_id} — {e.tool_name} v{e.tool_version} ({e.status})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Error or Loading */}
            {reproLoading && (
              <div className="p-8 text-center text-xs text-[#A3A3A3] flex items-center justify-center gap-2">
                <Loader2 className="w-5 h-5 animate-spin text-[#F5C542]" />
                <span>Evaluating 7-factor deterministic matrix between runs...</span>
              </div>
            )}

            {reproError && (
              <div className="p-4 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/40 text-xs text-[#EF4444] flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{reproError}</span>
              </div>
            )}

            {/* Comparison Report if loaded */}
            {reproReport && !reproLoading && (
              <div className="space-y-6 pt-2 animate-fadeIn">
                {/* Verdict Banner */}
                <div className={`p-4 rounded-lg border flex items-center justify-between gap-4 ${
                  reproReport.reproducibility_verdict === 'NON_REPRODUCIBLE'
                    ? 'bg-[#1C1011] border-[#E5484D] text-[#E5484D]'
                    : reproReport.reproducibility_verdict === 'DETERMINISTIC_REPRODUCIBLE'
                    ? 'bg-[#2A2418]/50 border-[#F5C542] text-[#F5C542]'
                    : 'bg-[#2A2418] border-[#4A3D22] text-[#C9A86A]'
                }`}>
                  <div>
                    <p className="font-bold text-sm">
                      Verdict: {reproReport.reproducibility_verdict}
                    </p>
                    <p className="text-xs text-[#D4D4D8] mt-0.5">
                      {reproReport.deterministic_match
                        ? '100% deterministic bit-level parity confirmed across all execution artifacts and hash baselines.'
                        : 'Reproducibility analysis completed with noted operational variances.'}
                    </p>
                  </div>
                  <StatusBadge
                    label={`Evaluated ${new Date(reproReport.evaluated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`}
                    variant="tag"
                  />
                </div>

                {/* 7 Verification Factors Grid */}
                <div>
                  <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3] mb-3">
                    7-Factor Deterministic Verification Matrix
                  </h4>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                    {[
                      { factor: 'Input Baseline SHA-256', match: reproReport.comparison_matrix?.input_match },
                      { factor: 'Forensic Tool Name', match: reproReport.comparison_matrix?.tool_match },
                      { factor: 'Tool Version Exact', match: reproReport.comparison_matrix?.version_match },
                      { factor: 'Environment / OS', match: reproReport.comparison_matrix?.os_match },
                      { factor: 'Execution Parameters', match: reproReport.comparison_matrix?.params_match },
                      { factor: 'Discipline / Category', match: reproReport.comparison_matrix?.category_match ?? true },
                      { factor: 'Artifact Digests', match: reproReport.comparison_matrix?.artifact_hashes_match },
                      { factor: 'Substantive Findings', match: reproReport.comparison_matrix?.findings_match }
                    ].map((item, idx) => (
                      <div key={idx} className="p-3 rounded-lg bg-[#101012] border border-[#343438] flex items-center justify-between text-xs gap-2">
                        <span className="text-[#A3A3A3] font-medium">{item.factor}</span>
                        <StatusBadge
                          label={item.match ? 'MATCH' : 'DIVERGENT'}
                          variant={item.match ? 'completed' : 'transferred'}
                        />
                      </div>
                    ))}
                  </div>
                </div>

                {/* Side-by-side comparison cards */}
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
                    <div className="flex items-center justify-between border-b border-[#2E2E32] pb-2">
                      <span className="font-bold text-[#F5F5F5]">Primary Run (Run 1)</span>
                      <span className="font-mono text-[#F5C542]">{reproReport.original_examination_id}</span>
                    </div>
                    <div className="space-y-1 text-[#A3A3A3]">
                      <p><span className="text-[#8A8A92]">Exhibit ID:</span> <strong className="text-[#F5F5F5]">{formatEvidenceId(reproReport.report_id)}</strong></p>
                      <div className="flex items-center gap-2"><span className="text-[#8A8A92]">Status:</span> <StatusBadge label="BASELINE VERIFIED" variant="completed" /></div>
                    </div>
                  </div>

                  <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
                    <div className="flex items-center justify-between border-b border-[#2E2E32] pb-2">
                      <span className="font-bold text-[#F5F5F5]">Secondary Reproduction (Run 2)</span>
                      <span className="font-mono text-[#F5C542]">{reproReport.repeat_examination_id}</span>
                    </div>
                    <div className="space-y-1 text-[#A3A3A3]">
                      <p><span className="text-[#8A8A92]">Exhibit ID:</span> <strong className="text-[#F5F5F5]">{formatEvidenceId(reproReport.report_id)}</strong></p>
                      <p><span className="text-[#8A8A92]">Verdict:</span> <span className="text-[#F5C542] font-semibold">{reproReport.reproducibility_verdict}</span></p>
                    </div>
                  </div>
                </div>
              </div>
            )}

            {/* When no repeat runs exist for the selected primary exam */}
            {selectedReproOriginalId && !selectedReproRepeatId && !reproLoading && (
              <div className="p-6 rounded-xl bg-[#101012] border border-dashed border-[#343438] text-center space-y-3">
                <div className="w-10 h-10 rounded-full bg-[#F5C542]/10 text-[#F5C542] flex items-center justify-center mx-auto">
                  <Workflow className="w-5 h-5" />
                </div>
                <div>
                  <p className="text-sm font-bold text-[#F5F5F5]">No Independent Secondary Run Recorded Yet</p>
                  <p className="text-xs text-[#A3A3A3] mt-0.5">
                    Primary examination <strong>{selectedReproOriginalId}</strong> is registered. To evaluate bit-level reproducibility, execute an independent secondary run under the Examinations tab.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('examinations')}
                  className="btn-yellow text-xs h-8 px-4 inline-flex items-center gap-1.5"
                >
                  <Microscope className="w-3.5 h-3.5" />
                  <span>Go to Examinations Tab</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}
      {activeTab === 'toolchains' && (
        <div className="ciphora-card p-4 sm:p-5 space-y-4">
          <div>
            <h3 className="text-base font-bold text-[#F5F5F5]">Approved Toolchains & Environments</h3>
            <p className="text-xs text-[#A3A3A3] mt-0.5">Certified forensic software versions and operating environments</p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3.5">
            {[
              { tool: 'Autopsy Forensic Browser', version: 'v4.12.0', os: 'Windows 11 Enterprise (64-bit)', status: 'Certified' },
              { tool: 'AccessData FTK Imager', version: 'v7.5.1', os: 'Windows 10 Pro (64-bit)', status: 'Certified' },
              { tool: 'X-Ways Forensics', version: 'v21.9 SR-2', os: 'Windows 11 Enterprise (64-bit)', status: 'Certified' },
            ].map((t, i) => (
              <div key={i} className="p-4 rounded-lg bg-[#101012] border border-[#343438] space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <h4 className="text-sm font-bold text-[#F5F5F5]">{t.tool}</h4>
                  <StatusBadge label={t.status} variant="in_custody" className="shrink-0" />
                </div>
                <p className="text-xs font-mono text-[#F5C542]">{t.version}</p>
                <p className="text-[11px] text-[#A3A3A3]">{t.os}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {activeTab === 'handshakes' && (
        <div className="space-y-4">
          {/* Header Card */}
          <div className="ciphora-card p-4 sm:p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-3 min-w-0">
              <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542] shrink-0">
                <ShieldCheck className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <h3 className="text-base font-bold text-[#F5F5F5]">Laboratory Custody Handshakes & Intake</h3>
                <p className="text-xs text-[#A3A3A3] truncate">
                  Receive and verify exhibits dispatched across agencies with SHA-256 baseline enforcement
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0 flex-wrap">
              <button
                onClick={() => {
                  setHandshakeMode('acknowledge');
                  setHandshakeModalOpen(true);
                }}
                className="btn-yellow text-xs h-9 px-3.5 rounded-lg inline-flex items-center gap-1.5"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Receive Evidence</span>
              </button>
              <button
                onClick={() => {
                  setHandshakeMode('initiate');
                  setHandshakeModalOpen(true);
                }}
                className="btn-secondary text-xs h-9 px-3.5 rounded-lg inline-flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5 text-[#F5C542]" />
                <span>Dispatch / Handover</span>
              </button>
              <button
                onClick={fetchTransfers}
                disabled={transfersLoading}
                className="btn-secondary text-xs h-9 w-9 p-0 rounded-lg inline-flex items-center justify-center"
                title="Refresh Transfers"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${transfersLoading ? 'animate-spin text-[#F5C542]' : ''}`} />
              </button>
            </div>
          </div>

          {/* Metric Summary Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-4">
            <div className="ciphora-card p-4 space-y-1">
              <span className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Total Handshakes</span>
              <p className="text-2xl font-bold font-mono text-[#F5F5F5]">{transfers.length}</p>
              <span className="text-[10px] text-[#A3A3A3]">All lab records</span>
            </div>
            <div className="ciphora-card p-4 space-y-1 border-[#F5C542]/30 bg-[#F5C542]/5">
              <span className="text-[11px] font-semibold text-[#F5C542] uppercase tracking-wider flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5" />
                Awaiting Intake
              </span>
              <p className="text-2xl font-bold font-mono text-[#F5C542]">
                {transfers.filter(t => t.status === 'PENDING').length}
              </p>
              <span className="text-[10px] text-[#F5C542]/80">Awaiting lab claim</span>
            </div>
            <div className="ciphora-card p-4 space-y-1">
              <span className="text-[11px] font-semibold text-[#F5C542] uppercase tracking-wider flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5" />
                Lab Custody Accepted
              </span>
              <p className="text-2xl font-bold font-mono text-[#F5C542]">
                {transfers.filter(t => t.status === 'ACCEPTED' || t.status === 'COMPLETED').length}
              </p>
              <span className="text-[10px] text-[#A3A3A3]">In forensic examination</span>
            </div>
            <div className="ciphora-card p-4 space-y-1">
              <span className="text-[11px] font-semibold text-[#C9A86A] uppercase tracking-wider flex items-center gap-1.5">
                <Ban className="w-3.5 h-3.5" />
                Declined / Returned
              </span>
              <p className="text-2xl font-bold font-mono text-[#C9A86A]">
                {transfers.filter(t => t.status === 'REJECTED' || t.status === 'CANCELLED').length}
              </p>
              <span className="text-[10px] text-[#A3A3A3]">Rejection logged</span>
            </div>
          </div>

          {/* Filter & Search Bar */}
          <div className="ciphora-card p-3 flex flex-col md:flex-row md:items-center justify-between gap-2.5">
            <div className="flex items-center gap-2 shrink-0">
              <select
                value={transferFilter}
                onChange={(e) => setTransferFilter(e.target.value as any)}
                aria-label="Filter laboratory transfers by status"
                className="input-field lab-select w-full sm:w-[210px]"
              >
                <option value="ALL">All Statuses</option>
                <option value="PENDING">PENDING (Awaiting Receipt)</option>
                <option value="ACCEPTED">ACCEPTED (In Lab)</option>
                <option value="REJECTED">REJECTED</option>
              </select>
            </div>
            <SearchInput
              value={transferSearch}
              onChange={setTransferSearch}
              placeholder="Search by Exhibit ID, Code, FIR..."
              className="flex-1 md:max-w-sm [&_input]:rounded-lg [&_input]:h-10"
            />
          </div>

          {/* Transfers Table */}
          {transfersLoading && transfers.length === 0 ? (
            <div className="ciphora-card p-10 flex flex-col items-center justify-center space-y-3">
              <Loader2 className="w-6 h-6 animate-spin text-[#F5C542]" />
              <p className="text-xs text-[#A3A3A3]">Loading laboratory custody handshakes...</p>
            </div>
          ) : (
            <div className="ciphora-card overflow-hidden">
              <div className="overflow-x-auto">
                <table className="data-table lab-table fixed-table min-w-[920px] xl:min-w-full">
                  <thead>
                    <tr>
                      <th className="sticky left-0 z-10 bg-[#19191C] xl:static min-w-[220px]">Evidence</th>
                      <th className="w-[155px]">Transfer Code</th>
                      <th className="w-[160px]">Origin Agency</th>
                      <th className="w-[140px]">Timestamp</th>
                      <th className="w-[130px]">Status</th>
                      <th className="w-[125px] text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {transfers
                      .filter(t => {
                        if (transferFilter !== 'ALL' && t.status !== transferFilter) return false;
                        if (transferSearch.trim()) {
                          const q = transferSearch.toLowerCase().trim();
                          const matchId = formatEvidenceId(t.report_id).toLowerCase().includes(q);
                          const matchCode = (t.transfer_code || '').toLowerCase().includes(q);
                          const matchFir = (t.fir_no || '').toLowerCase().includes(q);
                          const matchEv = (t.evidence_name || '').toLowerCase().includes(q);
                          if (!matchId && !matchCode && !matchFir && !matchEv) return false;
                        }
                        return true;
                      })
                      .map(t => {
                        const isPending = t.status === 'PENDING';
                        const evLabel = formatEvidenceId(t.report_id);
                        const evName = t.evidence_name || `Exhibit ${evLabel}`;
                        const originName = cleanCustodianLabel(t.source_agency_name || t.source_custodian_name || `#${t.source_custodian_id}`);

                        return (
                          <tr key={t.transfer_id} className="group hover:bg-[#222225] transition-colors">
                            <td className="sticky left-0 z-10 bg-[#19191C] group-hover:bg-[#222225] xl:static transition-colors">
                              <div className="min-w-0 space-y-1 leading-tight">
                                <div className="flex items-center gap-2 min-w-0">
                                  <span className="shrink-0 font-mono text-[11px] font-semibold text-[var(--gold)]">
                                    {evLabel}
                                  </span>
                                  <span className="text-[12.5px] font-medium text-[#F5F5F5] truncate min-w-0" title={evName}>
                                    {evName}
                                  </span>
                                </div>
                                <p className="text-[11px] font-mono text-[var(--text-caption)] truncate" title={t.fir_no || t.notes || ''}>
                                  {t.fir_no ? `${t.fir_no}${t.notes ? ` · ${t.notes}` : ''}` : (t.notes || 'Forensic lab transfer')}
                                </p>
                              </div>
                            </td>
                            <td>
                              <div className="flex items-center gap-1 font-mono text-[11px]">
                                <span className="text-[var(--text-hash)] truncate" title={t.transfer_code}>{t.transfer_code}</span>
                                <button
                                  type="button"
                                  onClick={() => {
                                    navigator.clipboard.writeText(t.transfer_code);
                                    setCopiedCode(t.transfer_code);
                                    setTimeout(() => setCopiedCode(null), 2000);
                                  }}
                                  className="p-1 rounded hover:bg-[#2A2A2E] text-[var(--text-caption)] hover:text-[#CFC9BB] transition-colors shrink-0"
                                  title="Copy Code"
                                >
                                  {copiedCode === t.transfer_code ? (
                                    <Check className="w-3 h-3 text-[var(--gold)]" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                </button>
                              </div>
                            </td>
                            <td>
                              <span className="text-[12px] text-[#CFC9BB] truncate block" title={originName}>
                                {originName}
                              </span>
                            </td>
                            <td>
                              <div className="text-[11px] space-y-1 font-mono leading-tight">
                                <p className="text-[var(--text-hash)]">{new Date(t.initiated_at).toLocaleDateString()}</p>
                                <p className="text-[11px] text-[var(--text-caption)]">
                                  {isPending
                                    ? `Exp ${new Date(t.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
                                    : new Date(t.initiated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                </p>
                              </div>
                            </td>
                            <td>
                              <StatusBadge status={t.status || 'PENDING'} />
                            </td>
                            <td className="text-right whitespace-nowrap">
                              {isPending && !t.is_sender ? (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setHandshakeMode('acknowledge');
                                    setHandshakeModalOpen(true);
                                  }}
                                  className="btn-row-primary"
                                >
                                  <span>Claim</span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setHandshakeMode('list');
                                    setHandshakeModalOpen(true);
                                  }}
                                  className="btn-row-outline"
                                >
                                  <span>View</span>
                                </button>
                              )}
                            </td>
                          </tr>
                        );
                      })}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'history' && (
        <div className="space-y-6 animate-fadeIn">
          {/* Header */}
          <div className="ciphora-card p-5 sm:p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <h2 className="text-xl font-bold text-[#F5F5F5] flex items-center gap-2.5">
                <History className="w-5 h-5 text-[#F5C542]" />
                Complete Examination History & Forensic Audit Ledger
              </h2>
              <p className="text-xs text-[#A3A3A3] mt-1">
                Immutable chronological ledger of all registered forensic examinations, baseline cryptographic hashes, examiner attributions, and peer verification runs.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={() => { fetchExaminations(); }}
                className="btn-secondary text-xs h-9 px-3.5 flex items-center gap-2"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Refresh Ledger</span>
              </button>
            </div>
          </div>

          {/* Metric Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Total Historical Runs</p>
              <p className="text-2xl font-bold text-[#F5F5F5] mt-1">{examinationsList.length}</p>
              <p className="text-[10px] text-[#8A8A92] mt-0.5 font-mono">Recorded examinations</p>
            </div>
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Completed Runs</p>
              <p className="text-2xl font-bold text-[#F5C542] mt-1">
                {examinationsList.filter(e => e.status === 'COMPLETED').length}
              </p>
              <p className="text-[10px] text-[#C9A86A] mt-0.5 font-mono">Verified artifact digests</p>
            </div>
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Active In-Progress</p>
              <p className="text-2xl font-bold text-[#C9A86A] mt-1">
                {examinationsList.filter(e => e.status === 'IN_PROGRESS').length}
              </p>
              <p className="text-[10px] text-[#9A958A] mt-0.5 font-mono">Under active examination</p>
            </div>
            <div className="ciphora-card p-4">
              <p className="text-xs text-[#A3A3A3] font-medium">Reproducibility Verified</p>
              <p className="text-2xl font-bold text-[#F5C542] mt-1">
                {examinationsList.filter(e => ['DETERMINISTIC_REPRODUCIBLE', 'STRUCTURALLY_REPRODUCIBLE', 'FUNCTIONALLY_REPRODUCIBLE'].includes(e.reproducibility_status)).length}
              </p>
              <p className="text-[10px] text-[#F5C542]/80 mt-0.5 font-mono">Deterministic parity</p>
            </div>
          </div>

          {/* Search & Filter Toolbar */}
          <div className="ciphora-card p-3 sm:p-4 space-y-2.5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
              <SearchInput
                value={historySearch}
                onChange={setHistorySearch}
                placeholder="Search history by Examination ID, Exhibit ID, Title, FIR, Tool..."
                className="flex-1 max-w-xl [&_input]:rounded-lg [&_input]:h-10"
              />
              <div className="flex items-center gap-1.5 flex-wrap">
                <span className="text-xs text-[#A3A3A3] mr-0.5">Status:</span>
                {['ALL', 'IN_PROGRESS', 'COMPLETED', 'FAILED'].map(st => (
                  <button
                    key={st}
                    onClick={() => setHistoryStatusFilter(st)}
                    className={`px-2.5 py-1.5 text-[11px] rounded-md font-semibold transition whitespace-nowrap ${
                      historyStatusFilter === st
                        ? 'bg-[#222225] text-[#F5C542] border border-[#F5C542]/60'
                        : 'bg-[#101012] text-[#A3A3A3] hover:text-[#F5F5F5] border border-[#343438]'
                    }`}
                  >
                    {st}
                  </button>
                ))}
              </div>
            </div>

            {/* Category pills for history */}
            <div className="flex items-center gap-1.5 overflow-x-auto pb-0.5">
              <span className="text-xs text-[#A3A3A3] whitespace-nowrap mr-0.5">Discipline:</span>
              {[
                { id: 'ALL', label: 'All Disciplines' },
                { id: 'Digital', label: 'Digital Forensics' },
                { id: 'Biological', label: 'Biological / DNA' },
                { id: 'Fingerprint', label: 'Fingerprint' },
                { id: 'Physical', label: 'Physical Exhibits' },
                { id: 'Chemical', label: 'Chemical / Tox' },
                { id: 'Ballistics', label: 'Ballistics' }
              ].map(cat => (
                <button
                  key={cat.id}
                  onClick={() => setHistoryCategoryFilter(cat.id)}
                  className={`px-2.5 py-1 text-[11px] rounded-md font-medium transition whitespace-nowrap border ${
                    historyCategoryFilter === cat.id
                      ? 'bg-[#F5C542]/15 text-[#F5C542] border-[#F5C542]'
                      : 'bg-[#141416] text-[#A3A3A3] hover:text-[#F5F5F5] border-[#343438]'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>
          </div>

          {/* Historical Examination Ledger Table */}
          <div className="ciphora-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="data-table lab-table fixed-table min-w-[960px] xl:min-w-full">
                <thead>
                  <tr>
                    <th className="sticky left-0 z-10 bg-[#19191C] xl:static min-w-[230px]">Evidence / Exam</th>
                    <th className="w-[130px]">SHA-256</th>
                    <th className="w-[170px]">Tool / Method</th>
                    <th className="w-[100px]">Started</th>
                    <th className="w-[125px]">Status</th>
                    <th className="w-[140px]">Reproducibility</th>
                    <th className="w-[116px] text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHistoryExams.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="text-center py-12 text-xs text-[var(--text-caption)]">
                        No historical examinations found matching your active filter criteria.
                      </td>
                    </tr>
                  ) : (
                    filteredHistoryExams.map((exam: any) => {
                      const evId = exam.exhibit_id || formatEvidenceId(exam.report_id);
                      const evTitle = exam.evidence_name || exam.evidence_file_name || `Exhibit ${evId}`;
                      return (
                        <tr key={exam.examination_id} className="group hover:bg-[#222225] transition-colors">
                          <td className="sticky left-0 z-10 bg-[#19191C] group-hover:bg-[#222225] xl:static transition-colors">
                            <div className="min-w-0 space-y-1 leading-tight">
                              <div className="flex items-center gap-2 min-w-0">
                                <span className="shrink-0 font-mono text-[11px] font-semibold text-[var(--gold)]">
                                  {evId}
                                </span>
                                <span className="text-[12.5px] font-medium text-[#F5F5F5] truncate min-w-0" title={evTitle}>
                                  {evTitle}
                                </span>
                              </div>
                              <p className="text-[11px] font-mono text-[var(--text-caption)] truncate" title={`${exam.examination_id} · ${exam.fir_no || ''} · ${exam.category || 'Digital Forensics'}`}>
                                {exam.examination_id} · {exam.fir_no || '—'} · {exam.category || 'Digital Forensics'}
                              </p>
                            </div>
                          </td>
                          <td>
                            <div className="flex items-center gap-1 font-mono text-[11px] text-[var(--text-hash)]">
                              <span className="truncate" title={exam.input_sha256}>
                                {exam.input_sha256 ? `${exam.input_sha256.substring(0, 6)}...${exam.input_sha256.slice(-4)}` : 'Verified'}
                              </span>
                              {exam.input_sha256 && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    navigator.clipboard.writeText(exam.input_sha256);
                                    setCopiedHistoryHash(exam.examination_id);
                                    setTimeout(() => setCopiedHistoryHash(null), 1500);
                                  }}
                                  className="p-1 rounded hover:bg-[#2A2A2E] text-[var(--text-caption)] hover:text-[#CFC9BB] transition shrink-0"
                                  title="Copy Baseline SHA-256"
                                >
                                  {copiedHistoryHash === exam.examination_id ? (
                                    <Check className="w-3 h-3 text-[var(--gold)]" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                </button>
                              )}
                            </div>
                          </td>
                          <td>
                            <div className="space-y-1 leading-tight min-w-0">
                              <p className="text-[12.5px] text-[#F5F5F5] font-medium truncate" title={`${exam.tool_name} v${exam.tool_version}`}>
                                {exam.tool_name} <span className="text-[var(--text-caption)] text-[11px]">v{exam.tool_version}</span>
                              </p>
                              <p className="text-[11px] text-[var(--text-caption)] truncate" title={`${exam.methodology} · ${exam.operating_system}`}>
                                {exam.methodology}
                              </p>
                            </div>
                          </td>
                          <td className="whitespace-nowrap text-[11px] font-mono text-[var(--text-caption)]">
                            {exam.started_at ? new Date(exam.started_at).toLocaleDateString() : 'N/A'}
                          </td>
                          <td className="whitespace-nowrap">
                            <StatusBadge
                              label={exam.status === 'COMPLETED' ? 'Completed' : exam.status === 'FAILED' ? 'Failed' : 'In progress'}
                              variant={exam.status === 'COMPLETED' ? 'done' : exam.status === 'FAILED' ? 'alert' : 'active'}
                            />
                          </td>
                          <td className="whitespace-nowrap">
                            {exam.reproducibility_status === 'DETERMINISTIC_REPRODUCIBLE' ? (
                              <StatusBadge label="Deterministic" variant="done" />
                            ) : exam.reproducibility_status === 'STRUCTURALLY_REPRODUCIBLE' ? (
                              <StatusBadge label="Structural" variant="moved" />
                            ) : exam.reproducibility_status === 'FUNCTIONALLY_REPRODUCIBLE' ? (
                              <StatusBadge label="Functional" variant="active" />
                            ) : exam.reproducibility_status === 'NON_REPRODUCIBLE' ? (
                              <StatusBadge label="Divergent" variant="alert" />
                            ) : exam.parent_examination_id ? (
                              <StatusBadge label="Secondary run" variant="idle" icon={null} />
                            ) : (
                              <StatusBadge label="Primary run" variant="idle" icon={null} />
                            )}
                          </td>
                          <td className="text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => {
                                setSelectedHistoryExam(exam);
                                setHistoryDetailsOpen(true);
                              }}
                              className="btn-row-outline"
                            >
                              <span>View</span>
                            </button>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* History Details Modal */}
          {historyDetailsOpen && selectedHistoryExam && (
            <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
              <div className="w-full max-w-2xl bg-[#19191C] border border-[#343438] rounded-xl shadow-2xl p-5 space-y-4 max-h-[90vh] overflow-y-auto">
                <div className="flex items-center justify-between border-b border-[#343438] pb-3">
                  <div>
                    <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                      <FileText className="w-5 h-5 text-[#F5C542]" />
                      Historical Examination Record: {selectedHistoryExam.examination_id}
                    </h3>
                    <p className="text-xs text-[#A3A3A3] mt-0.5">
                      Audited provenance, parameters, and cryptographic verification status.
                    </p>
                  </div>
                  <button onClick={() => setHistoryDetailsOpen(false)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                    <X className="w-5 h-5" />
                  </button>
                </div>

                {/* Evidence Card */}
                <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[#F5C542] font-bold text-sm">
                        {selectedHistoryExam.exhibit_id || formatEvidenceId(selectedHistoryExam.report_id)}
                      </span>
                      <StatusBadge label={selectedHistoryExam.category || 'Digital Forensics'} variant="tag" />
                    </div>
                    <span className="font-mono text-[#A3A3A3]">
                      {selectedHistoryExam.fir_no || 'FIR-2026-0151'}
                    </span>
                  </div>
                  <p className="text-[#F5F5F5] font-semibold">
                    {selectedHistoryExam.evidence_name || selectedHistoryExam.evidence_file_name || 'Exhibit Evidence'}
                  </p>
                  <div>
                    <div className="flex items-center justify-between mb-0.5">
                      <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider">Input Baseline SHA-256 Digest</span>
                      <button
                        type="button"
                        onClick={() => {
                          navigator.clipboard.writeText(selectedHistoryExam.input_sha256);
                          setCopiedHistoryHash('modal');
                          setTimeout(() => setCopiedHistoryHash(null), 1500);
                        }}
                        className="text-[10px] text-[#8A8A92] hover:text-[#F5C542] flex items-center gap-1 transition"
                      >
                        {copiedHistoryHash === 'modal' ? (
                          <span className="text-[#F5C542] flex items-center gap-0.5"><Check className="w-3 h-3" /> Copied</span>
                        ) : (
                          <span className="flex items-center gap-0.5"><Copy className="w-3 h-3" /> Copy Hash</span>
                        )}
                      </button>
                    </div>
                    <p className="font-mono text-[10px] text-[#F5F5F5] bg-[#19191C] px-2.5 py-1.5 rounded border border-[#343438] break-all select-all">
                      {selectedHistoryExam.input_sha256}
                    </p>
                  </div>
                </div>

                {/* Tool & Environment Grid */}
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl space-y-1">
                    <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Tool & Version</span>
                    <p className="font-semibold text-[#F5F5F5]">{selectedHistoryExam.tool_name} v{selectedHistoryExam.tool_version}</p>
                    <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block pt-1">Operating Environment</span>
                    <p className="text-[#A3A3A3] text-[11px]">{selectedHistoryExam.operating_system}</p>
                  </div>
                  <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl space-y-1">
                    <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Methodology Standard</span>
                    <p className="font-semibold text-[#F5F5F5]">{selectedHistoryExam.methodology}</p>
                    <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block pt-1">Agency Attribution</span>
                    <p className="text-[#A3A3A3] text-[11px]">{selectedHistoryExam.agency_name}</p>
                  </div>
                </div>

                {/* Parameters */}
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block mb-1">Configuration Parameters</span>
                  <pre className="p-3 bg-[#101012] border border-[#343438] rounded-xl font-mono text-[11px] text-[#F5F5F5] overflow-x-auto max-h-32">
                    {JSON.stringify(selectedHistoryExam.configuration_params, null, 2)}
                  </pre>
                </div>

                {/* Close Button */}
                <div className="flex justify-end pt-2 border-t border-[#343438]">
                  <button
                    type="button"
                    onClick={() => setHistoryDetailsOpen(false)}
                    className="btn-secondary text-xs h-8 px-4"
                  >
                    Close
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Assigned Evidence Lifecycle Details Modal */}
      {assignedDetailItem && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-2xl w-full p-6 space-y-5 border-[#343438] bg-[#141416] max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-[#26262A]">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-[#F5C542]">
                    {formatEvidenceId(assignedDetailItem.report_id)}
                  </span>
                  <h3 className="text-base font-bold text-[#F5F5F5]">
                    {assignedDetailItem.evidence_name || assignedDetailItem.file_name}
                  </h3>
                </div>
                <p className="text-xs text-[#A3A3A3] mt-0.5">
                  FIR: <span className="font-mono text-[#F5C542]">{assignedDetailItem.fir_no || `FIR-${assignedDetailItem.crime_id}`}</span> — {assignedDetailItem.crime_type || 'Forensic Case'}
                </p>
              </div>
              <button
                onClick={() => setAssignedDetailItem(null)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Separate Custody & Examination Status Grid */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-1">
                <span className="text-[10px] text-[#8A8A92] uppercase font-semibold block">Evidence Custody Status</span>
                <p className="font-bold text-[#F5F5F5]">{assignedDetailItem.custody_status}</p>
                <p className="text-[11px] text-[#A3A3A3]">
                  Current Custodian: <span className="text-[#F5F5F5]">{assignedDetailItem.custody_holder_summary || assignedDetailItem.custodian_name}</span>
                </p>
                {assignedDetailItem.canonical_custody_status && (
                  <p className="text-[10px] font-mono text-[#8A8A92]">
                    Canonical State: {assignedDetailItem.canonical_custody_status}
                  </p>
                )}
              </div>

              <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-1">
                <span className="text-[10px] text-[#8A8A92] uppercase font-semibold block">Examination Status</span>
                <p className="font-bold text-[#F5F5F5]">{assignedDetailItem.examination_status || 'Not Started'}</p>
                {assignedDetailItem.latest_examination_id && (
                  <p className="text-[11px] font-mono text-[#F5C542]">{assignedDetailItem.latest_examination_id}</p>
                )}
                {assignedDetailItem.examination_tool && (
                  <p className="text-[10px] text-[#A3A3A3]">Tool: {assignedDetailItem.examination_tool}</p>
                )}
              </div>
            </div>

            {/* SHA-256 Baseline */}
            <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] space-y-1 text-xs">
              <span className="text-[10px] text-[#8A8A92] uppercase font-semibold block">SHA-256 Integrity Baseline</span>
              <p className="font-mono text-[11px] text-[#F5C542] break-all select-all">
                {assignedDetailItem.sha256_hash || 'Unavailable'}
              </p>
            </div>

            {assignedDetailLoading ? (
              <div className="py-6 text-center text-xs text-[#A3A3A3] flex items-center justify-center gap-2">
                <Loader2 className="w-4 h-4 animate-spin text-[#F5C542]" />
                <span>Loading custody timeline and examination records...</span>
              </div>
            ) : (
              <>
                {/* Associated Examination Records */}
                <div className="space-y-2">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">
                    Examination Records ({assignedDetailExams.length})
                  </h4>
                  {assignedDetailExams.length === 0 ? (
                    <p className="text-xs text-[#8A8A92] p-3 rounded-xl bg-[#101012] border border-[#26262A]">
                      No forensic examinations recorded for this exhibit yet.
                    </p>
                  ) : (
                    <div className="space-y-2 max-h-40 overflow-y-auto">
                      {assignedDetailExams.map((ex: any) => (
                        <div key={ex.examination_id} className="p-3 rounded-xl bg-[#101012] border border-[#26262A] flex items-center justify-between gap-2 text-xs">
                          <div>
                            <p className="font-mono font-bold text-[#F5C542]">{ex.examination_id}</p>
                            <p className="text-[11px] text-[#A3A3A3]">{ex.tool_name} v{ex.tool_version} — {ex.purpose}</p>
                          </div>
                          <StatusBadge
                            label={ex.status === 'COMPLETED' ? 'COMPLETED' : ex.status === 'FAILED' ? 'FAILED' : 'IN PROGRESS'}
                            variant={ex.status === 'COMPLETED' ? 'completed' : 'transferred'}
                          />
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Chronological Custody Timeline */}
                <div className="space-y-2">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">
                    Custody Timeline ({assignedDetailTimeline.length} Events)
                  </h4>
                  {assignedDetailTimeline.length === 0 ? (
                    <p className="text-xs text-[#8A8A92] p-3 rounded-xl bg-[#101012] border border-[#26262A]">
                      No custody events recorded yet.
                    </p>
                  ) : (
                    <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                      {assignedDetailTimeline.map((evt: any, idx: number) => (
                        <div key={evt.event_id || idx} className="p-2.5 rounded-lg bg-[#101012] border border-[#26262A] text-[11px] space-y-0.5">
                          <div className="flex items-center justify-between">
                            <span className="font-mono font-bold text-[#F5F5F5]">{evt.action_type}</span>
                            <span className="font-mono text-[10px] text-[#8A8A92]">
                              {evt.timestamp ? new Date(evt.timestamp).toLocaleString() : '—'}
                            </span>
                          </div>
                          {evt.notes && <p className="text-[#A3A3A3] line-clamp-2">{evt.notes}</p>}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}

            <div className="flex justify-end pt-2 border-t border-[#26262A]">
              <button
                type="button"
                onClick={() => setAssignedDetailItem(null)}
                className="btn-secondary text-xs h-8 px-4"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Custody Handshake Modal */}
      {handshakeModalOpen && (
        <CustodyHandshakeModal
          isOpen={handshakeModalOpen}
          initialMode={handshakeMode}
          reportId={handshakeReportId}
          onClose={() => { setHandshakeModalOpen(false); setHandshakeReportId(undefined); }}
          onSuccess={() => {
            setHandshakeModalOpen(false);
            setHandshakeReportId(undefined);
            fetchData();
            fetchExaminations();
            fetchTransfers();
          }}
        />
      )}
    </AppLayout>
  );
}
