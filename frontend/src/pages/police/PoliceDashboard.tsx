import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { createPortal } from 'react-dom';
import axios from 'axios';
import {
  LayoutDashboard, FolderOpen, FileText, ArrowRightLeft, Microscope,
  Workflow, FileCheck, ScrollText, Plus, Loader2,
  AlertTriangle, CheckCircle2, AlertCircle,
  ChevronRight, X, Shield, HardDrive, Search, Download,
  Copy, Check, Eye, RefreshCw, Upload, Clock,
  FileCode, Ban, ShieldCheck
} from 'lucide-react';
import AppLayout from '../../components/AppLayout';
import CustodyHandshakeModal from '../../components/CustodyHandshakeModal';
import EvidenceContinuitySection from '../../components/EvidenceContinuitySection';
import ForensicExaminationSection from '../../components/ForensicExaminationSection';
import StatusBadge from '../../components/common/StatusBadge';
import { formatEvidenceId, cleanCustodianLabel } from '../../utils/formatters';
import { useNavigate } from 'react-router-dom';
import { getAuthToken, getAuthUser, clearAuthSession } from '../../utils/auth';

export default function PoliceDashboard() {
  const navigate = useNavigate();

  const [dashData, setDashData] = useState<any>(null);
  const [dashLoading, setDashLoading] = useState(false);
  const [dashError, setDashError] = useState('');
  const [selectedCaseDetail, setSelectedCaseDetail] = useState<any | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [kmsHealthStatus, setKmsHealthStatus] = useState<string>('checking');
  const [blockchainHealthStatus, setBlockchainHealthStatus] = useState<string>('checking');
  const [blockchainHealthReason, setBlockchainHealthReason] = useState<string>('');

  // Modals & Sub-views (Court Dossier strictly excluded from Police role)
  const [activeTab, setActiveTab] = useState(() => {
    try {
      const requested = new URLSearchParams(window.location.search).get('tab') || 'dashboard';
      return requested === 'dossiers' ? 'dashboard' : requested;
    } catch {
      return 'dashboard';
    }
  });

  // Case FIR Registration Modal State
  const [createCaseModal, setCreateCaseModal] = useState(false);
  const [createLoading, setCreateLoading] = useState(false);
  const [createError, setCreateError] = useState('');
  const [createSuccess, setCreateSuccess] = useState('');
  const [fieldErrors, setFieldErrors] = useState<{ [key: string]: string }>({});

  const [caseForm, setCaseForm] = useState({
    crime_type: '',
    date_of_crime: new Date().toISOString().split('T')[0],
    description: '',
    fir_no: '',
    venue_place: '',
    venue_city: '',
    venue_state: '',
  });

  // Evidence Tab State
  const [evidenceList, setEvidenceList] = useState<any[]>([]);
  const [evidenceMetrics, setEvidenceMetrics] = useState({
    total_items: 0,
    physical_count: 0,
    digital_count: 0,
    pending_transfers: 0
  });
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceSearch, setEvidenceSearch] = useState('');
  const [evidenceTypeFilter, setEvidenceTypeFilter] = useState<'ALL' | 'PHYSICAL' | 'DIGITAL'>('ALL');
  const [evidenceFirFilter, setEvidenceFirFilter] = useState('ALL');
  const [copiedHashId, setCopiedHashId] = useState<number | null>(null);

  // Register Evidence Modal State
  const [registerEvidenceModal, setRegisterEvidenceModal] = useState(false);
  const [registerLoading, setRegisterLoading] = useState(false);
  const [registerError, setRegisterError] = useState('');
  const [registerSuccess, setRegisterSuccess] = useState('');
  const [registerFieldErrors, setRegisterFieldErrors] = useState<{ [key: string]: string }>({});
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [evidenceForm, setEvidenceForm] = useState({
    crime_id: '',
    evidence_name: '',
    evidence_type: 'digital' as 'digital' | 'physical',
    seizure_date: new Date().toISOString().split('T')[0],
    seizure_location: '',
    officer_name: '',
    condition: 'Sealed & Intact',
    description: '',
  });

  // Evidence Details Modal State
  const [detailsModalOpen, setDetailsModalOpen] = useState(false);
  const [selectedEvidence, setSelectedEvidence] = useState<any | null>(null);
  const [custodyEvents, setCustodyEvents] = useState<any[]>([]);
  const [custodyLoading, setCustodyLoading] = useState(false);
  const [detailCopiedHash, setDetailCopiedHash] = useState(false);

  // Handshake Modal Linkage
  const [handshakeModalOpen, setHandshakeModalOpen] = useState(false);
  const [handshakeMode, setHandshakeMode] = useState<'initiate' | 'acknowledge' | 'list'>('initiate');
  const [selectedHandshakeReport, setSelectedHandshakeReport] = useState<{ id?: number; name?: string } | null>(null);

  // Received Medical Reports State (Hospital -> Police)
  const [medicalReports, setMedicalReports] = useState<any[]>([]);
  const [medicalReportsLoading, setMedicalReportsLoading] = useState(false);
  const [medicalReportSearch, setMedicalReportSearch] = useState('');
  const [medicalReceiptFilter, setMedicalReceiptFilter] = useState<'ALL' | 'PENDING_RECEIPT' | 'RECEIVED' | 'REVIEWED'>('ALL');
  const [selectedMedicalReport, setSelectedMedicalReport] = useState<any | null>(null);
  const [reviewMedicalReportModal, setReviewMedicalReportModal] = useState<any | null>(null);
  const [forwardingHistoryModalReport, setForwardingHistoryModalReport] = useState<any | null>(null);
  const [policeReviewNotes, setPoliceReviewNotes] = useState('');
  const [medicalActionLoading, setMedicalActionLoading] = useState(false);
  const [medicalActionFeedback, setMedicalActionFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [medicalModalError, setMedicalModalError] = useState('');
  const [medicalMoreMenu, setMedicalMoreMenu] = useState<{
    rep: any;
    top: number;
    right: number;
    openUp: boolean;
  } | null>(null);
  const medicalMoreRef = useRef<HTMLDivElement | null>(null);

  // Forensic Examination Reports State (/api/examinations?status=COMPLETED)
  const [forensicReports, setForensicReports] = useState<any[]>([]);
  const [forensicReportsLoading, setForensicReportsLoading] = useState(false);
  const [forensicReportsError, setForensicReportsError] = useState('');
  const [forensicReportSearch, setForensicReportSearch] = useState('');
  const [forensicReportFilter, setForensicReportFilter] = useState<'ALL' | 'SIGNED' | 'VERIFIED'>('ALL');
  const [selectedForensicReport, setSelectedForensicReport] = useState<any | null>(null);
  const [forensicReportFeedback, setForensicReportFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);
  const [attestationDownloadingId, setAttestationDownloadingId] = useState<string | null>(null);

  // Custody Transfers Management State
  const [transfers, setTransfers] = useState<any[]>([]);
  const [transfersLoading, setTransfersLoading] = useState(false);
  const [custodyCategory, setCustodyCategory] = useState<'incoming' | 'outbound' | 'all'>('outbound');
  const [custodyStatusFilter, setCustodyStatusFilter] = useState<'ALL' | 'PENDING' | 'ACCEPTED' | 'REJECTED' | 'CANCELLED' | 'EXPIRED'>('ALL');
  const [custodySearch, setCustodySearch] = useState('');
  const [copiedTransferCode, setCopiedTransferCode] = useState<string | null>(null);
  const [rejectModalOpen, setRejectModalOpen] = useState(false);
  const [cancelModalOpen, setCancelModalOpen] = useState(false);
  const [activeTransferAction, setActiveTransferAction] = useState<any | null>(null);
  const [transferActionReason, setTransferActionReason] = useState('');
  const [actionLoading, setActionLoading] = useState(false);
  const [actionError, setActionError] = useState('');

  const user = useMemo(() => {
    return (getAuthUser() as any) || {};
  }, []);

  const authHeader = useMemo(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
    { id: 'cases', label: 'Cases / FIR', icon: <FolderOpen className="w-4 h-4" /> },
    { id: 'evidence', label: 'Evidence', icon: <FileText className="w-4 h-4" /> },
    { id: 'custody', label: 'Custody Transfer', icon: <ArrowRightLeft className="w-4 h-4" /> },
    { id: 'examinations', label: 'Examinations', icon: <Microscope className="w-4 h-4" /> },
    { id: 'continuity', label: 'Evidence Continuity', icon: <Workflow className="w-4 h-4" /> },
    { id: 'medical-reports', label: 'Received Medical Reports', icon: <FileCheck className="w-4 h-4" /> },
    { id: 'reports', label: 'Reports', icon: <ScrollText className="w-4 h-4" /> },
  ];

  const fetchEvidence = useCallback(async () => {
    setEvidenceLoading(true);
    try {
      const res = await axios.get('/api/police/evidence', authHeader);
      if (res.data) {
        setEvidenceList(res.data.evidence || []);
        if (res.data.metrics) {
          setEvidenceMetrics(res.data.metrics);
        }
      }
    } catch (err: any) {
      console.error('Error fetching police evidence:', err);
    } finally {
      setEvidenceLoading(false);
    }
  }, [authHeader]);

  const fetchData = useCallback(async () => {
    setDashLoading(true);
    setDashError('');
    try {
      const [dashRes, evRes] = await Promise.all([
        axios.get('/api/police/dashboard', authHeader),
        axios.get('/api/police/evidence', authHeader).catch(() => ({ data: null }))
      ]);

      if (dashRes?.data) setDashData(dashRes.data);
      if (evRes?.data?.evidence) {
        setEvidenceList(evRes.data.evidence);
        if (evRes.data.metrics) {
          setEvidenceMetrics(evRes.data.metrics);
        }
      }
    } catch (err: any) {
      if (err.response?.status === 401) {
        clearAuthSession();
        navigate('/user/login', { replace: true });
        return;
      }
      console.error('Failed to load dashboard data:', err);
      setDashError(err.response?.data?.error || err.message || 'Failed to load dashboard telemetry');
    } finally {
      setDashLoading(false);
      setRefreshing(false);
    }
  }, [authHeader, navigate]);

  const fetchTransfers = useCallback(async () => {
    setTransfersLoading(true);
    try {
      const res = await axios.get('/api/evidence/custody/handshakes', authHeader);
      setTransfers(res.data?.transfers || []);
    } catch {
      // fallback
    } finally {
      setTransfersLoading(false);
    }
  }, [authHeader]);

  const fetchMedicalReports = useCallback(async () => {
    setMedicalReportsLoading(true);
    try {
      const res = await axios.get('/api/police/medical-reports', authHeader);
      setMedicalReports(res.data?.reports || []);
    } catch (err: any) {
      console.error('Error fetching received medical reports:', err);
    } finally {
      setMedicalReportsLoading(false);
    }
  }, [authHeader]);

  const fetchForensicReports = useCallback(async () => {
    setForensicReportsLoading(true);
    setForensicReportsError('');
    try {
      const res = await axios.get('/api/examinations?status=COMPLETED', authHeader);
      setForensicReports(Array.isArray(res.data?.examinations) ? res.data.examinations : []);
    } catch (err: any) {
      setForensicReportsError(err.response?.data?.error || 'Failed to load completed forensic examination reports.');
    } finally {
      setForensicReportsLoading(false);
    }
  }, [authHeader]);

  const handleDownloadAttestation = async (examId: string) => {
    setAttestationDownloadingId(examId);
    setForensicReportFeedback(null);
    try {
      const res = await axios.get(`/api/examinations/${encodeURIComponent(examId)}/attestation`, authHeader);
      const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `${examId}_attestation.json`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      setForensicReportFeedback({ type: 'success', message: `Downloaded signed attestation for ${examId}.` });
    } catch (err: any) {
      setForensicReportFeedback({
        type: 'error',
        message: err.response?.data?.error || `Unable to fetch attestation for ${examId}.`,
      });
    } finally {
      setAttestationDownloadingId(null);
    }
  };

  const fetchSystemHealth = useCallback(async (forceRefresh = false) => {
    try {
      const res = await axios.get('/api/evidence/system/health', {
        ...authHeader,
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
  }, [authHeader]);

  useEffect(() => {
    fetchData();
    fetchTransfers();
    fetchMedicalReports();
    fetchForensicReports();
    fetchSystemHealth();
  }, [fetchData, fetchTransfers, fetchMedicalReports, fetchForensicReports, fetchSystemHealth]);

  useEffect(() => {
    if (activeTab === 'custody') {
      fetchTransfers();
    } else if (activeTab === 'medical-reports') {
      fetchMedicalReports();
    } else if (activeTab === 'reports') {
      fetchForensicReports();
    }
  }, [activeTab, fetchTransfers, fetchMedicalReports, fetchForensicReports]);

  const handleMarkMedicalReportReceived = async (report: any) => {
    setMedicalActionLoading(true);
    setMedicalActionFeedback(null);
    try {
      const res = await axios.post(
        `/api/police/medical-reports/${report.allocated_report_id}/receive`,
        {},
        authHeader
      );
      setMedicalActionFeedback({
        type: 'success',
        message: res.data?.message || `Medical report ${report.report_ref} marked as received.`,
      });
      await fetchMedicalReports();
      if (selectedMedicalReport?.allocated_report_id === report.allocated_report_id && res.data?.report) {
        setSelectedMedicalReport(res.data.report);
      }
    } catch (err: any) {
      setMedicalActionFeedback({
        type: 'error',
        message: err.response?.data?.error || 'Failed to mark medical report as received.',
      });
    } finally {
      setMedicalActionLoading(false);
    }
  };

  const handleReviewMedicalReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reviewMedicalReportModal) return;
    if (policeReviewNotes.trim().length < 5) {
      setMedicalModalError('Police review notes (at least 5 characters) are required.');
      return;
    }
    setMedicalActionLoading(true);
    setMedicalModalError('');
    try {
      const res = await axios.post(
        `/api/police/medical-reports/${reviewMedicalReportModal.allocated_report_id}/review`,
        { review_notes: policeReviewNotes.trim() },
        authHeader
      );
      setReviewMedicalReportModal(null);
      setPoliceReviewNotes('');
      setMedicalActionFeedback({
        type: 'success',
        message: res.data?.message || `Review saved cleanly for ${reviewMedicalReportModal.report_ref}.`,
      });
      await fetchMedicalReports();
      if (selectedMedicalReport?.allocated_report_id === reviewMedicalReportModal.allocated_report_id && res.data?.report) {
        setSelectedMedicalReport(res.data.report);
      }
    } catch (err: any) {
      setMedicalModalError(err.response?.data?.error || 'Failed to record Police report review.');
    } finally {
      setMedicalActionLoading(false);
    }
  };

  const handleDownloadMedicalReportCopy = async (report: any) => {
    setMedicalActionFeedback(null);
    try {
      const res = await axios.get(
        `/api/police/medical-reports/${report.allocated_report_id}/download?format=pdf`,
        { ...authHeader, responseType: 'blob' }
      );
      const blob = new Blob([res.data], { type: 'application/pdf' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${report.report_ref || 'MEDRPT'}_v${report.report_version || 1}_POLICE_COPY.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      setMedicalActionFeedback({
        type: 'error',
        message: err.response?.data?.error || 'Failed to download authorized medical report copy.',
      });
    }
  };

  const handleConfirmReject = async () => {
    if (!activeTransferAction || !transferActionReason.trim() || transferActionReason.trim().length < 5) {
      setActionError('Rejection justification must be at least 5 characters.');
      return;
    }
    setActionLoading(true);
    setActionError('');
    try {
      await axios.post(
        `/api/evidence/custody/handshake/${encodeURIComponent(activeTransferAction.transfer_code)}/reject`,
        { reason: transferActionReason.trim() },
        authHeader
      );
      setRejectModalOpen(false);
      setActiveTransferAction(null);
      setTransferActionReason('');
      fetchTransfers();
      fetchEvidence();
    } catch (err: any) {
      setActionError(err.response?.data?.error || 'Failed to reject transfer.');
    } finally {
      setActionLoading(false);
    }
  };

  const handleConfirmCancel = async () => {
    if (!activeTransferAction) return;
    setActionLoading(true);
    setActionError('');
    try {
      await axios.post(
        `/api/evidence/custody/handshake/${encodeURIComponent(activeTransferAction.transfer_code)}/cancel`,
        { reason: transferActionReason.trim() || undefined },
        authHeader
      );
      setCancelModalOpen(false);
      setActiveTransferAction(null);
      setTransferActionReason('');
      fetchTransfers();
      fetchEvidence();
    } catch (err: any) {
      setActionError(err.response?.data?.error || 'Failed to cancel transfer.');
    } finally {
      setActionLoading(false);
    }
  };

  // Keep crime_id in evidenceForm pre-selected if available
  useEffect(() => {
    if (!evidenceForm.crime_id && dashData?.crimes?.length > 0) {
      setEvidenceForm(prev => ({
        ...prev,
        crime_id: String(dashData.crimes[0].crime_id),
        officer_name: prev.officer_name || user.username || ''
      }));
    }
  }, [dashData, evidenceForm.crime_id, user.username]);

  useEffect(() => {
    if (!medicalMoreMenu) return;
    const handleOutside = (e: MouseEvent) => {
      if (medicalMoreRef.current && !medicalMoreRef.current.contains(e.target as Node)) {
        setMedicalMoreMenu(null);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMedicalMoreMenu(null);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [medicalMoreMenu]);

  // Case FIR Form Validation
  const validateCaseForm = () => {
    const errors: { [key: string]: string } = {};
    if (!caseForm.fir_no.trim()) {
      errors.fir_no = 'FIR Number is required (e.g. FIR-2026-0151).';
    }
    if (!caseForm.crime_type.trim()) {
      errors.crime_type = 'Investigation Title / Crime Type is required.';
    }
    if (!caseForm.date_of_crime.trim()) {
      errors.date_of_crime = 'Date of Crime is required.';
    }
    if (!caseForm.description.trim()) {
      errors.description = 'Description & Seizure Details are required.';
    } else if (caseForm.description.trim().length > 500) {
      errors.description = `Description cannot exceed 500 characters (currently ${caseForm.description.trim().length}).`;
    }
    return errors;
  };

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError('');
    setCreateSuccess('');

    const errors = validateCaseForm();
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      setCreateError('Please complete all required fields correctly before registering.');
      return;
    }

    setFieldErrors({});
    setCreateLoading(true);

    try {
      const payload = {
        fir_no: caseForm.fir_no.trim(),
        crime_type: caseForm.crime_type.trim(),
        date_of_crime: caseForm.date_of_crime.trim(),
        description: caseForm.description.trim(),
        venue_place: caseForm.venue_place.trim() || undefined,
        venue_city: caseForm.venue_city.trim() || undefined,
        venue_state: caseForm.venue_state.trim() || undefined,
      };

      const res = await axios.post('/api/police/cases', payload, authHeader);
      setCreateSuccess(res.data.message || 'Case FIR registered successfully.');
      setCaseForm({
        crime_type: '',
        date_of_crime: new Date().toISOString().split('T')[0],
        description: '',
        fir_no: '',
        venue_place: '',
        venue_city: '',
        venue_state: '',
      });
      fetchData();
      setTimeout(() => {
        setCreateCaseModal(false);
        setCreateSuccess('');
      }, 1400);
    } catch (err: any) {
      const serverErr = err.response?.data;
      if (serverErr?.field && serverErr?.error) {
        setFieldErrors({ [serverErr.field]: serverErr.error });
        setCreateError(serverErr.error);
      } else {
        setCreateError(serverErr?.error || 'Failed to register case FIR. Please verify all fields.');
      }
    } finally {
      setCreateLoading(false);
    }
  };

  // Register Evidence Submission Handler
  const handleRegisterEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegisterError('');
    setRegisterSuccess('');

    const errors: { [key: string]: string } = {};
    if (!evidenceForm.crime_id) {
      errors.crime_id = 'Please select a linked Case FIR.';
    }
    if (!evidenceForm.evidence_name.trim()) {
      errors.evidence_name = 'Evidence Name / Label is required.';
    }
    if (evidenceForm.evidence_type === 'digital' && !selectedFile) {
      errors.file = 'Digital evidence requires an evidence file upload to compute SHA-256 baseline.';
    }
    if (evidenceForm.description.trim().length > 500) {
      errors.description = `Description cannot exceed 500 characters (currently ${evidenceForm.description.trim().length}).`;
    }

    if (Object.keys(errors).length > 0) {
      setRegisterFieldErrors(errors);
      setRegisterError('Please correct the highlighted fields before submitting.');
      return;
    }

    setRegisterFieldErrors({});
    setRegisterLoading(true);

    try {
      const formData = new FormData();
      formData.append('crime_id', evidenceForm.crime_id);
      formData.append('evidence_name', evidenceForm.evidence_name.trim());
      formData.append('evidence_type', evidenceForm.evidence_type);
      formData.append('seizure_date', evidenceForm.seizure_date);
      formData.append('seizure_location', evidenceForm.seizure_location.trim());
      formData.append('officer_name', evidenceForm.officer_name.trim() || user.username || 'Station Officer');
      formData.append('condition', evidenceForm.condition);
      formData.append('description', evidenceForm.description.trim());
      if (selectedFile) {
        formData.append('file', selectedFile);
      }

      const res = await axios.post('/api/police/evidence', formData, {
        headers: {
          ...authHeader.headers,
          'Content-Type': 'multipart/form-data'
        }
      });

      setRegisterSuccess(res.data.message || 'Evidence exhibit registered with verified SHA-256 baseline.');
      setEvidenceForm({
        crime_id: dashData?.crimes?.[0]?.crime_id ? String(dashData.crimes[0].crime_id) : '',
        evidence_name: '',
        evidence_type: 'digital',
        seizure_date: new Date().toISOString().split('T')[0],
        seizure_location: '',
        officer_name: user.username || '',
        condition: 'Sealed & Intact',
        description: '',
      });
      setSelectedFile(null);

      await fetchEvidence();

      setTimeout(() => {
        setRegisterEvidenceModal(false);
        setRegisterSuccess('');
      }, 1500);
    } catch (err: any) {
      const serverErr = err.response?.data;
      if (serverErr?.field && serverErr?.error) {
        setRegisterFieldErrors({ [serverErr.field]: serverErr.error });
        setRegisterError(serverErr.error);
      } else {
        setRegisterError(serverErr?.error || 'Failed to register evidence exhibit. Please verify inputs.');
      }
    } finally {
      setRegisterLoading(false);
    }
  };

  // Open Evidence Details Modal
  const openEvidenceDetails = async (item: any) => {
    setSelectedEvidence(item);
    setDetailsModalOpen(true);
    setCustodyLoading(true);
    setDetailCopiedHash(false);
    try {
      const res = await axios.get(`/api/evidence/${item.report_id}/custody`, authHeader);
      setCustodyEvents(res.data?.custody_events || []);
    } catch {
      setCustodyEvents([]);
    } finally {
      setCustodyLoading(false);
    }
  };

  // Download Evidence File
  const handleDownloadFile = async (reportId: number, fileName: string) => {
    try {
      const res = await axios.get(`/api/evidence/download/${reportId}`, {
        ...authHeader,
        responseType: 'blob'
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', fileName);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      alert(err.response?.data?.error || 'Failed to download evidence file. Integrity check may have failed or file is missing.');
    }
  };

  // Copy hash to clipboard
  const handleCopyHash = (hash: string, id: number) => {
    navigator.clipboard.writeText(hash);
    setCopiedHashId(id);
    setTimeout(() => setCopiedHashId(null), 2000);
  };

  const crimesList: any[] = useMemo(() => {
    return dashData?.crimes || dashData?.cases || [];
  }, [dashData]);
  const totalCasesCount = dashData?.metrics?.total_cases ?? crimesList.length;
  const inTransferCount = dashData?.metrics?.in_transfer ?? evidenceMetrics.pending_transfers;
  const evidenceCount = dashData?.metrics?.evidence_count ?? evidenceMetrics.total_items;
  const findingsCount = dashData?.metrics?.findings ?? dashData?.findings ?? 0;
  const recentCases = crimesList.slice(0, 5);

  // Filtered evidence list
  const filteredEvidence = useMemo(() => {
    return evidenceList.filter((item: any) => {
      if (evidenceTypeFilter !== 'ALL' && item.evidence_type?.toUpperCase() !== evidenceTypeFilter) {
        return false;
      }
      if (evidenceFirFilter !== 'ALL' && item.fir_no !== evidenceFirFilter) {
        return false;
      }
      if (evidenceSearch.trim()) {
        const q = evidenceSearch.toLowerCase().trim();
        const matchesId = formatEvidenceId(item.report_id).toLowerCase().includes(q) || String(item.report_id).includes(q);
        const matchesName = (item.evidence_name || '').toLowerCase().includes(q);
        const matchesFir = (item.fir_no || '').toLowerCase().includes(q);
        const matchesHash = (item.sha256_hash || '').toLowerCase().includes(q);
        const matchesDesc = (item.description || '').toLowerCase().includes(q);
        const matchesOfficer = (item.officer_name || '').toLowerCase().includes(q);
        if (!matchesId && !matchesName && !matchesFir && !matchesHash && !matchesDesc && !matchesOfficer) {
          return false;
        }
      }
      return true;
    });
  }, [evidenceList, evidenceTypeFilter, evidenceFirFilter, evidenceSearch]);

  const uniqueFirs = useMemo(() => {
    const set = new Set<string>();
    crimesList.forEach((c: any) => { if (c.fir_no) set.add(c.fir_no); });
    evidenceList.forEach((e: any) => { if (e.fir_no) set.add(e.fir_no); });
    return Array.from(set);
  }, [crimesList, evidenceList]);

  return (
    <AppLayout
      navItems={navItems}
      activeNavId={activeTab}
      onSelectNav={(id) => setActiveTab(id)}
      title="Police Dashboard"
      subtitle="Investigation, evidence management and judicial preparation"
      role={user.role || 'police'}
      username={user.username || 'Officer'}
      kmsStatus={kmsHealthStatus}
      blockchainStatus={blockchainHealthStatus}
      blockchainReason={blockchainHealthReason}
      onRetrySystemStatus={() => fetchSystemHealth(true)}
      onRefresh={() => { setRefreshing(true); fetchData(); fetchEvidence(); fetchMedicalReports(); fetchForensicReports(); fetchSystemHealth(true); }}
      refreshing={refreshing || dashLoading}
    >
      {/* View: MAIN DASHBOARD OVERVIEW */}
      {activeTab === 'dashboard' && (
        <div className="space-y-6">
          {dashError && (
            <div className="p-4 rounded-xl bg-red-950/30 border border-red-700/50 flex items-center justify-between animate-fade-in">
              <div className="flex items-center gap-3">
                <AlertTriangle className="w-5 h-5 text-red-400 shrink-0" />
                <div>
                  <p className="text-xs font-bold text-red-200">Station Telemetry Warning</p>
                  <p className="text-[11px] text-red-400/80">{dashError}</p>
                </div>
              </div>
              <button
                onClick={() => { fetchData(); fetchEvidence(); }}
                className="btn-secondary text-xs h-8 px-3 text-red-200 border-red-700/40 hover:bg-red-900/30"
              >
                Retry
              </button>
            </div>
          )}
          {/* Metric Cards Row */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {/* My Cases */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">My Cases</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                  {totalCasesCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <FolderOpen className="w-5 h-5" />
              </div>
            </div>

            {/* Evidence Items */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Evidence Items</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                  {evidenceCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <FileText className="w-5 h-5" />
              </div>
            </div>

            {/* In Transfer */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">In Transfer</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                  {inTransferCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <ArrowRightLeft className="w-5 h-5" />
              </div>
            </div>

            {/* Findings */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between border-[#EF4444]/30">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Findings</p>
                <p className="text-2xl sm:text-3xl font-extrabold text-[#EF4444] mt-1">
                  {findingsCount}
                </p>
              </div>
              <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-[#EF4444]">
                <AlertTriangle className="w-5 h-5" />
              </div>
            </div>
          </div>

          {/* Middle Layout: Recent Cases (Left) & Quick Actions (Right) */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Recent Cases Table (2 cols) */}
            <div className="lg:col-span-2 ciphora-card p-5 sm:p-6 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5]">Recent Cases</h3>
                  <p className="text-xs text-[#A3A3A3]">Active criminal investigations under station custody</p>
                </div>
                <button
                  onClick={() => setCreateCaseModal(true)}
                  className="btn-yellow text-xs h-8 px-3"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>New Case FIR</span>
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Case No.</th>
                      <th>Title</th>
                      <th>Status</th>
                      <th>Updated</th>
                      <th className="text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {dashLoading ? (
                      <tr>
                        <td colSpan={5} className="text-center py-8 text-xs text-[#8A8A92]">
                          <div className="flex items-center justify-center gap-2">
                            <Loader2 className="w-4 h-4 animate-spin text-[#F5C542]" />
                            <span>Loading station cases...</span>
                          </div>
                        </td>
                      </tr>
                    ) : recentCases.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="text-center py-8 text-xs text-[#8A8A92]">
                          No records available. Register a new FIR to begin custody tracking.
                        </td>
                      </tr>
                    ) : (
                      recentCases.map((c: any) => (
                        <tr
                          key={c.crime_id}
                          className="hover:bg-[#222225] transition-colors cursor-pointer group"
                          onClick={() => setSelectedCaseDetail(c)}
                        >
                          <td className="font-mono text-[11px] text-[var(--text-caption)]">
                            {c.fir_no || `FIR-${c.crime_id}`}
                          </td>
                          <td className="font-medium text-[12.5px] text-[#F5F5F5]">
                            {c.crime_type}
                          </td>
                          <td>
                            <StatusBadge status={c.status || 'Active'} />
                          </td>
                          <td className="text-[11px] font-mono text-[var(--text-caption)]">
                            {c.date_of_crime || c.created_at || 'Recently added'}
                          </td>
                          <td className="text-right">
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                setSelectedCaseDetail(c);
                              }}
                              className="btn-row-outline"
                              title="View Case File"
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

            {/* Quick Actions Card */}
            <div className="ciphora-card p-5 sm:p-6 flex flex-col justify-between">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5] mb-1">Quick Actions</h3>
                <p className="text-xs text-[#A3A3A3] mb-4">Immediate custodial and judicial workflows</p>

                <div className="space-y-3">
                  <button
                    onClick={() => {
                      setRegisterEvidenceModal(true);
                      setRegisterError('');
                      setRegisterSuccess('');
                      setRegisterFieldErrors({});
                    }}
                    className="w-full p-3 rounded-xl bg-[#101012] hover:bg-[#222225] border border-[#343438] hover:border-[#F5C542] flex items-center justify-between group transition-all"
                  >
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-[#222225] text-[#F5C542] group-hover:bg-[#F5C542] group-hover:text-black transition-colors">
                        <Plus className="w-4 h-4" />
                      </div>
                      <div className="text-left">
                        <p className="text-xs font-bold text-[#F5F5F5]">Register Evidence</p>
                        <p className="text-[10px] text-[#A3A3A3]">Anchor new exhibit SHA-256 baseline</p>
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-[#8A8A92] group-hover:text-[#F5C542]" />
                  </button>

                  <button
                    onClick={() => {
                      setSelectedHandshakeReport(null);
                      setHandshakeModalOpen(true);
                    }}
                    className="w-full p-3 rounded-xl bg-[#101012] hover:bg-[#222225] border border-[#343438] hover:border-[#F5C542] flex items-center justify-between group transition-all"
                  >
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-[#222225] text-[#F5C542] group-hover:bg-[#F5C542] group-hover:text-black transition-colors">
                        <ArrowRightLeft className="w-4 h-4" />
                      </div>
                      <div className="text-left">
                        <p className="text-xs font-bold text-[#F5F5F5]">Initiate Transfer</p>
                        <p className="text-[10px] text-[#A3A3A3]">Dual-auth custody handshake</p>
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-[#8A8A92] group-hover:text-[#F5C542]" />
                  </button>

                  <button
                    onClick={() => setActiveTab('medical-reports')}
                    className="w-full p-3 rounded-xl bg-[#101012] hover:bg-[#222225] border border-[#343438] hover:border-[#F5C542] flex items-center justify-between group transition-all"
                  >
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-[#222225] text-[#F5C542] group-hover:bg-[#F5C542] group-hover:text-black transition-colors">
                        <FileCheck className="w-4 h-4" />
                      </div>
                      <div className="text-left">
                        <p className="text-xs font-bold text-[#F5F5F5]">Received Medical Reports</p>
                        <p className="text-[10px] text-[#A3A3A3]">Hospital-forwarded medico-legal findings</p>
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-[#8A8A92] group-hover:text-[#F5C542]" />
                  </button>

                  <button
                    onClick={() => setActiveTab('continuity')}
                    className="w-full p-3 rounded-xl bg-[#101012] hover:bg-[#222225] border border-[#343438] hover:border-[#F5C542] flex items-center justify-between group transition-all"
                  >
                    <div className="flex items-center gap-3">
                      <div className="p-2 rounded-lg bg-[#222225] text-[#F5C542] group-hover:bg-[#F5C542] group-hover:text-black transition-colors">
                        <Workflow className="w-4 h-4" />
                      </div>
                      <div className="text-left">
                        <p className="text-xs font-bold text-[#F5F5F5]">View Findings</p>
                        <p className="text-[10px] text-[#A3A3A3]">7-vector integrity timeline</p>
                      </div>
                    </div>
                    <ChevronRight className="w-4 h-4 text-[#8A8A92] group-hover:text-[#F5C542]" />
                  </button>
                </div>
              </div>

              <div className="mt-4 pt-3 border-t border-[#343438] flex items-center justify-between text-[11px] text-[#A3A3A3]">
                <span>Station: {dashData?.station?.station_name || 'Central Command'}</span>
                <span className="text-[#10B981] flex items-center gap-1">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#10B981]" />
                  KMS Active
                </span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* View: CASES / FIR TAB */}
      {activeTab === 'cases' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-bold text-[#F5F5F5]">All Registered Cases / FIRs</h3>
              <p className="text-xs text-[#A3A3A3]">Investigation case files and incident logs under jurisdiction</p>
            </div>
            <button
              onClick={() => setCreateCaseModal(true)}
              className="btn-yellow text-xs h-8 px-3"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Register New FIR</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>FIR No.</th>
                  <th>Title / Crime</th>
                  <th>Location</th>
                  <th>Date</th>
                  <th>Status</th>
                  <th className="text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {crimesList.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-center py-8 text-xs text-[#8A8A92]">
                      No cases found for this station.
                    </td>
                  </tr>
                ) : (
                  crimesList.map((c: any) => (
                    <tr
                      key={c.crime_id}
                      className="hover:bg-[#222225] transition-colors cursor-pointer group"
                      onClick={() => setSelectedCaseDetail(c)}
                    >
                      <td className="font-mono text-[11px] text-[var(--text-caption)]">
                        {c.fir_no || `FIR-${c.crime_id}`}
                      </td>
                      <td className="font-medium text-[12.5px] text-[#F5F5F5]">{c.crime_type}</td>
                      <td className="text-xs text-[#A3A3A3]">{c.venue_city || c.venue_place || 'Station Area'}</td>
                      <td className="text-[11px] font-mono text-[var(--text-caption)]">{c.date_of_crime || '—'}</td>
                      <td><StatusBadge status={c.status || 'Active'} /></td>
                      <td className="text-right">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedCaseDetail(c);
                          }}
                          className="btn-row-outline"
                          title="View Case File"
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
      )}

      {/* View: SEIZED EVIDENCE ITEMS TAB */}
      {activeTab === 'evidence' && (
        <div className="space-y-6">
          {/* Header Row */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-xl font-bold text-[#F5F5F5]">Seized Evidence Items</h3>
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-[#F5C542]/10 text-[#F5C542] border border-[#F5C542]/30">
                  <Shield className="w-3 h-3" />
                  SHA-256 BASELINE
                </span>
              </div>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Physical exhibits and digital forensically acquired artifacts with cryptographically verifiable integrity baselines
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                onClick={fetchEvidence}
                disabled={evidenceLoading}
                className="btn-secondary text-xs h-9 px-3 flex items-center gap-1.5"
                title="Refresh evidence inventory"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${evidenceLoading ? 'animate-spin' : ''}`} />
                <span className="hidden sm:inline">Refresh</span>
              </button>
              <button
                onClick={() => {
                  setRegisterEvidenceModal(true);
                  setRegisterError('');
                  setRegisterSuccess('');
                  setRegisterFieldErrors({});
                }}
                className="btn-yellow text-xs h-9 px-4 flex items-center gap-2 shadow-lg shadow-[#F5C542]/10"
              >
                <Plus className="w-4 h-4" />
                <span>Register New Evidence</span>
              </button>
            </div>
          </div>

          {/* 4 Summary Metrics Cards */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 sm:gap-4">
            {/* 1. Total Evidence Items */}
            <div className="ciphora-card p-4 relative overflow-hidden group hover:border-[#F5C542]/40 transition-colors">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A3A3A3]">Total Evidence Items</span>
                <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542]">
                  <FileText className="w-4 h-4" />
                </div>
              </div>
              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] font-mono">
                  {evidenceMetrics.total_items}
                </span>
                <span className="text-[11px] text-[#A3A3A3]">Registered Exhibits</span>
              </div>
            </div>

            {/* 2. Physical Evidence */}
            <div className="ciphora-card p-4 relative overflow-hidden group hover:border-[#F5C542]/40 transition-colors">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A3A3A3]">Physical Evidence</span>
                <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542]">
                  <Shield className="w-4 h-4" />
                </div>
              </div>
              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] font-mono">
                  {evidenceMetrics.physical_count}
                </span>
                <span className="text-[11px] text-[#A3A3A3]">Physical Exhibits</span>
              </div>
            </div>

            {/* 3. Digital Evidence */}
            <div className="ciphora-card p-4 relative overflow-hidden group hover:border-[#F5C542]/40 transition-colors">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A3A3A3]">Digital Evidence</span>
                <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542]">
                  <HardDrive className="w-4 h-4" />
                </div>
              </div>
              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] font-mono">
                  {evidenceMetrics.digital_count}
                </span>
                <span className="text-[11px] text-[#A3A3A3]">Digital Baselines</span>
              </div>
            </div>

            {/* 4. Pending Transfers */}
            <div className="ciphora-card p-4 relative overflow-hidden group hover:border-[#F5C542]/40 transition-colors">
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#A3A3A3]">Pending Transfers</span>
                <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542]">
                  <ArrowRightLeft className="w-4 h-4" />
                </div>
              </div>
              <div className="mt-3 flex items-baseline gap-2">
                <span className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] font-mono">
                  {evidenceMetrics.pending_transfers}
                </span>
                <span className="text-[11px] text-[#A3A3A3]">In-Transit Handshakes</span>
              </div>
            </div>
          </div>

          {/* Search & Filter Toolbar */}
          <div className="ciphora-card p-3 sm:p-4 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
            <div className="relative flex-1">
              <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-[#A3A3A3] z-10 pointer-events-none" />
              <input
                type="text"
                placeholder="Search by Evidence ID (EV-0050), Exhibit Name, FIR Number, or SHA-256 hash..."
                value={evidenceSearch}
                onChange={(e) => setEvidenceSearch(e.target.value)}
                style={{ paddingLeft: '2.75rem' }}
                className="input-field text-xs h-10 pl-11 pr-3 w-full rounded-xl"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {/* Type Filter */}
              <div className="flex items-center bg-[#101012] border border-[#343438] rounded-xl p-0.5 h-10">
                {(['ALL', 'PHYSICAL', 'DIGITAL'] as const).map((t) => (
                  <button
                    key={t}
                    onClick={() => setEvidenceTypeFilter(t)}
                    className={`h-8 px-3 text-[11px] font-medium rounded-lg transition-all ${
                      evidenceTypeFilter === t
                        ? 'bg-[#F5C542] text-[#0B0B0D] font-bold shadow-sm'
                        : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                    }`}
                  >
                    {t === 'ALL' ? 'All Types' : t === 'PHYSICAL' ? 'Physical' : 'Digital'}
                  </button>
                ))}
              </div>

              {/* Case FIR Filter */}
              <select
                value={evidenceFirFilter}
                onChange={(e) => setEvidenceFirFilter(e.target.value)}
                aria-label="Filter evidence by Case FIR"
                className="input-field text-xs h-10 px-3 min-w-[150px] rounded-xl"
              >
                <option value="ALL">All Case FIRs</option>
                {uniqueFirs.map((fir: string) => (
                  <option key={fir} value={fir}>{fir}</option>
                ))}
              </select>
            </div>
          </div>

          {/* Evidence Table or Clean Empty State */}
          {evidenceLoading && evidenceList.length === 0 ? (
            <div className="ciphora-card p-12 flex flex-col items-center justify-center space-y-3">
              <Loader2 className="w-6 h-6 animate-spin text-[#F5C542]" />
              <p className="text-xs text-[#A3A3A3]">Loading verified evidence records from repository...</p>
            </div>
          ) : evidenceList.length === 0 ? (
            /* Clean Empty State when no evidence has been registered yet */
            <div className="ciphora-card p-10 sm:p-14 flex flex-col items-center justify-center text-center space-y-4 border-dashed border-[#343438]">
              <div className="w-16 h-16 rounded-2xl bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542] shadow-inner">
                <FileText className="w-8 h-8" />
              </div>
              <div className="space-y-1.5 max-w-md">
                <h4 className="text-base font-bold text-[#F5F5F5]">No Evidence Items Registered Yet</h4>
                <p className="text-xs text-[#A3A3A3] leading-relaxed">
                  Physical and digital forensic exhibits can be seized, registered, and linked directly to active Case FIRs. 
                  Once registered, a cryptographic SHA-256 integrity baseline is generated, initiating the immutable chain of custody ledger.
                </p>
              </div>
              <button
                onClick={() => {
                  setRegisterEvidenceModal(true);
                  setRegisterError('');
                  setRegisterSuccess('');
                  setRegisterFieldErrors({});
                }}
                className="btn-yellow text-xs h-9 px-5 flex items-center gap-2 shadow-lg shadow-[#F5C542]/10"
              >
                <Plus className="w-4 h-4" />
                <span>Register New Evidence</span>
              </button>
            </div>
          ) : filteredEvidence.length === 0 ? (
            /* Filter produced 0 matches */
            <div className="ciphora-card p-8 text-center text-xs text-[#A3A3A3] space-y-2">
              <p>No evidence items match your active search and filter criteria.</p>
              <button
                onClick={() => {
                  setEvidenceSearch('');
                  setEvidenceTypeFilter('ALL');
                  setEvidenceFirFilter('ALL');
                }}
                className="btn-secondary text-[11px] h-7 px-3 inline-flex items-center gap-1 text-[#F5C542]"
              >
                Clear Filters
              </button>
            </div>
          ) : (
            /* Evidence Table */
            <div className="ciphora-card overflow-hidden">
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Exhibit ID</th>
                      <th>Evidence / Label</th>
                      <th>Case FIR</th>
                      <th>Type</th>
                      <th>Seizure Date</th>
                      <th>SHA-256 Baseline</th>
                      <th>Custody Status</th>
                      <th className="text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredEvidence.map((item: any) => (
                      <tr key={item.report_id} className="hover:bg-[#222225] transition-colors">
                        {/* ID */}
                        <td className="font-mono text-[11px] font-semibold text-[var(--gold)]">
                          {formatEvidenceId(item.report_id)}
                        </td>

                        {/* Name & snippet */}
                        <td>
                          <div className="space-y-1 leading-tight">
                            <p className="text-[12.5px] font-medium text-[#F5F5F5]">{item.evidence_name}</p>
                            <p className="text-[11px] text-[var(--text-caption)] line-clamp-1 max-w-[200px]">
                              {item.condition || item.description || 'Exhibit sealed in evidence repository'}
                            </p>
                          </div>
                        </td>

                        {/* FIR */}
                        <td>
                          <div className="space-y-1 leading-tight">
                            <span className="text-[11px] font-mono text-[var(--text-caption)] block">
                              {item.fir_no}
                            </span>
                            <p className="text-[11px] text-[#A3A3A3] line-clamp-1 max-w-[140px]">
                              {item.crime_type}
                            </p>
                          </div>
                        </td>

                        {/* Type */}
                        <td>
                          <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-caption)]">
                            {item.evidence_type === 'digital' ? (
                              <HardDrive className="w-3 h-3 shrink-0" />
                            ) : (
                              <Shield className="w-3 h-3 shrink-0" />
                            )}
                            <span>{item.evidence_type === 'digital' ? 'Digital' : 'Physical'}</span>
                          </span>
                        </td>

                        {/* Seizure Date */}
                        <td className="text-[11px] font-mono text-[var(--text-caption)] whitespace-nowrap">
                          {item.created_at ? item.created_at.split('T')[0] : '—'}
                        </td>

                        {/* SHA-256 Baseline Hash with Copy action */}
                        <td>
                          {item.sha256_hash ? (
                            <div className="flex items-center gap-1">
                              <span
                                className="font-mono text-[11px] text-[var(--text-hash)] cursor-help"
                                title={item.sha256_hash}
                              >
                                {item.sha256_hash.slice(0, 6)}...{item.sha256_hash.slice(-4)}
                              </span>
                              <button
                                onClick={() => handleCopyHash(item.sha256_hash, item.report_id)}
                                className="p-1 rounded hover:bg-[#222225] text-[var(--text-caption)] hover:text-[#CFC9BB] transition-colors"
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
                            <span className="text-[11px] text-[var(--text-caption)] italic">Calculating...</span>
                          )}
                        </td>

                        {/* Custody Status */}
                        <td>
                          <div className="space-y-1 leading-tight">
                            {item.is_pending_transfer ? (
                              <StatusBadge label="Pending transfer" variant="idle" />
                            ) : item.canonical_custody_status === 'Returned to Police' ? (
                              <StatusBadge label="Returned" variant="moved" title="Returned to Police" />
                            ) : item.custody_status?.includes('Station') ? (
                              <StatusBadge label="In station custody" variant="active" />
                            ) : (
                              <StatusBadge status={item.custody_status} />
                            )}
                            {item.examination_status && item.examination_status !== 'Not Started' && (
                              <p className="text-[11px] text-[var(--text-caption)]">
                                Exam: {item.examination_status}
                              </p>
                            )}
                          </div>
                        </td>

                        {/* Actions */}
                        <td className="text-right whitespace-nowrap">
                          <div className="flex items-center justify-end gap-1">
                            {/* View Details */}
                            <button
                              onClick={() => openEvidenceDetails(item)}
                              className="btn-secondary text-[11px] h-7 px-2.5 flex items-center gap-1"
                              title="View exhibit details and custody timeline"
                            >
                              <Eye className="w-3 h-3 text-[#F5C542]" />
                              <span>Details</span>
                            </button>

                            {/* Initiate Transfer Handshake */}
                            <button
                              onClick={() => {
                                setSelectedHandshakeReport({ id: item.report_id, name: item.evidence_name });
                                setHandshakeModalOpen(true);
                              }}
                              className="btn-secondary text-[11px] h-7 px-2.5 flex items-center gap-1 text-[#F5C542] hover:border-[#F5C542]"
                              title="Initiate dual-authorization custody handshake"
                            >
                              <ArrowRightLeft className="w-3 h-3" />
                              <span className="hidden md:inline">Transfer</span>
                            </button>

                            {/* Download Exhibit File */}
                            <button
                              onClick={() => handleDownloadFile(item.report_id, item.file_name)}
                              className="btn-secondary text-[11px] h-7 px-2 flex items-center text-[#A3A3A3] hover:text-[#F5F5F5]"
                              title="Download verified exhibit file or baseline manifest"
                            >
                              <Download className="w-3 h-3" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* View: CUSTODY TRANSFER TAB */}
      {activeTab === 'custody' && (
        <div className="space-y-5">
          {/* Header Card */}
          <div className="ciphora-card p-5 sm:p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-lg bg-[#222225] border border-[#343438] flex items-center justify-center text-[#F5C542]">
                  <ArrowRightLeft className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5]">Dual-Authorization Custody Transfers</h3>
                  <p className="text-xs text-[#A3A3A3]">
                    Inter-agency evidence transfer handshakes with pre/post-flight SHA-256 cryptographic verification
                  </p>
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2.5 flex-wrap">
              <button
                onClick={() => {
                  setHandshakeMode('acknowledge');
                  setSelectedHandshakeReport(null);
                  setHandshakeModalOpen(true);
                }}
                className="btn-secondary text-xs h-9 px-3.5 flex items-center gap-2"
              >
                <ShieldCheck className="w-4 h-4 text-emerald-400" />
                <span>Receive Evidence</span>
              </button>
              <button
                onClick={() => {
                  setHandshakeMode('initiate');
                  setSelectedHandshakeReport(null);
                  setHandshakeModalOpen(true);
                }}
                className="btn-yellow text-xs h-9 px-4 flex items-center gap-2 shadow-lg shadow-[#F5C542]/10"
              >
                <Plus className="w-4 h-4" />
                <span>Initiate Transfer</span>
              </button>
              <button
                onClick={fetchTransfers}
                disabled={transfersLoading}
                className="btn-secondary text-xs h-9 w-9 p-0 flex items-center justify-center"
                title="Refresh Transfers"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${transfersLoading ? 'animate-spin text-[#F5C542]' : ''}`} />
              </button>
            </div>
          </div>

          {/* KPI Summary Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 sm:gap-4">
            <div className="ciphora-card p-4 space-y-1">
              <span className="text-[11px] font-semibold text-[#A3A3A3] uppercase tracking-wider">Total Handshakes</span>
              <p className="text-2xl font-bold font-mono text-[#F5F5F5]">{transfers.length}</p>
              <span className="text-[10px] text-[#A3A3A3]">All recorded transfers</span>
            </div>
            <div className="ciphora-card p-4 space-y-1 border-[#F5C542]/30 bg-[#F5C542]/5">
              <span className="text-[11px] font-semibold text-[#F5C542] uppercase tracking-wider flex items-center gap-1.5">
                <Clock className="w-3.5 h-3.5" />
                Awaiting Receipt
              </span>
              <p className="text-2xl font-bold font-mono text-[#F5C542]">
                {transfers.filter(t => t.status === 'PENDING').length}
              </p>
              <span className="text-[10px] text-[#F5C542]/80">Active in transit</span>
            </div>
            <div className="ciphora-card p-4 space-y-1">
              <span className="text-[11px] font-semibold text-emerald-400 uppercase tracking-wider flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5" />
                Accepted Custody
              </span>
              <p className="text-2xl font-bold font-mono text-emerald-400">
                {transfers.filter(t => t.status === 'ACCEPTED' || t.status === 'COMPLETED').length}
              </p>
              <span className="text-[10px] text-[#A3A3A3]">Verified & in station</span>
            </div>
            <div className="ciphora-card p-4 space-y-1">
              <span className="text-[11px] font-semibold text-[#EF4444] uppercase tracking-wider flex items-center gap-1.5">
                <Ban className="w-3.5 h-3.5" />
                Rejected / Cancelled
              </span>
              <p className="text-2xl font-bold font-mono text-[#EF4444]">
                {transfers.filter(t => t.status === 'REJECTED' || t.status === 'CANCELLED').length}
              </p>
              <span className="text-[10px] text-[#A3A3A3]">Terminal declines</span>
            </div>
          </div>

          {/* Filter & Subcategory Toolbar */}
          <div className="ciphora-card p-3 sm:p-4 flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
            <div className="flex items-center gap-2 flex-wrap">
              <div className="flex items-center bg-[#101012] border border-[#343438] rounded-lg p-0.5">
                {[
                  { id: 'outbound', label: 'Outbound Dispatches', count: transfers.filter(t => t.is_sender || t.source_custodian_id === user.login_id || t.initiated_by_id === user.login_id).length },
                  { id: 'incoming', label: 'Incoming Awaiting Receipt', count: transfers.filter(t => t.status === 'PENDING' && !t.is_sender && t.source_custodian_id !== user.login_id && t.initiated_by_id !== user.login_id).length },
                  { id: 'all', label: 'All Transfers', count: transfers.length }
                ].map(cat => (
                  <button
                    key={cat.id}
                    onClick={() => setCustodyCategory(cat.id as any)}
                    className={`px-3 py-1.5 text-[11px] font-medium rounded-md transition-all flex items-center gap-1.5 ${
                      custodyCategory === cat.id
                        ? 'bg-[#F5C542] text-[#0B0B0D] font-bold shadow-sm'
                        : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                    }`}
                  >
                    <span>{cat.label}</span>
                    <span className={`text-[10px] px-1.5 py-0.2 rounded-full font-mono ${
                      custodyCategory === cat.id ? 'bg-black/20 text-[#0B0B0D]' : 'bg-[#222225] text-[#A3A3A3]'
                    }`}>
                      {cat.count}
                    </span>
                  </button>
                ))}
              </div>

              <select
                value={custodyStatusFilter}
                onChange={(e) => setCustodyStatusFilter(e.target.value as any)}
                aria-label="Filter transfers by status"
                className="input-field text-xs h-10 px-3 min-w-[140px] rounded-xl"
              >
                <option value="ALL">All Statuses</option>
                <option value="PENDING">PENDING</option>
                <option value="ACCEPTED">ACCEPTED</option>
                <option value="REJECTED">REJECTED</option>
                <option value="CANCELLED">CANCELLED</option>
                <option value="EXPIRED">EXPIRED</option>
              </select>
            </div>

            <div className="relative min-w-[240px]">
              <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-[#A3A3A3] z-10 pointer-events-none" />
              <input
                type="text"
                placeholder="Search by Exhibit ID, Code, FIR..."
                value={custodySearch}
                onChange={(e) => setCustodySearch(e.target.value)}
                style={{ paddingLeft: '2.75rem' }}
                className="input-field text-xs h-10 pl-11 pr-3 w-full rounded-xl"
              />
            </div>
          </div>

          {/* Transfers Table */}
          {transfersLoading && transfers.length === 0 ? (
            <div className="ciphora-card p-12 flex flex-col items-center justify-center space-y-3">
              <Loader2 className="w-6 h-6 animate-spin text-[#F5C542]" />
              <p className="text-xs text-[#A3A3A3]">Loading custody transfers ledger...</p>
            </div>
          ) : (
            <div className="ciphora-card overflow-hidden">
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Exhibit ID</th>
                      <th>Evidence / Title</th>
                      <th>Case FIR</th>
                      <th>Transfer Code</th>
                      <th>Origin & Destination</th>
                      <th>Timestamp / Expiry</th>
                      <th>Status</th>
                      <th className="text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {transfers
                      .filter(t => {
                        const isSender = t.is_sender || t.source_custodian_id === user.login_id || t.initiated_by_id === user.login_id;
                        if (custodyCategory === 'incoming') {
                          if (isSender || t.status !== 'PENDING') return false;
                        } else if (custodyCategory === 'outbound') {
                          if (!isSender) return false;
                        }
                        if (custodyStatusFilter !== 'ALL' && t.status !== custodyStatusFilter) {
                          return false;
                        }
                        if (custodySearch.trim()) {
                          const q = custodySearch.toLowerCase().trim();
                          const matchId = formatEvidenceId(t.report_id).toLowerCase().includes(q);
                          const matchCode = (t.transfer_code || '').toLowerCase().includes(q);
                          const matchFir = (t.fir_no || '').toLowerCase().includes(q);
                          const matchEv = (t.evidence_name || '').toLowerCase().includes(q);
                          const matchFrom = (t.source_agency_name || t.source_custodian_name || '').toLowerCase().includes(q);
                          const matchTo = (t.destination_agency_name || '').toLowerCase().includes(q);
                          if (!matchId && !matchCode && !matchFir && !matchEv && !matchFrom && !matchTo) return false;
                        }
                        return true;
                      })
                      .map(t => {
                        const isPending = t.status === 'PENDING';

                        return (
                          <tr key={t.transfer_id} className="hover:bg-[#222225] transition-colors">
                            <td className="font-mono text-[11px] font-semibold text-[var(--gold)]">
                              {formatEvidenceId(t.report_id)}
                            </td>
                            <td>
                              <div className="space-y-1 leading-tight max-w-[180px]">
                                <p className="text-[12.5px] font-medium text-[#F5F5F5] truncate" title={t.evidence_name || `Exhibit ${formatEvidenceId(t.report_id)}`}>
                                  {t.evidence_name || `Exhibit ${formatEvidenceId(t.report_id)}`}
                                </p>
                                <p className="text-[11px] text-[var(--text-caption)] line-clamp-1" title={t.notes || 'Forensic custody transit'}>
                                  {t.notes || 'Forensic custody transit'}
                                </p>
                              </div>
                            </td>
                            <td>
                              {t.fir_no ? (
                                <span className="text-[11px] font-mono text-[var(--text-caption)]">
                                  {t.fir_no}
                                </span>
                              ) : (
                                <span className="text-[11px] text-[var(--text-caption)]">—</span>
                              )}
                            </td>
                            <td>
                              <div className="flex items-center gap-1.5 font-mono text-[11px]">
                                <span className="text-[var(--text-hash)]" title={`Transfer Reference: ${t.transfer_code}`}>{t.transfer_code}</span>
                                <button
                                  onClick={() => {
                                    navigator.clipboard.writeText(t.transfer_code);
                                    setCopiedTransferCode(t.transfer_code);
                                    setTimeout(() => setCopiedTransferCode(null), 2000);
                                  }}
                                  className="p-1 rounded hover:bg-[#222225] text-[var(--text-caption)] hover:text-[#CFC9BB] transition-colors"
                                  title="Copy Transfer Code"
                                >
                                  {copiedTransferCode === t.transfer_code ? (
                                    <Check className="w-3 h-3 text-[var(--gold)]" />
                                  ) : (
                                    <Copy className="w-3 h-3" />
                                  )}
                                </button>
                              </div>
                            </td>
                            <td>
                              <div className="text-[11px] space-y-1 leading-tight max-w-[200px]">
                                <div className="flex items-center gap-1 text-[var(--text-caption)]">
                                  <span>From:</span>
                                  <span className="text-[#CFC9BB] font-medium truncate" title={t.source_agency_name || t.source_custodian_name || `#${t.source_custodian_id}`}>
                                    {cleanCustodianLabel(t.source_agency_name || t.source_custodian_name) || `#${t.source_custodian_id}`}
                                  </span>
                                </div>
                                <div className="flex items-center gap-1 text-[var(--text-caption)]">
                                  <span>To:</span>
                                  <span className="text-[#CFC9BB] font-medium truncate" title={t.destination_agency_name || 'Open Station Custody'}>
                                    {cleanCustodianLabel(t.destination_agency_name) || 'Open Station Custody'}
                                  </span>
                                </div>
                              </div>
                            </td>
                            <td>
                              <div className="text-[11px] space-y-1 font-mono leading-tight">
                                <p className="text-[var(--text-caption)]">{new Date(t.initiated_at).toLocaleDateString()} {new Date(t.initiated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</p>
                                {isPending && (
                                  <p className="text-[11px] text-[var(--status-moved-fg)]">
                                    Expires: {new Date(t.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                  </p>
                                )}
                              </div>
                            </td>
                            <td>
                              <StatusBadge status={t.status} />
                            </td>
                            <td className="text-right">
                              <div className="flex items-center justify-end gap-1.5">
                                {isPending && (
                                  <>
                                    {(t.is_sender || t.source_custodian_id === user.login_id || t.initiated_by_id === user.login_id) ? (
                                      <>
                                        <button
                                          onClick={() => {
                                            setSelectedHandshakeReport({ id: t.report_id, name: t.evidence_name });
                                            setHandshakeMode('list');
                                            setHandshakeModalOpen(true);
                                          }}
                                          className="btn-secondary text-[11px] h-7 px-2 flex items-center gap-1 text-[#A3A3A3]"
                                          title="View Details"
                                        >
                                          <Eye className="w-3 h-3" />
                                          <span>Details</span>
                                        </button>
                                        <button
                                          onClick={() => {
                                            setActiveTransferAction(t);
                                            setTransferActionReason('');
                                            setActionError('');
                                            setCancelModalOpen(true);
                                          }}
                                          className="p-1.5 rounded-lg bg-[#222225] hover:bg-[#2A2A2E] text-[#A3A3A3] hover:text-[#F5F5F5] border border-[#343438] transition-colors"
                                          title="Cancel Transfer"
                                        >
                                          <X className="w-3 h-3" />
                                        </button>
                                      </>
                                    ) : (
                                      <>
                                        <button
                                          onClick={() => {
                                            setSelectedHandshakeReport({ id: t.report_id, name: t.evidence_name });
                                            setHandshakeMode('acknowledge');
                                            setHandshakeModalOpen(true);
                                          }}
                                          className="btn-yellow text-[11px] h-7 px-2.5 flex items-center gap-1"
                                          title="Acknowledge and claim custody"
                                        >
                                          <ShieldCheck className="w-3 h-3" />
                                          <span>Receive</span>
                                        </button>
                                        <button
                                          onClick={() => {
                                            setActiveTransferAction(t);
                                            setTransferActionReason('');
                                            setActionError('');
                                            setRejectModalOpen(true);
                                          }}
                                          className="p-1.5 rounded-lg bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/30 transition-colors"
                                          title="Reject Transfer"
                                        >
                                          <Ban className="w-3 h-3" />
                                        </button>
                                      </>
                                    )}
                                  </>
                                )}
                                {!isPending && (
                                  <button
                                    onClick={() => {
                                      setSelectedHandshakeReport({ id: t.report_id, name: t.evidence_name });
                                      setHandshakeMode('list');
                                      setHandshakeModalOpen(true);
                                    }}
                                    className="btn-secondary text-[11px] h-7 px-2 flex items-center gap-1 text-[#A3A3A3]"
                                  >
                                    <Eye className="w-3 h-3" />
                                    <span>Details</span>
                                  </button>
                                )}
                              </div>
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

      {activeTab === 'examinations' && <ForensicExaminationSection />}
      {activeTab === 'continuity' && <EvidenceContinuitySection />}
      {activeTab === 'medical-reports' && (
        <div className="space-y-4">
          {/* Unboxed Header */}
          <div className="space-y-0.5">
            <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
              POLICE
            </span>
            <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
              Received Medical Reports
            </h1>
            <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
              Immutable Hospital-forwarded medical forensic reports scoped strictly to your Police Station FIRs.
            </p>
          </div>

          {/* Single-row Compact Toolbar */}
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="text"
              aria-label="Search received medical reports"
              value={medicalReportSearch}
              onChange={(e) => setMedicalReportSearch(e.target.value)}
              placeholder="Search report ID, FIR or doctor"
              className="flex-1 min-w-[240px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
            />
            <select
              value={medicalReceiptFilter}
              onChange={(e) => setMedicalReceiptFilter(e.target.value as any)}
              aria-label="Filter medical reports by receipt status"
              className="w-full sm:w-auto h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
            >
              <option value="ALL">All Receipt States</option>
              <option value="PENDING_RECEIPT">Pending Receipt</option>
              <option value="RECEIVED">Received</option>
              <option value="REVIEWED">Reviewed</option>
            </select>
            <button
              type="button"
              onClick={fetchMedicalReports}
              disabled={medicalReportsLoading}
              className="ml-auto h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
            >
              {medicalReportsLoading ? 'Refreshing' : 'Refresh'}
            </button>
          </div>

          {medicalActionFeedback && (
            <div
              role="status"
              className={`px-3.5 py-2.5 rounded-lg border flex items-center justify-between gap-3 text-xs ${
                medicalActionFeedback.type === 'success'
                  ? 'bg-[#151518] border-[#2c2c31] text-[#E8DCC0]'
                  : 'bg-[#1C1011] border-[#E5484D]/40 text-[#E5484D]'
              }`}
            >
              <span>{medicalActionFeedback.message}</span>
              <button
                type="button"
                onClick={() => setMedicalActionFeedback(null)}
                className="h-7 px-2.5 rounded text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] whitespace-nowrap"
              >
                Dismiss
              </button>
            </div>
          )}

          {medicalReportsLoading && medicalReports.length === 0 ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center">
              <p className="text-xs text-[#a8a8b0]">Loading forwarded medical reports...</p>
            </div>
          ) : (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                  <thead>
                    <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Medical Report</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">FIR Number</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Hospital / Doctor</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Forwarded</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Status</th>
                      <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(() => {
                      const filtered = medicalReports.filter((r) => {
                        if (medicalReceiptFilter !== 'ALL' && r.receipt_status !== medicalReceiptFilter) return false;
                        if (medicalReportSearch.trim()) {
                          const q = medicalReportSearch.toLowerCase().trim();
                          const blob = [
                            r.report_ref,
                            r.fir_no,
                            r.exhibit_id,
                            r.evidence_name,
                            r.hospital_name,
                            r.doctor_name,
                          ]
                            .join(' ')
                            .toLowerCase();
                          if (!blob.includes(q)) return false;
                        }
                        return true;
                      });
                      if (filtered.length === 0) {
                        return (
                          <tr>
                            <td colSpan={7} className="text-center py-10 space-y-1">
                              <p className="text-[13px] font-medium text-[#F5F5F5]">No forwarded medical reports found for your FIRs.</p>
                              <p className="text-xs text-[#a8a8b0]">
                                Medical examination reports reviewed and forwarded by an authorized Hospital will appear here.
                              </p>
                            </td>
                          </tr>
                        );
                      }
                      return filtered.map((rep) => {
                        const rStatus = String(rep.receipt_status || 'PENDING_RECEIPT').toUpperCase();
                        const receiptVariant = rStatus === 'REVIEWED' ? 'done' : rStatus === 'RECEIVED' ? 'active' : 'idle';
                        const receiptLabel = rStatus === 'REVIEWED' ? 'Reviewed' : rStatus === 'RECEIVED' ? 'Received' : 'Pending receipt';
                        const formattedDoctor = String(rep.doctor_name || '').trim().toLowerCase().startsWith('dr.')
                          ? rep.doctor_name
                          : `Dr. ${String(rep.doctor_name || 'Medical Officer').replace(/^doctor\s+/i, '').replace(/^\w/, (c) => c.toUpperCase())}`;

                        return (
                          <tr key={`${rep.allocated_report_id}-${rep.examination_id}`} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight">
                                <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap block">
                                  {rep.report_ref}
                                </span>
                                <span className="text-[11.5px] font-mono text-[#a8a8b0] whitespace-nowrap block">
                                  v{rep.report_version || 1} · {rep.is_signed ? 'Signed' : 'Unsigned'}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                              {rep.fir_no}
                            </td>
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight max-w-[200px]">
                                <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap block">{rep.exhibit_id}</span>
                                <span className="text-[13px] font-medium text-[#F5F5F5] truncate block" title={rep.evidence_name}>
                                  {rep.evidence_name}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight">
                                <p className="text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap">{formattedDoctor}</p>
                                <p className="text-[11.5px] text-[#a8a8b0] whitespace-nowrap">
                                  {rep.hospital_name}{rep.doctor_department ? ` · ${rep.doctor_department}` : ''}
                                </p>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle font-mono text-xs text-[#a8a8b0] whitespace-nowrap">
                              {rep.forwarded_date ? new Date(rep.forwarded_date).toLocaleString() : '—'}
                            </td>
                            <td className="px-4 py-3 align-middle whitespace-nowrap">
                              <div className="inline-flex items-center gap-1.5">
                                <StatusBadge
                                  label={rep.report_status === 'ACKNOWLEDGED' ? 'Hospital verified' : String(rep.report_status || 'Verified')}
                                  variant="done"
                                />
                                <StatusBadge label={receiptLabel} variant={receiptVariant} />
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                {rStatus === 'PENDING_RECEIPT' ? (
                                  <button
                                    type="button"
                                    disabled={medicalActionLoading}
                                    onClick={() => handleMarkMedicalReportReceived(rep)}
                                    className="h-8 px-3 rounded-md bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-semibold whitespace-nowrap disabled:opacity-50"
                                    title="Confirm Police receipt of forwarded medical report"
                                  >
                                    Mark as Received
                                  </button>
                                ) : rStatus === 'RECEIVED' ? (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setReviewMedicalReportModal(rep);
                                      setPoliceReviewNotes('');
                                      setMedicalModalError('');
                                    }}
                                    className="h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap"
                                    title="Record Police investigation review notes"
                                  >
                                    Review Report
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => setSelectedMedicalReport(rep)}
                                    className="h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap"
                                    title="View full immutable medical report"
                                  >
                                    View Report
                                  </button>
                                )}
                                <button
                                  type="button"
                                  aria-label={`More actions for ${rep.report_ref}`}
                                  aria-haspopup="menu"
                                  aria-expanded={medicalMoreMenu?.rep.allocated_report_id === rep.allocated_report_id}
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    if (medicalMoreMenu?.rep.allocated_report_id === rep.allocated_report_id) {
                                      setMedicalMoreMenu(null);
                                      return;
                                    }
                                    const rect = e.currentTarget.getBoundingClientRect();
                                    const openUp = window.innerHeight - rect.bottom < 160;
                                    setMedicalMoreMenu({
                                      rep,
                                      top: openUp ? rect.top - 6 : rect.bottom + 6,
                                      right: Math.max(12, window.innerWidth - rect.right),
                                      openUp,
                                    });
                                  }}
                                  className="h-8 w-8 rounded-md border border-[#2c2c31] bg-transparent hover:bg-[#1E1E22] text-sm leading-none font-semibold text-[#a8a8b0] hover:text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
                                >
                                  ⋯
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      });
                    })()}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {medicalMoreMenu &&
            createPortal(
              <div
                ref={medicalMoreRef}
                role="menu"
                aria-label={`Actions for ${medicalMoreMenu.rep.report_ref}`}
                style={{
                  position: 'fixed',
                  top: medicalMoreMenu.top,
                  right: medicalMoreMenu.right,
                  transform: medicalMoreMenu.openUp ? 'translateY(-100%)' : 'none',
                }}
                className="z-[90] rounded-lg bg-[#151518] border border-[#2c2c31] shadow-2xl py-1 text-xs min-w-[196px]"
              >
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    const target = medicalMoreMenu.rep;
                    setMedicalMoreMenu(null);
                    setSelectedMedicalReport(target);
                  }}
                  className="w-full h-8 text-left px-3 text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                >
                  View Report
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    const target = medicalMoreMenu.rep;
                    setMedicalMoreMenu(null);
                    handleDownloadMedicalReportCopy(target);
                  }}
                  className="w-full h-8 text-left px-3 text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                >
                  Download Authorized Copy
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    const target = medicalMoreMenu.rep;
                    setMedicalMoreMenu(null);
                    setForwardingHistoryModalReport(target);
                  }}
                  className="w-full h-8 text-left px-3 text-[#a8a8b0] hover:bg-[#1E1E22] hover:text-[#F5F5F5] whitespace-nowrap"
                >
                  View Forwarding History
                </button>
              </div>,
              document.body
            )}
        </div>
      )}
      {activeTab === 'reports' && (
        <div className="space-y-4">
          <div className="space-y-0.5">
            <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
              POLICE
            </span>
            <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
              Forensic Examination Reports
            </h1>
            <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
              Completed laboratory analysis reports with SHA-256 baseline verification and Ed25519 cryptographic attestation.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="text"
              aria-label="Search forensic examination reports"
              value={forensicReportSearch}
              onChange={(e) => setForensicReportSearch(e.target.value)}
              placeholder="Search report ID, FIR, exhibit or laboratory"
              className="flex-1 min-w-[240px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
            />
            <select
              value={forensicReportFilter}
              onChange={(e) => setForensicReportFilter(e.target.value as any)}
              aria-label="Filter reports by cryptographic verification"
              className="w-full sm:w-auto h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
            >
              <option value="ALL">All Completed Reports</option>
              <option value="SIGNED">Cryptographically Signed</option>
              <option value="VERIFIED">SHA-256 Baseline Matched</option>
            </select>
            <button
              type="button"
              onClick={fetchForensicReports}
              disabled={forensicReportsLoading}
              className="ml-auto h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
            >
              {forensicReportsLoading ? 'Refreshing' : 'Refresh'}
            </button>
          </div>

          {forensicReportFeedback && (
            <div
              role="status"
              className={`px-3.5 py-2.5 rounded-lg border flex items-center justify-between gap-3 text-xs ${
                forensicReportFeedback.type === 'success'
                  ? 'bg-[#151518] border-[#2c2c31] text-[#E8DCC0]'
                  : 'bg-[#1C1011] border-[#E5484D]/40 text-[#E5484D]'
              }`}
            >
              <span>{forensicReportFeedback.message}</span>
              <button
                type="button"
                onClick={() => setForensicReportFeedback(null)}
                className="h-7 px-2.5 rounded text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] whitespace-nowrap"
              >
                Dismiss
              </button>
            </div>
          )}

          {forensicReportsError && !forensicReportsLoading ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center space-y-3">
              <p className="text-sm font-medium text-[#E5484D]">{forensicReportsError}</p>
              <button
                type="button"
                onClick={fetchForensicReports}
                className="h-8 px-3.5 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22]"
              >
                Retry
              </button>
            </div>
          ) : forensicReportsLoading && forensicReports.length === 0 ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center">
              <p className="text-xs text-[#a8a8b0]">Loading completed forensic examination reports...</p>
            </div>
          ) : (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                  <thead>
                    <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Report ID</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">FIR Number</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Laboratory / Examiner</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Completed</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Verification</th>
                      <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(() => {
                      const filtered = forensicReports.filter((rep) => {
                        const isSigned = Boolean(rep.signature_hex);
                        const hasBaselineMatch = Boolean(
                          rep.input_sha256 &&
                          rep.baseline_sha256 &&
                          String(rep.input_sha256).toLowerCase() === String(rep.baseline_sha256).toLowerCase()
                        );
                        if (forensicReportFilter === 'SIGNED' && !isSigned) return false;
                        if (forensicReportFilter === 'VERIFIED' && !hasBaselineMatch) return false;
                        if (forensicReportSearch.trim()) {
                          const q = forensicReportSearch.toLowerCase().trim();
                          const blob = [
                            rep.examination_id,
                            rep.fir_no,
                            rep.exhibit_id,
                            rep.evidence_name,
                            rep.agency_name,
                            rep.examiner_name,
                            rep.tool_name,
                            rep.category,
                            rep.findings,
                          ]
                            .join(' ')
                            .toLowerCase();
                          if (!blob.includes(q)) return false;
                        }
                        return true;
                      });

                      if (filtered.length === 0) {
                        return (
                          <tr>
                            <td colSpan={7} className="text-center py-10 space-y-1">
                              <p className="text-[13px] font-medium text-[#F5F5F5]">No completed forensic examination reports found.</p>
                              <p className="text-xs text-[#a8a8b0]">
                                Completed laboratory examinations linked to your Police Station FIRs will appear here once finalized.
                              </p>
                            </td>
                          </tr>
                        );
                      }

                      return filtered.map((rep) => {
                        const isSigned = Boolean(rep.signature_hex);
                        const hasBothHashes = Boolean(rep.input_sha256 && rep.baseline_sha256);
                        const baselineMatches = hasBothHashes &&
                          String(rep.input_sha256).toLowerCase() === String(rep.baseline_sha256).toLowerCase();
                        const baselineMismatch = hasBothHashes && !baselineMatches;

                        return (
                          <tr
                            key={rep.examination_id}
                            className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors"
                          >
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight">
                                <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap block">
                                  {rep.examination_id}
                                </span>
                                <span className="text-[11.5px] text-[#a8a8b0] whitespace-nowrap block">
                                  {rep.category || 'Forensic Analysis'}{rep.tool_name ? ` · ${rep.tool_name}` : ''}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                              {rep.fir_no || '—'}
                            </td>
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight max-w-[210px]">
                                <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap block">
                                  {rep.exhibit_id || formatEvidenceId(rep.report_id)}
                                </span>
                                <span className="text-[13px] font-medium text-[#F5F5F5] truncate block" title={rep.evidence_name || rep.evidence_file_name}>
                                  {rep.evidence_name || rep.evidence_file_name || 'Forensic Exhibit'}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight">
                                <p className="text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap">{rep.agency_name || 'Forensic Laboratory'}</p>
                                <p className="text-[11.5px] text-[#a8a8b0] whitespace-nowrap">{rep.examiner_name || 'Certified Examiner'}</p>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle font-mono text-xs text-[#a8a8b0] whitespace-nowrap">
                              {(rep.completed_at || rep.started_at)
                                ? new Date(rep.completed_at || rep.started_at).toLocaleString()
                                : '—'}
                            </td>
                            <td className="px-4 py-3 align-middle whitespace-nowrap">
                              <div className="space-y-1">
                                <StatusBadge
                                  label={isSigned ? 'Ed25519 Signed' : 'Completed'}
                                  variant={isSigned ? 'done' : 'active'}
                                  title={rep.signing_key_id ? `Signing key: ${rep.signing_key_id}` : 'Examination completed'}
                                />
                                <span
                                  className={`block text-[11px] font-mono ${
                                    baselineMismatch
                                      ? 'text-[#E5484D]'
                                      : baselineMatches
                                      ? 'text-[#34D399]'
                                      : 'text-[#a8a8b0]'
                                  }`}
                                >
                                  {baselineMismatch
                                    ? 'SHA-256 baseline mismatch'
                                    : baselineMatches
                                    ? 'SHA-256 baseline verified'
                                    : 'SHA-256 baseline recorded'}
                                </span>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                              <div className="inline-flex items-center justify-end gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => setSelectedForensicReport(rep)}
                                  className="h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap"
                                >
                                  View Report
                                </button>
                                <button
                                  type="button"
                                  disabled={attestationDownloadingId === rep.examination_id}
                                  onClick={() => handleDownloadAttestation(rep.examination_id)}
                                  className="h-8 px-3 rounded-md border border-[#2c2c31] bg-transparent hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
                                  title="Download signed judicial attestation JSON"
                                >
                                  {attestationDownloadingId === rep.examination_id ? 'Downloading...' : 'Attestation'}
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      });
                    })()}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* REGISTER NEW EVIDENCE MODAL */}
      {registerEvidenceModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="ciphora-card w-full max-w-xl p-6 space-y-5 border border-[#343438] max-h-[90vh] overflow-y-auto custom-scrollbar">
            {/* Modal Header */}
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-base font-bold text-[#F5F5F5]">Register New Forensic Evidence</h3>
                  <span className="badge badge-outline border-[#F5C542]/30 text-[#F5C542] text-[10px] font-mono">
                    SHA-256
                  </span>
                </div>
                <p className="text-xs text-[#A3A3A3]">Establish cryptographic baseline and initialize chain-of-custody ledger</p>
              </div>
              <button
                onClick={() => setRegisterEvidenceModal(false)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Error / Success Feedback */}
            {registerError && (
              <div className="p-3 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/30 flex items-start gap-2.5 text-xs text-[#EF4444]">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{registerError}</span>
              </div>
            )}
            {registerSuccess && (
              <div className="p-3 rounded-lg bg-[#10B981]/15 border border-[#10B981]/30 flex items-start gap-2.5 text-xs text-[#10B981]">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{registerSuccess}</span>
              </div>
            )}

            <form onSubmit={handleRegisterEvidence} className="space-y-4">
              {/* Linked Case FIR Selection */}
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Linked Case FIR <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <select
                  value={evidenceForm.crime_id}
                  onChange={(e) => setEvidenceForm({ ...evidenceForm, crime_id: e.target.value })}
                  className={`input-field text-xs h-10 px-3 w-full rounded-xl ${registerFieldErrors.crime_id ? 'border-[#EF4444]' : ''}`}
                >
                  <option value="">Select an active Case FIR...</option>
                  {crimesList.map((c: any) => (
                    <option key={c.crime_id} value={String(c.crime_id)}>
                      {c.fir_no || `Case #${c.crime_id}`} — {c.crime_type} ({c.venue_city || 'Station Jurisdiction'})
                    </option>
                  ))}
                </select>
                {registerFieldErrors.crime_id && (
                  <p className="text-[11px] text-[#EF4444] mt-1">{registerFieldErrors.crime_id}</p>
                )}
              </div>

              {/* Evidence Type: Digital vs Physical */}
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Evidence Classification <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <div className="grid grid-cols-2 gap-3">
                  <button
                    type="button"
                    onClick={() => setEvidenceForm({ ...evidenceForm, evidence_type: 'digital' })}
                    className={`p-3 rounded-xl border flex items-center gap-3 transition-all ${
                      evidenceForm.evidence_type === 'digital'
                        ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542]'
                        : 'bg-[#101012] border-[#343438] text-[#A3A3A3] hover:border-[#F5C542]/40'
                    }`}
                  >
                    <HardDrive className="w-4 h-4 shrink-0" />
                    <div className="text-left">
                      <p className="text-xs font-bold text-[#F5F5F5]">Digital Evidence</p>
                      <p className="text-[10px] text-[#A3A3A3]">Disk image, packet dump, binary</p>
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => setEvidenceForm({ ...evidenceForm, evidence_type: 'physical' })}
                    className={`p-3 rounded-xl border flex items-center gap-3 transition-all ${
                      evidenceForm.evidence_type === 'physical'
                        ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542]'
                        : 'bg-[#101012] border-[#343438] text-[#A3A3A3] hover:border-[#F5C542]/40'
                    }`}
                  >
                    <Shield className="w-4 h-4 shrink-0" />
                    <div className="text-left">
                      <p className="text-xs font-bold text-[#F5F5F5]">Physical Evidence</p>
                      <p className="text-[10px] text-[#A3A3A3]">Exhibit, sample, sealed item</p>
                    </div>
                  </button>
                </div>
              </div>

              {/* Evidence Name / Label */}
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Evidence Name / Exhibit Label <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <input
                  type="text"
                  placeholder="e.g. Recovered Blood-Stained Shirt, iPhone 15 Pro, RAM Dump"
                  value={evidenceForm.evidence_name}
                  onChange={(e) => setEvidenceForm({ ...evidenceForm, evidence_name: e.target.value })}
                  className={`input-field text-xs h-10 px-3 w-full rounded-xl ${registerFieldErrors.evidence_name ? 'border-[#EF4444]' : ''}`}
                />
                {registerFieldErrors.evidence_name && (
                  <p className="text-[11px] text-[#EF4444] mt-1">{registerFieldErrors.evidence_name}</p>
                )}
              </div>

              {/* Seizure Date & Seizure Location in symmetrical 2 columns */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Seizure Date <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="date"
                    value={evidenceForm.seizure_date}
                    onChange={(e) => setEvidenceForm({ ...evidenceForm, seizure_date: e.target.value })}
                    className="input-field text-xs h-10 px-3 w-full rounded-xl"
                  />
                </div>

                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Seizure Location / Scene
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. Incident Scene, Highway 47"
                    value={evidenceForm.seizure_location}
                    onChange={(e) => setEvidenceForm({ ...evidenceForm, seizure_location: e.target.value })}
                    className="input-field text-xs h-10 px-3 w-full rounded-xl"
                  />
                </div>
              </div>

              {/* Seizing Officer & Condition in symmetrical 2 columns */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Seizing Officer / Badge ID
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. Officer Miller (Badge #4092)"
                    value={evidenceForm.officer_name}
                    onChange={(e) => setEvidenceForm({ ...evidenceForm, officer_name: e.target.value })}
                    className="input-field text-xs h-10 px-3 w-full rounded-xl"
                  />
                </div>

                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Condition at Seizure
                  </label>
                  <select
                    value={evidenceForm.condition}
                    onChange={(e) => setEvidenceForm({ ...evidenceForm, condition: e.target.value })}
                    className="input-field text-xs h-10 px-3 w-full rounded-xl"
                  >
                    <option value="Sealed & Intact">Sealed & Intact</option>
                    <option value="Sealed in Anti-Static Bag">Sealed in Anti-Static Bag</option>
                    <option value="Sealed in Tamper-Evident Bag">Sealed in Tamper-Evident Bag</option>
                    <option value="Liquid / Blood Stained">Liquid / Blood Stained</option>
                    <option value="Physically Damaged">Physically Damaged</option>
                    <option value="Hardware Encrypted">Hardware Encrypted</option>
                    <option value="Volatile State Captured">Volatile State Captured</option>
                  </select>
                </div>
              </div>

              {/* Evidence File Upload */}
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  {evidenceForm.evidence_type === 'digital' ? (
                    <>
                      Digital Evidence File <span className="text-[#EF4444] ml-1">*</span>
                    </>
                  ) : (
                    <>
                      Exhibit Attachment / Receipt Photo <span className="text-xs font-normal text-[#A3A3A3] ml-1">(Optional)</span>
                    </>
                  )}
                </label>

                <div className={`p-4 rounded-xl border border-dashed text-center transition-all ${
                  registerFieldErrors.file
                    ? 'border-[#EF4444] bg-[#EF4444]/5'
                    : selectedFile
                      ? 'border-[#F5C542] bg-[#F5C542]/5'
                      : 'border-[#343438] bg-[#101012] hover:border-[#F5C542]/50'
                }`}>
                  {selectedFile ? (
                    <div className="flex items-center justify-between p-2 rounded-lg bg-[#19191C] border border-[#343438]">
                      <div className="flex items-center gap-2.5 text-left">
                        <FileCode className="w-5 h-5 text-[#F5C542]" />
                        <div>
                          <p className="text-xs font-bold text-[#F5F5F5]">{selectedFile.name}</p>
                          <p className="text-[10px] text-[#A3A3A3]">
                            {(selectedFile.size / 1024).toFixed(1)} KB — Ready for SHA-256 calculation
                          </p>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelectedFile(null)}
                        className="p-1 rounded text-[#A3A3A3] hover:text-[#EF4444] transition-colors"
                      >
                        <X className="w-4 h-4" />
                      </button>
                    </div>
                  ) : (
                    <label className="cursor-pointer flex flex-col items-center justify-center space-y-1.5">
                      <Upload className="w-6 h-6 text-[#A3A3A3]" />
                      <p className="text-xs font-medium text-[#F5F5F5]">
                        Click to browse or drag file here
                      </p>
                      <p className="text-[10px] text-[#A3A3A3]">
                        {evidenceForm.evidence_type === 'digital'
                          ? 'Binary, disk dump, packet capture, image, or document'
                          : 'Photograph, scan of exhibit tag, or custody document'}
                      </p>
                      <input
                        type="file"
                        onChange={(e) => {
                          if (e.target.files && e.target.files[0]) {
                            setSelectedFile(e.target.files[0]);
                          }
                        }}
                        className="hidden"
                      />
                    </label>
                  )}
                </div>
                {registerFieldErrors.file && (
                  <p className="text-[11px] text-[#EF4444] mt-1">{registerFieldErrors.file}</p>
                )}
              </div>

              {/* Description & Seizure Notes */}
              <div>
                <div className="h-5 flex items-center justify-between mb-1.5">
                  <label className="text-xs font-semibold text-[#A3A3A3]">
                    Description & Chain-of-Custody Notes
                  </label>
                  <span className={`text-[10px] ${evidenceForm.description.length > 500 ? 'text-[#EF4444] font-bold' : 'text-[#A3A3A3]'}`}>
                    {evidenceForm.description.length} / 500
                  </span>
                </div>
                <textarea
                  placeholder="Document specific seizure circumstances, packaging details, serial numbers, or condition notes..."
                  value={evidenceForm.description}
                  onChange={(e) => setEvidenceForm({ ...evidenceForm, description: e.target.value })}
                  className={`textarea-field min-h-[90px] resize-y w-full text-xs rounded-xl ${registerFieldErrors.description ? 'border-[#EF4444]' : ''}`}
                />
                {registerFieldErrors.description && (
                  <p className="text-[11px] text-[#EF4444] mt-1">{registerFieldErrors.description}</p>
                )}
              </div>

              {/* Actions */}
              <div className="flex items-center justify-end gap-3 pt-3 border-t border-[#343438]">
                <button
                  type="button"
                  onClick={() => setRegisterEvidenceModal(false)}
                  className="btn-secondary text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={registerLoading}
                  className="btn-yellow text-xs h-9 px-5 flex items-center gap-2"
                >
                  {registerLoading ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Hashing & Registering...</span>
                    </>
                  ) : (
                    <>
                      <Plus className="w-3.5 h-3.5" />
                      <span>Register Evidence</span>
                    </>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* EVIDENCE DETAILS & CUSTODY TIMELINE MODAL */}
      {detailsModalOpen && selectedEvidence && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="ciphora-card w-full max-w-2xl p-6 space-y-5 border border-[#343438] max-h-[90vh] overflow-y-auto">
            {/* Header */}
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-[#F5C542]">
                    {formatEvidenceId(selectedEvidence.report_id)}
                  </span>
                  <h3 className="text-base font-bold text-[#F5F5F5]">{selectedEvidence.evidence_name}</h3>
                </div>
                <p className="text-xs text-[#A3A3A3] mt-0.5">
                  Linked Case FIR: <span className="text-[#F5F5F5] font-mono">{selectedEvidence.fir_no}</span> ({selectedEvidence.crime_type})
                </p>
              </div>
              <button
                onClick={() => setDetailsModalOpen(false)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Exhibit Metadata Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 p-3.5 rounded-xl bg-[#101012] border border-[#343438] text-xs">
              <div>
                <p className="text-[10px] text-[#A3A3A3] uppercase">Classification</p>
                <p className="font-semibold text-[#F5F5F5] uppercase mt-0.5">{selectedEvidence.evidence_type}</p>
              </div>
              <div>
                <p className="text-[10px] text-[#A3A3A3] uppercase">Seizure Date</p>
                <p className="font-semibold text-[#F5F5F5] mt-0.5">{selectedEvidence.created_at?.split('T')[0] || '—'}</p>
              </div>
              <div>
                <p className="text-[10px] text-[#A3A3A3] uppercase">Condition</p>
                <p className="font-semibold text-[#F5F5F5] mt-0.5">{selectedEvidence.condition || 'Sealed'}</p>
              </div>
              <div>
                <p className="text-[10px] text-[#A3A3A3] uppercase">Seizure Location</p>
                <p className="font-semibold text-[#F5F5F5] mt-0.5">{selectedEvidence.seizure_location || 'Incident Scene'}</p>
              </div>
              <div>
                <p className="text-[10px] text-[#A3A3A3] uppercase">Seizing Officer</p>
                <p className="font-semibold text-[#F5F5F5] mt-0.5">{selectedEvidence.officer_name || 'Station Officer'}</p>
              </div>
              <div>
                <p className="text-[10px] text-[#A3A3A3] uppercase">Custody State</p>
                <p className="font-semibold text-[#10B981] mt-0.5">
                  {selectedEvidence.custody_status || 'In Station Custody'}
                  {selectedEvidence.canonical_custody_status === 'Returned to Police' ? ' (Returned to Police)' : ''}
                </p>
                {selectedEvidence.examination_status && (
                  <p className="text-[10px] text-[#A3A3A3] mt-0.5">
                    Exam: <span className="text-[#F5F5F5]">{selectedEvidence.examination_status}</span>
                  </p>
                )}
              </div>
            </div>

            {/* Cryptographic Integrity Baseline */}
            <div className="ciphora-card p-4 space-y-3 border border-[#343438]">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-[#F5F5F5] flex items-center gap-1.5">
                  <Shield className="w-4 h-4 text-[#F5C542]" />
                  Cryptographic Integrity Baseline
                </span>
                <span className="badge badge-approved text-[10px] inline-flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" />
                  VERIFIED
                </span>
              </div>

              {/* SHA-256 */}
              <div>
                <div className="flex items-center justify-between text-[11px] mb-1">
                  <span className="text-[#A3A3A3] font-semibold">SHA-256 Hex Digest</span>
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(selectedEvidence.sha256_hash);
                      setDetailCopiedHash(true);
                      setTimeout(() => setDetailCopiedHash(false), 2000);
                    }}
                    className="text-[#F5C542] hover:underline flex items-center gap-1 text-[11px]"
                  >
                    {detailCopiedHash ? <Check className="w-3 h-3 text-[#10B981]" /> : <Copy className="w-3 h-3" />}
                    <span>{detailCopiedHash ? 'Copied' : 'Copy Hash'}</span>
                  </button>
                </div>
                <div className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] font-mono text-[11px] text-[#F5C542] break-all select-all">
                  {selectedEvidence.sha256_hash || 'Calculating baseline hash...'}
                </div>
              </div>

              {/* MD5 & Blockchain refs */}
              <div className="grid grid-cols-2 gap-3 text-xs pt-1 border-t border-[#343438]/50">
                <div>
                  <span className="text-[10px] text-[#A3A3A3] uppercase">MD5 Secondary Digest</span>
                  <p className="font-mono text-[11px] text-[#F5F5F5] truncate mt-0.5">
                    {selectedEvidence.md5_hash || '—'}
                  </p>
                </div>
                <div>
                  <span className="text-[10px] text-[#A3A3A3] uppercase">Blockchain Anchor</span>
                  <p className="text-[11px] text-[#F5F5F5] mt-0.5">
                    {selectedEvidence.blockchain_status === 'confirmed' ? (
                      <span className="text-[#10B981] font-medium block truncate" title={selectedEvidence.blockchain_tx_hash || ''}>
                        Block #{selectedEvidence.blockchain_block_number || 'Confirmed'}
                        {selectedEvidence.blockchain_tx_hash ? ` · ${String(selectedEvidence.blockchain_tx_hash).slice(0, 14)}...` : ''}
                      </span>
                    ) : (
                      <span className="text-[#A3A3A3]">
                        {selectedEvidence.blockchain_status === 'offline' ? 'Blockchain Offline (Local Baseline Secured)' : 'Local Baseline Secured'}
                      </span>
                    )}
                  </p>
                </div>
              </div>
            </div>

            {/* Chain of Custody Timeline */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-[#F5F5F5] flex items-center gap-1.5">
                <Workflow className="w-4 h-4 text-[#F5C542]" />
                Chain-of-Custody Timeline
              </h4>

              {custodyLoading ? (
                <div className="p-6 text-center text-xs text-[#A3A3A3]">
                  <Loader2 className="w-4 h-4 animate-spin mx-auto mb-2 text-[#F5C542]" />
                  Loading custody history...
                </div>
              ) : custodyEvents.length === 0 ? (
                <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] text-xs text-[#A3A3A3]">
                  No custody events recorded yet.
                </div>
              ) : (
                <div className="space-y-2 max-h-52 overflow-y-auto pr-1">
                  {custodyEvents.map((evt: any, idx: number) => (
                    <div
                      key={evt.custody_id || idx}
                      className="p-3 rounded-xl bg-[#101012] border border-[#343438] flex items-start justify-between gap-3 text-xs"
                    >
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className="font-bold text-[#F5F5F5]">
                            {evt.action_type || 'COLLECTION'}
                          </span>
                          <span className="badge badge-approved text-[9px] py-0">
                            {evt.integrity_status || 'VERIFIED'}
                          </span>
                        </div>
                        <p className="text-[11px] text-[#A3A3A3]">
                          Actor: <span className="text-[#F5F5F5]">{evt.actor_name || 'Station Officer'}</span>
                          {evt.destination_custodian_name && (
                            <> → Target: <span className="text-[#F5F5F5]">{evt.destination_custodian_name}</span></>
                          )}
                        </p>
                        {evt.notes && (
                          <p className="text-[10px] text-[#8A8A92] line-clamp-2">
                            {evt.notes.startsWith('{') ? 'Seizure metadata baseline established' : evt.notes}
                          </p>
                        )}
                      </div>
                      <span className="text-[10px] font-mono text-[#A3A3A3] shrink-0">
                        {evt.event_timestamp ? evt.event_timestamp.replace('T', ' ').slice(0, 16) : '—'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Actions Footer */}
            <div className="flex items-center justify-between pt-3 border-t border-[#343438]">
              <button
                onClick={() => handleDownloadFile(selectedEvidence.report_id, selectedEvidence.file_name)}
                className="btn-secondary text-xs h-9 px-3 flex items-center gap-1.5"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Download Exhibit</span>
              </button>

              <div className="flex items-center gap-2">
                <button
                  onClick={() => {
                    setDetailsModalOpen(false);
                    setSelectedHandshakeReport({
                      id: selectedEvidence.report_id,
                      name: selectedEvidence.evidence_name
                    });
                    setHandshakeModalOpen(true);
                  }}
                  className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5"
                >
                  <ArrowRightLeft className="w-3.5 h-3.5" />
                  <span>Initiate Custody Transfer</span>
                </button>
                <button
                  onClick={() => setDetailsModalOpen(false)}
                  className="btn-secondary text-xs h-9 px-3"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* CREATE CASE FIR MODAL (Existing, Preserved) */}
      {createCaseModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="ciphora-card w-full max-w-lg p-6 space-y-5 border border-[#343438] max-h-[90vh] overflow-y-auto custom-scrollbar">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Register New Case FIR</h3>
                <p className="text-xs text-[#A3A3A3]">Initialize digital forensic docket for incident</p>
              </div>
              <button
                onClick={() => setCreateCaseModal(false)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {createError && (
              <div className="p-3 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/30 flex items-start gap-2.5 text-xs text-[#EF4444]">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{createError}</span>
              </div>
            )}
            {createSuccess && (
              <div className="p-3 rounded-lg bg-[#10B981]/15 border border-[#10B981]/30 flex items-start gap-2.5 text-xs text-[#10B981]">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{createSuccess}</span>
              </div>
            )}

            <form onSubmit={handleCreateCase} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    FIR Number <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    placeholder="e.g. FIR-2026-0151"
                    value={caseForm.fir_no}
                    onChange={(e) => setCaseForm({ ...caseForm, fir_no: e.target.value })}
                    className={`input-field text-xs h-10 px-3 w-full rounded-xl ${fieldErrors.fir_no ? 'border-[#EF4444]' : ''}`}
                  />
                  {fieldErrors.fir_no && (
                    <p className="text-[11px] text-[#EF4444] mt-1">{fieldErrors.fir_no}</p>
                  )}
                </div>

                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Date of Crime <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="date"
                    value={caseForm.date_of_crime}
                    onChange={(e) => setCaseForm({ ...caseForm, date_of_crime: e.target.value })}
                    className={`input-field text-xs h-10 px-3 w-full rounded-xl ${fieldErrors.date_of_crime ? 'border-[#EF4444]' : ''}`}
                  />
                  {fieldErrors.date_of_crime && (
                    <p className="text-[11px] text-[#EF4444] mt-1">{fieldErrors.date_of_crime}</p>
                  )}
                </div>
              </div>

              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Investigation Title / Crime Type <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <input
                  type="text"
                  placeholder="e.g. Cyber Fraud Investigation"
                  value={caseForm.crime_type}
                  onChange={(e) => setCaseForm({ ...caseForm, crime_type: e.target.value })}
                  className={`input-field text-xs h-10 px-3 w-full rounded-xl ${fieldErrors.crime_type ? 'border-[#EF4444]' : ''}`}
                />
                {fieldErrors.crime_type && (
                  <p className="text-[11px] text-[#EF4444] mt-1">{fieldErrors.crime_type}</p>
                )}
              </div>

              <div>
                <div className="h-5 flex items-center justify-between mb-1.5">
                  <label className="text-xs font-semibold text-[#A3A3A3]">
                    Description & Seizure Details <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <span className={`text-[10px] ${caseForm.description.length > 500 ? 'text-[#EF4444] font-bold' : 'text-[#A3A3A3]'}`}>
                    {caseForm.description.length} / 500
                  </span>
                </div>
                <textarea
                  placeholder="Enter initial incident description, preliminary findings and seizure notes..."
                  value={caseForm.description}
                  onChange={(e) => setCaseForm({ ...caseForm, description: e.target.value })}
                  className={`textarea-field min-h-[90px] resize-y w-full text-xs rounded-xl ${fieldErrors.description ? 'border-[#EF4444]' : ''}`}
                />
                {fieldErrors.description && (
                  <p className="text-[11px] text-[#EF4444] mt-1">{fieldErrors.description}</p>
                )}
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-[#343438]">
                <button
                  type="button"
                  onClick={() => setCreateCaseModal(false)}
                  className="btn-secondary text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={createLoading}
                  className="btn-yellow text-xs h-9 px-5 flex items-center gap-2"
                >
                  {createLoading ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      <span>Registering...</span>
                    </>
                  ) : (
                    <span>Register Case</span>
                  )}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reject Custody Transfer Modal */}
      {rejectModalOpen && activeTransferAction && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438]">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-2 text-red-400">
                <Ban className="w-5 h-5" />
                <h3 className="text-base font-bold text-[#F5F5F5]">Reject Custody Transfer</h3>
              </div>
              <button
                onClick={() => { setRejectModalOpen(false); setActiveTransferAction(null); }}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              You are rejecting custody for Exhibit <strong className="text-[#F5F5F5]">{formatEvidenceId(activeTransferAction.report_id)}</strong> (Code: <code className="text-[#F5C542]">{activeTransferAction.transfer_code}</code>). Evidence custody will remain with the dispatching agency.
            </p>

            {actionError && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs">
                {actionError}
              </div>
            )}

            <div>
              <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                Mandatory Rejection Justification <span className="text-[#EF4444] ml-1">*</span>
              </label>
              <textarea
                placeholder="e.g. Package arrived unsealed or damaged; physical exhibit serial mismatch"
                rows={3}
                value={transferActionReason}
                onChange={(e) => setTransferActionReason(e.target.value)}
                className="textarea-field min-h-[80px] resize-y w-full text-xs rounded-xl focus:border-red-500"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#343438]">
              <button
                type="button"
                onClick={() => { setRejectModalOpen(false); setActiveTransferAction(null); }}
                className="btn-secondary text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={handleConfirmReject}
                disabled={actionLoading}
                className="px-4 h-9 rounded-lg bg-red-600 hover:bg-red-500 text-white font-semibold text-xs transition-colors flex items-center gap-1.5"
              >
                {actionLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Ban className="w-3.5 h-3.5" />}
                <span>Confirm Rejection</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Cancel Custody Transfer Modal */}
      {cancelModalOpen && activeTransferAction && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438]">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-2 text-amber-400">
                <AlertTriangle className="w-5 h-5" />
                <h3 className="text-base font-bold text-[#F5F5F5]">Cancel Custody Transfer</h3>
              </div>
              <button
                onClick={() => { setCancelModalOpen(false); setActiveTransferAction(null); }}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              Cancel pending transfer for Exhibit <strong className="text-[#F5F5F5]">{formatEvidenceId(activeTransferAction.report_id)}</strong>. The single-use token will be revoked immediately and the exhibit will remain in station custody.
            </p>

            {actionError && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs">
                {actionError}
              </div>
            )}

            <div>
              <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                Cancellation Reason (Optional)
              </label>
              <input
                type="text"
                placeholder="e.g. Courier transit cancelled, dispatch rescheduled"
                value={transferActionReason}
                onChange={(e) => setTransferActionReason(e.target.value)}
                className="input-field text-xs h-10 px-3 w-full rounded-xl"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#343438]">
              <button
                type="button"
                onClick={() => { setCancelModalOpen(false); setActiveTransferAction(null); }}
                className="btn-secondary text-xs h-9 px-4"
              >
                Keep Transfer
              </button>
              <button
                type="button"
                onClick={handleConfirmCancel}
                disabled={actionLoading}
                className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5"
              >
                {actionLoading ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Check className="w-3.5 h-3.5" />}
                <span>Confirm Cancellation</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* CASE DETAILS MODAL */}
      {selectedCaseDetail && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="ciphora-card w-full max-w-2xl max-h-[90vh] overflow-y-auto p-6 space-y-5 border border-[#343438]">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-2">
                <span className="p-2 rounded-lg bg-[#F5C542]/10 text-[#F5C542] border border-[#F5C542]/20">
                  <FolderOpen className="w-4 h-4" />
                </span>
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5]">
                    {selectedCaseDetail.fir_no || `FIR-${selectedCaseDetail.crime_id}`}
                  </h3>
                  <p className="text-xs text-[#A3A3A3]">Investigation Case File</p>
                </div>
              </div>
              <button
                onClick={() => setSelectedCaseDetail(null)}
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-4 text-xs">
              <div className="p-3 rounded-lg bg-[#101012] border border-[#343438]">
                <span className="text-[#A3A3A3] block text-[10px] uppercase font-semibold">Crime Type / Title</span>
                <span className="text-[#F5F5F5] font-medium mt-0.5 block">{selectedCaseDetail.crime_type}</span>
              </div>
              <div className="p-3 rounded-lg bg-[#101012] border border-[#343438]">
                <span className="text-[#A3A3A3] block text-[10px] uppercase font-semibold">Date of Incident</span>
                <span className="text-[#F5F5F5] font-medium mt-0.5 block">{selectedCaseDetail.date_of_crime || 'Not specified'}</span>
              </div>
              <div className="p-3 rounded-lg bg-[#101012] border border-[#343438]">
                <span className="text-[#A3A3A3] block text-[10px] uppercase font-semibold">Jurisdiction / Venue</span>
                <span className="text-[#F5F5F5] font-medium mt-0.5 block">
                  {[selectedCaseDetail.venue_place, selectedCaseDetail.venue_city, selectedCaseDetail.venue_state].filter(Boolean).join(', ') || 'Station Precinct'}
                </span>
              </div>
              <div className="p-3 rounded-lg bg-[#101012] border border-[#343438]">
                <span className="text-[#A3A3A3] block text-[10px] uppercase font-semibold">Status</span>
                <span className="badge badge-approved mt-1">{selectedCaseDetail.status || 'Active Investigation'}</span>
              </div>
            </div>

            {selectedCaseDetail.description && (
              <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                <span className="text-[#A3A3A3] text-[10px] uppercase font-semibold">Incident & Seizure Summary</span>
                <p className="text-xs text-[#D4D4D8] leading-relaxed whitespace-pre-wrap">{selectedCaseDetail.description}</p>
              </div>
            )}

            {/* Linked Evidence Section */}
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">
                  Linked Exhibits ({evidenceList.filter((e: any) => e.fir_no === selectedCaseDetail.fir_no || String(e.crime_id) === String(selectedCaseDetail.crime_id)).length})
                </h4>
                <button
                  type="button"
                  onClick={() => {
                    const cid = String(selectedCaseDetail.crime_id);
                    setSelectedCaseDetail(null);
                    setEvidenceForm(prev => ({ ...prev, crime_id: cid }));
                    setRegisterEvidenceModal(true);
                  }}
                  className="text-xs text-[#F5C542] hover:underline flex items-center gap-1"
                >
                  <Plus className="w-3 h-3" />
                  <span>Register Evidence for this FIR</span>
                </button>
              </div>

              <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                {evidenceList
                  .filter((e: any) => e.fir_no === selectedCaseDetail.fir_no || String(e.crime_id) === String(selectedCaseDetail.crime_id))
                  .map((ev: any) => (
                    <div key={ev.report_id} className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] font-bold text-[#F5C542]">
                          {formatEvidenceId(ev.report_id)}
                        </span>
                        <span className="text-xs text-[#F5F5F5] font-medium">{ev.evidence_name}</span>
                        <span className="badge badge-pending text-[10px]">{ev.evidence_type}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setSelectedCaseDetail(null);
                          setSelectedEvidence(ev);
                          setDetailsModalOpen(true);
                        }}
                        className="btn-secondary text-[11px] h-7 px-2.5"
                      >
                        Inspect
                      </button>
                    </div>
                  ))}
                {evidenceList.filter((e: any) => e.fir_no === selectedCaseDetail.fir_no || String(e.crime_id) === String(selectedCaseDetail.crime_id)).length === 0 && (
                  <p className="text-xs text-[#8A8A92] text-center py-4 bg-[#101012] rounded-lg border border-[#343438]">
                    No evidence items registered under this case yet.
                  </p>
                )}
              </div>
            </div>

            <div className="flex justify-end pt-2 border-t border-[#343438]">
              <button
                type="button"
                onClick={() => setSelectedCaseDetail(null)}
                className="btn-secondary text-xs h-9 px-4"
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
          onClose={() => {
            setHandshakeModalOpen(false);
            setSelectedHandshakeReport(null);
          }}
          reportId={selectedHandshakeReport?.id}
          reportName={selectedHandshakeReport?.name}
          evidenceItems={evidenceList}
          initialMode={handshakeMode}
          onSuccess={() => {
            setHandshakeModalOpen(false);
            setSelectedHandshakeReport(null);
            fetchData();
            fetchEvidence();
            fetchTransfers();
          }}
        />
      )}

      {/* VIEW RECEIVED MEDICAL REPORT MODAL */}
      {selectedMedicalReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm" role="dialog" aria-modal="true">
          <div className="ciphora-card max-w-2xl w-full max-h-[90vh] flex flex-col border border-[#343438] bg-[#141416] rounded-xl overflow-hidden shadow-2xl">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#26262A] shrink-0">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-[#F5C542]" />
                <div>
                  <h3 className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                    Medical Report {selectedMedicalReport.report_ref} (v{selectedMedicalReport.report_version || 1})
                  </h3>
                  <p className="text-[11px] text-[#77726a]">
                    Read-only authorized Police view · Original Doctor findings are immutable
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedMedicalReport(null)}
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 overflow-y-auto flex-1 text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 p-3.5 rounded-lg bg-[#101012] border border-[#26262A]">
                <div>
                  <span className="text-[10px] uppercase text-[#77726a] block">FIR / Case</span>
                  <span className="font-mono font-semibold text-[#F5F5F5]">{selectedMedicalReport.fir_no}</span>
                </div>
                <div>
                  <span className="text-[10px] uppercase text-[#77726a] block">Exhibit</span>
                  <span className="font-mono font-semibold text-[#F5C542]">{selectedMedicalReport.exhibit_id}</span>
                </div>
                <div>
                  <span className="text-[10px] uppercase text-[#77726a] block">Receipt Status</span>
                  <span className="font-semibold text-[#F5F5F5]">{selectedMedicalReport.receipt_status}</span>
                </div>
                <div>
                  <span className="text-[10px] uppercase text-[#77726a] block">Hospital</span>
                  <span className="text-[#CFC9BB]">{selectedMedicalReport.hospital_name}</span>
                </div>
                <div>
                  <span className="text-[10px] uppercase text-[#77726a] block">Medical Officer</span>
                  <span className="text-[#CFC9BB]">{selectedMedicalReport.doctor_name}</span>
                </div>
                <div>
                  <span className="text-[10px] uppercase text-[#77726a] block">Signature</span>
                  <span className="text-[#CFC9BB]">
                    {selectedMedicalReport.is_signed ? `Ed25519 (${selectedMedicalReport.signature_key_id})` : 'Unsigned'}
                  </span>
                </div>
              </div>

              <div className="space-y-2.5">
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Clinical Examination Findings</span>
                  <p className="text-[#F5F5F5] whitespace-pre-wrap">
                    {selectedMedicalReport.findings_data?.examination_findings || selectedMedicalReport.findings_summary || '—'}
                  </p>
                </div>
                {selectedMedicalReport.findings_data?.clinical_observations && (
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                    <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Clinical Observations</span>
                    <p className="text-[#D4D4D8] whitespace-pre-wrap">{selectedMedicalReport.findings_data.clinical_observations}</p>
                  </div>
                )}
                {selectedMedicalReport.findings_data?.injury_observations && (
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                    <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Injury Observations</span>
                    <p className="text-[#D4D4D8] whitespace-pre-wrap">{selectedMedicalReport.findings_data.injury_observations}</p>
                  </div>
                )}
                {selectedMedicalReport.findings_data?.conclusions && (
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                    <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Conclusions</span>
                    <p className="text-[#D4D4D8] whitespace-pre-wrap">{selectedMedicalReport.findings_data.conclusions}</p>
                  </div>
                )}
                {selectedMedicalReport.police_forwarding?.remarks && (
                  <div className="p-3 rounded-lg bg-[#1F1B14] border border-[#3A3020]">
                    <span className="text-[10px] uppercase font-bold text-[#C9A86A] block mb-1">Hospital Forwarding Remarks</span>
                    <p className="text-[#E8DCC0]">{selectedMedicalReport.police_forwarding.remarks}</p>
                  </div>
                )}
                {selectedMedicalReport.police_receipt?.review_notes && (
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#343438]">
                    <span className="text-[10px] uppercase font-bold text-[#F5C542] block mb-1">Police Review Notes</span>
                    <p className="text-[#F5F5F5]">{selectedMedicalReport.police_receipt.review_notes}</p>
                  </div>
                )}
              </div>
            </div>

            <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 border-t border-[#26262A] bg-[#141416] shrink-0">
              <button
                type="button"
                onClick={() => handleDownloadMedicalReportCopy(selectedMedicalReport)}
                className="btn-row-outline h-9 px-3.5"
              >
                Download Authorized Copy
              </button>
              {selectedMedicalReport.receipt_status === 'PENDING_RECEIPT' && (
                <button
                  type="button"
                  disabled={medicalActionLoading}
                  onClick={() => handleMarkMedicalReportReceived(selectedMedicalReport)}
                  className="btn-yellow text-xs h-9 px-4"
                >
                  Mark as Received
                </button>
              )}
              {selectedMedicalReport.receipt_status === 'RECEIVED' && (
                <button
                  type="button"
                  onClick={() => {
                    const target = selectedMedicalReport;
                    setSelectedMedicalReport(null);
                    setReviewMedicalReportModal(target);
                    setPoliceReviewNotes('');
                    setMedicalModalError('');
                  }}
                  className="btn-yellow text-xs h-9 px-4"
                >
                  Review Report
                </button>
              )}
              <button
                type="button"
                onClick={() => setSelectedMedicalReport(null)}
                className="btn-dark text-xs h-9 px-4"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* POLICE REVIEW MEDICAL REPORT MODAL */}
      {reviewMedicalReportModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm" role="dialog" aria-modal="true">
          <div className="ciphora-card max-w-lg w-full p-5 space-y-4 border border-[#343438] bg-[#141416] rounded-xl">
            <div className="flex items-center justify-between border-b border-[#26262A] pb-3">
              <h3 className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                Review Medical Report · {reviewMedicalReportModal.report_ref}
              </h3>
              <button type="button" onClick={() => setReviewMedicalReportModal(null)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleReviewMedicalReport} className="space-y-4 text-xs">
              <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                <p className="font-mono text-[#F5C542] font-bold">
                  {reviewMedicalReportModal.fir_no} · {reviewMedicalReportModal.exhibit_id}
                </p>
                <p className="text-[#A3A3A3]">
                  Forwarded by {reviewMedicalReportModal.hospital_name} (Doctor: {reviewMedicalReportModal.doctor_name})
                </p>
              </div>
              {medicalModalError && (
                <div className="p-2.5 rounded bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D]">{medicalModalError}</div>
              )}
              <div>
                <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Investigating Officer / Station Review Notes <span className="text-[#E5484D]">*</span>
                </label>
                <textarea
                  rows={3}
                  value={policeReviewNotes}
                  onChange={(e) => setPoliceReviewNotes(e.target.value)}
                  placeholder="Enter formal Police review observations regarding this medical report (at least 5 characters)..."
                  className="textarea-field text-xs p-2.5 w-full rounded-lg min-h-[84px]"
                />
              </div>
              <div className="flex items-center justify-end gap-2">
                <button type="button" onClick={() => setReviewMedicalReportModal(null)} className="btn-dark text-xs h-9 px-4">
                  Cancel
                </button>
                <button type="submit" disabled={medicalActionLoading} className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5">
                  {medicalActionLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Save Police Review</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* VIEW FORWARDING HISTORY MODAL */}
      {forwardingHistoryModalReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm" role="dialog" aria-modal="true">
          <div className="ciphora-card max-w-lg w-full p-5 space-y-4 border border-[#343438] bg-[#141416] rounded-xl">
            <div className="flex items-center justify-between border-b border-[#26262A] pb-3">
              <h3 className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                Forwarding &amp; Receipt History · {forwardingHistoryModalReport.report_ref}
              </h3>
              <button type="button" onClick={() => setForwardingHistoryModalReport(null)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="space-y-2.5 max-h-72 overflow-y-auto text-xs">
              {(forwardingHistoryModalReport.forwarding_history || []).length === 0 ? (
                <p className="text-[#8A8A92]">No forwarding history entries recorded.</p>
              ) : (
                (forwardingHistoryModalReport.forwarding_history || []).map((fh: any, idx: number) => (
                  <div key={idx} className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-[#F5C542]">{fh.event}</span>
                      <span className="font-mono text-[10.5px] text-[#77726a]">
                        {fh.timestamp ? new Date(fh.timestamp).toLocaleString() : '—'}
                      </span>
                    </div>
                    <p className="text-[#CFC9BB]">
                      Actor: {fh.actor_name} ({fh.actor_role})
                      {fh.recipient_station_name ? ` → ${fh.recipient_station_name}` : ''}
                    </p>
                    {fh.remarks && <p className="text-[#A3A3A3]">Remarks: {fh.remarks}</p>}
                  </div>
                ))
              )}
            </div>
            <div className="flex justify-end pt-2 border-t border-[#26262A]">
              <button type="button" onClick={() => setForwardingHistoryModalReport(null)} className="btn-dark text-xs h-9 px-4">
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* VIEW FORENSIC EXAMINATION REPORT MODAL */}
      {selectedForensicReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm" role="dialog" aria-modal="true">
          <div className="w-full max-w-2xl rounded-xl bg-[#151518] border border-[#2c2c31] shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
            <div className="px-5 py-4 border-b border-[#2c2c31] flex items-center justify-between gap-3">
              <div>
                <span className="font-mono text-[11px] font-semibold text-[#f5c542] block">
                  {selectedForensicReport.examination_id}
                </span>
                <h3 className="text-base font-bold text-[#F5F5F5]">
                  Forensic Examination Report · {selectedForensicReport.exhibit_id || formatEvidenceId(selectedForensicReport.report_id)}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelectedForensicReport(null)}
                className="h-8 px-2.5 rounded-md border border-[#2c2c31] text-xs text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22]"
              >
                Close
              </button>
            </div>

            <div className="p-5 space-y-4 overflow-y-auto text-xs">
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 p-3.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31]">
                <div>
                  <span className="text-[#a8a8b0] block">FIR Number</span>
                  <span className="font-mono text-[#F5F5F5] font-semibold">{selectedForensicReport.fir_no || '—'}</span>
                </div>
                <div>
                  <span className="text-[#a8a8b0] block">Laboratory</span>
                  <span className="text-[#F5F5F5] font-medium">{selectedForensicReport.agency_name || '—'}</span>
                </div>
                <div>
                  <span className="text-[#a8a8b0] block">Examiner</span>
                  <span className="text-[#F5F5F5] font-medium">{selectedForensicReport.examiner_name || '—'}</span>
                </div>
                <div>
                  <span className="text-[#a8a8b0] block">Tool &amp; Environment</span>
                  <span className="text-[#F5F5F5]">
                    {selectedForensicReport.tool_name} {selectedForensicReport.tool_version} · {selectedForensicReport.operating_system}
                  </span>
                </div>
                <div>
                  <span className="text-[#a8a8b0] block">Methodology</span>
                  <span className="text-[#F5F5F5]">{selectedForensicReport.methodology || '—'}</span>
                </div>
                <div>
                  <span className="text-[#a8a8b0] block">Completed</span>
                  <span className="font-mono text-[#F5F5F5]">
                    {(selectedForensicReport.completed_at || selectedForensicReport.started_at)
                      ? new Date(selectedForensicReport.completed_at || selectedForensicReport.started_at).toLocaleString()
                      : '—'}
                  </span>
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] space-y-2">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] block">
                  SHA-256 Baseline &amp; Cryptographic Signature
                </span>
                <div className="space-y-1 font-mono text-[11px]">
                  <p className="text-[#a8a8b0]">
                    Input SHA-256:{' '}
                    <span className="text-[#F5F5F5] break-all">{selectedForensicReport.input_sha256 || '—'}</span>
                  </p>
                  <p className="text-[#a8a8b0]">
                    Baseline SHA-256:{' '}
                    <span className="text-[#F5F5F5] break-all">{selectedForensicReport.baseline_sha256 || '—'}</span>
                  </p>
                  {selectedForensicReport.signature_hex ? (
                    <p className="text-[#34D399]">
                      Ed25519 Signature ({selectedForensicReport.signing_key_id || 'active key'}):{' '}
                      <span className="break-all">{selectedForensicReport.signature_hex.slice(0, 48)}...</span>
                    </p>
                  ) : (
                    <p className="text-[#a8a8b0]">Signature: Not signed</p>
                  )}
                </div>
              </div>

              <div className="p-3.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] space-y-1.5">
                <span className="text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] block">
                  Examination Findings
                </span>
                <p className="text-xs text-[#F5F5F5] whitespace-pre-wrap leading-relaxed">
                  {selectedForensicReport.findings || 'No written findings recorded.'}
                </p>
                {selectedForensicReport.examiner_notes && (
                  <p className="text-xs text-[#a8a8b0] pt-2 border-t border-[#2c2c31]">
                    Examiner notes: {selectedForensicReport.examiner_notes}
                  </p>
                )}
              </div>

              {Array.isArray(selectedForensicReport.output_artifacts) && selectedForensicReport.output_artifacts.length > 0 && (
                <div className="p-3.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] space-y-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] block">
                    Output Artifacts ({selectedForensicReport.output_artifacts.length})
                  </span>
                  <div className="space-y-1.5">
                    {selectedForensicReport.output_artifacts.map((art: any, idx: number) => (
                      <div key={idx} className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-[11px] font-mono py-1 border-b border-[#2c2c31] last:border-b-0">
                        <span className="text-[#F5F5F5]">{art.filename || `Artifact #${idx + 1}`}</span>
                        <span className="text-[#a8a8b0] truncate max-w-[320px]">{art.sha256 || 'No hash'}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="px-5 py-3 border-t border-[#2c2c31] bg-[#121215] flex items-center justify-end gap-2">
              <button
                type="button"
                disabled={attestationDownloadingId === selectedForensicReport.examination_id}
                onClick={() => handleDownloadAttestation(selectedForensicReport.examination_id)}
                className="h-8 px-3.5 rounded-md bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-semibold whitespace-nowrap disabled:opacity-50"
              >
                {attestationDownloadingId === selectedForensicReport.examination_id ? 'Downloading...' : 'Download Attestation'}
              </button>
              <button
                type="button"
                onClick={() => setSelectedForensicReport(null)}
                className="h-8 px-3.5 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22]"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
