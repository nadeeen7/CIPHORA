import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { createPortal } from 'react-dom';
import axios from 'axios';
import {
  LayoutDashboard, Building2, FileText,
  ArrowRightLeft, Workflow, History,
  ShieldCheck, RefreshCw, Copy, Check, Ban, Loader2,
  Download, AlertCircle, Stethoscope,
  X, ChevronDown
} from 'lucide-react';
import AppLayout from '../../components/AppLayout';
import CustodyHandshakeModal from '../../components/CustodyHandshakeModal';
import StatusBadge from '../../components/common/StatusBadge';
import { formatEvidenceId, formatDateTime, cleanCustodianLabel } from '../../utils/formatters';
import { useNavigate } from 'react-router-dom';
import { getAuthToken, getAuthUser, clearAuthSession } from '../../utils/auth';

interface HospitalEvidenceItem {
  report_id: number;
  exhibit_id?: string;
  crime_id: number;
  lab_id: number;
  file_name: string;
  status: string;
  sha256_hash: string;
  md5_hash?: string;
  blockchain_tx_hash?: string;
  blockchain_status?: string;
  created_at: string;
  current_custodian_id: number;
  custodian_name: string;
  fir_no: string;
  crime_type: string;
  station_name: string;
  evidence_name: string;
  evidence_type: string;
  transfer_status?: string;
  custody_status?: string;
  canonical_custody_status?: string;
  custody_holder_summary?: string;
  is_viewer_custodian?: boolean;
  can_initiate_transfer?: boolean;
  examination_status?: string;
  examination_status_code?: string;
  latest_examination_id?: string;
  is_medical: boolean;
  condition: string;
  seal_information: string;
  storage_details: string;
  collection_date: string;
  collection_details?: string;
  doctor_name?: string;
  description: string;
  has_attachment?: boolean;
  is_pending_transfer?: boolean;
  active_transfer_code?: string;
  assignment_state?:
    | 'NOT_ASSIGNED'
    | 'ASSIGNED'
    | 'ACCEPTED'
    | 'IN_PROGRESS'
    | 'REPORT_SUBMITTED'
    | 'COMPLETED'
    | 'DECLINED'
    | 'CANCELLED';
  can_allocate?: boolean;
  can_reassign?: boolean;
  has_active_allocation?: boolean;
  allocation?: any;
  assignment_history?: any[];
  reassignment_history?: any[];
}

interface ExaminationOrder {
  allocated_report_id: number;
  report_id: number;
  evidence_name: string;
  evidence_type: string;
  fir_no: string;
  crime_type: string;
  doctor_id: number;
  doctor_name: string;
  doctor_department: string;
  allocated_date: string;
  examination_status: string;
  verified_status?: string;
  verified_at?: string;
  findings?: string;
  doctor_report?: any;
  sha256_hash?: string;
  blockchain_tx_hash?: string;
}

interface AuditLogItem {
  log_id: number;
  login_id: number;
  action: string;
  user_name: string;
  user_type: string;
  ip_address: string;
  created_at: string;
}

const MEDICAL_CATEGORIES = [
  { id: 'ALL', label: 'All categories' },
  { id: 'blood_dna', label: 'Blood and DNA samples' },
  { id: 'biological', label: 'Biological samples' },
  { id: 'toxicology', label: 'Toxicology samples' },
  { id: 'mlc', label: 'Medico-legal (MLC) records' },
  { id: 'injury_report', label: 'Injury reports' },
  { id: 'clinical_record', label: 'Clinical records' },
  { id: 'medical_photo', label: 'Medical photographs' }
];

function formatDoctorDisplayName(rawName?: string | null): string {
  const clean = (rawName || '').trim();
  if (!clean) return 'Medical Officer';
  if (/^dr\.?\s+/i.test(clean)) {
    const rest = clean.replace(/^dr\.?\s+/i, '').trim();
    const titled = rest
      .split(/\s+/)
      .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
      .join(' ');
    return `Dr. ${titled}`;
  }
  if (/^doctor\s+/i.test(clean)) {
    const rest = clean.replace(/^doctor\s+/i, '').trim();
    const titled = rest
      .split(/\s+/)
      .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
      .join(' ');
    return `Dr. ${titled}`;
  }
  return clean
    .split(/\s+/)
    .map((w) => (w.length <= 2 ? w : w.charAt(0).toUpperCase() + w.slice(1)))
    .join(' ');
}

export default function HospitalDashboard() {
  const navigate = useNavigate();

  // Core Data States
  const [dashData, setDashData] = useState<any>(null);
  const [evidenceList, setEvidenceList] = useState<HospitalEvidenceItem[]>([]);
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState('');
  const [evidenceSortBy, setEvidenceSortBy] = useState<'id_asc' | 'id_desc' | 'date_desc' | 'date_asc'>('id_desc');
  const [evidencePage, setEvidencePage] = useState(1);
  const [evidencePageSize, setEvidencePageSize] = useState(10);
  const [moreMenuState, setMoreMenuState] = useState<{
    ev: HospitalEvidenceItem;
    top: number;
    right: number;
    openUp: boolean;
  } | null>(null);
  const moreMenuRef = useRef<HTMLDivElement | null>(null);
  const [kmsHealthStatus, setKmsHealthStatus] = useState<string>('checking');
  const [blockchainHealthStatus, setBlockchainHealthStatus] = useState<string>('checking');
  const [blockchainHealthReason, setBlockchainHealthReason] = useState<string>('');
  const [examinations, setExaminations] = useState<ExaminationOrder[]>([]);
  const [examinationsLoading, setExaminationsLoading] = useState(false);
  const [transfers, setTransfers] = useState<any[]>([]);
  const [transfersLoading, setTransfersLoading] = useState(false);
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [cases, setCases] = useState<any[]>([]);
  const [doctors, setDoctors] = useState<any[]>([]);
  const [doctorsLoading, setDoctorsLoading] = useState(false);
  const [doctorsError, setDoctorsError] = useState('');
  const [doctorEligibility, setDoctorEligibility] = useState<{
    eligible_count?: number;
    pending_in_hospital_count?: number;
    inactive_in_hospital_count?: number;
    empty_reason_code?: string;
    empty_reason_message?: string;
  } | null>(null);

  // Navigation & UI States
  const [activeTab, setActiveTab] = useState(() => {
    try {
      return new URLSearchParams(window.location.search).get('tab') || 'dashboard';
    } catch {
      return 'dashboard';
    }
  });
  const [refreshing, setRefreshing] = useState(false);
  const [copiedCode, setCopiedCode] = useState<string | null>(null);

  // Modals
  const [handshakeModalOpen, setHandshakeModalOpen] = useState(false);
  const [handshakeMode, setHandshakeMode] = useState<'initiate' | 'acknowledge' | 'list'>('initiate');
  const [preselectedReportId, setPreselectedReportId] = useState<number | undefined>(undefined);

  const [registerModalOpen, setRegisterModalOpen] = useState(false);
  const [detailModalItem, setDetailModalItem] = useState<HospitalEvidenceItem | null>(null);
  const [allocateModalReport, setAllocateModalReport] = useState<HospitalEvidenceItem | null>(null);
  const [viewAssignmentItem, setViewAssignmentItem] = useState<HospitalEvidenceItem | null>(null);
  const [reassignModalReport, setReassignModalReport] = useState<HospitalEvidenceItem | null>(null);
  const [findingsModalOrder, setFindingsModalOrder] = useState<ExaminationOrder | null>(null);

  // Rejection Modal
  const [rejectModalOpen, setRejectModalOpen] = useState(false);
  const [rejectTargetTransfer, setRejectTargetTransfer] = useState<any>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [rejectSubmitting, setRejectSubmitting] = useState(false);
  const [rejectError, setRejectError] = useState('');

  // Filtering States
  const [evidenceSearch, setEvidenceSearch] = useState('');
  const [evidenceCategoryFilter, setEvidenceCategoryFilter] = useState('ALL');
  const [transferFilter, setTransferFilter] = useState<'ALL' | 'PENDING' | 'ACCEPTED' | 'REJECTED'>('ALL');
  const [transferSearch, setTransferSearch] = useState('');

  // Continuity Timeline States
  const [timelineReportId, setTimelineReportId] = useState<number | ''>('');
  const [timelineEvents, setTimelineEvents] = useState<any[]>([]);
  const [timelineLoading, setTimelineLoading] = useState(false);

  // Audit Trail Filter States
  const [auditSearch, setAuditSearch] = useState('');
  const [auditActivityType, setAuditActivityType] = useState('ALL');
  const [auditDateFrom, setAuditDateFrom] = useState('');
  const [auditDateTo, setAuditDateTo] = useState('');
  const [auditEvidenceId, setAuditEvidenceId] = useState('');

  // Form State: Register Medical Evidence
  const [regCrimeId, setRegCrimeId] = useState('');
  const [regEvidenceName, setRegEvidenceName] = useState('');
  const [regEvidenceType, setRegEvidenceType] = useState('blood_dna');
  const [regCondition, setRegCondition] = useState('');
  const [regSealInfo, setRegSealInfo] = useState('');
  const [regStorageDetails, setRegStorageDetails] = useState('');
  const [regCollectionDate, setRegCollectionDate] = useState(new Date().toISOString().split('T')[0]);
  const [regCollectionDetails, setRegCollectionDetails] = useState('');
  const [regDoctorName, setRegDoctorName] = useState('');
  const [regDescription, setRegDescription] = useState('');
  const [regFile, setRegFile] = useState<File | null>(null);
  const [regSubmitting, setRegSubmitting] = useState(false);
  const [regError, setRegError] = useState('');

  // Form State: Allocate Doctor
  const [selectedDoctorId, setSelectedDoctorId] = useState<number | ''>('');
  const [doctorDropdownOpen, setDoctorDropdownOpen] = useState(false);
  const [allocateExamType, setAllocateExamType] = useState('Clinical Injury Examination');
  const [allocateInstructions, setAllocateInstructions] = useState('');
  const [allocateSubmitting, setAllocateSubmitting] = useState(false);
  const [allocateError, setAllocateError] = useState('');

  // Form State: Reassign Doctor
  const [reassignDoctorId, setReassignDoctorId] = useState<number | ''>('');
  const [reassignDropdownOpen, setReassignDropdownOpen] = useState(false);
  const [reassignReason, setReassignReason] = useState('');
  const [reassignExamType, setReassignExamType] = useState('Clinical Injury Examination');
  const [reassignInstructions, setReassignInstructions] = useState('');
  const [reassignSubmitting, setReassignSubmitting] = useState(false);
  const [reassignError, setReassignError] = useState('');
  const [evidenceActionFeedback, setEvidenceActionFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // Form State: Examination Findings & Formal Correction
  const [examFindingsStatus, setExamFindingsStatus] = useState('verified');
  const [examFindingsText, setExamFindingsText] = useState('');
  const [findingsSubmitting, setFindingsSubmitting] = useState(false);
  const [findingsError, setFindingsError] = useState('');
  const [correctionMode, setCorrectionMode] = useState(false);
  const [correctionReason, setCorrectionReason] = useState('');
  const [correctionFindings, setCorrectionFindings] = useState('');
  const [correctionConclusions, setCorrectionConclusions] = useState('');
  const [correctionSubmitting, setCorrectionSubmitting] = useState(false);
  const [correctionError, setCorrectionError] = useState('');
  const [examActionFeedback, setExamActionFeedback] = useState<{ type: 'success' | 'error'; message: string } | null>(null);

  // State: Review Submitted Doctor Report
  const [reviewReportOrder, setReviewReportOrder] = useState<any>(null);
  const [reviewComments, setReviewComments] = useState('');
  const [reviewSubmitting, setReviewSubmitting] = useState(false);
  const [reviewError, setReviewError] = useState('');

  // State: Forward Reviewed Medical Report to Authorized Police Station
  const [forwardModalOrder, setForwardModalOrder] = useState<any>(null);
  const [forwardRecipients, setForwardRecipients] = useState<any[]>([]);
  const [forwardRecipientsLoading, setForwardRecipientsLoading] = useState(false);
  const [forwardStationId, setForwardStationId] = useState<number | ''>('');
  const [forwardRemarks, setForwardRemarks] = useState('');
  const [forwardConfirmed, setForwardConfirmed] = useState(false);
  const [forwardSubmitting, setForwardSubmitting] = useState(false);
  const [forwardError, setForwardError] = useState('');

  const user = useMemo(() => (getAuthUser() as any) || {}, []);
  const authHeader = useMemo(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
    { id: 'evidence', label: 'Medical Evidence', icon: <FileText className="w-4 h-4" /> },
    { id: 'examinations', label: 'Examination Records', icon: <Building2 className="w-4 h-4" /> },
    { id: 'handover', label: 'Evidence Handover', icon: <ArrowRightLeft className="w-4 h-4" /> },
    { id: 'continuity', label: 'Custody Continuity', icon: <Workflow className="w-4 h-4" /> },
    { id: 'history', label: 'Activity History', icon: <History className="w-4 h-4" /> },
  ];

  // Data Fetching Callbacks
  const fetchDashboard = useCallback(async () => {
    try {
      const token = getAuthToken();
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
      const res = await axios.get('/api/hospital/dashboard', { headers });
      if (res?.data) {
        setDashData(res.data);
        if (Array.isArray(res.data.doctors)) setDoctors(res.data.doctors);
        if (res.data.doctor_eligibility) setDoctorEligibility(res.data.doctor_eligibility);
      }
    } catch (err: any) {
      console.error('Failed to load hospital dashboard:', err);
      if (err.response?.status === 401) {
        clearAuthSession();
        navigate('/user/login', { replace: true });
      }
    } finally {
      setRefreshing(false);
    }
  }, [navigate]);

  const fetchSystemHealth = useCallback(async (forceRefresh = false) => {
    try {
      const token = getAuthToken();
      const headers = token ? { Authorization: `Bearer ${token}` } : {};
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

  const fetchEvidence = useCallback(async () => {
    setEvidenceLoading(true);
    setEvidenceError('');
    try {
      const res = await axios.get('/api/hospital/evidence', authHeader);
      if (res?.data?.evidence) {
        const rows: HospitalEvidenceItem[] = res.data.evidence;
        setEvidenceList(rows);
        if (rows.length > 0) {
          setTimelineReportId(prev => (prev ? prev : rows[0].report_id));
        }
      }
    } catch (err: any) {
      setEvidenceError(err.response?.data?.error || 'Unable to load medical evidence records.');
    } finally {
      setEvidenceLoading(false);
    }
  }, [authHeader]);

  const fetchExaminations = useCallback(async () => {
    setExaminationsLoading(true);
    try {
      const res = await axios.get('/api/hospital/examinations', authHeader);
      if (res?.data?.examinations) setExaminations(res.data.examinations);
    } catch {
      // ignore
    } finally {
      setExaminationsLoading(false);
    }
  }, [authHeader]);

  const fetchTransfers = useCallback(async () => {
    setTransfersLoading(true);
    try {
      const res = await axios.get('/api/evidence/custody/handshakes', authHeader).catch(() => ({ data: null }));
      if (res?.data?.transfers) setTransfers(res.data.transfers);
    } catch {
      // ignore
    } finally {
      setTransfersLoading(false);
    }
  }, [authHeader]);

  const fetchAuditLogs = useCallback(async () => {
    setAuditLoading(true);
    try {
      const params: Record<string, string> = {};
      if (auditSearch.trim()) params.search = auditSearch.trim();
      if (auditActivityType !== 'ALL') params.activity_type = auditActivityType;
      if (auditDateFrom) params.date_from = auditDateFrom;
      if (auditDateTo) params.date_to = auditDateTo;
      if (auditEvidenceId) params.evidence_id = auditEvidenceId;

      const res = await axios.get('/api/hospital/audit-trail', { ...authHeader, params });
      if (res?.data?.audit_trail) setAuditLogs(res.data.audit_trail);
    } catch {
      // ignore
    } finally {
      setAuditLoading(false);
    }
  }, [authHeader, auditSearch, auditActivityType, auditDateFrom, auditDateTo, auditEvidenceId]);

  const fetchCases = useCallback(async () => {
    try {
      const res = await axios.get('/api/hospital/cases', authHeader);
      if (res?.data?.cases) setCases(res.data.cases);
    } catch {
      // ignore
    }
  }, [authHeader]);

  const fetchDoctors = useCallback(async () => {
    setDoctorsLoading(true);
    setDoctorsError('');
    try {
      const res = await axios.get('/api/hospital/doctors', authHeader);
      setDoctors(Array.isArray(res.data?.doctors) ? res.data.doctors : []);
      if (res.data?.eligibility) setDoctorEligibility(res.data.eligibility);
    } catch (err: any) {
      setDoctors([]);
      setDoctorsError(err.response?.data?.error || 'Failed to load eligible medical officers from server.');
    } finally {
      setDoctorsLoading(false);
    }
  }, [authHeader]);

  const openAllocateModal = useCallback((ev: HospitalEvidenceItem) => {
    setAllocateModalReport(ev);
    setSelectedDoctorId('');
    setDoctorDropdownOpen(false);
    setAllocateExamType('Clinical Injury Examination');
    setAllocateInstructions('');
    setAllocateError('');
  }, []);

  const openReassignModal = useCallback((ev: HospitalEvidenceItem) => {
    setViewAssignmentItem(null);
    setReassignModalReport(ev);
    setReassignDoctorId('');
    setReassignDropdownOpen(false);
    setReassignReason('');
    setReassignExamType(ev.allocation?.examination_type || 'Clinical Injury Examination');
    setReassignInstructions(ev.allocation?.instructions || '');
    setReassignError('');
  }, []);

  useEffect(() => {
    if (allocateModalReport || reassignModalReport) {
      fetchDoctors();
    }
  }, [allocateModalReport, reassignModalReport, fetchDoctors]);

  const fetchTimeline = useCallback(async (repId: number) => {
    if (!repId) return;
    setTimelineLoading(true);
    try {
      const res = await axios.get(`/api/continuity/timeline/${repId}`, authHeader);
      setTimelineEvents(res.data?.timeline || []);
    } catch {
      setTimelineEvents([]);
    } finally {
      setTimelineLoading(false);
    }
  }, [authHeader]);

  // Initial & Tab-dependent triggers
  useEffect(() => {
    fetchDashboard();
    fetchEvidence();
    fetchExaminations();
    fetchCases();
    fetchSystemHealth();
  }, [fetchDashboard, fetchEvidence, fetchExaminations, fetchCases, fetchSystemHealth]);

  useEffect(() => {
    document.title = activeTab === 'evidence' ? 'Medical Evidence — CIPHORA' : 'Hospital Dashboard — CIPHORA';
  }, [activeTab]);

  useEffect(() => {
    if (!moreMenuState) return;
    const handleOutside = (e: MouseEvent) => {
      if (moreMenuRef.current && !moreMenuRef.current.contains(e.target as Node)) {
        setMoreMenuState(null);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMoreMenuState(null);
    };
    const handleScrollResize = () => setMoreMenuState(null);
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('scroll', handleScrollResize, true);
    window.addEventListener('resize', handleScrollResize);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('scroll', handleScrollResize, true);
      window.removeEventListener('resize', handleScrollResize);
    };
  }, [moreMenuState]);

  useEffect(() => {
    setEvidencePage(1);
  }, [evidenceSearch, evidenceCategoryFilter, evidenceSortBy, evidencePageSize]);

  useEffect(() => {
    if (activeTab === 'evidence') fetchEvidence();
    if (activeTab === 'examinations') fetchExaminations();
    if (activeTab === 'handover') fetchTransfers();
    if (activeTab === 'history') fetchAuditLogs();
    if (activeTab === 'continuity' && timelineReportId) fetchTimeline(Number(timelineReportId));
  }, [activeTab, fetchEvidence, fetchExaminations, fetchTransfers, fetchAuditLogs, fetchTimeline, timelineReportId]);

  const handleRefreshAll = () => {
    setRefreshing(true);
    fetchDashboard();
    fetchEvidence();
    fetchSystemHealth(true);
    if (activeTab === 'examinations') fetchExaminations();
    if (activeTab === 'handover') fetchTransfers();
    if (activeTab === 'history') fetchAuditLogs();
    if (activeTab === 'continuity' && timelineReportId) fetchTimeline(Number(timelineReportId));
  };

  // Open Registration Modal with completely clean empty fields
  const openRegisterEvidenceModal = () => {
    setRegCrimeId('');
    setRegEvidenceName('');
    setRegEvidenceType('blood_dna');
    setRegCondition('');
    setRegSealInfo('');
    setRegStorageDetails('');
    setRegCollectionDate(new Date().toISOString().split('T')[0]);
    setRegCollectionDetails('');
    setRegDoctorName('');
    setRegDescription('');
    setRegFile(null);
    setRegError('');
    setRegisterModalOpen(true);
  };

  // Registration Submit Handler
  const handleRegisterEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegError('');
    if (!regCrimeId) {
      setRegError('Please select an active Case / FIR.');
      return;
    }
    if (!regEvidenceName.trim()) {
      setRegError('Evidence label or name is required.');
      return;
    }

    setRegSubmitting(true);
    try {
      const formData = new FormData();
      formData.append('crime_id', regCrimeId);
      formData.append('evidence_name', regEvidenceName.trim());
      formData.append('evidence_type', regEvidenceType);
      formData.append('condition', regCondition.trim());
      formData.append('seal_information', regSealInfo.trim());
      formData.append('storage_details', regStorageDetails.trim());
      formData.append('collection_date', regCollectionDate);
      formData.append('collection_details', regCollectionDetails.trim());
      formData.append('doctor_name', regDoctorName.trim());
      formData.append('description', regDescription.trim());
      if (regFile) formData.append('file', regFile);

      await axios.post('/api/hospital/evidence', formData, {
        ...authHeader,
        headers: {
          ...authHeader.headers,
          'Content-Type': 'multipart/form-data'
        }
      });

      setRegisterModalOpen(false);
      // Reset form
      setRegCrimeId('');
      setRegEvidenceName('');
      setRegEvidenceType('blood_dna');
      setRegCondition('');
      setRegSealInfo('');
      setRegStorageDetails('');
      setRegCollectionDate(new Date().toISOString().split('T')[0]);
      setRegCollectionDetails('');
      setRegDoctorName('');
      setRegDescription('');
      setRegFile(null);
      setRegError('');
      fetchDashboard();
      fetchEvidence();
    } catch (err: any) {
      setRegError(err.response?.data?.error || 'Failed to register medical evidence.');
    } finally {
      setRegSubmitting(false);
    }
  };

  // Allocation Submit Handler
  const handleAllocateDoctor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!allocateModalReport || !selectedDoctorId) {
      setAllocateError('Please select a doctor to allocate this exhibit.');
      return;
    }

    setAllocateSubmitting(true);
    setAllocateError('');
    try {
      const targetEvId = formatEvidenceId(allocateModalReport.report_id);
      await axios.post('/api/hospital/allocate-doctor', {
        report_id: allocateModalReport.report_id,
        doctor_id: Number(selectedDoctorId),
        examination_type: allocateExamType,
        instructions: allocateInstructions.trim(),
      }, authHeader);

      setAllocateModalReport(null);
      setSelectedDoctorId('');
      setDoctorDropdownOpen(false);
      setAllocateInstructions('');
      const feedbackMsg = `Medical officer allocated cleanly to ${targetEvId}.`;
      setEvidenceActionFeedback({ type: 'success', message: feedbackMsg });
      setExamActionFeedback({ type: 'success', message: feedbackMsg });
      fetchDashboard();
      fetchEvidence();
      fetchExaminations();
      fetchAuditLogs();
    } catch (err: any) {
      setAllocateError(err.response?.data?.error || 'Failed to allocate doctor.');
    } finally {
      setAllocateSubmitting(false);
    }
  };

  // Reassignment Submit Handler
  const handleReassignDoctor = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reassignModalReport || !reassignDoctorId) {
      setReassignError('Please select a different approved medical officer.');
      return;
    }
    if (reassignReason.trim().length < 5) {
      setReassignError('A mandatory reassignment reason (at least 5 characters) is required.');
      return;
    }

    setReassignSubmitting(true);
    setReassignError('');
    try {
      const targetEvId = formatEvidenceId(reassignModalReport.report_id);
      const res = await axios.post('/api/hospital/reassign-doctor', {
        report_id: reassignModalReport.report_id,
        new_doctor_id: Number(reassignDoctorId),
        reason: reassignReason.trim(),
        examination_type: reassignExamType,
        instructions: reassignInstructions.trim(),
      }, authHeader);

      setReassignModalReport(null);
      setReassignDoctorId('');
      setReassignDropdownOpen(false);
      setReassignReason('');
      const msg = res.data?.message || `Reassigned ${targetEvId} with audit trail preserved.`;
      setEvidenceActionFeedback({ type: 'success', message: msg });
      setExamActionFeedback({ type: 'success', message: msg });
      fetchDashboard();
      fetchEvidence();
      fetchExaminations();
      fetchAuditLogs();
    } catch (err: any) {
      setReassignError(err.response?.data?.error || 'Failed to reassign doctor.');
    } finally {
      setReassignSubmitting(false);
    }
  };

  const resolveOrderForEvidence = useCallback(
    async (ev: HospitalEvidenceItem): Promise<ExaminationOrder | null> => {
      const allocId = ev.allocation?.allocated_report_id;
      let match = examinations.find(
        (ord) => (allocId && ord.allocated_report_id === allocId) || ord.report_id === ev.report_id
      );
      if (match) return match;
      try {
        const res = await axios.get('/api/hospital/examinations', authHeader);
        const list: ExaminationOrder[] = res.data?.examinations || [];
        setExaminations(list);
        match = list.find(
          (ord) => (allocId && ord.allocated_report_id === allocId) || ord.report_id === ev.report_id
        );
        return match || null;
      } catch {
        return null;
      }
    },
    [examinations, authHeader]
  );

  const allocatableEvidence = useMemo(
    () =>
      evidenceList.filter((item) => {
        const st = item.assignment_state || 'NOT_ASSIGNED';
        return item.can_allocate ?? (st === 'NOT_ASSIGNED' || st === 'CANCELLED');
      }),
    [evidenceList]
  );

  // Draft Findings Submit Handler (only permitted prior to doctor report finalization)
  const handleSaveFindings = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!findingsModalOrder) return;
    if (!examFindingsText.trim()) {
      setFindingsError('Findings and clinical observations are required.');
      return;
    }

    setFindingsSubmitting(true);
    setFindingsError('');
    try {
      const res = await axios.post(`/api/hospital/examinations/${findingsModalOrder.allocated_report_id}/findings`, {
        status: examFindingsStatus,
        findings: examFindingsText.trim()
      }, authHeader);

      setFindingsModalOrder(null);
      setExamFindingsText('');
      setExamActionFeedback({
        type: 'success',
        message: res.data?.message || `Draft findings saved on Order ORD-${findingsModalOrder.allocated_report_id.toString().padStart(4, '0')}.`
      });
      fetchExaminations();
      fetchDashboard();
      fetchAuditLogs();
    } catch (err: any) {
      const errMsg = err.response?.data?.error || 'Failed to save examination findings.';
      setFindingsError(errMsg);
    } finally {
      setFindingsSubmitting(false);
    }
  };

  // Formal Post-Submission Correction Handler (preserves original v1 & creates new version)
  const handleSubmitCorrection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!findingsModalOrder) return;
    if (correctionReason.trim().length < 5) {
      setCorrectionError('A formal correction reason (at least 5 characters) is required.');
      return;
    }
    if (!correctionFindings.trim()) {
      setCorrectionError('Updated examination findings are required.');
      return;
    }

    setCorrectionSubmitting(true);
    setCorrectionError('');
    try {
      const token = getAuthToken();
      const res = await axios.post(
        `/api/hospital/examinations/${findingsModalOrder.allocated_report_id}/correction`,
        {
          correction_reason: correctionReason.trim(),
          examination_findings: correctionFindings.trim(),
          conclusions: correctionConclusions.trim()
        },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setFindingsModalOrder(null);
      setCorrectionMode(false);
      setCorrectionReason('');
      setCorrectionFindings('');
      setCorrectionConclusions('');
      setExamActionFeedback({
        type: 'success',
        message: res.data?.message || 'Formal report correction recorded with original version preserved.'
      });
      fetchExaminations();
      fetchDashboard();
      fetchAuditLogs();
    } catch (err: any) {
      setCorrectionError(err.response?.data?.error || 'Failed to record formal correction.');
    } finally {
      setCorrectionSubmitting(false);
    }
  };

  const openForwardModal = useCallback(async (order: ExaminationOrder) => {
    setFindingsModalOrder(null);
    setReviewReportOrder(null);
    setForwardModalOrder(order);
    setForwardRecipients([]);
    setForwardStationId('');
    setForwardRemarks('');
    setForwardConfirmed(false);
    setForwardError('');
    setForwardRecipientsLoading(true);
    try {
      const token = getAuthToken();
      const res = await axios.get(`/api/hospital/examinations/${order.allocated_report_id}/police-recipients`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      const recips: any[] = res.data?.recipients || (order as any).authorized_police_recipients || [];
      setForwardRecipients(recips);
      if (recips.length === 1) {
        setForwardStationId(recips[0].station_id);
      }
    } catch (err: any) {
      const fallback = (order as any).authorized_police_recipients || [];
      setForwardRecipients(fallback);
      if (fallback.length === 1) setForwardStationId(fallback[0].station_id);
      if (fallback.length === 0) {
        setForwardError(err.response?.data?.error || 'Failed to load authorized Police Station recipients for this FIR.');
      }
    } finally {
      setForwardRecipientsLoading(false);
    }
  }, []);

  const handleForwardMedicalReport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!forwardModalOrder) return;
    if (!forwardStationId) {
      setForwardError('Please select an authorized Police Station associated with this FIR.');
      return;
    }
    if (!forwardConfirmed) {
      setForwardError('Please confirm that you have verified this report before forwarding to Police.');
      return;
    }
    setForwardSubmitting(true);
    setForwardError('');
    try {
      const token = getAuthToken();
      const res = await axios.post(
        `/api/hospital/examinations/${forwardModalOrder.allocated_report_id}/forward`,
        {
          station_id: Number(forwardStationId),
          remarks: forwardRemarks.trim(),
          confirmed: true,
        },
        { headers: token ? { Authorization: `Bearer ${token}` } : {} }
      );
      setForwardModalOrder(null);
      setForwardConfirmed(false);
      setForwardRemarks('');
      const msg = res.data?.message || 'Medical report forwarded to authorized Police Station.';
      setExamActionFeedback({ type: 'success', message: msg });
      setEvidenceActionFeedback({ type: 'success', message: msg });
      fetchExaminations();
      fetchDashboard();
      fetchEvidence();
      fetchAuditLogs();
    } catch (err: any) {
      setForwardError(err.response?.data?.error || 'Failed to forward medical report to Police.');
    } finally {
      setForwardSubmitting(false);
    }
  };

  // Review Submitted Doctor Report Handler
  const handleReviewDoctorReport = async (decision: 'ACKNOWLEDGED' | 'RETURN_FOR_CORRECTION') => {
    if (!reviewReportOrder) return;
    if (decision === 'RETURN_FOR_CORRECTION' && reviewComments.trim().length < 5) {
      setReviewError('Correction comments (at least 5 characters) are required when returning a report.');
      return;
    }
    setReviewSubmitting(true);
    setReviewError('');
    try {
      const token = getAuthToken();
      const res = await axios.post(
        `/api/hospital/examinations/${reviewReportOrder.allocated_report_id}/review`,
        { decision, comments: reviewComments.trim() },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setReviewReportOrder(null);
      setReviewComments('');
      setExamActionFeedback({
        type: 'success',
        message: res.data?.message || (decision === 'ACKNOWLEDGED' ? 'Medical report acknowledged and logged.' : 'Doctor report returned for correction.')
      });
      await Promise.all([fetchExaminations(), fetchDashboard(), fetchAuditLogs()]);
    } catch (err: any) {
      setReviewError(err.response?.data?.error || 'Failed to record hospital report review.');
    } finally {
      setReviewSubmitting(false);
    }
  };

  // Reject Transfer Handler
  const handleRejectTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rejectTargetTransfer) return;
    if (!rejectReason.trim() || rejectReason.trim().length < 5) {
      setRejectError('A valid rejection reason (at least 5 characters) is mandatory.');
      return;
    }

    setRejectSubmitting(true);
    setRejectError('');
    try {
      await axios.post('/api/evidence/custody/handshake/reject', {
        transfer_code: rejectTargetTransfer.transfer_code,
        rejection_reason: rejectReason.trim()
      }, authHeader);

      setRejectModalOpen(false);
      setRejectTargetTransfer(null);
      setRejectReason('');
      fetchTransfers();
      fetchDashboard();
    } catch (err: any) {
      setRejectError(err.response?.data?.error || 'Failed to decline custody transfer.');
    } finally {
      setRejectSubmitting(false);
    }
  };

  // Metric Values calculated from database
  const metrics = dashData?.metrics || {};
  const totalMedicalCases = metrics.total_medical_cases ?? 0;
  const medicalEvidenceRecords = metrics.medical_evidence_records ?? 0;
  const pendingPoliceRequests = metrics.pending_police_requests ?? 0;
  const pendingEvidenceReceipts = metrics.pending_evidence_receipts ?? 0;
  const acceptedEvidence = metrics.accepted_evidence ?? 0;
  const pendingLabTransfers = metrics.pending_lab_transfers ?? 0;

  const custodyEvidence: HospitalEvidenceItem[] = (dashData?.custody_evidence && dashData.custody_evidence.length > 0)
    ? dashData.custody_evidence
    : evidenceList;
  const recentMedicalEvidence: HospitalEvidenceItem[] = dashData?.recent_medical_evidence || [];
  const recentActivities: any[] = dashData?.recent_activity || [];

  return (
    <AppLayout
      navItems={navItems}
      activeNavId={activeTab}
      onSelectNav={(id) => setActiveTab(id)}
      title="Hospital Forensic Dashboard"
      subtitle="Clinical evidence, medical records, doctor examinations, and authorized chain-of-custody"
      role={user.role || 'hospital'}
      username={user.username || 'Hospital Administrator'}
      kmsStatus={kmsHealthStatus}
      blockchainStatus={blockchainHealthStatus}
      blockchainReason={blockchainHealthReason}
      onRetrySystemStatus={() => {
        fetchSystemHealth(true);
      }}
      onRefresh={handleRefreshAll}
      refreshing={refreshing}
      polishedShell
    >
      {/* ============================================================ */}
      {/* 1. VIEW: MAIN DASHBOARD OVERVIEW                             */}
      {/* ============================================================ */}
      {activeTab === 'dashboard' && (
        <div className="space-y-4">
          {/* Unboxed Header + Action Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
            <div className="space-y-0.5">
              <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
                HOSPITAL
              </span>
              <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
                Dashboard
              </h1>
              <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
                Clinical evidence intake, facility custody, doctor allocations, and lab handovers.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleRefreshAll}
                disabled={refreshing}
                className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
              >
                {refreshing ? 'Refreshing' : 'Refresh'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setHandshakeMode('acknowledge');
                  setHandshakeModalOpen(true);
                }}
                className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap"
              >
                Receive Transfer
              </button>
              <button
                type="button"
                onClick={() => {
                  setHandshakeMode('initiate');
                  setPreselectedReportId(undefined);
                  setHandshakeModalOpen(true);
                }}
                className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap"
              >
                Transfer to Lab
              </button>
              <button
                type="button"
                onClick={openRegisterEvidenceModal}
                className="h-9 px-4 rounded-lg bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-[13px] font-semibold whitespace-nowrap transition-colors"
              >
                + Register Evidence
              </button>
            </div>
          </div>

          {/* 6 Unified Summary Metric Cards */}
          <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Medical Cases</span>
              <p className="text-xl font-bold font-mono text-[#F5F5F5]">{totalMedicalCases}</p>
              <span className="text-[11px] text-[#a8a8b0] block">Cases with exhibits</span>
            </div>

            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Medical Evidence</span>
              <p className="text-xl font-bold font-mono text-[#F5F5F5]">{medicalEvidenceRecords}</p>
              <span className="text-[11px] text-[#a8a8b0] block">MLC &amp; clinical samples</span>
            </div>

            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Police Requests</span>
              <p className={`text-xl font-bold font-mono ${pendingPoliceRequests > 0 ? 'text-[#f5c542]' : 'text-[#F5F5F5]'}`}>{pendingPoliceRequests}</p>
              <span className="text-[11px] text-[#a8a8b0] block">Awaiting clinical exam</span>
            </div>

            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Pending Receipts</span>
              <p className={`text-xl font-bold font-mono ${pendingEvidenceReceipts > 0 ? 'text-[#f5c542]' : 'text-[#F5F5F5]'}`}>{pendingEvidenceReceipts}</p>
              <span className="text-[11px] text-[#a8a8b0] block">Awaiting hospital claim</span>
            </div>

            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Accepted Evidence</span>
              <p className="text-xl font-bold font-mono text-[#34D399]">{acceptedEvidence}</p>
              <span className="text-[11px] text-[#a8a8b0] block">In facility custody</span>
            </div>

            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Lab Transfers</span>
              <p className="text-xl font-bold font-mono text-[#F5F5F5]">{pendingLabTransfers}</p>
              <span className="text-[11px] text-[#a8a8b0] block">En route to FSL</span>
            </div>
          </div>

          {/* Evidence Currently in Hospital Custody */}
          <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
            <div className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-[#2c2c31]">
              <div>
                <h2 className="text-sm font-semibold text-[#F5F5F5]">Evidence in Hospital Custody</h2>
                <p className="text-xs text-[#a8a8b0]">Active exhibits accepted and secured in facility custody</p>
              </div>
              <StatusBadge label={`${custodyEvidence.length} In custody`} variant="active" />
            </div>

            <div className="overflow-x-auto">
              <table className="w-full border-collapse">
                <thead>
                  <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                    <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                    <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Case</th>
                    <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Type</th>
                    <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Custodian</th>
                    <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Custody</th>
                    <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {custodyEvidence.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="text-center py-8 text-xs text-[#a8a8b0]">
                        No evidence exhibits currently held in hospital custody.
                      </td>
                    </tr>
                  ) : (
                    custodyEvidence.map((ev) => (
                      <tr key={ev.report_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                        <td className="px-4 py-3 align-middle">
                          <div className="space-y-0.5 leading-tight">
                            <span className="block font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap">
                              {ev.exhibit_id || formatEvidenceId(ev.report_id)}
                            </span>
                            <p className="text-[13px] font-medium text-[#F5F5F5]">{ev.evidence_name}</p>
                          </div>
                        </td>
                        <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                          {ev.fir_no}
                        </td>
                        <td className="px-4 py-3 align-middle text-xs text-[#a8a8b0] capitalize whitespace-nowrap">
                          {ev.evidence_type}
                        </td>
                        <td className="px-4 py-3 align-middle text-[13px] text-[#F5F5F5]">
                          {cleanCustodianLabel(ev.custodian_name) || 'Hospital'}
                        </td>
                        <td className="px-4 py-3 align-middle whitespace-nowrap">
                          <StatusBadge
                            label={ev.is_pending_transfer ? 'Pending transfer' : (ev.custody_status || ev.transfer_status || 'In hospital custody')}
                            variant={ev.is_pending_transfer ? 'idle' : ev.is_viewer_custodian === false ? 'moved' : 'active'}
                          />
                        </td>
                        <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setDetailModalItem(ev)}
                            className="h-8 px-3 rounded-md border border-[#2c2c31] hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap"
                            title="View Evidence Details & Custody History"
                          >
                            View
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Two Section Row: Recent Medical Evidence & Recent Activity */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="lg:col-span-2 rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              <div className="px-4 py-3 flex items-center justify-between border-b border-[#2c2c31]">
                <div>
                  <h2 className="text-sm font-semibold text-[#F5F5F5]">Recent Medical Evidence</h2>
                  <p className="text-xs text-[#a8a8b0]">Medico-legal cases, biological specimens and clinical records</p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('evidence')}
                  className="h-8 px-3 rounded-md border border-[#2c2c31] text-xs font-medium text-[#f5c542] hover:bg-[#1E1E22] whitespace-nowrap"
                >
                  View All
                </button>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                  <thead>
                    <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Case</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Seal / Condition</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Custody</th>
                      <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentMedicalEvidence.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="text-center py-8 text-xs text-[#a8a8b0]">
                          No medical forensic evidence registered yet.
                        </td>
                      </tr>
                    ) : (
                      recentMedicalEvidence.map((ev) => (
                        <tr key={ev.report_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                          <td className="px-4 py-3 align-middle">
                            <div className="space-y-0.5 leading-tight">
                              <span className="block font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap">
                                {formatEvidenceId(ev.report_id)}
                              </span>
                              <p className="text-[13px] font-medium text-[#F5F5F5]">{ev.evidence_name}</p>
                            </div>
                          </td>
                          <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                            {ev.fir_no}
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <p className="text-[13px] text-[#F5F5F5]">{ev.condition}</p>
                            <p className="text-[11.5px] text-[#a8a8b0]">{ev.seal_information}</p>
                          </td>
                          <td className="px-4 py-3 align-middle whitespace-nowrap">
                            <StatusBadge
                              label={ev.is_pending_transfer ? 'Pending transfer' : (ev.custody_status || 'In hospital custody')}
                              variant={ev.is_pending_transfer ? 'idle' : ev.is_viewer_custodian === false ? 'moved' : 'active'}
                            />
                          </td>
                          <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => setDetailModalItem(ev)}
                              className="h-8 px-3 rounded-md border border-[#2c2c31] hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap"
                            >
                              View
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-4 space-y-3">
              <div className="flex items-center justify-between pb-2.5 border-b border-[#2c2c31]">
                <div>
                  <h2 className="text-sm font-semibold text-[#F5F5F5]">Recent Activity</h2>
                  <p className="text-xs text-[#a8a8b0]">Custodial &amp; audit events</p>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveTab('history')}
                  className="h-8 px-3 rounded-md border border-[#2c2c31] text-xs font-medium text-[#f5c542] hover:bg-[#1E1E22] whitespace-nowrap"
                >
                  Audit Trail
                </button>
              </div>

              <div className="space-y-2">
                {recentActivities.length === 0 ? (
                  <div className="text-center py-8 text-xs text-[#a8a8b0]">
                    No hospital activity recorded yet.
                  </div>
                ) : (
                  recentActivities.map((act: any, idx: number) => (
                    <div
                      key={act.log_id || idx}
                      className="p-2.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] space-y-1"
                    >
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-mono text-[#f5c542]">Log #{act.log_id}</span>
                        <span className="text-[#a8a8b0]">{formatDateTime(act.created_at)}</span>
                      </div>
                      <p className="text-xs text-[#F5F5F5] font-medium leading-relaxed line-clamp-2">
                        {act.action}
                      </p>
                      <span className="text-[11px] text-[#a8a8b0] block">{act.user_name}</span>
                    </div>
                  ))
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* 2. VIEW: MEDICAL EVIDENCE                                    */}
      {/* ============================================================ */}
      {activeTab === 'evidence' && (() => {
        const filteredEvidence = evidenceList
          .filter((ev) => {
            if (evidenceCategoryFilter !== 'ALL' && ev.evidence_type !== evidenceCategoryFilter) return false;
            if (evidenceSearch.trim()) {
              const q = evidenceSearch.toLowerCase().trim();
              const matchId = formatEvidenceId(ev.report_id).toLowerCase().includes(q);
              const matchName = (ev.evidence_name || '').toLowerCase().includes(q);
              const matchFir = (ev.fir_no || '').toLowerCase().includes(q);
              const matchDoc = (ev.allocation?.doctor_name || ev.doctor_name || '').toLowerCase().includes(q);
              if (!matchId && !matchName && !matchFir && !matchDoc) return false;
            }
            return true;
          })
          .sort((a, b) => {
            if (evidenceSortBy === 'id_asc') return a.report_id - b.report_id;
            if (evidenceSortBy === 'id_desc') return b.report_id - a.report_id;
            const da = Date.parse(a.created_at || a.collection_date || '') || a.report_id;
            const db = Date.parse(b.created_at || b.collection_date || '') || b.report_id;
            return evidenceSortBy === 'date_asc' ? da - db : db - da;
          });

        const totalFiltered = filteredEvidence.length;
        const totalPages = Math.max(1, Math.ceil(totalFiltered / evidencePageSize));
        const safePage = Math.min(evidencePage, totalPages);
        const startIdx = totalFiltered === 0 ? 0 : (safePage - 1) * evidencePageSize;
        const pagedEvidence = filteredEvidence.slice(startIdx, startIdx + evidencePageSize);
        const showingStart = totalFiltered === 0 ? 0 : startIdx + 1;
        const showingEnd = Math.min(startIdx + evidencePageSize, totalFiltered);

        const openMoreMenu = (e: React.MouseEvent<HTMLButtonElement>, ev: HospitalEvidenceItem) => {
          e.stopPropagation();
          if (moreMenuState?.ev.report_id === ev.report_id) {
            setMoreMenuState(null);
            return;
          }
          const rect = e.currentTarget.getBoundingClientRect();
          const openUp = window.innerHeight - rect.bottom < 160;
          setMoreMenuState({
            ev,
            top: openUp ? rect.top - 6 : rect.bottom + 6,
            right: Math.max(12, window.innerWidth - rect.right),
            openUp,
          });
        };

        const handleDownloadFromMenu = async (ev: HospitalEvidenceItem) => {
          const ord = await resolveOrderForEvidence(ev);
          if (ord?.doctor_report) {
            const payload = {
              exhibit_id: formatEvidenceId(ev.report_id),
              fir_no: ev.fir_no,
              evidence_name: ev.evidence_name,
              doctor_name: formatDoctorDisplayName(ord.doctor_name),
              doctor_report: ord.doctor_report,
            };
            const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
            const url = window.URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = url;
            link.download = `${ord.doctor_report.report_ref || formatEvidenceId(ev.report_id)}_report.json`;
            document.body.appendChild(link);
            link.click();
            link.remove();
            window.URL.revokeObjectURL(url);
            return;
          }
          if (ev.has_attachment) {
            try {
              const res = await axios.get(`/api/evidence/download/${ev.report_id}`, {
                ...authHeader,
                responseType: 'blob',
              });
              const url = window.URL.createObjectURL(new Blob([res.data]));
              const link = document.createElement('a');
              link.href = url;
              link.download = ev.file_name || `${formatEvidenceId(ev.report_id)}_evidence`;
              document.body.appendChild(link);
              link.click();
              link.remove();
              window.URL.revokeObjectURL(url);
            } catch {
              setEvidenceActionFeedback({ type: 'error', message: 'Unable to download report or exhibit attachment.' });
            }
            return;
          }
          setDetailModalItem(ev);
        };

        const renderPrimaryActionBtn = (ev: HospitalEvidenceItem, fullWidth = false) => {
          const assignState = ev.assignment_state || 'NOT_ASSIGNED';
          const btnClass = `${fullWidth ? 'w-full' : ''} h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2`;

          if (assignState === 'NOT_ASSIGNED' || assignState === 'CANCELLED') {
            return (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  openAllocateModal(ev);
                }}
                className={btnClass}
              >
                Assign Doctor
              </button>
            );
          }
          if (assignState === 'DECLINED') {
            return (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  openReassignModal(ev);
                }}
                className={btnClass}
              >
                Reassign Doctor
              </button>
            );
          }
          if (assignState === 'ASSIGNED' || assignState === 'ACCEPTED') {
            return (
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  setViewAssignmentItem(ev);
                }}
                className={btnClass}
              >
                View Assignment
              </button>
            );
          }
          if (assignState === 'IN_PROGRESS') {
            return (
              <button
                type="button"
                onClick={async (e) => {
                  e.stopPropagation();
                  const ord = await resolveOrderForEvidence(ev);
                  if (ord) {
                    setFindingsModalOrder(ord);
                    setFindingsError('');
                    setExamFindingsStatus(ord.examination_status || 'IN_PROGRESS');
                    setExamFindingsText(ord.findings || '');
                    setCorrectionMode(false);
                    setCorrectionError('');
                  } else {
                    setActiveTab('examinations');
                  }
                }}
                className={btnClass}
              >
                View Exam
              </button>
            );
          }
          if (assignState === 'REPORT_SUBMITTED') {
            return (
              <button
                type="button"
                onClick={async (e) => {
                  e.stopPropagation();
                  const ord = await resolveOrderForEvidence(ev);
                  if (ord) {
                    setReviewReportOrder(ord);
                    setReviewComments('');
                    setReviewError('');
                  } else {
                    setActiveTab('examinations');
                  }
                }}
                className={btnClass}
              >
                Review Findings
              </button>
            );
          }
          return (
            <button
              type="button"
              onClick={async (e) => {
                e.stopPropagation();
                const ord = await resolveOrderForEvidence(ev);
                if (ord) {
                  setFindingsModalOrder(ord);
                  setFindingsError('');
                  setCorrectionMode(false);
                  setCorrectionError('');
                } else {
                  setActiveTab('examinations');
                }
              }}
              className={btnClass}
            >
              View Report
            </button>
          );
        };

        const renderExaminationCell = (ev: HospitalEvidenceItem) => {
          const assignState = ev.assignment_state || 'NOT_ASSIGNED';
          if (assignState === 'NOT_ASSIGNED' || assignState === 'CANCELLED') {
            return (
              <div className="space-y-0.5 leading-tight">
                <p className="text-[13px] font-medium text-[#a8a8b0]">Unassigned</p>
                <p className="text-[11.5px] text-[#a8a8b0]">No doctor assigned</p>
              </div>
            );
          }
          const docName = formatDoctorDisplayName(ev.allocation?.doctor_name || ev.doctor_name);
          const statusMap: Record<string, { label: string; cls: string }> = {
            COMPLETED: { label: 'Completed', cls: 'text-[#34D399]' },
            REPORT_SUBMITTED: { label: 'Report Ready', cls: 'text-[#34D399]' },
            IN_PROGRESS: { label: 'In Progress', cls: 'text-[#F59E0B]' },
            ACCEPTED: { label: 'Accepted', cls: 'text-[#F59E0B]' },
            ASSIGNED: { label: 'Assigned', cls: 'text-[#F59E0B]' },
            DECLINED: { label: 'Declined', cls: 'text-[#E5484D]' },
          };
          const stInfo = statusMap[assignState] || { label: 'In Progress', cls: 'text-[#F59E0B]' };
          return (
            <div className="space-y-0.5 leading-tight">
              <p className={`text-[13px] font-semibold whitespace-nowrap ${stInfo.cls}`}>{stInfo.label}</p>
              <p className="text-[11.5px] text-[#a8a8b0] truncate" title={docName}>{docName}</p>
            </div>
          );
        };

        return (
          <div className="space-y-4">
            {/* Page Header */}
            <div className="space-y-0.5">
              <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
                HOSPITAL
              </span>
              <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
                Medical Evidence
              </h1>
              <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
                Manage clinical and medico-legal exhibits, custody records, doctor assignments, and examination reports.
              </p>
            </div>

            {/* Real-app Blockchain Offline Impact Notice (compact single-line bar) */}
            {blockchainHealthStatus === 'offline' && (
              <div
                role="status"
                className="rounded-lg bg-[#151518] border border-[#2c2c31] px-3.5 py-2 text-xs text-[#a8a8b0] flex flex-col lg:flex-row lg:items-center justify-between gap-2"
              >
                <div className="flex items-start sm:items-center gap-2">
                  <span className="w-1.5 h-1.5 rounded-full bg-[#F59E0B] mt-1.5 sm:mt-0 shrink-0" />
                  <p className="leading-snug">
                    <strong className="text-[#F5F5F5] font-semibold">Blockchain offline:</strong>{' '}
                    {blockchainHealthReason || 'Exhibits, SHA-256 hashes, KMS signatures, exams, and transfers save to PostgreSQL normally; new on-chain anchoring is paused until Ganache reconnects.'}
                  </p>
                </div>
                <span className="text-[11px] font-mono text-[#a8a8b0] whitespace-nowrap shrink-0">
                  Local DB &amp; KMS active
                </span>
              </div>
            )}

            {/* Single-row Compact Toolbar */}
            <div className="flex flex-wrap items-center gap-2.5">
              <input
                type="text"
                aria-label="Search medical evidence"
                placeholder="Search exhibit ID, label or FIR"
                value={evidenceSearch}
                onChange={(e) => setEvidenceSearch(e.target.value)}
                className="flex-1 min-w-[240px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
              />
              <select
                value={evidenceCategoryFilter}
                onChange={(e) => setEvidenceCategoryFilter(e.target.value)}
                aria-label="Filter evidence by category"
                className="w-full sm:w-auto h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
              >
                {MEDICAL_CATEGORIES.map((cat) => (
                  <option key={cat.id} value={cat.id}>{cat.label}</option>
                ))}
              </select>
              <div className="ml-auto flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={fetchEvidence}
                  disabled={evidenceLoading}
                  className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50 focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
                >
                  {evidenceLoading ? 'Refreshing' : 'Refresh'}
                </button>
                <button
                  type="button"
                  onClick={openRegisterEvidenceModal}
                  className="h-9 px-4 rounded-lg bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-[13px] font-semibold whitespace-nowrap transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
                >
                  + Register Evidence
                </button>
              </div>
            </div>

            {evidenceActionFeedback && (
              <div
                role="status"
                className={`px-3.5 py-2.5 rounded-lg border flex items-center justify-between gap-3 text-xs ${
                  evidenceActionFeedback.type === 'success'
                    ? 'bg-[#151518] border-[#2c2c31] text-[#E8DCC0]'
                    : 'bg-[#1C1011] border-[#E5484D]/40 text-[#E5484D]'
                }`}
              >
                <span>{evidenceActionFeedback.message}</span>
                <button
                  type="button"
                  onClick={() => setEvidenceActionFeedback(null)}
                  className="h-7 px-2.5 rounded text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] whitespace-nowrap"
                >
                  Dismiss
                </button>
              </div>
            )}

            {/* Full-bleed Table Card */}
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              {evidenceError && !evidenceLoading ? (
                <div className="py-10 px-4 text-center space-y-3">
                  <p className="text-sm font-medium text-[#E5484D]">{evidenceError}</p>
                  <button
                    type="button"
                    onClick={fetchEvidence}
                    className="h-8 px-3.5 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                  >
                    Retry
                  </button>
                </div>
              ) : evidenceLoading && evidenceList.length === 0 ? (
                <div className="p-4 space-y-2" aria-label="Loading medical evidence">
                  {[0, 1, 2, 3].map((idx) => (
                    <div key={idx} className="h-14 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] animate-pulse px-4 flex items-center justify-between gap-4">
                      <div className="h-3.5 w-20 rounded bg-[#222225]" />
                      <div className="h-3.5 w-44 rounded bg-[#222225]" />
                      <div className="h-3.5 w-24 rounded bg-[#222225] hidden md:block" />
                      <div className="h-3.5 w-28 rounded bg-[#222225] hidden lg:block" />
                      <div className="h-7 w-24 rounded bg-[#222225]" />
                    </div>
                  ))}
                </div>
              ) : pagedEvidence.length === 0 ? (
                <div className="py-10 px-4 text-center space-y-3">
                  <p className="text-xs text-[#a8a8b0]">
                    {evidenceList.length === 0
                      ? 'No medical evidence has been registered yet.'
                      : 'No exhibits match the current search or category filter.'}
                  </p>
                  {evidenceList.length === 0 ? (
                    <button
                      type="button"
                      onClick={openRegisterEvidenceModal}
                      className="h-9 px-4 rounded-lg bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-[13px] font-semibold whitespace-nowrap"
                    >
                      + Register Evidence
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => {
                        setEvidenceSearch('');
                        setEvidenceCategoryFilter('ALL');
                      }}
                      className="h-8 px-3.5 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                    >
                      Clear filters
                    </button>
                  )}
                </div>
              ) : (
                <>
                  {/* Desktop Table (>= 1024px) */}
                  <div className="hidden lg:block overflow-x-auto">
                    <table className="w-full border-collapse">
                      <thead>
                        <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                          <th
                            scope="col"
                            aria-sort={
                              evidenceSortBy === 'id_asc'
                                ? 'ascending'
                                : evidenceSortBy === 'id_desc'
                                ? 'descending'
                                : 'none'
                            }
                            className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap"
                          >
                            <button
                              type="button"
                              onClick={() =>
                                setEvidenceSortBy((prev) => (prev === 'id_asc' ? 'id_desc' : 'id_asc'))
                              }
                              className="text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] hover:text-[#F5F5F5] whitespace-nowrap focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542]"
                              title="Sort by exhibit ID"
                            >
                              Exhibit
                            </button>
                          </th>
                          <th scope="col" className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">
                            Case
                          </th>
                          <th scope="col" className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">
                            Seal / Storage
                          </th>
                          <th scope="col" className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">
                            Custody
                          </th>
                          <th scope="col" className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">
                            Examination
                          </th>
                          <th scope="col" className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">
                            Actions
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {pagedEvidence.map((ev) => {
                          const custodyLabel = ev.is_pending_transfer
                            ? 'Pending transfer'
                            : ev.custody_status || 'In hospital custody';
                          const storageTooltip = `${ev.condition || 'Sealed and intact'} — ${ev.storage_details || 'Hospital storage'}`;

                          return (
                            <tr
                              key={ev.report_id}
                              onClick={() => setDetailModalItem(ev)}
                              tabIndex={0}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  setDetailModalItem(ev);
                                }
                              }}
                              className="border-b border-[#2c2c31] last:border-b-0 cursor-pointer transition-colors hover:[&>td]:bg-[#1B1B20] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542]"
                            >
                              <td className="px-4 py-3 align-middle">
                                <div className="space-y-0.5 leading-tight">
                                  <span className="block font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap">
                                    {formatEvidenceId(ev.report_id)}
                                  </span>
                                  <p className="text-[13px] font-medium text-[#F5F5F5] max-w-[300px] truncate" title={ev.evidence_name}>
                                    {ev.evidence_name}
                                  </p>
                                </div>
                              </td>
                              <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                                {ev.fir_no}
                              </td>
                              <td className="px-4 py-3 align-middle" title={storageTooltip}>
                                <div className="space-y-0.5 leading-tight">
                                  <p className="text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap">
                                    {ev.condition || 'Sealed and intact'}
                                  </p>
                                  <p className="text-[11.5px] text-[#a8a8b0] whitespace-nowrap">
                                    {ev.storage_details || 'Hospital storage'}
                                  </p>
                                </div>
                              </td>
                              <td className="px-4 py-3 align-middle whitespace-nowrap">
                                <StatusBadge
                                  variant="neutral"
                                  icon={null}
                                  label={custodyLabel}
                                  title={ev.custody_holder_summary || custodyLabel}
                                />
                              </td>
                              <td className="px-4 py-3 align-middle">
                                {renderExaminationCell(ev)}
                              </td>
                              <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                                <div className="inline-flex items-center justify-end gap-1.5">
                                  {renderPrimaryActionBtn(ev)}
                                  <button
                                    type="button"
                                    aria-label={`More actions for ${formatEvidenceId(ev.report_id)}`}
                                    aria-haspopup="menu"
                                    aria-expanded={moreMenuState?.ev.report_id === ev.report_id}
                                    onClick={(e) => openMoreMenu(e, ev)}
                                    className="h-8 w-8 rounded-md border border-[#2c2c31] bg-transparent hover:bg-[#1E1E22] text-sm leading-none font-semibold text-[#a8a8b0] hover:text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
                                  >
                                    ⋯
                                  </button>
                                </div>
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>

                  {/* Mobile / Tablet Card Stack (< 1024px) */}
                  <div className="lg:hidden p-3 space-y-2.5">
                    {pagedEvidence.map((ev) => {
                      const custodyLabel = ev.is_pending_transfer
                        ? 'Pending transfer'
                        : ev.custody_status || 'In hospital custody';
                      return (
                        <div
                          key={ev.report_id}
                          onClick={() => setDetailModalItem(ev)}
                          className="p-3.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] space-y-2.5 cursor-pointer hover:border-[#3A3A40]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-[#f5c542] whitespace-nowrap">
                              {formatEvidenceId(ev.report_id)}
                            </span>
                            <StatusBadge variant="neutral" icon={null} label={custodyLabel} />
                          </div>
                          <p className="text-[13px] font-semibold text-[#F5F5F5]">{ev.evidence_name}</p>
                          <div className="grid grid-cols-2 gap-2.5 text-xs">
                            <div>
                              <span className="text-[#a8a8b0] block">Case</span>
                              <span className="font-mono text-[#F5F5F5] whitespace-nowrap">{ev.fir_no}</span>
                            </div>
                            <div>
                              <span className="text-[#a8a8b0] block">Seal / Storage</span>
                              <span className="text-[#F5F5F5] block">{ev.condition || 'Sealed and intact'}</span>
                              <span className="text-[#a8a8b0] block">{ev.storage_details || 'Hospital storage'}</span>
                            </div>
                            <div className="col-span-2">
                              <span className="text-[#a8a8b0] block mb-0.5">Examination</span>
                              {renderExaminationCell(ev)}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 pt-2 border-t border-[#2c2c31]">
                            <div className="flex-1">{renderPrimaryActionBtn(ev, true)}</div>
                            <button
                              type="button"
                              aria-label={`More actions for ${formatEvidenceId(ev.report_id)}`}
                              aria-haspopup="menu"
                              onClick={(e) => openMoreMenu(e, ev)}
                              className="h-8 w-8 rounded-md border border-[#2c2c31] text-sm leading-none font-semibold text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] inline-flex items-center justify-center whitespace-nowrap"
                            >
                              ⋯
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}

              {/* Compact Footer inside Card */}
              <div className="px-4 py-2.5 bg-[#121215] border-t border-[#2c2c31] flex flex-col sm:flex-row sm:items-center justify-between gap-2.5 text-xs text-[#a8a8b0]">
                <span>
                  Showing {showingStart}–{showingEnd} of {totalFiltered} {totalFiltered === 1 ? 'exhibit' : 'exhibits'}
                </span>
                <div className="flex flex-wrap items-center gap-2">
                  <label className="inline-flex items-center gap-1.5">
                    <span className="text-[#a8a8b0]">Sort</span>
                    <select
                      aria-label="Sort evidence by ID or date"
                      aria-sort={
                        evidenceSortBy === 'date_asc'
                          ? 'ascending'
                          : evidenceSortBy === 'date_desc'
                          ? 'descending'
                          : 'none'
                      }
                      value={evidenceSortBy}
                      onChange={(e) => setEvidenceSortBy(e.target.value as any)}
                      className="h-8 px-2.5 rounded-md bg-[#18181C] border border-[#2c2c31] text-xs text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                    >
                      <option value="id_desc">ID descending</option>
                      <option value="id_asc">ID ascending</option>
                      <option value="date_desc">Date newest</option>
                      <option value="date_asc">Date oldest</option>
                    </select>
                  </label>
                  <label className="inline-flex items-center gap-1.5">
                    <span className="text-[#a8a8b0]">Rows</span>
                    <select
                      aria-label="Rows per page"
                      value={evidencePageSize}
                      onChange={(e) => setEvidencePageSize(Number(e.target.value))}
                      className="h-8 px-2 rounded-md bg-[#18181C] border border-[#2c2c31] text-xs text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                    >
                      <option value={10}>10</option>
                      <option value={25}>25</option>
                      <option value={50}>50</option>
                    </select>
                  </label>
                  <button
                    type="button"
                    disabled={safePage <= 1}
                    onClick={() => setEvidencePage((p) => Math.max(1, p - 1))}
                    className="h-8 px-3 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22] disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                  >
                    Previous
                  </button>
                  <span className="text-xs text-[#a8a8b0] px-1 whitespace-nowrap">
                    Page {safePage} of {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={safePage >= totalPages}
                    onClick={() => setEvidencePage((p) => Math.min(totalPages, p + 1))}
                    className="h-8 px-3 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22] disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>

            {/* Portal "⋯" Menu (never clipped by table, closes on outside click and Esc) */}
            {moreMenuState &&
              createPortal(
                <div
                  ref={moreMenuRef}
                  role="menu"
                  aria-label={`Actions for ${formatEvidenceId(moreMenuState.ev.report_id)}`}
                  style={{
                    position: 'fixed',
                    top: moreMenuState.top,
                    right: moreMenuState.right,
                    transform: moreMenuState.openUp ? 'translateY(-100%)' : 'none',
                  }}
                  className="z-[90] rounded-lg bg-[#151518] border border-[#2c2c31] shadow-2xl py-1 text-xs min-w-[152px]"
                >
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      const target = moreMenuState.ev;
                      setMoreMenuState(null);
                      setDetailModalItem(target);
                    }}
                    className="w-full h-8 text-left px-3 text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                  >
                    View
                  </button>
                  {moreMenuState.ev.can_initiate_transfer !== false && (
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        const target = moreMenuState.ev;
                        setMoreMenuState(null);
                        setPreselectedReportId(target.report_id);
                        setHandshakeMode('initiate');
                        setHandshakeModalOpen(true);
                      }}
                      className="w-full h-8 text-left px-3 text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                    >
                      Transfer
                    </button>
                  )}
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => {
                      const target = moreMenuState.ev;
                      setMoreMenuState(null);
                      handleDownloadFromMenu(target);
                    }}
                    className="w-full h-8 text-left px-3 text-[#a8a8b0] hover:bg-[#1E1E22] hover:text-[#F5F5F5] whitespace-nowrap"
                  >
                    Download Report
                  </button>
                </div>,
                document.body
              )}
          </div>
        );
      })()}

      {/* ============================================================ */}
      {/* 3. VIEW: EXAMINATION RECORDS & DOCTOR ALLOCATIONS            */}
      {/* ============================================================ */}
      {activeTab === 'examinations' && (
        <div className="space-y-4">
          {/* Unboxed Header + Action Toolbar */}
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div className="space-y-0.5">
              <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
                HOSPITAL
              </span>
              <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
                Examination Records
              </h1>
              <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
                Assigned medical officers, clinical observation logs, and verified findings reports.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={fetchExaminations}
                disabled={examinationsLoading}
                className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
              >
                {examinationsLoading ? 'Refreshing' : 'Refresh'}
              </button>
              <button
                type="button"
                onClick={() => {
                  if (allocatableEvidence.length > 0) openAllocateModal(allocatableEvidence[0]);
                }}
                disabled={allocatableEvidence.length === 0}
                title={
                  allocatableEvidence.length === 0
                    ? 'All exhibits already have active or declined assignments'
                    : 'Allocate an unassigned exhibit to an approved medical officer'
                }
                className="h-9 px-4 rounded-lg bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-[13px] font-semibold whitespace-nowrap disabled:opacity-40 transition-colors"
              >
                + Allocate Doctor
              </button>
            </div>
          </div>

          {/* Action Feedback Banner */}
          {examActionFeedback && (
            <div
              role="status"
              className={`px-3.5 py-2.5 rounded-lg border flex items-center justify-between gap-3 text-xs ${
                examActionFeedback.type === 'success'
                  ? 'bg-[#151518] border-[#2c2c31] text-[#E8DCC0]'
                  : 'bg-[#1C1011] border-[#E5484D]/40 text-[#E5484D]'
              }`}
            >
              <span>{examActionFeedback.message}</span>
              <button
                type="button"
                onClick={() => setExamActionFeedback(null)}
                className="h-7 px-2.5 rounded text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] whitespace-nowrap"
              >
                Dismiss
              </button>
            </div>
          )}

          {/* Examinations Table */}
          {examinationsLoading && examinations.length === 0 ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center">
              <p className="text-xs text-[#a8a8b0]">Loading examination orders...</p>
            </div>
          ) : (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                  <thead>
                    <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Order</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Case</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Assigned Doctor</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Order Date</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Status</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Findings</th>
                      <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {examinations.length === 0 ? (
                      <tr>
                        <td colSpan={8} className="text-center py-8 space-y-1">
                          <p className="text-[13px] font-medium text-[#F5F5F5]">No examination orders allocated yet.</p>
                          <p className="text-xs text-[#a8a8b0]">
                            Allocate exhibits to approved medical examiners to perform clinical evaluations and record findings.
                          </p>
                        </td>
                      </tr>
                    ) : (
                      examinations.map((order) => {
                        const docRep = order.doctor_report;
                        const repStatus = String(docRep?.report_status || '').toUpperCase();
                        const revStatus = String(docRep?.hospital_review?.status || '').toUpperCase();
                        const isAcknowledged = revStatus === 'ACKNOWLEDGED' || repStatus === 'ACKNOWLEDGED';
                        const canReview = ['SUBMITTED', 'FINALIZED', 'CORRECTED_SUBMITTED'].includes(repStatus) && !isAcknowledged;
                        const pfStatus = String(docRep?.police_forwarding?.status || 'NOT_FORWARDED').toUpperCase();
                        const isForwarded = ['FORWARDED', 'RECEIVED', 'REVIEWED'].includes(pfStatus);
                        const canForward = isAcknowledged && !isForwarded;

                        const primaryStage =
                          revStatus === 'RETURNED_FOR_CORRECTION'
                            ? { label: 'Returned for Correction', variant: 'moved' as const }
                            : pfStatus === 'REVIEWED'
                            ? { label: 'Police Reviewed', variant: 'done' as const }
                            : pfStatus === 'RECEIVED'
                            ? { label: 'Police Received', variant: 'done' as const }
                            : pfStatus === 'FORWARDED'
                            ? { label: 'Forwarded to Police', variant: 'active' as const }
                            : isAcknowledged
                            ? { label: 'Acknowledged', variant: 'done' as const }
                            : canReview
                            ? { label: 'Pending Review', variant: 'idle' as const }
                            : null;

                        const secondaryParts: string[] = [];
                        if (primaryStage && order.examination_status) {
                          secondaryParts.push(order.examination_status.replace(/_/g, ' ').replace(/^\w/, (c: string) => c.toUpperCase()));
                        }
                        if (isAcknowledged && pfStatus !== 'NOT_FORWARDED') {
                          secondaryParts.push('Acknowledged');
                        }

                        return (
                        <tr key={order.allocated_report_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                          <td className="px-4 py-3 align-middle font-mono text-[12.5px] font-semibold text-[#F5F5F5] whitespace-nowrap">
                            ORD-{order.allocated_report_id.toString().padStart(4, '0')}
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <div className="space-y-0.5 leading-tight">
                              <span className="block text-[12.5px] font-mono font-semibold text-[#f5c542] whitespace-nowrap">{formatEvidenceId(order.report_id)}</span>
                              <p className="text-[13px] font-medium text-[#F5F5F5] max-w-[200px] truncate" title={order.evidence_name}>{order.evidence_name}</p>
                            </div>
                          </td>
                          <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                            {order.fir_no}
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <div className="space-y-0.5 leading-tight">
                              <p className="text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap">{formatDoctorDisplayName(order.doctor_name)}</p>
                              <p className="text-[11.5px] text-[#a8a8b0] capitalize">{order.doctor_department || 'Medical Officer'}</p>
                            </div>
                          </td>
                          <td className="px-4 py-3 align-middle font-mono text-xs text-[#a8a8b0] whitespace-nowrap">
                            {order.allocated_date}
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <div className="space-y-1">
                              {primaryStage ? (
                                <StatusBadge
                                  label={primaryStage.label}
                                  variant={primaryStage.variant}
                                  title={docRep?.police_forwarding?.station_name ? `Police Station: ${docRep.police_forwarding.station_name}` : undefined}
                                />
                              ) : (
                                <StatusBadge status={order.examination_status} />
                              )}
                              {secondaryParts.length > 0 && (
                                <span className="block text-[11px] text-[#a8a8b0] whitespace-nowrap">
                                  {secondaryParts.join(' · ')}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <div className="space-y-0.5 leading-tight max-w-[240px]">
                              <p className="text-xs text-[#F5F5F5] truncate" title={order.findings || ''}>
                                {order.findings || 'Pending medical officer review'}
                              </p>
                              {docRep?.report_ref && (
                                <span className="text-[11px] font-mono text-[#a8a8b0] block truncate">
                                  {docRep.report_ref} · v{docRep.version || 1} ({repStatus})
                                  {docRep.is_signed ? ' · Signed' : ''}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                            <div className="inline-flex items-center justify-end gap-1.5">
                              {canReview && (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setReviewReportOrder(order);
                                    setReviewComments('');
                                    setReviewError('');
                                  }}
                                  className="h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap"
                                >
                                  Review
                                </button>
                              )}
                              {canForward && (
                                <button
                                  type="button"
                                  onClick={() => openForwardModal(order)}
                                  className="h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap"
                                  title="Forward reviewed report to authorized Police Station"
                                >
                                  Forward Medical Report
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={() => {
                                  setFindingsModalOrder(order);
                                  setFindingsError('');
                                  setCorrectionMode(false);
                                  setCorrectionReason('');
                                  setCorrectionError('');
                                  setCorrectionFindings(docRep?.findings_data?.examination_findings || order.findings || '');
                                  setCorrectionConclusions(docRep?.conclusions || docRep?.findings_data?.conclusions || '');
                                  setExamFindingsStatus(order.examination_status || 'verified');
                                  setExamFindingsText(order.findings || '');
                                }}
                                className="h-8 px-3 rounded-md border border-[#2c2c31] bg-transparent hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap"
                              >
                                Findings
                              </button>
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
          )}
        </div>
      )}

      {/* ============================================================ */}
      {/* 4. VIEW: EVIDENCE HANDOVER (DUAL-AUTH TRANSFERS)             */}
      {/* ============================================================ */}
      {activeTab === 'handover' && (
        <div className="space-y-4">
          {/* Unboxed Header + Action Toolbar */}
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
            <div className="space-y-0.5">
              <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
                HOSPITAL
              </span>
              <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
                Evidence Handover
              </h1>
              <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
                Cryptographic custody transfers between Hospital Facility, Police, and Forensic Laboratory.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={fetchTransfers}
                disabled={transfersLoading}
                className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
              >
                {transfersLoading ? 'Refreshing' : 'Refresh'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setHandshakeMode('acknowledge');
                  setHandshakeModalOpen(true);
                }}
                className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap"
              >
                Receive Evidence
              </button>
              <button
                type="button"
                onClick={() => {
                  setHandshakeMode('initiate');
                  setPreselectedReportId(undefined);
                  setHandshakeModalOpen(true);
                }}
                className="h-9 px-4 rounded-lg bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-[13px] font-semibold whitespace-nowrap transition-colors"
              >
                + Initiate Handover
              </button>
            </div>
          </div>

          {/* 4 Metric Summary Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Total Handovers</span>
              <p className="text-xl font-bold font-mono text-[#F5F5F5]">{transfers.length}</p>
              <span className="text-[11px] text-[#a8a8b0] block">Hospital transfer records</span>
            </div>
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Pending Handshakes</span>
              <p className={`text-xl font-bold font-mono ${transfers.filter(t => t.status === 'PENDING').length > 0 ? 'text-[#f5c542]' : 'text-[#F5F5F5]'}`}>
                {transfers.filter(t => t.status === 'PENDING').length}
              </p>
              <span className="text-[11px] text-[#a8a8b0] block">Awaiting claim</span>
            </div>
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Accepted &amp; Transferred</span>
              <p className="text-xl font-bold font-mono text-[#34D399]">
                {transfers.filter(t => t.status === 'ACCEPTED' || t.status === 'COMPLETED').length}
              </p>
              <span className="text-[11px] text-[#a8a8b0] block">Verified by recipient</span>
            </div>
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-3.5 space-y-1">
              <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">Declined / Cancelled</span>
              <p className="text-xl font-bold font-mono text-[#E5484D]">
                {transfers.filter(t => t.status === 'REJECTED' || t.status === 'CANCELLED').length}
              </p>
              <span className="text-[11px] text-[#a8a8b0] block">Declined transfers</span>
            </div>
          </div>

          {/* Unboxed Filter & Search Toolbar */}
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              type="text"
              aria-label="Search transfers"
              placeholder="Search exhibit ID, transfer code or FIR"
              value={transferSearch}
              onChange={(e) => setTransferSearch(e.target.value)}
              className="flex-1 min-w-[240px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
            />
            <select
              value={transferFilter}
              onChange={(e) => setTransferFilter(e.target.value as any)}
              aria-label="Filter hospital transfers by status"
              className="w-full sm:w-auto h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
            >
              <option value="ALL">All Statuses</option>
              <option value="PENDING">Pending</option>
              <option value="ACCEPTED">Accepted</option>
              <option value="REJECTED">Rejected</option>
            </select>
          </div>

          {/* Transfers Table */}
          {transfersLoading && transfers.length === 0 ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center">
              <p className="text-xs text-[#a8a8b0]">Loading hospital custody records...</p>
            </div>
          ) : (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                  <thead>
                    <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Case</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Transfer Code</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Destination Agency</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Timestamp / Expiry</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Status</th>
                      <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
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

                        return (
                          <tr key={t.transfer_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                            <td className="px-4 py-3 align-middle">
                              <div className="space-y-0.5 leading-tight">
                                <span className="block font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap">
                                  {formatEvidenceId(t.report_id)}
                                </span>
                                <p className="text-[13px] font-medium text-[#F5F5F5] max-w-[200px] truncate">{t.evidence_name || `Exhibit ${formatEvidenceId(t.report_id)}`}</p>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                              {t.fir_no || '—'}
                            </td>
                            <td className="px-4 py-3 align-middle">
                              <div className="flex items-center gap-2 font-mono text-xs whitespace-nowrap">
                                <span className="text-[#a8a8b0]">{t.transfer_code}</span>
                                <button
                                  type="button"
                                  onClick={() => {
                                    navigator.clipboard.writeText(t.transfer_code);
                                    setCopiedCode(t.transfer_code);
                                    setTimeout(() => setCopiedCode(null), 2000);
                                  }}
                                  className="px-2 py-0.5 rounded border border-[#2c2c31] hover:bg-[#1E1E22] text-[11px] text-[#a8a8b0] hover:text-[#F5F5F5] whitespace-nowrap"
                                  title="Copy Code"
                                >
                                  {copiedCode === t.transfer_code ? 'Copied' : 'Copy'}
                                </button>
                              </div>
                            </td>
                            <td className="px-4 py-3 align-middle text-[13px] text-[#F5F5F5]">
                              {cleanCustodianLabel(t.destination_agency_name) || 'Designated Receiving Officer'}
                            </td>
                            <td className="px-4 py-3 align-middle font-mono text-xs leading-tight whitespace-nowrap">
                              <p className="text-[#a8a8b0]">{new Date(t.initiated_at).toLocaleDateString()} {new Date(t.initiated_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</p>
                              {isPending && (
                                <p className="text-[11px] text-[var(--status-moved-fg)] mt-0.5">
                                  Expires: {new Date(t.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                </p>
                              )}
                            </td>
                            <td className="px-4 py-3 align-middle whitespace-nowrap">
                              <StatusBadge status={t.status} />
                            </td>
                            <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                              <div className="inline-flex items-center gap-1.5 justify-end">
                                {isPending && !t.is_sender ? (
                                  <>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setHandshakeMode('acknowledge');
                                        setHandshakeModalOpen(true);
                                      }}
                                      className="h-8 px-3 rounded-md bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-semibold whitespace-nowrap"
                                    >
                                      Claim Receipt
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => {
                                        setRejectTargetTransfer(t);
                                        setRejectReason('');
                                        setRejectError('');
                                        setRejectModalOpen(true);
                                      }}
                                      className="h-8 px-3 rounded-md border border-[#E5484D]/50 text-[#E5484D] hover:bg-[#1C1011] text-xs font-medium whitespace-nowrap"
                                      title="Decline / Reject Transfer"
                                    >
                                      Decline
                                    </button>
                                  </>
                                ) : (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      setHandshakeMode('list');
                                      setHandshakeModalOpen(true);
                                    }}
                                    className="h-8 px-3 rounded-md border border-[#2c2c31] hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap"
                                  >
                                    Details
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

      {/* ============================================================ */}
      {/* 5. VIEW: CUSTODY CONTINUITY TIMELINE                         */}
      {/* ============================================================ */}
      {activeTab === 'continuity' && (
        <div className="space-y-4">
          {/* Unboxed Header + Exhibit Selector */}
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-3">
            <div className="space-y-0.5">
              <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
                HOSPITAL
              </span>
              <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
                Custody Continuity
              </h1>
              <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
                Chronological custodial sequence across Police, Hospital, and Forensic Laboratory.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <select
                value={timelineReportId}
                onChange={(e) => {
                  const id = Number(e.target.value);
                  setTimelineReportId(id);
                  fetchTimeline(id);
                }}
                aria-label="Select forensic exhibit to view custody timeline"
                className="h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
              >
                {evidenceList.map((ev) => (
                  <option key={ev.report_id} value={ev.report_id}>
                    {formatEvidenceId(ev.report_id)} — {ev.evidence_name.slice(0, 32)} ({ev.fir_no})
                  </option>
                ))}
              </select>
            </div>
          </div>

          {/* Timeline Stream */}
          {timelineLoading ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center">
              <p className="text-xs text-[#a8a8b0]">Loading chronological custody sequence...</p>
            </div>
          ) : (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-4 sm:p-5 space-y-5">
              {timelineEvents.length === 0 ? (
                <div className="text-center py-8 text-xs text-[#a8a8b0]">
                  No custody events recorded for this exhibit yet.
                </div>
              ) : (
                <div className="relative pl-5 sm:pl-6 border-l border-[#2c2c31] space-y-3.5">
                  {timelineEvents.map((evt, idx) => {
                    const isVerified = evt.integrity_status === 'VERIFIED' || evt.integrity_status === 'PRE_VERIFIED';
                    const hasBlockchain = Boolean(evt.raw_id && String(evt.raw_id).startsWith('0x'));

                    return (
                      <div key={evt.event_id || idx} className="relative">
                        <span
                          className={`absolute -left-[25px] sm:-left-[29px] top-4 w-2 h-2 rounded-full ${
                            isVerified ? 'bg-[#34D399]' : 'bg-[#f5c542]'
                          }`}
                        />

                        <div className="p-3.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] space-y-2">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-xs font-semibold text-[#f5c542]">
                                {evt.action_type.replace(/_/g, ' ')}
                              </span>
                              <span className="text-[11px] px-2 py-0.5 rounded bg-[#151518] border border-[#2c2c31] text-[#a8a8b0] font-mono">
                                {evt.source}
                              </span>
                            </div>
                            <span className="text-xs font-mono text-[#a8a8b0]">
                              {formatDateTime(evt.timestamp)}
                            </span>
                          </div>

                          {(evt.source_custodian_name || evt.destination_custodian_name) && (
                            <div className="flex flex-wrap items-center gap-2 text-xs py-1 px-2.5 rounded-md bg-[#151518] border border-[#2c2c31] text-[#F5F5F5] font-mono">
                              <span className="text-[#a8a8b0]">{evt.source_custodian_name || 'Originating Authority'}</span>
                              <span className="text-[#f5c542]">to</span>
                              <span className="text-[#34D399] font-semibold">{evt.destination_custodian_name || 'Receiving Custodian'}</span>
                            </div>
                          )}

                          <p className="text-xs text-[#F5F5F5] leading-relaxed">
                            {evt.notes}
                          </p>

                          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-[#2c2c31] text-[11px] font-mono">
                            <span className="text-[#34D399]">
                              {isVerified ? 'SHA-256 Pre/Post Transit Integrity Verified' : 'Integrity Logged'}
                            </span>
                            <span className="text-[#a8a8b0]">
                              {hasBlockchain ? `On-Chain Tx: ${String(evt.raw_id).slice(0, 16)}...` : 'Not Anchored / No On-Chain Tx'}
                            </span>
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* ============================================================ */}
      {/* 6. VIEW: HOSPITAL CUSTODIAL AUDIT TRAIL                      */}
      {/* ============================================================ */}
      {activeTab === 'history' && (
        <div className="space-y-4">
          {/* Unboxed Header + Refresh */}
          <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
            <div className="space-y-0.5">
              <span className="block text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
                HOSPITAL
              </span>
              <h1 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
                Activity History
              </h1>
              <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
                Cryptographic journal of medical intakes, custody handshakes, doctor orders, and verifications.
              </p>
            </div>
            <button
              type="button"
              onClick={fetchAuditLogs}
              disabled={auditLoading}
              className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap disabled:opacity-50"
            >
              {auditLoading ? 'Refreshing' : 'Refresh'}
            </button>
          </div>

          {/* Audit Filter Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
            <div>
              <label className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block mb-1">
                Activity Type
              </label>
              <select
                value={auditActivityType}
                onChange={(e) => setAuditActivityType(e.target.value)}
                className="h-9 px-3 w-full rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
              >
                <option value="ALL">All Activities</option>
                <option value="ACKNOWLEDGED">Report Acknowledgement</option>
                <option value="REPORT">Report Submission</option>
                <option value="CORRECTION">Formal Correction</option>
                <option value="HANDSHAKE">Custody Handshake</option>
                <option value="COLLECTION">Evidence Registration</option>
                <option value="ALLOCATION">Doctor Allocation</option>
                <option value="VERIFIED">Medical Examination</option>
                <option value="LOGIN">Hospital Authentication</option>
              </select>
            </div>

            <div>
              <label className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block mb-1">
                Date From
              </label>
              <input
                type="date"
                value={auditDateFrom}
                onChange={(e) => setAuditDateFrom(e.target.value)}
                className="h-9 px-3 w-full rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
              />
            </div>

            <div>
              <label className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block mb-1">
                Date To
              </label>
              <input
                type="date"
                value={auditDateTo}
                onChange={(e) => setAuditDateTo(e.target.value)}
                className="h-9 px-3 w-full rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
              />
            </div>

            <div>
              <label className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block mb-1">
                Search Log
              </label>
              <input
                type="text"
                placeholder="Search action or actor"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                className="h-9 px-3 w-full rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
              />
            </div>
          </div>

          {(auditSearch || auditActivityType !== 'ALL' || auditDateFrom || auditDateTo || auditEvidenceId) && (
            <div className="flex items-center justify-end">
              <button
                type="button"
                onClick={() => {
                  setAuditSearch('');
                  setAuditActivityType('ALL');
                  setAuditDateFrom('');
                  setAuditDateTo('');
                  setAuditEvidenceId('');
                }}
                className="h-8 px-3 rounded-md border border-[#2c2c31] text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
              >
                Clear All Filters
              </button>
            </div>
          )}

          {/* Audit Logs Table */}
          {auditLoading && auditLogs.length === 0 ? (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] p-10 text-center">
              <p className="text-xs text-[#a8a8b0]">Loading custodial audit ledger...</p>
            </div>
          ) : (
            <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full border-collapse">
                  <thead>
                    <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Log ID</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Timestamp (UTC)</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actor / User</th>
                      <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Custodial Event</th>
                      <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="text-center py-8 space-y-1">
                          <p className="text-[13px] font-medium text-[#F5F5F5]">No matching hospital audit events recorded.</p>
                          <p className="text-xs text-[#a8a8b0]">
                            All custodial handshakes, medical registrations, and doctor assignments are logged immutably.
                          </p>
                        </td>
                      </tr>
                    ) : (
                      auditLogs.map((log) => (
                        <tr key={log.log_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                          <td className="px-4 py-3 align-middle font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap">
                            #{log.log_id}
                          </td>
                          <td className="px-4 py-3 align-middle font-mono text-xs text-[#a8a8b0] whitespace-nowrap">
                            {formatDateTime(log.created_at)}
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <div className="space-y-0.5">
                              <span className="text-[13px] font-medium text-[#F5F5F5] block whitespace-nowrap">{log.user_name}</span>
                              <span className="text-[10.5px] text-[#a8a8b0] uppercase font-mono block">{log.user_type}</span>
                            </div>
                          </td>
                          <td className="px-4 py-3 align-middle">
                            <p className="text-xs text-[#F5F5F5] leading-relaxed max-w-xl">
                              {log.action}
                            </p>
                          </td>
                          <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                            <StatusBadge label="Immutable" variant="done" />
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL 1: REGISTER MEDICAL EVIDENCE                           */}
      {/* ============================================================ */}
      {registerModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-2xl w-full p-6 space-y-5 border-[#343438] bg-[#141416] max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-[#26262A]">
              <div className="flex items-center gap-2">
                <FileText className="w-5 h-5 text-[#F5C542]" />
                <h3 className="text-base font-bold text-[#F5F5F5]">Register Medical-Forensic Evidence</h3>
              </div>
              <button
                onClick={() => setRegisterModalOpen(false)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {regError && (
              <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{regError}</span>
              </div>
            )}

            <form onSubmit={handleRegisterEvidence} autoComplete="off" className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* Linked FIR / Case */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Linked FIR / Police Case <span className="text-red-400 ml-0.5">*</span>
                  </label>
                  <select
                    value={regCrimeId}
                    onChange={(e) => setRegCrimeId(e.target.value)}
                    required
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none"
                  >
                    <option value="">-- Select Linked FIR Case ({cases.length} Available) --</option>
                    {cases.map((c) => (
                      <option key={c.crime_id} value={c.crime_id}>
                        {c.fir_no} — {c.crime_type}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Evidence Category */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Medical Evidence Category <span className="text-red-400 ml-0.5">*</span>
                  </label>
                  <select
                    value={regEvidenceType}
                    onChange={(e) => setRegEvidenceType(e.target.value)}
                    required
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none"
                  >
                    <option value="blood_dna">Blood & DNA Sample</option>
                    <option value="biological">Biological Sample (Tissue, Swab)</option>
                    <option value="toxicology">Toxicology Specimen</option>
                    <option value="mlc">Medico-Legal Case (MLC) Record</option>
                    <option value="injury_report">Injury Examination Report</option>
                    <option value="clinical_record">Clinical / Medical Record</option>
                    <option value="medical_photo">Medical Photograph / Scan</option>
                  </select>
                </div>
              </div>

              {/* Evidence Name */}
              <div className="flex flex-col">
                <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                  Evidence Label / Exhibit Title <span className="text-red-400 ml-0.5">*</span>
                </label>
                <input
                  type="text"
                  placeholder="e.g. Post-Mortem Blood Sample Vial #V-01"
                  value={regEvidenceName}
                  onChange={(e) => setRegEvidenceName(e.target.value)}
                  autoComplete="off"
                  required
                  className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none placeholder:text-[#6A6A72]"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* Condition */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Sample Condition
                  </label>
                  <input
                    type="text"
                    value={regCondition}
                    onChange={(e) => setRegCondition(e.target.value)}
                    autoComplete="off"
                    placeholder="e.g. Intact, sealed container"
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none placeholder:text-[#6A6A72]"
                  />
                </div>

                {/* Seal Info */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Tamper-Evident Seal Information
                  </label>
                  <input
                    type="text"
                    value={regSealInfo}
                    onChange={(e) => setRegSealInfo(e.target.value)}
                    autoComplete="off"
                    placeholder="e.g. Seal #MLC-0123"
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none placeholder:text-[#6A6A72]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* Storage Details */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Secure Storage Details
                  </label>
                  <input
                    type="text"
                    value={regStorageDetails}
                    onChange={(e) => setRegStorageDetails(e.target.value)}
                    autoComplete="off"
                    placeholder="e.g. Cold storage freezer (-20°C)"
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none placeholder:text-[#6A6A72]"
                  />
                </div>

                {/* Doctor / Examiner Name */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Medical Examiner / Officer
                  </label>
                  <input
                    type="text"
                    value={regDoctorName}
                    onChange={(e) => setRegDoctorName(e.target.value)}
                    autoComplete="off"
                    placeholder="e.g. Dr. John Watson, Forensic Pathologist"
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none placeholder:text-[#6A6A72]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* Collection Date */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Collection Date
                  </label>
                  <input
                    type="date"
                    value={regCollectionDate}
                    onChange={(e) => setRegCollectionDate(e.target.value)}
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none"
                  />
                </div>

                {/* Collection Details */}
                <div className="flex flex-col">
                  <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                    Collection Location / Facility
                  </label>
                  <input
                    type="text"
                    value={regCollectionDetails}
                    onChange={(e) => setRegCollectionDetails(e.target.value)}
                    autoComplete="off"
                    placeholder="e.g. Casualty / Forensic Wing"
                    className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none placeholder:text-[#6A6A72]"
                  />
                </div>
              </div>

              {/* Description & Clinical Notes */}
              <div className="flex flex-col">
                <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                  Clinical Observations & Custody Notes
                </label>
                <textarea
                  rows={3}
                  value={regDescription}
                  onChange={(e) => setRegDescription(e.target.value)}
                  placeholder="Clinical notes, examination purpose, chain-of-custody handling requirements..."
                  className="w-full p-3 bg-[#101012] border border-[#343438] rounded-lg text-xs text-[#F5F5F5] focus:border-[#F5C542] focus:outline-none min-h-[80px] resize-y placeholder:text-[#6A6A72]"
                />
              </div>

              {/* Optional Attachment File */}
              <div className="flex flex-col">
                <label className="text-xs font-semibold text-[#A3A3A3] h-5 flex items-center mb-1.5">
                  Supporting Attachment / Digital Scan (Optional)
                </label>
                <div className="w-full h-10 px-3 bg-[#101012] border border-[#343438] rounded-lg flex items-center">
                  <input
                    type="file"
                    onChange={(e) => setRegFile(e.target.files?.[0] || null)}
                    className="text-xs text-[#A3A3A3] w-full file:mr-3 file:py-1 file:px-2.5 file:rounded file:border-0 file:text-xs file:font-semibold file:bg-[#222225] file:text-[#F5C542] hover:file:bg-[#2a2a2e] cursor-pointer"
                  />
                </div>
                <span className="text-[10px] text-[#A3A3A3] mt-1.5 block">
                  If omitted, an official cryptographic manifest baseline file will be deterministically generated.
                </span>
              </div>

              {/* Modal Actions */}
              <div className="flex items-center justify-end gap-2.5 pt-3 border-t border-[#26262A]">
                <button
                  type="button"
                  onClick={() => setRegisterModalOpen(false)}
                  className="btn-secondary text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={regSubmitting}
                  className="btn-yellow text-xs h-9 px-5 flex items-center gap-2"
                >
                  {regSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Register Exhibit</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL 2: EVIDENCE DETAIL DRAWER                              */}
      {/* ============================================================ */}
      {detailModalItem && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-xl w-full p-6 space-y-5 border-[#343438] bg-[#141416] max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-[#26262A]">
              <div className="flex items-center gap-2">
                <FileText className="w-5 h-5 text-[#F5C542]" />
                <h3 className="text-base font-bold text-[#F5F5F5]">
                  Exhibit {formatEvidenceId(detailModalItem.report_id)} Details
                </h3>
              </div>
              <button
                onClick={() => setDetailModalItem(null)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="space-y-4 text-xs">
              <div>
                <p className="text-[#A3A3A3] text-[10px] uppercase font-semibold">Evidence Label</p>
                <p className="text-sm font-bold text-[#F5F5F5] mt-0.5">{detailModalItem.evidence_name}</p>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <p className="text-[#A3A3A3] text-[10px] uppercase font-semibold">Category</p>
                  <span className="inline-block mt-0.5 text-[11px] px-2 py-0.5 rounded font-mono font-semibold bg-[#222225] border border-[#343438] text-[#F5C542]">
                    {detailModalItem.is_medical ? detailModalItem.evidence_type.toUpperCase() : 'DIGITAL TRAINING'}
                  </span>
                </div>
                <div>
                  <p className="text-[#A3A3A3] text-[10px] uppercase font-semibold">Linked FIR</p>
                  <p className="font-mono font-bold text-[#F5C542] mt-0.5">{detailModalItem.fir_no}</p>
                </div>
              </div>

              {/* Cryptographic Hashes */}
              <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-2">
                <div>
                  <div className="flex items-center justify-between text-[10px] text-[#A3A3A3]">
                    <span className="font-semibold uppercase">SHA-256 Baseline Integrity Digest</span>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(detailModalItem.sha256_hash);
                        setCopiedCode(detailModalItem.sha256_hash);
                        setTimeout(() => setCopiedCode(null), 2000);
                      }}
                      className="text-[#F5C542] hover:underline flex items-center gap-1 font-mono"
                    >
                      {copiedCode === detailModalItem.sha256_hash ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" />
                          <span className="text-emerald-400">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>
                  <p className="font-mono text-[11px] text-[#F5F5F5] break-all mt-1">
                    {detailModalItem.sha256_hash}
                  </p>
                </div>

                {detailModalItem.md5_hash && (
                  <div>
                    <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">MD5 Hash</span>
                    <p className="font-mono text-[11px] text-[#A3A3A3] mt-0.5">
                      {detailModalItem.md5_hash}
                    </p>
                  </div>
                )}
              </div>

              {/* Custody & Examination Status Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-[#19191C] border border-[#26262A]">
                  <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">Custody Status</span>
                  <p className="font-semibold text-[#F5F5F5] mt-0.5">{detailModalItem.custody_status || detailModalItem.transfer_status || 'In Hospital Custody'}</p>
                  {detailModalItem.custody_holder_summary && (
                    <p className="text-[10px] text-[#A3A3A3] mt-0.5">{detailModalItem.custody_holder_summary}</p>
                  )}
                </div>
                <div className="p-3 rounded-lg bg-[#19191C] border border-[#26262A]">
                  <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">Examination Status</span>
                  <p className="font-semibold text-[#F5F5F5] mt-0.5">{detailModalItem.examination_status || 'Not Started'}</p>
                  {detailModalItem.latest_examination_id && (
                    <p className="text-[10px] font-mono text-[#F5C542] mt-0.5">{detailModalItem.latest_examination_id}</p>
                  )}
                </div>
              </div>

              {/* Seal & Storage Protocol */}
              <div className="grid grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-[#19191C] border border-[#26262A]">
                  <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">Sample Condition</span>
                  <p className="font-medium text-[#F5F5F5] mt-0.5">{detailModalItem.condition}</p>
                </div>
                <div className="p-3 rounded-lg bg-[#19191C] border border-[#26262A]">
                  <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">Tamper Seal</span>
                  <p className="font-medium text-[#F5F5F5] mt-0.5">{detailModalItem.seal_information}</p>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-[#19191C] border border-[#26262A]">
                <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">Secure Storage Location</span>
                <p className="font-medium text-[#F5F5F5] mt-0.5">{detailModalItem.storage_details}</p>
              </div>

              {detailModalItem.description && (
                <div>
                  <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold block">Clinical & Case Notes</span>
                  <p className="text-[#D4D4D8] mt-1 leading-relaxed bg-[#101012] p-3 rounded-lg border border-[#26262A]">
                    {detailModalItem.description}
                  </p>
                </div>
              )}

              {/* Secure Download Action */}
              <div className="flex items-center justify-between pt-3 border-t border-[#26262A]">
                <a
                  href={`/api/evidence/download/${detailModalItem.report_id}`}
                  target="_blank"
                  rel="noreferrer"
                  className="btn-secondary text-xs h-8 px-3 inline-flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5 text-[#F5C542]" />
                  <span>Download Exhibit Artifact</span>
                </a>

                <button
                  type="button"
                  onClick={() => setDetailModalItem(null)}
                  className="btn-yellow text-xs h-8 px-4"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL 3: ALLOCATE DOCTOR                                     */}
      {/* ============================================================ */}
      {allocateModalReport && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="allocate-doctor-title"
        >
          <div className="ciphora-card max-w-lg w-full max-h-[90vh] flex flex-col border border-[#343438] bg-[#141416] rounded-xl overflow-hidden shadow-2xl">
            {/* Fixed Modal Header */}
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#26262A] shrink-0">
              <div className="flex items-center gap-2.5">
                <Stethoscope className="w-4 h-4 text-[#F5C542]" />
                <h3 id="allocate-doctor-title" className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                  Allocate Medical Officer
                </h3>
              </div>
              <button
                type="button"
                onClick={() => {
                  setAllocateModalReport(null);
                  setDoctorDropdownOpen(false);
                }}
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* Scrollable Body */}
            <form onSubmit={handleAllocateDoctor} className="flex flex-col flex-1 min-h-0">
              <div className="p-5 space-y-4 overflow-y-auto flex-1">
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1 text-xs">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold tracking-wider">Target Exhibit</span>
                  <p className="font-bold text-[#F5C542]">
                    {formatEvidenceId(allocateModalReport.report_id)} — {allocateModalReport.evidence_name}
                  </p>
                  <p className="text-[11px] text-[#A3A3A3]">Case FIR: {allocateModalReport.fir_no}</p>
                </div>

                {allocatableEvidence.length > 1 && (
                  <div>
                    <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                      Target Evidence Exhibit (Unassigned Only)
                    </label>
                    <select
                      value={allocateModalReport.report_id}
                      onChange={(e) => {
                        const found = allocatableEvidence.find((item) => item.report_id === Number(e.target.value));
                        if (found) setAllocateModalReport(found);
                      }}
                      className="input-field text-xs h-10 px-3 w-full rounded-lg"
                    >
                      {allocatableEvidence.map((item) => (
                        <option key={item.report_id} value={item.report_id}>
                          {formatEvidenceId(item.report_id)} — {item.evidence_name} ({item.fir_no})
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {allocateError && (
                  <div className="p-3 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D] text-xs flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{allocateError}</span>
                  </div>
                )}

                {/* Doctor Selection Container (contained, scrollable, never overlaps buttons) */}
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label className="text-xs font-semibold text-[#A3A3A3]">
                      Select Approved Medical Officer <span className="text-[#E5484D]">*</span>
                    </label>
                    <button
                      type="button"
                      onClick={fetchDoctors}
                      disabled={doctorsLoading}
                      className="text-[11px] text-[#A3A3A3] hover:text-[#F5C542] flex items-center gap-1"
                    >
                      <RefreshCw className={`w-3 h-3 ${doctorsLoading ? 'animate-spin' : ''}`} />
                      <span>Refresh</span>
                    </button>
                  </div>

                  {doctorsLoading ? (
                    <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] text-xs text-[#A3A3A3] flex items-center gap-2">
                      <Loader2 className="w-4 h-4 animate-spin text-[#F5C542]" />
                      <span>Checking approved medical officers for this hospital...</span>
                    </div>
                  ) : doctorsError ? (
                    <div className="p-3 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-xs text-[#E5484D] flex items-center justify-between gap-2">
                      <span>{doctorsError}</span>
                      <button type="button" onClick={fetchDoctors} className="underline font-semibold shrink-0">
                        Retry
                      </button>
                    </div>
                  ) : doctors.length === 0 ? (
                    <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] text-xs space-y-1">
                      <p className="font-semibold text-[#C9A86A]">
                        {doctorEligibility?.empty_reason_message || 'No approved medical officers are currently associated with this hospital.'}
                      </p>
                      <p className="text-[11px] text-[#77726a]">
                        An administrator must approve the Doctor account and associate it with this hospital before examination orders can be allocated.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-2">
                      {(() => {
                        const selectedDoc = doctors.find((d) => d.doctor_id === selectedDoctorId);
                        return (
                          <>
                            <button
                              type="button"
                              aria-haspopup="listbox"
                              aria-expanded={doctorDropdownOpen}
                              onClick={() => setDoctorDropdownOpen((prev) => !prev)}
                              className="w-full h-10 px-3 rounded-lg bg-[#101012] border border-[#343438] hover:border-[#F5C542]/60 focus:border-[#F5C542] focus:outline-none text-xs flex items-center justify-between text-left transition-colors"
                            >
                              <span className={selectedDoc ? 'text-[#F5F5F5] font-medium truncate pr-2' : 'text-[#77726a]'}>
                                {selectedDoc
                                  ? `${selectedDoc.name} — ${selectedDoc.department || 'Medical Unit'} (@${selectedDoc.user_name})`
                                  : '-- Choose Doctor --'}
                              </span>
                              <ChevronDown className={`w-4 h-4 text-[#A3A3A3] shrink-0 transition-transform ${doctorDropdownOpen ? 'rotate-180' : ''}`} />
                            </button>

                            {doctorDropdownOpen && (
                              <div
                                role="listbox"
                                aria-label="Approved Medical Officers"
                                className="w-full max-h-44 overflow-y-auto rounded-lg bg-[#101012] border border-[#343438] divide-y divide-[#222225]"
                              >
                                {doctors.map((doc) => {
                                  const isSel = doc.doctor_id === selectedDoctorId;
                                  return (
                                    <button
                                      key={doc.doctor_id}
                                      type="button"
                                      role="option"
                                      aria-selected={isSel}
                                      onClick={() => {
                                        setSelectedDoctorId(doc.doctor_id);
                                        setDoctorDropdownOpen(false);
                                        setAllocateError('');
                                      }}
                                      className={`w-full px-3 py-2.5 text-left text-xs flex items-center justify-between gap-2 transition-colors ${
                                        isSel
                                          ? 'bg-[#26231d] text-[#F5C542]'
                                          : 'text-[#CFC9BB] hover:bg-[#19191C]'
                                      }`}
                                    >
                                      <div className="min-w-0">
                                        <div className="font-semibold truncate">{doc.name}</div>
                                        <div className="text-[11px] text-[#77726a] truncate">
                                          @{doc.user_name} · {doc.department || 'General'} · {doc.qualification || 'Medical Examiner'}
                                        </div>
                                      </div>
                                      <span className="text-[10.5px] font-mono text-[#8A857A] shrink-0">
                                        {doc.active_orders ?? 0} active
                                      </span>
                                    </button>
                                  );
                                })}
                              </div>
                            )}
                          </>
                        );
                      })()}
                    </div>
                  )}
                </div>

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Examination Type
                  </label>
                  <select
                    value={allocateExamType}
                    onChange={(e) => setAllocateExamType(e.target.value)}
                    className="input-field text-xs h-10 px-3 w-full rounded-lg"
                  >
                    <option value="Clinical Injury Examination">Clinical Injury Examination</option>
                    <option value="Medico-Legal Examination">Medico-Legal Examination</option>
                    <option value="Biological Sample Analysis">Biological Sample Analysis</option>
                    <option value="Toxicology Screening">Toxicology Screening</option>
                    <option value="Autopsy / Post-Mortem Examination">Autopsy / Post-Mortem Examination</option>
                  </select>
                </div>

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Examination Instructions
                  </label>
                  <textarea
                    rows={2}
                    value={allocateInstructions}
                    onChange={(e) => setAllocateInstructions(e.target.value)}
                    placeholder="e.g., Document clinical injuries, sample integrity, and issue signed medico-legal findings."
                    className="textarea-field text-xs p-2.5 w-full rounded-lg min-h-[68px]"
                  />
                </div>
              </div>

              {/* Sticky Footer — guaranteed separation & visibility */}
              <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 border-t border-[#26262A] bg-[#141416] shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    setAllocateModalReport(null);
                    setDoctorDropdownOpen(false);
                  }}
                  className="btn-dark text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={allocateSubmitting || !selectedDoctorId || doctorsLoading || !!doctorsError || doctors.length === 0}
                  className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  {allocateSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Confirm Assignment</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL 4: EXAMINATION FINDINGS & FORMAL VERSION CONTROL       */}
      {/* ============================================================ */}
      {findingsModalOrder && (() => {
        const docRep = findingsModalOrder.doctor_report;
        const repStatus = String(docRep?.report_status || '').toUpperCase();
        const isLockedMedicalReport = Boolean(
          docRep && ['FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'].includes(repStatus)
        );
        const versions: any[] = docRep?.version_history || [];
        const corrections: any[] = docRep?.correction_history || [];

        return (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-2xl w-full p-6 space-y-4 border-[#343438] bg-[#141416] max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between pb-3 border-b border-[#26262A]">
              <div className="flex items-center gap-2">
                <FileText className="w-5 h-5 text-[#F5C542]" />
                <h3 className="text-base font-bold text-[#F5F5F5]">
                  {isLockedMedicalReport ? 'Submitted Medical Findings & Version History' : 'Record Draft Examination Findings'}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setFindingsModalOrder(null)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1 text-xs">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <span className="text-[10px] text-[#A3A3A3] uppercase font-semibold">
                  Order ORD-{findingsModalOrder.allocated_report_id.toString().padStart(4, '0')} • {formatEvidenceId(findingsModalOrder.report_id)}
                </span>
                {docRep?.report_ref && (
                  <span className="font-mono text-[11px] font-bold text-[#F5C542]">
                    {docRep.report_ref} • v{docRep.version || 1} ({repStatus})
                  </span>
                )}
              </div>
              <p className="font-bold text-[#F5F5F5]">{findingsModalOrder.evidence_name}</p>
              <p className="text-[11px] text-[#A3A3A3]">Doctor: {findingsModalOrder.doctor_name} ({findingsModalOrder.doctor_department})</p>
            </div>

            {isLockedMedicalReport ? (
              <div className="space-y-4">
                <div className="p-3 rounded-lg bg-[#1F1B14] border border-[#3A3020] text-xs text-[#C9A86A]">
                  Finalized and submitted medical reports are immutable. Direct overwrites are blocked; use <strong className="text-[#F5F5F5]">Issue Formal Correction</strong> below to create a new version while preserving all previous versions.
                </div>

                {/* Current Active Report Snapshot */}
                <div className="space-y-2.5 text-xs">
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                    <span className="text-[10px] uppercase font-bold text-[#8A8A92] block">Current Examination Findings (v{docRep.version || 1})</span>
                    <p className="text-[#F5F5F5] whitespace-pre-wrap">{docRep.findings_data?.examination_findings || docRep.findings_summary || findingsModalOrder.findings || '—'}</p>
                  </div>
                  {(docRep.conclusions || docRep.findings_data?.conclusions) && (
                    <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                      <span className="text-[10px] uppercase font-bold text-[#8A8A92] block">Conclusions</span>
                      <p className="text-[#D4D4D8] whitespace-pre-wrap">{docRep.conclusions || docRep.findings_data?.conclusions}</p>
                    </div>
                  )}
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                    <span className="text-[#A3A3A3]">
                      Signature: <strong className="text-[#F5F5F5]">{docRep.is_signed ? `Ed25519 Signed (${docRep.signature_key_id})` : 'Unsigned / Amended'}</strong>
                    </span>
                    <span className="text-[#A3A3A3]">
                      Hospital Review: <strong className="text-[#F5C542]">{docRep.hospital_review?.status || 'PENDING'}</strong>
                      {docRep.hospital_review?.reviewed_at ? ` · ${formatDateTime(docRep.hospital_review.reviewed_at)}` : ''}
                    </span>
                  </div>
                  <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1.5 text-[11px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[#A3A3A3]">
                        Police Forwarding: <strong className="text-[#F5C542]">{docRep.police_forwarding?.status || 'NOT_FORWARDED'}</strong>
                        {docRep.police_forwarding?.station_name ? ` → ${docRep.police_forwarding.station_name}` : ''}
                        {docRep.police_forwarding?.forwarded_at ? ` · ${formatDateTime(docRep.police_forwarding.forwarded_at)}` : ''}
                      </span>
                      {docRep.hospital_review?.status === 'ACKNOWLEDGED' &&
                        !['FORWARDED', 'RECEIVED', 'REVIEWED'].includes(String(docRep.police_forwarding?.status || '').toUpperCase()) && (
                          <button
                            type="button"
                            onClick={() => openForwardModal(findingsModalOrder)}
                            className="btn-yellow text-[11px] h-7 px-3"
                          >
                            Forward Medical Report
                          </button>
                        )}
                    </div>
                    {Array.isArray(docRep.forwarding_history) && docRep.forwarding_history.length > 0 && (
                      <div className="pt-1.5 border-t border-[#222226] space-y-1">
                        {docRep.forwarding_history.map((fh: any, idx: number) => (
                          <div key={idx} className="text-[10.5px] text-[#A3A3A3]">
                            <strong className="text-[#F5F5F5]">{fh.event}</strong> by {fh.actor_name}
                            {fh.recipient_station_name ? ` → ${fh.recipient_station_name}` : ''} · {formatDateTime(fh.timestamp)}
                            {fh.remarks ? ` ("${fh.remarks}")` : ''}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>

                {/* Version & Correction History */}
                {(versions.length > 0 || corrections.length > 0) && (
                  <div className="space-y-2 text-xs">
                    <span className="text-[11px] font-bold text-[#A3A3A3] uppercase tracking-wider block">
                      Preserved Report Versions ({versions.length}) &amp; Correction Audit ({corrections.length})
                    </span>
                    <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                      {versions.map((ver: any) => (
                        <div key={ver.examination_id} className="p-2.5 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono font-bold text-[#F5C542]">
                              v{ver.version} • {ver.examination_id} {ver.is_latest ? '(Current)' : '(Preserved Original)'}
                            </span>
                            <span className="text-[10px] font-mono text-[#8A8A92]">{ver.report_status} · {ver.is_signed ? 'Signed' : 'Unsigned'}</span>
                          </div>
                          <p className="text-[#D4D4D8] whitespace-pre-wrap">{ver.findings_summary || '—'}</p>
                          {ver.amendment?.reason && (
                            <p className="text-[11px] text-[#C9A86A]">Reason: {ver.amendment.reason} — {ver.amendment.author_name}</p>
                          )}
                        </div>
                      ))}
                      {corrections.map((corr: any) => (
                        <div key={corr.correction_id} className="p-2 rounded bg-[#0C0C0E] border border-[#232329] text-[11px] text-[#A3A3A3]">
                          <strong className="text-[#F5F5F5]">{corr.field_changed}</strong> amended by {corr.user_name} ({corr.user_role}) — &ldquo;{corr.correction_reason}&rdquo; ({formatDateTime(corr.created_at)})
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Formal Correction / Addendum Form */}
                {!correctionMode ? (
                  <div className="flex items-center justify-between pt-2 border-t border-[#26262A]">
                    <button
                      type="button"
                      onClick={() => setCorrectionMode(true)}
                      className="btn-secondary text-xs h-8 px-3 border-[#F5C542]/40 text-[#F5C542]"
                    >
                      Issue Formal Correction (New Version v{(docRep.version || 1) + 1})
                    </button>
                    <button
                      type="button"
                      onClick={() => setFindingsModalOrder(null)}
                      className="btn-secondary text-xs h-8 px-3"
                    >
                      Close
                    </button>
                  </div>
                ) : (
                  <form onSubmit={handleSubmitCorrection} className="space-y-3 pt-3 border-t border-[#26262A]">
                    <h4 className="text-xs font-bold text-[#F5C542] uppercase tracking-wider">
                      Formal Correction — Creates Version v{(docRep.version || 1) + 1} (Preserves Original)
                    </h4>
                    {correctionError && (
                      <div className="p-2.5 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs">{correctionError}</div>
                    )}
                    <div>
                      <label className="text-xs font-semibold text-[#A3A3A3] block mb-1">
                        Formal Correction Reason <span className="text-red-400">*</span>
                      </label>
                      <input
                        type="text"
                        value={correctionReason}
                        onChange={(e) => setCorrectionReason(e.target.value)}
                        required
                        minLength={5}
                        placeholder="State specific reason for post-submission amendment (min 5 chars)..."
                        className="input-field text-xs h-10 px-3 w-full rounded-xl"
                      />
                    </div>
                    <div>
                      <label className="text-xs font-semibold text-[#A3A3A3] block mb-1">
                        Updated Examination Findings <span className="text-red-400">*</span>
                      </label>
                      <textarea
                        rows={3}
                        value={correctionFindings}
                        onChange={(e) => setCorrectionFindings(e.target.value)}
                        required
                        className="textarea-field text-xs p-3 w-full rounded-xl"
                      />
                    </div>
                    <div>
                      <label className="text-xs font-semibold text-[#A3A3A3] block mb-1">Updated Conclusions (Optional)</label>
                      <textarea
                        rows={2}
                        value={correctionConclusions}
                        onChange={(e) => setCorrectionConclusions(e.target.value)}
                        className="textarea-field text-xs p-3 w-full rounded-xl"
                      />
                    </div>
                    <div className="flex items-center justify-end gap-2">
                      <button type="button" onClick={() => setCorrectionMode(false)} className="btn-secondary text-xs h-8 px-3">Cancel</button>
                      <button type="submit" disabled={correctionSubmitting} className="btn-yellow text-xs h-8 px-4 inline-flex items-center gap-1.5">
                        {correctionSubmitting && <Loader2 className="w-3 h-3 animate-spin" />}
                        <span>Save Formal Correction (v{(docRep.version || 1) + 1})</span>
                      </button>
                    </div>
                  </form>
                )}
              </div>
            ) : (
              <>
                {findingsError && (
                  <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs">
                    {findingsError}
                  </div>
                )}

                <form onSubmit={handleSaveFindings} className="space-y-4">
                  <div>
                    <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                      Examination Status
                    </label>
                    <select
                      value={examFindingsStatus}
                      onChange={(e) => setExamFindingsStatus(e.target.value)}
                      className="input-field text-xs h-10 px-3 w-full rounded-xl"
                    >
                      <option value="under_examination">Under Active Examination</option>
                      <option value="pending">Pending Further Analysis</option>
                      <option value="verified">Draft Clinical Note Verified</option>
                    </select>
                  </div>

                  <div>
                    <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                      Draft Findings &amp; Observations <span className="text-red-400 ml-1">*</span>
                    </label>
                    <textarea
                      rows={4}
                      value={examFindingsText}
                      onChange={(e) => setExamFindingsText(e.target.value)}
                      required
                      placeholder="Enter preliminary clinical notes or observations prior to finalized doctor report submission..."
                      className="textarea-field min-h-[90px] resize-y text-xs p-3 w-full rounded-xl"
                    />
                  </div>

                  <div className="flex items-center justify-end gap-2.5 pt-2">
                    <button
                      type="button"
                      onClick={() => setFindingsModalOrder(null)}
                      className="btn-secondary text-xs h-8 px-3"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={findingsSubmitting}
                      className="btn-yellow text-xs h-8 px-4 flex items-center gap-1.5"
                    >
                      {findingsSubmitting && <Loader2 className="w-3 h-3 animate-spin" />}
                      <span>Save Draft Findings</span>
                    </button>
                  </div>
                </form>
              </>
            )}
          </div>
        </div>
        );
      })()}

      {/* MODAL: REVIEW SUBMITTED DOCTOR REPORT */}
      {reviewReportOrder && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-lg w-full p-5 space-y-4 border-[#343438] bg-[#141416]">
            <div className="flex items-center justify-between pb-3 border-b border-[#26262A]">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-[#F5C542]" />
                Review Doctor Medical Report
              </h3>
              <button onClick={() => setReviewReportOrder(null)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1 text-xs">
              <div className="flex items-center justify-between gap-2">
                <p className="font-mono font-bold text-[#F5C542]">
                  {reviewReportOrder.doctor_report?.report_ref} • v{reviewReportOrder.doctor_report?.version || 1} ({reviewReportOrder.doctor_report?.examination_id})
                </p>
                {reviewReportOrder.doctor_report?.hospital_review?.status === 'ACKNOWLEDGED' && (
                  <StatusBadge label="Already Acknowledged" variant="done" />
                )}
              </div>
              <p className="text-[#F5F5F5] font-semibold">
                {reviewReportOrder.evidence_name} • FIR: {reviewReportOrder.fir_no}
              </p>
              <p className="text-[#A3A3A3]">
                Doctor: {reviewReportOrder.doctor_name} • Signature: {reviewReportOrder.doctor_report?.is_signed ? `Ed25519 Verified (${reviewReportOrder.doctor_report.signature_key_id})` : 'Unsigned / Amended'}
              </p>
            </div>
            <div className="space-y-2 text-xs">
              <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Findings Summary</span>
                <p className="text-[#F5F5F5] whitespace-pre-wrap">{reviewReportOrder.doctor_report?.findings_summary || reviewReportOrder.findings || '—'}</p>
              </div>
              {reviewReportOrder.doctor_report?.conclusions && (
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Conclusions</span>
                  <p className="text-[#D4D4D8] whitespace-pre-wrap">{reviewReportOrder.doctor_report.conclusions}</p>
                </div>
              )}
            </div>
            {reviewError && (
              <div className="p-2.5 rounded bg-red-500/10 border border-red-500/30 text-red-400 text-xs">{reviewError}</div>
            )}
            <div>
              <label className="text-xs font-semibold text-[#A3A3A3] block mb-1">Hospital Review Comments</label>
              <textarea
                rows={2}
                value={reviewComments}
                onChange={(e) => setReviewComments(e.target.value)}
                placeholder="Optional acknowledgment note, or mandatory reason if returning for correction..."
                className="textarea-field text-xs"
              />
            </div>
            <div className="flex items-center justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={reviewSubmitting}
                onClick={() => handleReviewDoctorReport('RETURN_FOR_CORRECTION')}
                className="btn-secondary text-xs h-8 px-3 rounded-md text-red-400 border-red-500/30"
              >
                Return for Correction
              </button>
              <button
                type="button"
                disabled={reviewSubmitting || reviewReportOrder.doctor_report?.hospital_review?.status === 'ACKNOWLEDGED'}
                onClick={() => handleReviewDoctorReport('ACKNOWLEDGED')}
                className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5 disabled:opacity-50"
              >
                {reviewSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                <span>
                  {reviewReportOrder.doctor_report?.hospital_review?.status === 'ACKNOWLEDGED' ? 'Acknowledged' : 'Acknowledge Report'}
                </span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL: FORWARD REVIEWED MEDICAL REPORT TO POLICE             */}
      {/* ============================================================ */}
      {forwardModalOrder && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="forward-medical-report-title"
        >
          <div className="ciphora-card max-w-lg w-full max-h-[90vh] flex flex-col border border-[#343438] bg-[#141416] rounded-xl overflow-hidden shadow-2xl">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#26262A] shrink-0">
              <div className="flex items-center gap-2.5">
                <ShieldCheck className="w-4 h-4 text-[#F5C542]" />
                <h3 id="forward-medical-report-title" className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                  Forward Medical Report to Police
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setForwardModalOrder(null)}
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleForwardMedicalReport} className="flex flex-col flex-1 min-h-0">
              <div className="p-5 space-y-4 overflow-y-auto flex-1 text-xs">
                <div className="p-3.5 rounded-lg bg-[#101012] border border-[#26262A] grid grid-cols-2 gap-2.5">
                  <div>
                    <span className="text-[10px] text-[#77726a] uppercase font-semibold block">Medical Report ID</span>
                    <span className="font-mono font-bold text-[#F5C542]">
                      {forwardModalOrder.doctor_report?.report_ref || 'MEDRPT'} (v{forwardModalOrder.doctor_report?.version || 1})
                    </span>
                  </div>
                  <div>
                    <span className="text-[10px] text-[#77726a] uppercase font-semibold block">Examination ID</span>
                    <span className="font-mono text-[#F5F5F5]">
                      {forwardModalOrder.doctor_report?.examination_id || `ORD-${forwardModalOrder.allocated_report_id.toString().padStart(4, '0')}`}
                    </span>
                  </div>
                  <div>
                    <span className="text-[10px] text-[#77726a] uppercase font-semibold block">FIR Number</span>
                    <span className="font-mono text-[#CFC9BB]">{forwardModalOrder.fir_no}</span>
                  </div>
                  <div>
                    <span className="text-[10px] text-[#77726a] uppercase font-semibold block">Exhibit ID</span>
                    <span className="font-mono text-[#CFC9BB]">
                      {formatEvidenceId(forwardModalOrder.report_id)} · {forwardModalOrder.evidence_name}
                    </span>
                  </div>
                  <div>
                    <span className="text-[10px] text-[#77726a] uppercase font-semibold block">Medical Officer</span>
                    <span className="text-[#F5F5F5]">
                      {forwardModalOrder.doctor_name} ({forwardModalOrder.doctor_department})
                    </span>
                  </div>
                  <div>
                    <span className="text-[10px] text-[#77726a] uppercase font-semibold block">Issuing Hospital</span>
                    <span className="text-[#F5F5F5]">{dashData?.hospital?.name || user.organization || 'Hospital'}</span>
                  </div>
                </div>

                {forwardError && (
                  <div className="p-3 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D] text-xs flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{forwardError}</span>
                  </div>
                )}

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Authorized Police Station / FIR Investigating Unit <span className="text-[#E5484D]">*</span>
                  </label>
                  {forwardRecipientsLoading ? (
                    <div className="p-3 rounded-lg bg-[#101012] border border-[#343438] text-[#A3A3A3] flex items-center gap-2">
                      <Loader2 className="w-4 h-4 animate-spin text-[#F5C542]" />
                      <span>Verifying authorized FIR recipients...</span>
                    </div>
                  ) : forwardRecipients.length === 0 ? (
                    <div className="p-3 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D]">
                      No approved Police Station associated with FIR {forwardModalOrder.fir_no}.
                    </div>
                  ) : (
                    <select
                      value={forwardStationId}
                      onChange={(e) => setForwardStationId(e.target.value ? Number(e.target.value) : '')}
                      className="input-field text-xs h-10 px-3 w-full rounded-lg"
                    >
                      <option value="">-- Select Authorized Police Station --</option>
                      {forwardRecipients.map((r) => (
                        <option key={r.station_id} value={r.station_id}>
                          {r.station_name} ({r.relationship}{r.district ? ` · ${r.district}` : ''})
                        </option>
                      ))}
                    </select>
                  )}
                </div>

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Forwarding Remarks
                  </label>
                  <textarea
                    rows={3}
                    value={forwardRemarks}
                    onChange={(e) => setForwardRemarks(e.target.value)}
                    placeholder="Optional cover notes for the Investigating Officer (e.g., clinical injury summary attached for FIR investigation)..."
                    className="textarea-field text-xs p-2.5 w-full rounded-lg min-h-[72px]"
                  />
                </div>

                <label className="flex items-start gap-2.5 p-3 rounded-lg bg-[#101012] border border-[#26262A] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={forwardConfirmed}
                    onChange={(e) => setForwardConfirmed(e.target.checked)}
                    className="mt-0.5 accent-[#F5C542]"
                  />
                  <span className="text-[11px] text-[#CFC9BB] leading-relaxed">
                    I confirm this reviewed medical forensic report should be transmitted to the authorized Police Station above. Original clinical findings and digital signatures remain immutable, and physical evidence custody is unaffected.
                  </span>
                </label>
              </div>

              <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 border-t border-[#26262A] bg-[#141416] shrink-0">
                <button
                  type="button"
                  onClick={() => setForwardModalOrder(null)}
                  className="btn-dark text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={forwardSubmitting || !forwardStationId || !forwardConfirmed || forwardRecipients.length === 0}
                  className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  {forwardSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Confirm &amp; Forward Medical Report</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL 5: DECLINE / REJECT TRANSFER (MANDATORY REASON)        */}
      {/* ============================================================ */}
      {rejectModalOpen && rejectTargetTransfer && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-md w-full p-6 space-y-4 border-[#343438] bg-[#141416]">
            <div className="flex items-center justify-between pb-3 border-b border-[#26262A]">
              <div className="flex items-center gap-2">
                <Ban className="w-5 h-5 text-[#EF4444]" />
                <h3 className="text-base font-bold text-[#F5F5F5]">Decline Custody Transfer</h3>
              </div>
              <button
                onClick={() => setRejectModalOpen(false)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              You are about to decline transfer <span className="font-mono text-[#F5C542]">{rejectTargetTransfer.transfer_code}</span>.
              A mandatory forensic reason (at least 5 characters) must be recorded for chain-of-custody audit.
            </p>

            {rejectError && (
              <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/30 text-red-400 text-xs">
                {rejectError}
              </div>
            )}

            <form onSubmit={handleRejectTransfer} className="space-y-4">
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Mandatory Rejection Reason <span className="text-red-400 ml-1">*</span>
                </label>
                <textarea
                  rows={3}
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  required
                  placeholder="e.g. Broken seal observed on outer container; specimen rejected for re-collection..."
                  className="textarea-field min-h-[90px] resize-y text-xs p-3 w-full rounded-xl"
                />
              </div>

              <div className="flex items-center justify-end gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => setRejectModalOpen(false)}
                  className="btn-secondary text-xs h-8 px-3"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={rejectSubmitting}
                  className="btn-secondary text-xs h-8 px-4 text-red-400 border-red-500/40 hover:bg-red-500/10 flex items-center gap-1.5"
                >
                  {rejectSubmitting && <Loader2 className="w-3 h-3 animate-spin" />}
                  <span>Confirm Decline</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Custody Handshake Modal (Shared Platform Component) */}
      {handshakeModalOpen && (
        <CustodyHandshakeModal
          isOpen={handshakeModalOpen}
          initialMode={handshakeMode}
          reportId={preselectedReportId}
          onClose={() => {
            setHandshakeModalOpen(false);
            fetchDashboard();
            fetchTransfers();
            fetchEvidence();
          }}
          onSuccess={() => {
            fetchDashboard();
            fetchTransfers();
            fetchEvidence();
          }}
        />
      )}

      {/* ============================================================ */}
      {/* MODAL: VIEW DOCTOR ASSIGNMENT & LINEAGE                      */}
      {/* ============================================================ */}
      {viewAssignmentItem && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="view-assignment-title"
        >
          <div className="ciphora-card max-w-lg w-full max-h-[90vh] flex flex-col border border-[#343438] bg-[#141416] rounded-xl overflow-hidden shadow-2xl">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#26262A] shrink-0">
              <div className="flex items-center gap-2.5">
                <Stethoscope className="w-4 h-4 text-[#F5C542]" />
                <h3 id="view-assignment-title" className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                  Medical Officer Assignment Details
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setViewAssignmentItem(null)}
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-5 space-y-4 overflow-y-auto flex-1 text-xs">
              <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono font-bold text-[#F5C542]">
                    {formatEvidenceId(viewAssignmentItem.report_id)}
                    {viewAssignmentItem.allocation?.assignment_code
                      ? ` · ${viewAssignmentItem.allocation.assignment_code}`
                      : ''}
                  </span>
                  <StatusBadge
                    label={
                      viewAssignmentItem.assignment_state === 'ACCEPTED'
                        ? 'Accepted'
                        : viewAssignmentItem.assignment_state === 'DECLINED'
                        ? 'Declined'
                        : 'Assigned'
                    }
                    variant={viewAssignmentItem.assignment_state === 'DECLINED' ? 'moved' : 'active'}
                  />
                </div>
                <p className="font-semibold text-[#F5F5F5]">{viewAssignmentItem.evidence_name}</p>
                <p className="text-[11px] text-[#77726a]">Case FIR: {viewAssignmentItem.fir_no}</p>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold">Assigned Doctor</span>
                  <p className="font-semibold text-[#F5F5F5] mt-1">
                    {viewAssignmentItem.allocation?.doctor_name || 'Medical Officer'}
                  </p>
                  <p className="text-[11px] text-[#A3A3A3]">
                    {viewAssignmentItem.allocation?.doctor_department || 'Medical Forensics'}
                  </p>
                </div>
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold">Allocated Date</span>
                  <p className="font-mono text-[#CFC9BB] mt-1">
                    {viewAssignmentItem.allocation?.allocated_date || '—'}
                  </p>
                  <p className="text-[11px] text-[#A3A3A3]">
                    {viewAssignmentItem.allocation?.examination_type || 'Clinical Injury Examination'}
                  </p>
                </div>
              </div>

              {viewAssignmentItem.allocation?.instructions && (
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold">Examination Instructions</span>
                  <p className="text-[#CFC9BB] mt-1">{viewAssignmentItem.allocation.instructions}</p>
                </div>
              )}

              {(viewAssignmentItem.assignment_history || []).length > 0 && (
                <div className="space-y-2">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold tracking-wider block">
                    Assignment History ({(viewAssignmentItem.assignment_history || []).length})
                  </span>
                  <div className="space-y-2 max-h-40 overflow-y-auto pr-1">
                    {(viewAssignmentItem.assignment_history || []).map((hist: any) => (
                      <div
                        key={hist.allocated_report_id}
                        className="p-2.5 rounded-lg bg-[#101012] border border-[#26262A] flex items-start justify-between gap-2"
                      >
                        <div className="min-w-0">
                          <p className="font-medium text-[#F5F5F5]">
                            {hist.assignment_code} · {hist.doctor_name}
                          </p>
                          <p className="text-[11px] text-[#77726a]">
                            {hist.allocated_date || '—'} · {hist.status}
                          </p>
                          {hist.decline_reason && (
                            <p className="text-[11px] text-[#C9A86A] mt-0.5">
                              Decline reason: {hist.decline_reason}
                            </p>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(viewAssignmentItem.reassignment_history || []).length > 0 && (
                <div className="space-y-2">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold tracking-wider block">
                    Reassignment Audit Trail
                  </span>
                  <div className="space-y-2 max-h-36 overflow-y-auto pr-1">
                    {(viewAssignmentItem.reassignment_history || []).map((rh: any, idx: number) => (
                      <div key={rh.custody_id || idx} className="p-2.5 rounded-lg bg-[#101012] border border-[#26262A] space-y-0.5">
                        <p className="text-[#CFC9BB] font-medium">
                          {rh.previous_doctor_name} → {rh.new_doctor_name}
                        </p>
                        <p className="text-[11px] text-[#C9A86A]">Reason: {rh.reason}</p>
                        <p className="text-[10.5px] text-[#77726a]">
                          By {rh.reassigned_by || 'Hospital'} · {formatDateTime(rh.reassigned_at)}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 border-t border-[#26262A] bg-[#141416] shrink-0">
              {viewAssignmentItem.can_reassign && (
                <button
                  type="button"
                  onClick={() => openReassignModal(viewAssignmentItem)}
                  className="btn-row-outline h-9 px-3.5"
                >
                  <span>Reassign Doctor</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => setViewAssignmentItem(null)}
                className="btn-yellow text-xs h-9 px-4"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ============================================================ */}
      {/* MODAL: REASSIGN DOCTOR                                       */}
      {/* ============================================================ */}
      {reassignModalReport && (() => {
        const prevDoctorId = Number(reassignModalReport.allocation?.doctor_id || 0);
        const candidateDoctors = doctors.filter((d) => Number(d.doctor_id) !== prevDoctorId);
        const selectedNewDoc = candidateDoctors.find((d) => d.doctor_id === reassignDoctorId);

        return (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reassign-doctor-title"
        >
          <div className="ciphora-card max-w-lg w-full max-h-[90vh] flex flex-col border border-[#343438] bg-[#141416] rounded-xl overflow-hidden shadow-2xl">
            <div className="flex items-center justify-between px-5 py-4 border-b border-[#26262A] shrink-0">
              <div className="flex items-center gap-2.5">
                <Stethoscope className="w-4 h-4 text-[#F5C542]" />
                <h3 id="reassign-doctor-title" className="text-sm sm:text-base font-bold text-[#F5F5F5]">
                  Reassign Medical Officer
                </h3>
              </div>
              <button
                type="button"
                onClick={() => {
                  setReassignModalReport(null);
                  setReassignDropdownOpen(false);
                }}
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleReassignDoctor} className="flex flex-col flex-1 min-h-0">
              <div className="p-5 space-y-4 overflow-y-auto flex-1 text-xs">
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1">
                  <span className="text-[10px] text-[#77726a] uppercase font-semibold tracking-wider">Previous Assignment Preserved</span>
                  <p className="font-bold text-[#F5C542]">
                    {formatEvidenceId(reassignModalReport.report_id)} — {reassignModalReport.evidence_name}
                  </p>
                  <p className="text-[11px] text-[#A3A3A3]">
                    Previous Doctor: {reassignModalReport.allocation?.doctor_name || 'Medical Officer'} · Status: {reassignModalReport.assignment_state}
                  </p>
                  {reassignModalReport.allocation?.decline_reason && (
                    <p className="text-[11px] text-[#C9A86A]">
                      Decline reason: {reassignModalReport.allocation.decline_reason}
                    </p>
                  )}
                </div>

                {reassignError && (
                  <div className="p-3 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D] text-xs flex items-center gap-2">
                    <AlertCircle className="w-4 h-4 shrink-0" />
                    <span>{reassignError}</span>
                  </div>
                )}

                <div className="space-y-1.5">
                  <label className="block text-xs font-semibold text-[#A3A3A3]">
                    Select New Approved Medical Officer <span className="text-[#E5484D]">*</span>
                  </label>
                  {doctorsLoading ? (
                    <div className="p-3 rounded-lg bg-[#101012] border border-[#343438] text-[#A3A3A3] flex items-center gap-2">
                      <Loader2 className="w-4 h-4 animate-spin text-[#F5C542]" />
                      <span>Loading eligible hospital medical officers...</span>
                    </div>
                  ) : candidateDoctors.length === 0 ? (
                    <div className="p-3 rounded-lg bg-[#101012] border border-[#343438] text-[#C9A86A]">
                      No other approved medical officers are currently available under this hospital.
                    </div>
                  ) : (
                    <div className="space-y-2">
                      <button
                        type="button"
                        aria-haspopup="listbox"
                        aria-expanded={reassignDropdownOpen}
                        onClick={() => setReassignDropdownOpen((prev) => !prev)}
                        className="w-full h-10 px-3 rounded-lg bg-[#101012] border border-[#343438] hover:border-[#F5C542]/60 focus:border-[#F5C542] focus:outline-none text-xs flex items-center justify-between text-left"
                      >
                        <span className={selectedNewDoc ? 'text-[#F5F5F5] font-medium truncate pr-2' : 'text-[#77726a]'}>
                          {selectedNewDoc
                            ? `${selectedNewDoc.name} — ${selectedNewDoc.department || 'Medical Unit'} (@${selectedNewDoc.user_name})`
                            : '-- Choose Replacement Doctor --'}
                        </span>
                        <ChevronDown className={`w-4 h-4 text-[#A3A3A3] shrink-0 transition-transform ${reassignDropdownOpen ? 'rotate-180' : ''}`} />
                      </button>

                      {reassignDropdownOpen && (
                        <div
                          role="listbox"
                          aria-label="Replacement Medical Officers"
                          className="w-full max-h-40 overflow-y-auto rounded-lg bg-[#101012] border border-[#343438] divide-y divide-[#222225]"
                        >
                          {candidateDoctors.map((doc) => {
                            const isSel = doc.doctor_id === reassignDoctorId;
                            return (
                              <button
                                key={doc.doctor_id}
                                type="button"
                                role="option"
                                aria-selected={isSel}
                                onClick={() => {
                                  setReassignDoctorId(doc.doctor_id);
                                  setReassignDropdownOpen(false);
                                  setReassignError('');
                                }}
                                className={`w-full px-3 py-2 text-left text-xs flex items-center justify-between gap-2 ${
                                  isSel ? 'bg-[#26231d] text-[#F5C542]' : 'text-[#CFC9BB] hover:bg-[#19191C]'
                                }`}
                              >
                                <div className="min-w-0">
                                  <div className="font-semibold truncate">{doc.name}</div>
                                  <div className="text-[11px] text-[#77726a] truncate">
                                    @{doc.user_name} · {doc.department || 'General'}
                                  </div>
                                </div>
                              </button>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Mandatory Reassignment Reason <span className="text-[#E5484D]">*</span>
                  </label>
                  <textarea
                    rows={3}
                    value={reassignReason}
                    onChange={(e) => setReassignReason(e.target.value)}
                    placeholder="State why this assignment is being transferred to another medical officer (minimum 5 characters)..."
                    className="textarea-field text-xs p-2.5 w-full rounded-lg min-h-[76px]"
                  />
                </div>

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Examination Type
                  </label>
                  <select
                    value={reassignExamType}
                    onChange={(e) => setReassignExamType(e.target.value)}
                    className="input-field text-xs h-10 px-3 w-full rounded-lg"
                  >
                    <option value="Clinical Injury Examination">Clinical Injury Examination</option>
                    <option value="Medico-Legal Examination">Medico-Legal Examination</option>
                    <option value="Biological Sample Analysis">Biological Sample Analysis</option>
                    <option value="Toxicology Screening">Toxicology Screening</option>
                    <option value="Autopsy / Post-Mortem Examination">Autopsy / Post-Mortem Examination</option>
                  </select>
                </div>

                <div>
                  <label className="block mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Instructions for Replacement Doctor
                  </label>
                  <textarea
                    rows={2}
                    value={reassignInstructions}
                    onChange={(e) => setReassignInstructions(e.target.value)}
                    placeholder="Optional clinical instructions..."
                    className="textarea-field text-xs p-2.5 w-full rounded-lg min-h-[60px]"
                  />
                </div>
              </div>

              <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 border-t border-[#26262A] bg-[#141416] shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    setReassignModalReport(null);
                    setReassignDropdownOpen(false);
                  }}
                  className="btn-dark text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={reassignSubmitting || !reassignDoctorId || candidateDoctors.length === 0}
                  className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  {reassignSubmitting && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Confirm Reassignment</span>
                </button>
              </div>
            </form>
          </div>
        </div>
        );
      })()}
    </AppLayout>
  );
}
