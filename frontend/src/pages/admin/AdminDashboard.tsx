import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import axios from 'axios';
import {
  LayoutDashboard, Users, FolderOpen, FileText, Link2, ScrollText,
  Settings, Clock, Activity, Database,
  Loader2, UserCheck, UserX,
  AlertTriangle, CheckCircle2,
  FileCheck, Globe2, Microscope, Workflow, Server, Key, Lock, X,
  ArrowLeftRight, Copy, Check, Eye, RotateCcw, History, Ban, ShieldCheck, RefreshCw,
  Stethoscope, Building2, Edit3, MoreVertical, Search, Plus
} from 'lucide-react';
import AppLayout from '../../components/AppLayout';
import CourtDossierSection from '../../components/CourtDossierSection';
import FederationAuditSection from '../../components/FederationAuditSection';
import ForensicExaminationSection from '../../components/ForensicExaminationSection';
import EvidenceContinuitySection from '../../components/EvidenceContinuitySection';
import StatusBadge from '../../components/common/StatusBadge';
import PasswordStrengthGuide from '../../components/PasswordStrengthGuide';
import { evaluatePasswordPolicy } from '../../utils/passwordPolicy';
import { STANDARD_DEPARTMENTS, type DepartmentItem } from '../../constants/departments';
import { useNavigate, useLocation } from 'react-router-dom';
import { formatEvidenceId, cleanCustodianLabel } from '../../utils/formatters';
import { getAuthToken, getAuthUser } from '../../utils/auth';

type AnalyticsRangeKey = '7' | '14' | '30' | 'all';

const ANALYTICS_RANGES: Array<{ key: AnalyticsRangeKey; label: string; title: string }> = [
  { key: '7', label: '7 Days', title: 'Last 7 Days' },
  { key: '14', label: '14 Days', title: 'Last 14 Days' },
  { key: '30', label: '30 Days', title: 'Last 30 Days' },
  { key: 'all', label: 'All Time', title: 'All Time' },
];

type ApiHealthState = 'checking' | 'online' | 'offline' | 'error';

interface Metrics {
  total_users: number;
  pending_approvals: number;
  total_cases: number;
  total_reports: number;
  verified_reports: number;
  blockchain_status: string;
  blockchain_state_code?: string;
  blockchain_reason?: string;
  blockchain_details?: any;
  blockchain_transactions: number;
  kms_status?: string;
  kms_provider?: string;
  kms_details?: any;
  crypto_config?: any;
  password_hasher?: string;
}

interface Log {
  log_id: number;
  user_name: string;
  role: string;
  action: string;
  category?: string;
  severity?: string;
  ip_address?: string;
  created_at: string | null;
  timestamp_missing?: boolean;
}

interface AnomalyItem {
  anomaly_id: number;
  anomaly_type: string;
  severity: string;
  risk_score: number;
  status: string;
  title: string;
  description: string;
  evidence_context: any;
  fingerprint: string;
  occurrence_count: number;
  actor_name?: string;
  actor_role?: string;
  report_id?: number;
  fir_no?: string;
  detected_at: string;
}

interface AnomalyMetrics {
  total_active: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  resolved_count: number;
  false_positive_count: number;
  detected_last_24h: number;
  average_risk_score: number;
  by_type: Record<string, number>;
}

export default function AdminDashboard() {
  const navigate = useNavigate();
  const location = useLocation();

  const [metrics, setMetrics] = useState<Metrics | null>(null);
  const [pendingUsers, setPendingUsers] = useState<any[]>([]);
  const [allUsers, setAllUsers] = useState<any[]>([]);
  const [reports, setReports] = useState<any[]>([]);
  const [fullAuditLogs, setFullAuditLogs] = useState<Log[]>([]);

  // Custody Transfers State
  const [adminTransfers, setAdminTransfers] = useState<any[]>([]);
  const [transferMetrics, setTransferMetrics] = useState({
    total: 0, pending: 0, accepted: 0, rejected: 0, cancelled: 0, expired: 0
  });
  const [transferStatusFilter, setTransferStatusFilter] = useState('ALL');
  const [transferAgencyFilter, setTransferAgencyFilter] = useState('ALL');
  const [transferSearch, setTransferSearch] = useState('');
  const [selectedTransferDetail, setSelectedTransferDetail] = useState<any | null>(null);
  const [adminCancelTransfer, setAdminCancelTransfer] = useState<any | null>(null);
  const [adminRejectTransfer, setAdminRejectTransfer] = useState<any | null>(null);
  const [adminActionReason, setAdminActionReason] = useState('');

  // Custody Recovery State
  const [custodySubTab, setCustodySubTab] = useState<'transfers' | 'recovery'>('transfers');
  const [recoveryRequests, setRecoveryRequests] = useState<any[]>([]);
  const [recoveryMetrics, setRecoveryMetrics] = useState({
    pending_count: 0, approved_count: 0, rejected_count: 0, total_count: 0
  });
  const [recoveryStatusFilter, setRecoveryStatusFilter] = useState<'ALL' | 'PENDING' | 'APPROVED' | 'REJECTED'>('ALL');
  const [recoverySearch, setRecoverySearch] = useState('');
  const [selectedRecoveryDetail, setSelectedRecoveryDetail] = useState<any | null>(null);
  const [approvingRecovery, setApprovingRecovery] = useState<any | null>(null);
  const [adminApprovalNote, setAdminApprovalNote] = useState('');
  const [rejectingRecovery, setRejectingRecovery] = useState<any | null>(null);
  const [adminRejectionReason, setAdminRejectionReason] = useState('');
  const [recoveryActionLoading, setRecoveryActionLoading] = useState(false);

  // User Actions State
  const [changePasswordUser, setChangePasswordUser] = useState<any | null>(null);
  const [removeUser, setRemoveUser] = useState<any | null>(null);
  const [newPasswordVal, setNewPasswordVal] = useState('');
  const [confirmNewPasswordVal, setConfirmNewPasswordVal] = useState('');
  const [autoGenPassword, setAutoGenPassword] = useState(true);
  const [mustChangeOnLogin, setMustChangeOnLogin] = useState(true);
  const [generatedTempPassword, setGeneratedTempPassword] = useState('');
  const [passwordCopied, setPasswordCopied] = useState(false);
  const [deactivationReason, setDeactivationReason] = useState('');

  // Genuine Analytics & Health State
  const [analytics, setAnalytics] = useState<any | null>(null);
  const [analyticsRange, setAnalyticsRange] = useState<AnalyticsRangeKey>('30');
  const [analyticsLoading, setAnalyticsLoading] = useState<boolean>(true);
  const [analyticsRefreshing, setAnalyticsRefreshing] = useState<boolean>(false);
  const [analyticsError, setAnalyticsError] = useState<string>('');
  const [apiStatus, setApiStatus] = useState<ApiHealthState>('checking');
  const [overviewError, setOverviewError] = useState<string>('');
  const [kmsHealthData, setKmsHealthData] = useState<any | null>(null);

  const analyticsCacheRef = useRef<Record<string, { data: any; fetchedAt: number }>>({});
  const analyticsAbortRef = useRef<AbortController | null>(null);
  const latestRangeRef = useRef<AnalyticsRangeKey>('30');
  const inFlightRangeRef = useRef<AnalyticsRangeKey | null>(null);
  const overviewAbortRef = useRef<AbortController | null>(null);

  // Audit Logs Filter & Pagination State
  const [auditPage, setAuditPage] = useState<number>(1);
  const [auditTotal, setAuditTotal] = useState<number>(0);
  const [auditTotalPages, setAuditTotalPages] = useState<number>(1);
  const [auditRoleFilter, setAuditRoleFilter] = useState<string>('all');
  const [auditCategoryFilter, setAuditCategoryFilter] = useState<string>('ALL');
  const [auditSeverityFilter, setAuditSeverityFilter] = useState<string>('ALL');
  const [auditSearch, setAuditSearch] = useState<string>('');
  const [auditStartDate, setAuditStartDate] = useState<string>('');
  const [auditEndDate, setAuditEndDate] = useState<string>('');
  const [auditRoleBreakdown, setAuditRoleBreakdown] = useState<Record<string, number>>({});
  const [auditCategoryBreakdown, setAuditCategoryBreakdown] = useState<Record<string, number>>({});
  const [auditLoading, setAuditLoading] = useState<boolean>(false);
  const [auditError, setAuditError] = useState<string>('');

  // Anomaly Intelligence State
  const [anomalies, setAnomalies] = useState<AnomalyItem[]>([]);
  const [anomalyMetrics, setAnomalyMetrics] = useState<AnomalyMetrics | null>(null);

  const [refreshing, setRefreshing] = useState(false);
  const [actionLoading, setActionLoading] = useState<number | null>(null);
  const [searchTerm, setSearchTerm] = useState('');
  const [roleFilter, setRoleFilter] = useState('all');
  const [userSubview, setUserSubview] = useState<'all' | 'pending' | 'active' | 'suspended'>('all');
  const [userApprovalFilter, setUserApprovalFilter] = useState('all');
  const [userStatusFilter, setUserStatusFilter] = useState('all');
  const [userPage, setUserPage] = useState(1);
  const [userTotalPages, setUserTotalPages] = useState(1);
  const [userTotal, setUserTotal] = useState(0);
  const [userSummary, setUserSummary] = useState<{ total: number; pending: number; active: number; suspended: number }>({
    total: 0, pending: 0, active: 0, suspended: 0
  });

  // Medical Officers & Organizations State
  const [doctorsList, setDoctorsList] = useState<any[]>([]);
  const [doctorsLoading, setDoctorsLoading] = useState(false);
  const [doctorSearch, setDoctorSearch] = useState('');
  const [doctorApprovalFilter, setDoctorApprovalFilter] = useState('all');
  const [doctorHospitalFilter, setDoctorHospitalFilter] = useState('all');
  const [orgData, setOrgData] = useState<{ hospitals: any[]; labs: any[]; police_stations: any[] }>({
    hospitals: [], labs: [], police_stations: []
  });
  const [orgLoading, setOrgLoading] = useState(false);
  const [orgError, setOrgError] = useState('');
  const [staffDirectoryUsers, setStaffDirectoryUsers] = useState<any[]>([]);
  const [legacyDeptRows, setLegacyDeptRows] = useState<any[]>([]);
  const [hasDepartmentsTable, setHasDepartmentsTable] = useState<boolean>(false);
  const [staffDeptSummary, setStaffDeptSummary] = useState<{
    total_users: number;
    active_users: number;
    pending_users: number;
    suspended_users: number;
    by_role: Record<string, number>;
    total_hospitals: number;
    total_labs: number;
    total_police_stations: number;
    total_departments: number;
    standard_departments: number;
    legacy_departments: number;
    departments_with_staff: number;
    assigned_staff_total: number;
    unassigned_department_staff: number;
  } | null>(null);
  const [staffSearch, setStaffSearch] = useState('');
  const [staffRoleFilter, setStaffRoleFilter] = useState('all');
  const [staffDeptFilter, setStaffDeptFilter] = useState('all');
  const [staffStatusFilter, setStaffStatusFilter] = useState('all');
  const [showAddDeptForm, setShowAddDeptForm] = useState(false);
  const [newDeptName, setNewDeptName] = useState('');
  const [newDeptDesc, setNewDeptDesc] = useState('');
  const [deptSaving, setDeptSaving] = useState(false);
  const [deptFormError, setDeptFormError] = useState('');
  const [viewingDepartment, setViewingDepartment] = useState<any | null>(null);
  const [editingDepartment, setEditingDepartment] = useState<any | null>(null);
  const [editDeptForm, setEditDeptForm] = useState({ name: '', description: '', is_active: true });
  const [editDeptSaving, setEditDeptSaving] = useState(false);
  const [editDeptError, setEditDeptError] = useState('');

  // User Details, Create, Profile Edit & Hospital Association Modals
  const [departmentsList, setDepartmentsList] = useState<DepartmentItem[]>(
    STANDARD_DEPARTMENTS.map((name, idx) => ({ department_id: idx + 1, name }))
  );
  const [openActionMenuId, setOpenActionMenuId] = useState<number | null>(null);
  const [userDetailModal, setUserDetailModal] = useState<any | null>(null);
  const [userDetailLoading, setUserDetailLoading] = useState(false);
  const [editingUser, setEditingUser] = useState<any | null>(null);
  const [editUserForm, setEditUserForm] = useState({
    name: '', organization: '', email_id: '', phone_no: '', department: '', district: '', qualification: '', experience: ''
  });
  const [editUserSaving, setEditUserSaving] = useState(false);
  const [editEmailError, setEditEmailError] = useState('');
  const [editFormError, setEditFormError] = useState('');

  const [associatingEntity, setAssociatingEntity] = useState<{
    kind: 'doctor' | 'lab';
    id: number;
    name: string;
    username: string;
    currentHospitalId: number | null;
    currentHospitalName: string;
    currentDepartment?: string;
  } | null>(null);
  const [selectedAssocHospitalId, setSelectedAssocHospitalId] = useState<string>('');
  const [assocSaving, setAssocSaving] = useState(false);

  // Approval Workflow Modals & Actions
  const [selectedApplicant, setSelectedApplicant] = useState<any | null>(null);
  const [confirmApproveUser, setConfirmApproveUser] = useState<any | null>(null);
  const [rejectingUser, setRejectingUser] = useState<any | null>(null);
  const [rejectReason, setRejectReason] = useState('');
  const [actionMessage, setActionMessage] = useState<{ text: string; type: 'success' | 'error' } | null>(null);

  // Internal active view state matching sidebar navigation
  const [activeTab, setActiveTab] = useState<string>('dashboard');

  const user: any = useMemo(() => {
    return getAuthUser() || {};
  }, []);

  const authHeaders = useMemo(() => {
    const token = getAuthToken();
    return token ? { Authorization: `Bearer ${token}` } : {};
  }, []);

  // Map path to active tab
  useEffect(() => {
    const path = location.pathname;
    if (path.includes('/dossiers')) setActiveTab('dossiers');
    else if (path.includes('/federation')) setActiveTab('federation');
    else if (path.includes('/examinations')) setActiveTab('examinations');
    else if (path.includes('/continuity')) setActiveTab('continuity');
    else if (path.includes('/anomalies')) setActiveTab('anomalies');
    else if (path.includes('/transfers')) setActiveTab('transfers');
    else if (path.includes('/recovery')) setActiveTab('recovery');
    else if (path.includes('/doctors')) setActiveTab('doctors');
    else if (path.includes('/agencies')) setActiveTab('agencies');
    else if (path.includes('/roles')) setActiveTab('roles');
    else if (path.includes('/users')) setActiveTab('users');
    else if (path.includes('/cases')) setActiveTab('cases');
    else if (path.includes('/reports')) setActiveTab('evidence');
    else if (path.includes('/blockchain')) setActiveTab('blockchain');
    else if (path.includes('/audit')) setActiveTab('audit');
    else if (path.includes('/settings')) setActiveTab('settings');
    else setActiveTab('dashboard');
  }, [location.pathname]);

  const navItems = [
    { id: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
    { id: 'users', label: 'User Management', icon: <Users className="w-4 h-4" />, badge: (pendingUsers.length > 0 ? pendingUsers.length : metrics?.pending_approvals || 0) > 0 ? (pendingUsers.length > 0 ? pendingUsers.length : metrics?.pending_approvals) : undefined, badgeColor: 'yellow' as const },
    { id: 'doctors', label: 'Medical Officers', icon: <Stethoscope className="w-4 h-4" /> },
    { id: 'agencies', label: 'Staff & Departments', icon: <Building2 className="w-4 h-4" /> },
    { id: 'roles', label: 'Role Management', icon: <Key className="w-4 h-4" /> },
    { id: 'transfers', label: 'Custody Transfers', icon: <ArrowLeftRight className="w-4 h-4" />, badge: transferMetrics.pending > 0 ? `${transferMetrics.pending}` : undefined, badgeColor: 'yellow' as const },
    { id: 'recovery', label: 'Transfer Recovery', icon: <RotateCcw className="w-4 h-4" />, badge: recoveryMetrics.pending_count > 0 ? `${recoveryMetrics.pending_count}` : undefined, badgeColor: 'yellow' as const },
    { id: 'evidence', label: 'Evidence Overview', icon: <FileText className="w-4 h-4" /> },
    { id: 'telemetry', label: 'System Telemetry', icon: <Activity className="w-4 h-4" /> },
    { id: 'kms', label: 'KMS / Vault', icon: <Lock className="w-4 h-4" /> },
    { id: 'audit', label: 'Audit Logs', icon: <ScrollText className="w-4 h-4" /> },
    { id: 'settings', label: 'System Settings', icon: <Settings className="w-4 h-4" /> },
    // Specialized Engines
    { id: 'dossiers', label: 'Court Dossiers', icon: <FileCheck className="w-4 h-4" /> },
    { id: 'federation', label: 'Federation & Audit', icon: <Globe2 className="w-4 h-4" /> },
    { id: 'examinations', label: 'Examinations', icon: <Microscope className="w-4 h-4" /> },
    { id: 'continuity', label: 'Continuity & Gaps', icon: <Workflow className="w-4 h-4" /> },
    { id: 'anomalies', label: 'Anomaly Intelligence', icon: <AlertTriangle className="w-4 h-4" />, badge: anomalyMetrics?.critical_count ? `${anomalyMetrics.critical_count} Crit` : undefined, badgeColor: 'red' as const },
  ];

  const fetchAnalyticsRange = useCallback(
    async (
      rangeKey: AnalyticsRangeKey,
      options: { force?: boolean; timelineOnly?: boolean } = {}
    ) => {
      const { force = false, timelineOnly = false } = options;
      latestRangeRef.current = rangeKey;

      const cached = analyticsCacheRef.current[rangeKey];
      if (!force && cached && Date.now() - cached.fetchedAt < 60_000) {
        analyticsAbortRef.current?.abort();
        inFlightRangeRef.current = null;
        setAnalytics(cached.data);
        setAnalyticsError('');
        setAnalyticsLoading(false);
        setAnalyticsRefreshing(false);
        return cached.data;
      }

      if (!force && inFlightRangeRef.current === rangeKey) {
        return null;
      }

      analyticsAbortRef.current?.abort();
      const controller = new AbortController();
      analyticsAbortRef.current = controller;
      inFlightRangeRef.current = rangeKey;

      setAnalytics((prev: any) => {
        if (prev) {
          setAnalyticsRefreshing(true);
        } else {
          setAnalyticsLoading(true);
        }
        return prev;
      });
      setAnalyticsError('');

      try {
        const res = await axios.get('/api/admin/analytics', {
          headers: authHeaders,
          signal: controller.signal,
          params: {
            days: rangeKey,
            ...(timelineOnly ? { timeline_only: 1 } : {}),
          },
        });
        if (controller.signal.aborted || latestRangeRef.current !== rangeKey) {
          return null;
        }
        let mergedData = res.data;
        setAnalytics((prev: any) => {
          mergedData = timelineOnly && prev ? { ...prev, ...res.data } : res.data;
          analyticsCacheRef.current[rangeKey] = { data: mergedData, fetchedAt: Date.now() };
          return mergedData;
        });
        setAnalyticsError('');
        return mergedData;
      } catch (err: any) {
        if (axios.isCancel(err) || err?.code === 'ERR_CANCELED' || controller.signal.aborted) {
          return null;
        }
        if (latestRangeRef.current === rangeKey) {
          setAnalytics((prev: any) => {
            if (!prev) {
              setAnalyticsError('Unable to load analytics aggregation from PostgreSQL.');
            }
            return prev;
          });
        }
        return null;
      } finally {
        if (inFlightRangeRef.current === rangeKey) {
          inFlightRangeRef.current = null;
          setAnalyticsLoading(false);
          setAnalyticsRefreshing(false);
        }
      }
    },
    [authHeaders]
  );

  const handleSelectAnalyticsRange = useCallback(
    (rangeKey: AnalyticsRangeKey) => {
      setAnalyticsRange(rangeKey);
      const hasFullBreakdowns = Boolean(analyticsCacheRef.current['30']?.data?.custody_transfers || analytics?.custody_transfers);
      void fetchAnalyticsRange(rangeKey, { timelineOnly: hasFullBreakdowns });
    },
    [analytics, fetchAnalyticsRange]
  );

  const fetchOverview = useCallback(
    async (forceRefresh = false) => {
      overviewAbortRef.current?.abort();
      const controller = new AbortController();
      overviewAbortRef.current = controller;

      if (forceRefresh) {
        analyticsCacheRef.current = {};
      }

      const dashPromise = axios
        .get('/api/admin/dashboard', {
          headers: authHeaders,
          signal: controller.signal,
          params: forceRefresh ? { refresh: 1 } : undefined,
        })
        .then((dashRes) => {
          if (controller.signal.aborted) return;
          if (dashRes?.data?.metrics) {
            setMetrics(dashRes.data.metrics);
            setApiStatus('online');
            setOverviewError('');
          } else {
            setApiStatus('error');
            setOverviewError('Dashboard summary returned an invalid payload.');
          }
        })
        .catch((err: any) => {
          if (axios.isCancel(err) || controller.signal.aborted) return;
          setApiStatus(err?.response ? 'error' : 'offline');
          setOverviewError(err?.response?.data?.error || 'Backend API unreachable.');
        });

      const analyticsPromise = fetchAnalyticsRange(latestRangeRef.current, {
        force: forceRefresh,
        timelineOnly: false,
      });

      const anomalyMetricsPromise = axios
        .get('/api/anomalies/metrics', { headers: authHeaders, signal: controller.signal })
        .then((res) => {
          if (controller.signal.aborted) return;
          const payload = res?.data?.metrics || res?.data;
          if (payload && typeof payload.total_active === 'number') {
            setAnomalyMetrics(payload);
          }
        })
        .catch(() => null);

      const badgePromises = Promise.allSettled([
        axios
          .get('/api/admin/users/pending', {
            headers: authHeaders,
            signal: controller.signal,
          })
          .then((res) => {
            if (controller.signal.aborted) return;
            if (Array.isArray(res?.data?.pending)) {
              setPendingUsers(res.data.pending);
            } else if (Array.isArray(res?.data)) {
              setPendingUsers(res.data);
            }
          }),
        axios
          .get('/api/admin/transfers', {
            headers: authHeaders,
            signal: controller.signal,
            params: { summary_only: 1 },
          })
          .then((res) => {
            if (!controller.signal.aborted && res?.data?.metrics) {
              setTransferMetrics(res.data.metrics);
            }
          }),
        axios
          .get('/api/admin/custody/recovery-requests', {
            headers: authHeaders,
            signal: controller.signal,
            params: { summary_only: 1 },
          })
          .then((res) => {
            if (!controller.signal.aborted && res?.data?.metrics) {
              setRecoveryMetrics(res.data.metrics);
            }
          }),
      ]);

      await Promise.allSettled([dashPromise, analyticsPromise, anomalyMetricsPromise, badgePromises]);
      if (!controller.signal.aborted) {
        setRefreshing(false);
      }
    },
    [authHeaders, fetchAnalyticsRange]
  );

  const fetchTabContent = useCallback(async () => {
    try {
      if (activeTab === 'users') {
        const [res, orgRes, deptRes, pendingRes] = await Promise.all([
          axios.get('/api/admin/users', {
            headers: authHeaders,
            params: {
              page: userPage,
              per_page: 25,
              subview: userSubview,
              role: roleFilter,
              approval: userApprovalFilter,
              status: userStatusFilter,
              search: searchTerm.trim() || undefined,
            },
          }),
          axios.get('/api/admin/organizations', { headers: authHeaders }).catch(() => ({ data: null })),
          axios.get('/api/admin/departments', { headers: authHeaders }).catch(() => ({ data: null })),
          axios.get('/api/admin/users/pending', { headers: authHeaders }).catch(() => ({ data: null })),
        ]);
        if (Array.isArray(res.data?.users)) setAllUsers(res.data.users);
        else if (Array.isArray(res.data)) setAllUsers(res.data);
        setUserTotal(res.data?.total ?? (res.data?.users?.length || 0));
        setUserTotalPages(res.data?.total_pages ?? 1);
        if (res.data?.summary) setUserSummary(res.data.summary);
        if (orgRes?.data) setOrgData(orgRes.data);
        if (Array.isArray(deptRes?.data?.departments) && deptRes.data.departments.length > 0) {
          setDepartmentsList(deptRes.data.departments);
        }
        if (Array.isArray(pendingRes?.data?.pending)) {
          setPendingUsers(pendingRes.data.pending);
        } else if (Array.isArray(pendingRes?.data)) {
          setPendingUsers(pendingRes.data);
        }
      } else if (activeTab === 'anomalies') {
        const anomaliesRes = await axios.get('/api/anomalies/?limit=25', { headers: authHeaders }).catch(() => ({ data: { anomalies: [] } }));
        if (Array.isArray(anomaliesRes?.data?.anomalies)) {
          setAnomalies(anomaliesRes.data.anomalies);
        }
      } else if (activeTab === 'doctors') {
        setDoctorsLoading(true);
        try {
          const [docRes, orgRes, deptRes] = await Promise.all([
            axios.get('/api/admin/doctors', {
              headers: authHeaders,
              params: {
                search: doctorSearch.trim() || undefined,
                approval: doctorApprovalFilter,
                hospital_id: doctorHospitalFilter,
              },
            }),
            axios.get('/api/admin/organizations', { headers: authHeaders }),
            axios.get('/api/admin/departments', { headers: authHeaders }).catch(() => ({ data: null })),
          ]);
          setDoctorsList(Array.isArray(docRes.data?.doctors) ? docRes.data.doctors : []);
          if (orgRes?.data) setOrgData(orgRes.data);
          if (Array.isArray(deptRes?.data?.departments) && deptRes.data.departments.length > 0) {
            setDepartmentsList(deptRes.data.departments);
          }
        } finally {
          setDoctorsLoading(false);
        }
      } else if (activeTab === 'agencies') {
        setOrgLoading(true);
        setOrgError('');
        try {
          const [res, deptRes, usersRes] = await Promise.all([
            axios.get('/api/admin/organizations', { headers: authHeaders }),
            axios.get('/api/admin/departments', { headers: authHeaders }),
            axios.get('/api/admin/users', { headers: authHeaders, params: { page: 1, per_page: 100 } }),
          ]);
          if (res?.data) setOrgData(res.data);
          if (Array.isArray(deptRes?.data?.departments)) {
            setDepartmentsList(deptRes.data.departments);
          }
          setLegacyDeptRows(Array.isArray(deptRes?.data?.legacy_departments) ? deptRes.data.legacy_departments : []);
          setHasDepartmentsTable(Boolean(deptRes?.data?.has_departments_table));
          if (deptRes?.data?.summary) {
            setStaffDeptSummary(deptRes.data.summary);
          }
          let mergedStaff: any[] = Array.isArray(usersRes?.data?.users) ? [...usersRes.data.users] : [];
          const totalPages = usersRes?.data?.total_pages || 1;
          if (totalPages > 1) {
            const restPages = await Promise.all(
              Array.from({ length: totalPages - 1 }, (_, i) =>
                axios
                  .get('/api/admin/users', { headers: authHeaders, params: { page: i + 2, per_page: 100 } })
                  .then((r) => (Array.isArray(r.data?.users) ? r.data.users : []))
              )
            );
            restPages.forEach((chunk) => {
              mergedStaff = mergedStaff.concat(chunk);
            });
          }
          setStaffDirectoryUsers(mergedStaff);
        } catch (err: any) {
          setOrgError(err.response?.data?.error || 'Failed to load staff and department statistics from PostgreSQL.');
        } finally {
          setOrgLoading(false);
        }
      } else if (activeTab === 'transfers' || activeTab === 'recovery') {
        const [transferRes, recoveryRes] = await Promise.all([
          axios.get('/api/admin/transfers', { headers: authHeaders }).catch(() => ({ data: null })),
          axios.get('/api/admin/custody/recovery-requests', { headers: authHeaders }).catch(() => ({ data: null }))
        ]);
        if (Array.isArray(transferRes?.data?.transfers)) setAdminTransfers(transferRes.data.transfers);
        if (transferRes?.data?.metrics) setTransferMetrics(transferRes.data.metrics);
        if (Array.isArray(recoveryRes?.data?.requests)) setRecoveryRequests(recoveryRes.data.requests);
        if (recoveryRes?.data?.metrics) setRecoveryMetrics(recoveryRes.data.metrics);
      } else if (activeTab === 'evidence') {
        const res = await axios.get('/api/admin/reports', { headers: authHeaders });
        if (Array.isArray(res.data?.reports)) setReports(res.data.reports);
        else if (Array.isArray(res.data)) setReports(res.data);
      } else if (activeTab === 'kms' || activeTab === 'telemetry') {
        const res = await axios.get('/api/admin/kms/health', { headers: authHeaders });
        setKmsHealthData(res.data || null);
      } else if (activeTab === 'audit') {
        setAuditLoading(true);
        setAuditError('');
        try {
          const res = await axios.get('/api/admin/audit-logs', {
            headers: authHeaders,
            params: {
              page: auditPage,
              per_page: 25,
              role: auditRoleFilter,
              category: auditCategoryFilter,
              severity: auditSeverityFilter,
              search: auditSearch.trim() || undefined,
              start_date: auditStartDate || undefined,
              end_date: auditEndDate || undefined,
            },
          });
          setFullAuditLogs(Array.isArray(res.data?.logs) ? res.data.logs : []);
          setAuditTotal(res.data?.total ?? 0);
          setAuditTotalPages(res.data?.total_pages ?? 1);
          setAuditRoleBreakdown(res.data?.role_breakdown || {});
          setAuditCategoryBreakdown(res.data?.category_breakdown || {});
        } catch (auditErr: any) {
          setAuditError(auditErr.response?.data?.error || 'Failed to fetch audit logs.');
        } finally {
          setAuditLoading(false);
        }
      }
    } catch (err) {
      console.error('Error fetching tab data:', err);
    }
  }, [
    activeTab, authHeaders,
    userPage, userSubview, roleFilter, userApprovalFilter, userStatusFilter, searchTerm,
    doctorSearch, doctorApprovalFilter, doctorHospitalFilter,
    auditPage, auditRoleFilter, auditCategoryFilter, auditSeverityFilter, auditSearch, auditStartDate, auditEndDate
  ]);

  useEffect(() => {
    fetchOverview();
    return () => {
      overviewAbortRef.current?.abort();
      analyticsAbortRef.current?.abort();
    };
  }, [fetchOverview]);

  useEffect(() => {
    fetchTabContent();
  }, [fetchTabContent]);

  useEffect(() => {
    if (openActionMenuId === null) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenActionMenuId(null);
    };
    const handleClickOutside = (e: MouseEvent) => {
      const target = e.target as HTMLElement | null;
      if (target && !target.closest('[data-user-actions-menu]')) {
        setOpenActionMenuId(null);
      }
    };
    document.addEventListener('keydown', handleKey);
    document.addEventListener('mousedown', handleClickOutside);
    return () => {
      document.removeEventListener('keydown', handleKey);
      document.removeEventListener('mousedown', handleClickOutside);
    };
  }, [openActionMenuId]);

  const handleApprove = async (userId: number) => {
    setActionLoading(userId);
    setActionMessage(null);
    try {
      const res = await axios.post(`/api/admin/users/approve/${userId}`, {}, { headers: authHeaders });
      setPendingUsers(prev => prev.filter(u => u.login_id !== userId));
      setAllUsers(prev => prev.map(u => u.login_id === userId ? { ...u, status: 'approved' } : u));
      setConfirmApproveUser(null);
      setSelectedApplicant(null);
      setActionMessage({ text: res.data?.message || `User #${userId} successfully approved.`, type: 'success' });
      fetchOverview();
    } catch (err: any) {
      console.error('Approval failed:', err);
      setActionMessage({ text: err.response?.data?.error || 'Failed to approve user.', type: 'error' });
    } finally {
      setActionLoading(null);
    }
  };

  const handleReject = async (userId: number) => {
    setActionLoading(userId);
    setActionMessage(null);
    try {
      const res = await axios.post(
        `/api/admin/users/reject/${userId}`,
        { reason: rejectReason.trim() || 'Administrative rejection' },
        { headers: authHeaders }
      );
      setPendingUsers(prev => prev.filter(u => u.login_id !== userId));
      setAllUsers(prev => prev.map(u => u.login_id === userId ? { ...u, status: 'rejected' } : u));
      setRejectingUser(null);
      setSelectedApplicant(null);
      setRejectReason('');
      setActionMessage({ text: res.data?.message || `User #${userId} rejected.`, type: 'success' });
      fetchOverview();
    } catch (err: any) {
      console.error('Rejection failed:', err);
      setActionMessage({ text: err.response?.data?.error || 'Failed to reject user.', type: 'error' });
    } finally {
      setActionLoading(null);
    }
  };

  const handleAdminChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!changePasswordUser) return;
    if (!autoGenPassword) {
      const check = evaluatePasswordPolicy(newPasswordVal, confirmNewPasswordVal);
      if (!check.valid) {
        setActionMessage({ text: check.error, type: 'error' });
        return;
      }
    }
    setActionLoading(changePasswordUser.login_id);
    setActionMessage(null);
    try {
      const res = await axios.post(`/api/admin/users/${changePasswordUser.login_id}/change-password`, {
        new_password: autoGenPassword ? '' : newPasswordVal,
        confirm_password: autoGenPassword ? undefined : confirmNewPasswordVal,
        auto_generate: autoGenPassword,
        must_change_on_login: mustChangeOnLogin
      }, { headers: authHeaders });

      if (res.data?.temporary_password) {
        setGeneratedTempPassword(res.data.temporary_password);
      } else {
        setChangePasswordUser(null);
      }
      setActionMessage({ text: res.data?.message || 'Password changed successfully.', type: 'success' });
      fetchTabContent();
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to reset password.', type: 'error' });
    } finally {
      setActionLoading(null);
    }
  };

  const handleAdminDeactivate = async () => {
    if (!removeUser) return;
    setActionLoading(removeUser.login_id);
    setActionMessage(null);
    try {
      const res = await axios.post(`/api/admin/users/${removeUser.login_id}/deactivate`, {
        reason: deactivationReason.trim() || 'Administrative account removal'
      }, { headers: authHeaders });

      setRemoveUser(null);
      setDeactivationReason('');
      setActionMessage({ text: res.data?.message || 'User deactivated successfully.', type: 'success' });
      setAllUsers(prev => prev.map(u => u.login_id === removeUser.login_id ? { ...u, status: 'deactivated' } : u));
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to deactivate user.', type: 'error' });
    } finally {
      setActionLoading(null);
    }
  };

  const handleAdminActivate = async (userId: number) => {
    setActionLoading(userId);
    setActionMessage(null);
    try {
      const res = await axios.post(`/api/admin/users/${userId}/activate`, {}, { headers: authHeaders });
      setActionMessage({ text: res.data?.message || 'User account re-activated.', type: 'success' });
      setAllUsers(prev => prev.map(u => u.login_id === userId ? { ...u, status: 'approved' } : u));
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to activate user.', type: 'error' });
    } finally {
      setActionLoading(null);
    }
  };

  const handleAdminRejectTransfer = async () => {
    if (!adminRejectTransfer) return;
    if (!adminActionReason || adminActionReason.trim().length < 5) {
      alert('Mandatory rejection reason (minimum 5 characters) is required.');
      return;
    }
    try {
      await axios.post(`/api/evidence/custody/handshake/${adminRejectTransfer.transfer_code}/reject`, {
        reason: adminActionReason.trim()
      }, { headers: authHeaders });
      setAdminRejectTransfer(null);
      setAdminActionReason('');
      setActionMessage({ text: `Custody Transfer ${adminRejectTransfer.transfer_code} rejected.`, type: 'success' });
      const res = await axios.get('/api/admin/transfers', { headers: authHeaders });
      if (res.data?.transfers) setAdminTransfers(res.data.transfers);
      if (res.data?.metrics) setTransferMetrics(res.data.metrics);
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to reject transfer.', type: 'error' });
    }
  };

  const handleAdminCancelTransfer = async () => {
    if (!adminCancelTransfer) return;
    try {
      await axios.post(`/api/evidence/custody/handshake/${adminCancelTransfer.transfer_code}/cancel`, {
        reason: adminActionReason.trim() || 'Administrative cancellation'
      }, { headers: authHeaders });
      setAdminCancelTransfer(null);
      setAdminActionReason('');
      setActionMessage({ text: `Custody Transfer ${adminCancelTransfer.transfer_code} cancelled.`, type: 'success' });
      const res = await axios.get('/api/admin/transfers', { headers: authHeaders });
      if (res.data?.transfers) setAdminTransfers(res.data.transfers);
      if (res.data?.metrics) setTransferMetrics(res.data.metrics);
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to cancel transfer.', type: 'error' });
    }
  };

  const handleViewRecoveryDetail = async (requestId: number) => {
    try {
      const res = await axios.get(`/api/evidence/custody/recovery-requests/${requestId}`, { headers: authHeaders });
      setSelectedRecoveryDetail(res.data?.data || null);
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to fetch recovery request details.', type: 'error' });
    }
  };

  const handleApproveRecovery = async () => {
    if (!approvingRecovery) return;
    if (!adminApprovalNote.trim()) {
      setActionMessage({ text: 'Administrator approval note is mandatory.', type: 'error' });
      return;
    }
    setRecoveryActionLoading(true);
    try {
      const res = await axios.post(`/api/admin/custody/recovery-requests/${approvingRecovery.request_id}/approve`, {
        admin_notes: adminApprovalNote.trim()
      }, { headers: authHeaders });
      setActionMessage({ text: res.data?.message || 'Transfer recovery approved successfully. Police officer authorized for new transfer.', type: 'success' });
      setApprovingRecovery(null);
      setAdminApprovalNote('');
      fetchOverview();
      fetchTabContent();
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to approve recovery request.', type: 'error' });
    } finally {
      setRecoveryActionLoading(false);
    }
  };

  const handleRejectRecovery = async () => {
    if (!rejectingRecovery) return;
    if (!adminRejectionReason.trim()) {
      setActionMessage({ text: 'Mandatory rejection reason is required.', type: 'error' });
      return;
    }
    setRecoveryActionLoading(true);
    try {
      const res = await axios.post(`/api/admin/custody/recovery-requests/${rejectingRecovery.request_id}/reject`, {
        rejection_reason: adminRejectionReason.trim()
      }, { headers: authHeaders });
      setActionMessage({ text: res.data?.message || 'Transfer recovery request rejected.', type: 'success' });
      setRejectingRecovery(null);
      setAdminRejectionReason('');
      fetchOverview();
      fetchTabContent();
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to reject recovery request.', type: 'error' });
    } finally {
      setRecoveryActionLoading(false);
    }
  };

  const handleSelectNav = (id: string) => {
    setActiveTab(id);
    if (id === 'dashboard') navigate('/admin/dashboard');
    else if (id === 'dossiers') navigate('/admin/dossiers');
    else if (id === 'federation') navigate('/admin/federation');
    else if (id === 'examinations') navigate('/admin/examinations');
    else if (id === 'continuity') navigate('/admin/continuity');
    else if (id === 'anomalies') navigate('/admin/anomalies');
    else if (id === 'users') navigate('/admin/users');
    else if (id === 'doctors') navigate('/admin/doctors');
    else if (id === 'agencies') navigate('/admin/agencies');
    else if (id === 'roles') navigate('/admin/roles');
    else if (id === 'cases') navigate('/admin/cases');
    else if (id === 'evidence') navigate('/admin/reports');
    else if (id === 'blockchain') navigate('/admin/blockchain');
    else if (id === 'audit') navigate('/admin/audit');
    else if (id === 'settings') navigate('/admin/settings');
  };

  const openUserDetailsModal = async (loginId: number) => {
    setUserDetailLoading(true);
    setUserDetailModal({ loading: true });
    try {
      const res = await axios.get(`/api/admin/users/${loginId}/details`, { headers: authHeaders });
      setUserDetailModal(res.data);
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to load user details.', type: 'error' });
      setUserDetailModal(null);
    } finally {
      setUserDetailLoading(false);
    }
  };

  const handleSaveUserEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingUser) return;
    setEditUserSaving(true);
    setEditEmailError('');
    setEditFormError('');
    setActionMessage(null);
    try {
      const res = await axios.patch(
        `/api/admin/users/${editingUser.login_id}`,
        editUserForm,
        { headers: authHeaders }
      );
      setActionMessage({ text: res.data?.message || 'User profile updated.', type: 'success' });
      setEditingUser(null);
      fetchTabContent();
      fetchOverview();
    } catch (err: any) {
      const apiMsg = err.response?.data?.error || 'Failed to update profile.';
      const errField = err.response?.data?.field;
      if (err.response?.status === 409 && (errField === 'email_id' || apiMsg.toLowerCase().includes('email'))) {
        setEditEmailError(apiMsg);
      } else {
        setEditFormError(apiMsg);
      }
    } finally {
      setEditUserSaving(false);
    }
  };

  const handleConfirmHospitalAssociation = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!associatingEntity || !selectedAssocHospitalId) return;
    setAssocSaving(true);
    setActionMessage(null);
    try {
      const url =
        associatingEntity.kind === 'doctor'
          ? `/api/admin/doctors/${associatingEntity.id}/associate-hospital`
          : `/api/admin/labs/${associatingEntity.id}/associate-hospital`;
      const res = await axios.post(
        url,
        { hospital_id: Number(selectedAssocHospitalId) },
        { headers: authHeaders }
      );
      setActionMessage({ text: res.data?.message || 'Hospital association updated.', type: 'success' });
      setAssociatingEntity(null);
      setSelectedAssocHospitalId('');
      fetchTabContent();
      fetchOverview();
    } catch (err: any) {
      setActionMessage({ text: err.response?.data?.error || 'Failed to update hospital association.', type: 'error' });
    } finally {
      setAssocSaving(false);
    }
  };

  const openEditUserModal = useCallback((u: any) => {
    setEditingUser(u);
    setEditEmailError('');
    setEditFormError('');
    setEditUserForm({
      name: u.name || '',
      organization: u.organization || '',
      email_id: u.email || '',
      phone_no: u.phone || '',
      department: u.department || '',
      district: u.district || '',
      qualification: u.qualification || '',
      experience: u.experience || '',
    });
  }, []);

  const handleAddDepartment = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newDeptName.trim();
    if (trimmed.length < 2) {
      setDeptFormError('Department name must be at least 2 characters.');
      return;
    }
    setDeptSaving(true);
    setDeptFormError('');
    try {
      const res = await axios.post(
        '/api/admin/departments',
        { name: trimmed, description: newDeptDesc.trim() },
        { headers: authHeaders }
      );
      if (Array.isArray(res.data?.departments)) {
        setDepartmentsList(res.data.departments);
      }
      if (Array.isArray(res.data?.legacy_departments)) {
        setLegacyDeptRows(res.data.legacy_departments);
      }
      if (res.data?.summary) {
        setStaffDeptSummary(res.data.summary);
      }
      setActionMessage({ text: res.data?.message || `Department '${trimmed}' added.`, type: 'success' });
      setNewDeptName('');
      setNewDeptDesc('');
      setShowAddDeptForm(false);
    } catch (err: any) {
      setDeptFormError(err.response?.data?.error || 'Unable to add department.');
    } finally {
      setDeptSaving(false);
    }
  };

  const handleSaveDepartmentEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingDepartment) return;
    if (!hasDepartmentsTable || !editingDepartment.department_id || !editingDepartment.isStandard) {
      setEditDeptError(
        editingDepartment.isStandard === false
          ? 'Historical labels are preserved directly on legacy staff profiles until standardized mapping is approved.'
          : 'Department catalog editing requires Migration 0009 (`departments` table).'
      );
      return;
    }
    const trimmed = editDeptForm.name.trim();
    if (trimmed.length < 2) {
      setEditDeptError('Department name must be at least 2 characters.');
      return;
    }
    setEditDeptSaving(true);
    setEditDeptError('');
    try {
      const res = await axios.patch(
        `/api/admin/departments/${editingDepartment.department_id}`,
        {
          name: trimmed,
          description: editDeptForm.description.trim(),
          is_active: editDeptForm.is_active,
        },
        { headers: authHeaders }
      );
      if (Array.isArray(res.data?.departments)) setDepartmentsList(res.data.departments);
      if (Array.isArray(res.data?.legacy_departments)) setLegacyDeptRows(res.data.legacy_departments);
      if (res.data?.summary) setStaffDeptSummary(res.data.summary);
      setActionMessage({ text: res.data?.message || `Department '${trimmed}' updated.`, type: 'success' });
      setEditingDepartment(null);
    } catch (err: any) {
      setEditDeptError(err.response?.data?.error || 'Failed to update department.');
    } finally {
      setEditDeptSaving(false);
    }
  };

  const {
    departmentStats,
    staffDepartments,
    filteredStaffUsers,
    computedOverview,
  } = useMemo(() => {
    const membersByDeptKey = new Map<string, any[]>();
    const roleCounts: Record<string, number> = { admin: 0, police: 0, hospital: 0, doctor: 0, lab: 0 };
    let activeCount = 0;
    let pendingCount = 0;
    let suspendedCount = 0;
    let assignedStaffTotal = 0;

    for (const u of staffDirectoryUsers) {
      const role = (u.type || 'unknown').toLowerCase();
      if (role in roleCounts) roleCounts[role] += 1;
      const acct = (u.account_status || u.status || 'active').toLowerCase();
      if (acct === 'pending') pendingCount += 1;
      else if (acct === 'active') activeCount += 1;
      else suspendedCount += 1;

      const deptRaw = (u.department || '').trim();
      if (deptRaw) {
        assignedStaffTotal += 1;
        const key = deptRaw.toLowerCase();
        const arr = membersByDeptKey.get(key) || [];
        arr.push(u);
        membersByDeptKey.set(key, arr);
      }
    }

    const standardRows = departmentsList.map((dept: any) => {
      const key = dept.name.trim().toLowerCase();
      const apiMembers = Array.isArray(dept.staff_members) ? dept.staff_members : null;
      const clientMembers = membersByDeptKey.get(key) || [];
      const staffMembers = apiMembers !== null ? apiMembers : clientMembers;
      const staffCount = typeof dept.staff_count === 'number' ? dept.staff_count : staffMembers.length;
      const isAct = dept.is_active !== false;
      return {
        ...dept,
        isStandard: dept.is_standard !== false,
        staffCount,
        staffMembers,
        isActive: isAct,
        status: dept.status || (isAct ? 'active' : 'inactive'),
        description: dept.description || 'Standardized forensic / clinical unit',
      };
    });

    const standardKeys = new Set(standardRows.map((d) => d.name.trim().toLowerCase()));
    const legacyFromUsers: any[] = [];
    if (legacyDeptRows.length > 0) {
      for (const lg of legacyDeptRows) {
        const key = (lg.name || '').trim().toLowerCase();
        if (!key || standardKeys.has(key)) continue;
        legacyFromUsers.push({
          ...lg,
          isStandard: false,
          staffCount: typeof lg.staff_count === 'number' ? lg.staff_count : (lg.staff_members?.length || 0),
          staffMembers: Array.isArray(lg.staff_members) ? lg.staff_members : (membersByDeptKey.get(key) || []),
          isActive: true,
          status: lg.status || 'active',
          description: lg.description || 'Historical department label from existing staff records',
        });
      }
    } else {
      membersByDeptKey.forEach((members, key) => {
        if (standardKeys.has(key)) return;
        const label = (members[0]?.department || key).trim();
        legacyFromUsers.push({
          department_id: null,
          name: label,
          description: 'Historical department label from existing staff records',
          isStandard: false,
          staffCount: members.length,
          staffMembers: members,
          isActive: true,
          status: 'active',
        });
      });
    }

    const allDeptRows = [
      ...legacyFromUsers.sort((a, b) => b.staffCount - a.staffCount || a.name.localeCompare(b.name)),
      ...standardRows,
    ];

    const deptFilterOptions = allDeptRows.map((d) => d.name);

    const query = staffSearch.trim().toLowerCase();
    const filtered = staffDirectoryUsers.filter((u) => {
      if (staffRoleFilter !== 'all' && (u.type || '').toLowerCase() !== staffRoleFilter) {
        return false;
      }
      if (staffDeptFilter !== 'all') {
        if ((u.department || '').trim().toLowerCase() !== staffDeptFilter.toLowerCase()) {
          return false;
        }
      }
      if (staffStatusFilter !== 'all') {
        const acct = (u.account_status || u.status || '').toLowerCase();
        if (staffStatusFilter === 'suspended') {
          if (!['deactivated', 'rejected', 'locked', 'suspended'].includes(acct)) return false;
        } else if (acct !== staffStatusFilter) {
          return false;
        }
      }
      if (query) {
        const haystack = [
          `#${u.login_id}`,
          String(u.login_id),
          u.name,
          u.user_name,
          u.email,
          u.organization,
          u.department,
          u.hospital_name,
          u.type,
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(query)) return false;
      }
      return true;
    });

    const summaryObj = staffDeptSummary || {
      total_users: staffDirectoryUsers.length,
      active_users: activeCount,
      pending_users: pendingCount,
      suspended_users: suspendedCount,
      by_role: roleCounts,
      total_hospitals: orgData.hospitals.length,
      total_labs: orgData.labs.length,
      total_police_stations: orgData.police_stations.length,
      total_departments: allDeptRows.length,
      standard_departments: standardRows.length,
      legacy_departments: legacyFromUsers.length,
      departments_with_staff: allDeptRows.filter((d) => d.staffCount > 0).length,
      assigned_staff_total: assignedStaffTotal,
      unassigned_department_staff: Math.max(0, staffDirectoryUsers.length - assignedStaffTotal),
    };

    return {
      departmentStats: allDeptRows,
      staffDepartments: deptFilterOptions,
      filteredStaffUsers: filtered,
      computedOverview: summaryObj,
    };
  }, [
    departmentsList,
    legacyDeptRows,
    staffDirectoryUsers,
    staffDeptSummary,
    orgData.hospitals.length,
    orgData.labs.length,
    orgData.police_stations.length,
    staffSearch,
    staffRoleFilter,
    staffDeptFilter,
    staffStatusFilter,
  ]);

  const filteredUsers = allUsers;

  const activeRangeMeta = useMemo(
    () => ANALYTICS_RANGES.find((r) => r.key === analyticsRange) || ANALYTICS_RANGES[2],
    [analyticsRange]
  );

  const chartModel = useMemo(() => {
    const pts = (analytics?.timeline || []) as Array<{
      date: string;
      label: string;
      operational: number;
      synthetic: number;
      total: number;
    }>;
    if (pts.length === 0 || pts.every((pt) => (pt.total || 0) === 0)) {
      return null;
    }
    const maxVal = Math.max(4, ...pts.map((p) => p.total));
    const chartLeft = 40;
    const chartRight = 680;
    const chartTop = 15;
    const chartBottom = 190;
    const width = chartRight - chartLeft;
    const height = chartBottom - chartTop;
    const stepX = pts.length > 1 ? width / (pts.length - 1) : 0;

    const coords = pts.map((p, idx) => {
      const x = pts.length > 1 ? chartLeft + idx * stepX : chartLeft + width / 2;
      const y = chartBottom - (p.total / maxVal) * height;
      return { x, y, ...p };
    });

    const linePath = coords.map((c, idx) => `${idx === 0 ? 'M' : 'L'} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(' ');
    const areaPath = `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${chartBottom} L ${coords[0].x.toFixed(1)} ${chartBottom} Z`;
    const tickStep = Math.max(1, Math.floor((pts.length - 1) / 5));
    const labelIndices = pts
      .map((_, i) => i)
      .filter((i) => i === 0 || i === pts.length - 1 || i % tickStep === 0);
    const yTicks = [maxVal, Math.round(maxVal * 0.66), Math.round(maxVal * 0.33), 0];
    const periodTotal = pts.reduce((s, p) => s + p.total, 0);
    const peakDay = Math.max(...pts.map((p) => p.total));

    return {
      pts,
      maxVal,
      chartLeft,
      chartRight,
      chartBottom,
      height,
      coords,
      linePath,
      areaPath,
      labelIndices,
      yTicks,
      periodTotal,
      peakDay,
    };
  }, [analytics?.timeline]);

  return (
    <AppLayout
      navItems={navItems}
      activeNavId={activeTab}
      onSelectNav={handleSelectNav}
      title="Admin Dashboard"
      subtitle="System oversight, security and platform health"
      role={user.role || 'admin'}
      username={user.username || 'admin'}
      kmsStatus={metrics ? (metrics.kms_status || 'unknown') : (apiStatus === 'checking' ? 'checking' : 'unavailable')}
      blockchainStatus={metrics ? (metrics.blockchain_status || 'offline') : (apiStatus === 'checking' ? 'checking' : 'offline')}
      blockchainReason={metrics?.blockchain_reason}
      onRetrySystemStatus={() => fetchOverview(true)}
      onRefresh={() => { setRefreshing(true); fetchOverview(true); fetchTabContent(); }}
      refreshing={refreshing}
    >
      {/* View: MAIN DASHBOARD OVERVIEW matching reference image top-middle */}
      {activeTab === 'dashboard' && (
        <div className="space-y-6">
          {/* Top Metric Cards Row (4 cards matching reference image) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {/* Total Users */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Total Users</p>
                {metrics === null && apiStatus === 'checking' ? (
                  <div className="mt-2 h-8 w-14 rounded bg-[#222225] animate-pulse" aria-label="Loading total users" />
                ) : (
                  <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                    {metrics?.total_users ?? '--'}
                  </p>
                )}
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <Users className="w-5 h-5" />
              </div>
            </div>

            {/* Active Cases */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Active Cases</p>
                {metrics === null && apiStatus === 'checking' ? (
                  <div className="mt-2 h-8 w-14 rounded bg-[#222225] animate-pulse" aria-label="Loading active cases" />
                ) : (
                  <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                    {metrics?.total_cases ?? '--'}
                  </p>
                )}
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <FolderOpen className="w-5 h-5" />
              </div>
            </div>

            {/* Evidence Items */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Evidence Items</p>
                {metrics === null && apiStatus === 'checking' ? (
                  <div className="mt-2 h-8 w-14 rounded bg-[#222225] animate-pulse" aria-label="Loading evidence items" />
                ) : (
                  <p className="text-2xl sm:text-3xl font-extrabold text-[#F5F5F5] mt-1">
                    {metrics?.total_reports ?? '--'}
                  </p>
                )}
              </div>
              <div className="p-3 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                <Database className="w-5 h-5" />
              </div>
            </div>

            {/* Open Findings (Red Accent) */}
            <div className="ciphora-card p-4 sm:p-5 flex items-center justify-between border-[#EF4444]/30">
              <div>
                <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Open Findings</p>
                {anomalyMetrics === null && apiStatus === 'checking' ? (
                  <div className="mt-2 h-8 w-14 rounded bg-[#222225] animate-pulse" aria-label="Loading open findings" />
                ) : (
                  <p className="text-2xl sm:text-3xl font-extrabold text-[#EF4444] mt-1">
                    {anomalyMetrics?.total_active ?? 0}
                  </p>
                )}
              </div>
              <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-[#EF4444]">
                <AlertTriangle className="w-5 h-5" />
              </div>
            </div>
          </div>

          {/* Middle Section: Real PostgreSQL Analytics Chart (2 cols) & Honest System Health (1 col) */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Evidence Activity Chart (Dynamic PostgreSQL Aggregation) */}
            <div className="lg:col-span-2 ciphora-card p-5 sm:p-6 flex flex-col justify-between">
              <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
                <div>
                  <h3 className="text-sm sm:text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                    <span>Evidence Activity ({activeRangeMeta.title})</span>
                    {analyticsRefreshing && (
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-[#F5C542]">
                        <Loader2 className="w-3 h-3 animate-spin" />
                        Updating...
                      </span>
                    )}
                  </h3>
                  <p className="text-xs text-[#A3A3A3]">
                    PostgreSQL registrations across operational ({analytics?.evidence_summary?.operational ?? '--'}) &amp; training ({analytics?.evidence_summary?.synthetic ?? '--'}) exhibits
                  </p>
                </div>
                <div className="flex items-center gap-1.5" role="group" aria-label="Analytics time range">
                  {ANALYTICS_RANGES.map((rangeOpt) => (
                    <button
                      key={rangeOpt.key}
                      type="button"
                      onClick={() => handleSelectAnalyticsRange(rangeOpt.key)}
                      aria-pressed={analyticsRange === rangeOpt.key}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-semibold border transition-colors cursor-pointer ${
                        analyticsRange === rangeOpt.key
                          ? 'bg-[#F5C542] text-[#1A1400] border-[#F5C542] font-bold'
                          : 'bg-[#101012] text-[#A3A3A3] border-[#343438] hover:text-[#F5F5F5]'
                      }`}
                    >
                      {rangeOpt.label}
                    </button>
                  ))}
                </div>
              </div>

              {analyticsError && !analytics ? (
                <div className="h-56 flex items-center justify-center rounded-xl bg-[#101012] border border-[#EF4444]/30 text-xs text-[#EF4444]">
                  {analyticsError}
                </div>
              ) : analyticsLoading && !analytics ? (
                <div className="h-56 flex flex-col items-center justify-center rounded-xl bg-[#101012] border border-[#343438] text-center px-4">
                  <Loader2 className="w-6 h-6 text-[#F5C542] animate-spin mb-2" />
                  <p className="text-xs font-semibold text-[#F5F5F5]">Loading PostgreSQL analytics...</p>
                  <p className="text-[11px] text-[#8A8A92] mt-1">Aggregating exhibit activity for {activeRangeMeta.title}</p>
                </div>
              ) : !chartModel ? (
                <div className="h-56 flex flex-col items-center justify-center rounded-xl bg-[#101012] border border-[#343438] text-center px-4">
                  <Activity className="w-7 h-7 text-[#8A857A] mb-2" />
                  <p className="text-xs font-semibold text-[#F5F5F5]">
                    No dated evidence registrations in {activeRangeMeta.title.toLowerCase()}
                  </p>
                  <p className="text-[11px] text-[#8A8A92] mt-1">
                    Total exhibits in registry: {analytics?.evidence_summary?.total ?? metrics?.total_reports ?? 0}. Adjust the time window above to inspect historical collections.
                  </p>
                </div>
              ) : (
                <div className="w-full pt-1">
                  <div className="flex items-center justify-between text-[11px] text-[#A3A3A3] mb-2">
                    <span>Period Registrations: <strong className="text-[#F5C542]">{chartModel.periodTotal}</strong></span>
                    <span>Peak Day: <strong className="text-[#F5F5F5]">{chartModel.peakDay}</strong></span>
                  </div>
                  <div className="w-full h-52">
                    <svg viewBox="0 0 700 215" className="w-full h-full overflow-visible">
                      <defs>
                        <linearGradient id="yellowAreaGrad" x1="0%" y1="0%" x2="0%" y2="100%">
                          <stop offset="0%" stopColor="#F5C542" stopOpacity="0.32" />
                          <stop offset="100%" stopColor="#F5C542" stopOpacity="0.0" />
                        </linearGradient>
                      </defs>

                      {chartModel.yTicks.map((val, idx) => {
                        const y = chartModel.chartBottom - (val / chartModel.maxVal) * chartModel.height;
                        return (
                          <g key={idx}>
                            <line x1={chartModel.chartLeft} y1={y} x2={chartModel.chartRight} y2={y} stroke="#222225" strokeWidth="1" strokeDasharray="3 3" />
                            <text x="6" y={y + 4} fill="#8A857A" fontSize="10" fontWeight="600">{val}</text>
                          </g>
                        );
                      })}

                      <path d={chartModel.areaPath} fill="url(#yellowAreaGrad)" />
                      <path d={chartModel.linePath} fill="none" stroke="#F5C542" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />

                      {chartModel.coords.filter((c) => c.total > 0).map((c) => (
                        <circle key={c.date} cx={c.x} cy={c.y} r="4" fill="#F5C542" stroke="#0B0B0D" strokeWidth="1.5">
                          <title>{`${c.date}: ${c.total} exhibit(s) (${c.operational} operational, ${c.synthetic} training)`}</title>
                        </circle>
                      ))}
                    </svg>
                  </div>
                  <div className="flex justify-between px-6 text-[10.5px] font-semibold text-[#8A8A92] -mt-2">
                    {chartModel.labelIndices.map((idx) => (
                      <span key={chartModel.pts[idx].date}>{chartModel.pts[idx].label}</span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Honest System Health Card */}
            <div className="ciphora-card p-5 sm:p-6 flex flex-col justify-between">
              <div>
                <h3 className="text-sm sm:text-base font-bold text-[#F5F5F5] mb-1">
                  System Health
                </h3>
                <p className="text-xs text-[#A3A3A3] mb-4">
                  Live multi-tier infrastructure diagnostics
                </p>

                <div className="space-y-3">
                  <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <Server className="w-4 h-4 text-[#F5C542]" />
                      <span className="text-xs font-semibold text-[#F5F5F5]">API Service</span>
                    </div>
                    <span className={`flex items-center gap-1.5 text-xs font-bold ${
                      apiStatus === 'online'
                        ? 'text-[#10B981]'
                        : apiStatus === 'checking'
                          ? 'text-[#A3A3A3]'
                          : 'text-[#EF4444]'
                    }`}>
                      <span className={`w-2 h-2 rounded-full ${
                        apiStatus === 'online'
                          ? 'bg-[#10B981]'
                          : apiStatus === 'checking'
                            ? 'bg-[#8A8A92] animate-pulse'
                            : 'bg-[#EF4444]'
                      }`} />
                      {apiStatus === 'online'
                        ? 'Online'
                        : apiStatus === 'checking'
                          ? 'Checking...'
                          : apiStatus === 'error'
                            ? 'Error'
                            : 'Offline'}
                    </span>
                  </div>

                  <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <Database className="w-4 h-4 text-[#F5C542]" />
                      <span className="text-xs font-semibold text-[#F5F5F5]">Database (PostgreSQL)</span>
                    </div>
                    <span className={`flex items-center gap-1.5 text-xs font-bold ${
                      metrics
                        ? 'text-[#10B981]'
                        : apiStatus === 'checking'
                          ? 'text-[#A3A3A3]'
                          : 'text-[#EF4444]'
                    }`}>
                      <span className={`w-2 h-2 rounded-full ${
                        metrics
                          ? 'bg-[#10B981]'
                          : apiStatus === 'checking'
                            ? 'bg-[#8A8A92] animate-pulse'
                            : 'bg-[#EF4444]'
                      }`} />
                      {metrics ? 'Online' : apiStatus === 'checking' ? 'Checking...' : 'Unavailable'}
                    </span>
                  </div>

                  <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                      <Lock className="w-4 h-4 text-[#F5C542]" />
                      <span className="text-xs font-semibold text-[#F5F5F5]">KMS / Signing</span>
                    </div>
                    <span className={`flex items-center gap-1.5 text-xs font-bold ${
                      metrics?.kms_status === 'HEALTHY'
                        ? 'text-[#10B981]'
                        : !metrics && apiStatus === 'checking'
                          ? 'text-[#A3A3A3]'
                          : 'text-[#C9A86A]'
                    }`}>
                      <span className={`w-2 h-2 rounded-full ${
                        metrics?.kms_status === 'HEALTHY'
                          ? 'bg-[#10B981]'
                          : !metrics && apiStatus === 'checking'
                            ? 'bg-[#8A8A92] animate-pulse'
                            : 'bg-[#C9A86A]'
                      }`} />
                      {metrics?.kms_status === 'HEALTHY'
                        ? 'Online'
                        : !metrics && apiStatus === 'checking'
                          ? 'Checking...'
                          : (metrics?.kms_status || 'Unavailable')}
                    </span>
                  </div>

                  <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2.5">
                        <Link2 className="w-4 h-4 text-[#F5C542]" />
                        <span className="text-xs font-semibold text-[#F5F5F5]">Blockchain (Optional)</span>
                      </div>
                      <span className={`flex items-center gap-1.5 text-xs font-bold ${
                        metrics?.blockchain_status === 'online'
                          ? 'text-[#10B981]'
                          : !metrics && apiStatus === 'checking'
                            ? 'text-[#A3A3A3]'
                            : 'text-[#C9A86A]'
                      }`}>
                        <span className={`w-2 h-2 rounded-full ${
                          metrics?.blockchain_status === 'online'
                            ? 'bg-[#10B981]'
                            : !metrics && apiStatus === 'checking'
                              ? 'bg-[#8A8A92] animate-pulse'
                              : 'bg-[#C9A86A]'
                        }`} />
                        {metrics?.blockchain_status === 'online'
                          ? 'Online'
                          : !metrics && apiStatus === 'checking'
                            ? 'Checking...'
                            : 'Offline'}
                      </span>
                    </div>
                    {metrics && metrics.blockchain_status !== 'online' && metrics.blockchain_reason && (
                      <p className="text-[10.5px] text-[#8A8A92] leading-snug">
                        {metrics.blockchain_state_code ? `[${metrics.blockchain_state_code}] ` : ''}
                        {metrics.blockchain_reason}
                      </p>
                    )}
                  </div>
                </div>
              </div>

              <div className="mt-4 pt-3 border-t border-[#343438] flex items-center justify-between text-xs text-[#A3A3A3]">
                <span>Overall Status:</span>
                {apiStatus === 'checking' && !metrics ? (
                  <span className="font-semibold text-[#A3A3A3] flex items-center gap-1.5">
                    <Loader2 className="w-3.5 h-3.5 animate-spin text-[#F5C542]" /> Checking Services...
                  </span>
                ) : apiStatus !== 'online' || !metrics ? (
                  <span className="font-semibold text-[#EF4444] flex items-center gap-1">
                    <AlertTriangle className="w-3.5 h-3.5" /> {overviewError ? 'Backend Error' : 'Backend Offline'}
                  </span>
                ) : metrics.kms_status === 'HEALTHY' && metrics.blockchain_status === 'online' ? (
                  <span className="font-semibold text-[#10B981] flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" /> All Services Nominal
                  </span>
                ) : (
                  <span className="font-semibold text-[#10B981] flex items-center gap-1" title="Core API, PostgreSQL and KMS are online. Optional blockchain node is offline.">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Core Services Online
                  </span>
                )}
              </div>
            </div>
          </div>

          {/* Genuine Database Analytics Breakdown Grid */}
          {analytics && (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4">
              {/* Custody Statuses */}
              <div className="ciphora-card p-4 space-y-2.5">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">Evidence by Custody Status</h4>
                <div className="space-y-1.5 text-xs">
                  {Object.entries(analytics.evidence_summary?.by_status || {}).length === 0 ? (
                    <p className="text-[#8A8A92]">No evidence records</p>
                  ) : (
                    Object.entries(analytics.evidence_summary.by_status).map(([st, cnt]: [string, any]) => (
                      <div key={st} className="flex items-center justify-between">
                        <span className="text-[#CFC9BB] truncate pr-2">{st.replace(/_/g, ' ')}</span>
                        <span className="font-mono font-bold text-[#F5C542]">{cnt}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Custody Transfers */}
              <div className="ciphora-card p-4 space-y-2.5">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">Custody Transfers ({analytics.custody_transfers?.total ?? 0})</h4>
                <div className="space-y-1.5 text-xs">
                  {Object.entries(analytics.custody_transfers?.by_status || {}).length === 0 ? (
                    <p className="text-[#8A8A92]">No transfers recorded</p>
                  ) : (
                    Object.entries(analytics.custody_transfers.by_status).map(([st, cnt]: [string, any]) => (
                      <div key={st} className="flex items-center justify-between">
                        <span className="text-[#CFC9BB]">{st}</span>
                        <span className="font-mono font-bold text-[#e8dcc0]">{cnt}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              {/* Examinations & Dossiers */}
              <div className="ciphora-card p-4 space-y-2.5">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">Examinations &amp; Dossiers</h4>
                <div className="space-y-1.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-[#CFC9BB]">Forensic Completed</span>
                    <span className="font-mono font-bold text-[#F5C542]">{analytics.examinations?.forensic_by_status?.COMPLETED ?? 0}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#CFC9BB]">Forensic In Progress / Pending</span>
                    <span className="font-mono font-bold text-[#C9A86A]">
                      {(analytics.examinations?.forensic_by_status?.IN_PROGRESS ?? 0) + (analytics.examinations?.forensic_by_status?.REGISTERED ?? 0)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#CFC9BB]">Court Dossiers Issued</span>
                    <span className="font-mono font-bold text-[#e8dcc0]">{analytics.reports_and_dossiers?.dossiers_total ?? 0}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#CFC9BB]">Verified Reports</span>
                    <span className="font-mono font-bold text-[#e8dcc0]">{analytics.reports_and_dossiers?.verified_reports ?? 0}</span>
                  </div>
                </div>
              </div>

              {/* Activity by Role */}
              <div className="ciphora-card p-4 space-y-2.5">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">Audit Activity by Role</h4>
                <div className="space-y-1.5 text-xs">
                  {Object.entries(analytics.user_activity_by_role || {}).length === 0 ? (
                    <p className="text-[#8A8A92]">No audit events</p>
                  ) : (
                    Object.entries(analytics.user_activity_by_role).map(([r, cnt]: [string, any]) => (
                      <div key={r} className="flex items-center justify-between">
                        <span className="uppercase text-[#CFC9BB]">{r}</span>
                        <span className="font-mono font-bold text-[#F5C542]">{cnt}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          )}

          {/* Status feedback message */}
          {actionMessage && (
            <div className={`p-3.5 rounded-xl border flex items-center justify-between text-xs font-semibold ${
              actionMessage.type === 'success'
                ? 'bg-[#10B981]/15 border-[#10B981]/30 text-[#10B981]'
                : 'bg-[#EF4444]/15 border-[#EF4444]/30 text-[#EF4444]'
            }`}>
              <div className="flex items-center gap-2">
                {actionMessage.type === 'success' ? <CheckCircle2 className="w-4 h-4" /> : <AlertTriangle className="w-4 h-4" />}
                <span>{actionMessage.text}</span>
              </div>
              <button onClick={() => setActionMessage(null)} className="text-[#A3A3A3] hover:text-white text-xs px-2 py-0.5">✕</button>
            </div>
          )}

          {/* Pending Account Approvals Section */}
          <div className="ciphora-card p-5 sm:p-6">
            <div className="flex items-center justify-between mb-4">
              <div>
                <h3 className="text-sm sm:text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                  <Clock className="w-4 h-4 text-[#F5C542]" />
                  Pending Account Approvals
                </h3>
                <p className="text-xs text-[#A3A3A3]">
                  Agency personnel requesting custody authorization
                </p>
              </div>
              <span className="text-xs font-bold px-2.5 py-0.5 rounded-full bg-[#F5C542]/15 text-[#F5C542] border border-[#F5C542]/30">
                {pendingUsers.length} Pending
              </span>
            </div>

            {pendingUsers.length === 0 ? (
              <div className="py-8 text-center text-[#8A8A92] text-xs">
                <CheckCircle2 className="w-8 h-8 mx-auto mb-2 text-[#10B981]/50" />
                No records available. All agency accounts are reviewed.
              </div>
            ) : (
              <div className="space-y-2.5">
                {pendingUsers.map((u) => {
                  const roleName = u.role || u.type || 'officer';
                  const displayName = u.applicant_name || u.name || u.user_name;
                  const orgName = u.organization || 'Central Agency Unit';
                  const contact = u.email && u.email !== 'N/A' ? u.email : (u.phone && u.phone !== 'N/A' ? u.phone : 'No contact on file');
                  return (
                    <div
                      key={u.login_id}
                      className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] hover:border-[#F5C542]/40 transition-all flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                    >
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-sm font-bold text-[#F5F5F5]">{displayName}</span>
                          <span className="text-xs text-[#A3A3A3]">(@{u.user_name})</span>
                          <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-[#222225] text-[#F5C542] border border-[#343438]">
                            {roleName}
                          </span>
                        </div>
                        <p className="text-xs text-[#A3A3A3] mt-0.5">
                          {orgName} · {contact} · Account #{u.login_id}
                        </p>
                      </div>

                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => setSelectedApplicant(u)}
                          className="btn-dark h-8 px-3 text-xs"
                          title="View complete applicant details"
                        >
                          <span>View Details</span>
                        </button>

                        <button
                          onClick={() => setConfirmApproveUser(u)}
                          disabled={actionLoading === u.login_id}
                          className="btn-yellow h-8 px-3 text-xs"
                        >
                          {actionLoading === u.login_id ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <UserCheck className="w-3.5 h-3.5" />}
                          <span>Approve</span>
                        </button>

                        <button
                          onClick={() => { setRejectingUser(u); setRejectReason(''); }}
                          disabled={actionLoading === u.login_id}
                          className="btn-dark h-8 px-3 text-xs hover:border-[#EF4444] hover:text-[#EF4444]"
                        >
                          <UserX className="w-3.5 h-3.5" />
                          <span>Reject</span>
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* View: USER MANAGEMENT (All Users / Pending / Active / Suspended / Role Links) */}
      {activeTab === 'users' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-[#F5F5F5]">User Management</h3>
              <p className="text-xs text-[#A3A3A3]">
                Review approvals, inspect accounts, update permitted profiles and control account activation ({userTotal} matching)
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <div className="flex flex-wrap gap-1.5 bg-[#101012] p-1 rounded-xl border border-[#343438]">
                {([
                  { id: 'all', label: `All Users (${userSummary.total})` },
                  { id: 'pending', label: `Pending (${userSummary.pending})` },
                  { id: 'active', label: `Active (${userSummary.active})` },
                  { id: 'suspended', label: `Suspended (${userSummary.suspended})` },
                ] as const).map((sv) => (
                  <button
                    key={sv.id}
                    type="button"
                    onClick={() => { setUserSubview(sv.id); setUserPage(1); }}
                    className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                      userSubview === sv.id
                        ? 'bg-[#F5C542] text-[#1A1400] font-bold'
                        : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                    }`}
                  >
                    {sv.label}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setActiveTab('roles')}
                  className="px-2.5 py-1.5 rounded-lg text-xs font-semibold text-[#A3A3A3] hover:text-[#F5C542]"
                >
                  Role Matrix
                </button>
              </div>
            </div>
          </div>

          {actionMessage && (
            <div className={`p-3 rounded-xl border flex items-center justify-between text-xs font-semibold ${
              actionMessage.type === 'success'
                ? 'bg-[var(--status-done-bg)] border-[var(--status-done-border)] text-[var(--status-done-fg)]'
                : 'bg-[#EF4444]/15 border-[#EF4444]/30 text-[#EF4444]'
            }`}>
              <span>{actionMessage.text}</span>
              <button type="button" onClick={() => setActionMessage(null)} className="text-[#A3A3A3] hover:text-white px-2">✕</button>
            </div>
          )}

          {/* Filter Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 p-3 rounded-xl bg-[#101012] border border-[#343438]">
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => { setSearchTerm(e.target.value); setUserPage(1); }}
              placeholder="Search username, name, email, hospital..."
              className="input-field h-10 text-xs"
            />
            <select
              value={roleFilter}
              onChange={(e) => { setRoleFilter(e.target.value); setUserPage(1); }}
              className="input-field h-10 text-xs"
            >
              <option value="all">All Roles</option>
              <option value="doctor">Medical Officer (Doctor)</option>
              <option value="hospital">Hospital Admin</option>
              <option value="police">Police Officer</option>
              <option value="lab">Lab Technician</option>
              <option value="admin">System Admin</option>
            </select>
            <select
              value={userStatusFilter}
              onChange={(e) => { setUserStatusFilter(e.target.value); setUserPage(1); }}
              className="input-field h-10 text-xs"
            >
              <option value="all">All Account States</option>
              <option value="active">Active</option>
              <option value="pending">Pending Review</option>
              <option value="deactivated">Deactivated / Rejected</option>
              <option value="locked">Locked</option>
            </select>
            <select
              value={userApprovalFilter}
              onChange={(e) => { setUserApprovalFilter(e.target.value); setUserPage(1); }}
              className="input-field h-10 text-xs"
            >
              <option value="all">All Approval States</option>
              <option value="approved">Approved</option>
              <option value="pending">Pending Approval</option>
              <option value="rejected">Rejected</option>
              <option value="reset_required">Reset Required</option>
            </select>
          </div>

          <div className="overflow-x-auto pb-10">
            <table className="data-table min-w-[980px]">
              <thead>
                <tr>
                  <th className="w-[74px]">User ID</th>
                  <th>Name &amp; Email</th>
                  <th className="w-[125px]">Username</th>
                  <th className="w-[100px]">Assigned Role</th>
                  <th>Organisation &amp; Department</th>
                  <th className="w-[118px]">Account Status</th>
                  <th className="w-[124px]">Approval Status</th>
                  <th className="w-[108px]">Registered</th>
                  <th className="w-[152px] min-w-[152px] text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredUsers.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="text-center py-6 text-xs text-[#8A8A92]">
                      No user accounts found matching current filters.
                    </td>
                  </tr>
                ) : (
                  filteredUsers.map((u, idx) => {
                    const displayLabel = u.name || u.user_name;
                    const canLinkHospital = (u.type === 'doctor' && u.doctor_id) || (u.type === 'lab' && u.lab_id);
                    const openUpward = idx >= filteredUsers.length - 2 && filteredUsers.length > 2;
                    return (
                    <tr key={u.login_id}>
                      <td className="font-mono text-[11px] text-[var(--gold)] whitespace-nowrap">#{u.login_id}</td>
                      <td className="min-w-[170px]">
                        <div className="font-semibold text-[#F5F5F5] text-xs truncate max-w-[230px]" title={displayLabel}>
                          {displayLabel}
                        </div>
                        <div className="text-[11px] text-[#77726a] truncate max-w-[230px]" title={u.email || 'No email recorded'}>
                          {u.email || '—'}
                        </div>
                      </td>
                      <td className="font-mono text-xs text-[#CFC9BB] whitespace-nowrap">@{u.user_name}</td>
                      <td className="whitespace-nowrap">
                        <span className="text-[11px] uppercase tracking-wider text-[#CFC9BB] font-semibold">
                          {u.type}
                        </span>
                      </td>
                      <td className="min-w-[190px]">
                        <div className="text-xs text-[#CFC9BB] truncate max-w-[240px]" title={u.hospital_name || u.organization || 'Unassigned'}>
                          {u.hospital_name || u.organization || '—'}
                        </div>
                        <div className="text-[10.5px] text-[#77726a] truncate max-w-[240px]">
                          {u.department || 'Unassigned dept'}{u.district ? ` · ${u.district}` : ''}
                        </div>
                      </td>
                      <td className="whitespace-nowrap">
                        <StatusBadge
                          status={u.account_status || u.status}
                          label={u.account_status === 'active' ? 'Active' : u.account_status === 'locked' ? 'Locked' : u.account_status === 'pending' ? 'Pending' : 'Deactivated'}
                        />
                      </td>
                      <td className="whitespace-nowrap">
                        <StatusBadge
                          status={u.status}
                          label={u.status === 'reset_required' ? 'Reset required' : undefined}
                        />
                      </td>
                      <td className="font-mono text-[11px] text-[#8A8A92] whitespace-nowrap">
                        {u.registered_at ? (
                          <span>{String(u.registered_at).slice(0, 10)}</span>
                        ) : (
                          <span
                            title="Created before registration dates were tracked."
                            aria-label="Imported: Created before registration dates were tracked."
                            className="inline-flex items-center px-1.5 py-0.5 rounded bg-[#1E1E1E] border border-[#343438] text-[10.5px] font-sans text-[#9A958A] cursor-help"
                          >
                            Imported
                          </span>
                        )}
                      </td>
                      <td className="w-[152px] min-w-[152px] text-right align-middle">
                        <div className="flex items-center justify-end gap-1.5 whitespace-nowrap relative">
                          <button
                            type="button"
                            onClick={() => openUserDetailsModal(u.login_id)}
                            title="View Details & Approval History"
                            aria-label={`View details for ${displayLabel}`}
                            className="h-7 px-2.5 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:bg-[#222225] text-xs font-medium"
                          >
                            View
                          </button>

                          {u.type !== 'admin' ? (
                            <button
                              type="button"
                              onClick={() => {
                                setEditingUser(u);
                                setEditEmailError('');
                                setEditFormError('');
                                setEditUserForm({
                                  name: u.name || '',
                                  organization: u.organization || '',
                                  email_id: u.email || '',
                                  phone_no: u.phone || '',
                                  department: u.department || '',
                                  district: u.district || '',
                                  qualification: u.qualification || '',
                                  experience: u.experience || '',
                                });
                              }}
                              title="Edit Permitted Profile"
                              aria-label={`Edit profile for ${displayLabel}`}
                              className="w-7 h-7 inline-flex items-center justify-center rounded-[6px] border border-[#343438] bg-[#222225] text-[#CFC9BB] hover:text-[#F5C542] hover:border-[#6b5820] transition-colors"
                            >
                              <Edit3 className="w-3.5 h-3.5" />
                            </button>
                          ) : (
                            <span className="w-7 h-7 inline-block" aria-hidden="true" />
                          )}

                          <div className="relative" data-user-actions-menu>
                            <button
                              type="button"
                              onClick={() => setOpenActionMenuId((prev) => (prev === u.login_id ? null : u.login_id))}
                              title="More actions"
                              aria-label={`More actions for ${displayLabel}`}
                              aria-expanded={openActionMenuId === u.login_id}
                              aria-haspopup="menu"
                              className="w-7 h-7 inline-flex items-center justify-center rounded-[6px] border border-[#343438] bg-[#19191C] text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors"
                            >
                              <MoreVertical className="w-3.5 h-3.5" />
                            </button>

                            {openActionMenuId === u.login_id && (
                              <div
                                role="menu"
                                aria-label={`Actions for ${displayLabel}`}
                                className={`absolute right-0 ${openUpward ? 'bottom-full mb-1.5' : 'top-full mt-1.5'} z-50 w-48 rounded-xl bg-[#19191C] border border-[#343438] shadow-2xl py-1.5 text-left`}
                              >
                                {canLinkHospital && (
                                  <button
                                    type="button"
                                    role="menuitem"
                                    title="Link to Hospital Facility"
                                    aria-label={`Link ${displayLabel} to Hospital`}
                                    onClick={() => {
                                      setOpenActionMenuId(null);
                                      setAssociatingEntity({
                                        kind: u.type === 'doctor' ? 'doctor' : 'lab',
                                        id: u.type === 'doctor' ? u.doctor_id : u.lab_id,
                                        name: displayLabel,
                                        username: u.user_name,
                                        currentHospitalId: u.hospital_id || null,
                                        currentHospitalName: u.hospital_name || 'Unassigned',
                                        currentDepartment: u.department || undefined,
                                      });
                                      setSelectedAssocHospitalId(u.hospital_id ? String(u.hospital_id) : '');
                                    }}
                                    className="w-full px-3 py-2 text-xs text-[#F5C542] hover:bg-[#222225] flex items-center gap-2 font-medium"
                                  >
                                    <Building2 className="w-3.5 h-3.5 shrink-0" />
                                    <span>Link to Hospital</span>
                                  </button>
                                )}

                                {u.status === 'pending' && (
                                  <>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      title="Approve Account"
                                      aria-label={`Approve ${displayLabel}`}
                                      onClick={() => {
                                        setOpenActionMenuId(null);
                                        setConfirmApproveUser(u);
                                      }}
                                      className="w-full px-3 py-2 text-xs text-[#e8dcc0] hover:bg-[#222225] flex items-center gap-2"
                                    >
                                      <UserCheck className="w-3.5 h-3.5 shrink-0 text-[#F5C542]" />
                                      <span>Approve Account</span>
                                    </button>
                                    <button
                                      type="button"
                                      role="menuitem"
                                      title="Reject Account"
                                      aria-label={`Reject ${displayLabel}`}
                                      onClick={() => {
                                        setOpenActionMenuId(null);
                                        setRejectingUser(u);
                                        setRejectReason('');
                                      }}
                                      className="w-full px-3 py-2 text-xs text-[#E5484D] hover:bg-[#222225] flex items-center gap-2"
                                    >
                                      <Ban className="w-3.5 h-3.5 shrink-0" />
                                      <span>Reject Account</span>
                                    </button>
                                  </>
                                )}

                                {u.status === 'deactivated' && (
                                  <button
                                    type="button"
                                    role="menuitem"
                                    title="Reactivate Account"
                                    aria-label={`Reactivate ${displayLabel}`}
                                    onClick={() => {
                                      setOpenActionMenuId(null);
                                      handleAdminActivate(u.login_id);
                                    }}
                                    className="w-full px-3 py-2 text-xs text-[#CFC9BB] hover:bg-[#222225] flex items-center gap-2"
                                  >
                                    <RotateCcw className="w-3.5 h-3.5 shrink-0" />
                                    <span>Reactivate Account</span>
                                  </button>
                                )}

                                <button
                                  type="button"
                                  role="menuitem"
                                  title="Reset / Change User Password Key"
                                  aria-label={`Reset password key for ${displayLabel}`}
                                  onClick={() => {
                                    setOpenActionMenuId(null);
                                    setChangePasswordUser(u);
                                    setGeneratedTempPassword('');
                                    setPasswordCopied(false);
                                    setNewPasswordVal('');
                                    setConfirmNewPasswordVal('');
                                    setAutoGenPassword(true);
                                    setMustChangeOnLogin(true);
                                  }}
                                  className="w-full px-3 py-2 text-xs text-[#CFC9BB] hover:bg-[#222225] flex items-center gap-2"
                                >
                                  <Key className="w-3.5 h-3.5 shrink-0 text-[#A3A3A3]" />
                                  <span>Reset Key / Password</span>
                                </button>

                                {u.status !== 'deactivated' && (
                                  <button
                                    type="button"
                                    role="menuitem"
                                    title="Deactivate User Account"
                                    aria-label={`Deactivate account for ${displayLabel}`}
                                    onClick={() => {
                                      setOpenActionMenuId(null);
                                      setRemoveUser(u);
                                      setDeactivationReason('');
                                    }}
                                    className="w-full px-3 py-2 text-xs text-[#E5484D] hover:bg-[#1C1011] flex items-center gap-2 border-t border-[#2A2A2E] mt-1 pt-2"
                                  >
                                    <UserX className="w-3.5 h-3.5 shrink-0" />
                                    <span>Deactivate</span>
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                    </tr>
                  )})
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="flex items-center justify-between pt-2 text-xs text-[#A3A3A3]">
            <span>
              Page <strong className="text-[#F5F5F5]">{userPage}</strong> of <strong className="text-[#F5F5F5]">{userTotalPages}</strong> · Total: {userTotal}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={userPage <= 1}
                onClick={() => setUserPage((p) => Math.max(1, p - 1))}
                className="btn-dark h-8 px-3 text-xs disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={userPage >= userTotalPages}
                onClick={() => setUserPage((p) => Math.min(userTotalPages, p + 1))}
                className="btn-dark h-8 px-3 text-xs disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {/* View: MEDICAL OFFICER MANAGEMENT */}
      {activeTab === 'doctors' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <Stethoscope className="w-4 h-4 text-[#F5C542]" />
                Medical Officer Management
              </h3>
              <p className="text-xs text-[#A3A3A3]">
                Manage existing Doctor accounts, administrator approval, and Hospital associations for allocation eligibility
              </p>
            </div>
            <span className="text-xs font-mono text-[#CFC9BB]">
              {doctorsList.length} Medical Officer(s)
            </span>
          </div>

          {actionMessage && (
            <div className={`p-3 rounded-xl border flex items-center justify-between text-xs font-semibold ${
              actionMessage.type === 'success'
                ? 'bg-[var(--status-done-bg)] border-[var(--status-done-border)] text-[var(--status-done-fg)]'
                : 'bg-[#EF4444]/15 border-[#EF4444]/30 text-[#EF4444]'
            }`}>
              <span>{actionMessage.text}</span>
              <button type="button" onClick={() => setActionMessage(null)} className="text-[#A3A3A3] hover:text-white px-2">✕</button>
            </div>
          )}

          {/* Filter Toolbar */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 p-3 rounded-xl bg-[#101012] border border-[#343438]">
            <input
              type="text"
              value={doctorSearch}
              onChange={(e) => setDoctorSearch(e.target.value)}
              placeholder="Search doctor name, username, email, hospital..."
              className="input-field h-10 text-xs"
            />
            <select
              value={doctorApprovalFilter}
              onChange={(e) => setDoctorApprovalFilter(e.target.value)}
              className="input-field h-10 text-xs"
            >
              <option value="all">All Approval Statuses</option>
              <option value="approved">Approved</option>
              <option value="pending">Pending Approval</option>
              <option value="rejected">Rejected</option>
              <option value="deactivated">Deactivated</option>
            </select>
            <select
              value={doctorHospitalFilter}
              onChange={(e) => setDoctorHospitalFilter(e.target.value)}
              className="input-field h-10 text-xs"
            >
              <option value="all">All Hospitals</option>
              <option value="unassigned">Unassigned Only</option>
              {orgData.hospitals.map((h) => (
                <option key={h.hospital_id} value={String(h.hospital_id)}>
                  {h.name}
                </option>
              ))}
            </select>
          </div>

          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Doctor ID</th>
                  <th>Doctor Name &amp; Email</th>
                  <th>Username</th>
                  <th>Associated Hospital</th>
                  <th>Approval Status</th>
                  <th>Eligibility</th>
                  <th>Assigned Orders</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {doctorsLoading ? (
                  <tr>
                    <td colSpan={8} className="text-center py-8 text-xs text-[#8A8A92]">Loading medical officers...</td>
                  </tr>
                ) : doctorsList.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="text-center py-8 text-xs text-[#8A8A92]">No medical officers match the active filters.</td>
                  </tr>
                ) : (
                  doctorsList.map((doc) => (
                    <tr key={doc.doctor_id}>
                      <td className="font-mono text-[11px] font-semibold text-[#F5C542]">DOC-{String(doc.doctor_id).padStart(4, '0')}</td>
                      <td>
                        <div className="font-semibold text-[#F5F5F5] text-xs">{doc.name}</div>
                        <div className="text-[11px] text-[#77726a]">{doc.email_id} · {doc.department || 'General'}</div>
                      </td>
                      <td className="font-mono text-xs text-[#CFC9BB]">@{doc.user_name}</td>
                      <td>
                        {doc.hospital_name ? (
                          <div>
                            <div className="text-xs font-medium text-[#F5F5F5]">{doc.hospital_name}</div>
                            <div className="text-[10.5px] font-mono text-[#77726a]">Hospital #{doc.hospital_id}</div>
                          </div>
                        ) : (
                          <span className="text-xs text-[#E5484D] font-medium">Unassigned</span>
                        )}
                      </td>
                      <td>
                        <StatusBadge status={doc.approval_status} />
                      </td>
                      <td>
                        <div className="space-y-0.5">
                          <StatusBadge
                            label={doc.eligible_for_allocation ? 'Eligible' : 'Ineligible'}
                            variant={doc.eligible_for_allocation ? 'done' : 'idle'}
                          />
                          <div className="text-[10.5px] text-[#77726a] max-w-[200px] truncate" title={doc.ineligibility_reason}>
                            {doc.ineligibility_reason}
                          </div>
                        </div>
                      </td>
                      <td className="font-mono text-xs text-[#CFC9BB]">
                        {doc.assigned_orders} total ({doc.active_orders} active)
                      </td>
                      <td className="w-[240px] min-w-[240px] text-right">
                        <div className="flex items-center justify-end gap-1.5 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => openUserDetailsModal(doc.login_id)}
                            title="View Doctor Details & Assignments"
                            aria-label={`View details for ${doc.name}`}
                            className="h-7 px-2.5 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:bg-[#222225] text-xs font-medium"
                          >
                            View
                          </button>

                          <button
                            type="button"
                            onClick={() => {
                              setAssociatingEntity({
                                kind: 'doctor',
                                id: doc.doctor_id,
                                name: doc.name,
                                username: doc.user_name,
                                currentHospitalId: doc.hospital_id || null,
                                currentHospitalName: doc.hospital_name || 'Unassigned',
                                currentDepartment: doc.department || undefined,
                              });
                              setSelectedAssocHospitalId(doc.hospital_id ? String(doc.hospital_id) : '');
                            }}
                            title="Link Medical Officer to Hospital"
                            aria-label={`Link ${doc.name} to Hospital`}
                            className="h-7 px-2.5 rounded-[6px] border border-[#6b5820] text-[#F5C542] hover:bg-[#F5C542]/10 text-xs font-semibold"
                          >
                            Link Hospital
                          </button>

                          {doc.approval_status === 'pending' ? (
                            <>
                              <button
                                type="button"
                                title="Approve Medical Officer"
                                aria-label={`Approve ${doc.name}`}
                                onClick={() => setConfirmApproveUser({
                                  login_id: doc.login_id,
                                  user_name: doc.user_name,
                                  applicant_name: doc.name,
                                  role: 'doctor',
                                  organization: doc.hospital_name || doc.department || 'Medical Officer',
                                  email: doc.email_id,
                                  phone: doc.phone_no,
                                })}
                                className="h-7 px-2.5 rounded-[6px] border border-[var(--status-done-border)] bg-[var(--status-done-bg)] text-[var(--status-done-fg)] hover:border-[var(--gold)] text-xs font-medium"
                              >
                                Approve
                              </button>
                              <button
                                type="button"
                                title="Reject Medical Officer"
                                aria-label={`Reject ${doc.name}`}
                                onClick={() => {
                                  setRejectingUser({ login_id: doc.login_id, user_name: doc.user_name, applicant_name: doc.name, role: 'doctor' });
                                  setRejectReason('');
                                }}
                                className="h-7 px-2.5 rounded-[6px] bg-[#1C1011] border border-[var(--alert-fg)]/40 text-[var(--alert-fg)] text-xs font-medium"
                              >
                                Reject
                              </button>
                            </>
                          ) : doc.approval_status === 'deactivated' ? (
                            <button
                              type="button"
                              title="Reactivate Medical Officer"
                              aria-label={`Reactivate ${doc.name}`}
                              onClick={() => handleAdminActivate(doc.login_id)}
                              className="h-7 px-2.5 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:bg-[#222225] text-xs font-medium"
                            >
                              Reactivate
                            </button>
                          ) : (
                            <button
                              type="button"
                              title="Deactivate Medical Officer"
                              aria-label={`Deactivate ${doc.name}`}
                              onClick={() => {
                                setRemoveUser({ login_id: doc.login_id, user_name: doc.user_name, name: doc.name, type: 'doctor', status: doc.approval_status });
                                setDeactivationReason('');
                              }}
                              className="h-7 px-2.5 rounded-[6px] bg-[#1C1011] border border-[var(--alert-fg)]/30 text-[var(--alert-fg)] text-xs font-medium"
                            >
                              Deactivate
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* View: CUSTODY TRANSFERS & RECOVERY */}
      {(activeTab === 'transfers' || activeTab === 'recovery') && (
        <div className="space-y-6 animate-fade-in">
          {/* SubTab Toggle Bar */}
          <div className="flex items-center justify-between gap-3 p-1.5 bg-[#19191C] border border-[#343438] rounded-xl flex-wrap">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => { setCustodySubTab('transfers'); if (activeTab === 'recovery') setActiveTab('transfers'); }}
                className={`h-9 px-3.5 rounded-lg text-xs font-semibold transition-colors inline-flex items-center gap-2 whitespace-nowrap ${
                  custodySubTab === 'transfers' && activeTab !== 'recovery'
                    ? 'bg-[#f5c542] text-[#1A1400]'
                    : 'border border-[#2c2c31] bg-[#151518] text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22]'
                }`}
              >
                <span>Multi-Agency Custody Transfers</span>
                <span className={`text-[10.5px] px-1.5 py-0.5 rounded font-mono ${
                  custodySubTab === 'transfers' && activeTab !== 'recovery'
                    ? 'bg-[#1A1400]/15 text-[#1A1400]'
                    : 'bg-[#1E1E22] text-[#f5c542]'
                }`}>
                  {transferMetrics.total}
                </span>
              </button>

              <button
                type="button"
                onClick={() => { setCustodySubTab('recovery'); }}
                className={`h-9 px-3.5 rounded-lg text-xs font-semibold transition-colors inline-flex items-center gap-2 whitespace-nowrap ${
                  custodySubTab === 'recovery' || activeTab === 'recovery'
                    ? 'bg-[#f5c542] text-[#1A1400]'
                    : 'border border-[#2c2c31] bg-[#151518] text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22]'
                }`}
              >
                <span>Custody Transfer Recovery Requests</span>
                <span className={`text-[10.5px] px-1.5 py-0.5 rounded font-mono ${
                  custodySubTab === 'recovery' || activeTab === 'recovery'
                    ? 'bg-[#1A1400]/15 text-[#1A1400]'
                    : recoveryMetrics.pending_count > 0
                    ? 'bg-[#2A2418] text-[#f5c542] border border-[#4A3D22]'
                    : 'bg-[#1E1E22] text-[#a8a8b0]'
                }`}>
                  {recoveryMetrics.pending_count > 0 ? `${recoveryMetrics.pending_count} Pending` : recoveryMetrics.total_count}
                </span>
              </button>
            </div>

            <button
              type="button"
              onClick={() => { fetchOverview(); fetchTabContent(); }}
              className="h-9 px-3.5 rounded-lg bg-[#151518] hover:bg-[#1E1E22] text-[#F5F5F5] text-xs font-medium inline-flex items-center gap-1.5 border border-[#2c2c31] transition-colors whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5 text-[#a8a8b0]" />
              <span>Refresh</span>
            </button>
          </div>

          {/* SUBVIEW 1: MULTI-AGENCY CUSTODY TRANSFERS */}
          {custodySubTab === 'transfers' && activeTab !== 'recovery' && (
            <div className="space-y-4">
              {/* Uniform Summary Cards */}
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
                {[
                  { label: 'Total Transfers', count: transferMetrics.total, color: 'text-[#F5F5F5]' },
                  { label: 'Pending', count: transferMetrics.pending, color: transferMetrics.pending > 0 ? 'text-[#f5c542]' : 'text-[#F5F5F5]' },
                  { label: 'Accepted', count: transferMetrics.accepted, color: 'text-[#34D399]' },
                  { label: 'Rejected', count: transferMetrics.rejected, color: transferMetrics.rejected > 0 ? 'text-[#E5484D]' : 'text-[#F5F5F5]' },
                  { label: 'Cancelled', count: transferMetrics.cancelled, color: 'text-[#a8a8b0]' },
                  { label: 'Expired', count: transferMetrics.expired, color: transferMetrics.expired > 0 ? 'text-[#F59E0B]' : 'text-[#F5F5F5]' },
                ].map((card, i) => (
                  <div key={i} className="p-3.5 rounded-xl bg-[#151518] border border-[#2c2c31] space-y-1">
                    <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">
                      {card.label}
                    </span>
                    <span className={`text-xl font-bold font-mono block ${card.color}`}>
                      {card.count}
                    </span>
                  </div>
                ))}
              </div>

              {/* Header + Single-row Toolbar */}
              <div className="space-y-3">
                <div className="space-y-0.5">
                  <h3 className="text-lg font-bold text-[#F5F5F5]">Custody Transfer Management</h3>
                  <p className="text-xs text-[#a8a8b0]">Central administrator oversight for multi-agency evidence handshakes</p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <input
                    type="text"
                    aria-label="Search custody transfers"
                    value={transferSearch}
                    onChange={(e) => setTransferSearch(e.target.value)}
                    placeholder="Search by code, exhibit ID, or FIR"
                    className="flex-1 min-w-[240px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
                  />
                  <select
                    value={transferStatusFilter}
                    onChange={(e) => setTransferStatusFilter(e.target.value)}
                    aria-label="Filter transfers by status"
                    className="w-auto min-w-[140px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                  >
                    <option value="ALL">All Statuses</option>
                    <option value="PENDING">Pending</option>
                    <option value="ACCEPTED">Accepted</option>
                    <option value="REJECTED">Rejected</option>
                    <option value="CANCELLED">Cancelled</option>
                    <option value="EXPIRED">Expired</option>
                  </select>
                  <select
                    value={transferAgencyFilter}
                    onChange={(e) => setTransferAgencyFilter(e.target.value)}
                    aria-label="Filter transfers by destination agency"
                    className="w-auto min-w-[140px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                  >
                    <option value="ALL">All Agencies</option>
                    <option value="police">Police</option>
                    <option value="lab">Lab</option>
                    <option value="hospital">Hospital</option>
                  </select>
                </div>
              </div>

              {/* Full-bleed Transfers Table */}
              <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Transfer ID</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">FIR Number</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Custody Route</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Created / Expires</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Status</th>
                        <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(() => {
                        const filtered = adminTransfers.filter(t => {
                          if (transferStatusFilter !== 'ALL') {
                            if (transferStatusFilter === 'ACCEPTED' && t.status !== 'ACCEPTED' && t.status !== 'COMPLETED') return false;
                            if (transferStatusFilter !== 'ACCEPTED' && t.status !== transferStatusFilter) return false;
                          }
                          if (transferAgencyFilter !== 'ALL') {
                            if (t.destination_station_type !== transferAgencyFilter) return false;
                          }
                          if (transferSearch.trim()) {
                            const q = transferSearch.toLowerCase();
                            const matchCode = (t.transfer_code || '').toLowerCase().includes(q);
                            const matchEv = formatEvidenceId(t.report_id).toLowerCase().includes(q);
                            const matchFir = (t.fir_no || '').toLowerCase().includes(q);
                            const matchName = (t.evidence_name || '').toLowerCase().includes(q);
                            if (!matchCode && !matchEv && !matchFir && !matchName) return false;
                          }
                          return true;
                        });

                        if (filtered.length === 0) {
                          return (
                            <tr>
                              <td colSpan={7} className="text-center py-8 text-xs text-[#a8a8b0]">
                                No custody transfers matching current filter criteria.
                              </td>
                            </tr>
                          );
                        }

                        return filtered.map((t) => {
                          const isPending = t.status === 'PENDING';
                          const fromLabel = cleanCustodianLabel(t.source_agency_name || t.source_custodian_name) || `#${t.source_custodian_id}`;
                          const toLabel = cleanCustodianLabel(t.destination_agency_name) || (t.destination_station_id ? `${t.destination_station_type} #${t.destination_station_id}` : 'Open Custody');

                          return (
                            <tr key={t.transfer_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                              <td className="px-4 py-3 align-middle font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap">
                                {t.transfer_code}
                              </td>
                              <td className="px-4 py-3 align-middle">
                                <div className="space-y-0.5 leading-tight max-w-[200px]">
                                  <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap block">
                                    {formatEvidenceId(t.report_id)}
                                  </span>
                                  <span className="text-[13px] font-medium text-[#F5F5F5] truncate block" title={t.evidence_name || ''}>
                                    {t.evidence_name || 'Exhibit Manifest'}
                                  </span>
                                </div>
                              </td>
                              <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                                {t.fir_no || '—'}
                              </td>
                              <td className="px-4 py-3 align-middle">
                                <div className="space-y-0.5 leading-tight">
                                  <p className="text-[13px] text-[#F5F5F5] whitespace-nowrap">
                                    {fromLabel} <span className="text-[#a8a8b0]">→</span> {toLabel}
                                  </p>
                                  <p className="text-[11.5px] text-[#a8a8b0] whitespace-nowrap">
                                    Initiated by {t.initiated_by_name || `#${t.initiated_by_id}`}
                                  </p>
                                </div>
                              </td>
                              <td className="px-4 py-3 align-middle font-mono text-xs whitespace-nowrap">
                                <span className="text-[#F5F5F5] block">
                                  {t.initiated_at ? new Date(t.initiated_at).toLocaleDateString() : '—'}
                                </span>
                                <span className="text-[11px] text-[#a8a8b0] block">
                                  Expires {t.expires_at ? new Date(t.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : '—'}
                                </span>
                              </td>
                              <td className="px-4 py-3 align-middle whitespace-nowrap">
                                <StatusBadge status={t.status} />
                              </td>
                              <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                                <div className="inline-flex items-center justify-end gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => setSelectedTransferDetail(t)}
                                    className="h-8 px-3 rounded-md border border-[#2c2c31] bg-transparent hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap"
                                  >
                                    View
                                  </button>
                                  {isPending && (
                                    <>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setAdminRejectTransfer(t);
                                          setAdminActionReason('');
                                        }}
                                        className="h-8 px-3 rounded-md border border-[#E5484D]/50 text-[#E5484D] hover:bg-[#1C1011] text-xs font-medium whitespace-nowrap"
                                      >
                                        Reject
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setAdminCancelTransfer(t);
                                          setAdminActionReason('');
                                        }}
                                        className="h-8 px-3 rounded-md border border-[#2c2c31] text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] text-xs font-medium whitespace-nowrap"
                                      >
                                        Cancel
                                      </button>
                                    </>
                                  )}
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
            </div>
          )}

          {/* SUBVIEW 2: CUSTODY TRANSFER RECOVERY REQUESTS */}
          {(custodySubTab === 'recovery' || activeTab === 'recovery') && (
            <div className="space-y-4">
              {/* Uniform KPI Summary Cards */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <div className="p-3.5 rounded-xl bg-[#151518] border border-[#2c2c31] space-y-1">
                  <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">
                    Total Requests
                  </span>
                  <span className="text-xl font-bold font-mono text-[#F5F5F5] block">
                    {recoveryMetrics.total_count}
                  </span>
                </div>

                <div className="p-3.5 rounded-xl bg-[#151518] border border-[#2c2c31] space-y-1">
                  <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">
                    Pending Review
                  </span>
                  <span className={`text-xl font-bold font-mono block ${recoveryMetrics.pending_count > 0 ? 'text-[#f5c542]' : 'text-[#F5F5F5]'}`}>
                    {recoveryMetrics.pending_count}
                  </span>
                </div>

                <div className="p-3.5 rounded-xl bg-[#151518] border border-[#2c2c31] space-y-1">
                  <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">
                    Approved Recoveries
                  </span>
                  <span className="text-xl font-bold font-mono text-[#34D399] block">
                    {recoveryMetrics.approved_count}
                  </span>
                </div>

                <div className="p-3.5 rounded-xl bg-[#151518] border border-[#2c2c31] space-y-1">
                  <span className="text-[10.5px] font-semibold text-[#a8a8b0] uppercase tracking-wider block">
                    Rejected Recoveries
                  </span>
                  <span className={`text-xl font-bold font-mono block ${recoveryMetrics.rejected_count > 0 ? 'text-[#E5484D]' : 'text-[#F5F5F5]'}`}>
                    {recoveryMetrics.rejected_count}
                  </span>
                </div>
              </div>

              {/* Header + Single-row Toolbar */}
              <div className="space-y-3">
                <div className="space-y-0.5">
                  <h3 className="text-lg font-bold text-[#F5F5F5]">Custody Transfer Recovery Requests</h3>
                  <p className="text-xs text-[#a8a8b0]">
                    Adjudicate officer petitions to reinstate cancelled transfers and authorize replacement handshakes
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <input
                    type="text"
                    aria-label="Search custody recovery requests"
                    value={recoverySearch}
                    onChange={(e) => setRecoverySearch(e.target.value)}
                    placeholder="Search request ID, transfer code, FIR, or exhibit"
                    className="flex-1 min-w-[240px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
                  />
                  <select
                    value={recoveryStatusFilter}
                    onChange={(e: any) => setRecoveryStatusFilter(e.target.value)}
                    aria-label="Filter recovery requests by status"
                    className="w-auto min-w-[170px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                  >
                    <option value="ALL">All Statuses ({recoveryRequests.length})</option>
                    <option value="PENDING">Pending Review ({recoveryMetrics.pending_count})</option>
                    <option value="APPROVED">Approved ({recoveryMetrics.approved_count})</option>
                    <option value="REJECTED">Rejected ({recoveryMetrics.rejected_count})</option>
                  </select>
                </div>
              </div>

              {/* Full-bleed Recovery Requests Table */}
              <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse">
                    <thead>
                      <tr className="border-b border-[#2c2c31] bg-[#18181C]">
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Request / Transfer</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Exhibit</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">FIR Number</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Officer / Destination</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Recovery Reason</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Date</th>
                        <th className="py-2.5 px-4 text-left text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Status</th>
                        <th className="py-2.5 px-4 text-right text-[11px] font-semibold uppercase tracking-wider text-[#a8a8b0] whitespace-nowrap">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {(() => {
                        const filtered = recoveryRequests.filter((r) => {
                          if (recoveryStatusFilter === 'PENDING' && r.status !== 'PENDING_ADMIN_REVIEW') return false;
                          if (recoveryStatusFilter === 'APPROVED' && r.status !== 'APPROVED') return false;
                          if (recoveryStatusFilter === 'REJECTED' && r.status !== 'REJECTED') return false;

                          if (recoverySearch.trim()) {
                            const q = recoverySearch.toLowerCase();
                            const matchReqId = `req-${String(r.request_id).padStart(4, '0')}`.includes(q) || String(r.request_id).includes(q);
                            const matchCode = (r.original_transfer_code || '').toLowerCase().includes(q);
                            const matchEv = formatEvidenceId(r.report_id).toLowerCase().includes(q);
                            const matchFir = (r.fir_no || '').toLowerCase().includes(q);
                            const matchName = (r.evidence_name || '').toLowerCase().includes(q);
                            const matchOfficer = (r.requesting_officer_name || '').toLowerCase().includes(q);
                            if (!matchReqId && !matchCode && !matchEv && !matchFir && !matchName && !matchOfficer) return false;
                          }
                          return true;
                        });

                        if (filtered.length === 0) {
                          return (
                            <tr>
                              <td colSpan={8} className="text-center py-8 text-xs text-[#a8a8b0]">
                                No custody recovery requests matching current filter criteria.
                              </td>
                            </tr>
                          );
                        }

                        return filtered.map((req) => {
                          const isPending = req.status === 'PENDING_ADMIN_REVIEW';
                          const destLabel = req.intended_destination_agency || req.intended_recipient_name || (req.intended_destination_station_type ? `${req.intended_destination_station_type} #${req.intended_destination_station_id}` : 'Designated Custodian');

                          return (
                            <tr key={req.request_id} className="border-b border-[#2c2c31] last:border-b-0 hover:bg-[#1B1B20] transition-colors">
                              <td className="px-4 py-3 align-middle whitespace-nowrap">
                                <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] block">
                                  REQ-{String(req.request_id).padStart(4, '0')}
                                </span>
                                <span className="font-mono text-[11px] text-[#a8a8b0] block">
                                  {req.original_transfer_code}
                                </span>
                              </td>
                              <td className="px-4 py-3 align-middle">
                                <div className="space-y-0.5 leading-tight max-w-[180px]">
                                  <span className="font-mono text-[12.5px] font-semibold text-[#f5c542] whitespace-nowrap block">
                                    {formatEvidenceId(req.report_id)}
                                  </span>
                                  <span className="text-[13px] font-medium text-[#F5F5F5] truncate block" title={req.evidence_name || ''}>
                                    {req.evidence_name || 'Exhibit Item'}
                                  </span>
                                </div>
                              </td>
                              <td className="px-4 py-3 align-middle font-mono text-[12.5px] text-[#CFC9BB] whitespace-nowrap">
                                {req.fir_no || '—'}
                              </td>
                              <td className="px-4 py-3 align-middle">
                                <div className="space-y-0.5 leading-tight">
                                  <p className="text-[13px] text-[#F5F5F5] whitespace-nowrap">
                                    {req.requesting_officer_name || `Officer #${req.requesting_officer_id}`}
                                  </p>
                                  <p className="text-[11.5px] text-[#a8a8b0] truncate max-w-[180px]" title={destLabel}>
                                    To: {destLabel}
                                  </p>
                                </div>
                              </td>
                              <td className="px-4 py-3 align-middle max-w-[220px]">
                                <p className="text-xs text-[#F5F5F5] truncate" title={req.recovery_reason || ''}>
                                  {req.recovery_reason}
                                </p>
                                <p className="text-[11px] text-[#a8a8b0] truncate" title={req.original_cancellation_reason || ''}>
                                  Cancelled: {req.original_cancellation_reason || 'Cancelled'}
                                </p>
                              </td>
                              <td className="px-4 py-3 align-middle font-mono text-xs text-[#a8a8b0] whitespace-nowrap">
                                {req.created_at ? new Date(req.created_at).toLocaleDateString() : '—'}
                              </td>
                              <td className="px-4 py-3 align-middle whitespace-nowrap">
                                <StatusBadge
                                  status={req.status}
                                  label={isPending ? 'Pending review' : undefined}
                                />
                              </td>
                              <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                                <div className="inline-flex items-center justify-end gap-1.5">
                                  <button
                                    type="button"
                                    onClick={() => handleViewRecoveryDetail(req.request_id)}
                                    className="h-8 px-3 rounded-md border border-[#2c2c31] bg-transparent hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] whitespace-nowrap"
                                  >
                                    View
                                  </button>
                                  {isPending && (
                                    <>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setApprovingRecovery(req);
                                          setAdminApprovalNote('');
                                        }}
                                        className="h-8 px-3 rounded-md bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-semibold whitespace-nowrap"
                                      >
                                        Approve
                                      </button>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setRejectingRecovery(req);
                                          setAdminRejectionReason('');
                                        }}
                                        className="h-8 px-3 rounded-md border border-[#E5484D]/50 text-[#E5484D] hover:bg-[#1C1011] text-xs font-medium whitespace-nowrap"
                                      >
                                        Reject
                                      </button>
                                    </>
                                  )}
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
            </div>
          )}
    </div>
  )}


      {/* View: ROLES & PERMISSIONS */}
      {activeTab === 'roles' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <h3 className="text-base font-bold text-[#F5F5F5]">Roles & Custodial Hierarchy (RBAC)</h3>
          <p className="text-xs text-[#A3A3A3]">Strict cryptographic authorization rules for forensic custody</p>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 pt-2">
            {[
              { role: 'System Administrator', code: 'admin', desc: 'Full platform oversight, user approvals, KMS rotation, anomaly review and system telemetry.' },
              { role: 'Police Officer', code: 'police', desc: 'FIR registration, physical evidence intake, initial SHA-256 anchoring, custody transfer initiation.' },
              { role: 'Forensic Laboratory Analyst', code: 'lab', desc: 'Laboratory evidence intake, forensic examination execution, tool tracking, reproducibility comparison.' },
              { role: 'Hospital Administrator', code: 'hospital', desc: 'Clinical evidence intake, sexual assault examination kits, medical custody handover.' },
              { role: 'Medical Doctor / Expert', code: 'doctor', desc: 'Clinical examination, post-mortem findings, medical opinion reports, digital signing.' },
              { role: 'Judicial / Court Officer', code: 'public', desc: 'Independent verification of court dossiers, Merkle root proofs, QR code exhibit audits.' },
            ].map((r) => (
              <div key={r.code} className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center justify-between">
                  <h4 className="text-sm font-bold text-[#F5F5F5]">{r.role}</h4>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#222225] text-[#F5C542]">
                    {r.code}
                  </span>
                </div>
                <p className="text-xs text-[#A3A3A3] leading-relaxed">{r.desc}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* View: STAFF & DEPARTMENT MANAGEMENT */}
      {activeTab === 'agencies' && (
        <div className="space-y-4">
          {/* Header & Primary Action */}
          <div className="ciphora-card p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Staff &amp; Department Management</h3>
                <p className="text-xs text-[var(--text-caption)] mt-0.5">
                  PostgreSQL user directory, department assignments, facility links, and account controls
                </p>
              </div>
              <button
                type="button"
                onClick={() => setActiveTab('doctors')}
                className="btn-yellow h-9 px-3.5 text-xs inline-flex items-center gap-1.5 self-start sm:self-auto"
              >
                <Stethoscope className="w-3.5 h-3.5" />
                <span>Manage Medical Officers</span>
              </button>
            </div>

            {orgError && (
              <div className="p-3 rounded-[8px] bg-[#1C1011] border border-[#E5484D]/40 text-xs text-[#E5484D] flex items-center justify-between gap-3" role="alert">
                <span>{orgError}</span>
                <button
                  type="button"
                  onClick={() => fetchTabContent()}
                  className="h-7 px-2.5 rounded-[6px] border border-[#E5484D]/50 text-[#FCA5A5] hover:bg-[#E5484D]/10 text-[11px] shrink-0"
                >
                  Retry
                </button>
              </div>
            )}

            {actionMessage && (
              <div className={`p-3 rounded-[8px] border flex items-center justify-between text-xs font-semibold ${
                actionMessage.type === 'success'
                  ? 'bg-[var(--status-done-bg)] border-[var(--status-done-border)] text-[var(--status-done-fg)]'
                  : 'bg-[#1C1011] border-[#E5484D]/40 text-[#E5484D]'
              }`}>
                <span>{actionMessage.text}</span>
                <button type="button" onClick={() => setActionMessage(null)} className="text-[#A3A3A3] hover:text-white px-2">✕</button>
              </div>
            )}

            {/* 1. Overview Statistics */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              <div className="p-3.5 rounded-[8px] bg-[#101012] border border-[#343438] space-y-1">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-caption)]">Registered Users</div>
                <div className="text-lg font-bold text-[#F5C542] font-mono">{computedOverview.total_users}</div>
                <div className="text-[11px] text-[#A3A3A3] flex flex-wrap gap-x-2.5 gap-y-0.5">
                  <span>Active: <strong className="text-[#e8dcc0]">{computedOverview.active_users}</strong></span>
                  <span>Pending: <strong className="text-[#F5F5F5]">{computedOverview.pending_users}</strong></span>
                  <span>Suspended: <strong className="text-[#C9A86A]">{computedOverview.suspended_users}</strong></span>
                </div>
              </div>

              <div className="p-3.5 rounded-[8px] bg-[#101012] border border-[#343438] space-y-1">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-caption)]">Departments</div>
                <div className="text-lg font-bold text-[#F5F5F5] font-mono">{computedOverview.total_departments}</div>
                <div className="text-[11px] text-[#A3A3A3] flex flex-wrap gap-x-2.5 gap-y-0.5">
                  <span>With staff: <strong className="text-[#F5C542]">{computedOverview.departments_with_staff}</strong></span>
                  <span>Assigned staff: <strong className="text-[#F5F5F5]">{computedOverview.assigned_staff_total}</strong></span>
                </div>
              </div>

              <div className="p-3.5 rounded-[8px] bg-[#101012] border border-[#343438] space-y-1">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-caption)]">Hospitals &amp; Labs</div>
                <div className="text-lg font-bold text-[#F5F5F5] font-mono">
                  {computedOverview.total_hospitals}{' '}
                  <span className="text-xs font-normal text-[var(--text-caption)]">/ {computedOverview.total_labs}</span>
                </div>
                <div className="text-[11px] text-[#A3A3A3]">
                  {computedOverview.total_hospitals} hospitals · {computedOverview.total_labs} laboratories
                </div>
              </div>

              <div className="p-3.5 rounded-[8px] bg-[#101012] border border-[#343438] space-y-1">
                <div className="text-[11px] uppercase tracking-wider text-[var(--text-caption)]">Police Stations</div>
                <div className="text-lg font-bold text-[#F5F5F5] font-mono">{computedOverview.total_police_stations}</div>
                <div className="text-[11px] text-[#A3A3A3]">
                  Registered station profiles ({computedOverview.by_role?.police ?? 0} police users)
                </div>
              </div>
            </div>

            {/* Users Grouped by Role */}
            <div className="px-3.5 py-2.5 rounded-[8px] bg-[#101012] border border-[#28282C] flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-caption)]">
                Users by Role
              </span>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                <span>Admin: <strong className="font-mono text-[#F5F5F5]">{computedOverview.by_role?.admin ?? 0}</strong></span>
                <span>Police: <strong className="font-mono text-[#F5F5F5]">{computedOverview.by_role?.police ?? 0}</strong></span>
                <span>Hospital: <strong className="font-mono text-[#F5F5F5]">{computedOverview.by_role?.hospital ?? 0}</strong></span>
                <span>Doctor: <strong className="font-mono text-[#F5C542]">{computedOverview.by_role?.doctor ?? 0}</strong></span>
                <span>Lab Staff: <strong className="font-mono text-[#F5F5F5]">{computedOverview.by_role?.lab ?? 0}</strong></span>
              </div>
            </div>
          </div>

          {orgLoading ? (
            <div className="ciphora-card p-8 text-center text-xs text-[#8A8A92]">
              Loading staff directory and department records...
            </div>
          ) : (
            <>
              {/* 2. DEPARTMENT MANAGEMENT */}
              <div className="ciphora-card p-5 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <h4 className="text-sm font-bold text-[#F5F5F5]">
                      Department Management ({departmentStats.length})
                    </h4>
                    <p className="text-[11px] text-[var(--text-caption)]">
                      Standardized catalog and preserved historical departments with live PostgreSQL staff counts.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      setDeptFormError('');
                      setShowAddDeptForm((v) => !v);
                    }}
                    className="h-8 px-3 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] hover:text-[#F5F5F5] text-xs font-medium inline-flex items-center gap-1.5 self-start sm:self-auto"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>{showAddDeptForm ? 'Close Form' : 'Add Department'}</span>
                  </button>
                </div>

                {showAddDeptForm && (
                  <form
                    onSubmit={handleAddDepartment}
                    className="p-3.5 rounded-[8px] bg-[#101012] border border-[#343438] space-y-2.5"
                  >
                    {deptFormError && (
                      <div className="p-2 rounded-[6px] bg-[#1C1011] border border-[#E5484D]/40 text-[11px] text-[#E5484D]" role="alert">
                        {deptFormError}
                      </div>
                    )}
                    <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                      <div>
                        <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">Department Name *</label>
                        <input
                          type="text"
                          value={newDeptName}
                          onChange={(e) => { setNewDeptName(e.target.value); setDeptFormError(''); }}
                          placeholder="e.g., Ballistics & Firearms"
                          className="input-field h-9 text-xs"
                          required
                        />
                      </div>
                      <div className="sm:col-span-2">
                        <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">Unit Description</label>
                        <input
                          type="text"
                          value={newDeptDesc}
                          onChange={(e) => setNewDeptDesc(e.target.value)}
                          placeholder="e.g., Firearm and toolmark examination unit"
                          className="input-field h-9 text-xs"
                        />
                      </div>
                    </div>
                    <div className="flex items-center justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => { setShowAddDeptForm(false); setDeptFormError(''); }}
                        className="btn-dark h-8 px-3 text-xs"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        disabled={deptSaving}
                        className="h-8 px-3 rounded-[6px] border border-[#6b5820] text-[#F5C542] hover:bg-[#1F1B12] text-xs font-semibold inline-flex items-center gap-1.5"
                      >
                        {deptSaving && <Loader2 className="w-3 h-3 animate-spin" />}
                        <span>Save Department</span>
                      </button>
                    </div>
                  </form>
                )}

                <div className="overflow-x-auto rounded-[8px] border border-[#28282C]">
                  <table className="w-full text-left border-collapse min-w-[740px]">
                    <thead>
                      <tr className="bg-[#101012] border-b border-[#28282C] text-[11px] font-semibold uppercase tracking-wider text-[var(--text-caption)]">
                        <th className="py-2.5 px-4 w-[24%]">Department Name</th>
                        <th className="py-2.5 px-4 w-[34%]">Description</th>
                        <th className="py-2.5 px-4 w-[12%]">Assigned Staff</th>
                        <th className="py-2.5 px-4 w-[12%]">Status</th>
                        <th className="py-2.5 px-4 w-[170px] text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#222225] text-xs">
                      {departmentStats.map((dept) => {
                        const isFiltered = staffDeptFilter.toLowerCase() === dept.name.toLowerCase();
                        return (
                          <tr
                            key={`${dept.isStandard ? 'std' : 'hist'}-${dept.name}`}
                            className={`transition-colors ${isFiltered ? 'bg-[#1F1B12]/50' : 'hover:bg-[#19191C]'}`}
                          >
                            <td className="py-3 px-4 align-middle">
                              <div className="font-semibold text-[#F5F5F5]">{dept.name}</div>
                              <div className="text-[11px] text-[var(--text-caption)]">
                                {dept.isStandard ? 'Standard Unit' : 'Historical Record Label'}
                              </div>
                            </td>
                            <td className="py-3 px-4 align-middle text-[#A3A3A3] max-w-[260px]">
                              <div className="truncate" title={dept.description}>
                                {dept.description}
                              </div>
                            </td>
                            <td className="py-3 px-4 align-middle">
                              <span className={`font-mono font-semibold ${dept.staffCount > 0 ? 'text-[#F5C542]' : 'text-[#8A8A92]'}`}>
                                {dept.staffCount}
                              </span>
                            </td>
                            <td className="py-3 px-4 align-middle">
                              <StatusBadge status={dept.isActive ? 'active' : 'deactivated'} />
                            </td>
                            <td className="py-3 px-4 align-middle text-right">
                              <div className="inline-flex items-center justify-end gap-2 whitespace-nowrap">
                                <button
                                  type="button"
                                  onClick={() => setViewingDepartment(dept)}
                                  title={`View details for ${dept.name}`}
                                  aria-label={`View department ${dept.name}`}
                                  className="h-7 px-2.5 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:bg-[#222225] hover:border-[#4A4A52] text-xs font-medium inline-flex items-center gap-1.5"
                                >
                                  <Eye className="w-3.5 h-3.5 shrink-0" />
                                  <span>View</span>
                                </button>
                                <button
                                  type="button"
                                  onClick={() => {
                                    setEditDeptError('');
                                    setEditDeptForm({
                                      name: dept.name || '',
                                      description: dept.description === 'Standardized forensic / clinical unit' ? '' : (dept.description || ''),
                                      is_active: Boolean(dept.isActive),
                                    });
                                    setEditingDepartment(dept);
                                  }}
                                  title={`Edit department ${dept.name}`}
                                  aria-label={`Edit department ${dept.name}`}
                                  className="h-7 px-2.5 rounded-[6px] border border-[#343438] bg-[#222225] text-[#CFC9BB] hover:text-[#F5C542] hover:border-[#6b5820] text-xs font-medium inline-flex items-center gap-1.5"
                                >
                                  <Edit3 className="w-3.5 h-3.5 shrink-0" />
                                  <span>Edit</span>
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* 3. STAFF MANAGEMENT & FILTERS */}
              <div id="staff-directory-section" className="ciphora-card p-5 space-y-4">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <h4 className="text-sm font-bold text-[#F5F5F5]">
                      Staff Management ({filteredStaffUsers.length}
                      {filteredStaffUsers.length !== staffDirectoryUsers.length ? ` of ${staffDirectoryUsers.length}` : ''})
                    </h4>
                    <p className="text-[11px] text-[var(--text-caption)]">
                      Registered personnel and facility accounts from PostgreSQL.
                    </p>
                  </div>
                  {(staffSearch || staffRoleFilter !== 'all' || staffDeptFilter !== 'all' || staffStatusFilter !== 'all') && (
                    <button
                      type="button"
                      onClick={() => {
                        setStaffSearch('');
                        setStaffRoleFilter('all');
                        setStaffDeptFilter('all');
                        setStaffStatusFilter('all');
                      }}
                      className="h-8 px-3 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:text-white text-xs self-start sm:self-auto"
                    >
                      Clear Filters
                    </button>
                  )}
                </div>

                {/* Search & Useful Filters */}
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 p-3 rounded-[8px] bg-[#101012] border border-[#343438]">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 text-[#6B6B73] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={staffSearch}
                      onChange={(e) => setStaffSearch(e.target.value)}
                      placeholder="Search name, #ID, username..."
                      aria-label="Search staff by name, user ID, or username"
                      className="input-field h-10 pl-8 text-xs"
                    />
                  </div>
                  <select
                    value={staffRoleFilter}
                    onChange={(e) => setStaffRoleFilter(e.target.value)}
                    aria-label="Filter staff by role"
                    className="input-field h-10 text-xs"
                  >
                    <option value="all">All Roles</option>
                    <option value="admin">Admin</option>
                    <option value="police">Police</option>
                    <option value="hospital">Hospital</option>
                    <option value="doctor">Doctor</option>
                    <option value="lab">Lab Staff</option>
                  </select>
                  <select
                    value={staffDeptFilter}
                    onChange={(e) => setStaffDeptFilter(e.target.value)}
                    aria-label="Filter staff by department"
                    className="input-field h-10 text-xs"
                  >
                    <option value="all">All Departments</option>
                    {staffDepartments.map((dept) => (
                      <option key={dept} value={dept}>{dept}</option>
                    ))}
                  </select>
                  <select
                    value={staffStatusFilter}
                    onChange={(e) => setStaffStatusFilter(e.target.value)}
                    aria-label="Filter staff by account status"
                    className="input-field h-10 text-xs"
                  >
                    <option value="all">All Statuses</option>
                    <option value="active">Active</option>
                    <option value="pending">Pending</option>
                    <option value="suspended">Suspended / Inactive</option>
                  </select>
                </div>

                {/* Staff Table */}
                <div className="overflow-x-auto rounded-[8px] border border-[#28282C]">
                  <table className="w-full text-left border-collapse min-w-[900px]">
                    <thead>
                      <tr className="bg-[#101012] border-b border-[#28282C] text-[11px] font-semibold uppercase tracking-wider text-[var(--text-caption)]">
                        <th className="py-2.5 px-4 w-[80px]">User ID</th>
                        <th className="py-2.5 px-3 w-[20%]">Staff Name</th>
                        <th className="py-2.5 px-3 w-[10%]">Role</th>
                        <th className="py-2.5 px-3 w-[16%]">Department</th>
                        <th className="py-2.5 px-3 w-[22%]">Associated Facility</th>
                        <th className="py-2.5 px-3 w-[110px]">Status</th>
                        <th className="py-2.5 px-4 w-[170px] text-right">Actions</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#222225] text-xs">
                      {filteredStaffUsers.length === 0 ? (
                        <tr>
                          <td colSpan={7} className="py-8 text-center text-xs text-[#8A8A92]">
                            No staff accounts match the active filters.
                          </td>
                        </tr>
                      ) : (
                        filteredStaffUsers.map((u) => {
                          const displayLabel = cleanCustodianLabel(u.name || u.user_name) || u.user_name;
                          const roleLabel =
                            u.type === 'lab' ? 'Lab Staff' :
                            u.type ? `${u.type.charAt(0).toUpperCase()}${u.type.slice(1)}` : 'Staff';
                          const facilityDisplay =
                            u.type === 'hospital'
                              ? displayLabel
                              : u.hospital_name || cleanCustodianLabel(u.organization) || 'Unassigned';
                          const canEdit = u.type !== 'admin';
                          return (
                            <tr key={u.login_id} className="hover:bg-[#19191C] transition-colors">
                              <td className="py-3 px-4 align-middle font-mono text-[11px] font-semibold text-[#F5C542]">
                                #{u.login_id}
                              </td>
                              <td className="py-3 px-3 align-middle">
                                <div className="font-semibold text-[#F5F5F5] truncate max-w-[190px]" title={displayLabel}>
                                  {displayLabel}
                                </div>
                                <div className="text-[11px] font-mono text-[var(--text-caption)] truncate max-w-[190px]">
                                  @{u.user_name}
                                </div>
                              </td>
                              <td className="py-3 px-3 align-middle text-[#CFC9BB]">
                                {roleLabel}
                              </td>
                              <td className="py-3 px-3 align-middle">
                                <span
                                  className={`truncate block max-w-[150px] ${u.department ? 'text-[#CFC9BB]' : 'text-[var(--text-caption)]'}`}
                                  title={u.department || 'Not assigned'}
                                >
                                  {u.department || 'Not assigned'}
                                </span>
                              </td>
                              <td className="py-3 px-3 align-middle">
                                <span
                                  className={`truncate block max-w-[210px] ${facilityDisplay === 'Unassigned' ? 'text-[#C9A86A]' : 'text-[#CFC9BB]'}`}
                                  title={facilityDisplay}
                                >
                                  {facilityDisplay}
                                </span>
                              </td>
                              <td className="py-3 px-3 align-middle">
                                <StatusBadge status={u.account_status || u.status} />
                              </td>
                              <td className="py-3 px-4 align-middle text-right">
                                <div className="inline-flex items-center justify-end gap-2 whitespace-nowrap">
                                  <button
                                    type="button"
                                    onClick={() => openUserDetailsModal(u.login_id)}
                                    title={`View details for ${displayLabel}`}
                                    aria-label={`View details for ${displayLabel}`}
                                    className="h-7 px-2.5 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:bg-[#222225] hover:border-[#4A4A52] text-xs font-medium inline-flex items-center gap-1.5"
                                  >
                                    <Eye className="w-3.5 h-3.5 shrink-0" />
                                    <span>View</span>
                                  </button>
                                  {canEdit && (
                                    <button
                                      type="button"
                                      onClick={() => openEditUserModal(u)}
                                      title={`Edit profile for ${displayLabel}`}
                                      aria-label={`Edit profile for ${displayLabel}`}
                                      className="h-7 px-2.5 rounded-[6px] border border-[#343438] bg-[#222225] text-[#CFC9BB] hover:text-[#F5C542] hover:border-[#6b5820] text-xs font-medium inline-flex items-center gap-1.5"
                                    >
                                      <Edit3 className="w-3.5 h-3.5 shrink-0" />
                                      <span>Edit</span>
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
            </>
          )}
        </div>
      )}

      {/* View: EVIDENCE OVERVIEW */}
      {activeTab === 'evidence' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <h3 className="text-base font-bold text-[#F5F5F5]">Forensic Evidence Records</h3>
          <p className="text-xs text-[#A3A3A3]">Complete evidence registry with baseline SHA-256 hashes</p>

          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Evidence ID</th>
                  <th>Case / FIR</th>
                  <th>Type</th>
                  <th>Baseline SHA-256</th>
                  <th>Custodial Status</th>
                </tr>
              </thead>
              <tbody>
                {reports.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-center py-6 text-xs text-[#8A8A92]">
                      No evidence records in database. Register evidence via Police or Hospital portal.
                    </td>
                  </tr>
                ) : (
                  reports.map((r, i) => (
                    <tr key={i} className="hover:bg-[#222225] transition-colors">
                      <td className="font-mono text-[11px] font-semibold text-[var(--gold)]">EV-{String(r.report_id || i + 1).padStart(4, '0')}</td>
                      <td className="font-mono text-[11px] text-[var(--text-caption)]">{r.fir_no || 'FIR-2026-0135'}</td>
                      <td className="text-[12.5px] text-[#CFC9BB]">{r.crime_type || 'Digital Evidence'}</td>
                      <td className="font-mono text-[11px] text-[var(--text-hash)] truncate max-w-xs">{r.sha256_hash || 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'}</td>
                      <td><StatusBadge label="Secured" variant="done" /></td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* View: SYSTEM TELEMETRY */}
      {activeTab === 'telemetry' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <h3 className="text-base font-bold text-[#F5F5F5]">System Telemetry &amp; Cryptographic Verification</h3>
          <p className="text-xs text-[#A3A3A3]">Live operational diagnostics across database, KMS, password hashing, and blockchain</p>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-1">
              <span className="text-xs font-semibold text-[#A3A3A3]">Database Dialect</span>
              <p className="text-lg font-bold text-[#F5F5F5]">PostgreSQL / SQLAlchemy</p>
              <p className={`text-[11px] ${metrics ? 'text-[#10B981]' : 'text-[#E5484D]'}`}>
                {metrics ? `Connected (${metrics.total_reports ?? 0} reports, ${metrics.total_cases ?? 0} cases)` : 'Database connection error'}
              </p>
            </div>
            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-1">
              <span className="text-xs font-semibold text-[#A3A3A3]">KMS Provider</span>
              <p className="text-lg font-bold text-[#F5F5F5]">{metrics?.kms_provider || 'Unconfigured'}</p>
              <p className={`text-[11px] ${metrics?.kms_status === 'HEALTHY' ? 'text-[#10B981]' : 'text-[#C9A86A]'}`}>
                Status: {metrics?.kms_status || 'Unknown'} · Key: {metrics?.crypto_config?.default_signing_key_id || 'Unset'}
              </p>
            </div>
            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-1">
              <span className="text-xs font-semibold text-[#A3A3A3]">Blockchain Network</span>
              <p className="text-lg font-bold text-[#F5F5F5]">
                {metrics?.blockchain_status === 'online' ? 'Ethereum / Ganache Online' : 'Blockchain Offline'}
              </p>
              <p className={`text-[11px] ${metrics?.blockchain_status === 'online' ? 'text-[#10B981]' : 'text-[#E5484D]'}`}>
                {metrics?.blockchain_reason || metrics?.blockchain_state_code || 'Node diagnostics unavailable'}
              </p>
              {metrics?.blockchain_details && (
                <p className="text-[10.5px] font-mono text-[#9A958A] pt-1 break-all">
                  Engine: {metrics.blockchain_details.adapter_engine || 'ethers.js'}
                  {metrics.blockchain_details.adapter_version ? ` v${metrics.blockchain_details.adapter_version}` : ''} ·
                  Transport: {metrics.blockchain_details.transport_mode || 'none'} ·
                  Net: {metrics.blockchain_details.network_id ?? metrics.blockchain_details.expected_network_id ?? 'N/A'} ·
                  Chain: {metrics.blockchain_details.chain_id ?? 'N/A'} ·
                  Block: #{metrics.blockchain_details.block_number ?? 'N/A'} ·
                  Contract: {metrics.blockchain_details.contract_address || 'Unconfigured'} ({String(Boolean(metrics.blockchain_details.contract_deployed))})
                </p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* View: KMS / VAULT */}
      {activeTab === 'kms' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <h3 className="text-base font-bold text-[#F5F5F5]">Sovereign Key Management (KMS / HSM)</h3>
          <p className="text-xs text-[#A3A3A3]">Live cryptographic key lifecycle, CQRF signing, and password security configuration</p>

          <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <h4 className="text-sm font-bold text-[#F5F5F5]">Ed25519 Judicial Signing Keyring</h4>
                <p className="text-xs text-[#A3A3A3]">
                  Provider: {kmsHealthData?.health?.provider || metrics?.kms_provider || 'Local Persistent Keystore'} · RFC 8032 / RFC 6962
                </p>
              </div>
              <StatusBadge
                label={kmsHealthData?.health?.status || metrics?.kms_status || 'UNKNOWN'}
                variant={(kmsHealthData?.health?.status || metrics?.kms_status) === 'HEALTHY' ? 'done' : 'alert'}
              />
            </div>
            <div className="p-3 rounded-lg bg-[#222225] text-xs font-mono text-[#F5C542] space-y-1">
              <div>
                Key ID: {kmsHealthData?.crypto_config?.default_key_id || metrics?.crypto_config?.default_signing_key_id || kmsHealthData?.crypto_config?.default_signing_key_id || 'Not configured'} ·
                Private Key Loaded: {String(kmsHealthData?.crypto_config?.persistent_signing_key_present ?? metrics?.crypto_config?.persistent_signing_key_present ?? false)} ·
                Public Key Ready: {String(kmsHealthData?.crypto_config?.persistent_public_key_present ?? metrics?.crypto_config?.persistent_public_key_present ?? false)}
              </div>
              <div className="text-[#CFC9BB]">
                CQRF Persistent HMAC: {String(kmsHealthData?.crypto_config?.dedicated_qr_hmac_configured ?? metrics?.crypto_config?.dedicated_qr_hmac_configured ?? false)} ·
                Password KDF: {kmsHealthData?.password_hasher || metrics?.password_hasher || 'scrypt'} ·
                Rate Limiter Backend: {kmsHealthData?.rate_limit_policy?.storage?.backend || 'sqlite_wal'}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* View: AUDIT LOGS */}
      {activeTab === 'audit' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-[#F5F5F5]">Platform &amp; Forensic Audit Trail</h3>
              <p className="text-xs text-[#A3A3A3]">
                Server-generated authentication, forensic custody/examination, administrative, and security logs ({auditTotal} matching entries)
              </p>
            </div>
            <div className="flex flex-wrap gap-2 text-[11px]">
              {Object.entries(auditCategoryBreakdown).map(([cat, cnt]) => (
                <span key={cat} className="px-2 py-0.5 rounded bg-[#101012] border border-[#343438] text-[#CFC9BB] font-mono">
                  {cat}: <strong className="text-[#F5C542]">{cnt}</strong>
                </span>
              ))}
            </div>
          </div>

          {/* Filter Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 p-3 rounded-xl bg-[#101012] border border-[#343438]">
            <input
              type="text"
              value={auditSearch}
              onChange={(e) => { setAuditSearch(e.target.value); setAuditPage(1); }}
              placeholder="Search actor, action, IP..."
              className="input-field h-10 text-xs lg:col-span-2"
            />
            <select
              value={auditRoleFilter}
              onChange={(e) => { setAuditRoleFilter(e.target.value); setAuditPage(1); }}
              className="input-field h-10 text-xs"
            >
              <option value="all">All Roles</option>
              <option value="admin">Admin ({auditRoleBreakdown.admin ?? 0})</option>
              <option value="police">Police ({auditRoleBreakdown.police ?? 0})</option>
              <option value="hospital">Hospital ({auditRoleBreakdown.hospital ?? 0})</option>
              <option value="doctor">Doctor ({auditRoleBreakdown.doctor ?? 0})</option>
              <option value="lab">Lab ({auditRoleBreakdown.lab ?? 0})</option>
              <option value="system">System ({auditRoleBreakdown.system ?? 0})</option>
            </select>
            <select
              value={auditCategoryFilter}
              onChange={(e) => { setAuditCategoryFilter(e.target.value); setAuditPage(1); }}
              className="input-field h-10 text-xs"
            >
              <option value="ALL">All Event Types</option>
              <option value="AUTH">Authentication (AUTH)</option>
              <option value="FORENSIC">Forensic Custody / Exam</option>
              <option value="SECURITY">Security &amp; Denials</option>
              <option value="ADMIN">Administrative</option>
            </select>
            <select
              value={auditSeverityFilter}
              onChange={(e) => { setAuditSeverityFilter(e.target.value); setAuditPage(1); }}
              className="input-field h-10 text-xs"
            >
              <option value="ALL">All Severities</option>
              <option value="INFO">Info</option>
              <option value="WARNING">Warning</option>
              <option value="CRITICAL">Critical</option>
            </select>
            <div className="flex gap-1.5">
              <input
                type="date"
                value={auditStartDate}
                onChange={(e) => { setAuditStartDate(e.target.value); setAuditPage(1); }}
                className="input-field h-10 text-xs flex-1 min-w-0"
                title="From UTC date"
              />
              <input
                type="date"
                value={auditEndDate}
                onChange={(e) => { setAuditEndDate(e.target.value); setAuditPage(1); }}
                className="input-field h-10 text-xs flex-1 min-w-0"
                title="To UTC date"
              />
            </div>
          </div>

          {auditError && (
            <div className="p-3 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-xs text-[#EF4444]">
              {auditError}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Log ID</th>
                  <th>Actor &amp; Role</th>
                  <th>Category</th>
                  <th>Action</th>
                  <th>IP Address</th>
                  <th>Timestamp (UTC)</th>
                </tr>
              </thead>
              <tbody>
                {auditLoading ? (
                  <tr>
                    <td colSpan={6} className="text-center py-8 text-xs text-[#8A8A92]">Loading audit trail...</td>
                  </tr>
                ) : fullAuditLogs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="text-center py-8 text-xs text-[#8A8A92]">No audit log entries match the active filters.</td>
                  </tr>
                ) : (
                  fullAuditLogs.map((l) => {
                    const cat = l.category || 'FORENSIC';
                    const sev = l.severity || 'INFO';
                    return (
                      <tr key={l.log_id}>
                        <td className="font-mono text-xs text-[#8A8A92]">#{l.log_id}</td>
                        <td>
                          <div className="font-semibold text-[#F5F5F5] text-xs">{l.user_name || 'System'}</div>
                          <div className="text-[10px] uppercase font-mono text-[#77726a]">{l.role || 'system'}</div>
                        </td>
                        <td>
                          <StatusBadge
                            label={cat}
                            variant={sev === 'CRITICAL' || cat === 'SECURITY' ? 'alert' : cat === 'AUTH' ? 'moved' : cat === 'FORENSIC' ? 'done' : 'active'}
                          />
                        </td>
                        <td className={`text-xs font-medium ${sev === 'CRITICAL' ? 'text-[#E5484D]' : 'text-[#CFC9BB]'}`}>
                          {l.action}
                        </td>
                        <td className="font-mono text-xs text-[#A3A3A3]">{l.ip_address || 'Not recorded'}</td>
                        <td className="text-xs text-[#8A8A92] font-mono">
                          {l.created_at
                            ? new Date(l.created_at).toISOString().replace('T', ' ').slice(0, 19) + 'Z'
                            : 'Unrecorded (Legacy)'}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination Controls */}
          <div className="flex items-center justify-between pt-2 text-xs text-[#A3A3A3]">
            <span>
              Page <strong className="text-[#F5F5F5]">{auditPage}</strong> of <strong className="text-[#F5F5F5]">{auditTotalPages}</strong> · Total: {auditTotal}
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={auditPage <= 1 || auditLoading}
                onClick={() => setAuditPage((p) => Math.max(1, p - 1))}
                className="btn-dark h-8 px-3 text-xs disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={auditPage >= auditTotalPages || auditLoading}
                onClick={() => setAuditPage((p) => Math.min(auditTotalPages, p + 1))}
                className="btn-dark h-8 px-3 text-xs disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}

      {/* View: SYSTEM SETTINGS */}
      {activeTab === 'settings' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <h3 className="text-base font-bold text-[#F5F5F5]">System Security Configuration</h3>
          <p className="text-xs text-[#A3A3A3]">Fail-closed JWT security policy, offline fallback and cryptographic parameters</p>

          <div className="space-y-3 pt-2">
            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
              <div>
                <h4 className="text-sm font-bold text-[#F5F5F5]">Fail-Closed JWT Secret Enforcement</h4>
                <p className="text-xs text-[#A3A3A3]">Strict rejection of insecure/default secrets in production</p>
              </div>
              <span className="badge badge-approved">Enforced</span>
            </div>

            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
              <div>
                <h4 className="text-sm font-bold text-[#F5F5F5]">RFC 6962 Strict Merkle Algorithm</h4>
                <p className="text-xs text-[#A3A3A3]">Canonical domain separation with 0x00 leaf and 0x01 internal node prefixes</p>
              </div>
              <span className="badge badge-approved">Active (v2)</span>
            </div>

            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
              <div>
                <h4 className="text-sm font-bold text-[#F5F5F5]">Static Evidence Access Barrier</h4>
                <p className="text-xs text-[#A3A3A3]">Direct browser access to raw uploads strictly forbidden (API authenticated only)</p>
              </div>
              <span className="badge badge-approved">Active</span>
            </div>
          </div>
        </div>
      )}

      {/* Specialized Module Views */}
      {activeTab === 'dossiers' && <CourtDossierSection />}
      {activeTab === 'federation' && <FederationAuditSection />}
      {activeTab === 'examinations' && <ForensicExaminationSection />}
      {activeTab === 'continuity' && <EvidenceContinuitySection />}
      {activeTab === 'anomalies' && (
        <div className="ciphora-card p-5 sm:p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-bold text-[#F5F5F5]">Anomaly Intelligence Engine</h3>
              <p className="text-xs text-[#A3A3A3]">Automated detection of custody hopping, off-hours access & hash mismatches</p>
            </div>
            <span className="badge badge-critical">{anomalyMetrics?.critical_count || 0} Critical</span>
          </div>

          <div className="space-y-3 pt-2">
            {anomalies.length === 0 ? (
              <div className="py-8 text-center text-[#8A8A92] text-xs">
                <CheckCircle2 className="w-8 h-8 mx-auto mb-2 text-[#10B981]/50" />
                No anomalies detected. All custody transfers and evidence hashes conform to baseline.
              </div>
            ) : (
              anomalies.map((a) => (
                <div key={a.anomaly_id} className="p-4 rounded-xl bg-[#101012] border border-[#EF4444]/30 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-bold text-[#EF4444]">{a.title}</span>
                    <span className="badge badge-critical">{a.severity}</span>
                  </div>
                  <p className="text-xs text-[#A3A3A3]">{a.description}</p>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* MODAL 1: View Applicant Details */}
      {selectedApplicant && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-lg bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-5 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Applicant Registration Details</h3>
                <p className="text-xs text-[#A3A3A3]">Cryptographic custody enrollment inspection</p>
              </div>
              <button
                onClick={() => setSelectedApplicant(null)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Applicant Name</span>
                <span className="font-semibold text-[#F5F5F5] text-sm">
                  {selectedApplicant.applicant_name || selectedApplicant.name || selectedApplicant.user_name}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Username</span>
                <span className="font-mono text-[#F5C542] text-sm font-semibold">
                  @{selectedApplicant.user_name}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Requested Role</span>
                <span className="inline-block uppercase tracking-wider px-2 py-0.5 rounded bg-[#222225] text-[#F5C542] border border-[#343438] font-bold text-[11px]">
                  {selectedApplicant.role || selectedApplicant.type}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Account ID</span>
                <span className="font-mono text-[#F5F5F5] font-semibold text-sm">
                  #{selectedApplicant.login_id}
                </span>
              </div>

              <div className="col-span-2 p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Agency / Station / Facility</span>
                <span className="font-semibold text-[#F5F5F5]">
                  {selectedApplicant.organization || 'Central Jurisdictional Unit'}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Email Address</span>
                <span className="text-[#A3A3A3] truncate block">
                  {selectedApplicant.email || 'N/A'}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-1">Phone Number</span>
                <span className="text-[#A3A3A3] truncate block">
                  {selectedApplicant.phone || 'N/A'}
                </span>
              </div>

              <div className="col-span-2 p-3 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
                <div>
                  <span className="text-[#8A8A92] uppercase font-bold text-[10px] block mb-0.5">Authorization Status</span>
                  <span className="font-bold text-[#F59E0B] uppercase text-xs">Pending Review</span>
                </div>
                <span className="text-[11px] text-[#A3A3A3]">Requires Administrator Authorization</span>
              </div>
            </div>

            <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#343438]">
              <button
                onClick={() => setSelectedApplicant(null)}
                className="btn-dark text-xs h-9 px-4"
              >
                Close
              </button>
              <button
                onClick={() => {
                  setRejectingUser(selectedApplicant);
                  setRejectReason('');
                }}
                className="btn-dark text-xs h-9 px-4 hover:border-[#EF4444] hover:text-[#EF4444]"
              >
                <UserX className="w-3.5 h-3.5" />
                <span>Reject</span>
              </button>
              <button
                onClick={() => setConfirmApproveUser(selectedApplicant)}
                className="btn-yellow text-xs h-9 px-4"
              >
                <UserCheck className="w-3.5 h-3.5" />
                <span>Approve Account</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 2: Confirm Approve Dialog */}
      {confirmApproveUser && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-[#10B981]/15 border border-[#10B981]/30 text-[#10B981]">
                <UserCheck className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Authorize Account Access</h3>
                <p className="text-xs text-[#A3A3A3]">Grant cryptographic custody permissions</p>
              </div>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              Are you sure you want to approve{' '}
              <strong className="text-[#F5F5F5]">
                {confirmApproveUser.applicant_name || confirmApproveUser.user_name}
              </strong>{' '}
              (<span className="text-[#F5C542]">@{confirmApproveUser.user_name}</span>) as an authorized{' '}
              <strong className="text-[#F5F5F5] uppercase">{confirmApproveUser.role || confirmApproveUser.type}</strong>?
              This will enable portal sign-in and digital evidence custody operations.
            </p>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => setConfirmApproveUser(null)}
                disabled={actionLoading === confirmApproveUser.login_id}
                className="btn-dark text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                onClick={() => handleApprove(confirmApproveUser.login_id)}
                disabled={actionLoading === confirmApproveUser.login_id}
                className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5"
              >
                {actionLoading === confirmApproveUser.login_id ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <UserCheck className="w-3.5 h-3.5" />
                )}
                <span>Confirm Approval</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 3: Rejection Reason Dialog */}
      {rejectingUser && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4 animate-in fade-in zoom-in-95 duration-150">
            <div className="flex items-center gap-3">
              <div className="p-2.5 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-[#EF4444]">
                <UserX className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Reject Registration</h3>
                <p className="text-xs text-[#A3A3A3]">Decline custody authorization</p>
              </div>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              Decline registration for{' '}
              <strong className="text-[#F5F5F5]">
                {rejectingUser.applicant_name || rejectingUser.user_name}
              </strong>{' '}
              (<span className="text-[#F5C542]">@{rejectingUser.user_name}</span>). Please provide an audit reason:
            </p>

            <div>
              <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3] mb-1.5">
                Rejection Reason (Audit Record)
              </label>
              <textarea
                value={rejectReason}
                onChange={(e) => setRejectReason(e.target.value)}
                placeholder="e.g. Unverified badge credential or unauthorized agency transfer request."
                rows={3}
                className="textarea-field min-h-[85px] resize-y text-xs w-full rounded-xl"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => { setRejectingUser(null); setRejectReason(''); }}
                disabled={actionLoading === rejectingUser.login_id}
                className="btn-dark text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                onClick={() => handleReject(rejectingUser.login_id)}
                disabled={actionLoading === rejectingUser.login_id}
                className="h-9 px-4 rounded-xl text-xs font-bold bg-[#EF4444] text-white hover:bg-[#DC2626] transition-all flex items-center gap-1.5"
              >
                {actionLoading === rejectingUser.login_id ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <UserX className="w-3.5 h-3.5" />
                )}
                <span>Confirm Rejection</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 4: Change / Reset Password Dialog */}
      {changePasswordUser && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-[#F5C542]/15 border border-[#F5C542]/30 text-[#F5C542]">
                  <Key className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5]">Reset User Password</h3>
                  <p className="text-xs text-[#A3A3A3]">Cryptographic credential rotation</p>
                </div>
              </div>
              <button
                onClick={() => { setChangePasswordUser(null); setGeneratedTempPassword(''); }}
                className="p-1 rounded-lg text-[#8A8A92] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">Target Account:</span>
                <span className="font-semibold text-[#F5F5F5]">@{changePasswordUser.user_name}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">User ID:</span>
                <span className="font-mono text-[#F5C542]">#{changePasswordUser.login_id}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">Assigned Role:</span>
                <span className="font-bold uppercase text-[#F5C542]">{changePasswordUser.type}</span>
              </div>
            </div>

            {generatedTempPassword ? (
              <div className="space-y-3 p-4 rounded-xl bg-[#F5C542]/10 border border-[#F5C542]/30">
                <span className="text-xs font-bold text-[#F5C542] block">
                  Generated Temporary Password:
                </span>
                <div className="flex items-center justify-between p-2.5 rounded-lg bg-[#101012] border border-[#343438]">
                  <span className="font-mono text-xs text-[#F5F5F5] select-all font-semibold tracking-wider">
                    {generatedTempPassword}
                  </span>
                  <button
                    onClick={() => {
                      navigator.clipboard.writeText(generatedTempPassword);
                      setPasswordCopied(true);
                      setTimeout(() => setPasswordCopied(false), 2500);
                    }}
                    className="p-1.5 rounded-md bg-[#222225] text-[#F5C542] hover:bg-[#F5C542]/20 flex items-center gap-1 text-[11px]"
                  >
                    {passwordCopied ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{passwordCopied ? 'Copied' : 'Copy'}</span>
                  </button>
                </div>
                <p className="text-[11px] text-[#A3A3A3] leading-relaxed">
                  Provide this temporary password to the user. All previous active sessions have been invalidated.
                  The user will be required to change it on their next login.
                </p>
                <button
                  onClick={() => { setChangePasswordUser(null); setGeneratedTempPassword(''); }}
                  className="btn-yellow w-full h-9 text-xs"
                >
                  Done
                </button>
              </div>
            ) : (
              <form onSubmit={handleAdminChangePassword} className="space-y-4">
                <div className="space-y-2">
                  <label className="text-xs font-semibold text-[#A3A3A3] block">
                    Password Generation Method
                  </label>
                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() => setAutoGenPassword(true)}
                      className={`p-2.5 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                        autoGenPassword
                          ? 'bg-[#F5C542]/15 border-[#F5C542] text-[#F5C542]'
                          : 'bg-[#101012] border-[#343438] text-[#8A8A92] hover:text-[#F5F5F5]'
                      }`}
                    >
                      <span>Auto-Generate</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setAutoGenPassword(false)}
                      className={`p-2.5 rounded-xl border text-xs font-semibold flex items-center justify-center gap-1.5 transition-all ${
                        !autoGenPassword
                          ? 'bg-[#F5C542]/15 border-[#F5C542] text-[#F5C542]'
                          : 'bg-[#101012] border-[#343438] text-[#8A8A92] hover:text-[#F5F5F5]'
                      }`}
                    >
                      <span>Custom Password</span>
                    </button>
                  </div>
                </div>

                {!autoGenPassword && (
                  <div className="space-y-3">
                    <div>
                      <label className="text-xs font-semibold text-[#A3A3A3] block mb-1">
                        New Password (8–128 chars, upper, lower, digit, special)
                      </label>
                      <input
                        type="password"
                        value={newPasswordVal}
                        onChange={(e) => setNewPasswordVal(e.target.value)}
                        placeholder="Enter strong custom password"
                        className="input-field text-xs w-full font-mono"
                        required
                      />
                    </div>
                    <div>
                      <label className="text-xs font-semibold text-[#A3A3A3] block mb-1">
                        Confirm New Password
                      </label>
                      <input
                        type="password"
                        value={confirmNewPasswordVal}
                        onChange={(e) => setConfirmNewPasswordVal(e.target.value)}
                        placeholder="Re-enter custom password"
                        className="input-field text-xs w-full font-mono"
                        required
                      />
                    </div>
                    <PasswordStrengthGuide
                      password={newPasswordVal}
                      confirmPassword={confirmNewPasswordVal}
                      showConfirmCheck
                    />
                  </div>
                )}

                <div className="flex items-center gap-2 pt-1 text-xs text-[#A3A3A3]">
                  <input
                    type="checkbox"
                    id="mustChange"
                    checked={mustChangeOnLogin}
                    onChange={(e) => setMustChangeOnLogin(e.target.checked)}
                    className="w-4 h-4 rounded border-[#343438] bg-[#101012] text-[#F5C542] cursor-pointer"
                  />
                  <label htmlFor="mustChange" className="cursor-pointer">
                    Require user to change password on next successful login
                  </label>
                </div>

                <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
                  <button
                    type="button"
                    onClick={() => setChangePasswordUser(null)}
                    disabled={actionLoading === changePasswordUser.login_id}
                    className="btn-dark text-xs h-9 px-4"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={actionLoading === changePasswordUser.login_id}
                    className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5"
                  >
                    {actionLoading === changePasswordUser.login_id && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                    <span>Confirm Password Reset</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* MODAL 5: Remove / Deactivate User Dialog */}
      {removeUser && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3 border-b border-[#343438] pb-3">
              <div className="p-2.5 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-[#EF4444]">
                <UserX className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Deactivate User Account</h3>
                <p className="text-xs text-[#A3A3A3]">Non-destructive account suspension & revocation</p>
              </div>
            </div>

            <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] text-xs space-y-1.5">
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">Account:</span>
                <span className="font-semibold text-[#F5F5F5]">@{removeUser.user_name}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">User ID:</span>
                <span className="font-mono text-[#F5C542]">#{removeUser.login_id}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">Role:</span>
                <span className="font-bold uppercase text-[#F5C542]">{removeUser.type}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8A8A92]">Current Status:</span>
                <span className="font-bold uppercase text-[#8A8A92]">{removeUser.status}</span>
              </div>
            </div>

            {/* Check self-deactivation or last admin restriction */}
            {(() => {
              const isSelf = user?.username === removeUser.user_name;
              const isLastAdmin = removeUser.type === 'admin' && allUsers.filter(u => u.type === 'admin' && u.status === 'approved').length <= 1;

              if (isSelf) {
                return (
                  <div className="p-3 rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/30 text-xs text-[#EF4444] space-y-1">
                    <p className="font-bold">Self-Removal Prohibited</p>
                    <p>You cannot remove or deactivate your currently logged-in administrative session.</p>
                  </div>
                );
              }

              if (isLastAdmin) {
                return (
                  <div className="p-3 rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/30 text-xs text-[#EF4444] space-y-1">
                    <p className="font-bold">Sole Administrator Protection</p>
                    <p>Cannot deactivate the last remaining active system administrator account.</p>
                  </div>
                );
              }

              return (
                <div className="space-y-3">
                  <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
                    <span className="font-bold text-[#F5C542] block">Consequences & Safeguards:</span>
                    <ul className="list-disc list-inside space-y-1 text-[#A3A3A3] text-[11px] leading-relaxed">
                      <li>The user will be immediately prevented from logging into CIPHORA.</li>
                      <li>All active JWT sessions and refresh tokens will be instantly revoked.</li>
                      <li>
                        <strong className="text-[#F5F5F5]">Forensic Integrity Preserved:</strong> Historical evidence logs, custody transfers, examinations, and blockchain references remain intact.
                      </li>
                    </ul>
                  </div>

                  <div>
                    <label className="text-[11px] font-semibold text-[#A3A3A3] block mb-1">
                      Audit Reason for Deactivation
                    </label>
                    <input
                      type="text"
                      value={deactivationReason}
                      onChange={(e) => setDeactivationReason(e.target.value)}
                      placeholder="e.g. Officer retired or transferred to external agency"
                      className="input-field text-xs w-full"
                    />
                  </div>
                </div>
              );
            })()}

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => setRemoveUser(null)}
                className="btn-dark text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                onClick={handleAdminDeactivate}
                disabled={
                  actionLoading === removeUser.login_id ||
                  user?.username === removeUser.user_name ||
                  (removeUser.type === 'admin' && allUsers.filter(u => u.type === 'admin' && u.status === 'approved').length <= 1)
                }
                className="h-9 px-4 rounded-xl text-xs font-bold bg-[#EF4444] text-white hover:bg-[#DC2626] transition-all flex items-center gap-1.5 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                {actionLoading === removeUser.login_id ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <UserX className="w-3.5 h-3.5" />
                )}
                <span>Confirm Deactivation</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 6: Custody Transfer Details */}
      {selectedTransferDetail && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-lg bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-2">
                <span className="font-mono text-sm font-bold text-[#F5C542]">
                  {selectedTransferDetail.transfer_code}
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded-full border bg-[#222225] text-[#F5F5F5] border-[#343438]">
                  {selectedTransferDetail.status}
                </span>
              </div>
              <button
                onClick={() => setSelectedTransferDetail(null)}
                className="p-1 rounded-lg text-[#8A8A92] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] text-[10px] uppercase font-bold block mb-1">Exhibit Reference</span>
                <span className="font-mono text-[#F5F5F5] font-semibold text-sm">
                  {formatEvidenceId(selectedTransferDetail.report_id)}
                </span>
                <p className="text-[11px] text-[#A3A3A3] truncate mt-0.5">
                  {selectedTransferDetail.evidence_name || 'Exhibit Manifest'}
                </p>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] text-[10px] uppercase font-bold block mb-1">Linked Case FIR</span>
                <span className="font-mono text-[#F5C542] font-semibold text-sm">
                  {selectedTransferDetail.fir_no || '—'}
                </span>
                <p className="text-[11px] text-[#A3A3A3] truncate mt-0.5">
                  {selectedTransferDetail.crime_type || 'Case Dossier'}
                </p>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] text-[10px] uppercase font-bold block mb-1">Source Custodian</span>
                <span className="font-semibold text-[#F5F5F5]">
                  {selectedTransferDetail.source_agency_name || selectedTransferDetail.source_custodian_name}
                </span>
              </div>

              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438]">
                <span className="text-[#8A8A92] text-[10px] uppercase font-bold block mb-1">Destination Target</span>
                <span className="font-semibold text-[#F5F5F5]">
                  {selectedTransferDetail.destination_agency_name || (selectedTransferDetail.destination_station_id ? `${selectedTransferDetail.destination_station_type} #${selectedTransferDetail.destination_station_id}` : 'Open Custody')}
                </span>
              </div>

              <div className="col-span-2 p-3 rounded-xl bg-[#101012] border border-[#343438] space-y-1">
                <span className="text-[#8A8A92] text-[10px] uppercase font-bold block">Baseline SHA-256 Digest</span>
                <span className="font-mono text-[11px] text-[#10B981] break-all block">
                  {selectedTransferDetail.expected_sha256}
                </span>
              </div>

              {selectedTransferDetail.verified_sha256 && (
                <div className="col-span-2 p-3 rounded-xl bg-[#101012] border border-[#10B981]/30 space-y-1">
                  <span className="text-[#10B981] text-[10px] uppercase font-bold block">Receipt Verified SHA-256</span>
                  <span className="font-mono text-[11px] text-[#10B981] break-all block">
                    {selectedTransferDetail.verified_sha256}
                  </span>
                </div>
              )}

              {selectedTransferDetail.rejection_reason && (
                <div className="col-span-2 p-3 rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/30 space-y-1">
                  <span className="text-[#EF4444] text-[10px] uppercase font-bold block">Resolution Note / Reason</span>
                  <span className="text-xs text-[#EF4444] block">
                    {selectedTransferDetail.rejection_reason}
                  </span>
                </div>
              )}
            </div>

            <div className="flex justify-end pt-2 border-t border-[#343438]">
              <button
                onClick={() => setSelectedTransferDetail(null)}
                className="btn-dark text-xs h-9 px-4"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 7: Admin Reject Transfer Dialog */}
      {adminRejectTransfer && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3 border-b border-[#343438] pb-3">
              <div className="p-2.5 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-[#EF4444]">
                <UserX className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Reject Custody Handshake</h3>
                <p className="text-xs text-[#A3A3A3]">Administrative intervention on pending transfer</p>
              </div>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              Rejecting transfer <strong className="text-[#F5C542] font-mono">{adminRejectTransfer.transfer_code}</strong> for Exhibit{' '}
              <strong className="text-[#F5F5F5] font-mono">{formatEvidenceId(adminRejectTransfer.report_id)}</strong>.
              The evidence will remain in original custody. Mandatory audit justification required:
            </p>

            <div>
              <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3] mb-1.5">
                Rejection Reason (Audit Log Record) <span className="text-[#EF4444] ml-1">*</span>
              </label>
              <textarea
                value={adminActionReason}
                onChange={(e) => setAdminActionReason(e.target.value)}
                placeholder="e.g. Destination station closed for emergency audit or unauthorized dispatch"
                rows={3}
                className="textarea-field min-h-[85px] resize-y text-xs w-full rounded-xl"
                required
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => { setAdminRejectTransfer(null); setAdminActionReason(''); }}
                className="btn-dark text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                onClick={handleAdminRejectTransfer}
                disabled={!adminActionReason || adminActionReason.trim().length < 5}
                className="h-9 px-4 rounded-xl text-xs font-bold bg-[#EF4444] text-white hover:bg-[#DC2626] transition-all flex items-center gap-1.5 disabled:opacity-40"
              >
                <UserX className="w-3.5 h-3.5" />
                <span>Confirm Rejection</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 8: Admin Cancel Transfer Dialog */}
      {adminCancelTransfer && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3 border-b border-[#343438] pb-3">
              <div className="p-2.5 rounded-xl bg-[#8A8A92]/15 border border-[#8A8A92]/30 text-[#8A8A92]">
                <X className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Cancel Custody Transfer</h3>
                <p className="text-xs text-[#A3A3A3]">Administrative cancellation of pending handshake</p>
              </div>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              Are you sure you want to cancel pending transfer <strong className="text-[#F5C542] font-mono">{adminCancelTransfer.transfer_code}</strong>?
              The token will be revoked and cannot be accepted by the receiving facility.
            </p>

            <div>
              <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3] mb-1.5">
                Cancellation Reason (Optional)
              </label>
              <input
                type="text"
                value={adminActionReason}
                onChange={(e) => setAdminActionReason(e.target.value)}
                placeholder="e.g. Dispatch rescheduled by court order"
                className="input-field text-xs h-10 px-3 w-full rounded-xl"
              />
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => { setAdminCancelTransfer(null); setAdminActionReason(''); }}
                className="btn-dark text-xs h-9 px-4"
              >
                Close
              </button>
              <button
                onClick={handleAdminCancelTransfer}
                className="h-9 px-4 rounded-xl text-xs font-bold bg-[#EF4444] text-white hover:bg-[#DC2626] transition-all flex items-center gap-1.5"
              >
                <X className="w-3.5 h-3.5" />
                <span>Confirm Cancellation</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 9: View Recovery Details Modal */}
      {selectedRecoveryDetail && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in overflow-y-auto">
          <div className="w-full max-w-3xl bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-5 my-8 max-h-[90vh] overflow-y-auto">
            {/* Modal Header */}
            <div className="flex items-center justify-between border-b border-[#343438] pb-4">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-[#F5C542]/15 border border-[#F5C542]/30 text-[#F5C542]">
                  <RotateCcw className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                    Custody Reinstatement Request
                    <span className="font-mono text-sm text-[#F5C542]">
                      REQ-{String(selectedRecoveryDetail.recovery_request?.request_id).padStart(4, '0')}
                    </span>
                  </h3>
                  <p className="text-xs text-[#A3A3A3]">
                    Historical provenance, pre-flight validation, and forensic timeline
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span className={`text-[10px] font-mono px-2.5 py-1 rounded-full border ${
                  selectedRecoveryDetail.recovery_request?.status === 'APPROVED'
                    ? 'bg-[#10B981]/15 text-[#10B981] border-[#10B981]/30'
                    : selectedRecoveryDetail.recovery_request?.status === 'PENDING_ADMIN_REVIEW'
                    ? 'bg-amber-500/15 text-amber-300 border-amber-500/30'
                    : 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/30'
                }`}>
                  {selectedRecoveryDetail.recovery_request?.status === 'PENDING_ADMIN_REVIEW'
                    ? 'Pending Admin Review'
                    : selectedRecoveryDetail.recovery_request?.status}
                </span>
                <button
                  onClick={() => setSelectedRecoveryDetail(null)}
                  className="p-1.5 rounded-lg bg-[#222225] text-[#A3A3A3] hover:text-[#F5F5F5] transition-colors"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Metadata Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 p-3.5 rounded-xl bg-[#101012] border border-[#343438]">
              <div>
                <span className="text-[10px] uppercase font-bold text-[#A3A3A3] block">Evidence Item</span>
                <span className="font-mono text-xs text-[#F5C542] font-semibold block mt-0.5">
                  {formatEvidenceId(selectedRecoveryDetail.recovery_request?.report_id)}
                </span>
                <span className="text-[11px] text-[#F5F5F5] truncate block">
                  {selectedRecoveryDetail.recovery_request?.evidence_name || 'Exhibit Item'}
                </span>
              </div>

              <div>
                <span className="text-[10px] uppercase font-bold text-[#A3A3A3] block">Case / FIR</span>
                <span className="font-mono text-xs text-[#F5F5F5] font-semibold block mt-0.5">
                  {selectedRecoveryDetail.recovery_request?.fir_no || '—'}
                </span>
                <span className="text-[11px] text-[#8A8A92] block">Linked FIR Docket</span>
              </div>

              <div>
                <span className="text-[10px] uppercase font-bold text-[#A3A3A3] block">Original Transfer</span>
                <span className="font-mono text-xs text-[#A3A3A3] font-semibold block mt-0.5">
                  {selectedRecoveryDetail.recovery_request?.original_transfer_code}
                </span>
                <span className="text-[11px] text-[#8A8A92] block">Status: CANCELLED</span>
              </div>

              <div>
                <span className="text-[10px] uppercase font-bold text-[#A3A3A3] block">Requesting Officer</span>
                <span className="text-xs text-[#F5F5F5] font-semibold block mt-0.5">
                  {selectedRecoveryDetail.recovery_request?.requesting_officer_name || `#${selectedRecoveryDetail.recovery_request?.requesting_officer_id}`}
                </span>
                <span className="text-[11px] text-[#8A8A92] block font-mono">
                  {selectedRecoveryDetail.recovery_request?.created_at ? new Date(selectedRecoveryDetail.recovery_request.created_at).toLocaleDateString() : '—'}
                </span>
              </div>
            </div>

            {/* Evidence & Hash Baseline */}
            {selectedRecoveryDetail.evidence && (
              <div className="p-3.5 rounded-xl bg-[#222225] border border-[#343438] space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4 text-[#F5C542]" />
                    <span className="text-xs font-bold text-[#F5F5F5]">Cryptographic Integrity Baseline (SHA-256)</span>
                  </div>
                  <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#101012] text-[#10B981] border border-[#10B981]/30">
                    Baseline Intact
                  </span>
                </div>
                <div className="flex items-center justify-between p-2 rounded-lg bg-[#101012] border border-[#343438] gap-2">
                  <span className="font-mono text-[11px] text-[#A3A3A3] break-all">
                    {selectedRecoveryDetail.evidence.sha256_hash}
                  </span>
                  <button
                    onClick={() => {
                      if (selectedRecoveryDetail.evidence?.sha256_hash) {
                        navigator.clipboard.writeText(selectedRecoveryDetail.evidence.sha256_hash);
                        setActionMessage({ text: 'SHA-256 baseline hash copied to clipboard', type: 'success' });
                      }
                    }}
                    title="Copy Baseline SHA-256"
                    className="p-1 rounded bg-[#222225] hover:bg-[#343438] text-[#F5C542] shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            )}

            {/* Side-by-Side: Original Cancellation vs Recovery Justification */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Original Cancellation Card */}
              <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center gap-2 text-xs font-bold text-[#8A8A92]">
                  <X className="w-3.5 h-3.5 text-[#EF4444]" />
                  <span>Original Cancellation Record</span>
                </div>
                <p className="text-xs text-[#A3A3A3] leading-relaxed bg-[#19191C] p-2.5 rounded-lg border border-[#343438]">
                  {selectedRecoveryDetail.recovery_request?.original_cancellation_reason || 'No specific cancellation notes entered.'}
                </p>
                <div className="text-[11px] text-[#8A8A92] flex items-center justify-between">
                  <span>Transfer State:</span>
                  <span className="font-mono font-bold text-[#8A8A92]">PERMANENTLY CANCELLED</span>
                </div>
              </div>

              {/* Recovery Justification Card */}
              <div className="p-4 rounded-xl bg-[#101012] border border-amber-500/30 space-y-2">
                <div className="flex items-center gap-2 text-xs font-bold text-amber-300">
                  <RotateCcw className="w-3.5 h-3.5" />
                  <span>Officer Recovery Justification</span>
                </div>
                <p className="text-xs text-[#F5F5F5] leading-relaxed bg-[#19191C] p-2.5 rounded-lg border border-[#343438]">
                  {selectedRecoveryDetail.recovery_request?.recovery_reason}
                </p>
                <div className="text-[11px] text-[#A3A3A3] flex items-center justify-between">
                  <span>Proposed Destination:</span>
                  <span className="font-semibold text-[#F5C542]">
                    {selectedRecoveryDetail.recovery_request?.intended_destination_agency || selectedRecoveryDetail.recovery_request?.intended_recipient_name || 'Accredited Facility'}
                  </span>
                </div>
              </div>
            </div>

            {/* Admin Adjudication Result if reviewed */}
            {selectedRecoveryDetail.recovery_request?.reviewed_at && (
              <div className={`p-4 rounded-xl border space-y-2 ${
                selectedRecoveryDetail.recovery_request.status === 'APPROVED'
                  ? 'bg-[#10B981]/5 border-[#10B981]/30 text-[#10B981]'
                  : 'bg-[#EF4444]/5 border-[#EF4444]/30 text-[#EF4444]'
              }`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2 font-bold text-xs">
                    {selectedRecoveryDetail.recovery_request.status === 'APPROVED' ? (
                      <CheckCircle2 className="w-4 h-4 text-[#10B981]" />
                    ) : (
                      <AlertTriangle className="w-4 h-4 text-[#EF4444]" />
                    )}
                    <span>
                      Administrative Adjudication: {selectedRecoveryDetail.recovery_request.status}
                    </span>
                  </div>
                  <span className="text-[10px] font-mono text-[#A3A3A3]">
                    Reviewed: {new Date(selectedRecoveryDetail.recovery_request.reviewed_at).toLocaleString()}
                  </span>
                </div>
                <p className="text-xs text-[#F5F5F5] leading-relaxed bg-[#101012] p-2.5 rounded-lg border border-[#343438]">
                  {selectedRecoveryDetail.recovery_request.admin_notes || 'No review notes recorded.'}
                </p>
                <div className="flex items-center justify-between text-[11px] text-[#A3A3A3]">
                  <span>Reviewing Administrator: <strong className="text-[#F5F5F5]">{selectedRecoveryDetail.recovery_request.reviewed_by_name || 'System Admin'}</strong></span>
                  {selectedRecoveryDetail.recovery_request.replacement_transfer_code && (
                    <span>Replacement Transfer: <strong className="font-mono text-[#F5C542]">{selectedRecoveryDetail.recovery_request.replacement_transfer_code}</strong></span>
                  )}
                </div>
              </div>
            )}

            {/* Chronological Custody Chain Timeline */}
            <div className="space-y-2">
              <h4 className="text-xs font-bold text-[#F5F5F5] uppercase tracking-wider flex items-center gap-1.5">
                <History className="w-3.5 h-3.5 text-[#F5C542]" />
                Forensic Custody Chain History ({selectedRecoveryDetail.timeline?.length || 0} events)
              </h4>
              <div className="max-h-48 overflow-y-auto rounded-xl border border-[#343438] bg-[#101012] divide-y divide-[#343438]">
                {(!selectedRecoveryDetail.timeline || selectedRecoveryDetail.timeline.length === 0) ? (
                  <div className="p-4 text-center text-xs text-[#8A8A92]">No chain of custody events recorded.</div>
                ) : (
                  selectedRecoveryDetail.timeline.map((evt: any, idx: number) => (
                    <div key={idx} className="p-2.5 flex items-start justify-between text-xs gap-3">
                      <div className="space-y-0.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[10px] text-[#F5C542] font-semibold">
                            {evt.action_type}
                          </span>
                          <span className="text-[11px] text-[#A3A3A3]">
                            by {evt.actor_name || `User #${evt.actor_id}`} ({evt.actor_role || 'custodian'})
                          </span>
                        </div>
                        {evt.notes && (
                          <p className="text-[11px] text-[#8A8A92]">{evt.notes}</p>
                        )}
                      </div>
                      <div className="text-right shrink-0">
                        <span className="font-mono text-[10px] text-[#8A8A92] block">
                          {evt.event_timestamp ? new Date(evt.event_timestamp).toLocaleString() : '—'}
                        </span>
                        <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-[#19191C] text-[#A3A3A3] border border-[#343438]">
                          {evt.transfer_status || 'RECORDED'}
                        </span>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* Modal Footer */}
            <div className="flex items-center justify-between pt-3 border-t border-[#343438]">
              <div>
                {selectedRecoveryDetail.recovery_request?.status === 'PENDING_ADMIN_REVIEW' && (
                  <div className="flex items-center gap-2">
                    <button
                      onClick={() => {
                        setApprovingRecovery(selectedRecoveryDetail.recovery_request);
                        setSelectedRecoveryDetail(null);
                        setAdminApprovalNote('');
                      }}
                      className="px-3.5 py-1.5 rounded-xl text-xs font-bold bg-[#10B981] text-white hover:bg-[#059669] transition-all flex items-center gap-1.5"
                    >
                      <Check className="w-3.5 h-3.5" />
                      <span>Approve Reinstatement</span>
                    </button>
                    <button
                      onClick={() => {
                        setRejectingRecovery(selectedRecoveryDetail.recovery_request);
                        setSelectedRecoveryDetail(null);
                        setAdminRejectionReason('');
                      }}
                      className="px-3.5 py-1.5 rounded-xl text-xs font-bold bg-[#EF4444] text-white hover:bg-[#DC2626] transition-all flex items-center gap-1.5"
                    >
                      <X className="w-3.5 h-3.5" />
                      <span>Reject Request</span>
                    </button>
                  </div>
                )}
              </div>

              <button
                onClick={() => setSelectedRecoveryDetail(null)}
                className="btn-dark text-xs h-9 px-4"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 10: Admin Approve Recovery Modal */}
      {approvingRecovery && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-lg bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3 border-b border-[#343438] pb-3">
              <div className="p-2.5 rounded-xl bg-[#10B981]/15 border border-[#10B981]/30 text-[#10B981]">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Approve Custody Transfer Recovery</h3>
                <p className="text-xs text-[#A3A3A3]">Pre-flight verification & administrative authorization</p>
              </div>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              You are approving recovery for Exhibit{' '}
              <strong className="text-[#F5F5F5] font-mono">{formatEvidenceId(approvingRecovery.report_id)}</strong>{' '}
              ({approvingRecovery.evidence_name || 'Exhibit Item'}) under FIR{' '}
              <strong className="text-[#F5C542] font-mono">{approvingRecovery.fir_no || 'FIR Docket'}</strong>.
              The original transfer <strong className="font-mono text-[#8A8A92]">{approvingRecovery.original_transfer_code}</strong> will remain permanently CANCELLED in historical provenance.
            </p>

            {/* 7-Point Pre-flight Verification Checklist */}
            <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
              <span className="text-[10px] uppercase font-bold text-[#A3A3A3] block">
                7-Point Pre-flight Verification Checklist
              </span>
              <div className="space-y-1.5 text-xs text-[#A3A3A3]">
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>Original Transfer confirmed CANCELLED (Never mutated to PENDING)</span>
                </div>
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>Evidence record & SHA-256 baseline intact in repository</span>
                </div>
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>Evidence is confirmed in valid station custody</span>
                </div>
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>No conflicting active transfer handshakes currently pending</span>
                </div>
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>SHA-256 cryptographic baseline hash unaltered</span>
                </div>
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>Requesting officer holds active custodial credentials</span>
                </div>
                <div className="flex items-center gap-2">
                  <Check className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                  <span>Proposed destination facility is an accredited custodial peer</span>
                </div>
              </div>
            </div>

            {/* Mandatory Administrator Approval Note */}
            <div>
              <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3] mb-1.5">
                Mandatory Administrator Approval Note <span className="text-[#EF4444] ml-1">*</span>
              </label>
              <textarea
                value={adminApprovalNote}
                onChange={(e) => setAdminApprovalNote(e.target.value)}
                placeholder="e.g. Verified accidental cancellation during officer station handover; re-initiation authorized to Central Forensic Science Laboratory."
                rows={3}
                className="textarea-field min-h-[85px] resize-y text-xs w-full rounded-xl"
                required
              />
            </div>

            {/* Security Callout Notice */}
            <div className="p-3 rounded-xl bg-[#F5C542]/10 border border-[#F5C542]/30 space-y-1">
              <span className="text-[10px] font-bold text-[#F5C542] uppercase tracking-wider block">
                Forensic Custody Integrity Guarantee
              </span>
              <p className="text-[11px] text-[#A3A3A3] leading-relaxed">
                Approval authorizes the police officer to initiate a fresh replacement transfer with a new single-use token and unique transfer code. It does <strong className="text-[#F5F5F5]">not</strong> automatically mutate custody ownership.
              </p>
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => { setApprovingRecovery(null); setAdminApprovalNote(''); }}
                className="btn-dark text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                onClick={handleApproveRecovery}
                disabled={recoveryActionLoading || !adminApprovalNote.trim()}
                className="h-9 px-4 rounded-xl text-xs font-bold bg-[#10B981] text-white hover:bg-[#059669] transition-all flex items-center gap-1.5 disabled:opacity-40"
              >
                {recoveryActionLoading ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Check className="w-3.5 h-3.5" />
                )}
                <span>Confirm & Authorize Reinstatement</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL 11: Admin Reject Recovery Modal */}
      {rejectingRecovery && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-md bg-[#19191C] border border-[#343438] rounded-2xl p-6 shadow-2xl space-y-4">
            <div className="flex items-center gap-3 border-b border-[#343438] pb-3">
              <div className="p-2.5 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/30 text-[#EF4444]">
                <Ban className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5]">Reject Custody Recovery</h3>
                <p className="text-xs text-[#A3A3A3]">Administrative denial of transfer reinstatement</p>
              </div>
            </div>

            <p className="text-xs text-[#A3A3A3] leading-relaxed">
              Rejecting recovery request for Exhibit{' '}
              <strong className="text-[#F5F5F5] font-mono">{formatEvidenceId(rejectingRecovery.report_id)}</strong>.
              The original transfer <strong className="font-mono text-[#8A8A92]">{rejectingRecovery.original_transfer_code}</strong> will remain CANCELLED and evidence will stay in station custody.
            </p>

            <div>
              <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3] mb-1.5">
                Mandatory Rejection Reason (Audit Trail Record) <span className="text-[#EF4444] ml-1">*</span>
              </label>
              <textarea
                value={adminRejectionReason}
                onChange={(e) => setAdminRejectionReason(e.target.value)}
                placeholder="e.g. Investigation concluded; exhibit requested by prosecution for immediate judicial presentation."
                rows={3}
                className="textarea-field min-h-[85px] resize-y text-xs w-full rounded-xl"
                required
              />
            </div>

            <div className="p-3 rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/30">
              <p className="text-[11px] text-[#EF4444] leading-relaxed">
                Notice: The request will be recorded as REJECTED in the audit trail. No replacement transfer will be authorized for this request.
              </p>
            </div>

            <div className="flex items-center justify-end gap-2 pt-3 border-t border-[#343438]">
              <button
                onClick={() => { setRejectingRecovery(null); setAdminRejectionReason(''); }}
                className="btn-dark text-xs h-9 px-4"
              >
                Cancel
              </button>
              <button
                onClick={handleRejectRecovery}
                disabled={recoveryActionLoading || !adminRejectionReason.trim() || adminRejectionReason.trim().length < 5}
                className="h-9 px-4 rounded-xl text-xs font-bold bg-[#EF4444] text-white hover:bg-[#DC2626] transition-all flex items-center gap-1.5 disabled:opacity-40"
              >
                {recoveryActionLoading ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Ban className="w-3.5 h-3.5" />
                )}
                <span>Confirm Rejection</span>
              </button>
            </div>
          </div>
        </div>
      )}

      {/* MODAL: USER / MEDICAL OFFICER DETAILS & HISTORY */}
      {userDetailModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card w-full max-w-2xl max-h-[85vh] overflow-y-auto p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
              <h3 className="text-sm font-bold text-[#F5F5F5]">User Account &amp; Approval History</h3>
              <button
                type="button"
                onClick={() => setUserDetailModal(null)}
                className="p-1 text-[#8A8A92] hover:text-[#F5F5F5]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {userDetailLoading || userDetailModal.loading ? (
              <div className="py-8 text-center text-xs text-[#A3A3A3]">Loading account details...</div>
            ) : (
              <div className="space-y-4 text-xs">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-4 rounded-[10px] bg-[#101012] border border-[#343438]">
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Full Name</div>
                    <div className="font-semibold text-[#F5F5F5]">
                      {cleanCustodianLabel(userDetailModal.user?.name || userDetailModal.user?.user_name) || 'Not provided'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">User ID &amp; Username</div>
                    <div className="font-mono">
                      <strong className="text-[#F5C542]">#{userDetailModal.user?.login_id}</strong>{' '}
                      <span className="text-[#CFC9BB]">@{userDetailModal.user?.user_name}</span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Role</div>
                    <div className="font-semibold uppercase text-[#CFC9BB]">{userDetailModal.user?.type}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Account Status</div>
                    <div>
                      <StatusBadge status={userDetailModal.user?.status || 'approved'} />
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Email</div>
                    <div className="text-[#CFC9BB] break-all">{userDetailModal.user?.email || 'Not provided'}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Department</div>
                    <div className="text-[#CFC9BB]">{userDetailModal.user?.department || 'Not assigned'}</div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Associated Organization</div>
                    <div className="text-[#F5F5F5]">
                      {userDetailModal.user?.hospital_name ||
                        cleanCustodianLabel(userDetailModal.user?.organization) ||
                        'Unassigned'}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-[#77726a] mb-0.5">Registration Date</div>
                    <div
                      className="text-[#CFC9BB] font-mono"
                      title={userDetailModal.user?.registered_at ? String(userDetailModal.user.registered_at) : 'Created before registration dates were tracked.'}
                    >
                      {userDetailModal.user?.registered_at ? String(userDetailModal.user.registered_at).slice(0, 10) : 'Imported'}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-end gap-2">
                  {userDetailModal.user?.type !== 'admin' && (
                    <button
                      type="button"
                      onClick={() => {
                        const target = userDetailModal.user;
                        setUserDetailModal(null);
                        openEditUserModal(target);
                      }}
                      className="h-8 px-3 rounded-[6px] border border-[#343438] bg-[#222225] text-[#CFC9BB] hover:text-[#F5C542] hover:border-[#6b5820] text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      <Edit3 className="w-3.5 h-3.5" />
                      <span>Edit Profile</span>
                    </button>
                  )}
                  {((userDetailModal.user?.type === 'doctor' && userDetailModal.user?.doctor_id) ||
                    (userDetailModal.user?.type === 'lab' && userDetailModal.user?.lab_id)) && (
                    <button
                      type="button"
                      onClick={() => {
                        const u = userDetailModal.user;
                        setUserDetailModal(null);
                        setAssociatingEntity({
                          kind: u.type === 'doctor' ? 'doctor' : 'lab',
                          id: u.type === 'doctor' ? u.doctor_id : u.lab_id,
                          name: cleanCustodianLabel(u.name || u.user_name) || u.user_name,
                          username: u.user_name,
                          currentHospitalId: u.hospital_id || null,
                          currentHospitalName: u.hospital_name || 'Unassigned',
                          currentDepartment: u.department || undefined,
                        });
                        setSelectedAssocHospitalId(u.hospital_id ? String(u.hospital_id) : '');
                      }}
                      className="h-8 px-3 rounded-[6px] border border-[#6b5820] text-[#F5C542] hover:bg-[#1F1B12] text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      <Building2 className="w-3.5 h-3.5" />
                      <span>Link Hospital</span>
                    </button>
                  )}
                </div>

                {userDetailModal.eligibility && (
                  <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between gap-2">
                    <span className="text-[#A3A3A3]">Allocation / Access Eligibility:</span>
                    <span className={`font-semibold ${userDetailModal.eligibility.eligible ? 'text-[#F5C542]' : 'text-[#C9A86A]'}`}>
                      {userDetailModal.eligibility.reason}
                    </span>
                  </div>
                )}

                {Array.isArray(userDetailModal.assignments) && userDetailModal.assignments.length > 0 && (
                  <div className="space-y-2">
                    <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">Examination Assignment History</h4>
                    <div className="space-y-1.5 max-h-40 overflow-y-auto">
                      {userDetailModal.assignments.map((a: any) => (
                        <div key={a.allocated_report_id} className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] flex items-center justify-between">
                          <div>
                            <span className="font-mono text-[#F5C542]">ORD-{String(a.allocated_report_id).padStart(4, '0')}</span>
                            <span className="text-[#CFC9BB] ml-2">EV-{String(a.report_id).padStart(4, '0')} · FIR {a.fir_no}</span>
                          </div>
                          <StatusBadge status={a.status} />
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="space-y-2">
                  <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">Approval &amp; Audit Trail</h4>
                  <div className="space-y-1.5 max-h-48 overflow-y-auto">
                    {(userDetailModal.history || []).length === 0 ? (
                      <p className="text-[#8A8A92]">No audit history recorded for this account.</p>
                    ) : (
                      userDetailModal.history.map((h: any) => (
                        <div key={h.log_id} className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] flex items-center justify-between gap-3">
                          <span className="text-[#CFC9BB]">{h.action}</span>
                          <span className="font-mono text-[10.5px] text-[#77726a] shrink-0">
                            {h.created_at ? String(h.created_at).slice(0, 19).replace('T', ' ') : 'Legacy'}
                          </span>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* MODAL: EDIT PERMITTED PROFILE */}
      {editingUser && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
              <h3 className="text-sm font-bold text-[#F5F5F5]">Edit Profile — @{editingUser.user_name}</h3>
              <button type="button" aria-label="Close Edit Modal" onClick={() => setEditingUser(null)} className="p-1 text-[#8A8A92] hover:text-[#F5F5F5]">
                <X className="w-4 h-4" />
              </button>
            </div>
            {editingUser.type === 'police' && !editingUser.station_id && (
              <div className="p-2.5 rounded-lg bg-[#2A2418] border border-[#4A3D22] text-xs text-[#C9A86A]">
                This police login account does not have an associated police station profile record in PostgreSQL, so organizational fields cannot be modified here.
              </div>
            )}
            {editFormError && (
              <div className="p-2.5 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-xs text-[#E5484D]" role="alert">
                {editFormError}
              </div>
            )}
            <form onSubmit={handleSaveUserEdit} className="space-y-3 text-xs">
              <div>
                <label className="block font-semibold text-[#A3A3A3] mb-1">
                  {editingUser.type === 'doctor' ? 'Full Name *' : 'Organisation / Facility Name *'}
                </label>
                <input
                  type="text"
                  value={editUserForm.name}
                  onChange={(e) => setEditUserForm((p) => ({ ...p, name: e.target.value }))}
                  className="input-field h-10 text-xs"
                  required
                />
              </div>
              {editingUser.type === 'doctor' && (
                <div className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] text-[11px] text-[#A3A3A3] flex items-center justify-between">
                  <span>Linked Hospital (Organisation):</span>
                  <strong className="text-[#F5F5F5]">{editingUser.hospital_name || 'Unassigned'}</strong>
                </div>
              )}
              <div>
                <label className="block font-semibold text-[#A3A3A3] mb-1">Official Email</label>
                <input
                  type="email"
                  value={editUserForm.email_id}
                  onChange={(e) => {
                    setEditUserForm((p) => ({ ...p, email_id: e.target.value }));
                    setEditEmailError('');
                    setEditFormError('');
                  }}
                  className={`input-field h-10 text-xs ${editEmailError ? 'border-[#E5484D] focus:border-[#E5484D]' : ''}`}
                  aria-invalid={Boolean(editEmailError)}
                />
                {editEmailError && (
                  <p className="mt-1 text-[11px] text-[#E5484D]" role="alert">{editEmailError}</p>
                )}
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block font-semibold text-[#A3A3A3] mb-1">Phone</label>
                  <input
                    type="text"
                    value={editUserForm.phone_no}
                    onChange={(e) => setEditUserForm((p) => ({ ...p, phone_no: e.target.value }))}
                    className="input-field h-10 text-xs"
                  />
                </div>
                <div>
                  <label className="block font-semibold text-[#A3A3A3] mb-1">Department</label>
                  <select
                    value={editUserForm.department}
                    onChange={(e) => setEditUserForm((p) => ({ ...p, department: e.target.value }))}
                    className="input-field h-10 text-xs w-full"
                  >
                    <option value="">-- Select Department --</option>
                    {editUserForm.department && !departmentsList.some((d) => d.name === editUserForm.department) && (
                      <option value={editUserForm.department}>
                        {editUserForm.department} (Existing legacy value)
                      </option>
                    )}
                    {departmentsList.map((d) => (
                      <option key={d.name} value={d.name}>{d.name}</option>
                    ))}
                  </select>
                </div>
              </div>
              {editingUser.type === 'doctor' && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <label className="block font-semibold text-[#A3A3A3] mb-1">Qualification</label>
                    <input
                      type="text"
                      value={editUserForm.qualification}
                      onChange={(e) => setEditUserForm((p) => ({ ...p, qualification: e.target.value }))}
                      placeholder="e.g., MD Forensic Medicine"
                      className="input-field h-10 text-xs"
                    />
                  </div>
                  <div>
                    <label className="block font-semibold text-[#A3A3A3] mb-1">Experience</label>
                    <input
                      type="text"
                      value={editUserForm.experience}
                      onChange={(e) => setEditUserForm((p) => ({ ...p, experience: e.target.value }))}
                      placeholder="e.g., 8 years"
                      className="input-field h-10 text-xs"
                    />
                  </div>
                </div>
              )}
              {editingUser.type !== 'lab' && (
                <div>
                  <label className="block font-semibold text-[#A3A3A3] mb-1">Geographical District</label>
                  <input
                    type="text"
                    value={editUserForm.district}
                    onChange={(e) => setEditUserForm((p) => ({ ...p, district: e.target.value }))}
                    placeholder="e.g., Central District"
                    className="input-field h-10 text-xs"
                  />
                </div>
              )}
              <div className="flex justify-end gap-2 pt-3 border-t border-[#343438]">
                <button type="button" onClick={() => setEditingUser(null)} className="btn-dark h-9 px-4 text-xs">Cancel</button>
                <button
                  type="submit"
                  disabled={editUserSaving || (editingUser.type === 'police' && !editingUser.station_id)}
                  className="btn-yellow h-9 px-4 text-xs flex items-center gap-1.5"
                >
                  {editUserSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Save Changes</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL: VIEW DEPARTMENT DETAILS */}
      {viewingDepartment && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card w-full max-w-xl max-h-[85vh] overflow-y-auto p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-[12px]">
            <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
              <div>
                <h3 className="text-sm font-bold text-[#F5F5F5]">{viewingDepartment.name}</h3>
                <p className="text-[11px] text-[#A3A3A3] mt-0.5">
                  {viewingDepartment.isStandard ? 'Standardized CIPHORA Department' : 'Historical Record Department'}
                </p>
              </div>
              <button
                type="button"
                aria-label="Close Department Details Modal"
                onClick={() => setViewingDepartment(null)}
                className="p-1 text-[#8A8A92] hover:text-[#F5F5F5]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-4 rounded-[10px] bg-[#101012] border border-[#343438] text-xs">
              <div>
                <div className="text-[11px] text-[#77726a] mb-0.5">Department Name</div>
                <div className="font-semibold text-[#F5F5F5]">{viewingDepartment.name}</div>
              </div>
              <div>
                <div className="text-[11px] text-[#77726a] mb-0.5">Department Status</div>
                <div>
                  <StatusBadge status={viewingDepartment.isActive ? 'active' : 'deactivated'} />
                </div>
              </div>
              <div>
                <div className="text-[11px] text-[#77726a] mb-0.5">Assigned Staff Count</div>
                <div className="font-mono font-bold text-[#F5C542]">{viewingDepartment.staffCount}</div>
              </div>
              <div>
                <div className="text-[11px] text-[#77726a] mb-0.5">Catalog Classification</div>
                <div className="text-[#CFC9BB]">{viewingDepartment.isStandard ? 'Standard Unit' : 'Historical Label'}</div>
              </div>
              <div className="sm:col-span-2">
                <div className="text-[11px] text-[#77726a] mb-0.5">Description</div>
                <div className="text-[#CFC9BB] leading-relaxed">
                  {viewingDepartment.description || 'No description provided.'}
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3]">
                  Assigned Staff Members ({viewingDepartment.staffMembers?.length || 0})
                </h4>
                {(viewingDepartment.staffMembers?.length || 0) > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setStaffDeptFilter(viewingDepartment.name);
                      setViewingDepartment(null);
                      document.getElementById('staff-directory-section')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                    }}
                    className="text-[11px] font-medium text-[#F5C542] hover:underline"
                  >
                    Filter Staff Table
                  </button>
                )}
              </div>

              {(viewingDepartment.staffMembers?.length || 0) === 0 ? (
                <div className="p-4 rounded-[8px] bg-[#101012] border border-[#28282C] text-xs text-[#8A8A92]">
                  No staff accounts are currently assigned to this department in PostgreSQL.
                </div>
              ) : (
                <div className="space-y-1.5 max-h-56 overflow-y-auto pr-1">
                  {viewingDepartment.staffMembers.map((m: any) => (
                    <div
                      key={m.login_id}
                      className="p-3 rounded-[8px] bg-[#101012] border border-[#28282C] flex items-center justify-between gap-3 text-xs"
                    >
                      <div className="min-w-0">
                        <div className="font-semibold text-[#F5F5F5] truncate">
                          <span className="font-mono text-[#F5C542] mr-1.5">#{m.login_id}</span>
                          {cleanCustodianLabel(m.name || m.user_name) || m.user_name}
                        </div>
                        <div className="text-[11px] text-[#A3A3A3] truncate mt-0.5">
                          {m.type?.toUpperCase()} · {m.organization || m.hospital_name || 'Unassigned facility'}
                          {m.email ? ` · ${m.email}` : ''}
                        </div>
                      </div>
                      <div className="flex items-center gap-2 shrink-0">
                        <StatusBadge status={m.account_status || 'active'} />
                        <button
                          type="button"
                          onClick={() => {
                            setViewingDepartment(null);
                            openUserDetailsModal(m.login_id);
                          }}
                          className="h-7 px-2.5 rounded-[6px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:bg-[#222225] text-[11px] font-medium"
                        >
                          View
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* MODAL: EDIT DEPARTMENT */}
      {editingDepartment && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-[12px]">
            <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
              <h3 className="text-sm font-bold text-[#F5F5F5]">Edit Department — {editingDepartment.name}</h3>
              <button
                type="button"
                aria-label="Close Edit Department Modal"
                onClick={() => setEditingDepartment(null)}
                className="p-1 text-[#8A8A92] hover:text-[#F5F5F5]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {(!hasDepartmentsTable || !editingDepartment.isStandard) && (
              <div className="p-3 rounded-[8px] bg-[#2A2418] border border-[#4A3D22] text-xs text-[#C9A86A]">
                {!editingDepartment.isStandard
                  ? 'This historical department label comes from existing staff profiles and cannot be renamed globally from the catalog.'
                  : 'Editing standardized departments in PostgreSQL requires Migration 0009 (`departments` table). Current counts and assignments remain intact.'}
              </div>
            )}

            {editDeptError && (
              <div className="p-2.5 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-xs text-[#E5484D]" role="alert">
                {editDeptError}
              </div>
            )}

            <form onSubmit={handleSaveDepartmentEdit} className="space-y-3 text-xs">
              <div>
                <label className="block font-semibold text-[#A3A3A3] mb-1">Department Name *</label>
                <input
                  type="text"
                  value={editDeptForm.name}
                  onChange={(e) => { setEditDeptForm((p) => ({ ...p, name: e.target.value })); setEditDeptError(''); }}
                  disabled={!hasDepartmentsTable || !editingDepartment.isStandard}
                  className="input-field h-10 text-xs"
                  required
                />
              </div>
              <div>
                <label className="block font-semibold text-[#A3A3A3] mb-1">Description</label>
                <textarea
                  rows={3}
                  value={editDeptForm.description}
                  onChange={(e) => setEditDeptForm((p) => ({ ...p, description: e.target.value }))}
                  disabled={!hasDepartmentsTable || !editingDepartment.isStandard}
                  placeholder="Enter operational unit scope..."
                  className="input-field h-auto py-2 text-xs"
                />
              </div>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={editDeptForm.is_active}
                  onChange={(e) => setEditDeptForm((p) => ({ ...p, is_active: e.target.checked }))}
                  disabled={!hasDepartmentsTable || !editingDepartment.isStandard}
                  className="accent-[#F5C542]"
                />
                <span className="text-xs text-[#CFC9BB]">Active Department</span>
              </label>

              <div className="flex justify-end gap-2 pt-3 border-t border-[#343438]">
                <button type="button" onClick={() => setEditingDepartment(null)} className="btn-dark h-9 px-4 text-xs">
                  Close
                </button>
                <button
                  type="submit"
                  disabled={editDeptSaving || !hasDepartmentsTable || !editingDepartment.isStandard}
                  className="btn-yellow h-9 px-4 text-xs flex items-center gap-1.5"
                >
                  {editDeptSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Save Changes</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* MODAL: LINK TO HOSPITAL FACILITY */}
      {associatingEntity && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
              <h3 className="text-sm font-bold text-[#F5F5F5]">Link to Hospital Facility</h3>
              <button type="button" aria-label="Close Link Hospital Modal" onClick={() => setAssociatingEntity(null)} className="p-1 text-[#8A8A92] hover:text-[#F5F5F5]">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] text-xs space-y-1">
              <div className="font-bold text-[#F5F5F5]">{associatingEntity.name} (@{associatingEntity.username})</div>
              {associatingEntity.currentDepartment && (
                <div className="text-[#A3A3A3]">
                  Department: <span className="text-[#CFC9BB]">{associatingEntity.currentDepartment}</span>
                </div>
              )}
              <div className="text-[#A3A3A3]">
                Currently Linked Hospital: <strong className="text-[#F5C542]">{associatingEntity.currentHospitalName}</strong>
              </div>
            </div>
            <form onSubmit={handleConfirmHospitalAssociation} className="space-y-4 text-xs">
              <div>
                <label className="block font-semibold text-[#A3A3A3] mb-1.5">Target Approved Hospital *</label>
                <select
                  value={selectedAssocHospitalId}
                  onChange={(e) => setSelectedAssocHospitalId(e.target.value)}
                  className="input-field h-10 text-xs w-full"
                  required
                >
                  <option value="">-- Select Approved Hospital --</option>
                  {orgData.hospitals
                    .filter((h) => h.status === 'approved')
                    .map((h) => (
                      <option key={h.hospital_id} value={String(h.hospital_id)}>
                        {h.name} (Hospital #{h.hospital_id})
                      </option>
                    ))}
                </select>
              </div>
              <div className="flex justify-end gap-2 pt-3 border-t border-[#343438]">
                <button type="button" onClick={() => setAssociatingEntity(null)} className="btn-dark h-9 px-4 text-xs">Cancel</button>
                <button
                  type="submit"
                  disabled={assocSaving || !selectedAssocHospitalId}
                  className="btn-yellow h-9 px-4 text-xs flex items-center gap-1.5 disabled:opacity-40"
                >
                  {assocSaving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Save Association</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </AppLayout>
  );
}
