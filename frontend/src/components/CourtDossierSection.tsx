import { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import {
  FileCheck, Download, ExternalLink, ArrowLeft, RefreshCw,
  Search, Plus, ShieldCheck, QrCode, X, Layers, AlertTriangle, Loader2, CheckCircle2
} from 'lucide-react';
import { getAuthHeaders, getAuthUser } from '../utils/auth';
import StatusBadge, { type StatusVariant } from './common/StatusBadge';

export interface DossierExhibitRecord {
  id?: number;
  report_id?: number;
  exhibit_order: number;
  exhibit_code: string;
  logical_filename: string;
  baseline_sha256: string;
  md5_hash?: string | null;
  leaf_index: number;
  leaf_sha256?: string | null;
  inclusion_proof?: Array<{ position: 'left' | 'right'; hash: string }>;
  blockchain_status?: string;
  blockchain_tx_hash?: string | null;
  blockchain_block_number?: number | null;
}

export interface DossierRecord {
  dossier_id: number;
  dossier_number: string;
  dossier_scope?: 'SINGLE_EXHIBIT' | 'CASE_BUNDLE' | string;
  exhibit_count?: number;
  merkle_root?: string | null;
  merkle_algorithm?: string | null;
  report_id: number | null;
  crime_id: number;
  station_id: number | null;
  station_name: string | null;
  fir_no: string | null;
  crime_type: string | null;
  generated_by_id: number | null;
  issuing_officer_name: string | null;
  generated_at: string | null;
  manifest_version: string;
  manifest_sha256: string;
  pdf_sha256: string;
  signing_algorithm: string;
  signing_key_id: string;
  public_key_fingerprint: string | null;
  has_signature: boolean;
  status: 'ACTIVE' | 'SUPERSEDED' | 'REVOKED' | string;
  revoked_at: string | null;
  revocation_reason: string | null;
  superseded_by_id: number | null;
  exhibits?: DossierExhibitRecord[];
  manifest?: Record<string, any>;
  public_reference?: string | null;
  qr_verify_path?: string | null;
  qr_svg?: string | null;
}

interface EligibleExhibit {
  report_id: number;
  file_name: string;
  sha256_hash: string | null;
  has_baseline: boolean;
  status: string;
  blockchain_status?: string;
}

interface EligibleCase {
  crime_id: number;
  fir_no: string;
  crime_type: string;
  date_of_crime: string | null;
  station_id: number | null;
  station_name: string | null;
  exhibits: EligibleExhibit[];
}

interface AuditVerificationResponse {
  dossier_id: number;
  dossier_number: string;
  dossier_scope?: string;
  exhibit_count?: number;
  overall_authentic: boolean;
  verdict?: string;
  status: string;
  plane_1_digital_signature: {
    verified: boolean;
    status_code: string;
    reason: string;
    algorithm: string;
    signing_key_id?: string;
    key_id?: string;
    public_key_fingerprint?: string;
    fingerprint?: string;
  };
  plane_2_manifest_and_artifact: {
    verified?: boolean;
    manifest_matched: boolean;
    marker_manifest_matched?: boolean;
    artifact_verified: boolean;
    artifact_status?: string;
    calculated_manifest_sha256: string;
    registered_manifest_sha256: string;
    merkle_verification?: {
      applicable: boolean;
      valid: boolean;
      checked: number;
      merkle_root?: string | null;
      algorithm?: string;
      failures?: string[];
    };
  };
  plane_3_database_sync: {
    verified?: boolean;
    dossier_status: string;
    is_revoked: boolean;
    revoked_at?: string | null;
    revocation_reason?: string | null;
    snapshot_custody_events: number;
    current_custody_events?: number;
    current_db_custody_events?: number;
    custody_drift_events: number;
    status_summary?: string;
    status?: string;
  };
  plane_4_physical_evidence?: {
    verified: boolean | null;
    status: string;
    baseline_sha256?: string | null;
    exhibits_checked?: Array<{
      exhibit_code: string;
      logical_filename: string;
      status: string;
      verified: boolean;
    }>;
  };
  plane_5_blockchain: {
    node_connected: boolean;
    on_chain_matched: boolean | null;
    merkle_root?: string | null;
    merkle_proofs_valid?: boolean;
    status: string;
  };
}

interface DossierVersionSummary {
  dossier_id: number;
  dossier_number: string;
  version: number;
  status: string;
  generated_at?: string | null;
  issued_at?: string | null;
  correction_reason?: string | null;
  parent_dossier_id?: number | null;
  superseded_by_id?: number | null;
  revoked_at?: string | null;
  revocation_reason?: string | null;
  revoked_by_name?: string | null;
}

interface RevocationHistoryEntry {
  dossier_id: number;
  dossier_number: string;
  version: number;
  revoked_at?: string | null;
  revocation_reason?: string | null;
  revoked_by_name?: string | null;
}

interface ExistingCaseDossierSummary {
  dossier_id: number;
  dossier_number: string;
  status: string;
  version: number;
  dossier_scope: string;
  report_ids: number[];
  issued_at?: string | null;
}

interface LifecycleDossier extends DossierRecord {
  version?: number;
  issued_at?: string | null;
  updated_at?: string | null;
  parent_dossier_id?: number | null;
  root_dossier_id?: number | null;
  correction_reason?: string | null;
  draft_notes?: string | null;
  revoked_by_id?: number | null;
  revoked_by_name?: string | null;
  is_draft?: boolean;
  is_issued?: boolean;
  can_issue?: boolean;
  versions?: DossierVersionSummary[];
  revocation_history?: RevocationHistoryEntry[];
}

interface EligibleCaseWithDossiers extends EligibleCase {
  existing_dossiers?: ExistingCaseDossierSummary[];
}

type CanonicalLifecycleStatus =
  | 'DRAFT'
  | 'ISSUED'
  | 'REVOKED'
  | 'CORRECTION_REQUIRED'
  | 'NEW_VERSION_DRAFT'
  | 'SUPERSEDED';

function normalizeDossierLifecycleStatus(status?: string | null): CanonicalLifecycleStatus {
  const s = (status || '').toUpperCase();
  if (s === 'ACTIVE' || s === 'ISSUED') return 'ISSUED';
  if (s === 'DRAFT') return 'DRAFT';
  if (s === 'NEW_VERSION_DRAFT') return 'NEW_VERSION_DRAFT';
  if (s === 'CORRECTION_REQUIRED') return 'CORRECTION_REQUIRED';
  if (s === 'REVOKED') return 'REVOKED';
  if (s === 'SUPERSEDED') return 'SUPERSEDED';
  return 'ISSUED';
}

function getDossierStatusLabel(status?: string | null): string {
  const norm = normalizeDossierLifecycleStatus(status);
  switch (norm) {
    case 'DRAFT':
      return 'Draft';
    case 'ISSUED':
      return 'Issued';
    case 'REVOKED':
      return 'Revoked';
    case 'CORRECTION_REQUIRED':
      return 'Correction Required';
    case 'NEW_VERSION_DRAFT':
      return 'New Version Draft';
    case 'SUPERSEDED':
      return 'Superseded';
  }
}

function mapDossierStatusVariant(status: string): StatusVariant {
  const norm = normalizeDossierLifecycleStatus(status);
  if (norm === 'ISSUED') return 'done';
  if (norm === 'NEW_VERSION_DRAFT') return 'active';
  if (norm === 'REVOKED') return 'alert';
  if (norm === 'CORRECTION_REQUIRED' || norm === 'SUPERSEDED') return 'moved';
  return 'idle';
}

function mapVerdictVariant(authentic: boolean, status: string): StatusVariant {
  if (status === 'REVOKED') return 'alert';
  if (authentic) return 'done';
  if (status === 'SUPERSEDED' || status === 'CORRECTION_REQUIRED') return 'moved';
  return 'alert';
}

function formatUtcTimestamp(ts?: string | null): string {
  if (!ts) return 'N/A';
  return ts.slice(0, 19).replace('T', ' ');
}

export default function CourtDossierSection() {
  const currentUser = useMemo(() => getAuthUser(), []);
  const canIssueOrRevoke = currentUser?.role === 'admin';

  // Registry state
  const [dossiers, setDossiers] = useState<LifecycleDossier[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [loadingList, setLoadingList] = useState(true);
  const [listError, setListError] = useState<string | null>(null);
  const [issuingRowId, setIssuingRowId] = useState<number | null>(null);

  // Selected dossier detail state
  const [selectedDossier, setSelectedDossier] = useState<LifecycleDossier | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [activeTab, setActiveTab] = useState<'overview' | 'evidence' | 'custody' | 'merkle' | 'validation'>('overview');
  const [qrSvg, setQrSvg] = useState<string | null>(null);
  const [auditResult, setAuditResult] = useState<AuditVerificationResponse | null>(null);
  const [runningAudit, setRunningAudit] = useState(false);
  const [downloadingPdf, setDownloadingPdf] = useState(false);
  const [downloadingJson, setDownloadingJson] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [revocationFocusOpen, setRevocationFocusOpen] = useState(false);

  // Create / Issue Modal state
  const [showIssueModal, setShowIssueModal] = useState(false);
  const [eligibleCases, setEligibleCases] = useState<EligibleCaseWithDossiers[]>([]);
  const [loadingCases, setLoadingCases] = useState(false);
  const [selectedCrimeId, setSelectedCrimeId] = useState<number | ''>('');
  const [selectedReportIds, setSelectedReportIds] = useState<number[]>([]);
  const [draftNotes, setDraftNotes] = useState('');
  const [issuing, setIssuing] = useState(false);
  const [issueError, setIssueError] = useState<string | null>(null);
  const [issueSuccess, setIssueSuccess] = useState<string | null>(null);
  const [issuedSummaryRecord, setIssuedSummaryRecord] = useState<LifecycleDossier | null>(null);

  // Edit Draft Modal state
  const [editingDraft, setEditingDraft] = useState<LifecycleDossier | null>(null);
  const [editCaseExhibits, setEditCaseExhibits] = useState<EligibleCaseWithDossiers['exhibits']>([]);
  const [editReportIds, setEditReportIds] = useState<number[]>([]);
  const [editNotes, setEditNotes] = useState('');
  const [editCorrectionReason, setEditCorrectionReason] = useState('');
  const [savingDraft, setSavingDraft] = useState(false);
  const [editDraftError, setEditDraftError] = useState<string | null>(null);

  // Correction / New Version Modal state
  const [correctionModalTarget, setCorrectionModalTarget] = useState<{
    dossier: LifecycleDossier;
    mode: 'request-correction' | 'new-version';
  } | null>(null);
  const [correctionReasonInput, setCorrectionReasonInput] = useState('');
  const [submittingCorrection, setSubmittingCorrection] = useState(false);
  const [correctionError, setCorrectionError] = useState<string | null>(null);

  // Revocation state
  const [showRevokePanel, setShowRevokePanel] = useState(false);
  const [revokeReason, setRevokeReason] = useState('');
  const [revoking, setRevoking] = useState(false);
  const [revokeError, setRevokeError] = useState<string | null>(null);

  const fetchDossiers = useCallback(async (targetPage = page) => {
    setLoadingList(true);
    setListError(null);
    try {
      const params: Record<string, string | number> = {
        page: targetPage,
        per_page: 15,
      };
      if (statusFilter && statusFilter !== 'ALL') {
        params.status = statusFilter;
      }
      if (searchTerm.trim()) {
        params.search = searchTerm.trim();
      }
      const res = await axios.get('/api/evidence/dossiers', {
        params,
        headers: getAuthHeaders(),
      });
      setDossiers(res.data?.dossiers || []);
      setTotal(res.data?.total || 0);
    } catch (err: any) {
      setListError(err.response?.data?.error || 'Failed to load court dossiers from registry.');
    } finally {
      setLoadingList(false);
    }
  }, [page, statusFilter, searchTerm]);

  useEffect(() => {
    fetchDossiers(page);
  }, [fetchDossiers, page]);

  const runLiveAudit = useCallback(async (dossierId: number) => {
    setRunningAudit(true);
    try {
      const res = await axios.post<AuditVerificationResponse>(
        `/api/evidence/dossiers/${dossierId}/verify`,
        {},
        { headers: getAuthHeaders() }
      );
      setAuditResult(res.data);
    } catch (err: any) {
      setDetailError(err.response?.data?.error || 'Cryptographic verification failed.');
    } finally {
      setRunningAudit(false);
    }
  }, []);

  const openDossierDetail = useCallback(async (
    dossierId: number,
    options?: {
      initialDossier?: LifecycleDossier;
      keepSuccessBanner?: boolean;
      initialTab?: 'overview' | 'evidence' | 'custody' | 'merkle' | 'validation';
      focusRevocation?: boolean;
    }
  ) => {
    const initial = options?.initialDossier;
    if (initial) {
      setSelectedDossier(initial);
      if (initial.qr_svg) setQrSvg(initial.qr_svg);
      setLoadingDetail(false);
    } else {
      setLoadingDetail(true);
      setQrSvg(null);
      setIssuedSummaryRecord(null);
      setIssueSuccess(null);
    }
    setDetailError(null);
    setAuditResult(null);
    setShowRevokePanel(false);
    setRevokeReason('');
    setRevocationFocusOpen(Boolean(options?.focusRevocation));
    setActiveTab(options?.initialTab || 'overview');
    try {
      const detailRes = await axios.get<LifecycleDossier>(`/api/evidence/dossiers/${dossierId}`, { headers: getAuthHeaders() });
      const loaded = detailRes.data;
      setSelectedDossier(loaded);
      const isDraftLoaded = normalizeDossierLifecycleStatus(loaded.status) === 'DRAFT' ||
        normalizeDossierLifecycleStatus(loaded.status) === 'NEW_VERSION_DRAFT';
      if (isDraftLoaded) {
        setQrSvg(null);
        return;
      }
      if (!(initial && initial.qr_svg)) {
        const qrRes = await axios
          .get(`/api/evidence/dossiers/${dossierId}/qr`, { headers: getAuthHeaders() })
          .catch(() => null);
        if (qrRes?.data?.svg) {
          setQrSvg(qrRes.data.svg);
        }
      }
      runLiveAudit(dossierId);
    } catch (err: any) {
      setDetailError(err.response?.data?.error || 'Failed to load dossier details.');
    } finally {
      setLoadingDetail(false);
    }
  }, [runLiveAudit]);

  const openIssueModal = async () => {
    setShowIssueModal(true);
    setIssueError(null);
    setIssueSuccess(null);
    setIssuedSummaryRecord(null);
    setSelectedCrimeId('');
    setSelectedReportIds([]);
    setDraftNotes('');
    setLoadingCases(true);
    try {
      const res = await axios.get<{ cases: EligibleCaseWithDossiers[] }>('/api/evidence/dossiers/eligible-cases', {
        headers: getAuthHeaders(),
      });
      const cases = res.data?.cases || [];
      setEligibleCases(cases);
      if (cases.length > 0) {
        setSelectedCrimeId(cases[0].crime_id);
      }
    } catch (err: any) {
      setIssueError(err.response?.data?.error || 'Failed to load eligible FIR cases and exhibits.');
    } finally {
      setLoadingCases(false);
    }
  };

  const activeCaseObj = useMemo(
    () => eligibleCases.find((c) => c.crime_id === Number(selectedCrimeId)) || null,
    [eligibleCases, selectedCrimeId]
  );

  const matchingExistingDossier = useMemo(() => {
    if (!activeCaseObj || selectedReportIds.length === 0) return null;
    const sortedSel = [...selectedReportIds].sort((a, b) => a - b);
    const scope = sortedSel.length > 1 ? 'CASE_BUNDLE' : 'CASE_BUNDLE';
    return (activeCaseObj.existing_dossiers || []).find((d) => {
      const dIds = [...(d.report_ids || [])].sort((a, b) => a - b);
      const sameIds = dIds.length === sortedSel.length && dIds.every((v, idx) => v === sortedSel[idx]);
      if (!sameIds) return false;
      if (sortedSel.length > 1) return d.dossier_scope === 'CASE_BUNDLE';
      return d.dossier_scope === scope || d.dossier_scope === 'SINGLE_EXHIBIT';
    }) || null;
  }, [activeCaseObj, selectedReportIds]);

  const toggleReportSelection = (reportId: number) => {
    setSelectedReportIds((prev) =>
      prev.includes(reportId) ? prev.filter((id) => id !== reportId) : [...prev, reportId]
    );
  };

  const handleCreateDraft = async () => {
    if (issuing) return;
    if (!activeCaseObj) {
      setIssueError('Select an authorized FIR / case.');
      return;
    }
    if (selectedReportIds.length === 0) {
      setIssueError('Select at least one exhibit with a valid SHA-256 baseline.');
      return;
    }
    setIssuing(true);
    setIssueError(null);
    setIssueSuccess(null);
    try {
      const res = await axios.post<LifecycleDossier>(
        '/api/evidence/dossiers',
        { crime_id: activeCaseObj.crime_id, report_ids: selectedReportIds, notes: draftNotes.trim() },
        { headers: getAuthHeaders() }
      );
      const created = res.data;
      setShowIssueModal(false);
      setIssueSuccess(`Draft ${created.dossier_number} (v${created.version ?? 1}) created. Review or edit before formal issuance.`);
      setPage(1);
      await Promise.all([
        fetchDossiers(1),
        openDossierDetail(created.dossier_id, { initialDossier: created }),
      ]);
    } catch (err: any) {
      setIssueError(err.response?.data?.error || 'Failed to create court dossier draft.');
    } finally {
      setIssuing(false);
    }
  };

  const handleIssueDossier = async () => {
    if (issuing) return;
    if (!activeCaseObj) {
      setIssueError('Select an authorized FIR / case.');
      return;
    }
    if (selectedReportIds.length === 0) {
      setIssueError('Select at least one exhibit with a valid SHA-256 baseline.');
      return;
    }
    setIssuing(true);
    setIssueError(null);
    setIssueSuccess(null);
    setIssuedSummaryRecord(null);
    try {
      const res = await axios.post<LifecycleDossier>(
        `/api/evidence/cases/${activeCaseObj.crime_id}/dossier/issue`,
        { report_ids: selectedReportIds },
        { headers: getAuthHeaders() }
      );
      const issued = res.data;
      if (!issued?.dossier_id || !issued?.dossier_number) {
        throw new Error('Dossier issuance response was incomplete.');
      }
      const exhibitCount = issued.exhibit_count ?? selectedReportIds.length;
      setShowIssueModal(false);
      setIssuedSummaryRecord(issued);
      setIssueSuccess(
        `${issued.dossier_number} (v${issued.version ?? 1}, ${exhibitCount} ${exhibitCount === 1 ? 'exhibit' : 'exhibits'}) issued, Ed25519 signed, and registered.`
      );
      setPage(1);
      await Promise.all([
        fetchDossiers(1),
        openDossierDetail(issued.dossier_id, { initialDossier: issued, keepSuccessBanner: true }),
      ]);
    } catch (err: any) {
      const msg =
        err.response?.data?.error ||
        err.response?.data?.message ||
        err.message ||
        (err.response?.status
          ? `Server error (${err.response.status}) while issuing court dossier.`
          : 'Network error while issuing court dossier.');
      setIssueError(msg);
    } finally {
      setIssuing(false);
    }
  };

  const handleIssueDraft = async (dossier: LifecycleDossier) => {
    if (issuing || issuingRowId !== null) return;
    setIssuing(true);
    setIssuingRowId(dossier.dossier_id);
    setListError(null);
    setDetailError(null);
    setIssueSuccess(null);
    setIssuedSummaryRecord(null);
    try {
      const res = await axios.post<LifecycleDossier>(
        `/api/evidence/dossiers/${dossier.dossier_id}/issue`,
        {},
        { headers: getAuthHeaders() }
      );
      const issued = res.data;
      const exhibitCount = issued.exhibit_count ?? issued.exhibits?.length ?? 1;
      setIssuedSummaryRecord(issued);
      setIssueSuccess(
        `${issued.dossier_number} (v${issued.version ?? 1}, ${exhibitCount} ${exhibitCount === 1 ? 'exhibit' : 'exhibits'}) formally issued and cryptographically signed.`
      );
      await fetchDossiers(page);
      await openDossierDetail(issued.dossier_id, { initialDossier: issued, keepSuccessBanner: true });
    } catch (err: any) {
      const msg = err.response?.data?.error || 'Failed to issue dossier.';
      if (selectedDossier?.dossier_id === dossier.dossier_id) {
        setDetailError(msg);
      } else {
        setListError(msg);
      }
      await fetchDossiers(page);
    } finally {
      setIssuing(false);
      setIssuingRowId(null);
    }
  };

  const openEditDraftModal = async (dossier: LifecycleDossier) => {
    setEditingDraft(dossier);
    setEditDraftError(null);
    setEditNotes(dossier.draft_notes || '');
    setEditCorrectionReason(dossier.correction_reason || '');
    const initialIds = (dossier.exhibits || []).map((ex: any) => ex.report_id).filter((id: any) => typeof id === 'number');
    setEditReportIds(initialIds);
    setEditCaseExhibits([]);
    try {
      const res = await axios.get<{ cases: EligibleCaseWithDossiers[] }>('/api/evidence/dossiers/eligible-cases', {
        headers: getAuthHeaders(),
      });
      const match = (res.data?.cases || []).find((c) => c.crime_id === dossier.crime_id);
      setEditCaseExhibits(match?.exhibits || []);
    } catch (err: any) {
      setEditDraftError(err.response?.data?.error || 'Failed to load case exhibits for editing.');
    }
  };

  const handleSaveDraftEdit = async () => {
    if (!editingDraft || savingDraft) return;
    if (editReportIds.length === 0) {
      setEditDraftError('Select at least one exhibit with a SHA-256 baseline.');
      return;
    }
    const isNewVer = normalizeDossierLifecycleStatus(editingDraft.status) === 'NEW_VERSION_DRAFT';
    if (isNewVer && editCorrectionReason.trim().length < 5) {
      setEditDraftError('Correction reason (minimum 5 characters) is mandatory for a new version draft.');
      return;
    }
    setSavingDraft(true);
    setEditDraftError(null);
    try {
      const payload: Record<string, any> = {
        report_ids: editReportIds,
        notes: editNotes.trim(),
      };
      if (isNewVer) {
        payload.correction_reason = editCorrectionReason.trim();
      }
      const res = await axios.patch<LifecycleDossier>(
        `/api/evidence/dossiers/${editingDraft.dossier_id}`,
        payload,
        { headers: getAuthHeaders() }
      );
      const updated = res.data;
      setEditingDraft(null);
      setIssueSuccess(`Draft ${updated.dossier_number} (v${updated.version ?? 1}) updated.`);
      await fetchDossiers(page);
      if (selectedDossier?.dossier_id === updated.dossier_id) {
        await openDossierDetail(updated.dossier_id, { initialDossier: updated });
      }
    } catch (err: any) {
      setEditDraftError(err.response?.data?.error || 'Failed to update dossier draft.');
    } finally {
      setSavingDraft(false);
    }
  };

  const openCorrectionModal = (dossier: LifecycleDossier, mode: 'request-correction' | 'new-version') => {
    setCorrectionModalTarget({ dossier, mode });
    setCorrectionReasonInput('');
    setCorrectionError(null);
  };

  const handleCorrectionSubmit = async () => {
    if (!correctionModalTarget || submittingCorrection) return;
    const { dossier, mode } = correctionModalTarget;
    if (correctionReasonInput.trim().length < 5) {
      setCorrectionError('Provide a formal correction reason (minimum 5 characters).');
      return;
    }
    setSubmittingCorrection(true);
    setCorrectionError(null);
    try {
      if (mode === 'request-correction') {
        const res = await axios.post<LifecycleDossier>(
          `/api/evidence/dossiers/${dossier.dossier_id}/request-correction`,
          { reason: correctionReasonInput.trim() },
          { headers: getAuthHeaders() }
        );
        setCorrectionModalTarget(null);
        setIssueSuccess(`${res.data.dossier_number} flagged as Correction Required. Original issued dossier preserved.`);
        await fetchDossiers(page);
        if (selectedDossier?.dossier_id === dossier.dossier_id) {
          await openDossierDetail(dossier.dossier_id);
        }
      } else {
        const res = await axios.post<LifecycleDossier>(
          `/api/evidence/dossiers/${dossier.dossier_id}/new-version`,
          { reason: correctionReasonInput.trim() },
          { headers: getAuthHeaders() }
        );
        const createdV2 = res.data;
        setCorrectionModalTarget(null);
        setIssueSuccess(
          `Created New Version Draft ${createdV2.dossier_number} (v${createdV2.version ?? 2}) linked to ${dossier.dossier_number}. Original version preserved.`
        );
        setPage(1);
        await Promise.all([
          fetchDossiers(1),
          openDossierDetail(createdV2.dossier_id, { initialDossier: createdV2 }),
        ]);
      }
    } catch (err: any) {
      setCorrectionError(err.response?.data?.error || 'Failed to complete correction workflow.');
    } finally {
      setSubmittingCorrection(false);
    }
  };

  const handleDownloadPdf = async (dossier: DossierRecord) => {
    setDownloadingPdf(true);
    setDetailError(null);
    try {
      const res = await axios.get(`/api/evidence/dossiers/${dossier.dossier_id}/download`, {
        headers: getAuthHeaders(),
        responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${dossier.dossier_number}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setDetailError(err.response?.data?.error || 'Failed to download signed Court Dossier PDF.');
    } finally {
      setDownloadingPdf(false);
    }
  };

  const handleDownloadJsonLd = async (dossier: DossierRecord) => {
    setDownloadingJson(true);
    setDetailError(null);
    try {
      const res = await axios.get(`/api/evidence/dossiers/${dossier.dossier_id}/jsonld`, {
        headers: getAuthHeaders(),
        responseType: 'blob',
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${dossier.dossier_number}.jsonld`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err: any) {
      setDetailError(err.response?.data?.error || 'Failed to export signed JSON-LD package.');
    } finally {
      setDownloadingJson(false);
    }
  };

  const handleRevoke = async () => {
    if (!selectedDossier) return;
    if (revokeReason.trim().length < 5) {
      setRevokeError('Provide a formal revocation reason (minimum 5 characters).');
      return;
    }
    setRevoking(true);
    setRevokeError(null);
    try {
      const res = await axios.post<DossierRecord>(
        `/api/evidence/dossiers/${selectedDossier.dossier_id}/revoke`,
        { reason: revokeReason.trim() },
        { headers: getAuthHeaders() }
      );
      setSelectedDossier((prev) => (prev ? { ...prev, ...res.data } : res.data));
      setShowRevokePanel(false);
      setRevokeReason('');
      await fetchDossiers(page);
      await runLiveAudit(selectedDossier.dossier_id);
    } catch (err: any) {
      setRevokeError(err.response?.data?.error || 'Failed to revoke dossier.');
    } finally {
      setRevoking(false);
    }
  };

  // =========================================================================
  // Modals (shared across Detail View and Registry List View)
  // =========================================================================
  const editDraftModal = editingDraft ? (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div className="w-full max-w-2xl rounded-xl bg-[#151517] border border-[#343438] p-5 space-y-4 max-h-[90vh] overflow-y-auto">
        <div className="flex items-center justify-between border-b border-[#343438] pb-3">
          <div>
            <h3 className="text-sm font-bold text-[#F5F5F5]">
              Edit {normalizeDossierLifecycleStatus(editingDraft.status) === 'NEW_VERSION_DRAFT' ? 'New Version Draft' : 'Court Dossier Draft'} ·{' '}
              <span className="font-mono text-[var(--gold)]">{editingDraft.dossier_number}</span>
            </h3>
            <p className="text-xs text-[var(--text-caption)] mt-0.5">
              FIR: {editingDraft.fir_no || 'N/A'} · Version v{editingDraft.version ?? 1}
            </p>
          </div>
          <button type="button" onClick={() => setEditingDraft(null)} className="text-[#8A8A92] hover:text-white cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        {editDraftError && (
          <div className="p-3 rounded-lg bg-[#1C1011] border border-[var(--alert-fg)]/50 text-xs text-[var(--alert-fg)]">
            {editDraftError}
          </div>
        )}

        {normalizeDossierLifecycleStatus(editingDraft.status) === 'NEW_VERSION_DRAFT' && (
          <div>
            <label className="block text-[11px] font-semibold text-[#A3A3A3] uppercase mb-1.5">
              Correction Reason (Mandatory)
            </label>
            <textarea
              rows={2}
              value={editCorrectionReason}
              onChange={(e) => setEditCorrectionReason(e.target.value)}
              placeholder="Describe the correction justification (minimum 5 characters)..."
              className="w-full rounded-lg bg-[#101012] border border-[#343438] px-3 py-2 text-xs text-[#F5F5F5] placeholder-[#6B6B73] focus:outline-none focus:border-[var(--gold)]"
            />
          </div>
        )}

        <div>
          <label className="block text-[11px] font-semibold text-[#A3A3A3] uppercase mb-1.5">
            Draft Notes (Optional)
          </label>
          <textarea
            rows={2}
            value={editNotes}
            onChange={(e) => setEditNotes(e.target.value)}
            placeholder="Optional administrative notes prior to formal Ed25519 issuance..."
            className="w-full rounded-lg bg-[#101012] border border-[#343438] px-3 py-2 text-xs text-[#F5F5F5] placeholder-[#6B6B73] focus:outline-none focus:border-[var(--gold)]"
          />
        </div>

        <div className="space-y-2">
          <label className="block text-[11px] font-semibold text-[#A3A3A3] uppercase">
            Exhibits Included ({editReportIds.length} selected)
          </label>
          {editCaseExhibits.length === 0 ? (
            <p className="text-xs text-[#8A8A92]">Loading case exhibits...</p>
          ) : (
            <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
              {editCaseExhibits.map((ex) => {
                const checked = editReportIds.includes(ex.report_id);
                return (
                  <label
                    key={ex.report_id}
                    className={`p-3 rounded-lg border flex items-start gap-3 cursor-pointer ${
                      !ex.has_baseline
                        ? 'bg-[#101012]/50 border-[#28282C] opacity-55 cursor-not-allowed'
                        : checked
                          ? 'bg-[#1F1B12] border-[var(--gold)]'
                          : 'bg-[#101012] border-[#343438]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      disabled={!ex.has_baseline || savingDraft}
                      checked={checked}
                      onChange={() =>
                        setEditReportIds((prev) =>
                          prev.includes(ex.report_id) ? prev.filter((id) => id !== ex.report_id) : [...prev, ex.report_id]
                        )
                      }
                      className="mt-0.5 accent-[#F5C542]"
                    />
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-[#F5F5F5] truncate">
                          Report #{ex.report_id} · {ex.file_name}
                        </span>
                        <StatusBadge variant={ex.has_baseline ? 'done' : 'alert'} label={ex.has_baseline ? 'Baseline Ready' : 'Missing Baseline'} />
                      </div>
                      <p className="text-[11px] font-mono text-[var(--text-hash)] truncate mt-0.5">
                        SHA-256: {ex.sha256_hash || 'Missing'}
                      </p>
                    </div>
                  </label>
                );
              })}
            </div>
          )}
        </div>

        <div className="flex justify-end gap-2 pt-3 border-t border-[#343438]">
          <button
            type="button"
            disabled={savingDraft}
            onClick={() => setEditingDraft(null)}
            className="h-9 px-3.5 rounded-lg border border-[var(--btn-outline-border)] text-xs text-[var(--btn-outline-fg)] cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={savingDraft || editReportIds.length === 0}
            onClick={handleSaveDraftEdit}
            className="btn-yellow h-9 px-4 text-xs cursor-pointer disabled:opacity-50"
          >
            {savingDraft ? 'Saving...' : 'Save Draft Changes'}
          </button>
        </div>
      </div>
    </div>
  ) : null;

  const correctionWorkflowModal = correctionModalTarget ? (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-xl bg-[#151517] border border-[#343438] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[#343438] pb-3">
          <div>
            <h3 className="text-sm font-bold text-[#F5F5F5]">
              {correctionModalTarget.mode === 'request-correction'
                ? 'Flag Dossier for Correction'
                : 'Create Corrected New Version'}
            </h3>
            <p className="text-xs text-[var(--text-caption)] mt-0.5">
              Source: <span className="font-mono text-[var(--gold)]">{correctionModalTarget.dossier.dossier_number}</span> (v{correctionModalTarget.dossier.version ?? 1})
            </p>
          </div>
          <button type="button" onClick={() => setCorrectionModalTarget(null)} className="text-[#8A8A92] hover:text-white cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-3 rounded-lg bg-[#101012] border border-[#28282C] text-xs text-[#A3A3A3] leading-relaxed">
          {correctionModalTarget.mode === 'request-correction'
            ? 'The original issued dossier, manifest digest, PDF, and Ed25519 signature remain strictly preserved while status transitions to Correction Required.'
            : 'Creates a linked New Version Draft for editing and fresh Ed25519 signing. The original dossier reference, signatures, and audit history remain immutable.'}
        </div>

        <div>
          <label className="block text-[11px] font-semibold text-[#A3A3A3] uppercase mb-1.5">
            Mandatory Correction Reason
          </label>
          <textarea
            rows={3}
            value={correctionReasonInput}
            onChange={(e) => setCorrectionReasonInput(e.target.value)}
            placeholder="Enter official reason requiring a corrected version (minimum 5 characters)..."
            className="w-full rounded-lg bg-[#101012] border border-[#343438] px-3 py-2 text-xs text-[#F5F5F5] placeholder-[#6B6B73] focus:outline-none focus:border-[var(--gold)]"
          />
          {correctionError && <p className="text-xs text-[var(--alert-fg)] mt-1.5">{correctionError}</p>}
        </div>

        <div className="flex justify-end gap-2 pt-2 border-t border-[#343438]">
          <button
            type="button"
            disabled={submittingCorrection}
            onClick={() => setCorrectionModalTarget(null)}
            className="h-9 px-3.5 rounded-lg border border-[var(--btn-outline-border)] text-xs text-[var(--btn-outline-fg)] cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={submittingCorrection}
            onClick={handleCorrectionSubmit}
            className="btn-yellow h-9 px-4 text-xs cursor-pointer disabled:opacity-50"
          >
            {submittingCorrection
              ? 'Processing...'
              : correctionModalTarget.mode === 'request-correction'
                ? 'Flag Correction Required'
                : 'Create New Version Draft'}
          </button>
        </div>
      </div>
    </div>
  ) : null;

  // =========================================================================
  // Detail View
  // =========================================================================
  if (selectedDossier) {
    const normStatus = normalizeDossierLifecycleStatus(selectedDossier.status);
    const isDraft = normStatus === 'DRAFT' || normStatus === 'NEW_VERSION_DRAFT';
    const isIssued = normStatus === 'ISSUED';
    const isRevoked = normStatus === 'REVOKED';
    const isCorrectionRequired = normStatus === 'CORRECTION_REQUIRED';
    const isSuperseded = normStatus === 'SUPERSEDED';
    const currentVersion = selectedDossier.version ?? 1;
    const versionsList = selectedDossier.versions || [];
    const revocationHistory = selectedDossier.revocation_history || [];

    const manifest = selectedDossier.manifest || {};
    const exhibits: DossierExhibitRecord[] =
      (selectedDossier.exhibits && selectedDossier.exhibits.length > 0)
        ? selectedDossier.exhibits
        : (manifest.exhibits || []).map((ex: any, i: number) => ({
            exhibit_order: ex.exhibit_order ?? i + 1,
            exhibit_code: ex.exhibit_code ?? `EXH-0${i + 1}`,
            logical_filename: ex.file_name ?? 'Exhibit',
            baseline_sha256: ex.baseline_sha256 ?? '',
            md5_hash: ex.md5_hash,
            leaf_index: ex.leaf_index ?? i,
            leaf_sha256: ex.leaf_sha256,
            inclusion_proof: ex.inclusion_proof || [],
            blockchain_status: ex.blockchain_anchor?.status || 'unanchored',
          }));

    const custodyEvents: any[] = manifest.custody_ledger || [];
    const merkleSec = manifest.merkle_notarization || {};
    const merkleRoot = selectedDossier.merkle_root || merkleSec.merkle_root || null;
    const p1 = auditResult?.plane_1_digital_signature;
    const p2 = auditResult?.plane_2_manifest_and_artifact;
    const p3 = auditResult?.plane_3_database_sync;
    const p4 = auditResult?.plane_4_physical_evidence;
    const p5 = auditResult?.plane_5_blockchain;
    const verifyUrl = selectedDossier.public_reference
      ? `/verify-exhibit?ref=${encodeURIComponent(selectedDossier.public_reference)}`
      : `/verify-exhibit/${encodeURIComponent(selectedDossier.dossier_number)}`;

    return (
      <div className="space-y-4">
        <div className="ciphora-card p-5 space-y-5">
          {/* Header Bar */}
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-[#343438] pb-4">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => {
                  setSelectedDossier(null);
                  setAuditResult(null);
                  setIssuedSummaryRecord(null);
                  setRevocationFocusOpen(false);
                }}
                className="h-9 px-2.5 rounded-lg bg-[#19191C] border border-[#343438] text-[#CFC9BB] hover:border-[var(--gold)] flex items-center gap-1.5 text-xs cursor-pointer"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                <span>Registry</span>
              </button>
              <div className="min-w-0">
                <div className="flex items-center gap-2.5 flex-wrap">
                  <h2 className="text-base font-bold font-mono text-[var(--gold)] truncate">
                    {selectedDossier.dossier_number}
                  </h2>
                  <StatusBadge variant={mapDossierStatusVariant(selectedDossier.status)} label={getDossierStatusLabel(selectedDossier.status)} />
                  <span className="px-2 py-0.5 rounded bg-[#19191C] border border-[#343438] text-[11px] font-mono text-[#CFC9BB]">
                    v{currentVersion}
                  </span>
                  {isIssued && (
                    <span className="px-2 py-0.5 rounded bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-[11px] font-semibold text-[var(--status-done-fg)]">
                      Already Issued
                    </span>
                  )}
                  <span className="text-[11px] font-mono text-[var(--text-caption)]">
                    {selectedDossier.dossier_scope || 'SINGLE_EXHIBIT'} ({selectedDossier.exhibit_count || exhibits.length} exhibits)
                  </span>
                </div>
                <p className="text-xs text-[var(--text-caption)] mt-0.5">
                  FIR: {selectedDossier.fir_no || 'N/A'} · {selectedDossier.crime_type || 'Forensic Case'} ·{' '}
                  {isDraft
                    ? `Draft created ${formatUtcTimestamp(selectedDossier.generated_at)} UTC`
                    : `Issued: ${formatUtcTimestamp(selectedDossier.issued_at || selectedDossier.generated_at)} UTC`}
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              {/* DRAFT / NEW_VERSION_DRAFT Actions: View (already open), Edit, Issue */}
              {isDraft && canIssueOrRevoke && (
                <>
                  <button
                    type="button"
                    onClick={() => openEditDraftModal(selectedDossier)}
                    className="h-9 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer"
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    disabled={issuing}
                    onClick={() => handleIssueDraft(selectedDossier)}
                    className="btn-yellow text-xs h-9 px-3.5 inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    {issuing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                    <span>{issuing ? 'Issuing...' : (normStatus === 'NEW_VERSION_DRAFT' ? 'Issue New Version' : 'Issue Dossier')}</span>
                  </button>
                </>
              )}

              {/* ISSUED / SUPERSEDED Actions: Download, Verify, Public Portal (+ Correction/Revoke for Issued) */}
              {(isIssued || isSuperseded) && (
                <>
                  <button
                    type="button"
                    onClick={() => handleDownloadPdf(selectedDossier)}
                    disabled={downloadingPdf}
                    className="btn-yellow text-xs h-9 px-3.5 inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>{downloadingPdf ? 'Preparing PDF...' : 'Download Dossier PDF'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setActiveTab('validation');
                      runLiveAudit(selectedDossier.dossier_id);
                    }}
                    disabled={runningAudit}
                    className="h-9 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                  >
                    <span>{runningAudit ? 'Verifying...' : 'Verify'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadJsonLd(selectedDossier)}
                    disabled={downloadingJson}
                    className="h-9 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>{downloadingJson ? 'Exporting...' : 'Export JSON-LD'}</span>
                  </button>
                  <a
                    href={verifyUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="h-9 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs inline-flex items-center gap-1.5"
                  >
                    <QrCode className="w-3.5 h-3.5 text-[var(--gold)]" />
                    <span>Public Portal</span>
                  </a>
                </>
              )}

              {isIssued && canIssueOrRevoke && (
                <>
                  <button
                    type="button"
                    onClick={() => openCorrectionModal(selectedDossier, 'request-correction')}
                    className="h-9 px-3 rounded-lg border border-[#3a3020] bg-[#1f1b14] text-[#c9a86a] hover:border-[var(--gold)] text-xs cursor-pointer"
                  >
                    Request Correction
                  </button>
                  <button
                    type="button"
                    onClick={() => setShowRevokePanel((v) => !v)}
                    className="h-9 px-3 rounded-lg border border-[var(--alert-fg)]/50 text-[var(--alert-fg)] hover:bg-[var(--alert-fg)]/10 text-xs cursor-pointer"
                  >
                    Revoke
                  </button>
                </>
              )}

              {/* CORRECTION_REQUIRED Actions: Create New Version */}
              {isCorrectionRequired && canIssueOrRevoke && (
                <button
                  type="button"
                  onClick={() => openCorrectionModal(selectedDossier, 'new-version')}
                  className="btn-yellow text-xs h-9 px-3.5 cursor-pointer"
                >
                  Create New Version
                </button>
              )}

              {/* REVOKED Actions: View Revocation History (+ Create New Version only via correction workflow) */}
              {isRevoked && (
                <>
                  <button
                    type="button"
                    onClick={() => setRevocationFocusOpen((v) => !v)}
                    className="h-9 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer"
                  >
                    {revocationFocusOpen ? 'Hide Revocation History' : 'View Revocation History'}
                  </button>
                  {canIssueOrRevoke && !selectedDossier.superseded_by_id && (
                    <button
                      type="button"
                      onClick={() => openCorrectionModal(selectedDossier, 'new-version')}
                      className="h-9 px-3 rounded-lg border border-[#3a3020] bg-[#1f1b14] text-[#c9a86a] hover:border-[var(--gold)] text-xs cursor-pointer"
                    >
                      Create Corrected New Version
                    </button>
                  )}
                </>
              )}
            </div>
          </div>

          {isDraft && (
            <div className="p-3.5 rounded-lg bg-[#19191C] border border-[#343438] text-xs text-[#CFC9BB] space-y-1">
              <p className="font-semibold text-[#F5F5F5]">
                {normStatus === 'NEW_VERSION_DRAFT'
                  ? `New Version Draft (v${currentVersion}) — Not Yet Issued`
                  : 'Draft Dossier — Not Yet Issued'}
              </p>
              <p className="text-[#A3A3A3]">
                This version has not been cryptographically signed yet. Edit exhibit selections or issue when ready; issuing generates a new Ed25519 signature, PDF, QR code, and CQRF token.
              </p>
              {selectedDossier.correction_reason && (
                <p className="text-[#c9a86a]">Correction Reason: {selectedDossier.correction_reason}</p>
              )}
            </div>
          )}

          {isCorrectionRequired && (
            <div className="p-3.5 rounded-lg bg-[#1f1b14] border border-[#3a3020] text-xs text-[#c9a86a] space-y-1">
              <p className="font-semibold">CORRECTION REQUIRED — ORIGINAL DOSSIER PRESERVED</p>
              <p>
                Reason: {selectedDossier.correction_reason || 'Administrative correction requested.'} Use Create New Version to prepare v{currentVersion + 1} without altering {selectedDossier.dossier_number}.
              </p>
            </div>
          )}

          {isSuperseded && (
            <div className="p-3.5 rounded-lg bg-[#1f1b14] border border-[#3a3020] text-xs text-[#c9a86a] flex flex-wrap items-center justify-between gap-2">
              <span>
                This version (v{currentVersion}) has been superseded by a newer issued version while retaining its original signature and history.
              </span>
              {selectedDossier.superseded_by_id && (
                <button
                  type="button"
                  onClick={() => openDossierDetail(selectedDossier.superseded_by_id!)}
                  className="text-xs font-semibold text-[#F5C542] underline cursor-pointer"
                >
                  Open Superseding Version
                </button>
              )}
            </div>
          )}

          {/* Version Lineage Strip */}
          {versionsList.length > 1 && (
            <div className="p-3 rounded-lg bg-[#101012] border border-[#343438] space-y-2">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[var(--text-caption)]">
                Version History ({versionsList.length} versions)
              </div>
              <div className="flex flex-wrap gap-2">
                {versionsList.map((v) => {
                  const activeItem = v.dossier_id === selectedDossier.dossier_id;
                  return (
                    <button
                      key={v.dossier_id}
                      type="button"
                      onClick={() => !activeItem && openDossierDetail(v.dossier_id)}
                      className={`px-3 py-1.5 rounded-lg border text-xs text-left transition-colors ${
                        activeItem
                          ? 'bg-[#1F1B12] border-[var(--gold)] text-[#F5F5F5]'
                          : 'bg-[#16161A] border-[#28282C] text-[#A3A3A3] hover:border-[var(--gold)] cursor-pointer'
                      }`}
                    >
                      <span className="font-mono font-semibold text-[var(--gold)]">v{v.version}</span> ·{' '}
                      <span className="font-mono">{v.dossier_number}</span> ·{' '}
                      <span>{getDossierStatusLabel(v.status)}</span>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Dedicated Post-Issuance Success Panel */}
          {issuedSummaryRecord && issuedSummaryRecord.dossier_id === selectedDossier.dossier_id ? (
            <div
              data-testid="dossier-issuance-success-panel"
              className="p-4 sm:p-5 rounded-[10px] bg-[#101012] border border-[#4A3D22] space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#28282C]">
                <div className="flex flex-wrap items-center gap-2.5">
                  <CheckCircle2 className="w-4 h-4 text-[var(--gold)] shrink-0" />
                  <span className="text-sm font-bold text-[#F5F5F5]">Court Dossier Issued Successfully</span>
                  <span className="font-mono text-xs font-semibold text-[var(--gold)]">
                    {issuedSummaryRecord.dossier_number}
                  </span>
                  <StatusBadge variant="done" label={`${issuedSummaryRecord.status || 'ACTIVE'} · Signed`} />
                </div>
                <button
                  type="button"
                  aria-label="Dismiss issuance confirmation"
                  onClick={() => {
                    setIssuedSummaryRecord(null);
                    setIssueSuccess(null);
                  }}
                  className="text-[#8A8A92] hover:text-white cursor-pointer p-1"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-[196px_minmax(0,1fr)] gap-5 items-center">
                {/* Centered Scannable Square QR */}
                <div className="flex flex-col items-center justify-center text-center space-y-2">
                  {qrSvg ? (
                    <div
                      data-testid="issued-qr-container"
                      className="bg-white p-3 rounded-[8px] w-44 h-44 aspect-square mx-auto flex items-center justify-center [&>svg]:block [&>svg]:w-full [&>svg]:h-full print:border print:border-black/30"
                      dangerouslySetInnerHTML={{ __html: qrSvg }}
                    />
                  ) : (
                    <div className="w-44 h-44 aspect-square mx-auto rounded-[8px] border border-dashed border-[#343438] flex items-center justify-center text-xs text-[#8A8A92]">
                      QR unavailable
                    </div>
                  )}
                  {(issuedSummaryRecord.public_reference || selectedDossier.public_reference) && (
                    <p
                      className="text-[11px] font-mono text-[var(--text-hash)] max-w-[196px] truncate"
                      title={issuedSummaryRecord.public_reference || selectedDossier.public_reference || ''}
                    >
                      {issuedSummaryRecord.public_reference || selectedDossier.public_reference}
                    </p>
                  )}
                </div>

                {/* Details, Verification Instructions & Aligned Actions */}
                <div className="space-y-3 min-w-0">
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                    <div className="p-2.5 rounded-[8px] bg-[#16161A] border border-[#28282C]">
                      <div className="text-[11px] text-[var(--text-caption)]">Dossier Reference ID</div>
                      <div className="font-mono font-semibold text-[#F5C542] mt-0.5 truncate">
                        {issuedSummaryRecord.dossier_number}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-[8px] bg-[#16161A] border border-[#28282C]">
                      <div className="text-[11px] text-[var(--text-caption)]">Issuance Status</div>
                      <div className="text-[#F5F5F5] font-semibold mt-0.5">
                        {issuedSummaryRecord.status} · {issuedSummaryRecord.exhibit_count ?? exhibits.length}{' '}
                        {(issuedSummaryRecord.exhibit_count ?? exhibits.length) === 1 ? 'Exhibit' : 'Exhibits'}
                      </div>
                    </div>
                  </div>

                  <div className="p-3 rounded-[8px] bg-[#16161A] border border-[#28282C] text-xs text-[#A3A3A3] leading-relaxed">
                    <strong className="text-[#F5F5F5]">Verification Instructions:</strong> Scan the QR code with any
                    verifier device, submit Reference ID{' '}
                    <code className="font-mono text-[#F5C542]">{issuedSummaryRecord.dossier_number}</code>, or upload
                    the downloaded PDF in the CIPHORA Public Evidence Verification Portal.
                  </div>

                  <div className="flex flex-wrap items-center gap-2.5 pt-1">
                    <button
                      type="button"
                      onClick={() => {
                        setActiveTab('overview');
                        document.getElementById('dossier-detail-tabs')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                      }}
                      className="h-9 px-3.5 rounded-[8px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] hover:text-[#F5F5F5] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <FileCheck className="w-3.5 h-3.5" />
                      <span>View Dossier</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadPdf(selectedDossier)}
                      disabled={downloadingPdf}
                      className="btn-yellow h-9 px-3.5 text-xs inline-flex items-center gap-1.5 cursor-pointer"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>{downloadingPdf ? 'Preparing PDF...' : 'Download PDF'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => runLiveAudit(selectedDossier.dossier_id)}
                      disabled={runningAudit}
                      className="h-9 px-3.5 rounded-[8px] border border-[#6b5820] text-[#F5C542] hover:bg-[#1F1B12] text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      {runningAudit ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                      <span>{runningAudit ? 'Verifying...' : 'Verify Dossier'}</span>
                    </button>
                    <a
                      href={verifyUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="h-9 px-3.5 rounded-[8px] border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs font-medium inline-flex items-center gap-1.5"
                    >
                      <ExternalLink className="w-3.5 h-3.5 text-[var(--gold)]" />
                      <span>Public Portal</span>
                    </a>
                  </div>
                </div>
              </div>
            </div>
          ) : issueSuccess ? (
            <div className="p-3 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)] flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-[var(--gold)] flex-shrink-0" />
                <span>{issueSuccess}</span>
              </div>
              <button
                type="button"
                aria-label="Dismiss issuance confirmation"
                onClick={() => setIssueSuccess(null)}
                className="text-[#8A8A92] hover:text-white cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          ) : null}

          {detailError && (
            <div className="p-3 rounded-lg bg-[#1C1011] border border-[var(--alert-fg)]/50 text-xs text-[var(--alert-fg)] flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 flex-shrink-0" />
              <span>{detailError}</span>
            </div>
          )}

          {/* Revocation Form Panel */}
          {showRevokePanel && (
            <div className="p-4 rounded-lg bg-[#1C1011]/70 border border-[var(--alert-fg)]/40 space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="text-xs font-bold text-[var(--alert-fg)] uppercase tracking-wider">
                  Formal Dossier Revocation (Preserves Historical Record)
                </h3>
                <button type="button" onClick={() => setShowRevokePanel(false)} className="text-[#8A8A92] hover:text-white cursor-pointer">
                  <X className="w-4 h-4" />
                </button>
              </div>
              <textarea
                rows={2}
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                placeholder="Enter official revocation reason (minimum 5 characters)..."
                className="w-full rounded-lg bg-[#101012] border border-[#343438] px-3 py-2 text-xs text-[#F5F5F5] placeholder-[#6B6B73] focus:outline-none focus:border-[var(--alert-fg)]"
              />
              {revokeError && <p className="text-xs text-[var(--alert-fg)]">{revokeError}</p>}
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setShowRevokePanel(false)}
                  className="h-8 px-3 rounded-lg border border-[var(--btn-outline-border)] text-xs text-[var(--btn-outline-fg)] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleRevoke}
                  disabled={revoking}
                  className="h-8 px-3.5 rounded-lg bg-[var(--alert-fg)] text-white text-xs font-semibold cursor-pointer disabled:opacity-50"
                >
                  {revoking ? 'Revoking...' : 'Confirm Revocation'}
                </button>
              </div>
            </div>
          )}

          {/* Revoked Notice & Revocation History */}
          {(selectedDossier.status === 'REVOKED' || revocationFocusOpen) && (
            <div className="p-3.5 rounded-lg bg-[#1C1011] border border-[var(--alert-fg)]/50 text-xs text-[var(--alert-fg)] space-y-1.5">
              <p className="font-bold">THIS COURT DOSSIER IS REVOKED</p>
              <p className="text-[#E5B4B6]">
                Reason: {selectedDossier.revocation_reason || 'N/A'} · Revoked By: {selectedDossier.revoked_by_name || 'Administrator'} · Revoked At: {formatUtcTimestamp(selectedDossier.revoked_at)} UTC
              </p>
              {revocationHistory.length > 0 && (
                <div className="pt-1.5 border-t border-[var(--alert-fg)]/25 space-y-1 text-[#E5B4B6]">
                  <p className="font-semibold text-[11px] uppercase tracking-wider text-[var(--alert-fg)]">Revocation History Log</p>
                  {revocationHistory.map((rev) => (
                    <p key={rev.dossier_id} className="font-mono text-[11px]">
                      v{rev.version} ({rev.dossier_number}) · {formatUtcTimestamp(rev.revoked_at)} UTC · Actor: {rev.revoked_by_name || 'Administrator'} · {rev.revocation_reason}
                    </p>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Tabs */}
          <div id="dossier-detail-tabs" className="flex items-center gap-1 border-b border-[#343438] overflow-x-auto">
            {([
              { id: 'overview', label: 'Overview' },
              { id: 'evidence', label: `Evidence (${exhibits.length})` },
              { id: 'custody', label: `Chain of Custody (${custodyEvents.length})` },
              { id: 'merkle', label: 'Merkle Proof' },
              { id: 'validation', label: '5-Plane Validation' },
            ] as const).map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setActiveTab(t.id)}
                className={`px-3.5 py-2.5 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap cursor-pointer ${
                  activeTab === t.id
                    ? 'border-[var(--gold)] text-[var(--gold)]'
                    : 'border-transparent text-[#8A8A92] hover:text-[#F5F5F5]'
                }`}
              >
                {t.label}
              </button>
            ))}
          </div>

          {loadingDetail && (
            <div className="py-8 text-center text-xs text-[#8A8A92]">Loading dossier manifest and cryptographic proofs...</div>
          )}

          {/* Tab 1: Overview + Live QR */}
          {!loadingDetail && activeTab === 'overview' && (
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-8 grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                  <span className="text-[11px] font-semibold text-[var(--text-caption)] uppercase">Case Reference</span>
                  <p className="text-sm font-semibold text-[#F5F5F5]">{selectedDossier.fir_no || 'N/A'}</p>
                  <p className="text-[11px] text-[#8A8A92]">{selectedDossier.crime_type || 'N/A'}</p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                  <span className="text-[11px] font-semibold text-[var(--text-caption)] uppercase">Issuance Attribution</span>
                  <p className="text-sm font-semibold text-[#F5F5F5] truncate">{selectedDossier.issuing_officer_name || 'Authorized Officer'}</p>
                  <p className="text-[11px] text-[#8A8A92] font-mono">{selectedDossier.generated_at || 'N/A'}</p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                  <span className="text-[11px] font-semibold text-[var(--text-caption)] uppercase">Digital Signature</span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-mono text-[#F5F5F5]">{selectedDossier.signing_algorithm}</span>
                    {auditResult ? (
                      <StatusBadge
                        variant={p1?.verified ? 'done' : 'alert'}
                        label={p1?.verified ? 'Signature valid' : (p1?.status_code || 'Invalid')}
                      />
                    ) : (
                      <StatusBadge variant="idle" label={runningAudit ? 'Checking' : 'Pending audit'} />
                    )}
                  </div>
                  <p className="text-[11px] font-mono text-[var(--text-caption)] truncate">
                    Key: {selectedDossier.signing_key_id} ({selectedDossier.public_key_fingerprint || 'no fp'})
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                  <span className="text-[11px] font-semibold text-[var(--text-caption)] uppercase">Manifest & PDF Digests</span>
                  <p className="text-[11px] font-mono text-[var(--text-hash)] truncate" title={selectedDossier.manifest_sha256}>
                    Manifest: {selectedDossier.manifest_sha256}
                  </p>
                  <p className="text-[11px] font-mono text-[var(--text-hash)] truncate" title={selectedDossier.pdf_sha256}>
                    PDF: {selectedDossier.pdf_sha256}
                  </p>
                </div>
                <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] sm:col-span-2 space-y-1">
                  <span className="text-[11px] font-semibold text-[var(--text-caption)] uppercase">RFC 6962 Merkle Tree</span>
                  {merkleRoot ? (
                    <p className="text-xs font-mono text-[var(--gold)] break-all">{merkleRoot}</p>
                  ) : (
                    <p className="text-xs text-[#8A8A92]">Single-exhibit manifest (v{selectedDossier.manifest_version}) — standalone canonical SHA-256 digest</p>
                  )}
                </div>
              </div>

              {/* Scannable QR Card */}
              <div className="lg:col-span-4 p-5 rounded-lg bg-[#101012] border border-[#343438] flex flex-col items-center justify-center text-center space-y-3">
                <span className="text-[11px] font-semibold text-[var(--text-caption)] uppercase tracking-wider">
                  Judicial Verification QR
                </span>
                {qrSvg ? (
                  <div
                    className="bg-white p-3 rounded-[8px] w-44 h-44 aspect-square mx-auto flex items-center justify-center [&>svg]:block [&>svg]:w-full [&>svg]:h-full print:border print:border-black/30"
                    dangerouslySetInnerHTML={{ __html: qrSvg }}
                  />
                ) : (
                  <div className="w-44 h-44 aspect-square mx-auto rounded-[8px] border border-dashed border-[#343438] flex items-center justify-center text-xs text-[#8A8A92]">
                    QR unavailable
                  </div>
                )}
                {selectedDossier.public_reference && (
                  <p className="text-[11px] font-mono text-[var(--text-hash)] max-w-full break-all line-clamp-2" title={selectedDossier.public_reference}>
                    {selectedDossier.public_reference}
                  </p>
                )}
                <a
                  href={verifyUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-xs text-[var(--gold)] hover:underline inline-flex items-center gap-1"
                >
                  <span>Open Verification Link</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              </div>
            </div>
          )}

          {/* Tab 2: Evidence Exhibits */}
          {!loadingDetail && activeTab === 'evidence' && (
            <div className="space-y-3">
              <div className="overflow-x-auto rounded-lg border border-[#343438]">
                <table className="w-full text-left text-xs border-collapse">
                  <thead className="bg-[#101012] text-[var(--text-caption)] border-b border-[#343438]">
                    <tr>
                      <th className="py-2.5 px-3 font-semibold">Code</th>
                      <th className="py-2.5 px-3 font-semibold">Logical Filename</th>
                      <th className="py-2.5 px-3 font-semibold">Baseline SHA-256</th>
                      <th className="py-2.5 px-3 font-semibold">Leaf Index</th>
                      <th className="py-2.5 px-3 font-semibold">Blockchain</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#343438]">
                    {exhibits.map((ex, i) => (
                      <tr key={ex.exhibit_code || i} className="hover:bg-[#222225]/40">
                        <td className="py-2.5 px-3 font-mono font-semibold text-[var(--gold)]">{ex.exhibit_code}</td>
                        <td className="py-2.5 px-3 text-[#F5F5F5]">{ex.logical_filename}</td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-[var(--text-hash)]">{ex.baseline_sha256}</td>
                        <td className="py-2.5 px-3 font-mono text-[#A3A3A3]">#{ex.leaf_index}</td>
                        <td className="py-2.5 px-3">
                          <StatusBadge
                            variant={ex.blockchain_status === 'confirmed' ? 'done' : (ex.blockchain_status === 'mismatch' ? 'alert' : 'idle')}
                            label={ex.blockchain_status || 'unanchored'}
                          />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Tab 3: Chain of Custody */}
          {!loadingDetail && activeTab === 'custody' && (
            <div className="space-y-3">
              {custodyEvents.length === 0 ? (
                <div className="p-6 rounded-lg bg-[#101012] border border-[#343438] text-center text-xs text-[#8A8A92]">
                  No custody events snapshotted in this dossier manifest.
                </div>
              ) : (
                <div className="overflow-x-auto rounded-lg border border-[#343438]">
                  <table className="w-full text-left text-xs border-collapse">
                    <thead className="bg-[#101012] text-[var(--text-caption)] border-b border-[#343438]">
                      <tr>
                        <th className="py-2.5 px-3 font-semibold">Timestamp (UTC)</th>
                        <th className="py-2.5 px-3 font-semibold">Exhibit</th>
                        <th className="py-2.5 px-3 font-semibold">Action</th>
                        <th className="py-2.5 px-3 font-semibold">Source &rarr; Destination</th>
                        <th className="py-2.5 px-3 font-semibold">Integrity</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#343438]">
                      {custodyEvents.map((ev, idx) => (
                        <tr key={ev.custody_id ?? idx} className="hover:bg-[#222225]/40">
                          <td className="py-2.5 px-3 font-mono text-[11px] text-[#A3A3A3]">{ev.event_timestamp || 'N/A'}</td>
                          <td className="py-2.5 px-3 font-mono text-[var(--gold)]">{ev.exhibit_code || (ev.report_id ? `#${ev.report_id}` : 'EXH-01')}</td>
                          <td className="py-2.5 px-3 text-[#F5F5F5]">{ev.action_type}</td>
                          <td className="py-2.5 px-3 text-[#CFC9BB]">
                            {ev.source_custodian_name || 'Origin'} &rarr; {ev.destination_custodian_name || ev.actor_name || 'Custodian'}
                          </td>
                          <td className="py-2.5 px-3">
                            <StatusBadge
                              variant={(ev.integrity_status || '').toUpperCase() === 'VERIFIED' ? 'done' : 'moved'}
                              label={ev.integrity_status || ev.transfer_status || 'RECORDED'}
                            />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* Tab 4: Merkle Proof */}
          {!loadingDetail && activeTab === 'merkle' && (
            <div className="space-y-4">
              {!merkleRoot ? (
                <div className="p-6 rounded-lg bg-[#101012] border border-[#343438] text-xs text-[#8A8A92]">
                  This dossier uses Manifest v{selectedDossier.manifest_version} (single exhibit without a multi-leaf Merkle tree). Multi-exhibit case dossiers generate RFC 6962 trees with per-exhibit inclusion proofs.
                </div>
              ) : (
                <>
                  <div className="p-4 rounded-lg bg-[#101012] border border-[#343438] space-y-1.5 font-mono text-xs">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <span className="text-[var(--text-caption)] uppercase text-[11px]">RFC 6962 Root (0x00 Leaf / 0x01 Node)</span>
                      <StatusBadge
                        variant={p2?.merkle_verification?.valid ? 'done' : (p2?.merkle_verification ? 'alert' : 'idle')}
                        label={p2?.merkle_verification?.valid ? 'All proofs verified' : (runningAudit ? 'Verifying...' : 'Run audit')}
                      />
                    </div>
                    <p className="text-[var(--gold)] break-all">{merkleRoot}</p>
                  </div>
                  <div className="space-y-2.5">
                    {exhibits.map((ex, i) => (
                      <div key={ex.exhibit_code || i} className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-2">
                        <div className="flex items-center justify-between gap-2 flex-wrap text-xs">
                          <span className="font-mono font-semibold text-[var(--gold)]">
                            {ex.exhibit_code} · Leaf #{ex.leaf_index} ({ex.logical_filename})
                          </span>
                          <span className="font-mono text-[11px] text-[var(--text-hash)]">
                            {(ex.inclusion_proof || []).length} proof sibling step(s)
                          </span>
                        </div>
                        <p className="text-[11px] font-mono text-[#A3A3A3] break-all">
                          Leaf SHA-256: {ex.leaf_sha256 || 'N/A'}
                        </p>
                        {(ex.inclusion_proof || []).length > 0 && (
                          <div className="space-y-1 pt-1 border-t border-[#252529]">
                            {(ex.inclusion_proof || []).map((step, sIdx) => (
                              <p key={sIdx} className="text-[11px] font-mono text-[var(--text-caption)] break-all">
                                Step {sIdx + 1} [{step.position.toUpperCase()}]: {step.hash}
                              </p>
                            ))}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          )}

          {/* Tab 5: Dynamic 5-Plane Validation */}
          {!loadingDetail && activeTab === 'validation' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-3 flex-wrap">
                <div className="flex items-center gap-2.5">
                  <span className="text-xs font-semibold text-[#CFC9BB]">Live Cryptographic & Registry Audit</span>
                  {auditResult && (
                    <StatusBadge
                      variant={mapVerdictVariant(auditResult.overall_authentic, auditResult.status)}
                      label={auditResult.verdict || (auditResult.overall_authentic ? 'VERIFIED AUTHENTIC' : 'FAILED')}
                    />
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => runLiveAudit(selectedDossier.dossier_id)}
                  disabled={runningAudit}
                  className="btn-yellow text-xs h-9 px-3.5 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${runningAudit ? 'animate-spin' : ''}`} />
                  <span>{runningAudit ? 'Auditing...' : 'Re-Run 5-Plane Audit'}</span>
                </button>
              </div>

              {auditResult ? (
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#F5F5F5]">Plane 1: Ed25519 Signature</span>
                      <StatusBadge variant={p1?.verified ? 'done' : 'alert'} label={p1?.verified ? 'Verified' : (p1?.status_code || 'Invalid')} />
                    </div>
                    <p className="text-[#A3A3A3]">{p1?.reason}</p>
                    <p className="font-mono text-[11px] text-[var(--text-hash)]">
                      Key: {p1?.signing_key_id || p1?.key_id} · FP: {p1?.public_key_fingerprint || p1?.fingerprint}
                    </p>
                  </div>

                  <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#F5F5F5]">Plane 2: Manifest, PDF & Merkle</span>
                      <StatusBadge
                        variant={(p2?.manifest_matched && p2?.artifact_verified && (p2?.merkle_verification?.valid ?? true)) ? 'done' : 'alert'}
                        label={(p2?.manifest_matched && p2?.artifact_verified && (p2?.merkle_verification?.valid ?? true)) ? 'Matched' : 'Mismatch'}
                      />
                    </div>
                    <p className="text-[#A3A3A3]">
                      Manifest Digest: {p2?.manifest_matched ? 'Matched' : 'Mismatch'} · Stored PDF: {p2?.artifact_status || (p2?.artifact_verified ? 'Matched' : 'Tampered')}
                    </p>
                    {p2?.merkle_verification?.applicable && (
                      <p className="text-[#A3A3A3]">
                        RFC 6962 Proofs: {p2.merkle_verification.valid ? `Verified (${p2.merkle_verification.checked} leaves)` : `Failed (${(p2.merkle_verification.failures || []).join('; ')})`}
                      </p>
                    )}
                  </div>

                  <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#F5F5F5]">Plane 3: Custody & Lifecycle</span>
                      <StatusBadge variant={p3?.verified ? 'done' : 'alert'} label={p3?.status_summary || p3?.dossier_status || 'Unknown'} />
                    </div>
                    <p className="text-[#A3A3A3]">
                      Snapshot Custody Events: {p3?.snapshot_custody_events ?? 0} · Live DB Events: {p3?.current_custody_events ?? p3?.current_db_custody_events ?? 0} (Drift: {p3?.custody_drift_events ?? 0})
                    </p>
                  </div>

                  <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#F5F5F5]">Plane 4: Storage Evidence Integrity</span>
                      <StatusBadge
                        variant={p4?.status === 'VERIFIED_AUTHENTIC' ? 'done' : (p4?.status === 'ORIGINAL_FILE_NOT_CHECKED' ? 'idle' : 'alert')}
                        label={p4?.status || 'UNKNOWN'}
                      />
                    </div>
                    <p className="text-[#A3A3A3]">
                      {(p4?.exhibits_checked || []).length > 0
                        ? p4?.exhibits_checked?.map((c) => `${c.exhibit_code}: ${c.status}`).join(' · ')
                        : `Baseline SHA: ${p4?.baseline_sha256 || 'N/A'}`}
                    </p>
                  </div>

                  <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] md:col-span-2 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[#F5F5F5]">Plane 5: Blockchain Consensus</span>
                      <StatusBadge
                        variant={p5?.status === 'MATCH' ? 'done' : (p5?.status === 'MISMATCH' ? 'alert' : 'idle')}
                        label={p5?.status || 'BLOCKCHAIN_OFFLINE'}
                      />
                    </div>
                    <p className="text-[#A3A3A3]">
                      Node Connected: {p5?.node_connected ? 'Yes' : 'No (Offline)'}
                      {p5?.merkle_root ? ` · Dossier Merkle Root: ${p5.merkle_root}` : ''}
                    </p>
                  </div>
                </div>
              ) : (
                <div className="p-6 text-center text-xs text-[#8A8A92]">
                  Click Re-Run 5-Plane Audit to inspect live verification planes.
                </div>
              )}
            </div>
          )}
        </div>
        {editDraftModal}
        {correctionWorkflowModal}
      </div>
    );
  }

  // =========================================================================
  // Registry List View
  // =========================================================================
  return (
    <div className="space-y-4">
      <div className="ciphora-card p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
              <FileCheck className="w-4 h-4 text-[var(--gold)]" />
              <span>Certified Court Dossiers Registry</span>
            </h2>
            <p className="text-xs text-[var(--text-caption)] mt-0.5">
              Immutable Ed25519-signed single &amp; multi-exhibit court dossiers backed by RFC 6962 Merkle proofs and controlled versioning.
            </p>
          </div>
          {canIssueOrRevoke && (
            <button
              type="button"
              onClick={openIssueModal}
              className="btn-yellow text-xs h-10 px-4 inline-flex items-center gap-1.5 cursor-pointer self-start sm:self-auto"
            >
              <Plus className="w-4 h-4" />
              <span>New Court Dossier</span>
            </button>
          )}
        </div>

        {issueSuccess && (
          <div className="p-3 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)] flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[var(--gold)] flex-shrink-0" />
              <span>{issueSuccess}</span>
            </div>
            <button
              type="button"
              aria-label="Dismiss issuance confirmation"
              onClick={() => setIssueSuccess(null)}
              className="text-[#8A8A92] hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {/* Filter Toolbar */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[220px]">
            <Search className="w-4 h-4 text-[#6B6B73] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchTerm}
              onChange={(e) => {
                setPage(1);
                setSearchTerm(e.target.value);
              }}
              placeholder="Search by dossier ID, FIR number, or offense..."
              className="w-full h-10 pl-9 pr-3 rounded-lg bg-[#101012] border border-[#343438] text-xs text-[#F5F5F5] placeholder-[#6B6B73] focus:outline-none focus:border-[var(--gold)]"
            />
          </div>
          <select
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value);
            }}
            className="h-10 px-3 rounded-lg bg-[#101012] border border-[#343438] text-xs text-[#F5F5F5] focus:outline-none focus:border-[var(--gold)]"
          >
            <option value="ALL">All Lifecycle Statuses</option>
            <option value="DRAFT">Draft</option>
            <option value="ISSUED">Issued</option>
            <option value="CORRECTION_REQUIRED">Correction Required</option>
            <option value="NEW_VERSION_DRAFT">New Version Draft</option>
            <option value="REVOKED">Revoked</option>
            <option value="SUPERSEDED">Superseded</option>
          </select>
          <button
            type="button"
            onClick={() => fetchDossiers(page)}
            className="h-10 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingList ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {listError && (
          <div className="p-3 rounded-lg bg-[#1C1011] border border-[var(--alert-fg)]/50 text-xs text-[var(--alert-fg)]">
            {listError}
          </div>
        )}

        {/* Registry Table */}
        <div className="overflow-x-auto rounded-lg border border-[#343438]">
          <table className="w-full text-left text-xs border-collapse">
            <thead className="bg-[#101012] text-[var(--text-caption)] border-b border-[#343438]">
              <tr>
                <th className="py-3 px-4 font-semibold">Dossier Reference</th>
                <th className="py-3 px-4 font-semibold">FIR / Case</th>
                <th className="py-3 px-4 font-semibold">Exhibits</th>
                <th className="py-3 px-4 font-semibold">Attestation</th>
                <th className="py-3 px-4 font-semibold">Issued (UTC)</th>
                <th className="py-3 px-4 font-semibold">Status</th>
                <th className="py-3 px-4 font-semibold text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#343438]">
              {loadingList ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#8A8A92]">
                    Loading certified court dossiers...
                  </td>
                </tr>
              ) : dossiers.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 text-center text-[#8A8A92]">
                    No issued court dossiers match the selected filters. Issue a dossier from an authorized FIR case to get started.
                  </td>
                </tr>
              ) : (
                dossiers.map((d) => {
                  const rowStatus = normalizeDossierLifecycleStatus(d.status);
                  const isRowDraft = rowStatus === 'DRAFT' || rowStatus === 'NEW_VERSION_DRAFT';
                  const isRowIssued = rowStatus === 'ISSUED';
                  const isRowRevoked = rowStatus === 'REVOKED';
                  const isRowCorrReq = rowStatus === 'CORRECTION_REQUIRED';
                  const isRowSuperseded = rowStatus === 'SUPERSEDED';
                  const rowVer = d.version ?? 1;

                  return (
                    <tr key={d.dossier_id} className="hover:bg-[#222225]/40 transition-colors">
                      <td className="py-3 px-4 font-mono whitespace-nowrap">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-[var(--gold)]">{d.dossier_number}</span>
                          <span className="px-1.5 py-0.5 rounded bg-[#19191C] border border-[#343438] text-[10px] text-[#CFC9BB]">
                            v{rowVer}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <p className="font-semibold text-[#F5F5F5]">{d.fir_no || 'N/A'}</p>
                        <p className="text-[11px] text-[var(--text-caption)] truncate max-w-[200px]">{d.crime_type || 'N/A'}</p>
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap text-[#CFC9BB]">
                        <span className="font-mono">{d.exhibit_count ?? 1}</span>
                        <span className="text-[11px] text-[var(--text-caption)] ml-1.5">
                          ({d.dossier_scope === 'CASE_BUNDLE' ? 'Case Bundle' : 'Single'})
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        {isRowDraft ? (
                          <p className="text-[11px] text-[#8A8A92]">Pending issuance</p>
                        ) : (
                          <>
                            <p className="text-[#CFC9BB] font-mono text-[11px]">
                              {d.signing_algorithm} {d.merkle_root ? '· RFC 6962' : ''}
                            </p>
                            <p className="text-[11px] text-[var(--text-caption)] font-mono truncate max-w-[160px]">
                              {d.signing_key_id}
                            </p>
                          </>
                        )}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-[#A3A3A3] whitespace-nowrap">
                        {isRowDraft
                          ? 'Not Issued'
                          : formatUtcTimestamp(d.issued_at || d.generated_at)}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <StatusBadge variant={mapDossierStatusVariant(d.status)} label={getDossierStatusLabel(d.status)} />
                          {isRowIssued && (
                            <span className="text-[10px] text-[var(--text-caption)]">Already Issued</span>
                          )}
                        </div>
                      </td>
                      <td className="py-3 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => openDossierDetail(d.dossier_id)}
                            className="h-8 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer"
                          >
                            View
                          </button>

                          {rowStatus === 'DRAFT' && canIssueOrRevoke && (
                            <>
                              <button
                                type="button"
                                onClick={() => openEditDraftModal(d)}
                                className="h-8 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer"
                              >
                                Edit
                              </button>
                              <button
                                type="button"
                                disabled={issuing || issuingRowId === d.dossier_id}
                                onClick={() => handleIssueDraft(d)}
                                className="btn-yellow h-8 px-3 text-xs cursor-pointer disabled:opacity-50"
                              >
                                {issuingRowId === d.dossier_id ? 'Issuing...' : 'Issue Dossier'}
                              </button>
                            </>
                          )}

                          {rowStatus === 'NEW_VERSION_DRAFT' && canIssueOrRevoke && (
                            <>
                              <button
                                type="button"
                                onClick={() => openEditDraftModal(d)}
                                className="h-8 px-3 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer"
                              >
                                Edit
                              </button>
                              <button
                                type="button"
                                disabled={issuing || issuingRowId === d.dossier_id}
                                onClick={() => handleIssueDraft(d)}
                                className="btn-yellow h-8 px-3 text-xs cursor-pointer disabled:opacity-50"
                              >
                                {issuingRowId === d.dossier_id ? 'Issuing...' : 'Issue New Version'}
                              </button>
                            </>
                          )}

                          {(isRowIssued || isRowSuperseded) && (
                            <>
                              <button
                                type="button"
                                onClick={() => handleDownloadPdf(d)}
                                className="h-8 px-2.5 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs inline-flex items-center gap-1 cursor-pointer"
                                title="Download Certified PDF"
                              >
                                <Download className="w-3.5 h-3.5" />
                                <span>Download</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => openDossierDetail(d.dossier_id, { initialTab: 'validation' })}
                                className="h-8 px-2.5 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer"
                              >
                                Verify
                              </button>
                            </>
                          )}

                          {isRowRevoked && (
                            <button
                              type="button"
                              onClick={() => openDossierDetail(d.dossier_id, { focusRevocation: true })}
                              className="h-8 px-2.5 rounded-lg border border-[var(--alert-fg)]/50 text-[var(--alert-fg)] hover:bg-[var(--alert-fg)]/10 text-xs cursor-pointer"
                            >
                              View Revocation History
                            </button>
                          )}

                          {isRowCorrReq && canIssueOrRevoke && (
                            <button
                              type="button"
                              onClick={() => openCorrectionModal(d, 'new-version')}
                              className="h-8 px-3 rounded-lg border border-[#3a3020] bg-[#1f1b14] text-[#c9a86a] hover:border-[var(--gold)] text-xs cursor-pointer"
                            >
                              Create New Version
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

        {/* Pagination */}
        {total > 15 && (
          <div className="flex items-center justify-between text-xs text-[#8A8A92]">
            <span>Showing page {page} ({total} total dossiers)</span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="h-8 px-3 rounded-lg border border-[var(--btn-outline-border)] disabled:opacity-40 cursor-pointer"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={page * 15 >= total}
                onClick={() => setPage((p) => p + 1)}
                className="h-8 px-3 rounded-lg border border-[var(--btn-outline-border)] disabled:opacity-40 cursor-pointer"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Issue Multi-Exhibit Court Dossier Modal */}
      {showIssueModal && (
        <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
          <div className="w-full max-w-2xl rounded-xl bg-[#151517] border border-[#343438] p-5 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <h3 className="text-sm font-bold text-[#F5F5F5] flex items-center gap-2">
                  <Layers className="w-4 h-4 text-[var(--gold)]" />
                  <span>Create or Issue Court Dossier</span>
                </h3>
                <p className="text-xs text-[var(--text-caption)] mt-0.5">
                  Save an editable draft or formally issue a signed RFC 6962 Court Dossier. Duplicate issuance of already-issued scopes is blocked.
                </p>
              </div>
              <button type="button" onClick={() => setShowIssueModal(false)} className="text-[#8A8A92] hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            {issueError && (
              <div className="p-3 rounded-lg bg-[#1C1011] border border-[var(--alert-fg)]/50 text-xs text-[var(--alert-fg)]">
                {issueError}
              </div>
            )}

            {loadingCases ? (
              <div className="py-8 text-center text-xs text-[#8A8A92]">Loading authorized FIR cases and evidence baselines...</div>
            ) : eligibleCases.length === 0 ? (
              <div className="p-6 rounded-lg bg-[#101012] border border-[#343438] text-center text-xs text-[#8A8A92]">
                No eligible FIR cases with registered evidence exhibits found under your authorization scope.
              </div>
            ) : (
              <div className="space-y-4">
                <div>
                  <label className="block text-[11px] font-semibold text-[#A3A3A3] uppercase mb-1.5">
                    1. Select FIR / Investigation Case
                  </label>
                  <select
                    value={selectedCrimeId}
                    onChange={(e) => {
                      setSelectedCrimeId(Number(e.target.value));
                      setSelectedReportIds([]);
                    }}
                    className="w-full h-10 px-3 rounded-lg bg-[#101012] border border-[#343438] text-xs text-[#F5F5F5] focus:outline-none focus:border-[var(--gold)]"
                  >
                    {eligibleCases.map((c) => (
                      <option key={c.crime_id} value={c.crime_id}>
                        {c.fir_no} — {c.crime_type} ({c.exhibits.length} exhibits)
                      </option>
                    ))}
                  </select>
                </div>

                {activeCaseObj && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <label className="text-[11px] font-semibold text-[#A3A3A3] uppercase">
                        2. Select Evidence Exhibits ({selectedReportIds.length} selected)
                      </label>
                      <button
                        type="button"
                        disabled={issuing}
                        onClick={() => {
                          const eligibleIds = activeCaseObj.exhibits.filter((e) => e.has_baseline).map((e) => e.report_id);
                          setSelectedReportIds(
                            selectedReportIds.length === eligibleIds.length ? [] : eligibleIds
                          );
                        }}
                        className="text-[11px] text-[var(--gold)] hover:underline cursor-pointer disabled:opacity-50"
                      >
                        Select All Eligible
                      </button>
                    </div>
                    <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
                      {activeCaseObj.exhibits.map((ex) => {
                        const checked = selectedReportIds.includes(ex.report_id);
                        return (
                          <label
                            key={ex.report_id}
                            className={`p-3 rounded-lg border flex items-start gap-3 cursor-pointer transition-colors ${
                              !ex.has_baseline
                                ? 'bg-[#101012]/50 border-[#28282C] opacity-55 cursor-not-allowed'
                                : checked
                                  ? 'bg-[#1F1B12] border-[var(--gold)]'
                                  : 'bg-[#101012] border-[#343438] hover:border-[#4A4A50]'
                            }`}
                          >
                            <input
                              type="checkbox"
                              disabled={!ex.has_baseline || issuing}
                              checked={checked}
                              onChange={() => toggleReportSelection(ex.report_id)}
                              className="mt-0.5 accent-[#F5C542]"
                            />
                            <div className="flex-1 min-w-0">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-semibold text-[#F5F5F5] truncate">
                                  Report #{ex.report_id} · {ex.file_name}
                                </span>
                                <StatusBadge
                                  variant={ex.has_baseline ? 'done' : 'alert'}
                                  label={ex.has_baseline ? (ex.status || 'Baseline Ready') : 'Missing Baseline'}
                                />
                              </div>
                              <p className="text-[11px] font-mono text-[var(--text-hash)] truncate mt-0.5">
                                SHA-256: {ex.sha256_hash || 'Missing'}
                              </p>
                            </div>
                          </label>
                        );
                      })}
                    </div>
                  </div>
                )}

                {matchingExistingDossier && (
                  <div className="p-3 rounded-lg bg-[#1f1b14] border border-[#6b5820] text-xs text-[#e8dcc0] flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <span className="font-semibold text-[var(--gold)]">
                        {normalizeDossierLifecycleStatus(matchingExistingDossier.status) === 'DRAFT' ||
                        normalizeDossierLifecycleStatus(matchingExistingDossier.status) === 'NEW_VERSION_DRAFT'
                          ? 'Existing Draft Found:'
                          : 'Already Issued:'}
                      </span>{' '}
                      <span className="font-mono">{matchingExistingDossier.dossier_number}</span> (v{matchingExistingDossier.version},{' '}
                      {getDossierStatusLabel(matchingExistingDossier.status)})
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setShowIssueModal(false);
                        openDossierDetail(matchingExistingDossier.dossier_id);
                      }}
                      className="h-8 px-3 rounded-lg bg-[#26231d] border border-[#3e3829] text-[var(--gold)] hover:border-[var(--gold)] text-xs font-semibold cursor-pointer"
                    >
                      View {normalizeDossierLifecycleStatus(matchingExistingDossier.status) === 'ISSUED' ? 'Issued Dossier' : 'Existing Record'}
                    </button>
                  </div>
                )}

                <div>
                  <label className="block text-[11px] font-semibold text-[#A3A3A3] uppercase mb-1.5">
                    3. Draft Notes (Optional)
                  </label>
                  <input
                    type="text"
                    value={draftNotes}
                    onChange={(e) => setDraftNotes(e.target.value)}
                    placeholder="Optional preparation notes if saving as a draft..."
                    className="w-full h-10 px-3 rounded-lg bg-[#101012] border border-[#343438] text-xs text-[#F5F5F5] placeholder-[#6B6B73] focus:outline-none focus:border-[var(--gold)]"
                  />
                </div>

                {issuing && (
                  <div
                    role="status"
                    aria-live="polite"
                    className="p-3 rounded-[8px] bg-[#1F1B12] border border-[#6b5820] text-xs text-[#E8DCC0] flex items-center gap-2.5"
                  >
                    <Loader2 className="w-4 h-4 text-[#F5C542] animate-spin shrink-0" />
                    <span>Generating canonical manifest, computing RFC 6962 proofs, signing with Ed25519, and building PDF + QR...</span>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[#343438]">
                  <span className="text-[11px] text-[#8A8A92]">
                    {selectedReportIds.length > 1
                      ? `Multi-exhibit CASE_BUNDLE (Manifest v1.1 + RFC 6962 Merkle Tree + Ed25519)`
                      : selectedReportIds.length === 1
                        ? `Single-exhibit Court Dossier (Manifest v1.1 + Ed25519 + QR)`
                        : 'Select one or more eligible exhibits'}
                  </span>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={issuing}
                      onClick={() => setShowIssueModal(false)}
                      className="h-9 px-3.5 rounded-lg border border-[var(--btn-outline-border)] text-xs text-[var(--btn-outline-fg)] cursor-pointer disabled:opacity-50"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      onClick={handleCreateDraft}
                      disabled={issuing || selectedReportIds.length === 0 || Boolean(matchingExistingDossier)}
                      className="h-9 px-3.5 rounded-lg border border-[var(--btn-outline-border)] text-[var(--btn-outline-fg)] hover:border-[var(--gold)] text-xs cursor-pointer disabled:opacity-50"
                    >
                      Save as Draft
                    </button>
                    <button
                      type="button"
                      onClick={handleIssueDossier}
                      disabled={issuing || selectedReportIds.length === 0 || Boolean(matchingExistingDossier)}
                      className="btn-yellow h-9 px-4 text-xs inline-flex items-center gap-1.5 cursor-pointer disabled:opacity-50"
                    >
                      {issuing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ShieldCheck className="w-3.5 h-3.5" />}
                      <span>{issuing ? 'Signing & Issuing...' : 'Issue Dossier'}</span>
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
      {editDraftModal}
      {correctionWorkflowModal}
    </div>
  );
}
