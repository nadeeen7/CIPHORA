import { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import {
  ShieldCheck, Key, QrCode, Copy, Check, AlertTriangle,
  Clock, X, CheckCircle2, ArrowRight, ShieldAlert,
  Send, CornerDownLeft, Ban, Building2,
  RefreshCw, History, RotateCcw, Eye, Loader2, ChevronDown, ChevronUp, FileText
} from 'lucide-react';
import { formatEvidenceId } from '../utils/formatters';
import { getAuthToken, getAuthUser } from '../utils/auth';

interface CustodyHandshakeModalProps {
  isOpen: boolean;
  onClose: () => void;
  reportId?: number;
  reportName?: string;
  evidenceItems?: any[];
  initialMode?: 'initiate' | 'acknowledge' | 'list';
  onSuccess?: () => void;
}

interface TransferRecord {
  transfer_id: number;
  transfer_code: string;
  report_id: number;
  evidence_name?: string;
  fir_no?: string;
  crime_type?: string;
  source_custodian_id: number;
  source_custodian_name?: string;
  source_agency_name?: string;
  destination_custodian_id?: number;
  destination_custodian_name?: string;
  destination_agency_name?: string;
  destination_station_id?: number;
  destination_station_type?: string;
  initiated_by_id?: number;
  initiated_by_name?: string;
  status: string;
  expected_sha256: string;
  verified_sha256?: string;
  initiated_at: string;
  expires_at: string;
  completed_at?: string;
  rejection_reason?: string;
  notes?: string;
  is_sender?: boolean;
  is_recipient?: boolean;
  can_accept?: boolean;
  can_cancel?: boolean;
  can_reject?: boolean;
  direction?: string;
}

interface RecipientItem {
  station_id?: number;
  lab_id?: number;
  hospital_id?: number;
  name: string;
  district?: string;
  place?: string;
  phone_no?: string;
  email_id?: string;
  login_id: number;
  role: 'police' | 'lab' | 'hospital';
  facility_parent?: string;
}

export default function CustodyHandshakeModal({
  isOpen,
  onClose,
  reportId,
  reportName,
  evidenceItems,
  initialMode = 'initiate',
  onSuccess
}: CustodyHandshakeModalProps) {
  const [activeTab, setActiveTab] = useState<'initiate' | 'acknowledge' | 'list'>(initialMode);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  // Evidence Selection State
  const [evidenceList, setEvidenceList] = useState<any[]>(evidenceItems || []);
  const [evidenceFilterSearch, setEvidenceFilterSearch] = useState('');
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [selectedReportId, setSelectedReportId] = useState<number | ''>(
    reportId ? Number(reportId) : ''
  );

  // Recipient Facilities State
  const [recipients, setRecipients] = useState<{
    stations: RecipientItem[];
    labs: RecipientItem[];
    hospitals: RecipientItem[];
  }>({ stations: [], labs: [], hospitals: [] });
  const [selectedFacilityKey, setSelectedFacilityKey] = useState<string>('');

  // Initiate Form State
  const [destLoginId, setDestLoginId] = useState('');
  const [destStationId, setDestStationId] = useState('');
  const [destStationType, setDestStationType] = useState('police');
  const [expiryMinutes, setExpiryMinutes] = useState(30);
  const [initNotes, setInitNotes] = useState('');
  const [initiatedResult, setInitiatedResult] = useState<{
    transfer_code: string;
    raw_token: string;
    expected_sha256: string;
    expires_at: string;
    qr_payload: string;
  } | null>(null);

  // Acknowledge Form State
  const [ackTransferCode, setAckTransferCode] = useState('');
  const [ackToken, setAckToken] = useState('');
  const [ackNotes, setAckNotes] = useState('');
  const [ackResult, setAckResult] = useState<any | null>(null);

  // One-Click Acceptance & Dossier Detail States
  const [oneClickAcceptTarget, setOneClickAcceptTarget] = useState<TransferRecord | null>(null);
  const [selectedDetailTransfer, setSelectedDetailTransfer] = useState<TransferRecord | null>(null);
  const [showManualFallback, setShowManualFallback] = useState(false);
  const [acceptingOneClick, setAcceptingOneClick] = useState(false);

  // Rejection / Cancel Modal State
  const [rejectReason, setRejectReason] = useState('');
  const [actionTransferCode, setActionTransferCode] = useState<string | null>(null);
  const [actionType, setActionType] = useState<'reject' | 'cancel' | null>(null);

  // Listing State & Sub-tabs
  const [transfers, setTransfers] = useState<TransferRecord[]>([]);
  const [historySubTab, setHistorySubTab] = useState<'active' | 'history'>('active');
  const [copiedToken, setCopiedToken] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);

  // Recovery Requests State
  const [recoveryRequests, setRecoveryRequests] = useState<any[]>([]);
  const [targetReinstatementTransfer, setTargetReinstatementTransfer] = useState<TransferRecord | null>(null);
  const [recoveryReason, setRecoveryReason] = useState('');
  const [recoveryIntendedAgency, setRecoveryIntendedAgency] = useState('');
  const [recoveryIntendedStationId, setRecoveryIntendedStationId] = useState<number | ''>('');
  const [recoveryIntendedStationType, setRecoveryIntendedStationType] = useState('lab');
  const [recoveryIntendedRecipientId, setRecoveryIntendedRecipientId] = useState<number | ''>('');
  const [recoveryNotes, setRecoveryNotes] = useState('');
  const [recoverySubmitting, setRecoverySubmitting] = useState(false);
  const [linkedRecoveryId, setLinkedRecoveryId] = useState<number | null>(null);

  const getAuthHeaders = useCallback(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  // Fetch registered recipient facilities
  const fetchRecipients = useCallback(async () => {
    try {
      const res = await axios.get('/api/evidence/recipients', getAuthHeaders()).catch(() => ({ data: null }));
      if (res?.data) {
        setRecipients({
          stations: res.data.stations || [],
          labs: res.data.labs || [],
          hospitals: res.data.hospitals || []
        });
      }
    } catch {
      // Non-critical, fallback gracefully
    }
  }, [getAuthHeaders]);

  // Load available evidence exhibits dynamically from backend
  const fetchAvailableEvidence = useCallback(async () => {
    setEvidenceLoading(true);
    try {
      const user = (getAuthUser() as any) || {};
      const role = user.role || 'police';
      const headers = getAuthHeaders();

      let items: any[] = [];
      if (role === 'police') {
        const res = await axios.get('/api/police/evidence', headers);
        items = res.data?.evidence || [];
      } else if (role === 'lab') {
        const res = await axios.get('/api/lab/dashboard', headers);
        items = res.data?.reports || [];
      } else if (role === 'hospital') {
        const res = await axios.get('/api/hospital/evidence-items', headers).catch(() => ({ data: null }));
        items = res.data?.evidence || [];
      } else if (role === 'doctor') {
        const res = await axios.get('/api/doctor/custody-transfers', headers).catch(() => ({ data: null }));
        items = (res.data?.held_exhibits || []).map((h: any) => ({
          ...h,
          custody_status: 'In Doctor Custody',
          can_initiate_transfer: true,
        }));
      } else {
        const res = await axios.get('/api/evidence/dossiers', headers).catch(() => ({ data: null }));
        items = res.data?.dossiers || [];
      }

      const normalized = items.map((item: any) => ({
        report_id: item.report_id || item.id,
        evidence_name: item.evidence_name || item.file_name || `Exhibit ${formatEvidenceId(item.report_id || item.id)}`,
        fir_no: item.fir_no || `CASE-${item.crime_id || 'REF'}`,
        crime_type: item.crime_type || '',
        evidence_type: item.evidence_type || 'physical',
        custody_status: item.custody_status || (item.status === 'collected' ? 'In Station Custody' : (item.status || 'Registered')),
        canonical_custody_status: item.canonical_custody_status,
        custody_holder_summary: item.custody_holder_summary,
        can_initiate_transfer: item.can_initiate_transfer,
        is_pending_transfer: Boolean(item.is_pending_transfer),
        sha256_hash: item.sha256_hash || '',
        status: item.status || 'active'
      }));

      setEvidenceList(normalized);

      // Preselection logic
      if (reportId) {
        setSelectedReportId(Number(reportId));
      } else {
        setSelectedReportId(prev => {
          if (prev && normalized.some(e => e.report_id === prev)) return prev;
          const firstEligible = normalized.find(
            e => (e.can_initiate_transfer !== undefined ? e.can_initiate_transfer : (!e.is_pending_transfer && e.status !== 'tampered' && e.status !== 'missing'))
          );
          return firstEligible ? firstEligible.report_id : (normalized[0]?.report_id || '');
        });
      }
    } catch (err) {
      console.error('Error fetching available exhibits for custody handshake:', err);
    } finally {
      setEvidenceLoading(false);
    }
  }, [getAuthHeaders, reportId]);

  // Fetch active transfers
  const fetchTransfers = useCallback(async () => {
    try {
      const res = await axios.get('/api/evidence/custody/handshakes', getAuthHeaders());
      setTransfers(res.data.transfers || []);
    } catch {
      // Non-critical, ignore silent fetch error
    }
  }, [getAuthHeaders]);

  // Fetch recovery requests
  const fetchRecoveryRequests = useCallback(async () => {
    try {
      const res = await axios.get('/api/evidence/custody/recovery-requests', getAuthHeaders()).catch(() => ({ data: null }));
      if (Array.isArray(res?.data?.requests)) {
        setRecoveryRequests(res.data.requests);
      }
    } catch {
      // Non-critical
    }
  }, [getAuthHeaders]);

  // On open or reportId change
  useEffect(() => {
    if (isOpen) {
      setActiveTab(initialMode);
      setError('');
      setSuccessMsg('');
      setInitiatedResult(null);
      setAckResult(null);

      if (reportId) {
        setSelectedReportId(Number(reportId));
      }

      if (evidenceItems && evidenceItems.length > 0) {
        const normalized = evidenceItems.map((item: any) => ({
          report_id: item.report_id || item.id,
          evidence_name: item.evidence_name || item.file_name || `Exhibit ${formatEvidenceId(item.report_id || item.id)}`,
          fir_no: item.fir_no || `CASE-${item.crime_id || 'REF'}`,
          crime_type: item.crime_type || '',
          evidence_type: item.evidence_type || 'physical',
          custody_status: item.custody_status || (item.status === 'collected' ? 'In Station Custody' : (item.status || 'Registered')),
          is_pending_transfer: Boolean(item.is_pending_transfer),
          sha256_hash: item.sha256_hash || '',
          status: item.status || 'active'
        }));
        setEvidenceList(normalized);
        if (reportId) {
          setSelectedReportId(Number(reportId));
        } else if (!selectedReportId) {
          const firstEligible = normalized.find(
            e => !e.is_pending_transfer && e.status !== 'tampered' && e.status !== 'missing'
          );
          if (firstEligible) setSelectedReportId(firstEligible.report_id);
        }
      }

      fetchAvailableEvidence();
      fetchRecipients();
      fetchTransfers();
      fetchRecoveryRequests();
    }
  }, [isOpen, initialMode, reportId, evidenceItems, fetchAvailableEvidence, fetchRecipients, fetchTransfers, fetchRecoveryRequests, selectedReportId]);

  // Selected item object and eligibility evaluation
  const selectedItem = useMemo(() => {
    if (!selectedReportId) return null;
    return evidenceList.find(e => Number(e.report_id) === Number(selectedReportId)) || null;
  }, [evidenceList, selectedReportId]);

  const activeRecoveryForSelected = useMemo(() => {
    if (!selectedReportId) return null;
    return recoveryRequests.find(r => r.report_id === Number(selectedReportId) && r.status === 'APPROVED' && !r.replacement_transfer_id);
  }, [selectedReportId, recoveryRequests]);

  const pendingRecoveryForSelected = useMemo(() => {
    if (!selectedReportId) return null;
    return recoveryRequests.find(r => r.report_id === Number(selectedReportId) && r.status === 'PENDING_ADMIN_REVIEW');
  }, [selectedReportId, recoveryRequests]);

  const isSelectedItemEligible = useMemo(() => {
    if (!selectedItem) return false;
    if (selectedItem.is_pending_transfer) return false;
    if (selectedItem.status === 'tampered' || selectedItem.status === 'missing') return false;
    if (selectedItem.custody_status?.toLowerCase().includes('pending')) return false;
    if (selectedItem.can_initiate_transfer !== undefined) {
      return Boolean(selectedItem.can_initiate_transfer);
    }
    if (
      selectedItem.custody_status &&
      !selectedItem.custody_status.toLowerCase().includes('station') &&
      !selectedItem.custody_status.toLowerCase().includes('custody') &&
      !selectedItem.custody_status.toLowerCase().includes('returned to police')
    ) {
      return false;
    }
    return true;
  }, [selectedItem]);

  // Current authenticated user
  const currentUser = useMemo(() => (getAuthUser() as any) || {}, []);

  // Only truly incoming transfers waiting for receipt by this user/facility
  const incomingPendingTransfers = useMemo(() => {
    return transfers.filter(t => 
      t.status === 'PENDING' && 
      !t.is_sender && 
      t.source_custodian_id !== currentUser?.login_id && 
      t.initiated_by_id !== currentUser?.login_id &&
      (t.can_accept || t.direction === 'incoming')
    );
  }, [transfers, currentUser]);

  // Destination facilities excluding the current user's own facility to prevent self-transfer
  const filteredStations = useMemo(() => {
    return recipients.stations.filter(st => {
      if (currentUser?.role === 'police' && currentUser?.station_id && st.station_id === currentUser.station_id) return false;
      if (currentUser?.login_id && st.login_id === currentUser.login_id) return false;
      return true;
    });
  }, [recipients.stations, currentUser]);

  const filteredLabs = useMemo(() => {
    return recipients.labs.filter(lb => {
      if (currentUser?.role === 'lab' && currentUser?.lab_id && lb.lab_id === currentUser.lab_id) return false;
      if (currentUser?.login_id && lb.login_id === currentUser.login_id) return false;
      return true;
    });
  }, [recipients.labs, currentUser]);

  const filteredHospitals = useMemo(() => {
    return recipients.hospitals.filter(hp => {
      if (currentUser?.role === 'hospital' && currentUser?.hospital_id && hp.hospital_id === currentUser.hospital_id) return false;
      if (currentUser?.login_id && hp.login_id === currentUser.login_id) return false;
      return true;
    });
  }, [recipients.hospitals, currentUser]);

  // Filtered evidence items based on search input
  const filteredEvidenceList = useMemo(() => {
    if (!evidenceFilterSearch.trim()) return evidenceList;
    const q = evidenceFilterSearch.toLowerCase().trim();
    return evidenceList.filter((item) => {
      const idMatch = formatEvidenceId(item.report_id).toLowerCase().includes(q) || String(item.report_id).includes(q);
      const nameMatch = (item.evidence_name || '').toLowerCase().includes(q);
      const firMatch = (item.fir_no || '').toLowerCase().includes(q);
      const typeMatch = (item.evidence_type || '').toLowerCase().includes(q);
      const custodyMatch = (item.custody_status || '').toLowerCase().includes(q);
      return idMatch || nameMatch || firMatch || typeMatch || custodyMatch;
    });
  }, [evidenceList, evidenceFilterSearch]);


  // Partition transfers into strictly pending active transfers vs historical completed/terminal transfers
  const activeTransfers = useMemo(() => {
    return transfers.filter(t => t.status === 'PENDING');
  }, [transfers]);

  const historyTransfers = useMemo(() => {
    return transfers.filter(t => t.status !== 'PENDING');
  }, [transfers]);

  const sanitizeErrorMessage = (err: any, fallback: string): string => {
    let msg = fallback;
    if (err?.response?.data?.error) {
      msg = String(err.response.data.error);
    } else if (err?.response?.data?.message) {
      msg = String(err.response.data.message);
    } else if (typeof err?.response?.data === 'string' && err.response.data.trim()) {
      msg = err.response.data.replace(/<[^>]*>?/gm, '').trim();
    } else if (err?.message) {
      msg = String(err.message);
    }
    const lower = msg.toLowerCase();
    if (
      lower.includes('pendingrollbackerror') ||
      lower.includes('transaction has been rolled back') ||
      lower.includes('session.rollback') ||
      lower.includes('sqlalchemy')
    ) {
      return 'A database transaction error occurred. Please try again or refresh the page.';
    }
    return msg.slice(0, 250);
  };

  // Handle Initiate Handshake
  const handleInitiate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (loading) return;

    const targetReportId = selectedReportId || reportId;
    if (!targetReportId) {
      setError('Please select an evidence exhibit to initiate custody transfer.');
      return;
    }

    if (selectedItem && !isSelectedItemEligible) {
      setError(
        selectedItem.is_pending_transfer
          ? `Exhibit ${formatEvidenceId(targetReportId)} already has an active pending transfer. Cancel or acknowledge it first.`
          : `Exhibit ${formatEvidenceId(targetReportId)} is currently ineligible for transfer (${selectedItem.custody_status || selectedItem.status}).`
      );
      return;
    }

    setLoading(true);
    setError('');
    setSuccessMsg('');
    try {
      const payload: any = {
        expires_in_minutes: expiryMinutes,
        notes: initNotes || undefined
      };
      const cleanLoginId = destLoginId !== undefined && destLoginId !== null ? String(destLoginId).trim() : '';
      if (cleanLoginId) payload.destination_login_id = parseInt(cleanLoginId, 10);
      const cleanStationId = destStationId !== undefined && destStationId !== null ? String(destStationId).trim() : '';
      if (cleanStationId) {
        payload.destination_station_id = parseInt(cleanStationId, 10);
        payload.destination_station_type = destStationType;
      }
      if (linkedRecoveryId || activeRecoveryForSelected?.request_id) {
        payload.recovery_request_id = linkedRecoveryId || activeRecoveryForSelected?.request_id;
      }

      const res = await axios.post(
        `/api/evidence/${targetReportId}/custody/handshake/initiate`,
        payload,
        getAuthHeaders()
      );
      setInitiatedResult(res.data.data);
      setSuccessMsg(`Transfer handshake generated successfully for Exhibit ${formatEvidenceId(targetReportId)}.`);
      setLinkedRecoveryId(null);
      fetchTransfers();
      fetchRecoveryRequests();
      fetchAvailableEvidence();
      if (onSuccess) {
        try {
          onSuccess();
        } catch (e) {
          console.warn('onSuccess callback error (ignored):', e);
        }
      }
    } catch (err: any) {
      console.error('Handshake initiate failed:', err);
      setError(sanitizeErrorMessage(err, 'Failed to initiate custody handshake.'));
    } finally {
      setLoading(false);
    }
  };

  // Handle Recovery Request Submission
  const handleSubmitRecoveryRequest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!targetReinstatementTransfer) return;
    if (!recoveryReason.trim()) {
      setError('A detailed reason for requesting transfer recovery is mandatory.');
      return;
    }
    setRecoverySubmitting(true);
    setError('');
    try {
      const res = await axios.post(
        `/api/evidence/custody/transfers/${encodeURIComponent(targetReinstatementTransfer.transfer_code)}/request-recovery`,
        {
          recovery_reason: recoveryReason.trim(),
          intended_destination_agency: recoveryIntendedAgency || undefined,
          intended_destination_station_id: recoveryIntendedStationId ? Number(recoveryIntendedStationId) : undefined,
          intended_destination_station_type: recoveryIntendedStationType || undefined,
          intended_recipient_id: recoveryIntendedRecipientId ? Number(recoveryIntendedRecipientId) : undefined,
          notes: recoveryNotes.trim() || undefined
        },
        getAuthHeaders()
      );
      setSuccessMsg(`Transfer reinstatement request submitted successfully (REQ-${String(res.data?.data?.request_id || 0).padStart(4, '0')}). Queued for administrator review.`);
      setTargetReinstatementTransfer(null);
      fetchRecoveryRequests();
      fetchTransfers();
      fetchAvailableEvidence();
    } catch (err: any) {
      setError(sanitizeErrorMessage(err, 'Failed to submit recovery request'));
    } finally {
      setRecoverySubmitting(false);
    }
  };

  // Handle Acknowledge & Receive Handshake
  const handleAcknowledge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ackTransferCode.trim() || !ackToken.trim()) {
      setError('Both Transfer Reference Code and Bearer Token are required.');
      return;
    }
    setLoading(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await axios.post(
        `/api/evidence/custody/handshake/${encodeURIComponent(ackTransferCode.trim())}/acknowledge`,
        {
          token: ackToken.trim(),
          notes: ackNotes.trim() || undefined
        },
        getAuthHeaders()
      );
      setAckResult(res.data.data);
      setSuccessMsg('Evidence custody received and verified with SHA-256 successfully!');
      fetchTransfers();
      fetchAvailableEvidence();
      if (onSuccess) {
        try {
          onSuccess();
        } catch (e) {
          console.warn('onSuccess callback error (ignored):', e);
        }
      }
    } catch (err: any) {
      setError(sanitizeErrorMessage(err, 'Failed to acknowledge custody handshake.'));
    } finally {
      setLoading(false);
    }
  };

  // Handle Secure One-Click Custody Acceptance
  const handleOneClickAccept = async (transfer: TransferRecord) => {
    setAcceptingOneClick(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await axios.post(
        `/api/evidence/custody/handshake/${encodeURIComponent(transfer.transfer_code)}/accept`,
        { notes: ackNotes.trim() || undefined },
        getAuthHeaders()
      );
      setAckResult(res.data.data);
      setSuccessMsg(`Evidence custody for Exhibit ${formatEvidenceId(transfer.report_id)} accepted and verified with SHA-256 successfully!`);
      setOneClickAcceptTarget(null);
      setAckNotes('');
      fetchTransfers();
      fetchAvailableEvidence();
      if (onSuccess) {
        try {
          onSuccess();
        } catch (e) {
          console.warn('onSuccess callback error (ignored):', e);
        }
      }
    } catch (err: any) {
      setError(sanitizeErrorMessage(err, 'Failed to accept custody transfer.'));
    } finally {
      setAcceptingOneClick(false);
    }
  };

  // Handle Reject or Cancel
  const handleRejectOrCancel = async () => {
    if (!actionTransferCode || !actionType) return;
    setLoading(true);
    setError('');
    try {
      if (actionType === 'reject') {
        if (!rejectReason.trim() || rejectReason.trim().length < 5) {
          setError('Rejection justification must be at least 5 characters.');
          setLoading(false);
          return;
        }
        await axios.post(
          `/api/evidence/custody/handshake/${encodeURIComponent(actionTransferCode)}/reject`,
          { reason: rejectReason.trim() },
          getAuthHeaders()
        );
        setSuccessMsg(`Transfer ${actionTransferCode} rejected successfully.`);
      } else {
        await axios.post(
          `/api/evidence/custody/handshake/${encodeURIComponent(actionTransferCode)}/cancel`,
          { reason: rejectReason.trim() || undefined },
          getAuthHeaders()
        );
        setSuccessMsg(`Transfer ${actionTransferCode} cancelled successfully.`);
      }
      setActionTransferCode(null);
      setActionType(null);
      setRejectReason('');
      fetchTransfers();
      fetchAvailableEvidence();
      if (onSuccess) {
        try {
          onSuccess();
        } catch (e) {
          console.warn('onSuccess callback error (ignored):', e);
        }
      }
    } catch (err: any) {
      setError(sanitizeErrorMessage(err, `Failed to ${actionType} transfer.`));
    } finally {
      setLoading(false);
    }
  };

  const copyToClipboard = (text: string, type: 'token' | 'code') => {
    navigator.clipboard.writeText(text);
    if (type === 'token') {
      setCopiedToken(true);
      setTimeout(() => setCopiedToken(false), 2000);
    } else {
      setCopiedCode(true);
      setTimeout(() => setCopiedCode(false), 2000);
    }
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
      <div className="bg-[#19191C] border border-[#343438] rounded-2xl w-full max-w-2xl overflow-hidden shadow-2xl flex flex-col max-h-[90vh]">
        {/* Header */}
        <div className="px-6 py-4 border-b border-[#343438] flex items-center justify-between bg-[#151517]">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                Custody Handshake Federation
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-[#10B981]/15 text-[#10B981] border border-[#10B981]/30 font-mono">
                  Dual-Auth Active
                </span>
              </h2>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                {selectedItem ? (
                  <span>
                    Exhibit: <strong className="text-[#F5F5F5]">{selectedItem.evidence_name}</strong> ({formatEvidenceId(selectedItem.report_id)}) [{selectedItem.fir_no}]
                  </span>
                ) : reportName ? (
                  <span>
                    Exhibit: <strong className="text-[#F5F5F5]">{reportName}</strong> ({formatEvidenceId(reportId)})
                  </span>
                ) : (
                  'Time-limited, single-use inter-agency evidence transfer'
                )}
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="p-1.5 text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] rounded-lg transition-colors"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Tab Navigation */}
        <div className="flex border-b border-[#343438] bg-[#101012] px-6 pt-2">
          <button
            onClick={() => { setActiveTab('initiate'); setError(''); setSuccessMsg(''); }}
            className={`pb-2.5 px-4 text-xs font-semibold border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === 'initiate'
                ? 'border-[#F5C542] text-[#F5C542]'
                : 'border-transparent text-[#A3A3A3] hover:text-[#F5F5F5]'
            }`}
          >
            <Send className="w-3.5 h-3.5" />
            Initiate Transfer
          </button>
          <button
            onClick={() => { setActiveTab('acknowledge'); setError(''); setSuccessMsg(''); }}
            className={`pb-2.5 px-4 text-xs font-semibold border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === 'acknowledge'
                ? 'border-[#F5C542] text-[#F5C542]'
                : 'border-transparent text-[#A3A3A3] hover:text-[#F5F5F5]'
            }`}
          >
            <CornerDownLeft className="w-3.5 h-3.5" />
            Acknowledge & Receive
            {incomingPendingTransfers.length > 0 && (
              <span className="text-[10px] px-1.5 py-0.2 rounded-full bg-[#F5C542] text-[#0B0B0D] font-bold">
                {incomingPendingTransfers.length}
              </span>
            )}
          </button>
          <button
            onClick={() => { setActiveTab('list'); setError(''); setSuccessMsg(''); fetchTransfers(); }}
            className={`pb-2.5 px-4 text-xs font-semibold border-b-2 transition-colors flex items-center gap-2 ${
              activeTab === 'list'
                ? 'border-[#F5C542] text-[#F5C542]'
                : 'border-transparent text-[#A3A3A3] hover:text-[#F5F5F5]'
            }`}
          >
            <Clock className="w-3.5 h-3.5" />
            Active Handshakes ({activeTransfers.length})
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 overflow-y-auto space-y-4 flex-1">
          {error && (
            <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-start gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {successMsg && (
            <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{successMsg}</span>
            </div>
          )}

          {/* TAB 1: INITIATE HANDSHAKE */}
          {activeTab === 'initiate' && (
            <div>
              {!initiatedResult ? (
                <form onSubmit={handleInitiate} className="space-y-4">
                  {/* EVIDENCE ITEM SELECTOR (REQUIRED) */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <label className="block text-xs font-semibold text-[#A3A3A3]">
                        Select Evidence Exhibit To Transfer <span className="text-[#EF4444]">*</span>
                      </label>
                      {evidenceLoading && (
                        <span className="text-[10px] text-[#A3A3A3] flex items-center gap-1">
                          <span className="w-2.5 h-2.5 border-2 border-[#F5C542]/30 border-t-[#F5C542] rounded-full animate-spin" />
                          Loading inventory...
                        </span>
                      )}
                    </div>

                    {/* Search filter for exhibit dropdown (Part 7) */}
                    <div className="relative">
                      <input
                        type="text"
                        placeholder="Search exhibit by ID, name, FIR, or type..."
                        value={evidenceFilterSearch}
                        onChange={(e) => setEvidenceFilterSearch(e.target.value)}
                        className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542] placeholder-[#8A8A92]"
                      />
                      {evidenceFilterSearch && (
                        <button
                          type="button"
                          onClick={() => setEvidenceFilterSearch('')}
                          className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#8A8A92] hover:text-[#F5F5F5]"
                          title="Clear search"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>

                    {/* Selector Dropdown */}
                    <select
                      value={selectedReportId}
                      onChange={(e) => {
                        const val = e.target.value ? Number(e.target.value) : '';
                        setSelectedReportId(val);
                        setError('');
                      }}
                      aria-label="Select Evidence Exhibit to Transfer"
                      className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                    >
                      <option value="">— Select an Evidence Exhibit —</option>
                      {filteredEvidenceList.map((item) => {
                        const isEligible = item.can_initiate_transfer !== undefined
                          ? Boolean(item.can_initiate_transfer)
                          : (!item.is_pending_transfer && item.status !== 'tampered' && item.status !== 'missing');
                        let ineligibilityBadge = '';
                        if (item.is_pending_transfer) ineligibilityBadge = ' [Pending Transfer]';
                        else if (item.status === 'tampered') ineligibilityBadge = ' [Integrity Tampered]';
                        else if (item.status === 'missing') ineligibilityBadge = ' [File Missing]';
                        else if (!isEligible && item.custody_status) {
                          ineligibilityBadge = ` [${item.custody_status}]`;
                        }

                        const typeStr = (item.evidence_type || 'physical').toUpperCase();

                        return (
                          <option
                            key={item.report_id}
                            value={item.report_id}
                            disabled={!isEligible}
                            className={!isEligible ? 'text-[#8A8A92]' : 'text-[#F5F5F5]'}
                          >
                            {formatEvidenceId(item.report_id)} — {item.evidence_name} | {item.fir_no} | {typeStr} | {item.custody_status}{ineligibilityBadge}
                          </option>
                        );
                      })}
                    </select>

                    {/* Selected Exhibit Information Card */}
                    {selectedItem ? (
                      <div className={`p-3.5 rounded-xl border transition-all ${
                        !isSelectedItemEligible
                          ? 'bg-[#EF4444]/5 border-[#EF4444]/30'
                          : 'bg-[#101012] border-[#343438]'
                      }`}>
                        <div className="flex items-start justify-between gap-3">
                          <div className="space-y-1">
                            <div className="flex items-center gap-2 flex-wrap">
                              <span className="font-mono text-xs font-bold text-[#F5C542] bg-[#222225] px-2 py-0.5 rounded border border-[#343438]">
                                {formatEvidenceId(selectedItem.report_id)}
                              </span>
                              <span className="text-xs font-bold text-[#F5F5F5]">
                                {selectedItem.evidence_name}
                              </span>
                              <span className="font-mono text-[11px] text-[var(--text-caption)]">
                                {selectedItem.fir_no}
                              </span>
                              <span className="text-[11px] text-[var(--text-caption)] capitalize">
                                · {selectedItem.evidence_type === 'digital' ? 'Digital' : 'Physical'}
                              </span>
                            </div>
                            {selectedItem.sha256_hash && (
                              <p className="font-mono text-[10px] text-[#A3A3A3]">
                                SHA-256: <span className="text-[#F5F5F5]">{selectedItem.sha256_hash.slice(0, 16)}...{selectedItem.sha256_hash.slice(-8)}</span>
                              </p>
                            )}
                          </div>

                          <div>
                            {selectedItem.is_pending_transfer ? (
                              <span className="badge badge-pending text-[10px] whitespace-nowrap">
                                Pending Transfer
                              </span>
                            ) : isSelectedItemEligible ? (
                              <span className="badge badge-approved text-[10px] whitespace-nowrap">
                                {selectedItem.custody_status}
                              </span>
                            ) : (
                              <span className="badge badge-outline border-[#343438] text-[#A3A3A3] text-[10px] whitespace-nowrap">
                                {selectedItem.custody_status}
                              </span>
                            )}
                          </div>
                        </div>

                        {activeRecoveryForSelected && (
                          <div className="mt-2.5 pt-2 border-t border-emerald-500/20 flex items-center justify-between gap-2 text-xs text-emerald-400 bg-emerald-500/5 px-2.5 py-1.5 rounded-lg border">
                            <div className="flex items-center gap-1.5">
                              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                              <span>
                                Reinstatement Authorized: Linked to approved request <strong>REQ-{String(activeRecoveryForSelected.request_id).padStart(4, '0')}</strong> for cancelled transfer <strong>{activeRecoveryForSelected.original_transfer_code}</strong>.
                              </span>
                            </div>
                            <span className="badge badge-approved text-[9px] uppercase tracking-wider">Approved</span>
                          </div>
                        )}

                        {pendingRecoveryForSelected && (
                          <div className="mt-2.5 pt-2 border-t border-amber-500/20 flex items-center gap-2 text-xs text-amber-400 bg-amber-500/5 px-2.5 py-1.5 rounded-lg border">
                            <Clock className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              Reinstatement Pending: Request <strong>REQ-{String(pendingRecoveryForSelected.request_id).padStart(4, '0')}</strong> is currently pending administrator review. Replacement transfer will be enabled upon approval.
                            </span>
                          </div>
                        )}

                        {!isSelectedItemEligible && (
                          <div className="mt-2.5 pt-2 border-t border-[#EF4444]/20 flex items-center gap-2 text-xs text-[#EF4444]">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {selectedItem.is_pending_transfer
                                ? 'This exhibit already has an active pending handshake transfer. Cancel or acknowledge the existing transfer before initiating another.'
                                : `This exhibit is currently ineligible for transfer (${selectedItem.custody_status || selectedItem.status}).`}
                            </span>
                          </div>
                        )}
                      </div>
                    ) : (
                      <div className="p-3 rounded-xl bg-[#101012] border border-dashed border-[#343438] text-center text-xs text-[#A3A3A3]">
                        No evidence item selected. Please choose an exhibit from the inventory list above.
                      </div>
                    )}
                  </div>

                  {/* Dynamic Facility & Station Selector */}
                  <div className="space-y-2">
                    <label className="block text-xs font-semibold text-[#A3A3A3] flex items-center gap-1.5">
                      <Building2 className="w-3.5 h-3.5 text-[#F5C542]" />
                      Designated Destination Facility / Custodian
                    </label>
                    <select
                      value={selectedFacilityKey}
                      onChange={(e) => {
                        const val = e.target.value;
                        setSelectedFacilityKey(val);
                        if (!val) {
                          setDestStationType('');
                          setDestStationId('');
                          setDestLoginId('');
                        } else if (val === 'custom') {
                          // keep custom fields
                        } else {
                          const parts = val.split(':');
                          const type = parts[0];
                          const id = parts[1];
                          const loginId = parts[2] || '';
                          setDestStationType(type);
                          setDestStationId(id);
                          setDestLoginId(loginId);
                        }
                      }}
                      className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                    >
                      <option value="">— Any Authorized Custodian (Open Dual-Auth) —</option>
                      {filteredStations.length > 0 && (
                        <optgroup label="Police Stations">
                          {filteredStations.map((st) => (
                            <option key={`st-${st.station_id}`} value={`police:${st.station_id}:${st.login_id}`}>
                              {st.name} [Station #{st.station_id}] — Police Station{st.district ? ` • ${st.district}` : ''}
                            </option>
                          ))}
                        </optgroup>
                      )}
                      {filteredLabs.length > 0 && (
                        <optgroup label="Forensic Laboratories">
                          {filteredLabs.map((lb) => (
                            <option key={`lb-${lb.lab_id}`} value={`lab:${lb.lab_id}:${lb.login_id}`}>
                              {lb.name} [Lab #{lb.lab_id}] — Forensic Laboratory{lb.district || lb.place ? ` • ${lb.district || lb.place}` : (lb.facility_parent ? ` • ${lb.facility_parent}` : '')}
                            </option>
                          ))}
                        </optgroup>
                      )}
                      {filteredHospitals.length > 0 && (
                        <optgroup label="Hospitals & Medical Facilities">
                          {filteredHospitals.map((hp) => (
                            <option key={`hp-${hp.hospital_id}`} value={`hospital:${hp.hospital_id}:${hp.login_id}`}>
                              {hp.name} [Hospital #${hp.hospital_id}] — Medical / Hospital{hp.district ? ` • ${hp.district}` : ''}
                            </option>
                          ))}
                        </optgroup>
                      )}
                      <optgroup label="Custom Destination">
                        <option value="custom">Specify Custom Target Station ID</option>
                      </optgroup>
                    </select>

                    {selectedFacilityKey === 'custom' && (
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-2">
                        <div>
                          <label className="h-5 flex items-center text-[11px] font-medium text-[#A3A3A3] mb-1">
                            Target Station Type
                          </label>
                          <select
                            value={destStationType}
                            onChange={(e) => setDestStationType(e.target.value)}
                            className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                          >
                            <option value="police">Police Station</option>
                            <option value="lab">Forensic Laboratory</option>
                            <option value="hospital">Hospital Facility</option>
                          </select>
                        </div>
                        <div>
                          <label className="h-5 flex items-center text-[11px] font-medium text-[#A3A3A3] mb-1">
                            Target Station ID
                          </label>
                          <input
                            type="number"
                            placeholder="e.g. 2"
                            value={destStationId}
                            onChange={(e) => setDestStationId(e.target.value)}
                            className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                          />
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                      <label className="h-5 flex items-center text-xs font-medium text-[#A3A3A3] mb-1">
                        Specific Custodian User ID (Optional)
                      </label>
                      <input
                        type="number"
                        placeholder="Leave empty for any station officer"
                        value={destLoginId}
                        onChange={(e) => setDestLoginId(e.target.value)}
                        className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                      />
                    </div>
                    <div>
                      <label className="h-5 flex items-center text-xs font-medium text-[#A3A3A3] mb-1">
                        Token Expiration Window
                      </label>
                      <select
                        value={expiryMinutes}
                        onChange={(e) => setExpiryMinutes(parseInt(e.target.value, 10))}
                        className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                      >
                        <option value={15}>15 Minutes</option>
                        <option value={30}>30 Minutes (Recommended)</option>
                        <option value={60}>1 Hour</option>
                        <option value={360}>6 Hours</option>
                        <option value={1440}>24 Hours</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label className="h-5 flex items-center text-xs font-medium text-[#A3A3A3] mb-1">
                      Transfer Manifest Notes
                    </label>
                    <textarea
                      placeholder="e.g. Dispatched to Forensic Science Laboratory for ballistics analysis"
                      rows={2}
                      value={initNotes}
                      onChange={(e) => setInitNotes(e.target.value)}
                      className="textarea-field min-h-[80px] resize-y w-full px-3 py-2 rounded-xl text-xs"
                    />
                  </div>

                  <button
                    type="submit"
                    disabled={loading || !selectedReportId || (selectedItem && !isSelectedItemEligible)}
                    className="btn-yellow w-full h-10 text-xs flex items-center justify-center gap-2 disabled:opacity-50 disabled:cursor-not-allowed"
                  >
                    {loading ? (
                      <span className="flex items-center gap-2">
                        <span className="w-3.5 h-3.5 border-2 border-black/20 border-t-black rounded-full animate-spin" />
                        Verifying Physical File & Generating Token...
                      </span>
                    ) : (
                      <>
                        <Key className="w-4 h-4" />
                        Generate Cryptographic Handshake
                      </>
                    )}
                  </button>
                </form>
              ) : (
                <div className="space-y-4">
                  <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-300 text-xs flex items-start gap-2.5">
                    <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                    <div>
                      <p className="font-semibold">Security Confirmation — Token Displayed ONCE</p>
                      <p className="text-amber-200/80 text-[11px] mt-0.5">
                        This bearer token is hashed via SHA-256 before storage. Deliver the Transfer Code and Token securely to the authorized recipient.
                      </p>
                    </div>
                  </div>

                  {/* Transfer Code Box */}
                  <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] flex items-center justify-between">
                    <div>
                      <span className="text-[10px] uppercase font-mono text-[#8A8A92] block">Transfer Reference Code</span>
                      <span className="text-sm font-mono font-semibold text-[#F5C542]">{initiatedResult.transfer_code}</span>
                    </div>
                    <button
                      onClick={() => copyToClipboard(initiatedResult.transfer_code, 'code')}
                      className="px-2.5 py-1.5 rounded-lg bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] text-xs flex items-center gap-1.5 transition-colors border border-[#343438]"
                    >
                      {copiedCode ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      {copiedCode ? 'Copied' : 'Copy'}
                    </button>
                  </div>

                  {/* Cryptographic Bearer Token Box */}
                  <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438]">
                    <div className="flex items-center justify-between mb-1.5">
                      <span className="text-[10px] uppercase font-mono text-[#8A8A92]">Single-Use Bearer Token</span>
                      <button
                        onClick={() => copyToClipboard(initiatedResult.raw_token, 'token')}
                        className="px-2.5 py-1 rounded bg-[#222225] hover:bg-[#2A2A2E] text-[#F5C542] text-xs flex items-center gap-1.5 transition-colors border border-[#343438]"
                      >
                        {copiedToken ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        {copiedToken ? 'Token Copied' : 'Copy Token'}
                      </button>
                    </div>
                    <code className="text-xs font-mono text-emerald-400 break-all select-all block bg-black/40 p-2 rounded-lg border border-[#343438]">
                      {initiatedResult.raw_token}
                    </code>
                  </div>

                  {/* QR Reference Banner */}
                  <div className="p-3.5 rounded-xl bg-[#19191C] border border-[#343438] flex items-center gap-3">
                    <div className="p-3 rounded-lg bg-[#222225] text-[#F5C542]">
                      <QrCode className="w-6 h-6" />
                    </div>
                    <div className="flex-1">
                      <span className="text-xs font-medium text-[#F5F5F5] block">QR Handshake Payload Encoded</span>
                      <span className="text-[11px] font-mono text-[#8A8A92] break-all truncate block max-w-sm">
                        {initiatedResult.qr_payload}
                      </span>
                    </div>
                    <span className="text-[11px] px-2 py-1 rounded bg-slate-800 text-slate-400 font-mono">
                      Expires: {new Date(initiatedResult.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                    </span>
                  </div>

                  <button
                    onClick={() => { setInitiatedResult(null); setActiveTab('list'); fetchTransfers(); }}
                    className="w-full py-2.5 px-4 rounded-xl bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] text-xs font-semibold transition-colors border border-[#343438]"
                  >
                    Done & View Pending Transits
                  </button>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: ACKNOWLEDGE & RECEIVE */}
          {activeTab === 'acknowledge' && (
            <div className="space-y-4">
              {ackResult ? (
                <div className="space-y-4">
                  <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-xs">
                    <div className="flex items-center gap-2 font-semibold text-sm mb-1 text-emerald-400">
                      <CheckCircle2 className="w-4 h-4" />
                      Evidence Custody Transferred Successfully
                    </div>
                    <p className="text-emerald-200/80 text-[11px]">
                      The single-use token has been retired. The physical file was verified against the cryptographic baseline hash and recorded to the immutable chain of custody.
                    </p>
                  </div>

                  <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
                    <div className="flex justify-between">
                      <span className="text-[#A3A3A3]">Transfer Code:</span>
                      <span className="font-mono text-[#F5C542]">{ackResult.transfer_code}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-[#A3A3A3]">Verified SHA-256:</span>
                      <span className="font-mono text-emerald-400 text-[11px] truncate max-w-[280px]">
                        {ackResult.verified_sha256}
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-[#A3A3A3]">Status:</span>
                      <span className="font-mono text-emerald-400 font-semibold">{ackResult.status}</span>
                    </div>
                  </div>

                  <button
                    onClick={() => { setAckResult(null); setActiveTab('list'); fetchTransfers(); }}
                    className="w-full py-2.5 px-4 rounded-xl bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] text-xs font-semibold transition-colors border border-[#343438]"
                  >
                    View All Custody Transits
                  </button>
                </div>
              ) : oneClickAcceptTarget ? (
                /* One-Click Acceptance Confirmation Form */
                <div className="p-4 rounded-xl bg-[#19191C] border border-[#F5C542]/40 shadow-xl space-y-4">
                  <div className="flex items-center justify-between border-b border-[#343438] pb-3">
                    <div className="flex items-center gap-2.5">
                      <div className="p-2 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400">
                        <ShieldCheck className="w-4 h-4" />
                      </div>
                      <div>
                        <h4 className="text-xs font-bold text-[#F5F5F5]">Confirm Custody Acceptance</h4>
                        <p className="text-[10px] text-[#A3A3A3]">Cryptographic reverification and custody assignment</p>
                      </div>
                    </div>
                    <span className="font-mono text-xs text-[#F5C542] bg-[#101012] px-2 py-0.5 rounded border border-[#343438]">
                      {oneClickAcceptTarget.transfer_code}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2.5 p-3 rounded-lg bg-[#101012] border border-[#343438] text-[11px]">
                    <div>
                      <span className="text-[#8A8A92] block">Exhibit ID & Title:</span>
                      <span className="font-bold text-[#F5F5F5]">
                        {formatEvidenceId(oneClickAcceptTarget.report_id)} — {oneClickAcceptTarget.evidence_name || 'Evidence Item'}
                      </span>
                    </div>
                    <div>
                      <span className="text-[#8A8A92] block">Linked Case / FIR:</span>
                      <span className="font-mono text-[#F5C542]">{oneClickAcceptTarget.fir_no || 'N/A'}</span>
                    </div>
                    <div>
                      <span className="text-[#8A8A92] block">Originating Agency / Sender:</span>
                      <span className="text-[#F5F5F5]">{oneClickAcceptTarget.source_agency_name || oneClickAcceptTarget.source_custodian_name || 'Sender'}</span>
                    </div>
                    <div>
                      <span className="text-[#8A8A92] block">Destination Facility:</span>
                      <span className="text-[#F5F5F5]">{oneClickAcceptTarget.destination_agency_name || 'Authorized Custodian'}</span>
                    </div>
                  </div>

                  <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/20 text-[11px] text-amber-300/90 leading-relaxed">
                    <strong>Server-Side Verification:</strong> Upon confirmation, the CIPHORA server will automatically authenticate your destination authorization, recalculate the physical evidence file SHA-256 against baseline on disk, retire the single-use token, and atomically record the custody transfer in the immutable ledger.
                  </div>

                  <div>
                    <label className="block text-[11px] font-medium text-[#A3A3A3] mb-1">
                      Receipt Acceptance Notes (Optional)
                    </label>
                    <textarea
                      placeholder="e.g. Evidence package inspected, seals intact, custody accepted by receiving officer"
                      rows={2}
                      value={ackNotes}
                      onChange={(e) => setAckNotes(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542] resize-none"
                    />
                  </div>

                  <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#343438]">
                    <button
                      type="button"
                      disabled={acceptingOneClick}
                      onClick={() => { setOneClickAcceptTarget(null); setAckNotes(''); }}
                      className="btn-dark text-xs h-9 px-4"
                    >
                      Back
                    </button>
                    <button
                      type="button"
                      disabled={acceptingOneClick}
                      onClick={() => handleOneClickAccept(oneClickAcceptTarget)}
                      className="btn-yellow h-9 px-4 rounded-xl text-xs font-bold transition-all flex items-center gap-1.5 disabled:opacity-50"
                    >
                      {acceptingOneClick ? (
                        <>
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                          <span>Verifying SHA-256 & Accepting...</span>
                        </>
                      ) : (
                        <>
                          <ShieldCheck className="w-3.5 h-3.5" />
                          <span>Confirm Acceptance & Take Custody</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>
              ) : (
                /* Normal Incoming Transfers List + Manual Fallback Accordion */
                <div className="space-y-4">
                  {incomingPendingTransfers.length > 0 ? (
                    <div className="space-y-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs font-bold text-[#F5C542] flex items-center gap-1.5">
                          <Clock className="w-3.5 h-3.5" />
                          Incoming Transfers Awaiting Receipt ({incomingPendingTransfers.length})
                        </span>
                        <span className="text-[10px] text-[#A3A3A3]">Click Accept & Take Custody for 1-click verification</span>
                      </div>
                      <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                        {incomingPendingTransfers.map((t) => (
                          <div
                            key={t.transfer_id}
                            className="p-3 rounded-xl bg-[#101012] border border-[#343438] hover:border-[#F5C542]/50 transition-all flex items-center justify-between gap-3"
                          >
                            <div className="min-w-0 flex-1 space-y-0.5">
                              <div className="flex items-center gap-2">
                                <span className="font-mono text-xs font-bold text-[#F5C542]">
                                  {formatEvidenceId(t.report_id)}
                                </span>
                                <span className="text-xs font-semibold text-[#F5F5F5] truncate">
                                  {t.evidence_name || `Exhibit ${formatEvidenceId(t.report_id)}`}
                                </span>
                                {t.fir_no && (
                                  <span className="text-[10px] font-mono text-[#A3A3A3] bg-[#19191C] px-1.5 py-0.5 rounded border border-[#343438]">
                                    {t.fir_no}
                                  </span>
                                )}
                              </div>
                              <div className="text-[11px] text-[#A3A3A3] flex items-center gap-2 flex-wrap">
                                <span>From: <strong className="text-[#F5F5F5]">{t.source_agency_name || t.source_custodian_name || 'Sender'}</strong></span>
                                <span>•</span>
                                <span className="font-mono text-[10px] text-[#F5C542]">{t.transfer_code}</span>
                                <span>•</span>
                                <span className="text-[10px] text-amber-400 font-mono">
                                  Expires: {new Date(t.expires_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                                </span>
                              </div>
                            </div>
                            <div className="flex items-center gap-1.5 shrink-0">
                              <button
                                type="button"
                                onClick={() => setOneClickAcceptTarget(t)}
                                className="btn-yellow px-3 py-1.5 rounded-lg font-bold text-[11px] flex items-center gap-1 transition-colors"
                              >
                                <ShieldCheck className="w-3.5 h-3.5" />
                                Accept & Take Custody
                              </button>
                              <button
                                type="button"
                                onClick={() => setSelectedDetailTransfer(t)}
                                className="px-2 py-1.5 rounded-lg bg-[#222225] hover:bg-[#2A2A2E] text-[#A3A3A3] hover:text-[#F5F5F5] font-semibold text-[11px] flex items-center gap-1 transition-colors border border-[#343438]"
                                title="View Transfer Dossier"
                              >
                                <Eye className="w-3 h-3" />
                                Details
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setActionTransferCode(t.transfer_code);
                                  setActionType('reject');
                                }}
                                className="px-2 py-1.5 rounded-lg bg-red-500/10 hover:bg-red-500/20 text-red-400 border border-red-500/30 font-semibold text-[11px] flex items-center gap-1 transition-colors"
                              >
                                <Ban className="w-3 h-3" />
                                Reject
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="p-6 text-center rounded-xl bg-[#101012] border border-[#343438] space-y-1">
                      <p className="text-xs text-[#F5F5F5] font-medium">No incoming transfers currently awaiting receipt</p>
                      <p className="text-[11px] text-[#A3A3A3]">Transfers directed to your agency or user profile will appear here automatically.</p>
                    </div>
                  )}

                  {/* Optional Courier / QR Manual Fallback Accordion */}
                  <div className="pt-2 border-t border-[#343438]">
                    <button
                      type="button"
                      onClick={() => setShowManualFallback(!showManualFallback)}
                      className="w-full py-2 px-3 rounded-lg bg-[#101012] hover:bg-[#222225] border border-[#343438] text-[#A3A3A3] hover:text-[#F5F5F5] text-xs flex items-center justify-between transition-colors"
                    >
                      <span className="flex items-center gap-2">
                        <Key className="w-3.5 h-3.5 text-[#F5C542]" />
                        Manual Bearer Token or QR Code Entry (Courier Fallback)
                      </span>
                      {showManualFallback ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                    </button>

                    {showManualFallback && (
                      <form onSubmit={handleAcknowledge} className="mt-3 space-y-3 p-3.5 rounded-xl bg-[#101012] border border-[#343438]">
                        <p className="text-[11px] text-[#A3A3A3] leading-relaxed">
                          For physical handovers via dispatch courier or paper manifest, paste the raw single-use token or enter the transfer code manually:
                        </p>

                        <div>
                          <label className="h-5 flex items-center text-[11px] font-medium text-[#A3A3A3] mb-1">
                            Transfer Reference Code <span className="text-[#EF4444] ml-1">*</span>
                          </label>
                          <input
                            type="text"
                            placeholder="e.g. TRF-20261101-ABCD1234"
                            value={ackTransferCode}
                            onChange={(e) => setAckTransferCode(e.target.value)}
                            className="w-full h-10 px-3 rounded-xl bg-[#19191C] border border-[#343438] text-[#F5F5F5] text-xs font-mono uppercase focus:outline-none focus:border-[#F5C542]"
                            required
                          />
                        </div>

                        <div>
                          <label className="h-5 flex items-center text-[11px] font-medium text-[#A3A3A3] mb-1">
                            Cryptographic Bearer Token <span className="text-[#EF4444] ml-1">*</span>
                          </label>
                          <input
                            type="text"
                            placeholder="Paste 32-byte URL-safe bearer token"
                            value={ackToken}
                            onChange={(e) => setAckToken(e.target.value)}
                            className="w-full h-10 px-3 rounded-xl bg-[#19191C] border border-[#343438] text-[#F5F5F5] text-xs font-mono focus:outline-none focus:border-[#F5C542]"
                            required
                          />
                        </div>

                        <div>
                          <label className="h-5 flex items-center text-[11px] font-medium text-[#A3A3A3] mb-1">
                            Receipt Acceptance Notes (Optional)
                          </label>
                          <textarea
                            placeholder="e.g. Packaging inspected, seals intact, verified by courier"
                            rows={2}
                            value={ackNotes}
                            onChange={(e) => setAckNotes(e.target.value)}
                            className="textarea-field min-h-[80px] resize-y w-full px-3 py-2 rounded-xl text-xs bg-[#19191C]"
                          />
                        </div>

                        <button
                          type="submit"
                          disabled={loading}
                          className="w-full py-2.5 px-4 rounded-xl bg-[#F5C542] hover:bg-[#D4A72C] text-[#0B0B0D] font-bold text-xs flex items-center justify-center gap-2 transition-colors disabled:opacity-50"
                        >
                          {loading ? (
                            <span className="flex items-center gap-2">
                              <span className="w-3.5 h-3.5 border-2 border-[#0B0B0D]/20 border-t-[#0B0B0D] rounded-full animate-spin" />
                              Verifying Token & SHA-256...
                            </span>
                          ) : (
                            <>
                              <ShieldCheck className="w-4 h-4" />
                              Verify Token & Take Custody
                            </>
                          )}
                        </button>
                      </form>
                    )}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 3: ACTIVE HANDSHAKES & TRANSFER HISTORY */}
          {activeTab === 'list' && (
            <div className="space-y-3">
              {/* Sub-tab Filter Toggle */}
              <div className="flex items-center justify-between pb-1 border-b border-[#343438]">
                <div className="flex items-center gap-1 p-0.5 bg-[#101012] border border-[#343438] rounded-lg">
                  <button
                    type="button"
                    onClick={() => setHistorySubTab('active')}
                    className={`px-3 py-1 text-xs font-semibold rounded-md transition-all flex items-center gap-1.5 ${
                      historySubTab === 'active'
                        ? 'bg-[#F5C542] text-[#0B0B0D]'
                        : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                    }`}
                  >
                    <Clock className="w-3 h-3" />
                    Active Handshakes ({activeTransfers.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setHistorySubTab('history')}
                    className={`px-3 py-1 text-xs font-semibold rounded-md transition-all flex items-center gap-1.5 ${
                      historySubTab === 'history'
                        ? 'bg-[#F5C542] text-[#0B0B0D]'
                        : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                    }`}
                  >
                    <History className="w-3 h-3" />
                    Transfer History ({historyTransfers.length})
                  </button>
                </div>

                <button
                  type="button"
                  onClick={fetchTransfers}
                  className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors"
                  title="Refresh Transfers"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                </button>
              </div>

              {actionTransferCode && (
                <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-3 mb-4">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-[#F5F5F5]">
                      {actionType === 'reject' ? 'Reject Custody Handshake' : 'Cancel Custody Handshake'}
                    </span>
                    <button
                      onClick={() => { setActionTransferCode(null); setActionType(null); }}
                      className="text-[#A3A3A3] hover:text-[#F5F5F5] text-xs"
                    >
                      Cancel Action
                    </button>
                  </div>
                  <div>
                    <label className="block text-[11px] text-[#A3A3A3] mb-1">
                      {actionType === 'reject' ? 'Mandatory Rejection Justification (min 5 characters)' : 'Optional Cancellation Reason'}
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Evidence container packaging damaged upon inspection"
                      value={rejectReason}
                      onChange={(e) => setRejectReason(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg bg-[#19191C] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-red-500"
                    />
                  </div>
                  <button
                    onClick={handleRejectOrCancel}
                    disabled={loading}
                    className="w-full py-2 px-3 rounded-lg bg-red-600 hover:bg-red-500 text-white font-medium text-xs transition-colors"
                  >
                    Confirm {actionType === 'reject' ? 'Rejection' : 'Cancellation'}
                  </button>
                </div>
              )}

              {historySubTab === 'active' ? (
                activeTransfers.length === 0 ? (
                  <div className="py-12 text-center text-[#A3A3A3] text-xs">
                    No active pending custody handshakes found.
                  </div>
                ) : (
                  activeTransfers.map((t) => (
                    <div
                      key={t.transfer_id}
                      className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] hover:border-[#F5C542]/40 transition-colors"
                    >
                      <div className="flex items-center justify-between mb-2">
                        <div className="flex items-center gap-2">
                          <span className="text-xs font-mono font-bold text-[#F5C542]">
                            {t.transfer_code}
                          </span>
                          <span className="badge badge-pending text-[10px]">
                            PENDING
                          </span>
                        </div>
                        <span className="text-[10px] text-[#A3A3A3] font-mono">
                          {new Date(t.initiated_at).toLocaleString()}
                        </span>
                      </div>

                      <div className="text-[11px] text-[#A3A3A3] space-y-1 mb-2.5">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-xs font-bold text-[#F5C542]">
                            {formatEvidenceId(t.report_id)}
                          </span>
                          <span className="text-xs text-[#F5F5F5] font-medium">
                            {t.evidence_name || `Exhibit ${formatEvidenceId(t.report_id)}`}
                          </span>
                          {t.fir_no && (
                            <span className="font-mono text-[10px] text-[#A3A3A3] bg-[#19191C] px-1.5 py-0.5 rounded border border-[#343438]">
                              {t.fir_no}
                            </span>
                          )}
                        </div>
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <span className="text-[#8A8A92]">From:</span>
                          <span className="text-[#F5F5F5] font-medium">{t.source_agency_name || t.source_custodian_name || `#${t.source_custodian_id}`}</span>
                          <ArrowRight className="w-3 h-3 text-[#8A8A92]" />
                          <span className="text-[#8A8A92]">To:</span>
                          <span className="text-[#F5F5F5] font-medium">
                            {t.destination_agency_name || (t.destination_station_id ? `${t.destination_station_type} #${t.destination_station_id}` : 'Open Custody')}
                          </span>
                        </div>
                      </div>

                      <div className="flex items-center gap-2 pt-2 border-t border-[#343438] flex-wrap">
                        {/* Only authorized destination recipient can Accept */}
                        {t.can_accept && !t.is_sender && (
                          <button
                            onClick={() => {
                              setOneClickAcceptTarget(t);
                              setActiveTab('acknowledge');
                            }}
                            className="btn-yellow px-2.5 py-1.5 rounded-lg text-xs font-bold flex items-center gap-1.5 transition-colors"
                          >
                            <ShieldCheck className="w-3.5 h-3.5" />
                            Accept & Take Custody
                          </button>
                        )}
                        <button
                          onClick={() => setSelectedDetailTransfer(t)}
                          className="px-2.5 py-1.5 rounded-lg bg-[#222225] hover:bg-[#2A2A2E] text-[#A3A3A3] hover:text-[#F5F5F5] text-xs font-medium flex items-center gap-1 transition-colors border border-[#343438]"
                        >
                          <Eye className="w-3 h-3" />
                          Details
                        </button>
                        {/* Only destination recipient or admin can Reject */}
                        {(t.can_reject || (!t.is_sender && t.direction === 'incoming')) && (
                          <button
                            onClick={() => {
                              setActionTransferCode(t.transfer_code);
                              setActionType('reject');
                            }}
                            className="px-2.5 py-1.5 rounded-lg bg-red-600/10 hover:bg-red-600/20 text-red-400 text-xs font-medium flex items-center gap-1 transition-colors border border-red-500/20"
                          >
                            <Ban className="w-3 h-3" />
                            Reject
                          </button>
                        )}
                        {/* Only sender/initiator or admin can Cancel */}
                        {(t.can_cancel || t.is_sender || t.source_custodian_id === currentUser?.login_id || t.initiated_by_id === currentUser?.login_id || currentUser?.role === 'admin') && (
                          <button
                            onClick={() => {
                              setActionTransferCode(t.transfer_code);
                              setActionType('cancel');
                            }}
                            className="px-2.5 py-1.5 rounded-lg bg-[#222225] hover:bg-[#2A2A2E] text-[#A3A3A3] hover:text-[#F5F5F5] text-xs font-medium flex items-center gap-1 transition-colors ml-auto border border-[#343438]"
                          >
                            Cancel
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )
              ) : (
                historyTransfers.length === 0 ? (
                  <div className="py-12 text-center text-[#A3A3A3] text-xs">
                    No historical custody transfers found.
                  </div>
                ) : (
                  historyTransfers.map((t) => {
                    const isAccepted = t.status === 'ACCEPTED' || t.status === 'COMPLETED';
                    const isRejected = t.status === 'REJECTED';
                    const isCancelled = t.status === 'CANCELLED';
                    const reqForThis = recoveryRequests.find(r => r.original_transfer_id === t.transfer_id || r.original_transfer_code === t.transfer_code);

                    return (
                      <div
                        key={t.transfer_id}
                        className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2"
                      >
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-mono font-bold text-[#F5C542]">
                              {t.transfer_code}
                            </span>
                            <span
                              className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded-full border ${
                                isAccepted
                                  ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                                  : isRejected
                                  ? 'bg-red-500/10 text-red-400 border-red-500/30'
                                  : isCancelled
                                  ? 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                                  : 'bg-slate-500/10 text-slate-400 border-slate-500/30'
                              }`}
                            >
                              {t.status}
                            </span>
                          </div>
                          <span className="text-[10px] text-[#A3A3A3] font-mono">
                            {t.completed_at ? new Date(t.completed_at).toLocaleString() : new Date(t.initiated_at).toLocaleString()}
                          </span>
                        </div>

                        <div className="text-[11px] text-[#A3A3A3] space-y-1">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-bold text-[#F5C542]">
                              {formatEvidenceId(t.report_id)}
                            </span>
                            <span className="text-xs text-[#F5F5F5] font-medium">
                              {t.evidence_name || `Exhibit ${formatEvidenceId(t.report_id)}`}
                            </span>
                            {t.fir_no && (
                              <span className="font-mono text-[10px] text-[#A3A3A3] bg-[#19191C] px-1.5 py-0.5 rounded border border-[#343438]">
                                {t.fir_no}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="text-[#8A8A92]">From:</span>
                            <span className="text-[#F5F5F5] font-medium">{t.source_agency_name || t.source_custodian_name}</span>
                            <ArrowRight className="w-3 h-3 text-[#8A8A92]" />
                            <span className="text-[#8A8A92]">To:</span>
                            <span className="text-[#F5F5F5] font-medium">{t.destination_agency_name || 'Open Custody'}</span>
                          </div>
                          {t.verified_sha256 && (
                            <p className="font-mono text-[10px] text-emerald-400 truncate">
                              Verified Hash: {t.verified_sha256}
                            </p>
                          )}
                          {t.rejection_reason && (
                            <p className="text-[10px] text-red-400">
                              Justification: {t.rejection_reason}
                            </p>
                          )}

                          {isCancelled && (
                            <div className="pt-2 mt-2 border-t border-[#343438] flex items-center justify-between gap-2 flex-wrap">
                              {reqForThis ? (
                                <div className="flex items-center gap-2 flex-wrap">
                                  {reqForThis.status === 'PENDING_ADMIN_REVIEW' && (
                                    <span className="badge badge-pending text-[10px] flex items-center gap-1">
                                      <Clock className="w-2.5 h-2.5" />
                                      Reinstatement Pending Admin Review (REQ-{String(reqForThis.request_id).padStart(4, '0')})
                                    </span>
                                  )}
                                  {reqForThis.status === 'APPROVED' && (
                                    <>
                                      <span className="badge badge-approved text-[10px] flex items-center gap-1">
                                        <Check className="w-2.5 h-2.5" />
                                        Reinstatement Approved (REQ-{String(reqForThis.request_id).padStart(4, '0')})
                                      </span>
                                      {!reqForThis.replacement_transfer_id && (
                                        <button
                                          type="button"
                                          onClick={() => {
                                            setActiveTab('initiate');
                                            setSelectedReportId(t.report_id);
                                            setLinkedRecoveryId(reqForThis.request_id);
                                          }}
                                          className="px-2 py-1 rounded bg-[#F5C542] hover:bg-[#D4A72C] text-[#0B0B0D] font-bold text-[10px] flex items-center gap-1 transition-colors"
                                        >
                                          <Send className="w-2.5 h-2.5" />
                                          Initiate Replacement
                                        </button>
                                      )}
                                    </>
                                  )}
                                  {reqForThis.status === 'REJECTED' && (
                                    <div className="flex items-center gap-2">
                                      <span className="badge badge-rejected text-[10px] flex items-center gap-1">
                                        <Ban className="w-2.5 h-2.5" />
                                        Reinstatement Rejected
                                      </span>
                                      <button
                                        type="button"
                                        onClick={() => {
                                          setTargetReinstatementTransfer(t);
                                          setRecoveryReason('');
                                          setRecoveryIntendedAgency(t.destination_agency_name || '');
                                          setRecoveryIntendedRecipientId(t.destination_custodian_id || '');
                                          setRecoveryIntendedStationId(t.destination_station_id || '');
                                          setRecoveryIntendedStationType(t.destination_station_type || 'lab');
                                        }}
                                        className="text-[10px] text-[#F5C542] hover:underline"
                                      >
                                        Re-request
                                      </button>
                                    </div>
                                  )}
                                </div>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setTargetReinstatementTransfer(t);
                                    setRecoveryReason('');
                                    setRecoveryIntendedAgency(t.destination_agency_name || '');
                                    setRecoveryIntendedRecipientId(t.destination_custodian_id || '');
                                    setRecoveryIntendedStationId(t.destination_station_id || '');
                                    setRecoveryIntendedStationType(t.destination_station_type || 'lab');
                                  }}
                                  className="px-2.5 py-1 rounded-lg bg-[#F5C542]/10 hover:bg-[#F5C542]/20 text-[#F5C542] border border-[#F5C542]/30 text-[11px] font-semibold flex items-center gap-1.5 transition-colors ml-auto"
                                >
                                  <RotateCcw className="w-3 h-3" />
                                  Request Transfer Reinstatement
                                </button>
                              )}
                            </div>
                          )}
                        </div>
                      </div>
                    );
                  })
                )
              )}
            </div>
          )}
        </div>

        {/* Modal Footer */}
        <div className="px-6 py-3 border-t border-[#343438] bg-[#151517] flex items-center justify-between text-xs text-[#A3A3A3]">
          <span className="flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            SHA-256 Pre/Post Verification Enforced
          </span>
          <button
            onClick={onClose}
            className="px-3 py-1.5 rounded-lg bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] font-medium transition-colors border border-[#343438]"
          >
            Close
          </button>
        </div>
      </div>

      {/* REINSTATEMENT REQUEST MODAL */}
      {targetReinstatementTransfer && (
        <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="bg-[#19191C] border border-[#343438] rounded-2xl w-full max-w-lg shadow-2xl overflow-hidden">
            <div className="p-5 border-b border-[#343438] flex items-center justify-between bg-[#151517]">
              <div className="flex items-center gap-2.5">
                <div className="w-8 h-8 rounded-xl bg-[#F5C542]/10 border border-[#F5C542]/30 flex items-center justify-center text-[#F5C542]">
                  <RotateCcw className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-[#F5F5F5]">Request Transfer Reinstatement</h3>
                  <p className="text-[11px] text-[#A3A3A3]">Accidental cancellation recovery for evidence exhibit</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setTargetReinstatementTransfer(null)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleSubmitRecoveryRequest} className="p-5 space-y-4">
              {/* Evidence & Cancelled Transfer Summary */}
              <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-[#F5C542]">
                    {formatEvidenceId(targetReinstatementTransfer.report_id)}
                  </span>
                  <span className="text-[10px] font-mono text-[#A3A3A3] bg-[#19191C] px-2 py-0.5 rounded border border-[#343438]">
                    {targetReinstatementTransfer.fir_no || 'FIR Case'}
                  </span>
                </div>
                <div className="text-xs font-semibold text-[#F5F5F5]">
                  {targetReinstatementTransfer.evidence_name || `Exhibit ${formatEvidenceId(targetReinstatementTransfer.report_id)}`}
                </div>
                <div className="text-[11px] text-[#A3A3A3] flex items-center gap-2 pt-1 border-t border-[#343438]">
                  <span>Cancelled Transfer: <strong className="font-mono text-[#F5C542]">{targetReinstatementTransfer.transfer_code}</strong></span>
                </div>
                {targetReinstatementTransfer.rejection_reason && (
                  <div className="text-[11px] text-amber-400">
                    Original Cancellation Reason: {targetReinstatementTransfer.rejection_reason}
                  </div>
                )}
              </div>

              {/* Recovery Reason (Mandatory) */}
              <div className="space-y-1.5">
                <label className="h-5 flex items-center text-xs font-semibold text-[#F5F5F5]">
                  Reason for Requesting Recovery <span className="text-red-400 ml-1">*</span>
                </label>
                <textarea
                  required
                  rows={3}
                  value={recoveryReason}
                  onChange={(e) => setRecoveryReason(e.target.value)}
                  placeholder="The previous transfer was cancelled accidentally. The evidence remains in the original police custody, and we request authorization to initiate a replacement transfer."
                  className="textarea-field min-h-[80px] resize-y w-full px-3 py-2 rounded-xl text-xs"
                />
              </div>

              {/* Intended Destination Facility */}
              <div className="space-y-1.5">
                <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3]">
                  Intended Destination Facility / Agency
                </label>
                <select
                  value={`${recoveryIntendedStationType}:${recoveryIntendedStationId}:${recoveryIntendedRecipientId}`}
                  onChange={(e) => {
                    const [stType, stId, logId] = e.target.value.split(':');
                    setRecoveryIntendedStationType(stType || 'lab');
                    setRecoveryIntendedStationId(stId ? Number(stId) : '');
                    setRecoveryIntendedRecipientId(logId ? Number(logId) : '');
                    
                    const labMatch = recipients.labs.find(l => l.login_id === Number(logId));
                    const hospMatch = recipients.hospitals.find(h => h.login_id === Number(logId));
                    const stationMatch = recipients.stations.find(s => s.login_id === Number(logId));
                    const name = labMatch?.name || hospMatch?.name || stationMatch?.name || '';
                    setRecoveryIntendedAgency(name);
                  }}
                  className="w-full h-10 px-3 rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] text-xs focus:outline-none focus:border-[#F5C542]"
                >
                  <option value="::">— Select Intended Recipient Agency —</option>
                  <optgroup label="Forensic Science Laboratories (FSL)">
                    {recipients.labs.map(l => (
                      <option key={`rec-lab-${l.login_id}`} value={`lab:${l.lab_id}:${l.login_id}`}>
                        {l.name} (FSL Lab #{l.lab_id})
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Medical Examiners / Hospitals">
                    {recipients.hospitals.map(h => (
                      <option key={`rec-hosp-${h.login_id}`} value={`hospital:${h.hospital_id}:${h.login_id}`}>
                        {h.name} — {h.district || h.place}
                      </option>
                    ))}
                  </optgroup>
                  <optgroup label="Police Stations / Precincts">
                    {recipients.stations.map(s => (
                      <option key={`rec-st-${s.login_id}`} value={`police:${s.station_id}:${s.login_id}`}>
                        {s.name} (Station #{s.station_id})
                      </option>
                    ))}
                  </optgroup>
                </select>
              </div>

              {/* Additional Notes */}
              <div className="space-y-1.5">
                <label className="h-5 flex items-center text-xs font-semibold text-[#A3A3A3]">
                  Additional Notes (Optional)
                </label>
                <textarea
                  rows={2}
                  value={recoveryNotes}
                  onChange={(e) => setRecoveryNotes(e.target.value)}
                  placeholder="e.g. Courier dispatch dispatched after admin confirmation"
                  className="textarea-field min-h-[80px] resize-y w-full px-3 py-2 rounded-xl text-xs"
                />
              </div>

              {/* Actions */}
              <div className="pt-2 flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setTargetReinstatementTransfer(null)}
                  className="px-4 py-2 rounded-xl bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] text-xs font-semibold transition-colors border border-[#343438]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={recoverySubmitting}
                  className="px-4 py-2 rounded-xl bg-[#F5C542] hover:bg-[#D4A72C] text-[#0B0B0D] text-xs font-bold transition-colors flex items-center gap-1.5 disabled:opacity-50"
                >
                  {recoverySubmitting ? 'Submitting...' : 'Submit Reinstatement Request'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
      {/* Transfer Dossier Details Modal */}
      {selectedDetailTransfer && (
        <div className="fixed inset-0 z-[60] flex items-center justify-center p-4 bg-black/85 backdrop-blur-sm animate-fade-in">
          <div className="bg-[#19191C] border border-[#343438] rounded-2xl w-full max-w-lg overflow-hidden shadow-2xl space-y-4 p-6">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-2.5">
                <div className="p-2 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
                  <FileText className="w-4 h-4" />
                </div>
                <div>
                  <h3 className="text-sm font-bold text-[#F5F5F5]">Custody Transfer Dossier</h3>
                  <p className="text-[10px] text-[#A3A3A3]">Cryptographic audit specification</p>
                </div>
              </div>
              <button
                onClick={() => setSelectedDetailTransfer(null)}
                className="p-1 text-[#A3A3A3] hover:text-[#F5F5F5] rounded-lg"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between items-center p-2 rounded-lg bg-[#101012] border border-[#343438]">
                <span className="text-[#A3A3A3]">Transfer Code:</span>
                <span className="font-mono font-bold text-[#F5C542]">{selectedDetailTransfer.transfer_code}</span>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div className="p-2 rounded-lg bg-[#101012] border border-[#343438]">
                  <span className="text-[10px] text-[#8A8A92] block">Exhibit ID:</span>
                  <span className="font-mono font-bold text-[#F5F5F5]">{formatEvidenceId(selectedDetailTransfer.report_id)}</span>
                </div>
                <div className="p-2 rounded-lg bg-[#101012] border border-[#343438]">
                  <span className="text-[10px] text-[#8A8A92] block">Linked FIR:</span>
                  <span className="font-mono font-bold text-[#F5C542]">{selectedDetailTransfer.fir_no || 'N/A'}</span>
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#8A8A92]">Sender / Origin:</span>
                  <span className="text-[#F5F5F5]">{selectedDetailTransfer.source_agency_name || selectedDetailTransfer.source_custodian_name || `#${selectedDetailTransfer.source_custodian_id}`}</span>
                </div>
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#8A8A92]">Destination Facility:</span>
                  <span className="text-[#F5F5F5]">{selectedDetailTransfer.destination_agency_name || 'Designated Facility'}</span>
                </div>
                <div className="flex justify-between text-[11px]">
                  <span className="text-[#8A8A92]">Status:</span>
                  <span className="font-mono font-bold text-[#F5C542]">{selectedDetailTransfer.status}</span>
                </div>
              </div>

              <div className="p-2.5 rounded-lg bg-[#101012] border border-[#343438] space-y-1">
                <span className="text-[10px] text-[#8A8A92] block">Expected SHA-256 Baseline:</span>
                <span className="font-mono text-[10px] text-emerald-400 break-all">{selectedDetailTransfer.expected_sha256}</span>
                {selectedDetailTransfer.verified_sha256 && (
                  <>
                    <span className="text-[10px] text-[#8A8A92] block mt-1">Verified SHA-256 On Delivery:</span>
                    <span className="font-mono text-[10px] text-emerald-400 break-all">{selectedDetailTransfer.verified_sha256}</span>
                  </>
                )}
              </div>

              {selectedDetailTransfer.notes && (
                <div className="p-2 rounded-lg bg-[#101012] border border-[#343438]">
                  <span className="text-[10px] text-[#8A8A92] block">Manifest Notes:</span>
                  <p className="text-[11px] text-[#F5F5F5] mt-0.5">{selectedDetailTransfer.notes}</p>
                </div>
              )}
            </div>

            <div className="flex justify-end pt-2 border-t border-[#343438]">
              <button
                onClick={() => setSelectedDetailTransfer(null)}
                className="btn-dark text-xs h-8 px-4"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
