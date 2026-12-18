import { useState, useEffect, useCallback } from 'react';
import axios from 'axios';
import {
  FolderOpen, ShieldCheck, FileText, Download, CheckCircle2,
  AlertTriangle, Loader2, Microscope, Copy, Check,
  Lock, ArrowRight, RefreshCw
} from 'lucide-react';
import { getAuthToken } from '../../utils/auth';
import type { DoctorAssignment } from './doctorTypes';
import StatusBadge from '../common/StatusBadge';
import { formatDateTime } from '../../utils/formatters';

interface EvidenceReviewWorkspaceProps {
  assignments: DoctorAssignment[];
  selectedAllocationId: number | null;
  onSelectAllocation: (allocId: number) => void;
  onConfirmed: () => void;
  onProceedToExamination: (allocId: number) => void;
}

export default function EvidenceReviewWorkspace({
  assignments,
  selectedAllocationId,
  onSelectAllocation,
  onConfirmed,
  onProceedToExamination,
}: EvidenceReviewWorkspaceProps) {
  const [reviewData, setReviewData] = useState<any>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [confirming, setConfirming] = useState(false);
  const [confirmMsg, setConfirmMsg] = useState('');
  const [downloading, setDownloading] = useState(false);
  const [copiedHash, setCopiedHash] = useState(false);

  const activeAssignments = assignments.filter((a) => a.assignment_status !== 'CANCELLED');
  const currentAllocId = selectedAllocationId || activeAssignments[0]?.allocated_report_id || null;

  const fetchReview = useCallback(async (allocId: number) => {
    setLoading(true);
    setError('');
    setConfirmMsg('');
    try {
      const token = getAuthToken();
      const res = await axios.get(`/api/doctor/assignments/${allocId}/review`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      setReviewData(res.data);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to load evidence review details.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (currentAllocId) {
      fetchReview(currentAllocId);
    } else {
      setReviewData(null);
    }
  }, [currentAllocId, fetchReview]);

  const handleConfirmReview = async () => {
    if (!currentAllocId) return;
    setConfirming(true);
    setError('');
    setConfirmMsg('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/assignments/${currentAllocId}/review/confirm`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setConfirmMsg('Evidence review confirmed and recorded in audit log. Custody remains unchanged.');
      await fetchReview(currentAllocId);
      onConfirmed();
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to confirm evidence review.');
    } finally {
      setConfirming(false);
    }
  };

  const handleDownloadAttachment = async (reportId: number, fileName?: string) => {
    setDownloading(true);
    setError('');
    try {
      const token = getAuthToken();
      const res = await axios.get(`/api/evidence/download/${reportId}`, {
        headers: { Authorization: `Bearer ${token}` },
        responseType: 'blob',
      });
      const url = window.URL.createObjectURL(new Blob([res.data]));
      const a = document.createElement('a');
      a.href = url;
      a.setAttribute('download', fileName || `EV-${String(reportId).padStart(4, '0')}`);
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Not authorized or file unavailable for download.');
    } finally {
      setDownloading(false);
    }
  };

  if (activeAssignments.length === 0) {
    return (
      <div className="ciphora-card p-6 text-center space-y-2">
        <FolderOpen className="w-8 h-8 text-[#6E6E73] mx-auto" />
        <h3 className="text-sm font-bold text-[#F5F5F5]">No Active Assignments to Review</h3>
        <p className="text-xs text-[#A3A3A3]">
          Cases assigned to your medical profile will appear here for pre-examination evidence review.
        </p>
      </div>
    );
  }

  const assignment: DoctorAssignment | undefined = reviewData?.assignment;
  const caseInfo = reviewData?.case_information;
  const evInfo = reviewData?.evidence_information;
  const labExams: any[] = reviewData?.laboratory_examinations || [];
  const timeline: any[] = reviewData?.custody_timeline || [];

  return (
    <div className="space-y-4">
      {/* Selector & Toolbar */}
      <div className="ciphora-card p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-[#F5C542]" />
            Authorized Evidence Review Workspace
          </h3>
          <p className="text-xs text-[#A3A3A3] mt-0.5">
            Inspect case dossier, SHA-256 baseline, authorized Lab context, and custody timeline. Reviewing does not transfer custody.
          </p>
        </div>
        <div className="flex items-center gap-2 flex-wrap">
          <select
            value={currentAllocId || ''}
            onChange={(e) => onSelectAllocation(Number(e.target.value))}
            aria-label="Select assignment for evidence review"
            className="input-field lab-select w-full sm:w-[290px]"
          >
            {activeAssignments.map((a) => (
              <option key={a.allocated_report_id} value={a.allocated_report_id}>
                {a.assignment_code} • {a.exhibit_id} — {a.fir_no || 'Case'}
              </option>
            ))}
          </select>
          {currentAllocId && (
            <button
              type="button"
              onClick={() => fetchReview(currentAllocId)}
              className="btn-secondary text-xs h-10 px-3 rounded-lg inline-flex items-center gap-1.5"
              title="Refresh Review Details"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-[#F5C542]' : ''}`} />
              <span className="hidden sm:inline">Refresh</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5] flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {confirmMsg && (
        <div className="p-3.5 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[var(--gold)] shrink-0" />
          <span>{confirmMsg}</span>
        </div>
      )}

      {loading && !reviewData ? (
        <div className="ciphora-card p-10 text-center text-xs text-[#A3A3A3] flex flex-col items-center gap-2">
          <Loader2 className="w-6 h-6 animate-spin text-[#F5C542]" />
          <span>Loading authorized case & evidence dossier...</span>
        </div>
      ) : reviewData && assignment && (
        <>
          {/* Summary Action Strip */}
          <div className="ciphora-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-[#141416]">
            <div className="flex items-center gap-2.5 flex-wrap text-xs">
              <span className="font-mono font-bold text-[#CFC9BB]">
                {assignment.assignment_code}
              </span>
              <StatusBadge status={assignment.assignment_status} />
              {assignment.evidence_reviewed ? (
                <StatusBadge label="Review confirmed" variant="done" />
              ) : (
                <StatusBadge label="Review unconfirmed" variant="idle" />
              )}
              <span className="text-[11px] text-[#A3A3A3]">
                Custody: <strong className="text-[#F5F5F5]">{evInfo?.custody_status}</strong>
              </span>
            </div>
            <div className="flex items-center gap-2 flex-wrap">
              {!assignment.evidence_reviewed && (
                <button
                  type="button"
                  onClick={handleConfirmReview}
                  disabled={confirming}
                  className="btn-secondary text-xs h-8 px-3 rounded-md inline-flex items-center gap-1.5 border-[#F5C542]/40 text-[#F5C542]"
                >
                  {confirming ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                  <span>Confirm Evidence Review</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => onProceedToExamination(assignment.allocated_report_id)}
                className="btn-yellow text-xs h-8 px-3.5 rounded-md inline-flex items-center gap-1.5"
              >
                <span>Open Examination Workspace</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Case & Evidence Details Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Case Information */}
            <div className="ciphora-card p-4 space-y-3">
              <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3] border-b border-[#2A2A2E] pb-2 flex items-center gap-2">
                <FileText className="w-3.5 h-3.5 text-[#F5C542]" />
                Case Information
              </h4>
              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">FIR / Case Number</span>
                  <span className="font-mono font-bold text-[#F5C542]">{caseInfo?.fir_no || '—'}</span>
                </div>
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Case Classification</span>
                  <span className="font-semibold text-[#F5F5F5]">{caseInfo?.crime_type || '—'}</span>
                </div>
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Incident Date</span>
                  <span className="text-[#D4D4D8] font-mono">{caseInfo?.date_of_crime || '—'}</span>
                </div>
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Police Station / Location</span>
                  <span className="text-[#D4D4D8]">{caseInfo?.station_name || caseInfo?.venue || '—'}</span>
                </div>
              </div>
              <div className="pt-1">
                <span className="text-[10px] text-[#8A8A92] uppercase block mb-1">Case Description</span>
                <p className="text-xs text-[#D4D4D8] bg-[#101012] p-2.5 rounded-lg border border-[#26262A] leading-relaxed">
                  {caseInfo?.description || 'No narrative recorded.'}
                </p>
              </div>
            </div>

            {/* Evidence Information */}
            <div className="ciphora-card p-4 space-y-3">
              <div className="flex items-center justify-between border-b border-[#2A2A2E] pb-2">
                <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3] flex items-center gap-2">
                  <ShieldCheck className="w-3.5 h-3.5 text-[#F5C542]" />
                  Evidence & Integrity Baseline
                </h4>
                {evInfo?.can_download && (
                  <button
                    type="button"
                    onClick={() => handleDownloadAttachment(evInfo.report_id, evInfo.file_name)}
                    disabled={downloading}
                    className="btn-secondary text-[11px] h-7 px-2.5 rounded-md inline-flex items-center gap-1"
                  >
                    {downloading ? <Loader2 className="w-3 h-3 animate-spin" /> : <Download className="w-3 h-3 text-[#F5C542]" />}
                    <span>Download Attachment</span>
                  </button>
                )}
              </div>

              <div className="grid grid-cols-2 gap-3 text-xs">
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Evidence ID & Label</span>
                  <span className="font-mono font-bold text-[#F5C542] mr-1.5">{evInfo?.exhibit_id}</span>
                  <span className="font-semibold text-[#F5F5F5]">{evInfo?.evidence_name}</span>
                </div>
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Classification</span>
                  <span className="text-[#D4D4D8] uppercase font-mono">{evInfo?.evidence_type} • {evInfo?.category}</span>
                </div>
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Collection Date / Seizure</span>
                  <span className="text-[#D4D4D8]">{evInfo?.collection_date || '—'} • {evInfo?.seizure_location || '—'}</span>
                </div>
                <div>
                  <span className="text-[10px] text-[#8A8A92] uppercase block">Current Custodian</span>
                  <span className="text-[#F5F5F5] font-medium">
                    {evInfo?.current_custodian_name || '—'} ({evInfo?.current_custodian_facility || '—'})
                  </span>
                </div>
              </div>

              <div className="bg-[#101012] p-2.5 rounded-lg border border-[#26262A] space-y-1 text-xs">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-[#8A8A92] uppercase font-semibold">SHA-256 Integrity Baseline</span>
                  {evInfo?.sha256_hash && (
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(evInfo.sha256_hash);
                        setCopiedHash(true);
                        setTimeout(() => setCopiedHash(false), 1500);
                      }}
                      className="text-[10px] text-[#F5C542] hover:underline inline-flex items-center gap-1"
                    >
                      {copiedHash ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedHash ? 'Copied' : 'Copy'}</span>
                    </button>
                  )}
                </div>
                <p className="font-mono text-[11px] text-[#D4D4D8] break-all">
                  {evInfo?.sha256_hash || 'Pending baseline calculation'}
                </p>
              </div>
            </div>
          </div>

          {/* Authorized Laboratory Context (Read-Only) */}
          <div className="ciphora-card p-4 space-y-3">
            <div className="flex items-center justify-between border-b border-[#2A2A2E] pb-2">
              <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3] flex items-center gap-2">
                <Microscope className="w-3.5 h-3.5 text-[#F5C542]" />
                Laboratory Examination Information (Read-Only)
              </h4>
              <span className="text-[10px] font-mono text-[#8A8A92] flex items-center gap-1">
                <Lock className="w-3 h-3" /> Forensic Reference Only
              </span>
            </div>
            {labExams.length === 0 ? (
              <p className="text-xs text-[#8A8A92] py-2">
                No completed or registered laboratory examinations recorded for this exhibit yet.
              </p>
            ) : (
              <div className="space-y-2.5">
                {labExams.map((le) => (
                  <div key={le.examination_id} className="p-3 rounded-lg bg-[#101012] border border-[#26262A] space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div className="flex items-center gap-2">
                        <span className="font-mono font-bold text-[#F5C542]">{le.examination_id}</span>
                        <span className="text-[#F5F5F5] font-semibold">{le.tool_name} v{le.tool_version}</span>
                      </div>
                      <span className={`lab-badge ${le.status === 'COMPLETED' ? 'badge-approved' : 'badge-pending'}`}>
                        {le.status}
                      </span>
                    </div>
                    <p className="text-[11px] text-[#A3A3A3]">
                      Examiner: {le.examiner_name} ({le.agency_name}) • Protocol: {le.methodology}
                    </p>
                    {le.findings && (
                      <p className="text-xs text-[#D4D4D8] pt-1 border-t border-[#222225]">
                        <strong className="text-[#A3A3A3]">Lab Findings:</strong> {le.findings}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Chronological Custody Timeline */}
          <div className="ciphora-card p-4 space-y-3">
            <h4 className="text-xs font-bold uppercase tracking-wider text-[#A3A3A3] border-b border-[#2A2A2E] pb-2">
              Evidence Custody Timeline
            </h4>
            {timeline.length === 0 ? (
              <p className="text-xs text-[#8A8A92] py-2">No chronological custody events recorded.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="data-table lab-table">
                  <thead>
                    <tr>
                      <th>Date / Time</th>
                      <th>Action</th>
                      <th>Sender / Organization</th>
                      <th>Receiver / Organization</th>
                      <th>Status</th>
                      <th>SHA-256</th>
                      <th>Blockchain / Sig</th>
                    </tr>
                  </thead>
                  <tbody>
                    {timeline.map((ev) => (
                      <tr key={ev.custody_id}>
                        <td className="font-mono text-[11px] text-[#A3A3A3] whitespace-nowrap">
                          {formatDateTime(ev.event_timestamp)}
                        </td>
                        <td className="font-semibold text-xs text-[#F5F5F5] whitespace-nowrap">
                          {ev.action_type}
                        </td>
                        <td className="text-xs text-[#D4D4D8]">
                          <span>{ev.sender}</span>
                          {ev.sender_org && ev.sender_org !== '—' && (
                            <span className="block text-[10px] text-[#8A8A92]">{ev.sender_org}</span>
                          )}
                        </td>
                        <td className="text-xs text-[#D4D4D8]">
                          <span>{ev.receiver}</span>
                          {ev.receiver_org && ev.receiver_org !== '—' && (
                            <span className="block text-[10px] text-[#8A8A92]">{ev.receiver_org}</span>
                          )}
                        </td>
                        <td>
                          <StatusBadge status={ev.transfer_status} />
                        </td>
                        <td>
                          <StatusBadge status={ev.sha256_verification} />
                        </td>
                        <td className="text-[11px]">
                          <div className="flex items-center gap-1 flex-wrap">
                            <StatusBadge
                              status={ev.blockchain_verification}
                              label={`BC: ${ev.blockchain_verification}`}
                              size="sm"
                            />
                            <StatusBadge
                              status={ev.digital_signature_status}
                              label={`Sig: ${ev.digital_signature_status}`}
                              size="sm"
                            />
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
