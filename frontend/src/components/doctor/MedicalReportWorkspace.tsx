import { useState } from 'react';
import axios from 'axios';
import {
  FileText, Lock, ShieldCheck, Send, CheckCircle2,
  Eye, AlertTriangle, Loader2, KeyRound, Edit3, X
} from 'lucide-react';
import { getAuthToken } from '../../utils/auth';
import type { DoctorAssignment } from './doctorTypes';
import StatusBadge from '../common/StatusBadge';
import { formatDateTime } from '../../utils/formatters';

interface MedicalReportWorkspaceProps {
  assignments: DoctorAssignment[];
  onRefresh: () => void;
  onEditDraft: (allocId: number) => void;
}

export default function MedicalReportWorkspace({
  assignments,
  onRefresh,
  onEditDraft,
}: MedicalReportWorkspaceProps) {
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [previewItem, setPreviewItem] = useState<DoctorAssignment | null>(null);
  const [verifyResult, setVerifyResult] = useState<any>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const reportRecords = assignments.filter((a) => a.examination_id || a.report_status !== 'NONE');

  const filtered = reportRecords.filter((r) => {
    if (statusFilter === 'ALL') return true;
    return (r.report_status || 'NONE').toUpperCase() === statusFilter;
  });

  const handleAction = async (
    examId: string,
    endpoint: 'finalize' | 'sign' | 'submit',
    label: string
  ) => {
    setBusyId(examId);
    setError('');
    setSuccess('');
    try {
      const token = getAuthToken();
      const res = await axios.post(
        `/api/doctor/reports/${examId}/${endpoint}`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setSuccess(res.data?.message || `${label} completed successfully.`);
      if (previewItem?.examination_id === examId && res.data?.assignment) {
        setPreviewItem(res.data.assignment);
      }
      onRefresh();
    } catch (err: any) {
      setError(err.response?.data?.error || `Failed to ${label.toLowerCase()}.`);
    } finally {
      setBusyId(null);
    }
  };

  const handleVerifySignature = async (examId: string) => {
    setBusyId(examId);
    setVerifyResult(null);
    setError('');
    try {
      const token = getAuthToken();
      const res = await axios.get(`/api/doctor/reports/${examId}/verify-signature`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      setVerifyResult(res.data);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to verify digital signature.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="ciphora-card p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
            <FileText className="w-4 h-4 text-[#F5C542]" />
            Medical Reports, Digital Signatures & Hospital Submission
          </h3>
          <p className="text-xs text-[#A3A3A3] mt-0.5">
            Finalize verified findings, apply Ed25519 digital signature, and formally submit reports to the assigning Hospital
          </p>
        </div>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter medical reports by stage"
          className="input-field lab-select w-full sm:w-[220px]"
        >
          <option value="ALL">All Report Stages</option>
          <option value="DRAFT">Draft Reports</option>
          <option value="READY_FOR_REVIEW">Ready for Finalization</option>
          <option value="FINALIZED">Finalized Reports</option>
          <option value="SUBMITTED">Submitted to Hospital</option>
          <option value="RETURNED_FOR_CORRECTION">Returned for Correction</option>
        </select>
      </div>

      {error && (
        <div className="p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/40 text-xs text-[#FCA5A5] flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {success && (
        <div className="p-3.5 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-[var(--gold)] shrink-0" />
          <span>{success}</span>
        </div>
      )}

      <div className="ciphora-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="data-table lab-table">
            <thead>
              <tr>
                <th>Report Ref / Exam</th>
                <th>Exhibit / FIR</th>
                <th>Assigning Hospital</th>
                <th>Report Stage</th>
                <th>Digital Signature</th>
                <th>Hospital Review</th>
                <th className="text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="text-center py-10 text-xs text-[#8A8A92]">
                    No medical reports found matching the selected stage. Record examination findings first.
                  </td>
                </tr>
              ) : (
                filtered.map((item) => {
                  const examId = item.examination_id || '';
                  const busy = busyId === examId;
                  const isLockedStage = ['FINALIZED', 'SUBMITTED', 'ACKNOWLEDGED', 'CORRECTED_SUBMITTED'].includes(
                    (item.report_status || '').toUpperCase()
                  );
                  const canFinalize = item.verification_status === 'VERIFIED' && !isLockedStage;
                  const canSign = ['FINALIZED', 'SUBMITTED', 'CORRECTED_SUBMITTED'].includes((item.report_status || '').toUpperCase()) && !item.is_signed;
                  const canSubmit = item.report_status === 'FINALIZED';
                  const canEdit = !isLockedStage;

                  return (
                    <tr key={item.allocated_report_id} className="hover:bg-[#222225]/40">
                      <td>
                        <div className="space-y-0.5">
                          <span className="font-mono text-xs font-bold text-[#F5C542]">
                            {item.report_ref || 'Unassigned Ref'}
                            {item.report_version && item.report_version > 1 ? ` (v${item.report_version})` : ''}
                          </span>
                          <p className="font-mono text-[10px] text-[#8A8A92]">{item.examination_id}</p>
                        </div>
                      </td>
                      <td>
                        <div className="space-y-0.5 max-w-[200px]">
                          <p className="text-xs font-semibold text-[#F5F5F5] truncate">
                            {item.exhibit_id} — {item.evidence_name}
                          </p>
                          <p className="text-[10px] font-mono text-[#A3A3A3]">{item.fir_no}</p>
                        </div>
                      </td>
                      <td className="text-xs text-[#D4D4D8]">{item.hospital_name || 'Hospital'}</td>
                      <td>
                        <StatusBadge status={item.report_status} />
                      </td>
                      <td>
                        {item.is_signed ? (
                          <StatusBadge label="Ed25519 signed" variant="done" icon={<KeyRound className="w-3 h-3 shrink-0" />} />
                        ) : (
                          <StatusBadge label="Unsigned" variant="idle" icon={null} />
                        )}
                      </td>
                      <td className="text-xs">
                        {item.hospital_review_status && item.hospital_review_status !== 'NONE' ? (
                          <StatusBadge status={item.hospital_review_status} />
                        ) : (
                          <span className="text-[var(--text-caption)]">—</span>
                        )}
                      </td>
                      <td className="text-right whitespace-nowrap">
                        <div className="inline-flex items-center justify-end gap-1.5 flex-nowrap">
                          <button
                            type="button"
                            onClick={() => { setPreviewItem(item); setVerifyResult(null); }}
                            className="btn-secondary text-[11px] h-7 px-2.5 rounded-md inline-flex items-center gap-1"
                          >
                            <Eye className="w-3 h-3 text-[#F5C542]" />
                            <span>Preview</span>
                          </button>

                          {canEdit && (
                            <button
                              type="button"
                              onClick={() => onEditDraft(item.allocated_report_id)}
                              className="btn-secondary text-[11px] h-7 px-2.5 rounded-md inline-flex items-center gap-1"
                            >
                              <Edit3 className="w-3 h-3 text-[#F5C542]" />
                              <span>Edit</span>
                            </button>
                          )}

                          {canFinalize && examId && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleAction(examId, 'finalize', 'Finalize Report')}
                              className="btn-yellow text-[11px] h-7 px-2.5 rounded-md inline-flex items-center gap-1"
                            >
                              {busy ? <Loader2 className="w-3 h-3 animate-spin" /> : <Lock className="w-3 h-3" />}
                              <span>Finalize</span>
                            </button>
                          )}

                          {canSign && examId && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleAction(examId, 'sign', 'Sign Report')}
                              className="btn-secondary text-[11px] h-7 px-2.5 rounded-md inline-flex items-center gap-1 border-[#F5C542]/40 text-[#F5C542]"
                            >
                              {busy ? <Loader2 className="w-3 h-3 animate-spin" /> : <KeyRound className="w-3 h-3" />}
                              <span>Sign (Ed25519)</span>
                            </button>
                          )}

                          {canSubmit && examId && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => handleAction(examId, 'submit', 'Submit Report')}
                              className="btn-yellow text-[11px] h-7 px-2.5 rounded-md inline-flex items-center gap-1"
                            >
                              {busy ? <Loader2 className="w-3 h-3 animate-spin" /> : <Send className="w-3 h-3" />}
                              <span>Submit to Hospital</span>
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

      {/* Report Preview & Signature Verification Modal */}
      {previewItem && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card max-w-3xl w-full p-5 space-y-4 bg-[#141416] max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#2A2A2E] pb-3">
              <div>
                <h4 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                  <FileText className="w-4 h-4 text-[#F5C542]" />
                  Medical Forensic Report Preview — {previewItem.report_ref || previewItem.examination_id}
                </h4>
                <p className="text-xs text-[#A3A3A3] mt-0.5">
                  Destination Hospital: {previewItem.hospital_name} • Stage: {previewItem.report_status}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setPreviewItem(null)}
                className="p-1 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs bg-[#101012] p-3.5 rounded-lg border border-[#26262A]">
              <p><span className="text-[#8A8A92]">FIR / Case:</span> <strong className="text-[#F5C542]">{previewItem.fir_no}</strong> ({previewItem.crime_type})</p>
              <p><span className="text-[#8A8A92]">Evidence Exhibit:</span> <strong className="text-[#F5F5F5]">{previewItem.exhibit_id} — {previewItem.evidence_name}</strong></p>
              <p><span className="text-[#8A8A92]">Examining Doctor:</span> <strong className="text-[#F5F5F5]">{previewItem.doctor_name}</strong></p>
              <p><span className="text-[#8A8A92]">Examination Type:</span> <span className="text-[#D4D4D8]">{previewItem.examination_type}</span></p>
              <p><span className="text-[#8A8A92]">Generated / Finalized:</span> <span className="font-mono text-[#D4D4D8]">{formatDateTime(previewItem.report_doc?.finalized_at || previewItem.report_doc?.generated_at)}</span></p>
              <p><span className="text-[#8A8A92]">Submitted At:</span> <span className="font-mono text-[#D4D4D8]">{formatDateTime(previewItem.submitted_at)}</span></p>
            </div>

            <div className="space-y-3 text-xs">
              <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Examination Findings</span>
                <p className="text-[#F5F5F5] whitespace-pre-wrap">{previewItem.findings_data?.examination_findings || '—'}</p>
              </div>
              {previewItem.findings_data?.clinical_observations && (
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Clinical Observations</span>
                  <p className="text-[#D4D4D8] whitespace-pre-wrap">{previewItem.findings_data.clinical_observations}</p>
                </div>
              )}
              {previewItem.findings_data?.injury_observations && (
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Injury Observations</span>
                  <p className="text-[#D4D4D8] whitespace-pre-wrap">{previewItem.findings_data.injury_observations}</p>
                </div>
              )}
              {previewItem.findings_data?.test_results && (
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Supporting Test Results</span>
                  <p className="text-[#D4D4D8] whitespace-pre-wrap">{previewItem.findings_data.test_results}</p>
                </div>
              )}
              {previewItem.findings_data?.examination_limitations && (
                <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                  <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Examination Limitations</span>
                  <p className="text-[#D4D4D8] whitespace-pre-wrap">{previewItem.findings_data.examination_limitations}</p>
                </div>
              )}
              <div className="p-3 rounded-lg bg-[#101012] border border-[#26262A]">
                <span className="text-[10px] uppercase font-bold text-[#8A8A92] block mb-1">Conclusion</span>
                <p className="text-[#F5F5F5] whitespace-pre-wrap">{previewItem.findings_data?.conclusions || '—'}</p>
              </div>
            </div>

            {/* Digital Signature Box */}
            <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-2 text-xs">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <span className="font-bold text-[#F5F5F5] flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-[#F5C542]" />
                  Cryptographic Digital Signature (Ed25519)
                </span>
                {previewItem.is_signed && previewItem.examination_id && (
                  <button
                    type="button"
                    onClick={() => handleVerifySignature(previewItem.examination_id!)}
                    className="btn-secondary text-[11px] h-7 px-2.5 rounded-md"
                  >
                    Verify Signature
                  </button>
                )}
              </div>
              {previewItem.is_signed ? (
                <div className="font-mono text-[11px] text-[#A3A3A3] space-y-0.5 break-all">
                  <p>Key ID: <span className="text-[#F5C542]">{previewItem.report_doc?.signature?.key_id}</span></p>
                  <p>Fingerprint: <span className="text-[#F5F5F5]">{previewItem.report_doc?.signature?.fingerprint}</span></p>
                  <p>Signature: <span className="text-[#D4D4D8]">{previewItem.report_doc?.signature?.signature_hex}</span></p>
                </div>
              ) : (
                <p className="text-[#8A8A92]">Not digitally signed yet.</p>
              )}
              {verifyResult && (
                <div className={`p-2 rounded text-[11px] font-semibold ${verifyResult.verified ? 'bg-[var(--status-done-bg)] text-[var(--status-done-fg)]' : 'bg-red-500/10 text-red-300'}`}>
                  {verifyResult.verified ? 'Signature cryptographically verified against canonical report manifest.' : (verifyResult.reason || 'Verification failed.')}
                </div>
              )}
            </div>

            {/* Report Version & Correction History */}
            {((previewItem.version_history && previewItem.version_history.length > 1) ||
              (previewItem.correction_history && previewItem.correction_history.length > 0)) && (
              <div className="p-3.5 rounded-lg bg-[#101012] border border-[#343438] space-y-2.5 text-xs">
                <h5 className="font-bold text-[#F5F5F5]">Version &amp; Formal Correction History</h5>
                {(previewItem.version_history || []).map((ver: any) => (
                  <div key={ver.examination_id} className="p-2.5 rounded bg-[#141416] border border-[#26262A] space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-[#F5C542]">
                        v{ver.version} • {ver.examination_id} {ver.is_latest ? '(Current)' : '(Original Preserved)'}
                      </span>
                      <span className="font-mono text-[10px] text-[#8A8A92]">{ver.report_status}</span>
                    </div>
                    <p className="text-[#D4D4D8] whitespace-pre-wrap">{ver.findings_summary || '—'}</p>
                    {ver.amendment?.reason && (
                      <p className="text-[11px] text-[#C9A86A]">Amendment reason: {ver.amendment.reason}</p>
                    )}
                  </div>
                ))}
                {(previewItem.correction_history || []).map((corr: any) => (
                  <div key={corr.correction_id} className="text-[11px] text-[#A3A3A3] border-t border-[#26262A] pt-1.5">
                    <span className="text-[#F5F5F5] font-semibold">{corr.user_name} ({corr.user_role})</span> — {corr.correction_reason} ({formatDateTime(corr.created_at)})
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
