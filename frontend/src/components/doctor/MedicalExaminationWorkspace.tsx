import { useState, useEffect } from 'react';
import axios from 'axios';
import {
  Stethoscope, Save, CheckCircle2, RotateCcw, ArrowRight,
  AlertTriangle, Loader2, ShieldCheck, Lock, Play
} from 'lucide-react';
import { getAuthToken } from '../../utils/auth';
import type { DoctorAssignment } from './doctorTypes';
import StatusBadge from '../common/StatusBadge';
import { getAssignmentStatusClass, getReportStatusClass } from './doctorTypes';

interface MedicalExaminationWorkspaceProps {
  assignments: DoctorAssignment[];
  examinationTypes: string[];
  selectedAllocationId: number | null;
  onSelectAllocation: (allocId: number) => void;
  onRefresh: () => void;
  onProceedToReports: (allocId: number) => void;
}

export default function MedicalExaminationWorkspace({
  assignments,
  examinationTypes,
  selectedAllocationId,
  onSelectAllocation,
  onRefresh,
  onProceedToReports,
}: MedicalExaminationWorkspaceProps) {
  const activeAssignments = assignments.filter((a) => a.assignment_status !== 'CANCELLED');
  const currentAllocId = selectedAllocationId || activeAssignments[0]?.allocated_report_id || null;
  const current = activeAssignments.find((a) => a.allocated_report_id === currentAllocId) || null;

  const [examType, setExamType] = useState('Clinical Injury Examination');
  const [findings, setFindings] = useState('');
  const [clinicalObs, setClinicalObs] = useState('');
  const [injuryObs, setInjuryObs] = useState('');
  const [testResults, setTestResults] = useState('');
  const [supportingNotes, setSupportingNotes] = useState('');
  const [limitations, setLimitations] = useState('');
  const [conclusions, setConclusions] = useState('');
  const [verifyNotes, setVerifyNotes] = useState('');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [reviewStepOpen, setReviewStepOpen] = useState(false);

  useEffect(() => {
    setError('');
    setSuccess('');
    setReviewStepOpen(false);
    if (current) {
      setExamType(current.examination_type || 'Clinical Injury Examination');
      setFindings(current.findings_data?.examination_findings || '');
      setClinicalObs(current.findings_data?.clinical_observations || '');
      setInjuryObs(current.findings_data?.injury_observations || '');
      setTestResults(current.findings_data?.test_results || '');
      setSupportingNotes(current.findings_data?.supporting_notes || '');
      setLimitations(current.findings_data?.examination_limitations || '');
      setConclusions(current.findings_data?.conclusions || '');
    }
  }, [current?.allocated_report_id, current?.examination_id, current?.report_version, current?.findings_data?.examination_findings]);

  if (activeAssignments.length === 0) {
    return (
      <div className="ciphora-card p-6 text-center space-y-2">
        <Stethoscope className="w-8 h-8 text-[#6E6E73] mx-auto" />
        <h3 className="text-sm font-bold text-[#F5F5F5]">No Assigned Examinations</h3>
        <p className="text-xs text-[#A3A3A3]">Accept an assigned case under My Assignments to begin medical-forensic examination.</p>
      </div>
    );
  }

  if (!current) return null;

  const isLocked =
    current.report_status === 'FINALIZED' ||
    current.report_status === 'SUBMITTED' ||
    current.report_status === 'ACKNOWLEDGED' ||
    current.report_status === 'CORRECTED_SUBMITTED';
  const isVerified = current.verification_status === 'VERIFIED';
  const showMedicalInjuryFields = !examType.toLowerCase().includes('digital');

  const handleStartExam = async () => {
    setSubmitting(true);
    setError('');
    setSuccess('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/assignments/${current.allocated_report_id}/start`,
        { examination_type: examType },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setSuccess('Examination workspace initialized.');
      onRefresh();
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to start examination.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleSaveDraft = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    if (!current.examination_id) {
      await handleStartExam();
      return;
    }
    setSubmitting(true);
    setError('');
    setSuccess('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/examinations/${current.examination_id}/save-draft`,
        {
          examination_type: examType,
          examination_findings: findings,
          clinical_observations: clinicalObs,
          injury_observations: injuryObs,
          test_results: testResults,
          supporting_notes: supportingNotes,
          examination_limitations: limitations,
          conclusions,
        },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setSuccess('Examination draft saved cleanly.');
      onRefresh();
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to save draft.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerify = async () => {
    if (!current.examination_id) return;
    if (!findings.trim() || !conclusions.trim()) {
      setError('Examination Findings and Conclusions are required before verification.');
      return;
    }
    setSubmitting(true);
    setError('');
    setSuccess('');
    try {
      const token = getAuthToken();
      // Ensure latest fields are persisted first
      await axios.post(
        `/api/doctor/examinations/${current.examination_id}/save-draft`,
        {
          examination_type: examType,
          examination_findings: findings,
          clinical_observations: clinicalObs,
          injury_observations: injuryObs,
          test_results: testResults,
          supporting_notes: supportingNotes,
          examination_limitations: limitations,
          conclusions,
        },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      await axios.post(
        `/api/doctor/examinations/${current.examination_id}/verify`,
        { notes: verifyNotes },
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setReviewStepOpen(false);
      setSuccess('Examination verified explicitly. Proceed to Medical Reports to finalize & submit.');
      onRefresh();
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to verify examination.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleReturnToDraft = async () => {
    if (!current.examination_id) return;
    setSubmitting(true);
    setError('');
    setSuccess('');
    try {
      const token = getAuthToken();
      await axios.post(
        `/api/doctor/examinations/${current.examination_id}/return-to-draft`,
        {},
        { headers: { Authorization: `Bearer ${token}` } }
      );
      setSuccess('Examination returned to draft state for editing.');
      onRefresh();
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to return to draft.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* Header & Selector */}
      <div className="ciphora-card p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
            <Stethoscope className="w-4 h-4 text-[#F5C542]" />
            Medical & Forensic Examination Workspace
          </h3>
          <p className="text-xs text-[#A3A3A3] mt-0.5">
            Record findings, clinical observations, test evaluations, and perform formal verification prior to report finalization
          </p>
        </div>
        <select
          value={current.allocated_report_id}
          onChange={(e) => onSelectAllocation(Number(e.target.value))}
          aria-label="Select examination assignment"
          className="input-field lab-select w-full md:w-[300px]"
        >
          {activeAssignments.map((a) => (
            <option key={a.allocated_report_id} value={a.allocated_report_id}>
              {a.examination_id || a.assignment_code} • {a.exhibit_id} ({a.assignment_status})
            </option>
          ))}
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

      {current.report_status === 'RETURNED_FOR_CORRECTION' && current.hospital_review_comments && (
        <div className="p-3.5 rounded-lg bg-[#1C1011] border border-[var(--alert-fg)]/40 text-xs text-[var(--alert-fg)] space-y-1">
          <p className="font-bold">Returned by Hospital for Correction</p>
          <p className="text-[#F5F5F5]">{current.hospital_review_comments}</p>
        </div>
      )}

      {/* Examination Metadata Strip */}
      <div className="ciphora-card p-4 grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
        <div>
          <span className="text-[10px] text-[#8A8A92] uppercase block">Examination ID</span>
          <span className="font-mono font-bold text-[#F5C542]">{current.examination_id || 'Not Started'}</span>
        </div>
        <div>
          <span className="text-[10px] text-[#8A8A92] uppercase block">Assignment / FIR</span>
          <span className="font-mono text-[#F5F5F5]">{current.assignment_code} • {current.fir_no}</span>
        </div>
        <div>
          <span className="text-[10px] text-[#8A8A92] uppercase block">Evidence / Assigning Hospital</span>
          <span className="text-[#D4D4D8] truncate block">{current.exhibit_id} • {current.hospital_name}</span>
        </div>
        <div>
          <span className="text-[10px] text-[#8A8A92] uppercase block">Status</span>
          <div className="flex items-center gap-1.5 mt-0.5 flex-wrap">
            <span className={`lab-badge ${getAssignmentStatusClass(current.assignment_status)}`}>
              {current.assignment_status}
            </span>
            <span className={`lab-badge ${getReportStatusClass(current.report_status)}`}>
              {current.report_status === 'NONE' ? 'NO REPORT' : current.report_status}
            </span>
          </div>
        </div>
      </div>

      {/* Initialize Prompt if examination not started yet */}
      {!current.examination_id ? (
        <div className="ciphora-card p-6 text-center space-y-4">
          <div className="max-w-md mx-auto space-y-2">
            <h4 className="text-sm font-bold text-[#F5F5F5]">Ready to Start Examination</h4>
            <p className="text-xs text-[#A3A3A3]">
              Select the medical-forensic examination type for {current.exhibit_id} ({current.evidence_name}) and initialize your examination worksheet.
            </p>
            <select
              value={examType}
              onChange={(e) => setExamType(e.target.value)}
              className="input-field lab-select w-full mt-2"
            >
              {(examinationTypes.length > 0 ? examinationTypes : ['Clinical Injury Examination', 'Medico-Legal Certificate (MLC)', 'Biological / Serology Review', 'Toxicology / Pathology Assessment', 'Digital Evidence Medical Correlation']).map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={handleStartExam}
            disabled={submitting}
            className="btn-yellow text-xs h-9 px-5 rounded-lg inline-flex items-center gap-2"
          >
            {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
            <span>Initialize Examination Worksheet</span>
          </button>
        </div>
      ) : (
        <form onSubmit={handleSaveDraft} className="ciphora-card p-4 sm:p-5 space-y-4">
          {isLocked && (
            <div className="p-3 rounded-lg bg-[#F5C542]/10 border border-[#F5C542]/30 text-xs text-[#F5C542] flex items-center gap-2">
              <Lock className="w-4 h-4 shrink-0" />
              <span>This examination has been finalized ({current.report_ref}) and is read-only.</span>
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                Examination Type <span className="text-[#EF4444] ml-1">*</span>
              </label>
              <select
                value={examType}
                onChange={(e) => setExamType(e.target.value)}
                disabled={isLocked}
                className="input-field lab-select w-full"
              >
                {(examinationTypes.length > 0 ? examinationTypes : ['Clinical Injury Examination', 'Medico-Legal Certificate (MLC)', 'Biological / Serology Review', 'Toxicology / Pathology Assessment', 'Digital Evidence Medical Correlation']).map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                Assigned Doctor & Instructions
              </label>
              <div className="h-10 px-3 rounded-lg bg-[#101012] border border-[#343438] flex items-center text-xs text-[#A3A3A3] truncate">
                {current.doctor_name} • {current.examination_instructions || 'Standard medico-legal evaluation'}
              </div>
            </div>
          </div>

          <div>
            <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
              Examination Findings <span className="text-[#EF4444] ml-1">*</span>
            </label>
            <textarea
              rows={3}
              value={findings}
              onChange={(e) => setFindings(e.target.value)}
              disabled={isLocked}
              required
              placeholder="Document objective examination findings observed from the evidence or patient..."
              className="textarea-field text-xs"
            />
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                {showMedicalInjuryFields ? 'Clinical Observations' : 'Correlated Analytical Observations'}
              </label>
              <textarea
                rows={3}
                value={clinicalObs}
                onChange={(e) => setClinicalObs(e.target.value)}
                disabled={isLocked}
                placeholder={showMedicalInjuryFields ? 'Record clinical signs, physiological parameters, or physical condition...' : 'Record forensic timeline or medical correlation notes...'}
                className="textarea-field text-xs"
              />
            </div>

            {showMedicalInjuryFields && (
              <div>
                <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                  Injury Observations (If Applicable)
                </label>
                <textarea
                  rows={3}
                  value={injuryObs}
                  onChange={(e) => setInjuryObs(e.target.value)}
                  disabled={isLocked}
                  placeholder="Specify dimensions, anatomical location, age, and nature of any injuries..."
                  className="textarea-field text-xs"
                />
              </div>
            )}

            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                Relevant Test / Diagnostic Results
              </label>
              <textarea
                rows={3}
                value={testResults}
                onChange={(e) => setTestResults(e.target.value)}
                disabled={isLocked}
                placeholder="Enter laboratory assay, imaging, toxicology, or serology readings if performed..."
                className="textarea-field text-xs"
              />
            </div>

            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                Examination Limitations
              </label>
              <textarea
                rows={3}
                value={limitations}
                onChange={(e) => setLimitations(e.target.value)}
                disabled={isLocked}
                placeholder="Note sample degradation, missing prior records, or scope constraints..."
                className="textarea-field text-xs"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                Supporting Notes
              </label>
              <textarea
                rows={2}
                value={supportingNotes}
                onChange={(e) => setSupportingNotes(e.target.value)}
                disabled={isLocked}
                placeholder="Additional contextual remarks or methodology notes..."
                className="textarea-field text-xs"
              />
            </div>
            <div>
              <label className="h-5 flex items-center mb-1 text-xs font-semibold text-[#A3A3A3]">
                Conclusions & Medical Recommendations <span className="text-[#EF4444] ml-1">*</span>
              </label>
              <textarea
                rows={2}
                value={conclusions}
                onChange={(e) => setConclusions(e.target.value)}
                disabled={isLocked}
                required
                placeholder="Provide clear professional conclusion based solely on recorded findings..."
                className="textarea-field text-xs"
              />
            </div>
          </div>

          {/* Pre-finalization Explicit Verification Review Panel */}
          {reviewStepOpen && !isLocked && (
            <div className="p-4 rounded-lg bg-[#101012] border border-[#F5C542]/40 space-y-3">
              <h4 className="text-xs font-bold text-[#F5C542] flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4" />
                Examination Verification Checklist (Required Before Report Finalization)
              </h4>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] text-[#D4D4D8]">
                <p>Case & FIR: <strong className="text-[#F5F5F5]">{current.fir_no}</strong></p>
                <p>Evidence Exhibit: <strong className="text-[#F5F5F5]">{current.exhibit_id} ({current.evidence_name})</strong></p>
                <p>SHA-256 Baseline: <span className="font-mono text-[#A3A3A3]">{current.sha256_hash?.slice(0, 16)}...</span></p>
                <p>Custody Status: <strong className="text-[#F5F5F5]">{current.custody_status}</strong></p>
              </div>
              <input
                type="text"
                value={verifyNotes}
                onChange={(e) => setVerifyNotes(e.target.value)}
                placeholder="Optional verification sign-off remarks..."
                className="input-field lab-select w-full !pr-3"
              />
              <div className="flex items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setReviewStepOpen(false)}
                  className="btn-secondary text-xs h-8 px-3 rounded-md"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleVerify}
                  disabled={submitting}
                  className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5"
                >
                  {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CheckCircle2 className="w-3.5 h-3.5" />}
                  <span>Confirm & Verify Examination</span>
                </button>
              </div>
            </div>
          )}

          {/* Action Bar */}
          <div className="flex items-center justify-between flex-wrap gap-2.5 pt-2 border-t border-[#2A2A2E]">
            <div className="flex items-center gap-2 text-xs">
              {isVerified ? (
                <StatusBadge label={`Verified${current.verified_at ? ' on record' : ''}`} variant="done" />
              ) : (
                <StatusBadge label="Pending verification" variant="idle" />
              )}
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              {!isLocked && (
                <button
                  type="submit"
                  disabled={submitting}
                  className="btn-secondary text-xs h-8 px-3.5 rounded-md inline-flex items-center gap-1.5"
                >
                  {submitting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Save className="w-3.5 h-3.5 text-[#F5C542]" />}
                  <span>Save Draft</span>
                </button>
              )}

              {!isLocked && !isVerified && (
                <button
                  type="button"
                  onClick={() => setReviewStepOpen(true)}
                  disabled={submitting}
                  className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Review & Verify Examination</span>
                </button>
              )}

              {!isLocked && isVerified && (
                <>
                  <button
                    type="button"
                    onClick={handleReturnToDraft}
                    disabled={submitting}
                    className="btn-secondary text-xs h-8 px-3 rounded-md inline-flex items-center gap-1.5"
                  >
                    <RotateCcw className="w-3.5 h-3.5" />
                    <span>Return to Draft</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => onProceedToReports(current.allocated_report_id)}
                    className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5"
                  >
                    <span>Proceed to Finalization & Report</span>
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </>
              )}

              {isLocked && (
                <button
                  type="button"
                  onClick={() => onProceedToReports(current.allocated_report_id)}
                  className="btn-yellow text-xs h-8 px-4 rounded-md inline-flex items-center gap-1.5"
                >
                  <span>View Medical Report</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        </form>
      )}
    </div>
  );
}
