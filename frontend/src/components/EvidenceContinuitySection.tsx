import { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import { AlertTriangle, Loader2, X, RefreshCw } from 'lucide-react';
import { getAuthToken } from '../utils/auth';
import { formatEvidenceId } from '../utils/formatters';
import StatusBadge from './common/StatusBadge';

function formatGapTitle(raw: string): string {
  if (!raw) return 'Continuity Anomaly';
  return raw
    .replace(/_/g, ' ')
    .toLowerCase()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

interface ContinuityFinding {
  anomaly_id: number;
  gap_type: string;
  severity: string;
  risk_score: number;
  status: string;
  title: string;
  description: string;
  report_id?: number;
  detected_at?: string;
  occurrence_count?: number;
  recommended_action?: string;
  supporting_records?: any[];
  disclaimer?: string;
}

interface EvidenceContinuitySectionProps {
  assignedEvidence?: any[];
  defaultReportId?: number;
}

const NON_TAMPERING_DISCLAIMER =
  'Continuity gap detection identifies forensic sequence anomalies without altering evidence baseline integrity.';

export default function EvidenceContinuitySection({
  assignedEvidence = [],
  defaultReportId
}: EvidenceContinuitySectionProps = {}) {
  const [activeTab, setActiveTab] = useState<'timeline' | 'findings' | 'history'>('findings');
  const [findings, setFindings] = useState<ContinuityFinding[]>([]);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState('');
  const [successMsg, setSuccessMsg] = useState('');

  // Selected exhibit state
  const [selectedReportId, setSelectedReportId] = useState<number | ''>(
    defaultReportId ? Number(defaultReportId) : 50
  );

  // Filters
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [statusFilter, setStatusFilter] = useState<string>('ALL');

  // Review modal state
  const [reviewModalOpen, setReviewModalOpen] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<ContinuityFinding | null>(null);
  const [reviewNotes, setReviewNotes] = useState('');
  const [reviewStatus, setReviewStatus] = useState('UNDER_REVIEW');
  const [reviewSubmitting, setReviewSubmitting] = useState(false);
  const [reviewError, setReviewError] = useState('');

  const authHeader = useMemo(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  // Fetch real findings from backend API
  const fetchFindings = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const params: Record<string, string> = {};
      if (selectedReportId) params.report_id = String(selectedReportId);
      if (severityFilter !== 'ALL') params.severity = severityFilter;
      if (statusFilter !== 'ALL') params.status = statusFilter;

      const res = await axios.get('/api/continuity/findings', {
        ...authHeader,
        params
      });
      setFindings(res.data?.findings || []);
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to load continuity gap findings.');
    } finally {
      setLoading(false);
    }
  }, [authHeader, selectedReportId, severityFilter, statusFilter]);

  // Fetch chronological timeline for the selected report
  const fetchTimeline = useCallback(async () => {
    if (!selectedReportId) return;
    try {
      const res = await axios.get(`/api/continuity/timeline/${selectedReportId}`, authHeader);
      setTimeline(res.data?.timeline || []);
    } catch {
      setTimeline([]);
    }
  }, [authHeader, selectedReportId]);

  useEffect(() => {
    fetchFindings();
    fetchTimeline();
  }, [fetchFindings, fetchTimeline]);

  // Run real-time 7-vector scan
  const handleRunScan = async () => {
    if (!selectedReportId) return;
    setScanning(true);
    setError('');
    setSuccessMsg('');
    try {
      const res = await axios.post(`/api/continuity/scan/${selectedReportId}`, {}, authHeader);
      setSuccessMsg(res.data?.message || 'Continuity gap scan executed successfully.');
      fetchFindings();
      fetchTimeline();
    } catch (err: any) {
      setError(err.response?.data?.error || 'Failed to execute continuity scan.');
    } finally {
      setScanning(false);
    }
  };

  const handleOpenReview = (finding?: ContinuityFinding) => {
    const target = finding || findings[0];
    if (!target) return;
    setSelectedFinding(target);
    setReviewStatus(target.status === 'OPEN' ? 'UNDER_REVIEW' : target.status);
    setReviewNotes('');
    setReviewError('');
    setReviewModalOpen(true);
  };

  const handleSubmitReview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFinding) return;
    if (!reviewNotes.trim()) {
      setReviewError('Investigation notes and justification are required.');
      return;
    }

    setReviewSubmitting(true);
    setReviewError('');
    try {
      await axios.post(
        `/api/continuity/findings/${selectedFinding.anomaly_id}/review`,
        {
          status: reviewStatus,
          notes: reviewNotes.trim()
        },
        authHeader
      );

      setReviewModalOpen(false);
      setSuccessMsg(`Finding #${selectedFinding.anomaly_id} reviewed and updated to ${reviewStatus}.`);
      fetchFindings();
    } catch (err: any) {
      setReviewError(err.response?.data?.error || 'Failed to save review triage notes.');
    } finally {
      setReviewSubmitting(false);
    }
  };

  const currentExhibitLabel = useMemo(() => {
    if (!selectedReportId) return 'All Exhibits';
    const match = assignedEvidence.find((e: any) => Number(e.report_id) === Number(selectedReportId));
    if (match) {
      return `${formatEvidenceId(match.report_id)} — ${match.evidence_name || match.file_name}`;
    }
    return formatEvidenceId(selectedReportId);
  }, [selectedReportId, assignedEvidence]);

  return (
    <div className="space-y-4">
      {/* Unboxed Header + Controls */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <span className="text-[10.5px] font-bold tracking-[0.18em] uppercase text-[#f5c542]">
              CONTINUITY AUDIT
            </span>
            <span className="font-mono text-[11px] px-2 py-0.5 rounded bg-[#151518] text-[#f5c542] border border-[#2c2c31]">
              {currentExhibitLabel}
            </span>
          </div>
          <h2 className="text-[22px] leading-[1.25] font-bold text-[#F5F5F5] tracking-tight">
            Evidence Continuity Engine
          </h2>
          <p className="text-[13px] text-[#a8a8b0] max-w-[80ch]">
            Automated 7-vector timeline synthesis, custody gap detection, and forensic sequence auditing.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {assignedEvidence.length > 0 && (
            <select
              value={selectedReportId}
              onChange={(e) => setSelectedReportId(e.target.value ? Number(e.target.value) : '')}
              className="w-auto min-w-[180px] max-w-[260px] h-9 px-3 rounded-lg bg-[#151518] border border-[#2c2c31] text-[13px] text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
              aria-label="Select exhibit to inspect continuity"
            >
              {assignedEvidence.map((ex: any) => (
                <option key={ex.report_id} value={ex.report_id}>
                  {formatEvidenceId(ex.report_id)} — {ex.evidence_name || ex.file_name}
                </option>
              ))}
            </select>
          )}

          <button
            type="button"
            onClick={handleRunScan}
            disabled={scanning || !selectedReportId}
            className="h-9 px-3.5 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[13px] font-medium text-[#F5F5F5] whitespace-nowrap inline-flex items-center gap-1.5 disabled:opacity-50"
            title="Execute 7-vector sequence gap scan"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin text-[#f5c542]' : 'text-[#a8a8b0]'}`} />
            <span>{scanning ? 'Scanning' : 'Run Gap Scan'}</span>
          </button>

          <button
            type="button"
            onClick={() => handleOpenReview()}
            disabled={findings.length === 0}
            className="h-9 px-4 rounded-lg bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-[13px] font-semibold whitespace-nowrap disabled:opacity-40 transition-colors"
          >
            + Add Review
          </button>
        </div>
      </div>

      {/* Slim Non-Tampering Notice Strip */}
      <div className="rounded-lg bg-[#151518] border border-[#2c2c31] px-3.5 py-2 text-xs text-[#a8a8b0] flex items-center gap-2">
        <span className="w-1.5 h-1.5 rounded-full bg-[#10B981] shrink-0" />
        <p className="leading-snug">
          <strong className="text-[#F5F5F5] font-semibold">Judicial Forensic Notice:</strong>{' '}
          {NON_TAMPERING_DISCLAIMER}
        </p>
      </div>

      {/* Feedback alerts */}
      {error && (
        <div className="px-3.5 py-2.5 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D] text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {successMsg && (
        <div className="px-3.5 py-2.5 rounded-lg bg-[#151518] border border-[#2c2c31] text-[#E8DCC0] text-xs">
          <span>{successMsg}</span>
        </div>
      )}

      {/* Main Content Container */}
      <div className="rounded-xl bg-[#151518] border border-[#2c2c31] overflow-hidden">
        {/* Tab Bar + Inline Right Filters */}
        <div className="px-4 pt-3 border-b border-[#2c2c31] flex flex-col md:flex-row md:items-center justify-between gap-2.5 bg-[#18181C]">
          <div className="flex items-center gap-6 text-xs font-semibold">
            <button
              type="button"
              onClick={() => setActiveTab('findings')}
              className={`pb-3 transition-colors whitespace-nowrap border-b-2 ${
                activeTab === 'findings'
                  ? 'text-[#f5c542] border-[#f5c542]'
                  : 'text-[#a8a8b0] border-transparent hover:text-[#F5F5F5]'
              }`}
            >
              Findings ({findings.length})
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('timeline')}
              className={`pb-3 transition-colors whitespace-nowrap border-b-2 ${
                activeTab === 'timeline'
                  ? 'text-[#f5c542] border-[#f5c542]'
                  : 'text-[#a8a8b0] border-transparent hover:text-[#F5F5F5]'
              }`}
            >
              Timeline ({timeline.length})
            </button>

            <button
              type="button"
              onClick={() => setActiveTab('history')}
              className={`pb-3 transition-colors whitespace-nowrap border-b-2 ${
                activeTab === 'history'
                  ? 'text-[#f5c542] border-[#f5c542]'
                  : 'text-[#a8a8b0] border-transparent hover:text-[#F5F5F5]'
              }`}
            >
              Review History
            </button>
          </div>

          {activeTab === 'findings' && (
            <div className="flex flex-wrap items-center gap-2 pb-2.5 text-xs">
              <label className="inline-flex items-center gap-1.5">
                <span className="text-[#a8a8b0] whitespace-nowrap">Severity</span>
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  className="w-auto min-w-[132px] h-8 px-2.5 rounded-md bg-[#111114] border border-[#2c2c31] text-xs text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="WARNING">Warning</option>
                  <option value="LOW">Low</option>
                </select>
              </label>

              <label className="inline-flex items-center gap-1.5">
                <span className="text-[#a8a8b0] whitespace-nowrap">Status</span>
                <select
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                  className="w-auto min-w-[132px] h-8 px-2.5 rounded-md bg-[#111114] border border-[#2c2c31] text-xs text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                >
                  <option value="ALL">All Statuses</option>
                  <option value="OPEN">Open</option>
                  <option value="UNDER_REVIEW">Under Review</option>
                  <option value="RESOLVED">Resolved</option>
                </select>
              </label>
            </div>
          )}
        </div>

        {/* TAB 1: Findings (7-Vector Analysis) */}
        {activeTab === 'findings' && (
          <div className="p-4 space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-[#F5F5F5]">
                Continuity Findings · 7-Vector Analysis
              </span>
              <span className="text-[#a8a8b0] font-mono">
                {findings.length} {findings.length === 1 ? 'finding' : 'findings'}
              </span>
            </div>

            {loading ? (
              <div className="py-10 text-center text-[#a8a8b0] text-xs">
                <Loader2 className="w-5 h-5 animate-spin mx-auto mb-2 text-[#f5c542]" />
                Loading continuity findings...
              </div>
            ) : findings.length === 0 ? (
              <div className="p-8 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] text-center space-y-2">
                <h4 className="text-sm font-semibold text-[#F5F5F5]">Chain of Custody Continuous</h4>
                <p className="text-xs text-[#a8a8b0] max-w-md mx-auto">
                  No chronological breaks, missing signatures, or unexplained custody gaps were identified for this exhibit.
                </p>
                <button
                  type="button"
                  onClick={handleRunScan}
                  disabled={scanning}
                  className="h-8 px-3.5 rounded-md bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-semibold mt-2 inline-flex items-center gap-1.5"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
                  Run 7-Vector Gap Verification
                </button>
              </div>
            ) : (
              <div className="divide-y divide-[#2c2c31] rounded-lg border border-[#2c2c31] bg-[#0b0b0d] overflow-hidden">
                {findings.map((finding) => {
                  const sevUpper = String(finding.severity || '').toUpperCase();
                  const sevVariant =
                    sevUpper === 'CRITICAL' || sevUpper === 'HIGH'
                      ? 'alert'
                      : sevUpper === 'LOW'
                      ? 'neutral'
                      : 'active';
                  const statusVariant =
                    finding.status === 'RESOLVED'
                      ? 'done'
                      : finding.status === 'UNDER_REVIEW'
                      ? 'active'
                      : 'idle';

                  return (
                    <div
                      key={finding.anomaly_id}
                      onClick={() => handleOpenReview(finding)}
                      className="px-4 py-3.5 cursor-pointer flex flex-col sm:flex-row sm:items-center justify-between gap-3 hover:bg-[#18181C] transition-colors"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2 flex-wrap">
                          <h4
                            className="text-[13px] font-semibold text-[#F5F5F5]"
                            title={finding.gap_type || finding.title}
                          >
                            {formatGapTitle(finding.gap_type || finding.title)}
                          </h4>
                          <StatusBadge label={finding.severity} variant={sevVariant} size="sm" />
                          {finding.risk_score !== undefined && finding.risk_score !== null && (
                            <span className="text-[11px] text-[#a8a8b0] font-mono">
                              Risk {finding.risk_score}/100
                            </span>
                          )}
                        </div>
                        <p className="text-xs text-[#CFC9BB] leading-relaxed">
                          {finding.description}
                        </p>
                        {finding.recommended_action && (
                          <p className="text-[11.5px] text-[#a8a8b0]">
                            Recommendation: {finding.recommended_action}
                          </p>
                        )}
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <StatusBadge
                          label={finding.status}
                          variant={statusVariant}
                        />
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleOpenReview(finding);
                          }}
                          className="h-8 px-3 rounded-md border border-[#f5c542]/70 bg-transparent hover:bg-[#f5c542]/10 text-xs font-medium text-[#f5c542] whitespace-nowrap"
                        >
                          Triage
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* TAB 2: Timeline */}
        {activeTab === 'timeline' && (
          <div className="p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-[#F5F5F5]">
                Reconstructed Chronological Custody Chain
              </span>
              <button
                type="button"
                onClick={fetchTimeline}
                className="h-8 px-3 rounded-md border border-[#2c2c31] bg-[#111114] hover:bg-[#1E1E22] text-xs font-medium text-[#F5F5F5] inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <RefreshCw className="w-3 h-3 text-[#a8a8b0]" />
                <span>Refresh Timeline</span>
              </button>
            </div>

            {timeline.length === 0 ? (
              <p className="text-xs text-[#a8a8b0] py-8 text-center">
                No timeline events recorded yet for this exhibit.
              </p>
            ) : (
              <div className="divide-y divide-[#2c2c31] rounded-lg border border-[#2c2c31] bg-[#0b0b0d] overflow-hidden text-xs">
                {timeline.map((evt: any, i: number) => (
                  <div key={i} className="px-4 py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-[#18181C] transition-colors">
                    <div className="space-y-0.5 min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-semibold text-[#F5F5F5]">
                          {evt.event_name || evt.action_type || evt.type || 'Custody Event'}
                        </span>
                        {evt.status && (
                          <StatusBadge status={evt.status} size="sm" />
                        )}
                      </div>
                      <p className="text-[#a8a8b0] text-xs">
                        {evt.details || evt.description || evt.notes || evt.custodian || 'Event recorded in continuity ledger'}
                      </p>
                    </div>
                    <span className="text-[#a8a8b0] font-mono text-[11.5px] shrink-0 whitespace-nowrap">
                      {evt.timestamp ? new Date(evt.timestamp).toLocaleString() : 'N/A'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* TAB 3: Review History */}
        {activeTab === 'history' && (
          <div className="p-4 space-y-3 text-xs">
            <span className="text-xs font-semibold text-[#F5F5F5] block">
              Supervisor Review Triage History
            </span>
            {findings.filter(f => f.status !== 'OPEN').length === 0 ? (
              <p className="text-xs text-[#a8a8b0] py-8 text-center">
                No reviewed findings in history. All detected gaps currently remain in Open status.
              </p>
            ) : (
              <div className="divide-y divide-[#2c2c31] rounded-lg border border-[#2c2c31] bg-[#0b0b0d] overflow-hidden">
                {findings.filter(f => f.status !== 'OPEN').map((f) => (
                  <div key={f.anomaly_id} className="px-4 py-3 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-[#F5F5F5]">
                        {formatGapTitle(f.gap_type)} · Finding #{f.anomaly_id}
                      </span>
                      <StatusBadge status={f.status} size="sm" />
                    </div>
                    <p className="text-[#CFC9BB] text-xs">{f.description}</p>
                    <span className="text-[11px] text-[#a8a8b0] font-mono block">
                      Detected: {f.detected_at ? new Date(f.detected_at).toLocaleString() : 'Recently'}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Review Triage Modal */}
      {reviewModalOpen && (
        <div className="fixed inset-0 bg-black/80 backdrop-blur-sm z-50 flex items-center justify-center p-4 animate-fade-in">
          <div className="w-full max-w-md p-5 bg-[#151518] border border-[#2c2c31] rounded-xl shadow-2xl space-y-3.5">
            <div className="flex items-center justify-between pb-2.5 border-b border-[#2c2c31]">
              <h3 className="text-sm font-bold text-[#F5F5F5]">
                Triage Finding Review
              </h3>
              <button
                type="button"
                onClick={() => setReviewModalOpen(false)}
                className="text-[#a8a8b0] hover:text-[#F5F5F5]"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-2.5 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] text-[11px] text-[#a8a8b0]">
              {NON_TAMPERING_DISCLAIMER}
            </div>

            {selectedFinding && (
              <div className="p-3 rounded-lg bg-[#0b0b0d] border border-[#2c2c31] text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#f5c542]">{formatGapTitle(selectedFinding.gap_type)}</span>
                  <StatusBadge label={selectedFinding.severity} size="sm" />
                </div>
                <p className="text-[#a8a8b0]">{selectedFinding.description}</p>
              </div>
            )}

            {reviewError && (
              <div className="p-2.5 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-[#E5484D] text-xs flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{reviewError}</span>
              </div>
            )}

            <form onSubmit={handleSubmitReview} className="space-y-3.5 text-xs">
              <div>
                <label className="block text-xs font-semibold text-[#a8a8b0] mb-1">New Review Status <span className="text-[#EF4444]">*</span></label>
                <select
                  value={reviewStatus}
                  onChange={(e) => setReviewStatus(e.target.value)}
                  className="h-9 px-3 w-full rounded-lg bg-[#0b0b0d] border border-[#2c2c31] text-xs text-[#F5F5F5] focus:outline-none focus:border-[#f5c542]"
                >
                  <option value="UNDER_REVIEW">Under Review</option>
                  <option value="RESOLVED">Resolved (Justification Documented)</option>
                  <option value="FALSE_POSITIVE">False Positive (Administrative Exception)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#a8a8b0] mb-1">Investigation Notes & Justification <span className="text-[#EF4444]">*</span></label>
                <textarea
                  required
                  rows={3}
                  value={reviewNotes}
                  onChange={(e) => setReviewNotes(e.target.value)}
                  placeholder="Explain findings, cross-checked records or justification..."
                  className="p-3 min-h-[85px] resize-y text-xs w-full rounded-lg bg-[#0b0b0d] border border-[#2c2c31] text-[#F5F5F5] placeholder:text-[#a8a8b0] focus:outline-none focus:border-[#f5c542]"
                />
              </div>

              <div className="flex items-center justify-end gap-2 pt-2.5 border-t border-[#2c2c31]">
                <button
                  type="button"
                  onClick={() => setReviewModalOpen(false)}
                  className="h-8 px-3 rounded-md border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#1E1E22]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={reviewSubmitting}
                  className="h-8 px-3.5 rounded-md bg-[#f5c542] hover:bg-[#FFD84D] text-[#1A1400] text-xs font-semibold whitespace-nowrap disabled:opacity-50"
                >
                  {reviewSubmitting ? 'Saving...' : 'Save Review'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
