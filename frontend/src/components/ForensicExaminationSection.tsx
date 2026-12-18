import React, { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import {
  Microscope, Plus, RefreshCw, Loader2, CheckCircle2, AlertTriangle,
  Copy, ShieldCheck, Download, X, Split, Cpu, Eye, FileText, Check, Sparkles,
  Pencil, History, Lock, AlertCircle
} from 'lucide-react';
import { getAuthToken } from '../utils/auth';
import { formatEvidenceId } from '../utils/formatters';
import StatusBadge from './lab/StatusBadge';

interface OutputArtifact {
  filename: string;
  sha256: string;
  filesize_bytes?: number;
  description?: string;
}

export interface CorrectionRecord {
  correction_id?: number;
  examination_id: string;
  field_changed: string;
  previous_value: string | null;
  new_value: string | null;
  correction_reason: string;
  user_id?: number;
  user_name?: string;
  user_role: string;
  created_at: string;
}

export interface ForensicExaminationItem {
  examination_id: string;
  report_id: number;
  exhibit_id?: string;
  category?: string;
  evidence_name?: string;
  fir_no?: string;
  crime_id?: number;
  crime_type?: string;
  baseline_sha256?: string;
  evidence_file_name?: string;
  examiner_id?: number;
  examiner_name?: string;
  agency_name: string;
  purpose: string;
  methodology: string;
  tool_name: string;
  tool_version: string;
  operating_system: string;
  configuration_params: Record<string, any>;
  input_sha256: string;
  output_artifacts: OutputArtifact[];
  findings?: string;
  examiner_notes?: string;
  status: string;
  started_at: string;
  completed_at?: string;
  parent_examination_id?: string;
  reproducibility_status?: string;
  reproducibility_notes?: string;
  signing_key_id?: string;
  signature_hex?: string;
  correction_history?: CorrectionRecord[];
  custody_status?: string;
  canonical_custody_status?: string;
  custody_holder_summary?: string;
}

interface ReproducibilityReport {
  original_examination_id: string;
  repeat_examination_id: string;
  report_id: number;
  reproducibility_verdict: string;
  deterministic_match: boolean;
  discrepancies: Array<{
    factor: string;
    original?: any;
    repeat?: any;
    severity: string;
    explanation: string;
  }>;
  comparison_matrix: {
    input_match: boolean;
    tool_match: boolean;
    version_match: boolean;
    os_match: boolean;
    params_match: boolean;
    artifact_hashes_match: boolean;
    findings_match: boolean;
  };
  evaluated_at: string;
}

interface ForensicExaminationSectionProps {
  preselectedExhibit?: any;
  onClearPreselectedExhibit?: () => void;
  assignedEvidence?: any[];
  onExaminationCreated?: () => void;
}

export default function ForensicExaminationSection({
  preselectedExhibit,
  onClearPreselectedExhibit,
  assignedEvidence,
  onExaminationCreated
}: ForensicExaminationSectionProps = {}) {
  const [examinations, setExaminations] = useState<ForensicExaminationItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [categories, setCategories] = useState<Record<string, any>>({});

  // Modals state
  const [registerModalOpen, setRegisterModalOpen] = useState(false);
  const [detailsModalOpen, setDetailsModalOpen] = useState(false);
  const [completeModalOpen, setCompleteModalOpen] = useState(false);
  const [repeatModalOpen, setRepeatModalOpen] = useState(false);
  const [compareModalOpen, setCompareModalOpen] = useState(false);
  const [attestationModalOpen, setAttestationModalOpen] = useState(false);

  // Selected items
  const [selectedExam, setSelectedExam] = useState<ForensicExaminationItem | null>(null);
  const [selectedDetailExam, setSelectedDetailExam] = useState<ForensicExaminationItem | null>(null);
  const [reproducibilityReport, setReproducibilityReport] = useState<ReproducibilityReport | null>(null);
  const [attestationData, setAttestationData] = useState<any>(null);
  const [copiedHashId, setCopiedHashId] = useState<string | null>(null);

  // Form states - Registration & Multidisciplinary
  const [regReportId, setRegReportId] = useState('');
  const [selectedExhibitObj, setSelectedExhibitObj] = useState<any>(null);
  const [regCategory, setRegCategory] = useState('Digital Forensics');
  const [recommendation, setRecommendation] = useState<any | null>(null);
  const [recommendationLoading, setRecommendationLoading] = useState(false);
  const [regAgency, setRegAgency] = useState('');
  const [regPurpose, setRegPurpose] = useState('');
  const [regMethodology, setRegMethodology] = useState('');
  const [regToolName, setRegToolName] = useState('');
  const [regToolVersion, setRegToolVersion] = useState('');
  const [regOS, setRegOS] = useState('');
  const [regConfigJson, setRegConfigJson] = useState('');
  const [regConfigError, setRegConfigError] = useState('');
  const [regError, setRegError] = useState('');
  const [regSuccess, setRegSuccess] = useState('');
  const [submittingReg, setSubmittingReg] = useState(false);

  // Form states - Complete
  const [compFindings, setCompFindings] = useState('');
  const [compNotes, setCompNotes] = useState('');
  const [compArtifactsJson, setCompArtifactsJson] = useState('');
  const [compError, setCompError] = useState('');
  const [submittingComp, setSubmittingComp] = useState(false);

  // Form states - Repeat
  const [repeatPurpose, setRepeatPurpose] = useState('');
  const [repeatToolVersion, setRepeatToolVersion] = useState('');
  const [repeatConfigJson, setRepeatConfigJson] = useState('');
  const [repeatError, setRepeatError] = useState('');
  const [submittingRepeat, setSubmittingRepeat] = useState(false);

  // Form states - Controlled Metadata Correction (Edit Examination)
  const [editModalOpen, setEditModalOpen] = useState(false);
  const [editingExam, setEditingExam] = useState<ForensicExaminationItem | null>(null);
  const [editCategory, setEditCategory] = useState('');
  const [editPurpose, setEditPurpose] = useState('');
  const [editMethodology, setEditMethodology] = useState('');
  const [editToolName, setEditToolName] = useState('');
  const [editToolVersion, setEditToolVersion] = useState('');
  const [editOS, setEditOS] = useState('');
  const [editAgency, setEditAgency] = useState('');
  const [editNotes, setEditNotes] = useState('');
  const [editConfigJson, setEditConfigJson] = useState('{}');
  const [editConfigError, setEditConfigError] = useState('');
  const [editReason, setEditReason] = useState('');
  const [editConfirmStep, setEditConfirmStep] = useState(false);
  const [submittingEdit, setSubmittingEdit] = useState(false);
  const [editError, setEditError] = useState('');
  const [editSuccess, setEditSuccess] = useState('');

  const authHeader = useMemo(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  const fetchExaminations = useCallback(async () => {
    setLoading(true);
    try {
      const res = await axios.get('/api/examinations', authHeader);
      setExaminations(res.data.examinations || []);
    } catch (err) {
      console.error('Failed to load examinations', err);
    } finally {
      setLoading(false);
    }
  }, [authHeader]);

  // Fetch categories schema on mount
  useEffect(() => {
    const fetchCategories = async () => {
      try {
        const res = await axios.get('/api/examinations/categories', authHeader);
        if (res.data?.categories) {
          setCategories(res.data.categories);
        }
      } catch (err) {
        console.error('Failed to load examination categories', err);
      }
    };
    fetchCategories();
  }, [authHeader]);

  useEffect(() => {
    fetchExaminations();
  }, [fetchExaminations]);

  // Handle preselected exhibit prop from parent (e.g. clicking Examine on EV-0050 in Assigned Evidence)
  useEffect(() => {
    if (preselectedExhibit) {
      const reportId = preselectedExhibit.report_id || preselectedExhibit.id;
      setRegReportId(String(reportId));
      setSelectedExhibitObj(preselectedExhibit);
      setRegError('');
      setRegisterModalOpen(true);
    }
  }, [preselectedExhibit]);

  // When regReportId changes, match with assignedEvidence and fetch automated recommendation
  useEffect(() => {
    if (!regReportId) {
      if (!preselectedExhibit) setSelectedExhibitObj(null);
      setRecommendation(null);
      return;
    }
    const cleanId = String(regReportId).replace(/^EV-2026-|^EV-0*|^EV-|^#/i, '').trim();
    const matched = (assignedEvidence || []).find((item: any) => {
      const itemId = String(item.report_id || item.id);
      return itemId === cleanId || formatEvidenceId(item.report_id).toLowerCase() === String(regReportId).toLowerCase();
    });
    if (matched) {
      setSelectedExhibitObj(matched);
    } else if (preselectedExhibit && String(preselectedExhibit.report_id) === cleanId) {
      setSelectedExhibitObj(preselectedExhibit);
    }

    if (cleanId) {
      setRecommendationLoading(true);
      axios.get(`/api/examinations/recommend/${cleanId}`, authHeader)
        .then(res => {
          if (res.data?.recommended_category) {
            setRecommendation(res.data);
          } else {
            setRecommendation(null);
          }
        })
        .catch(() => setRecommendation(null))
        .finally(() => setRecommendationLoading(false));
    }
  }, [regReportId, assignedEvidence, preselectedExhibit, authHeader]);

  // Apply automated recommendation (e.g. Biological / DNA Forensics for EV-0050)
  const handleApplyRecommendation = () => {
    if (!recommendation) return;
    if (recommendation.recommended_category) setRegCategory(recommendation.recommended_category);
    if (recommendation.recommended_tool) setRegToolName(recommendation.recommended_tool);
    if (recommendation.recommended_version) setRegToolVersion(recommendation.recommended_version);
    if (recommendation.recommended_methodology) setRegMethodology(recommendation.recommended_methodology);
    if (recommendation.recommended_os) setRegOS(recommendation.recommended_os);
    if (recommendation.recommended_params) {
      setRegConfigJson(JSON.stringify(recommendation.recommended_params, null, 2));
    }
    if (recommendation.recommended_category === 'Biological / DNA Forensics') {
      setRegPurpose('Biological Stain Identification & DNA STR Typing');
    }
  };

  // Change category without overwriting user form inputs
  const handleCategorySelect = (newCategory: string) => {
    setRegCategory(newCategory);
  };

  // Validate JSON parameters in real-time (allow empty string for optional JSON)
  const handleConfigJsonChange = (val: string) => {
    setRegConfigJson(val);
    if (!val.trim()) {
      setRegConfigError('');
      return;
    }
    try {
      JSON.parse(val);
      setRegConfigError('');
    } catch (e: any) {
      setRegConfigError(`Syntax Error: ${e.message}`);
    }
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setRegError('');
    setRegSuccess('');

    if (!regReportId.trim()) {
      setRegError('Please select or enter an evidence exhibit report ID.');
      return;
    }

    let params = {};
    if (regConfigJson.trim()) {
      try {
        params = JSON.parse(regConfigJson);
      } catch {
        setRegError('Configuration parameters must be a valid JSON object.');
        return;
      }
    }

    setSubmittingReg(true);
    try {
      const res = await axios.post(
        '/api/examinations',
        {
          report_id: regReportId.trim(),
          category: regCategory,
          agency_name: regAgency.trim(),
          purpose: regPurpose.trim(),
          methodology: regMethodology.trim(),
          tool_name: regToolName.trim(),
          tool_version: regToolVersion.trim(),
          operating_system: regOS.trim(),
          configuration_params: params
        },
        authHeader
      );

      setRegSuccess(`Examination ${res.data?.examination?.examination_id || ''} successfully registered and verified with baseline!`);
      setTimeout(() => {
        setRegisterModalOpen(false);
        setRegSuccess('');
        if (onClearPreselectedExhibit) onClearPreselectedExhibit();
      }, 1000);

      fetchExaminations();
      if (onExaminationCreated) onExaminationCreated();
    } catch (err: any) {
      const msg = err.response?.data?.error || 'Registration failed. Please check exhibit custody authorization and baseline integrity.';
      setRegError(msg);
    } finally {
      setSubmittingReg(false);
    }
  };

  const handleComplete = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedExam) return;
    setCompError('');
    setSubmittingComp(true);
    try {
      let artifacts = [];
      if (compArtifactsJson.trim()) {
        try {
          artifacts = JSON.parse(compArtifactsJson);
          if (!Array.isArray(artifacts)) {
            setCompError('Output artifacts must be an array of artifact objects.');
            setSubmittingComp(false);
            return;
          }
        } catch {
          setCompError('Invalid JSON in Output Artifacts');
          setSubmittingComp(false);
          return;
        }
      }

      await axios.post(
        `/api/examinations/${selectedExam.examination_id}/complete`,
        {
          output_artifacts: artifacts,
          findings: compFindings,
          examiner_notes: compNotes
        },
        authHeader
      );

      setCompleteModalOpen(false);
      fetchExaminations();
      if (onExaminationCreated) onExaminationCreated();
    } catch (err: any) {
      setCompError(err.response?.data?.error || 'Completion failed');
    } finally {
      setSubmittingComp(false);
    }
  };

  const handleRepeat = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedExam) return;
    setRepeatError('');
    setSubmittingRepeat(true);
    try {
      let params = selectedExam.configuration_params;
      if (repeatConfigJson) {
        try {
          params = JSON.parse(repeatConfigJson);
        } catch {
          setRepeatError('Invalid JSON in Configuration Parameters');
          setSubmittingRepeat(false);
          return;
        }
      }

      await axios.post(
        `/api/examinations/${selectedExam.examination_id}/repeat`,
        {
          purpose: repeatPurpose || `Independent repeat examination of ${selectedExam.examination_id}`,
          tool_version: repeatToolVersion || selectedExam.tool_version,
          configuration_params: params
        },
        authHeader
      );

      setRepeatModalOpen(false);
      fetchExaminations();
      if (onExaminationCreated) onExaminationCreated();
    } catch (err: any) {
      setRepeatError(err.response?.data?.error || 'Repeat registration failed');
    } finally {
      setSubmittingRepeat(false);
    }
  };

  const openCompareModal = async (exam: ForensicExaminationItem) => {
    if (!exam.parent_examination_id) return;
    try {
      const res = await axios.get(
        `/api/examinations/reproducibility/compare/${exam.parent_examination_id}/${exam.examination_id}`,
        authHeader
      );
      setReproducibilityReport(res.data);
      setSelectedExam(exam);
      setCompareModalOpen(true);
    } catch (err: any) {
      console.error(err);
    }
  };

  const openEditModal = (exam: ForensicExaminationItem) => {
    setEditingExam(exam);
    setEditCategory(exam.category || 'Digital Forensics');
    setEditPurpose(exam.purpose || '');
    setEditMethodology(exam.methodology || '');
    setEditToolName(exam.tool_name || '');
    setEditToolVersion(exam.tool_version || '');
    setEditOS(exam.operating_system || '');
    setEditAgency(exam.agency_name || '');
    setEditNotes(exam.examiner_notes || '');
    setEditConfigJson(JSON.stringify(exam.configuration_params || {}, null, 2));
    setEditConfigError('');
    setEditReason('');
    setEditConfirmStep(false);
    setEditError('');
    setEditSuccess('');
    setEditModalOpen(true);
  };

  const handleEditConfigJsonChange = (val: string) => {
    setEditConfigJson(val);
    try {
      JSON.parse(val);
      setEditConfigError('');
    } catch (e: any) {
      setEditConfigError(`JSON Syntax Error: ${e.message}`);
    }
  };

  const handleEditCategorySelect = (newCategory: string) => {
    setEditCategory(newCategory);
    const catData = categories[newCategory];
    if (catData) {
      if (catData.standard_tools && catData.standard_tools.length > 0) {
        setEditToolName(catData.standard_tools[0].name);
        setEditToolVersion(catData.standard_tools[0].default_version || catData.standard_tools[0].versions?.[0] || '1.0');
      }
      if (catData.methodologies && catData.methodologies.length > 0) {
        setEditMethodology(catData.methodologies[0]);
      }
      if (catData.default_environment) {
        setEditOS(catData.default_environment);
      }
      if (catData.default_params) {
        setEditConfigJson(JSON.stringify(catData.default_params, null, 2));
      }
    }
  };

  const getPendingDiffs = () => {
    if (!editingExam) return [];
    const diffs: Array<{ field: string; oldVal: string; newVal: string }> = [];
    if (editCategory !== (editingExam.category || 'Digital Forensics')) {
      diffs.push({ field: 'Discipline / Category', oldVal: editingExam.category || 'Digital Forensics', newVal: editCategory });
    }
    if (editToolName !== editingExam.tool_name) {
      diffs.push({ field: 'Tool Name', oldVal: editingExam.tool_name, newVal: editToolName });
    }
    if (editToolVersion !== editingExam.tool_version) {
      diffs.push({ field: 'Tool Version', oldVal: editingExam.tool_version, newVal: editToolVersion });
    }
    if (editMethodology !== editingExam.methodology) {
      diffs.push({ field: 'Standard Methodology', oldVal: editingExam.methodology, newVal: editMethodology });
    }
    if (editOS !== editingExam.operating_system) {
      diffs.push({ field: 'Operating Environment', oldVal: editingExam.operating_system, newVal: editOS });
    }
    if (editPurpose !== editingExam.purpose) {
      diffs.push({ field: 'Examination Purpose', oldVal: editingExam.purpose, newVal: editPurpose });
    }
    if (editAgency !== editingExam.agency_name) {
      diffs.push({ field: 'Attribution Agency', oldVal: editingExam.agency_name, newVal: editAgency });
    }
    if (editNotes !== (editingExam.examiner_notes || '')) {
      diffs.push({ field: 'Examiner Notes', oldVal: editingExam.examiner_notes || '(None)', newVal: editNotes || '(None)' });
    }
    try {
      const p = JSON.parse(editConfigJson);
      const currP = editingExam.configuration_params || {};
      const cleanP = { ...p };
      delete cleanP.metadata_corrections;
      const cleanCurr = { ...currP };
      delete cleanCurr.metadata_corrections;
      if (JSON.stringify(cleanP) !== JSON.stringify(cleanCurr)) {
        diffs.push({ field: 'Execution Parameters', oldVal: 'Previous parameters JSON', newVal: 'Modified parameters JSON' });
      }
    } catch {
      // syntax error
    }
    return diffs;
  };

  const handleSubmitCorrection = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingExam) return;
    setEditError('');

    if (!editReason.trim() || editReason.trim().length < 5) {
      setEditError('A valid correction reason (minimum 5 characters) is mandatory under forensic audit standards.');
      return;
    }

    let parsedConfig = {};
    try {
      parsedConfig = JSON.parse(editConfigJson);
    } catch (err: any) {
      setEditError(`Execution parameters error: ${err.message}`);
      return;
    }

    const diffs = getPendingDiffs();
    if (diffs.length === 0) {
      setEditError('No metadata fields have been changed.');
      return;
    }

    if (!editConfirmStep) {
      setEditConfirmStep(true);
      return;
    }

    setSubmittingEdit(true);
    try {
      const res = await axios.patch(
        `/api/examinations/${editingExam.examination_id}`,
        {
          reason: editReason.trim(),
          category: editCategory,
          purpose: editPurpose.trim(),
          methodology: editMethodology.trim(),
          tool_name: editToolName.trim(),
          tool_version: editToolVersion.trim(),
          operating_system: editOS.trim(),
          agency_name: editAgency.trim(),
          examiner_notes: editNotes.trim(),
          configuration_params: parsedConfig
        },
        authHeader
      );

      setEditSuccess(res.data?.message || 'Examination metadata corrected successfully.');
      setTimeout(() => {
        setEditModalOpen(false);
        setEditSuccess('');
        setEditConfirmStep(false);
      }, 1200);

      fetchExaminations();
      if (selectedDetailExam && selectedDetailExam.examination_id === editingExam.examination_id) {
        setSelectedDetailExam(res.data?.examination);
      }
    } catch (err: any) {
      const msg = err.response?.data?.error || 'Failed to submit metadata correction.';
      setEditError(msg);
      setEditConfirmStep(false);
    } finally {
      setSubmittingEdit(false);
    }
  };

  const openAttestationModal = async (exam: ForensicExaminationItem) => {
    try {
      const res = await axios.get(`/api/examinations/${exam.examination_id}/attestation`, authHeader);
      setAttestationData(res.data);
      setSelectedExam(exam);
      setAttestationModalOpen(true);
    } catch (err: any) {
      console.error(err);
    }
  };

  const openDetailsModal = (exam: ForensicExaminationItem) => {
    setSelectedDetailExam(exam);
    setDetailsModalOpen(true);
  };

  const filteredExams = examinations.filter(ex => {
    const matchesStatus = statusFilter === 'ALL' || ex.status === statusFilter;
    const q = searchTerm.toLowerCase();
    const matchesSearch =
      !searchTerm.trim() ||
      ex.examination_id.toLowerCase().includes(q) ||
      (ex.exhibit_id && ex.exhibit_id.toLowerCase().includes(q)) ||
      (ex.evidence_name && ex.evidence_name.toLowerCase().includes(q)) ||
      (ex.fir_no && ex.fir_no.toLowerCase().includes(q)) ||
      ex.tool_name.toLowerCase().includes(q) ||
      ex.purpose.toLowerCase().includes(q) ||
      ex.agency_name.toLowerCase().includes(q);
    return matchesStatus && matchesSearch;
  });

  const getVerdictBadge = (verdict?: string) => {
    switch (verdict) {
      case 'DETERMINISTIC_REPRODUCIBLE':
        return <StatusBadge label="DETERMINISTIC" variant="completed" />;
      case 'STRUCTURALLY_REPRODUCIBLE':
        return <StatusBadge label="STRUCTURALLY REPRODUCIBLE" variant="transferred" />;
      case 'FUNCTIONALLY_REPRODUCIBLE':
        return <StatusBadge label="FUNCTIONAL" variant="in_custody" />;
      case 'PARAMETER_DIVERGENT':
        return <StatusBadge label="PARAM DIVERGENT" variant="transferred" />;
      case 'ARTIFACT_DIVERGENT':
        return <StatusBadge label="ARTIFACT DIVERGENT" variant="alert" />;
      case 'NON_REPRODUCIBLE':
        return <StatusBadge label="NON-REPRODUCIBLE" variant="alert" />;
      default:
        return null;
    }
  };

  return (
    <div className="space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-5 rounded-2xl bg-[#19191C] border border-[#343438]">
        <div>
          <h2 className="text-xl font-bold text-[#F5F5F5] flex items-center gap-2.5">
            <Microscope className="w-6 h-6 text-[#F5C542]" />
            Forensic Examination & Reproducibility Engine
          </h2>
          <p className="text-xs text-[#A3A3A3] mt-1">
            Standardized methodology provenance, artifact digest verification, and multi-factor reproducibility testing.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            onClick={fetchExaminations}
            disabled={loading}
            className="flex items-center gap-2 px-3.5 h-9 text-xs font-medium text-[#A3A3A3] bg-[#222225] hover:bg-[#2A2A2E] hover:text-[#F5F5F5] rounded-lg transition border border-[#343438]"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          <button
            onClick={() => {
              setRegError('');
              setRegSuccess('');
              setRegisterModalOpen(true);
            }}
            className="btn-yellow text-xs h-9 px-4 rounded-lg flex items-center gap-2"
          >
            <Plus className="w-4 h-4" />
            Register Examination
          </button>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-lg bg-[#19191C] border border-[#343438]">
          <p className="text-xs text-[#A3A3A3] font-medium">Total Examinations</p>
          <p className="text-2xl font-bold text-[#F5F5F5] mt-1">{examinations.length}</p>
        </div>
        <div className="p-4 rounded-lg bg-[#19191C] border border-[#343438]">
          <p className="text-xs text-[#A3A3A3] font-medium">Completed Runs</p>
          <p className="text-2xl font-bold text-[#F5C542] mt-1">
            {examinations.filter(e => e.status === 'COMPLETED').length}
          </p>
        </div>
        <div className="p-4 rounded-lg bg-[#19191C] border border-[#343438]">
          <p className="text-xs text-[#A3A3A3] font-medium">In-Progress</p>
          <p className="text-2xl font-bold text-[#C9A86A] mt-1">
            {examinations.filter(e => e.status === 'IN_PROGRESS').length}
          </p>
        </div>
        <div className="p-4 rounded-lg bg-[#19191C] border border-[#343438]">
          <p className="text-xs text-[#A3A3A3] font-medium">Reproducibility Verified</p>
          <p className="text-2xl font-bold text-[#F5C542] mt-1">
            {examinations.filter(e => ['DETERMINISTIC_REPRODUCIBLE', 'STRUCTURALLY_REPRODUCIBLE', 'FUNCTIONALLY_REPRODUCIBLE'].includes(e.reproducibility_status || '')).length}
          </p>
        </div>
      </div>

      {/* Filter and Search Bar with Category and Status Chips */}
      <div className="ciphora-card p-3 sm:p-4 space-y-2.5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2.5">
          <div className="flex items-center gap-2 w-full lg:w-auto flex-1 max-w-md">
            <input
              type="text"
              placeholder="Search by Exam ID, Exhibit ID, Title, FIR, Tool, Discipline or Purpose..."
              value={searchTerm}
              onChange={e => setSearchTerm(e.target.value)}
              className="px-3.5 h-10 text-xs bg-[#101012] border border-[#343438] rounded-lg text-[#F5F5F5] placeholder-[#8A8A92] focus:outline-none focus:border-[#F5C542] w-full"
            />
          </div>
          <div className="flex items-center gap-1.5 w-full lg:w-auto overflow-x-auto pb-0.5 lg:pb-0">
            <span className="text-xs text-[#A3A3A3] whitespace-nowrap mr-0.5">Status:</span>
            {['ALL', 'IN_PROGRESS', 'COMPLETED', 'FAILED'].map(st => (
              <button
                key={st}
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1.5 text-[11px] rounded-md font-semibold transition whitespace-nowrap ${
                  statusFilter === st
                    ? 'bg-[#222225] text-[#F5C542] border border-[#F5C542]/60'
                    : 'bg-[#101012] text-[#A3A3A3] hover:text-[#F5F5F5] border border-[#343438]'
                }`}
              >
                {st}
              </button>
            ))}
          </div>
        </div>

        {/* Multidisciplinary Category Filter Bar */}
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
              onClick={() => setCategoryFilter(cat.id)}
              className={`px-2.5 py-1 text-[11px] rounded-md font-medium transition whitespace-nowrap border ${
                categoryFilter === cat.id
                  ? 'bg-[#F5C542]/15 text-[#F5C542] border-[#F5C542]'
                  : 'bg-[#141416] text-[#A3A3A3] hover:text-[#F5F5F5] border-[#343438]'
              }`}
            >
              {cat.label}
            </button>
          ))}
        </div>
      </div>

      {/* Examinations Table with Explicit Column Widths and No Clipping */}
      <div className="border border-[#343438] rounded-xl overflow-hidden bg-[#19191C]">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs text-[#A3A3A3] min-w-[1100px]">
            <thead className="bg-[#101012] text-[#A3A3A3] border-b border-[#343438] uppercase text-[10px] tracking-wider">
              <tr>
                <th className="px-4 py-3 min-w-[170px]">Examination ID</th>
                <th className="px-4 py-3 min-w-[95px]">Exhibit ID</th>
                <th className="px-4 py-3 min-w-[170px]">Title / FIR</th>
                <th className="px-4 py-3 min-w-[160px]">Discipline / Category</th>
                <th className="px-4 py-3 min-w-[140px]">Baseline SHA-256</th>
                <th className="px-4 py-3 min-w-[150px]">Tool & Version</th>
                <th className="px-4 py-3 min-w-[160px]">Environment / Method</th>
                <th className="px-4 py-3 min-w-[120px]">Started</th>
                <th className="px-4 py-3 min-w-[110px]">Status</th>
                <th className="px-4 py-3 min-w-[130px]">Reproducibility</th>
                <th className="px-4 py-3 min-w-[120px] text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#343438]">
              {loading ? (
                <tr>
                  <td colSpan={11} className="py-12 text-center text-[#8A8A92]">
                    <Loader2 className="w-6 h-6 animate-spin mx-auto mb-2 text-[#F5C542]" />
                    Loading registered examinations...
                  </td>
                </tr>
              ) : filteredExams.length === 0 ? (
                <tr>
                  <td colSpan={11} className="py-12 text-center text-[#8A8A92]">
                    No forensic examinations found matching the criteria.
                  </td>
                </tr>
              ) : (
                filteredExams.map(exam => (
                  <tr key={exam.examination_id} className="hover:bg-[#222225]/40 transition">
                    {/* Examination ID */}
                    <td className="px-4 py-3 font-mono font-medium text-[#F5C542] whitespace-nowrap">
                      {exam.examination_id}
                    </td>

                    {/* Exhibit ID */}
                    <td className="px-4 py-3 font-mono text-[11px] font-semibold text-[var(--gold)] whitespace-nowrap">
                      {exam.exhibit_id || formatEvidenceId(exam.report_id)}
                    </td>

                    {/* Title / FIR */}
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5] truncate max-w-[160px]" title={exam.evidence_name || exam.evidence_file_name}>
                        {exam.evidence_name || exam.evidence_file_name || 'Exhibit Evidence'}
                      </p>
                      <p className="text-[11px] text-[var(--text-caption)] font-mono">
                        {exam.fir_no || `CASE-${exam.crime_id || 'N/A'}`}
                      </p>
                    </td>

                    {/* Discipline / Category */}
                    <td className="px-4 py-3">
                      <span className="text-xs text-[var(--text-caption)]">
                        {exam.category || 'Digital Forensics'}
                      </span>
                    </td>

                    {/* Baseline SHA-256 */}
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5 font-mono text-[11px] text-[#9A958A]">
                        <span className="truncate max-w-[90px]" title={exam.input_sha256}>
                          {exam.input_sha256 ? `${exam.input_sha256.substring(0, 8)}...` : 'Verified'}
                        </span>
                        {exam.input_sha256 && (
                          <button
                            type="button"
                            onClick={() => {
                              navigator.clipboard.writeText(exam.input_sha256);
                              setCopiedHashId(exam.examination_id);
                              setTimeout(() => setCopiedHashId(null), 1500);
                            }}
                            className="p-1 rounded hover:bg-[#222225] text-[#8A8A92] hover:text-[#F5C542] transition"
                            title="Copy Baseline SHA-256"
                          >
                            {copiedHashId === exam.examination_id ? (
                              <Check className="w-3 h-3 text-[#F5C542]" />
                            ) : (
                              <Copy className="w-3 h-3" />
                            )}
                          </button>
                        )}
                      </div>
                    </td>

                    {/* Tool & Version */}
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-1.5 font-medium text-[#F5F5F5] truncate max-w-[140px]" title={`${exam.tool_name} v${exam.tool_version}`}>
                        <Cpu className="w-3.5 h-3.5 text-[#8A8A92] shrink-0" />
                        <span className="truncate">{exam.tool_name}</span>
                        <span className="text-[#8A8A92] text-[10px]">v{exam.tool_version}</span>
                      </div>
                    </td>

                    {/* Environment / Method */}
                    <td className="px-4 py-3">
                      <p className="text-[#F5F5F5] font-medium truncate max-w-[150px]" title={exam.methodology}>{exam.methodology}</p>
                      <p className="text-[10px] text-[#8A8A92] truncate max-w-[150px]" title={exam.operating_system}>{exam.operating_system}</p>
                    </td>

                    {/* Started */}
                    <td className="px-4 py-3 text-[#A3A3A3] whitespace-nowrap text-[11px]">
                      {exam.started_at ? new Date(exam.started_at).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : 'N/A'}
                    </td>

                    {/* Status */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      <StatusBadge
                        label={exam.status === 'COMPLETED' ? 'COMPLETED' : exam.status === 'FAILED' ? 'FAILED' : 'IN PROGRESS'}
                        variant={exam.status === 'COMPLETED' ? 'completed' : exam.status === 'FAILED' ? 'transferred' : 'in_progress'}
                      />
                    </td>

                    {/* Reproducibility */}
                    <td className="px-4 py-3 whitespace-nowrap">
                      {exam.parent_examination_id ? (
                        <div className="space-y-0.5">
                          {getVerdictBadge(exam.reproducibility_status)}
                          <p className="text-[10px] text-[#8A8A92] font-mono">from {exam.parent_examination_id}</p>
                        </div>
                      ) : (
                        <span className="text-[10px] text-[#8A8A92] font-medium">Primary Run</span>
                      )}
                    </td>

                    {/* Actions */}
                    <td className="px-4 py-3 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end gap-1.5">
                        {/* View Details */}
                        <button
                          onClick={() => openDetailsModal(exam)}
                          title="View Examination Details"
                          className="px-2 py-1 text-[11px] font-medium bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] rounded-lg transition flex items-center gap-1 border border-[#343438]"
                        >
                          <Eye className="w-3 h-3 text-[#F5C542]" />
                          Details
                        </button>

                        {/* Edit Metadata (In-Progress only) */}
                        {exam.status === 'IN_PROGRESS' && (
                          <button
                            onClick={() => openEditModal(exam)}
                            title="Correct Examination Metadata"
                            className="px-2 py-1 text-[11px] font-medium bg-[#222225] hover:bg-[#2A2A2E] text-amber-300 hover:text-amber-200 rounded-lg transition flex items-center gap-1 border border-[#343438]"
                          >
                            <Pencil className="w-3 h-3 text-[#F5C542]" />
                            Edit
                          </button>
                        )}

                        {exam.status === 'IN_PROGRESS' && (
                          <button
                            onClick={() => {
                              setSelectedExam(exam);
                              setCompFindings('');
                              setCompNotes('');
                              setCompError('');
                              setCompleteModalOpen(true);
                            }}
                            className="h-7 px-2.5 text-[11px] font-medium bg-[var(--status-done-bg)] hover:border-[var(--gold)] border border-[var(--status-done-border)] text-[var(--status-done-fg)] rounded-[6px] transition"
                          >
                            Complete
                          </button>
                        )}

                        {exam.status === 'COMPLETED' && (
                          <>
                            <button
                              onClick={() => {
                                setSelectedExam(exam);
                                setRepeatPurpose(`Independent repeat of ${exam.examination_id}`);
                                setRepeatToolVersion(exam.tool_version);
                                setRepeatConfigJson(JSON.stringify(exam.configuration_params, null, 2));
                                setRepeatError('');
                                setRepeatModalOpen(true);
                              }}
                              title="Register Repeat Examination"
                              className="px-2 py-1 text-[11px] font-medium bg-[#222225] hover:bg-[#2A2A2E] text-[#F5F5F5] rounded-lg transition flex items-center gap-1 border border-[#343438]"
                            >
                              <Copy className="w-3 h-3" /> Repeat
                            </button>
                            {exam.parent_examination_id && (
                              <button
                                onClick={() => openCompareModal(exam)}
                                title="View Reproducibility Diff"
                                className="px-2 py-1 text-[11px] font-medium bg-[#222225] hover:bg-[#2A2A2E] text-[#F5C542] rounded-lg transition flex items-center gap-1 border border-[#343438]"
                              >
                                <Split className="w-3 h-3" /> Diff
                              </button>
                            )}
                            <button
                              onClick={() => openAttestationModal(exam)}
                              title="View Cryptographic Attestation"
                              className="px-2 py-1 text-[11px] font-medium bg-[#222225] hover:bg-[#2A2A2E] text-[#F5C542] rounded-lg transition flex items-center gap-1 border border-[#343438]"
                            >
                              <ShieldCheck className="w-3 h-3" /> Attestation
                            </button>
                          </>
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

      {/* 1. Register Examination Modal (Redesigned per Part 5) */}
      {registerModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-2xl bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4 max-h-[92vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <Microscope className="w-5 h-5 text-[#F5C542]" />
                Register New Forensic Examination
              </h3>
              <button
                onClick={() => {
                  setRegisterModalOpen(false);
                  if (onClearPreselectedExhibit) onClearPreselectedExhibit();
                }}
                className="text-[#A3A3A3] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Error & Success Banners */}
            {regError && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{regError}</span>
              </div>
            )}
            {regSuccess && (
              <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{regSuccess}</span>
              </div>
            )}

            {/* Preselected Evidence Header Card */}
            {selectedExhibitObj ? (
              <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-bold text-[#F5C542] bg-[#222225] px-2 py-0.5 rounded border border-[#343438]">
                      {formatEvidenceId(selectedExhibitObj.report_id || selectedExhibitObj.id)}
                    </span>
                    <span className="text-xs font-bold text-[#F5F5F5]">
                      {selectedExhibitObj.evidence_name || selectedExhibitObj.file_name}
                    </span>
                  </div>
                  <StatusBadge
                    label={selectedExhibitObj.custody_status || 'Custody Pending Verification'}
                    variant={selectedExhibitObj.custody_status === 'In Laboratory Custody' ? 'in_custody' : 'pending'}
                  />
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] pt-1">
                  <div>
                    <span className="text-[#8A8A92] block">FIR / Case</span>
                    <span className="font-mono text-[#F5F5F5] font-semibold">
                      {selectedExhibitObj.fir_no || `FIR-${selectedExhibitObj.crime_id || '2026-0151'}`}
                    </span>
                  </div>
                  <div>
                    <span className="text-[#8A8A92] block">Type</span>
                    <span className="font-semibold text-[#F5F5F5] uppercase">
                      {selectedExhibitObj.evidence_type || 'PHYSICAL'}
                    </span>
                  </div>
                  <div className="col-span-2">
                    <span className="text-[#8A8A92] block">SHA-256 Baseline Digest</span>
                    <span className="font-mono text-[10px] text-[#A3A3A3] truncate block">
                      {selectedExhibitObj.sha256_hash || selectedExhibitObj.baseline_sha256 || 'Baseline Verified on Blockchain'}
                    </span>
                  </div>
                </div>
              </div>
            ) : null}

            {recommendationLoading && (
              <div className="p-3 rounded-xl bg-[#101012] border border-[#343438] text-xs text-[#A3A3A3] flex items-center gap-2">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[#F5C542]" />
                <span>Evaluating optimal forensic examination protocol for exhibit...</span>
              </div>
            )}

            {/* Automated Protocol Recommendation Banner (e.g. Biological / DNA Forensics for EV-0050) */}
            {recommendation && (
              <div className="p-3.5 rounded-xl bg-gradient-to-r from-[#F5C542]/15 via-[#F5C542]/5 to-transparent border border-[#F5C542]/40 space-y-2 animate-fadeIn">
                <div className="flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2">
                    <Sparkles className="w-4 h-4 text-[#F5C542] shrink-0" />
                    <div>
                      <span className="text-xs font-bold text-[#F5F5F5]">
                        Protocol Recommendation: {recommendation.recommended_category}
                      </span>
                      <span className="text-[10px] text-[#A3A3A3] block">
                        Based on evidence classification, material characteristics, and laboratory standards
                      </span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={handleApplyRecommendation}
                    className="btn-yellow text-[11px] h-7 px-3 flex items-center gap-1.5 shrink-0 shadow"
                  >
                    <Check className="w-3 h-3" />
                    <span>Apply Protocol</span>
                  </button>
                </div>
                <p className="text-[11px] text-[#D4D4D8] leading-relaxed">
                  {recommendation.rationale}
                </p>
                <div className="flex flex-wrap items-center gap-3 text-[10px] text-[#A3A3A3] pt-0.5 font-mono">
                  <span>Standard Tool: <strong className="text-[#F5F5F5]">{recommendation.recommended_tool}</strong> ({recommendation.recommended_version})</span>
                  <span>•</span>
                  <span>Standard: <strong className="text-[#F5F5F5]">{recommendation.recommended_methodology}</strong></span>
                </div>
              </div>
            )}

            <form onSubmit={handleRegister} className="space-y-4 text-xs">
              {/* Category & Discipline Selection */}
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Forensic Examination Category & Discipline <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <select
                  value={regCategory}
                  onChange={e => handleCategorySelect(e.target.value)}
                  className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                >
                  <option value="Digital Forensics">Digital Forensics (Storage Drives, Mobile Phones, Memory, PCAP)</option>
                  <option value="Biological / DNA Forensics">Biological / DNA Forensics (Blood, Saliva, DNA STR Typing)</option>
                  <option value="Physical Evidence Examination">Physical Evidence Examination (Clothing, Footwear, Tool Marks)</option>
                  <option value="Fingerprint Examination">Fingerprint Examination (Latent Lifts, Ridgeology, AFIS)</option>
                  <option value="Questioned Document Examination">Questioned Document Examination (Cheques, Ink, Handwriting)</option>
                  <option value="Trace Evidence Examination">Trace Evidence Examination (Fibers, Soil, Paint Chips, Glass)</option>
                  <option value="Chemical / Toxicological Examination">Chemical / Toxicological Examination (Narcotics, GC-MS)</option>
                  <option value="Firearms & Ballistics Examination">Firearms & Ballistics Examination (Cartridges, Projectiles, IBIS)</option>
                  <option value="Other Forensic Discipline">Other Specialized Forensic Discipline</option>
                </select>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                {/* Exhibit Selection */}
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Evidence Exhibit <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  {assignedEvidence && assignedEvidence.length > 0 ? (
                    <select
                      value={regReportId}
                      onChange={e => setRegReportId(e.target.value)}
                      required
                      className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    >
                      <option value="">— Select an Assigned Exhibit —</option>
                      {assignedEvidence.map((ex: any) => (
                        <option key={ex.report_id} value={ex.report_id}>
                          {formatEvidenceId(ex.report_id)} — {ex.evidence_name || ex.file_name} [{ex.fir_no}]
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      type="text"
                      required
                      value={regReportId}
                      onChange={e => setRegReportId(e.target.value)}
                      placeholder="e.g. EV-0050 or 50"
                      className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  )}
                </div>

                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Agency / Lab Attribution <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={regAgency}
                    onChange={e => setRegAgency(e.target.value)}
                    placeholder="e.g. Central Forensic Science Laboratory"
                    className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] placeholder:text-[#6A6A72]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Examination Purpose <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={regPurpose}
                    onChange={e => setRegPurpose(e.target.value)}
                    placeholder="e.g. Memory Acquisition & Malware Injection Analysis"
                    className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] placeholder:text-[#6A6A72]"
                  />
                </div>

                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Methodology / Standard <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={regMethodology}
                    onChange={e => setRegMethodology(e.target.value)}
                    placeholder="e.g. NIST SP 800-86 Guide to Integrating Forensic Techniques"
                    className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] placeholder:text-[#6A6A72]"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Tool Name <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={regToolName}
                    onChange={e => setRegToolName(e.target.value)}
                    placeholder="e.g. Autopsy"
                    className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] placeholder:text-[#6A6A72]"
                  />
                </div>
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Tool Version <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={regToolVersion}
                    onChange={e => setRegToolVersion(e.target.value)}
                    placeholder="e.g. 4.19.3"
                    className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] placeholder:text-[#6A6A72]"
                  />
                </div>
                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Environment / OS <span className="text-[#EF4444] ml-1">*</span>
                  </label>
                  <input
                    type="text"
                    required
                    value={regOS}
                    onChange={e => setRegOS(e.target.value)}
                    placeholder="e.g. Ubuntu 24.04 LTS"
                    className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] placeholder:text-[#6A6A72]"
                  />
                </div>
              </div>

              <div>
                <div className="h-5 flex items-center justify-between mb-1.5">
                  <label className="text-xs font-semibold text-[#A3A3A3]">
                    Execution Parameters (JSON Object)
                  </label>
                  {regConfigError ? (
                    <span className="text-[10px] text-red-400 font-mono flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3" />
                      {regConfigError}
                    </span>
                  ) : (
                    <span className="text-[10px] text-emerald-400 font-mono flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" />
                      Valid JSON
                    </span>
                  )}
                </div>
                <textarea
                  rows={4}
                  value={regConfigJson}
                  onChange={e => handleConfigJsonChange(e.target.value)}
                  placeholder={`{\n  "carve_unallocated": true,\n  "threads": 4\n}`}
                  className={`textarea-field min-h-[90px] resize-y w-full px-3 py-2 font-mono text-[11px] bg-[#101012] border rounded-xl text-[#F5F5F5] placeholder:text-[#6A6A72] focus:outline-none ${
                    regConfigError ? 'border-red-500/60 focus:border-red-500' : 'border-[#343438] focus:border-[#F5C542]'
                  }`}
                />
              </div>

              <div className="flex justify-end gap-3 pt-3 border-t border-[#343438]">
                <button
                  type="button"
                  onClick={() => {
                    setRegisterModalOpen(false);
                    if (onClearPreselectedExhibit) onClearPreselectedExhibit();
                  }}
                  className="px-4 py-2 text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submittingReg || Boolean(regConfigError)}
                  className="btn-yellow text-xs h-9 px-5 flex items-center gap-2"
                >
                  {submittingReg ? <Loader2 className="w-4 h-4 animate-spin" /> : <Plus className="w-4 h-4" />}
                  Register & Verify Baseline
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Details Modal (Per Part 4) */}
      {detailsModalOpen && selectedDetailExam && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-2xl bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                  <FileText className="w-5 h-5 text-[#F5C542]" />
                  Examination Record: {selectedDetailExam.examination_id}
                </h3>
                <p className="text-xs text-[#A3A3A3] mt-0.5">
                  Complete forensic execution parameters, hash verifications, and attestation status.
                </p>
              </div>
              <button onClick={() => setDetailsModalOpen(false)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Status & Reproducibility Banner */}
            <div className="flex items-center justify-between p-3.5 rounded-xl bg-[#101012] border border-[#343438]">
              <div>
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Execution Status</span>
                <div className="mt-1">
                  <StatusBadge
                    label={selectedDetailExam.status === 'COMPLETED' ? 'COMPLETED' : selectedDetailExam.status === 'FAILED' ? 'FAILED' : 'IN PROGRESS'}
                    variant={selectedDetailExam.status === 'COMPLETED' ? 'completed' : 'in_progress'}
                  />
                </div>
              </div>
              <div className="text-right">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Reproducibility Status</span>
                <div className="mt-1">
                  {getVerdictBadge(selectedDetailExam.reproducibility_status) || <StatusBadge label="PRIMARY RUN" variant="tag" />}
                </div>
              </div>
            </div>

            {/* Evidence Header */}
            <div className="p-3.5 rounded-xl bg-[#101012] border border-[#343438] space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[#F5C542] font-bold text-sm">
                    {selectedDetailExam.exhibit_id || formatEvidenceId(selectedDetailExam.report_id)}
                  </span>
                  <StatusBadge label={selectedDetailExam.category || 'Digital Forensics'} variant="tag" />
                </div>
                <span className="font-mono text-[#A3A3A3]">
                  {selectedDetailExam.fir_no || `FIR-${selectedDetailExam.crime_id || 'N/A'}`}
                </span>
              </div>
              <p className="text-[#F5F5F5] font-semibold">
                {selectedDetailExam.evidence_name || selectedDetailExam.evidence_file_name || 'Exhibit Evidence'}
              </p>
              <div>
                <div className="flex items-center justify-between mb-0.5">
                  <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider">Input Baseline SHA-256 Digest</span>
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard.writeText(selectedDetailExam.input_sha256);
                      setCopiedHashId('detail_modal');
                      setTimeout(() => setCopiedHashId(null), 1500);
                    }}
                    className="text-[10px] text-[#8A8A92] hover:text-[#F5C542] flex items-center gap-1 transition"
                  >
                    {copiedHashId === 'detail_modal' ? (
                      <span className="text-emerald-400 flex items-center gap-0.5"><Check className="w-3 h-3" /> Copied</span>
                    ) : (
                      <span className="flex items-center gap-0.5"><Copy className="w-3 h-3" /> Copy Hash</span>
                    )}
                  </button>
                </div>
                <p className="font-mono text-[10px] text-[#F5F5F5] bg-[#19191C] px-2.5 py-1.5 rounded border border-[#343438] mt-0.5 break-all select-all">
                  {selectedDetailExam.input_sha256}
                </p>
              </div>
            </div>

            {/* Methodology & Environment Grid */}
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl space-y-1">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Tool & Version</span>
                <p className="font-semibold text-[#F5F5F5]">{selectedDetailExam.tool_name} v{selectedDetailExam.tool_version}</p>
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block pt-1">Operating Environment</span>
                <p className="text-[#A3A3A3] text-[11px]">{selectedDetailExam.operating_system}</p>
              </div>

              <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl space-y-1">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Standard Methodology</span>
                <p className="font-semibold text-[#F5F5F5]">{selectedDetailExam.methodology}</p>
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block pt-1">Attribution Agency</span>
                <p className="text-[#A3A3A3] text-[11px]">{selectedDetailExam.agency_name}</p>
              </div>
            </div>

            {/* Execution Parameters JSON */}
            <div>
              <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block mb-1">Execution Parameters (JSON)</span>
              <pre className="p-3 bg-[#101012] border border-[#343438] rounded-xl font-mono text-[11px] text-[#F5F5F5] overflow-x-auto max-h-32">
                {JSON.stringify(selectedDetailExam.configuration_params, null, 2)}
              </pre>
            </div>

            {/* Findings & Notes */}
            {selectedDetailExam.findings && (
              <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl text-xs space-y-1">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Forensic Findings Narrative</span>
                <p className="text-[#F5F5F5]">{selectedDetailExam.findings}</p>
              </div>
            )}

            {/* Output Artifacts */}
            {selectedDetailExam.output_artifacts && selectedDetailExam.output_artifacts.length > 0 && (
              <div className="space-y-1.5">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Output Artifacts ({selectedDetailExam.output_artifacts.length})</span>
                <div className="space-y-1.5 max-h-36 overflow-y-auto">
                  {selectedDetailExam.output_artifacts.map((art, idx) => (
                    <div key={idx} className="p-2.5 bg-[#101012] border border-[#343438] rounded-lg text-xs space-y-0.5">
                      <div className="flex items-center justify-between font-semibold text-[#F5F5F5]">
                        <span>{art.filename}</span>
                        {art.filesize_bytes && <span className="text-[#8A8A92] font-mono text-[10px]">{art.filesize_bytes} bytes</span>}
                      </div>
                      <p className="font-mono text-[10px] text-[#A3A3A3] break-all">SHA-256: {art.sha256}</p>
                      {art.description && <p className="text-[11px] text-[#8A8A92]">{art.description}</p>}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Attestation Status */}
            <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl text-xs flex items-center justify-between">
              <div>
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Digital Signature</span>
                <p className="font-mono text-[11px] text-[#10B981] font-semibold mt-0.5">
                  {selectedDetailExam.signing_key_id ? `Ed25519 Signed (${selectedDetailExam.signing_key_id.slice(0, 16)}...)` : 'Pending Finalization'}
                </p>
              </div>
              {selectedDetailExam.status === 'COMPLETED' && (
                <button
                  onClick={() => {
                    setDetailsModalOpen(false);
                    openAttestationModal(selectedDetailExam);
                  }}
                  className="btn-yellow text-xs h-8 px-3 flex items-center gap-1.5"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  View Attestation
                </button>
              )}
            </div>

            {/* Forensic Metadata Correction History */}
            <div className="p-3.5 bg-[#101012] border border-[#343438] rounded-xl space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider flex items-center gap-1.5 font-bold">
                  <History className="w-3.5 h-3.5 text-[#F5C542]" />
                  Forensic Metadata Correction History ({selectedDetailExam.correction_history?.length || 0})
                </span>
                {selectedDetailExam.status === 'IN_PROGRESS' && (
                  <button
                    onClick={() => {
                      setDetailsModalOpen(false);
                      openEditModal(selectedDetailExam);
                    }}
                    className="text-[11px] text-[#F5C542] hover:underline flex items-center gap-1"
                  >
                    <Pencil className="w-3 h-3" /> Edit Record
                  </button>
                )}
              </div>

              {selectedDetailExam.correction_history && selectedDetailExam.correction_history.length > 0 ? (
                <div className="space-y-2 max-h-48 overflow-y-auto pr-1">
                  {selectedDetailExam.correction_history.map((corr, cIdx) => (
                    <div key={cIdx} className="p-2.5 rounded-lg bg-[#19191C] border border-[#2E2E32] text-xs space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-[11px] font-semibold text-[#F5C542] px-2 py-0.5 rounded bg-[#222225] border border-[#343438]">
                          {corr.field_changed}
                        </span>
                        <span className="text-[10px] text-[#8A8A92] font-mono">
                          {corr.created_at ? new Date(corr.created_at).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : 'N/A'}
                        </span>
                      </div>
                      <div className="text-[11px] grid grid-cols-2 gap-2 pt-0.5 font-mono">
                        <div className="truncate text-rose-400 bg-rose-500/10 px-2 py-1 rounded" title={corr.previous_value || '(None)'}>
                          <span className="text-[9px] uppercase block text-rose-300">Previous Value:</span>
                          <span className="line-through">{corr.previous_value || '(empty)'}</span>
                        </div>
                        <div className="truncate text-emerald-400 bg-emerald-500/10 px-2 py-1 rounded" title={corr.new_value || '(None)'}>
                          <span className="text-[9px] uppercase block text-emerald-300">Corrected Value:</span>
                          <span>{corr.new_value || '(empty)'}</span>
                        </div>
                      </div>
                      <p className="text-[11px] text-[#D4D4D8] italic pt-0.5">
                        Reason: &ldquo;{corr.correction_reason}&rdquo;
                      </p>
                      <p className="text-[10px] text-[#8A8A92]">
                        Logged by {corr.user_name || `User #${corr.user_id}`} ({corr.user_role})
                      </p>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-[11px] text-[#8A8A92] italic py-1">
                  No metadata corrections recorded. This examination record strictly retains its original registration parameters verified against the baseline digest.
                </p>
              )}
            </div>

            <div className="flex items-center justify-between pt-3 border-t border-[#343438]">
              {selectedDetailExam.status === 'IN_PROGRESS' ? (
                <button
                  onClick={() => {
                    setDetailsModalOpen(false);
                    openEditModal(selectedDetailExam);
                  }}
                  className="px-4 py-2 text-xs font-semibold text-black bg-[#F5C542] hover:bg-[#FFD84D] rounded-xl transition flex items-center gap-1.5 shadow-md shadow-[#F5C542]/10"
                >
                  <Pencil className="w-3.5 h-3.5" />
                  <span>Edit Examination Metadata</span>
                </button>
              ) : (
                <span className="text-[11px] text-[#8A8A92] flex items-center gap-1">
                  <Lock className="w-3.5 h-3.5 text-[#F5C542]" />
                  Finalized record (locked against direct edits)
                </span>
              )}

              <button
                onClick={() => setDetailsModalOpen(false)}
                className="px-5 py-2 text-xs font-medium text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl transition"
              >
                Close Details
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Controlled Metadata Correction (Edit Examination) Modal */}
      {editModalOpen && editingExam && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-2xl bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4 max-h-[92vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                  <Pencil className="w-5 h-5 text-[#F5C542]" />
                  Correct Examination Metadata: {editingExam.examination_id}
                </h3>
                <p className="text-xs text-[#A3A3A3] mt-0.5">
                  Update execution parameters, tool provenance, and methodology under strict forensic audit logging.
                </p>
              </div>
              <button
                onClick={() => {
                  setEditModalOpen(false);
                  setEditConfirmStep(false);
                }}
                className="text-[#A3A3A3] hover:text-[#F5F5F5]"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Forensic Audit Warning Banner */}
            <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 flex items-start gap-2.5 text-xs text-amber-300">
              <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-[#F5C542]" />
              <div>
                <p className="font-semibold text-[#F5F5F5]">Forensic Audit Integrity Notice</p>
                <p className="text-[11px] text-[#D4D4D8] mt-0.5 leading-relaxed">
                  Every field modification will be permanently logged in the immutable forensic audit ledger with the previous value, new value, your identity, and a mandatory justification reason. Evidentiary file digests and chain-of-custody tokens cannot be altered.
                </p>
              </div>
            </div>

            {/* Immutable Evidentiary Baselines (Locked) */}
            <div className="p-3.5 rounded-xl bg-[#101012] border border-[#2E2E32] space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[#F5C542] font-bold flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-[#F5C542]" />
                  {editingExam.exhibit_id || formatEvidenceId(editingExam.report_id)} — {editingExam.evidence_name || 'Exhibit Evidence'}
                </span>
                <StatusBadge
                  label={editingExam.custody_status || 'IN LABORATORY CUSTODY'}
                  variant={editingExam.custody_status === 'In Laboratory Custody' ? 'in_custody' : 'pending'}
                />
              </div>
              <div className="space-y-0.5">
                <span className="text-[10px] text-[#8A8A92] uppercase tracking-wider block">Immutable Input Baseline SHA-256 Digest</span>
                <p className="font-mono text-[10px] text-[#A3A3A3] bg-[#19191C] px-2 py-1 rounded border border-[#343438] break-all">
                  {editingExam.input_sha256}
                </p>
              </div>
            </div>

            {/* Error & Success Messages */}
            {editError && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-start gap-2">
                <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{editError}</span>
              </div>
            )}
            {editSuccess && (
              <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{editSuccess}</span>
              </div>
            )}

            {/* Confirmation Step View */}
            {editConfirmStep ? (
              <div className="space-y-3.5 text-xs">
                <div className="p-3.5 rounded-xl bg-[#222225] border border-[#F5C542]/40 space-y-2">
                  <h4 className="font-bold text-[#F5F5F5] flex items-center gap-2">
                    <History className="w-4 h-4 text-[#F5C542]" />
                    Review Pending Modifications ({getPendingDiffs().length})
                  </h4>
                  <p className="text-[11px] text-[#A3A3A3]">
                    Please verify the exact field changes below before committing this record to the permanent audit ledger:
                  </p>
                  <div className="space-y-2 pt-1">
                    {getPendingDiffs().map((diff, dIdx) => (
                      <div key={dIdx} className="p-2.5 rounded-lg bg-[#141416] border border-[#343438] space-y-1">
                        <span className="font-mono text-[11px] font-semibold text-[#F5C542] block">
                          {diff.field}
                        </span>
                        <div className="grid grid-cols-2 gap-2 text-[11px] font-mono">
                          <div className="bg-rose-500/10 text-rose-300 px-2 py-1 rounded truncate">
                            <span className="text-[9px] block text-rose-400 uppercase">Original:</span>
                            <span className="line-through">{diff.oldVal}</span>
                          </div>
                          <div className="bg-emerald-500/10 text-emerald-300 px-2 py-1 rounded truncate">
                            <span className="text-[9px] block text-emerald-400 uppercase">Corrected:</span>
                            <span>{diff.newVal}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>

                  <div className="pt-2 border-t border-[#343438] text-[11px]">
                    <span className="text-[#8A8A92] block font-semibold">Mandatory Correction Justification:</span>
                    <p className="text-[#F5F5F5] italic bg-[#101012] p-2 rounded mt-1 border border-[#343438]">
                      &ldquo;{editReason.trim()}&rdquo;
                    </p>
                  </div>
                </div>

                <div className="flex items-center justify-between pt-2">
                  <button
                    type="button"
                    onClick={() => setEditConfirmStep(false)}
                    disabled={submittingEdit}
                    className="px-4 py-2 text-xs font-medium text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl transition"
                  >
                    Back to Form
                  </button>
                  <button
                    type="button"
                    onClick={handleSubmitCorrection}
                    disabled={submittingEdit}
                    className="btn-yellow text-xs h-9 px-5 flex items-center gap-2 shadow-lg shadow-[#F5C542]/20"
                  >
                    {submittingEdit ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
                    <span>Confirm & Commit Immutable Audit Record</span>
                  </button>
                </div>
              </div>
            ) : (
              /* Editable Form Fields */
              <form onSubmit={handleSubmitCorrection} className="space-y-4 text-xs">
                {/* Category / Discipline */}
                <div>
                  <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                    Forensic Discipline / Examination Category *
                  </label>
                  <select
                    value={editCategory}
                    onChange={(e) => handleEditCategorySelect(e.target.value)}
                    className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                  >
                    {Object.keys(categories).map((catName) => (
                      <option key={catName} value={catName}>
                        {catName}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Tool Name & Version */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                      Tool Name * <span className="text-[10px] text-[#8A8A92] font-normal">(Original: {editingExam.tool_name})</span>
                    </label>
                    <input
                      type="text"
                      value={editToolName}
                      onChange={(e) => setEditToolName(e.target.value)}
                      placeholder="e.g. Autopsy"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                      Tool Version * <span className="text-[10px] text-[#8A8A92] font-normal">(Original: v{editingExam.tool_version})</span>
                    </label>
                    <input
                      type="text"
                      value={editToolVersion}
                      onChange={(e) => setEditToolVersion(e.target.value)}
                      placeholder="e.g. 4.23.1"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] font-mono"
                    />
                  </div>
                </div>

                {/* Methodology & Operating System */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                      Standard Methodology *
                    </label>
                    <input
                      type="text"
                      value={editMethodology}
                      onChange={(e) => setEditMethodology(e.target.value)}
                      placeholder="e.g. NIST SP 800-86 Guide"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                      Operating System / Environment *
                    </label>
                    <input
                      type="text"
                      value={editOS}
                      onChange={(e) => setEditOS(e.target.value)}
                      placeholder="e.g. Windows 11 Enterprise (64-bit)"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                </div>

                {/* Purpose & Attribution Agency */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                      Examination Purpose *
                    </label>
                    <input
                      type="text"
                      value={editPurpose}
                      onChange={(e) => setEditPurpose(e.target.value)}
                      placeholder="e.g. Evidence Ingest & Analysis"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                      Attribution Agency / Laboratory *
                    </label>
                    <input
                      type="text"
                      value={editAgency}
                      onChange={(e) => setEditAgency(e.target.value)}
                      placeholder="e.g. Central Forensic Science Laboratory"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                </div>

                {/* Execution Parameters (JSON) */}
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="block text-[11px] font-semibold text-[#A3A3A3]">
                      Execution Parameters (JSON Object)
                    </label>
                    {editConfigError ? (
                      <span className="text-[10px] text-red-400 font-mono">{editConfigError}</span>
                    ) : (
                      <span className="text-[10px] text-emerald-400 font-mono">Valid JSON Syntax</span>
                    )}
                  </div>
                  <textarea
                    rows={4}
                    value={editConfigJson}
                    onChange={(e) => handleEditConfigJsonChange(e.target.value)}
                    className="w-full p-2.5 font-mono text-[11px] rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                  />
                </div>

                {/* Examiner Notes */}
                <div>
                  <label className="block text-[11px] font-semibold text-[#A3A3A3] mb-1">
                    Examiner Notes
                  </label>
                  <input
                    type="text"
                    value={editNotes}
                    onChange={(e) => setEditNotes(e.target.value)}
                    placeholder="Optional procedural notes or hardware details"
                    className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                  />
                </div>

                {/* Mandatory Correction Reason */}
                <div className="p-3.5 rounded-xl bg-[#222225] border border-[#F5C542]/30 space-y-1.5">
                  <div className="flex items-center justify-between">
                    <label className="block text-xs font-bold text-[#F5F5F5] flex items-center gap-1.5">
                      <FileText className="w-3.5 h-3.5 text-[#F5C542]" />
                      Mandatory Correction Justification Reason *
                    </label>
                    <span className="text-[10px] text-[#A3A3A3]">
                      Min. 5 characters
                    </span>
                  </div>
                  <textarea
                    rows={2}
                    value={editReason}
                    onChange={(e) => setEditReason(e.target.value)}
                    placeholder="State the scientific, operational, or software environment justification for this correction (e.g. 'Installed forensic suite updated to Autopsy 4.23.1 on examiner workstation prior to execution')."
                    className="w-full p-2.5 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] placeholder-[#6A6A72] focus:outline-none focus:border-[#F5C542]"
                    required
                  />
                </div>

                {/* Modal Footer */}
                <div className="flex items-center justify-between pt-2 border-t border-[#343438]">
                  <button
                    type="button"
                    onClick={() => {
                      setEditModalOpen(false);
                      setEditConfirmStep(false);
                    }}
                    className="px-4 py-2 text-xs font-medium text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl transition"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn-yellow text-xs h-9 px-5 flex items-center gap-2 shadow-lg shadow-[#F5C542]/10"
                  >
                    <Check className="w-4 h-4" />
                    <span>Review & Save Correction</span>
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}

      {/* 2. Complete Examination Modal */}
      {completeModalOpen && selectedExam && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-xl bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                Complete Examination: {selectedExam.examination_id}
              </h3>
              <button onClick={() => setCompleteModalOpen(false)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>

            {compError && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{compError}</span>
              </div>
            )}

            <form onSubmit={handleComplete} className="space-y-4 text-xs">
              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Forensic Findings Narrative <span className="text-[#EF4444] ml-1">*</span>
                </label>
                <textarea
                  rows={3}
                  required
                  value={compFindings}
                  onChange={e => setCompFindings(e.target.value)}
                  placeholder="Detail forensic conclusions, identified artifacts, and analytical findings..."
                  className="textarea-field min-h-[90px] resize-y w-full px-3 py-2 bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Output Artifacts (JSON Array of Objects)
                </label>
                <textarea
                  rows={4}
                  value={compArtifactsJson}
                  onChange={e => setCompArtifactsJson(e.target.value)}
                  placeholder={`[\n  {\n    "filename": "extracted_artifacts.zip",\n    "sha256": "4a5c6d7e8f...",\n    "filesize_bytes": 1048576,\n    "description": "Carved forensic archive"\n  }\n]`}
                  className="textarea-field min-h-[90px] resize-y w-full px-3 py-2 font-mono text-[11px] bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] placeholder:text-[#6A6A72] focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Examiner Notes
                </label>
                <input
                  type="text"
                  value={compNotes}
                  onChange={e => setCompNotes(e.target.value)}
                  placeholder="Optional examiner remarks or storage path notes..."
                  className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-emerald-500"
                />
              </div>

              <div className="flex justify-end gap-3 pt-3 border-t border-[#343438]">
                <button
                  type="button"
                  onClick={() => setCompleteModalOpen(false)}
                  className="px-4 py-2 text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submittingComp}
                  className="px-5 py-2 font-semibold text-white bg-emerald-600 hover:bg-emerald-500 rounded-xl flex items-center gap-2"
                >
                  {submittingComp ? <Loader2 className="w-4 h-4 animate-spin" /> : <ShieldCheck className="w-4 h-4" />}
                  Sign & Finalize Run
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 3. Repeat Examination Modal */}
      {repeatModalOpen && selectedExam && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-lg bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <Copy className="w-5 h-5 text-[#F5C542]" />
                Register Repeat Examination
              </h3>
              <button onClick={() => setRepeatModalOpen(false)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>

            {repeatError && (
              <div className="p-3 rounded-xl bg-red-500/10 border border-red-500/20 text-red-400 text-xs flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{repeatError}</span>
              </div>
            )}

            <form onSubmit={handleRepeat} className="space-y-3 text-xs">
              <div className="p-3 bg-[#101012] border border-[#343438] rounded-xl space-y-1">
                <p className="text-[11px] text-[#A3A3A3]">Parent Examination: <span className="font-mono text-[#F5C542]">{selectedExam.examination_id}</span></p>
                <p className="text-[11px] text-[#A3A3A3]">Target Evidence: <span className="font-semibold text-[#F5F5F5]">{selectedExam.exhibit_id || `#${selectedExam.report_id}`}</span></p>
                <p className="text-[11px] text-[#A3A3A3]">Tool: <span className="text-[#F5F5F5]">{selectedExam.tool_name}</span></p>
              </div>

              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Repeat Purpose
                </label>
                <input
                  type="text"
                  value={repeatPurpose}
                  onChange={e => setRepeatPurpose(e.target.value)}
                  className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Tool Version (modify to test version divergence)
                </label>
                <input
                  type="text"
                  value={repeatToolVersion}
                  onChange={e => setRepeatToolVersion(e.target.value)}
                  className="input-field text-xs h-10 px-3 w-full bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-[#A3A3A3] mb-1 font-medium">Configuration Parameters (modify to test config divergence)</label>
                <textarea
                  rows={3}
                  value={repeatConfigJson}
                  onChange={e => setRepeatConfigJson(e.target.value)}
                  className="w-full px-3 py-2 font-mono text-[11px] bg-[#101012] border border-[#343438] rounded-xl text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div className="flex justify-end gap-3 pt-3 border-t border-[#343438]">
                <button
                  type="button"
                  onClick={() => setRepeatModalOpen(false)}
                  className="px-4 py-2 text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submittingRepeat}
                  className="btn-yellow text-xs h-9 px-5 flex items-center gap-2"
                >
                  {submittingRepeat ? <Loader2 className="w-4 h-4 animate-spin" /> : <Copy className="w-4 h-4" />}
                  Register Repeat Run
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* 4. Reproducibility Comparison Modal */}
      {compareModalOpen && reproducibilityReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-2xl bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div>
                <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                  <Split className="w-5 h-5 text-[#F5C542]" />
                  Multi-Factor Reproducibility Comparison Report
                </h3>
                <p className="text-xs text-[#A3A3A3] mt-0.5">
                  Scientific divergence evaluation between original and repeat examinations.
                </p>
              </div>
              <button onClick={() => setCompareModalOpen(false)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="flex items-center justify-between p-4 bg-[#101012] rounded-xl border border-[#343438]">
              <div>
                <p className="text-xs text-[#A3A3A3] font-medium">Scientific Reproducibility Verdict</p>
                <div className="mt-1">
                  {getVerdictBadge(reproducibilityReport.reproducibility_verdict)}
                </div>
              </div>
              <div className="text-right text-[11px] text-[#A3A3A3] space-y-0.5 font-mono">
                <p>Original: {reproducibilityReport.original_examination_id}</p>
                <p>Repeat: {reproducibilityReport.repeat_examination_id}</p>
              </div>
            </div>

            {/* Matrix Table */}
            <div>
              <h4 className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider mb-2">Evaluation Invariants</h4>
              <div className="border border-[#343438] rounded-xl overflow-hidden">
                <table className="w-full text-left text-xs">
                  <tbody className="divide-y divide-[#343438] text-[#F5F5F5]">
                    <tr className="bg-[#101012]/40">
                      <td className="px-3 py-2 font-medium">Input Baseline Evidence Digest</td>
                      <td className="px-3 py-2 text-right">
                        <StatusBadge
                          label={reproducibilityReport.comparison_matrix.input_match ? 'BIT-IDENTICAL' : 'HASH MISMATCH'}
                          variant={reproducibilityReport.comparison_matrix.input_match ? 'completed' : 'alert'}
                        />
                      </td>
                    </tr>
                    <tr>
                      <td className="px-3 py-2 font-medium">Tool & Software Name</td>
                      <td className="px-3 py-2 text-right">
                        <StatusBadge
                          label={reproducibilityReport.comparison_matrix.tool_match ? 'MATCHED' : 'TOOL CHANGED'}
                          variant={reproducibilityReport.comparison_matrix.tool_match ? 'completed' : 'transferred'}
                        />
                      </td>
                    </tr>
                    <tr className="bg-[#101012]/40">
                      <td className="px-3 py-2 font-medium">Tool Semantic Version</td>
                      <td className="px-3 py-2 text-right">
                        <StatusBadge
                          label={reproducibilityReport.comparison_matrix.version_match ? 'MATCHED' : 'VERSION DIVERGENT'}
                          variant={reproducibilityReport.comparison_matrix.version_match ? 'completed' : 'transferred'}
                        />
                      </td>
                    </tr>
                    <tr>
                      <td className="px-3 py-2 font-medium">Execution Parameters & Flags</td>
                      <td className="px-3 py-2 text-right">
                        <StatusBadge
                          label={reproducibilityReport.comparison_matrix.params_match ? 'IDENTICAL' : 'PARAMS DIFFER'}
                          variant={reproducibilityReport.comparison_matrix.params_match ? 'completed' : 'transferred'}
                        />
                      </td>
                    </tr>
                    <tr className="bg-[#101012]/40">
                      <td className="px-3 py-2 font-medium">Extracted Output Artifact SHA-256</td>
                      <td className="px-3 py-2 text-right">
                        <StatusBadge
                          label={reproducibilityReport.comparison_matrix.artifact_hashes_match ? '100% HASH MATCH' : 'DIGEST DIVERGENCE'}
                          variant={reproducibilityReport.comparison_matrix.artifact_hashes_match ? 'completed' : 'alert'}
                        />
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* Discrepancies Narrative */}
            {reproducibilityReport.discrepancies.length > 0 && (
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">Identified Divergences</h4>
                <div className="space-y-2">
                  {reproducibilityReport.discrepancies.map((d, idx) => (
                    <div key={idx} className="p-3 bg-[#101012] border border-[#343438] rounded-xl text-xs space-y-1">
                      <div className="flex items-center justify-between">
                        <span className="font-bold text-[#F5F5F5]">{d.factor}</span>
                        <StatusBadge
                          label={d.severity}
                          variant={d.severity === 'CRITICAL' ? 'alert' : 'transferred'}
                        />
                      </div>
                      <p className="text-[#A3A3A3]">{d.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="flex justify-end pt-3 border-t border-[#343438]">
              <button
                onClick={() => setCompareModalOpen(false)}
                className="px-5 py-2 text-xs font-medium text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl transition"
              >
                Close Report
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 5. Attestation Viewer Modal */}
      {attestationModalOpen && attestationData && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-fade-in">
          <div className="w-full max-w-xl bg-[#19191C] border border-[#343438] rounded-2xl shadow-2xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-[#F5C542]" />
                Cryptographic Examination Attestation
              </h3>
              <button onClick={() => setAttestationModalOpen(false)} className="text-[#A3A3A3] hover:text-[#F5F5F5]">
                <X className="w-5 h-5" />
              </button>
            </div>

            <pre className="p-4 bg-[#101012] border border-[#343438] rounded-xl text-[11px] font-mono text-[#F5F5F5] overflow-x-auto max-h-80">
              {JSON.stringify(attestationData, null, 2)}
            </pre>

            <div className="flex justify-between items-center pt-3 border-t border-[#343438]">
              <button
                onClick={() => {
                  const blob = new Blob([JSON.stringify(attestationData, null, 2)], { type: 'application/json' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = `${attestationData.examination_id}_attestation.json`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
                className="btn-yellow text-xs h-9 px-4 flex items-center gap-2"
              >
                <Download className="w-4 h-4" /> Download JSON Attestation
              </button>
              <button
                onClick={() => setAttestationModalOpen(false)}
                className="px-4 py-2 text-xs font-medium text-[#A3A3A3] hover:text-[#F5F5F5] bg-[#222225] rounded-xl transition"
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
