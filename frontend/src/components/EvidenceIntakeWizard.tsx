import React, { useState, useEffect, useRef } from 'react';
import type { FormEvent, DragEvent } from 'react';
import axios from 'axios';
import {
  FolderPlus,
  HardDrive,
  Calendar,
  UploadCloud,
  Building2,
  CheckCircle2,
  AlertCircle,
  Copy,
  Check,
  ArrowRight,
  ArrowLeft,
  FileText,
  Layers,
  ShieldCheck,
  RotateCcw,
  Lock,
  Dna,
  Fingerprint,
  FlaskConical,
  Crosshair,
  FileSpreadsheet,
  Package,
  Loader2
} from 'lucide-react';
import { getAuthHeaders, getAuthUser } from '../utils/auth';
import StatusBadge from './lab/StatusBadge';

interface EvidenceIntakeWizardProps {
  onSuccess?: (exhibit: any) => void;
  onViewAssigned?: () => void;
}

export const EVIDENCE_CATEGORIES = [
  { id: 'Digital Evidence', label: 'Digital Evidence', icon: HardDrive, desc: 'Storage drives, phones, laptops, memory cards, PCAP dumps' },
  { id: 'Biological Evidence', label: 'Biological Evidence', icon: Dna, desc: 'Blood stains, saliva, DNA swabs, tissue, physiological fluids' },
  { id: 'Physical Evidence', label: 'Physical Evidence', icon: Package, desc: 'Clothing, personal effects, tools, vehicular debris' },
  { id: 'Documents', label: 'Documents', icon: FileSpreadsheet, desc: 'Questioned documents, cheques, currency, handwriting samples' },
  { id: 'Fingerprints', label: 'Fingerprints', icon: Fingerprint, desc: 'Latent lifts, patent impressions, inked fingerprint cards' },
  { id: 'Trace Evidence', label: 'Trace Evidence', icon: Layers, desc: 'Fibers, paint chips, glass fragments, soil, gunshot residue' },
  { id: 'Chemical Evidence', label: 'Chemical Evidence', icon: FlaskConical, desc: 'Narcotics, toxic substances, chemical compounds, flammables' },
  { id: 'Firearms / Ballistics Evidence', label: 'Firearms / Ballistics Evidence', icon: Crosshair, desc: 'Weapons, fired projectiles, cartridge casings, bullet fragments' },
  { id: 'Other', label: 'Other', icon: FileText, desc: 'Specialized or composite forensic exhibits' }
];

export const EvidenceIntakeWizard: React.FC<EvidenceIntakeWizardProps> = ({
  onSuccess,
  onViewAssigned
}) => {
  const [currentStep, setCurrentStep] = useState<number>(1);
  const user = getAuthUser();

  // Reference data from backend
  const [existingCases, setExistingCases] = useState<any[]>([]);
  const [recipients, setRecipients] = useState<{ labs: any[]; stations: any[] }>({ labs: [], stations: [] });
  const [loadingPrereqs, setLoadingPrereqs] = useState(true);

  // Step 1: Case & Investigation Information
  const [caseMode, setCaseMode] = useState<'existing' | 'new'>('existing');
  const [selectedCaseId, setSelectedCaseId] = useState<string>('');
  const [firNo, setFirNo] = useState<string>('');
  const [crimeType, setCrimeType] = useState<string>('');
  const [investigatingOfficer, setInvestigatingOfficer] = useState<string>('');
  const [policeStation, setPoliceStation] = useState<string>('');
  const [caseDescription, setCaseDescription] = useState<string>('');
  const [caseRefNo, setCaseRefNo] = useState<string>('');
  const [firChecking, setFirChecking] = useState<boolean>(false);
  const [firError, setFirError] = useState<string | null>(null);

  // Step 2: Evidence Information & Categorization
  const [evidenceName, setEvidenceName] = useState<string>('');
  const [category, setCategory] = useState<string>('Biological Evidence');
  const [evidenceType, setEvidenceType] = useState<'digital' | 'physical'>('physical');
  const [condition, setCondition] = useState<string>('Sealed & Intact');
  const [evidenceDescription, setEvidenceDescription] = useState<string>('');

  // Category-specific hardware & biological fields
  const [manufacturer, setManufacturer] = useState<string>('');
  const [model, setModel] = useState<string>('');
  const [serialNo, setSerialNo] = useState<string>('');
  const [imei, setImei] = useState<string>('');
  const [biologicalSource, setBiologicalSource] = useState<string>('');
  const [preservationMethod, setPreservationMethod] = useState<string>('');
  const [caliberGauge, setCaliberGauge] = useState<string>('');

  // Step 3: Collection Information
  const [collectionDate, setCollectionDate] = useState<string>(new Date().toISOString().split('T')[0]);
  const [collectionTime, setCollectionTime] = useState<string>(
    new Date().toTimeString().slice(0, 5)
  );
  const [seizureLocation, setSeizureLocation] = useState<string>('');
  const [collectedBy, setCollectedBy] = useState<string>(user?.username || 'Forensic Examiner');
  const [seizedFrom, setSeizedFrom] = useState<string>('');
  const [collectionMethod, setCollectionMethod] = useState<string>('');
  const [witnessInfo, setWitnessInfo] = useState<string>('');
  const [additionalNotes, setAdditionalNotes] = useState<string>('');

  // Step 4: Evidence Upload & Cryptographic Baseline
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState<boolean>(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Step 5: Laboratory Assignment & Custody Federation
  const [assignmentMode, setAssignmentMode] = useState<'retain' | 'transfer'>('retain');
  const [destinationLabId, setDestinationLabId] = useState<string>('');
  const [transferNotes, setTransferNotes] = useState<string>('');

  // Step 6: Confirmation Check & Registration Receipt
  const [certifyChainOfCustody, setCertifyChainOfCustody] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [formError, setFormError] = useState<string | null>(null);
  const [registeredExhibit, setRegisteredExhibit] = useState<any | null>(null);
  const [copiedHash, setCopiedHash] = useState<boolean>(false);

  // Fetch initial active cases and recipient facilities
  useEffect(() => {
    let isMounted = true;
    const fetchPrereqs = async () => {
      setLoadingPrereqs(true);
      try {
        const headers = getAuthHeaders();
        const [casesRes, recipRes] = await Promise.all([
          axios.get('/api/lab/cases', { headers }).catch(() => ({ data: { cases: [] } })),
          axios.get('/api/evidence/recipients', { headers }).catch(() => ({ data: { labs: [], stations: [] } }))
        ]);

        if (isMounted) {
          const list = casesRes.data?.cases || [];
          setExistingCases(list);
          if (list.length > 0) {
            setCaseMode('existing');
            const first = list[0];
            setSelectedCaseId(String(first.crime_id));
            setFirNo(first.fir_no || '');
            setCrimeType(first.crime_type || '');
            setInvestigatingOfficer(first.investigating_officer || 'Inspector R. Sharma');
            setPoliceStation(first.police_station || 'Central Investigation Station');
            setCaseRefNo(first.case_ref_no || (first.fir_no ? `GD-${first.fir_no.replace(/^FIR-/, '')}` : 'GD-2026-0151'));
            if (first.description) setCaseDescription(first.description);
            if (first.venue_city) setSeizureLocation(first.venue_city);
          } else {
            setCaseMode('new');
            setSelectedCaseId('');
            setFirNo('');
            setCrimeType('');
            setInvestigatingOfficer(user?.username ? `Officer ${user.username}` : '');
            setPoliceStation('');
            setCaseRefNo('');
            setCaseDescription('');
          }
          const labs = recipRes.data?.labs || [];
          setRecipients({
            labs,
            stations: recipRes.data?.stations || []
          });
          if (labs.length > 0) {
            setDestinationLabId(String(labs[0].lab_id));
          }
        }
      } catch (err) {
        console.error('Failed to load intake prerequisites', err);
      } finally {
        if (isMounted) setLoadingPrereqs(false);
      }
    };
    fetchPrereqs();
    return () => {
      isMounted = false;
    };
  }, []);

  // Handle case selection in 'existing' mode
  const handleCaseSelect = (crimeId: string) => {
    setSelectedCaseId(crimeId);
    setFirError(null);
    const found = existingCases.find((c) => String(c.crime_id) === crimeId);
    if (found) {
      setFirNo(found.fir_no || '');
      setCrimeType(found.crime_type || '');
      setCaseDescription(found.description || '');
      setInvestigatingOfficer(found.investigating_officer || 'Inspector R. Sharma');
      setPoliceStation(found.police_station || 'Central Investigation Station');
      setCaseRefNo(found.case_ref_no || (found.fir_no ? `GD-${found.fir_no.replace(/^FIR-/, '')}` : 'GD-2026-0151'));
      if (found.venue_city) setSeizureLocation(found.venue_city);
    }
  };

  // Switch to New FIR mode with fresh clean inputs
  const handleSwitchToNewCase = () => {
    setCaseMode('new');
    setSelectedCaseId('');
    setFirNo('');
    setCrimeType('');
    setInvestigatingOfficer(user?.username ? `Officer ${user.username}` : '');
    setPoliceStation('');
    setCaseRefNo('');
    setCaseDescription('');
    setFirError(null);
  };

  // Switch to Existing Case mode with first case
  const handleSwitchToExistingCase = () => {
    setCaseMode('existing');
    setFirError(null);
    if (existingCases.length > 0) {
      const target = existingCases.find(c => String(c.crime_id) === selectedCaseId) || existingCases[0];
      setSelectedCaseId(String(target.crime_id));
      setFirNo(target.fir_no || '');
      setCrimeType(target.crime_type || '');
      setInvestigatingOfficer(target.investigating_officer || 'Inspector R. Sharma');
      setPoliceStation(target.police_station || 'Central Investigation Station');
      setCaseRefNo(target.case_ref_no || (target.fir_no ? `GD-${target.fir_no.replace(/^FIR-/, '')}` : 'GD-2026-0151'));
      setCaseDescription(target.description || '');
      if (target.venue_city) setSeizureLocation(target.venue_city);
    }
  };

  // Check FIR uniqueness when typing in new mode
  const handleFirChange = async (val: string) => {
    const formatted = val.toUpperCase();
    setFirNo(formatted);
    setFirError(null);

    if (caseMode === 'new' && formatted.length >= 4) {
      setFirChecking(true);
      try {
        const headers = getAuthHeaders();
        const res = await axios.get(`/api/lab/cases/check-fir?fir_no=${encodeURIComponent(formatted)}`, { headers });
        if (res.data?.exists) {
          setFirError(`Duplicate Alert: ${res.data.message}. Please select "Select Active Case" to associate with this case.`);
        } else {
          setFirError(null);
        }
      } catch {
        // ignore network error in live check
      } finally {
        setFirChecking(false);
      }
    }
  };

  // Automatically update evidenceType when category changes
  const handleCategoryChange = (newCat: string) => {
    setCategory(newCat);
    if (newCat === 'Digital Evidence') {
      setEvidenceType('digital');
    } else {
      setEvidenceType('physical');
    }
  };

  // Step Navigation & Validation
  const validateCurrentStep = (): boolean => {
    setFormError(null);

    if (currentStep === 1) {
      if (!firNo.trim()) {
        setFormError('FIR / Case ID is mandatory.');
        return false;
      }
      if (!crimeType.trim()) {
        setFormError('Case Title / Crime Classification is mandatory.');
        return false;
      }
      if (firError) {
        setFormError(firError);
        return false;
      }
      return true;
    }

    if (currentStep === 2) {
      if (!evidenceName.trim()) {
        setFormError('Evidence Title / Label is mandatory.');
        return false;
      }
      if (!category) {
        setFormError('Please select an evidence classification category.');
        return false;
      }
      return true;
    }

    if (currentStep === 3) {
      if (!collectionDate) {
        setFormError('Collection Date is mandatory.');
        return false;
      }
      if (!seizureLocation.trim()) {
        setFormError('Seizure Location / Scene is mandatory.');
        return false;
      }
      if (!collectedBy.trim()) {
        setFormError('Collecting Officer / Examiner is mandatory.');
        return false;
      }
      return true;
    }

    if (currentStep === 4) {
      if (evidenceType === 'digital' && !uploadFile) {
        setFormError('Digital evidence requires uploading an exhibit binary file (.dd, .raw, .e01, .bin, .img, .pcap, etc.) to establish the cryptographic baseline.');
        return false;
      }
      return true;
    }

    if (currentStep === 5) {
      if (assignmentMode === 'transfer' && !destinationLabId) {
        setFormError('Please select a designated destination facility for transfer.');
        return false;
      }
      return true;
    }

    return true;
  };

  const handleNext = () => {
    if (validateCurrentStep()) {
      setCurrentStep((prev) => Math.min(prev + 1, 6));
    }
  };

  const handleBack = () => {
    setFormError(null);
    setCurrentStep((prev) => Math.max(prev - 1, 1));
  };

  // Drag and drop handlers
  const handleDrag = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    if (e.type === 'dragenter' || e.type === 'dragover') {
      setDragActive(true);
    } else if (e.type === 'dragleave') {
      setDragActive(false);
    }
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      setUploadFile(e.dataTransfer.files[0]);
      setFormError(null);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      setUploadFile(e.target.files[0]);
      setFormError(null);
    }
  };

  // Final Submission on Step 6
  const handleFinalSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!certifyChainOfCustody) {
      setFormError('You must certify statutory chain of custody compliance before submitting.');
      return;
    }

    setSubmitting(true);
    setFormError(null);
    setUploadProgress(10);

    const formData = new FormData();
    formData.append('fir_no', firNo.trim());
    formData.append('crime_type', crimeType.trim());
    formData.append('investigating_officer', investigatingOfficer.trim());
    formData.append('police_station', policeStation.trim());
    formData.append('case_description', caseDescription.trim());
    formData.append('case_ref_no', caseRefNo.trim());
    if (caseMode === 'existing' && selectedCaseId) {
      formData.append('crime_id', selectedCaseId);
    }

    formData.append('evidence_name', evidenceName.trim());
    formData.append('category', category);
    formData.append('evidence_type', evidenceType);
    formData.append('condition', condition);
    formData.append('manufacturer', manufacturer.trim());
    formData.append('model', model.trim());
    formData.append('serial_no', serialNo.trim());
    formData.append('imei', imei.trim());
    formData.append('biological_source', biologicalSource.trim());
    formData.append('preservation_method', preservationMethod.trim());
    formData.append('caliber_gauge', caliberGauge.trim());
    formData.append('description', evidenceDescription.trim());

    formData.append('collection_date', collectionDate);
    formData.append('collection_time', collectionTime);
    formData.append('seizure_location', seizureLocation.trim());
    formData.append('collected_by', collectedBy.trim());
    formData.append('seized_from', seizedFrom.trim());
    formData.append('collection_method', collectionMethod.trim());
    formData.append('witness_info', witnessInfo.trim());
    formData.append('additional_notes', additionalNotes.trim());

    if (uploadFile) {
      formData.append('file', uploadFile);
    }

    formData.append('assignment_mode', assignmentMode);
    if (assignmentMode === 'transfer' && destinationLabId) {
      formData.append('destination_lab_id', destinationLabId);
      formData.append('transfer_notes', transferNotes.trim());
    }

    try {
      const headers = getAuthHeaders();
      const res = await axios.post('/api/lab/intake', formData, {
        headers: {
          ...headers,
          'Content-Type': 'multipart/form-data'
        },
        onUploadProgress: (progressEvent) => {
          if (progressEvent.total) {
            const percent = Math.round((progressEvent.loaded * 100) / progressEvent.total);
            setUploadProgress(percent);
          }
        }
      });

      setRegisteredExhibit(res.data.exhibit);
      if (onSuccess) onSuccess(res.data.exhibit);
    } catch (err: any) {
      const msg = err.response?.data?.error || 'Forensic intake registration failed. Please review inputs.';
      setFormError(msg);
      if (err.response?.data?.step) {
        setCurrentStep(err.response.data.step);
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopyHash = () => {
    if (registeredExhibit?.sha256_hash) {
      navigator.clipboard.writeText(registeredExhibit.sha256_hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 2000);
    }
  };

  const handleResetForm = () => {
    setCurrentStep(1);
    setRegisteredExhibit(null);
    setEvidenceName('');
    setUploadFile(null);
    setFormError(null);
    setCertifyChainOfCustody(false);
  };

  return (
    <div className="space-y-6">
      {/* Wizard Progress Stepper */}
      <div className="ciphora-card p-4 sm:p-5">
        <div className="flex items-center justify-between relative">
          {[
            { step: 1, label: 'Case Info', icon: FolderPlus },
            { step: 2, label: 'Evidence', icon: HardDrive },
            { step: 3, label: 'Collection', icon: Calendar },
            { step: 4, label: 'Upload & Hash', icon: UploadCloud },
            { step: 5, label: 'Assignment', icon: Building2 },
            { step: 6, label: 'Confirmation', icon: CheckCircle2 }
          ].map(({ step, label, icon: StepIcon }) => {
            const isCompleted = currentStep > step || (registeredExhibit && step === 6);
            const isCurrent = currentStep === step && !registeredExhibit;

            return (
              <div key={step} className="flex flex-col items-center flex-1 relative z-10">
                <div
                  className={`w-9 h-9 sm:w-10 sm:h-10 rounded-full flex items-center justify-center font-bold text-xs transition-all ${
                    isCompleted
                      ? 'bg-[#10B981] text-black shadow-lg shadow-[#10B981]/20'
                      : isCurrent
                      ? 'bg-[#F5C542] text-black ring-4 ring-[#F5C542]/20 font-extrabold'
                      : 'bg-[#1E1E22] text-[#8A8A92] border border-[#343438]'
                  }`}
                >
                  {isCompleted && !(registeredExhibit && step === 6) ? (
                    <Check className="w-4 h-4 stroke-[3]" />
                  ) : (
                    <StepIcon className="w-4 h-4" />
                  )}
                </div>
                <span
                  className={`mt-2 text-[10px] sm:text-xs font-semibold tracking-wide text-center transition-colors ${
                    isCurrent
                      ? 'text-[#F5C542] font-bold'
                      : isCompleted
                      ? 'text-[#10B981]'
                      : 'text-[#8A8A92]'
                  }`}
                >
                  {label}
                </span>
              </div>
            );
          })}

          {/* Stepper connecting progress bar */}
          <div className="absolute left-[8%] right-[8%] top-[18px] sm:top-[20px] -translate-y-1/2 h-0.5 bg-[#2E2E32] -z-0">
            <div
              className="h-full bg-[#F5C542] transition-all duration-300"
              style={{ width: `${((Math.min(currentStep, 6) - 1) / 5) * 100}%` }}
            />
          </div>
        </div>
      </div>

      {/* Error Alert Box */}
      {formError && (
        <div className="p-4 rounded-xl bg-[#EF4444]/15 border border-[#EF4444]/40 flex items-start gap-3 text-xs text-[#EF4444] animate-fadeIn">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <div className="space-y-0.5">
            <p className="font-bold">Validation Alert</p>
            <p className="text-[#FCA5A5]">{formError}</p>
          </div>
        </div>
      )}

      {/* Main Wizard Form Panels */}
      <div className="ciphora-card p-5 sm:p-7">
        {/* STEP 1: Case & Investigation Information */}
        {currentStep === 1 && (
          <div className="space-y-5 animate-fadeIn">
            <div className="border-b border-[#2E2E32] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <FolderPlus className="w-4 h-4 text-[#F5C542]" />
                Step 1: Case & Investigation Information
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Associate the forensic exhibit with an active FIR or record a new inquiry dossier
              </p>
            </div>

            {loadingPrereqs && (
              <div className="flex items-center gap-2 text-xs text-[#A3A3A3] pb-1">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[#F5C542]" />
                <span>Loading active case dossiers...</span>
              </div>
            )}

            {/* Existing vs New Case Toggle Buttons matching screenshot reference */}
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={handleSwitchToExistingCase}
                className={`text-xs font-semibold px-4 py-2 rounded-lg border transition-all ${
                  caseMode === 'existing'
                    ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542] shadow-sm'
                    : 'bg-[#1E1E22] border-[#343438] text-[#A3A3A3] hover:text-[#F5F5F5]'
                }`}
              >
                Select Active Case ({existingCases.length})
              </button>
              <button
                type="button"
                onClick={handleSwitchToNewCase}
                className={`text-xs font-semibold px-4 py-2 rounded-lg border transition-all ${
                  caseMode === 'new'
                    ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542] shadow-sm'
                    : 'bg-[#1E1E22] border-[#343438] text-[#A3A3A3] hover:text-[#F5F5F5]'
                }`}
              >
                Register New FIR / Case
              </button>
            </div>

            {/* Mode 1: Select Active Case Dropdown & Verified Case Dossier Card */}
            {caseMode === 'existing' && (
              <div className="space-y-4">
                <div className="space-y-2 p-3.5 rounded-xl bg-[#101012] border border-[#343438]">
                  <div className="flex items-center justify-between">
                    <label className="block text-xs font-semibold text-[#A3A3A3]">
                      Select Associated Case / FIR *
                    </label>
                    <span className="text-[10px] font-mono text-[#10B981] flex items-center gap-1">
                      <ShieldCheck className="w-3.5 h-3.5 text-[#10B981]" />
                      Verified Active Case
                    </span>
                  </div>
                  {existingCases.length > 0 ? (
                    <select
                      value={selectedCaseId}
                      onChange={(e) => handleCaseSelect(e.target.value)}
                      className="input-field lab-select w-full bg-[#19191C]"
                    >
                      {existingCases.map((c) => (
                        <option key={c.crime_id} value={c.crime_id}>
                          {c.fir_no || `CASE-${c.crime_id}`} — {c.crime_type || 'Case Investigation'}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <div className="text-xs text-[#8A8A92] py-2">
                      No active cases registered yet. Click &quot;Register New FIR / Case&quot; to initialize a new case dossier.
                    </div>
                  )}
                </div>

                {/* Selected Active Case Dossier (Clean Read-Only Summary) */}
                <div className="p-4 rounded-xl bg-[#141416] border border-[#343438] space-y-3">
                  <div className="flex items-center justify-between border-b border-[#2E2E32] pb-2.5">
                    <div className="flex items-center gap-2">
                      <FileText className="w-4 h-4 text-[#F5C542]" />
                      <span className="text-xs font-bold text-[#F5F5F5]">Active Case Dossier Details</span>
                    </div>
                    <span className="text-[10px] text-[#A3A3A3] flex items-center gap-1 font-mono">
                      <Lock className="w-3 h-3 text-[#F5C542]" /> Locked Active Record
                    </span>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3 text-xs">
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E]">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">FIR / Case ID</span>
                      <span className="font-mono font-bold text-[#F5F5F5] text-sm">{firNo || '—'}</span>
                    </div>
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E]">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">Crime Classification</span>
                      <span className="font-semibold text-[#F5F5F5]">{crimeType || '—'}</span>
                    </div>
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E]">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">G.D. Reference Number</span>
                      <span className="font-mono text-[#F5F5F5]">{caseRefNo || '—'}</span>
                    </div>
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E]">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">Investigating Officer (IO)</span>
                      <span className="text-[#F5F5F5]">{investigatingOfficer || '—'}</span>
                    </div>
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E]">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">Originating Police Station</span>
                      <span className="text-[#F5F5F5]">{policeStation || '—'}</span>
                    </div>
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E]">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">Seizure / Venue City</span>
                      <span className="text-[#F5F5F5]">{seizureLocation || '—'}</span>
                    </div>
                  </div>

                  {caseDescription && (
                    <div className="bg-[#101012] p-2.5 rounded-lg border border-[#2A2A2E] text-xs">
                      <span className="text-[10px] text-[#8A8A92] block mb-0.5">Case Description & Allegations</span>
                      <p className="text-[#D4D4D8] leading-relaxed text-xs">{caseDescription}</p>
                    </div>
                  )}

                  <p className="text-[11px] text-[#8A8A92] flex items-center gap-1.5 pt-1">
                    <ShieldCheck className="w-3.5 h-3.5 text-[#10B981] shrink-0" />
                    <span>This evidence exhibit will be immutably anchored under <strong className="text-[#F5F5F5]">{firNo}</strong> on the blockchain ledger. Case metadata is locked to maintain forensic chain-of-custody.</span>
                  </p>
                </div>
              </div>
            )}

            {/* Mode 2: Register New Case Banner & Input Form */}
            {caseMode === 'new' && (
              <div className="space-y-4">
                <div className="p-3.5 rounded-xl bg-[#F5C542]/10 border border-[#F5C542]/30 flex items-start gap-2.5 text-xs text-[#F5C542]">
                  <FolderPlus className="w-4 h-4 shrink-0 mt-0.5" />
                  <div>
                    <p className="font-semibold text-[#F5F5F5]">Register New Case Inquiry Dossier</p>
                    <p className="text-[11px] text-[#D4D4D8] mt-0.5">
                      Enter the new FIR number and investigation details below. All fields will be registered in the state central repository and anchored to the ledger.
                    </p>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                  <div>
                    <div className="flex items-center justify-between mb-1.5">
                      <label className="block text-xs font-semibold text-[#A3A3A3]">
                        FIR / Case ID *
                      </label>
                      {firChecking && (
                        <span className="text-[10px] text-[#F5C542] flex items-center gap-1">
                          <Loader2 className="w-3 h-3 animate-spin" /> Verifying...
                        </span>
                      )}
                    </div>
                    <input
                      type="text"
                      value={firNo}
                      onChange={(e) => handleFirChange(e.target.value)}
                      placeholder="e.g. FIR-2026-0188"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] font-mono focus:outline-none focus:border-[#F5C542] transition-colors"
                    />
                    {firError && <p className="text-[11px] text-[#EF4444] mt-1">{firError}</p>}
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Case Title / Crime Classification *
                    </label>
                    <input
                      type="text"
                      value={crimeType}
                      onChange={(e) => setCrimeType(e.target.value)}
                      placeholder="e.g. Armed Robbery Investigation"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] transition-colors"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Investigating Officer (IO)
                    </label>
                    <input
                      type="text"
                      value={investigatingOfficer}
                      onChange={(e) => setInvestigatingOfficer(e.target.value)}
                      placeholder="e.g. Inspector R. Sharma"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] transition-colors"
                    />
                  </div>

                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Originating Police Station / Agency
                    </label>
                    <input
                      type="text"
                      value={policeStation}
                      onChange={(e) => setPoliceStation(e.target.value)}
                      placeholder="e.g. Central Investigation Station"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] transition-colors"
                    />
                  </div>

                  <div className="md:col-span-2">
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      General Diary (G.D.) Reference Number
                    </label>
                    <input
                      type="text"
                      value={caseRefNo}
                      onChange={(e) => setCaseRefNo(e.target.value)}
                      placeholder="e.g. GD-2026-0188"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] font-mono focus:outline-none focus:border-[#F5C542] transition-colors"
                    />
                  </div>

                  <div className="md:col-span-2">
                    <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                      Case Description & Allegations
                    </label>
                    <textarea
                      value={caseDescription}
                      onChange={(e) => setCaseDescription(e.target.value)}
                      placeholder="Enter detailed allegations, crime report summary, and preliminary findings..."
                      rows={3}
                      className="textarea-field min-h-[85px] resize-y w-full p-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542] transition-colors"
                    />
                  </div>
                </div>
              </div>
            )}
          </div>
        )}

        {/* STEP 2: Evidence Information & Categorization */}
        {currentStep === 2 && (
          <div className="space-y-5 animate-fadeIn">
            <div className="border-b border-[#2E2E32] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <HardDrive className="w-4 h-4 text-[#F5C542]" />
                Step 2: Evidence Information & Forensic Classification
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Classify physical, biological, or digital exhibit with discipline-specific descriptors
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Evidence Title / Label *
                </label>
                <input
                  type="text"
                  value={evidenceName}
                  onChange={(e) => setEvidenceName(e.target.value)}
                  placeholder="e.g. Blood-Stained Shirt or Seized Western Digital 1TB HDD"
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Forensic Category *
                </label>
                <select
                  value={category}
                  onChange={(e) => handleCategoryChange(e.target.value)}
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                >
                  {EVIDENCE_CATEGORIES.map((cat) => (
                    <option key={cat.id} value={cat.id}>
                      {cat.label} — {cat.desc}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Physical vs Digital Artifact
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <button
                    type="button"
                    onClick={() => setEvidenceType('physical')}
                    className={`h-10 text-xs font-semibold rounded-xl border flex items-center justify-center gap-2 transition ${
                      evidenceType === 'physical'
                        ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542]'
                        : 'bg-[#101012] border-[#343438] text-[#8A8A92]'
                    }`}
                  >
                    <Package className="w-3.5 h-3.5" /> Physical Exhibit
                  </button>
                  <button
                    type="button"
                    onClick={() => setEvidenceType('digital')}
                    className={`h-10 text-xs font-semibold rounded-xl border flex items-center justify-center gap-2 transition ${
                      evidenceType === 'digital'
                        ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542]'
                        : 'bg-[#101012] border-[#343438] text-[#8A8A92]'
                    }`}
                  >
                    <HardDrive className="w-3.5 h-3.5" /> Digital Binary
                  </button>
                </div>
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Initial Condition & Packaging Seal
                </label>
                <select
                  value={condition}
                  onChange={(e) => setCondition(e.target.value)}
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                >
                  <option value="Sealed & Intact">Sealed & Intact (Evidence Tape Verified)</option>
                  <option value="Opened for Immediate Analysis">Opened for Immediate Analysis</option>
                  <option value="Compromised / Damaged Packaging">Compromised / Damaged Packaging</option>
                  <option value="Biological Degradation Risk">Biological Degradation Risk (Cold Chain Active)</option>
                </select>
              </div>

              {/* Dynamic Discipline-Specific Inputs */}
              {category === 'Biological Evidence' && (
                <>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Biological Sample Identification / Source
                    </label>
                    <input
                      type="text"
                      value={biologicalSource}
                      onChange={(e) => setBiologicalSource(e.target.value)}
                      placeholder="e.g. Dark red blood spatter on front collar and chest fabric"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Preservation & Storage Protocol
                    </label>
                    <input
                      type="text"
                      value={preservationMethod}
                      onChange={(e) => setPreservationMethod(e.target.value)}
                      placeholder="e.g. Desiccated in breathable sterile envelope; stored at -20°C"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                </>
              )}

              {category === 'Digital Evidence' && (
                <>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Hardware Manufacturer
                    </label>
                    <input
                      type="text"
                      value={manufacturer}
                      onChange={(e) => setManufacturer(e.target.value)}
                      placeholder="e.g. Samsung / Western Digital / Apple"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Model / Part Number
                    </label>
                    <input
                      type="text"
                      value={model}
                      onChange={(e) => setModel(e.target.value)}
                      placeholder="e.g. Galaxy S23 / WD Blue 1TB"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Hardware Serial Number
                    </label>
                    <input
                      type="text"
                      value={serialNo}
                      onChange={(e) => setSerialNo(e.target.value)}
                      placeholder="e.g. SN: WD-WCC4M78921"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] font-mono focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      IMEI / MAC Address
                    </label>
                    <input
                      type="text"
                      value={imei}
                      onChange={(e) => setImei(e.target.value)}
                      placeholder="e.g. 358941098273615 / 00:1A:2B:3C:4D:5E"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] font-mono focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                </>
              )}

              {category === 'Firearms / Ballistics Evidence' && (
                <>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Caliber / Gauge & Action
                    </label>
                    <input
                      type="text"
                      value={caliberGauge}
                      onChange={(e) => setCaliberGauge(e.target.value)}
                      placeholder="e.g. 9mm Parabellum Semi-Automatic / 12-Gauge"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                      Firearm Serial / Stamped Identifiers
                    </label>
                    <input
                      type="text"
                      value={serialNo}
                      onChange={(e) => setSerialNo(e.target.value)}
                      placeholder="e.g. Serial: GLK-98214-AT"
                      className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] font-mono focus:outline-none focus:border-[#F5C542]"
                    />
                  </div>
                </>
              )}

              <div className="md:col-span-2">
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Detailed Physical Examination & Observations
                </label>
                <textarea
                  value={evidenceDescription}
                  onChange={(e) => setEvidenceDescription(e.target.value)}
                  placeholder="Macroscopic characteristics, color, texture, biological stain distribution, defects..."
                  rows={2}
                  className="textarea-field min-h-[85px] resize-y w-full p-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>
            </div>
          </div>
        )}

        {/* STEP 3: Collection Information */}
        {currentStep === 3 && (
          <div className="space-y-5 animate-fadeIn">
            <div className="border-b border-[#2E2E32] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <Calendar className="w-4 h-4 text-[#F5C542]" />
                Step 3: Seizure & Chain of Custody Provenance
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Record exact seizure chronology, seizing officer, recovery location, and pancha witnesses
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Collection Date *
                </label>
                <input
                  type="date"
                  value={collectionDate}
                  onChange={(e) => setCollectionDate(e.target.value)}
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Collection Time *
                </label>
                <input
                  type="time"
                  value={collectionTime}
                  onChange={(e) => setCollectionTime(e.target.value)}
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Seizure Location / Crime Scene *
                </label>
                <input
                  type="text"
                  value={seizureLocation}
                  onChange={(e) => setSeizureLocation(e.target.value)}
                  placeholder="e.g. Accident Scene - Highway Mile 42, Ernakulam"
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Collecting Officer / Examiner *
                </label>
                <input
                  type="text"
                  value={collectedBy}
                  onChange={(e) => setCollectedBy(e.target.value)}
                  placeholder="e.g. Sub-Inspector Kumar / Lab Analyst"
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Seized From (Person / Vehicle / Premises)
                </label>
                <input
                  type="text"
                  value={seizedFrom}
                  onChange={(e) => setSeizedFrom(e.target.value)}
                  placeholder="e.g. Victim Body / Vehicle Console KL-07"
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Collection Method & Anti-Tamper Packaging
                </label>
                <input
                  type="text"
                  value={collectionMethod}
                  onChange={(e) => setCollectionMethod(e.target.value)}
                  placeholder="e.g. Sterile paper envelope sealed with barcode evidence tape #4492"
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div className="md:col-span-2">
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                  Witnesses Present (Panchas)
                </label>
                <input
                  type="text"
                  value={witnessInfo}
                  onChange={(e) => setWitnessInfo(e.target.value)}
                  placeholder="e.g. Pancha 1: S. Menon (Local Resident), Pancha 2: V. Raman (Paramedic)"
                  className="w-full h-10 px-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>

              <div className="md:col-span-2">
                <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                  Chain of Custody Field Notes
                </label>
                <textarea
                  value={additionalNotes}
                  onChange={(e) => setAdditionalNotes(e.target.value)}
                  placeholder="Atmospheric conditions, temperature, humidity, immediate preservation steps..."
                  rows={2}
                  className="textarea-field min-h-[85px] resize-y w-full p-3 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                />
              </div>
            </div>
          </div>
        )}

        {/* STEP 4: Upload & Cryptographic Baseline */}
        {currentStep === 4 && (
          <div className="space-y-5 animate-fadeIn">
            <div className="border-b border-[#2E2E32] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <UploadCloud className="w-4 h-4 text-[#F5C542]" />
                Step 4: Evidence Upload & Cryptographic Baseline Hashing
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Trusted server-side SHA-256 calculation guarantees bit-for-bit baseline integrity
              </p>
            </div>

            {/* Drag & Drop File Container */}
            <div
              onDragEnter={handleDrag}
              onDragLeave={handleDrag}
              onDragOver={handleDrag}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`p-8 rounded-2xl border-2 border-dashed text-center cursor-pointer transition-all ${
                dragActive
                  ? 'border-[#F5C542] bg-[#F5C542]/10 scale-[1.01]'
                  : uploadFile
                  ? 'border-[#10B981] bg-[#10B981]/5'
                  : 'border-[#343438] bg-[#101012] hover:border-[#F5C542]/50 hover:bg-[#141416]'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                onChange={handleFileChange}
                className="hidden"
              />

              {uploadFile ? (
                <div className="space-y-2">
                  <div className="w-12 h-12 mx-auto rounded-full bg-[#10B981]/20 text-[#10B981] flex items-center justify-center">
                    <CheckCircle2 className="w-6 h-6 stroke-[2.5]" />
                  </div>
                  <p className="text-sm font-bold text-[#F5F5F5] font-mono">{uploadFile.name}</p>
                  <p className="text-xs text-[#A3A3A3]">
                    {(uploadFile.size / (1024 * 1024)).toFixed(2)} MB • Ready for Server-Side SHA-256 Digesting
                  </p>
                  <p className="text-[11px] text-[#F5C542] underline">Click or drop another file to replace</p>
                </div>
              ) : (
                <div className="space-y-2">
                  <div className="w-12 h-12 mx-auto rounded-full bg-[#19191C] border border-[#343438] text-[#A3A3A3] flex items-center justify-center">
                    <UploadCloud className="w-6 h-6 text-[#F5C542]" />
                  </div>
                  <p className="text-sm font-bold text-[#F5F5F5]">
                    Drop evidence artifact file here, or <span className="text-[#F5C542]">browse</span>
                  </p>
                  <p className="text-xs text-[#A3A3A3]">
                    Supports digital images (.dd, .raw, .e01, .bin, .img, .pcap) & forensic scans (Max 500 MB)
                  </p>
                  {evidenceType === 'physical' && (
                    <div className="pt-2 text-[11px] text-[#10B981] font-medium flex items-center justify-center gap-1.5">
                      <ShieldCheck className="w-3.5 h-3.5" />
                      Physical Exhibit Option: If file is omitted, CIPHORA generates an authoritative manifest baseline
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Cryptographic Trust Notice */}
            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] flex items-start gap-3">
              <ShieldCheck className="w-5 h-5 text-[#F5C542] shrink-0 mt-0.5" />
              <div className="space-y-1 text-xs">
                <p className="font-bold text-[#F5F5F5]">Authoritative Cryptographic Baseline</p>
                <p className="text-[#A3A3A3] leading-relaxed">
                  CIPHORA never trusts client-side hashes. The trusted backend computes the SHA-256 and MD5 digest pair directly from the verified byte stream and anchors the cryptographic baseline in the immutable Chain of Custody ledger.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* STEP 5: Laboratory Assignment & Custody Federation */}
        {currentStep === 5 && (
          <div className="space-y-5 animate-fadeIn">
            <div className="border-b border-[#2E2E32] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <Building2 className="w-4 h-4 text-[#F5C542]" />
                Step 5: Laboratory Assignment & Custody Federation
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Retain evidence in current facility repository or initiate a dual-authorization transfer
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div
                onClick={() => setAssignmentMode('retain')}
                className={`p-4 rounded-xl border cursor-pointer transition ${
                  assignmentMode === 'retain'
                    ? 'bg-[#F5C542]/10 border-[#F5C542] ring-1 ring-[#F5C542]'
                    : 'bg-[#101012] border-[#343438] hover:border-[#4A4A50]'
                }`}
              >
                <div className="flex items-center gap-3">
                  <div
                    className={`w-4 h-4 rounded-full border flex items-center justify-center ${
                      assignmentMode === 'retain' ? 'border-[#F5C542]' : 'border-[#6A6A72]'
                    }`}
                  >
                    {assignmentMode === 'retain' && <div className="w-2 h-2 rounded-full bg-[#F5C542]" />}
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-[#F5F5F5]">Retain in Laboratory Custody</h4>
                    <p className="text-[11px] text-[#A3A3A3] mt-0.5">
                      Retain in local lab repository under authenticated technician for immediate examination
                    </p>
                  </div>
                </div>
              </div>

              <div
                onClick={() => setAssignmentMode('transfer')}
                className={`p-4 rounded-xl border cursor-pointer transition ${
                  assignmentMode === 'transfer'
                    ? 'bg-[#F5C542]/10 border-[#F5C542] ring-1 ring-[#F5C542]'
                    : 'bg-[#101012] border-[#343438] hover:border-[#4A4A50]'
                }`}
              >
                <div className="flex items-center gap-3">
                  <div
                    className={`w-4 h-4 rounded-full border flex items-center justify-center ${
                      assignmentMode === 'transfer' ? 'border-[#F5C542]' : 'border-[#6A6A72]'
                    }`}
                  >
                    {assignmentMode === 'transfer' && <div className="w-2 h-2 rounded-full bg-[#F5C542]" />}
                  </div>
                  <div>
                    <h4 className="text-xs font-bold text-[#F5F5F5]">Transfer to External Facility</h4>
                    <p className="text-[11px] text-[#A3A3A3] mt-0.5">
                      Initiate a dual-authorization custody handshake transfer to another accredited lab
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {assignmentMode === 'transfer' && (
              <div className="space-y-4 p-4 rounded-xl bg-[#101012] border border-[#343438] animate-fadeIn">
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1.5">
                    Designated Receiving Facility *
                  </label>
                  <select
                    value={destinationLabId}
                    onChange={(e) => setDestinationLabId(e.target.value)}
                    className="w-full h-10 px-3 text-xs rounded-xl bg-[#19191C] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                  >
                    {recipients.labs.map((lb) => (
                      <option key={lb.lab_id} value={lb.lab_id}>
                        {lb.name} ({lb.email_id || 'Forensic Lab'}) [Lab #{lb.lab_id}]
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="h-5 flex items-center mb-1.5 text-xs font-semibold text-[#A3A3A3]">
                    Transfer Directives & Examination Instructions
                  </label>
                  <textarea
                    value={transferNotes}
                    onChange={(e) => setTransferNotes(e.target.value)}
                    placeholder="e.g. Dispatched for STR profiling and serological screening under SWGDAM standards."
                    rows={2}
                    className="textarea-field min-h-[85px] resize-y w-full p-3 text-xs rounded-xl bg-[#19191C] border border-[#343438] text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
                  />
                </div>

                <div className="p-3 rounded-lg bg-[#F5C542]/10 border border-[#F5C542]/30 flex items-center gap-2.5 text-xs text-[#F5C542]">
                  <ShieldCheck className="w-4 h-4 shrink-0" />
                  <span>
                    Dual-Authorization Rule: Custody remains <strong>Pending Transfer</strong> until explicitly accepted by authorized personnel at the destination facility.
                  </span>
                </div>
              </div>
            )}
          </div>
        )}

        {/* STEP 6: Pre-Submission Review & Explicit Confirmation */}
        {currentStep === 6 && !registeredExhibit && (
          <div className="space-y-6 animate-fadeIn">
            <div className="border-b border-[#2E2E32] pb-3">
              <h3 className="text-base font-bold text-[#F5F5F5] flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-[#F5C542]" />
                Step 6: Pre-Registration Forensic Review & Attestation
              </h3>
              <p className="text-xs text-[#A3A3A3] mt-0.5">
                Carefully review all dossier parameters before anchoring the exhibit in the immutable Chain of Custody
              </p>
            </div>

            {/* Dossier Summary Cards Grid */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {/* Card 1: Case Information */}
              <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center gap-2 border-b border-[#2E2E32] pb-2">
                  <FolderPlus className="w-4 h-4 text-[#F5C542]" />
                  <span className="text-xs font-bold text-[#F5F5F5] uppercase">1. Case Information</span>
                </div>
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">FIR / Case ID:</span>
                    <span className="font-mono font-bold text-[#F5C542]">{firNo}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Classification:</span>
                    <span className="text-[#F5F5F5] font-medium">{crimeType}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Investigating Officer:</span>
                    <span className="text-[#F5F5F5]">{investigatingOfficer || '—'}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Originating Agency:</span>
                    <span className="text-[#F5F5F5]">{policeStation || '—'}</span>
                  </div>
                  {caseRefNo && (
                    <div className="flex justify-between">
                      <span className="text-[#8A8A92]">G.D. Reference:</span>
                      <span className="font-mono text-[#A3A3A3]">{caseRefNo}</span>
                    </div>
                  )}
                </div>
              </div>

              {/* Card 2: Evidence Specifications */}
              <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center gap-2 border-b border-[#2E2E32] pb-2">
                  <HardDrive className="w-4 h-4 text-[#F5C542]" />
                  <span className="text-xs font-bold text-[#F5F5F5] uppercase">2. Evidence Classification</span>
                </div>
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Exhibit Label:</span>
                    <span className="font-bold text-[#F5F5F5]">{evidenceName}</span>
                  </div>
                  <div className="flex justify-between items-center">
                    <span className="text-[#8A8A92]">Category:</span>
                    <StatusBadge label={category} variant="tag" />
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Nature:</span>
                    <span className="uppercase text-[#F5F5F5]">{evidenceType}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Condition:</span>
                    <span className="text-[#F5C542]">{condition}</span>
                  </div>
                  {serialNo && (
                    <div className="flex justify-between">
                      <span className="text-[#8A8A92]">Serial / Identifiers:</span>
                      <span className="font-mono text-[#A3A3A3]">{serialNo}</span>
                    </div>
                  )}
                </div>
              </div>

              {/* Card 3: Seizure Chronology */}
              <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center gap-2 border-b border-[#2E2E32] pb-2">
                  <Calendar className="w-4 h-4 text-[#F5C542]" />
                  <span className="text-xs font-bold text-[#F5F5F5] uppercase">3. Collection Chronology</span>
                </div>
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Seizure Timestamp:</span>
                    <span className="font-mono text-[#F5F5F5]">{collectionDate} {collectionTime}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Location / Scene:</span>
                    <span className="text-[#F5F5F5] truncate max-w-[200px]">{seizureLocation}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Collected By:</span>
                    <span className="text-[#F5F5F5]">{collectedBy}</span>
                  </div>
                  {witnessInfo && (
                    <div className="flex justify-between">
                      <span className="text-[#8A8A92]">Witnesses / Panchas:</span>
                      <span className="text-[#A3A3A3] truncate max-w-[200px]">{witnessInfo}</span>
                    </div>
                  )}
                </div>
              </div>

              {/* Card 4: Integrity Baseline & Assignment */}
              <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
                <div className="flex items-center gap-2 border-b border-[#2E2E32] pb-2">
                  <ShieldCheck className="w-4 h-4 text-[#F5C542]" />
                  <span className="text-xs font-bold text-[#F5F5F5] uppercase">4. Integrity & Custody</span>
                </div>
                <div className="space-y-1.5 text-xs">
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Baseline Mechanism:</span>
                    <span className="text-emerald-400 font-semibold">
                      {uploadFile ? `File (${uploadFile.name})` : 'Authoritative Physical Manifest'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#8A8A92]">Custody Mode:</span>
                    <span className="font-semibold text-[#F5C542]">
                      {assignmentMode === 'retain' ? 'Retain in Current Lab' : 'Dual-Auth Custody Transfer'}
                    </span>
                  </div>
                  {assignmentMode === 'transfer' && (
                    <div className="flex justify-between">
                      <span className="text-[#8A8A92]">Target Facility:</span>
                      <span className="text-[#F5F5F5]">Lab #{destinationLabId}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* Mandatory Compliance Checkbox */}
            <div className="p-4 rounded-xl bg-[#101012] border border-[#F5C542]/40 flex items-start gap-3">
              <input
                id="certify-coc"
                type="checkbox"
                checked={certifyChainOfCustody}
                onChange={(e) => setCertifyChainOfCustody(e.target.checked)}
                className="mt-0.5 w-4 h-4 rounded text-[#F5C542] focus:ring-[#F5C542] border-[#343438] bg-[#1E1E22] cursor-pointer"
              />
              <label htmlFor="certify-coc" className="text-xs text-[#F5F5F5] leading-relaxed cursor-pointer select-none">
                <strong>Statutory Chain of Custody Attestation:</strong> I hereby certify that this forensic exhibit was acquired, sealed, and documented in strict compliance with statutory forensic evidence preservation protocols. Submitting will generate an immutable SHA-256 cryptographic baseline.
              </label>
            </div>

            {/* Upload progress indicator */}
            {submitting && (
              <div className="space-y-1.5">
                <div className="flex justify-between text-xs font-mono text-[#A3A3A3]">
                  <span>Hashing and storing forensic evidence baseline...</span>
                  <span>{uploadProgress}%</span>
                </div>
                <div className="h-1.5 w-full bg-[#1E1E22] rounded-full overflow-hidden">
                  <div
                    className="h-full bg-[#F5C542] transition-all duration-300"
                    style={{ width: `${uploadProgress}%` }}
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {/* STEP 6: Post-Registration Confirmation Receipt */}
        {currentStep === 6 && registeredExhibit && (
          <div className="space-y-6 animate-fadeIn">
            <div className="p-5 rounded-xl bg-[#101012] border border-[#F5C542]/40 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
              <div className="flex items-center gap-3.5">
                <div className="w-11 h-11 rounded-lg bg-[#F5C542] text-[#1A1400] flex items-center justify-center">
                  <CheckCircle2 className="w-5 h-5 stroke-[2.5]" />
                </div>
                <div>
                  <span className="text-[11px] font-bold tracking-wider text-[#F5C542] uppercase">
                    Forensic Registration Complete
                  </span>
                  <h3 className="text-xl font-extrabold text-[#F5F5F5] font-mono mt-0.5">
                    {registeredExhibit.exhibit_id}
                  </h3>
                  <p className="text-xs text-[#A3A3A3]">
                    {registeredExhibit.evidence_name} • Case {registeredExhibit.fir_no}
                  </p>
                </div>
              </div>

              <StatusBadge
                label={registeredExhibit.custody_status || 'IN LABORATORY CUSTODY'}
                variant={registeredExhibit.custody_status === 'In Laboratory Custody' ? 'in_custody' : 'pending'}
              />
            </div>

            {/* Cryptographic Baseline Card */}
            <div className="p-4 rounded-xl bg-[#101012] border border-[#343438] space-y-2">
              <span className="text-xs font-semibold text-[#A3A3A3] block">
                Immutable SHA-256 Cryptographic Baseline Digest
              </span>
              <div className="flex items-center gap-2">
                <div className="flex-1 font-mono text-xs p-2.5 rounded-lg bg-[#19191C] border border-[#343438] text-[#9A958A] break-all select-all">
                  {registeredExhibit.sha256_hash}
                </div>
                <button
                  type="button"
                  onClick={handleCopyHash}
                  className="btn-secondary text-xs h-10 px-3 flex items-center gap-1.5 shrink-0"
                  title="Copy SHA-256 Hash"
                >
                  {copiedHash ? (
                    <>
                      <Check className="w-4 h-4 text-[#F5C542]" />
                      <span className="text-[#F5C542]">Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-4 h-4" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            </div>

            {/* Transfer Code Box if federated transfer was created */}
            {registeredExhibit.transfer_code && (
              <div className="p-4 rounded-xl bg-[#F5C542]/10 border border-[#F5C542]/30 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-bold text-[#F5C542] flex items-center gap-2">
                    <ShieldCheck className="w-4 h-4" />
                    Custody Handshake Transfer Initiated
                  </span>
                  <StatusBadge label="AWAITING ACCEPTANCE" variant="pending" />
                </div>
                <p className="text-xs text-[#A3A3A3]">
                  Transfer Code: <strong className="font-mono text-[#F5F5F5]">{registeredExhibit.transfer_code}</strong>
                </p>
              </div>
            )}

            {/* Actions Button Bar */}
            <div className="flex items-center justify-between pt-4 border-t border-[#2E2E32]">
              <button
                type="button"
                onClick={handleResetForm}
                className="btn-secondary text-xs h-9 px-4 flex items-center gap-2"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Register Another Exhibit</span>
              </button>

              {onViewAssigned && (
                <button
                  type="button"
                  onClick={onViewAssigned}
                  className="btn-yellow text-xs h-9 px-5 flex items-center gap-2 shadow-lg shadow-[#F5C542]/10"
                >
                  <Layers className="w-4 h-4" />
                  <span>View in Assigned Evidence</span>
                </button>
              )}
            </div>
          </div>
        )}

        {/* Wizard Footer Controls (Steps 1 through 5 and Step 6 Pre-Submit) */}
        {!registeredExhibit && (
          <div className="flex items-center justify-between pt-5 border-t border-[#2E2E32]">
            <button
              type="button"
              onClick={handleBack}
              disabled={currentStep === 1 || submitting}
              className="btn-secondary text-xs h-9 px-4 flex items-center gap-2 disabled:opacity-30 disabled:cursor-not-allowed"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back</span>
            </button>

            {currentStep < 6 ? (
              <button
                type="button"
                onClick={handleNext}
                className="btn-yellow text-xs h-9 px-5 flex items-center gap-2 shadow-lg shadow-[#F5C542]/10"
              >
                <span>Continue</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : (
              <button
                type="button"
                onClick={handleFinalSubmit}
                disabled={submitting || !certifyChainOfCustody}
                className="btn-yellow text-xs h-9 px-6 flex items-center gap-2 shadow-lg shadow-[#F5C542]/15 disabled:opacity-40 disabled:cursor-not-allowed"
              >
                {submitting ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Registering Exhibit...</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-4 h-4 stroke-[2.5]" />
                    <span>Confirm & Register Exhibit</span>
                  </>
                )}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export default EvidenceIntakeWizard;
