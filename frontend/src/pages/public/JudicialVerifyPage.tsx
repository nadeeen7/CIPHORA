import { useState, useEffect, useCallback, useRef } from 'react';
import type { FormEvent, KeyboardEvent } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import axios from 'axios';
import jsQR from 'jsqr';
import PublicInfoLayout from '../../components/PublicInfoLayout';

interface CryptographicAttestation {
  signing_algorithm: string;
  signing_key_id: string;
  public_key_fingerprint: string;
  manifest_sha256: string;
  pdf_sha256: string;
  has_signature: boolean;
}

interface PublicExhibitItem {
  exhibit_order?: number;
  exhibit_code: string;
  logical_filename: string;
  baseline_sha256: string | null;
  md5_hash?: string | null;
  leaf_index?: number;
  leaf_sha256?: string | null;
  inclusion_proof?: Array<{ position: 'left' | 'right'; hash: string }>;
  blockchain_status?: string;
  blockchain_tx_hash?: string | null;
  blockchain_block_number?: number | null;
}

interface PublicCustodyEvent {
  custody_sequence?: number | null;
  exhibit_code?: string | null;
  event_timestamp?: string | null;
  action_type?: string | null;
  transfer_status?: string | null;
  integrity_status?: string | null;
}

interface BlockchainAnchor {
  status: string;
  contract_address: string | null;
  transaction_hash: string | null;
  block_number: number | null;
  registered_hash: string | null;
}

interface VerificationSummary {
  verification_mode: 'REFERENCE' | 'UPLOADED_PDF';
  overall_authentic: boolean;
  verdict?: string;
  exhibit_count?: number;
  dossier_number: string;
  lifecycle_status: string;
  plane_1_digital_signature: {
    verified: boolean;
    status_code: string;
    reason: string;
    algorithm: string;
    signing_key_id: string;
    public_key_fingerprint: string;
  };
  plane_2_manifest_and_artifact: {
    verified: boolean;
    manifest_matched: boolean;
    marker_manifest_matched?: boolean;
    artifact_verified: boolean;
    artifact_status: string;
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
    artifact_details?: {
      mode: string;
      submitted_pdf_sha256?: string;
      registered_pdf_sha256: string;
      matched: boolean;
    };
  };
  plane_3_database_sync: {
    verified: boolean;
    dossier_status: string;
    is_revoked: boolean;
    revoked_at: string | null;
    revocation_reason: string | null;
    snapshot_custody_events: number;
    current_custody_events: number;
    custody_drift_events: number;
    status_summary: string;
  };
  plane_4_physical_evidence: {
    verified: boolean | null;
    status: string;
    message?: string;
    baseline_sha256: string | null;
    exhibits_checked?: Array<{
      exhibit_code: string;
      logical_filename: string;
      status: string;
      verified: boolean;
      baseline_sha256?: string | null;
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

interface PublicDossierResponse {
  dossier_number: string;
  dossier_scope?: string;
  exhibit_count?: number;
  version?: number;
  issued_at?: string | null;
  superseded_by_dossier_number?: string | null;
  case_fir_no: string;
  crime_offense: string;
  issuing_institution: string;
  issuance_timestamp_utc: string | null;
  status: string;
  is_revoked: boolean;
  revoked_at: string | null;
  revocation_reason: string | null;
  cryptographic_attestation: CryptographicAttestation;
  merkle_attestation?: {
    algorithm: string;
    merkle_root: string | null;
    leaf_count: number;
  };
  evidence_exhibit: {
    logical_filename: string;
    baseline_sha256: string | null;
  };
  exhibits?: PublicExhibitItem[];
  custody_timeline?: PublicCustodyEvent[];
  blockchain_anchor: BlockchainAnchor;
  public_reference?: string;
  submitted_pdf_sha256?: string;
  verification_summary: VerificationSummary;
}

type CheckOutcome = 'Passed' | 'Failed' | 'Revoked' | 'Not available';

interface TechnicalFieldItem {
  label: string;
  value?: string | null;
  copyable?: boolean;
}

interface DerivedCheckItem {
  id: 'signature' | 'integrity' | 'custody' | 'storage' | 'ledger';
  label: string;
  outcome: CheckOutcome;
  sentence: string;
  technicalFields: TechnicalFieldItem[];
}

type PageFailureKind = 'not_found' | 'error' | 'rate_limit';

interface PageFailureState {
  kind: PageFailureKind;
  referenceTried: string;
}

interface LastAttempt {
  method: 'reference' | 'upload' | 'qr';
  value?: string;
  file?: File;
}

function parseScannedQrInput(rawValue: string): { type: 'cqrf' | 'dossier' | 'unknown'; value: string } {
  const trimmed = rawValue.trim();
  if (!trimmed) return { type: 'unknown', value: '' };

  if (trimmed.startsWith('CQRF.')) {
    return { type: 'cqrf', value: trimmed };
  }

  try {
    const maybeUrl = trimmed.startsWith('/') ? new URL(trimmed, window.location.origin) : new URL(trimmed);
    const refParam = maybeUrl.searchParams.get('ref');
    if (refParam && refParam.startsWith('CQRF.')) {
      return { type: 'cqrf', value: refParam };
    }
    const dossierParam = maybeUrl.searchParams.get('dossier');
    if (dossierParam) {
      return { type: 'dossier', value: dossierParam };
    }
    const lastSeg = maybeUrl.pathname.split('/').filter(Boolean).pop();
    if (lastSeg?.startsWith('CQRF.')) {
      return { type: 'cqrf', value: lastSeg };
    }
    if (lastSeg && /^DOS-/i.test(lastSeg)) {
      return { type: 'dossier', value: lastSeg };
    }
  } catch {
    const refMatch = trimmed.match(/CQRF\.[A-Za-z0-9_\-=]+\.[a-fA-F0-9]+/);
    if (refMatch) return { type: 'cqrf', value: refMatch[0] };
    if (/^DOS-[A-Za-z0-9_-]+$/i.test(trimmed)) return { type: 'dossier', value: trimmed.toUpperCase() };
  }
  return { type: 'unknown', value: trimmed };
}

function shortenHex(val?: string | null, start = 10, end = 8): string {
  if (!val) return 'Not available';
  const clean = val.trim();
  if (clean.length <= start + end + 3) return clean;
  return `${clean.slice(0, start)}...${clean.slice(-end)}`;
}

function formatDateTimeIST(iso?: string | null): string {
  const date = iso ? new Date(iso) : new Date();
  if (Number.isNaN(date.getTime())) return iso || '';
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(date);
  const map: Record<string, string> = {};
  for (const p of parts) {
    map[p.type] = p.value;
  }
  return `${map.day} ${map.month} ${map.year}, ${map.hour}:${map.minute} IST`;
}

function formatDateOnlyIST(iso?: string | null): string {
  const date = iso ? new Date(iso) : new Date();
  if (Number.isNaN(date.getTime())) return iso || '';
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  }).format(date);
}

function formatActionLabel(raw?: string | null): string {
  if (!raw) return 'Recorded event';
  const clean = raw.replace(/_/g, ' ').trim().toLowerCase();
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function formatExhibitLabel(logicalFilename?: string | null, exhibitCode?: string | null): string {
  if (!logicalFilename) return exhibitCode || 'Registered exhibit';
  const marker = logicalFilename.match(
    /^(?:\d{8}_\d{6}_)?manifest_(?:FIR-[A-Za-z0-9-]+|[^_]+)_(.+?)\.[A-Za-z0-9]+$/i
  );
  if (marker && marker[1]) {
    return marker[1].replace(/__+/g, ' — ').replace(/_/g, ' ');
  }
  return logicalFilename;
}

function prefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || !window.matchMedia) return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function getOutcomeBadgeClasses(outcome: CheckOutcome): string {
  if (outcome === 'Passed') {
    return 'bg-[#12261A] text-[#86EFAC] border-[#22C55E]/45';
  }
  if (outcome === 'Failed' || outcome === 'Revoked') {
    return 'bg-[#2B1215] text-[#FCA5A5] border-[#E5484D]/55';
  }
  return 'bg-[#1C1C22] text-[#CFC9BB] border-[#3A3A44]';
}

function buildVerificationChecks(
  result: PublicDossierResponse,
  summary: VerificationSummary,
  isRevoked: boolean
): DerivedCheckItem[] {
  const p1 = summary.plane_1_digital_signature;
  const p2 = summary.plane_2_manifest_and_artifact;
  const p3 = summary.plane_3_database_sync;
  const p4 = summary.plane_4_physical_evidence;
  const p5 = summary.plane_5_blockchain;

  // 1. Digital signature
  const sigOutcome: CheckOutcome = p1?.verified ? 'Passed' : 'Failed';
  const sigSentence =
    sigOutcome === 'Passed'
      ? 'The digital signature confirms this dossier was issued by an authorized signing key.'
      : 'The digital signature could not be verified against an authorized signing key.';

  // 2. Document and exhibit integrity
  const integrityOutcome: CheckOutcome = p2?.verified ? 'Passed' : 'Failed';
  const integritySentence =
    integrityOutcome === 'Passed'
      ? 'The document contents and exhibit inclusion proofs match the court record.'
      : 'The document or its exhibit digests do not match the court record.';

  // 3. Custody record (never expose internal free-text revocation reasons)
  let custodyOutcome: CheckOutcome;
  let custodySentence: string;
  if (isRevoked) {
    custodyOutcome = 'Revoked';
    custodySentence = 'This dossier was revoked by the issuing office and is no longer valid for reliance.';
  } else if (p3?.verified && (p3?.custody_drift_events ?? 0) === 0) {
    custodyOutcome = 'Passed';
    custodySentence = 'Recorded custody history matches the certified dossier snapshot.';
  } else {
    custodyOutcome = 'Failed';
    custodySentence = 'Recorded custody history differs from the certified dossier snapshot.';
  }

  // 4. Original evidence storage
  let storageOutcome: CheckOutcome;
  let storageSentence: string;
  const storageStatus = (p4?.status || '').toUpperCase();
  if (
    summary.verification_mode === 'UPLOADED_PDF' ||
    storageStatus === 'ORIGINAL_FILE_NOT_CHECKED' ||
    storageStatus === 'UNAVAILABLE' ||
    p4?.verified === null
  ) {
    storageOutcome = 'Not available';
    storageSentence = 'Original stored evidence files were not checked for this lookup.';
  } else if (p4?.verified === true && storageStatus === 'VERIFIED_AUTHENTIC') {
    storageOutcome = 'Passed';
    storageSentence = 'All stored original evidence files match their sealed baselines.';
  } else {
    storageOutcome = 'Failed';
    storageSentence = 'One or more stored original evidence files are missing or have been altered.';
  }

  // 5. Independent ledger check — single status drives both badge and explanation sentence
  const p5Status = (p5?.status || '').toUpperCase();
  const anchorStatus = (result.blockchain_anchor?.status || '').toLowerCase();
  const hasAnchorTx = Boolean(result.blockchain_anchor?.transaction_hash);
  let ledgerOutcome: CheckOutcome;
  let ledgerSentence: string;
  if (p5Status === 'MISMATCH') {
    ledgerOutcome = 'Failed';
    ledgerSentence = 'The recorded ledger digest does not match the registered evidence fingerprint.';
  } else if (p5Status === 'MATCH') {
    ledgerOutcome = 'Passed';
    ledgerSentence = 'The evidence fingerprint matches the smart contract anchor on the ledger.';
  } else if (p5Status === 'NOT_ANCHORED' || (!hasAnchorTx && (anchorStatus === 'unanchored' || !anchorStatus))) {
    ledgerOutcome = 'Not available';
    ledgerSentence = 'No ledger anchor recorded.';
  } else {
    ledgerOutcome = 'Not available';
    ledgerSentence = 'The independent ledger node is temporarily offline.';
  }

  return [
    {
      id: 'signature',
      label: 'Digital signature',
      outcome: sigOutcome,
      sentence: sigSentence,
      technicalFields: [
        {
          label: 'Signing algorithm',
          value: p1?.algorithm || result.cryptographic_attestation?.signing_algorithm || 'Ed25519',
          copyable: false,
        },
        {
          label: 'Signing key ID',
          value: p1?.signing_key_id || result.cryptographic_attestation?.signing_key_id,
          copyable: true,
        },
        {
          label: 'Public key fingerprint',
          value: p1?.public_key_fingerprint || result.cryptographic_attestation?.public_key_fingerprint,
          copyable: true,
        },
      ],
    },
    {
      id: 'integrity',
      label: 'Document and exhibit integrity',
      outcome: integrityOutcome,
      sentence: integritySentence,
      technicalFields: [
        {
          label: 'Registered manifest SHA-256',
          value: p2?.registered_manifest_sha256 || result.cryptographic_attestation?.manifest_sha256,
          copyable: true,
        },
        {
          label: 'Calculated manifest SHA-256',
          value: p2?.calculated_manifest_sha256,
          copyable: true,
        },
        {
          label: 'Registered PDF SHA-256',
          value: p2?.artifact_details?.registered_pdf_sha256 || result.cryptographic_attestation?.pdf_sha256,
          copyable: true,
        },
        ...(p2?.artifact_details?.submitted_pdf_sha256
          ? [
              {
                label: 'Submitted PDF SHA-256',
                value: p2.artifact_details.submitted_pdf_sha256,
                copyable: true,
              },
            ]
          : []),
        ...(p2?.merkle_verification?.merkle_root
          ? [
              {
                label: 'Merkle root (RFC 6962)',
                value: p2.merkle_verification.merkle_root,
                copyable: true,
              },
            ]
          : []),
      ],
    },
    {
      id: 'custody',
      label: 'Custody record',
      outcome: custodyOutcome,
      sentence: custodySentence,
      technicalFields: [
        {
          label: 'Dossier status',
          value: p3?.dossier_status || result.status,
          copyable: false,
        },
        {
          label: 'Snapshot / live custody events',
          value: `${p3?.snapshot_custody_events ?? 0} / ${p3?.current_custody_events ?? 0} (drift: ${p3?.custody_drift_events ?? 0})`,
          copyable: false,
        },
        ...(isRevoked && result.revoked_at
          ? [
              {
                label: 'Revoked on',
                value: formatDateOnlyIST(result.revoked_at),
                copyable: false,
              },
            ]
          : []),
      ],
    },
    {
      id: 'storage',
      label: 'Original evidence storage',
      outcome: storageOutcome,
      sentence: storageSentence,
      technicalFields: [
        {
          label: 'Primary baseline SHA-256',
          value: p4?.baseline_sha256 || result.evidence_exhibit?.baseline_sha256,
          copyable: true,
        },
        ...(p4?.exhibits_checked || []).map((chk) => ({
          label: `${chk.exhibit_code} (${chk.verified ? 'Verified' : 'Mismatch'})`,
          value: chk.baseline_sha256 || chk.logical_filename,
          copyable: true,
        })),
      ],
    },
    {
      id: 'ledger',
      label: 'Independent ledger check',
      outcome: ledgerOutcome,
      sentence: ledgerSentence,
      technicalFields: [
        ...(result.merkle_attestation?.merkle_root
          ? [
              {
                label: `Merkle root (${result.merkle_attestation.algorithm || 'rfc6962'})`,
                value: result.merkle_attestation.merkle_root,
                copyable: true,
              },
            ]
          : []),
        {
          label: 'Ledger state',
          value: ledgerOutcome,
          copyable: false,
        },
        ...(result.blockchain_anchor?.contract_address
          ? [
              {
                label: 'Smart contract address',
                value: result.blockchain_anchor.contract_address,
                copyable: true,
              },
            ]
          : []),
        ...(result.blockchain_anchor?.transaction_hash
          ? [
              {
                label: 'Transaction hash',
                value: result.blockchain_anchor.transaction_hash,
                copyable: true,
              },
            ]
          : []),
        ...(result.blockchain_anchor?.block_number != null
          ? [
              {
                label: 'Block number',
                value: String(result.blockchain_anchor.block_number),
                copyable: false,
              },
            ]
          : []),
      ],
    },
  ];
}

function summarizeChecks(checks: DerivedCheckItem[]): string {
  let passed = 0;
  let failed = 0;
  let revoked = 0;
  let na = 0;
  for (const c of checks) {
    if (c.outcome === 'Passed') passed += 1;
    else if (c.outcome === 'Failed') failed += 1;
    else if (c.outcome === 'Revoked') revoked += 1;
    else na += 1;
  }
  const parts: string[] = [];
  if (passed > 0) parts.push(`${passed} passed`);
  if (revoked > 0) parts.push(`${revoked} revoked`);
  if (failed > 0) parts.push(`${failed} failed`);
  if (na > 0) parts.push(`${na} not available`);
  return parts.join(', ');
}

function CopyButton({ value, ariaLabel }: { value: string; ariaLabel?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      const textarea = document.createElement('textarea');
      textarea.value = value;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      try {
        document.execCommand('copy');
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      } finally {
        document.body.removeChild(textarea);
      }
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      aria-label={ariaLabel || 'Copy value'}
      className="min-h-[44px] md:min-h-0 inline-flex items-center text-[13px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:underline underline-offset-4 shrink-0 cursor-pointer rounded-[4px] px-1 py-0.5 transition-colors"
    >
      {copied ? 'Copied' : 'Copy'}
    </button>
  );
}

function TechnicalDetailsRow({ field }: { field: TechnicalFieldItem }) {
  const display = field.value || 'Not available';
  return (
    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 py-2 border-b border-white/[0.06] last:border-b-0">
      <div className="min-w-0">
        <div className="text-[12px] font-medium text-[#A3A3A3]">{field.label}</div>
        <div className="text-[13px] font-mono text-[#E4E4E7] [overflow-wrap:anywhere] mt-0.5">
          {display}
        </div>
      </div>
      {field.copyable && field.value && (
        <CopyButton value={field.value} ariaLabel={`Copy ${field.label}`} />
      )}
    </div>
  );
}

function isCustodyException(ev: PublicCustodyEvent): { isException: boolean; label: string } {
  const transfer = (ev.transfer_status || '').trim().toUpperCase();
  const integrity = (ev.integrity_status || '').trim().toUpperCase();
  const badTransfers = ['PENDING', 'CANCELLED', 'REJECTED', 'EXPIRED', 'FAILED'];
  if (badTransfers.some((t) => transfer.includes(t))) {
    return { isException: true, label: transfer.charAt(0) + transfer.slice(1).toLowerCase() };
  }
  if (integrity.includes('FAIL') || integrity.includes('MISMATCH') || integrity.includes('TAMPER')) {
    return { isException: true, label: integrity.charAt(0) + integrity.slice(1).toLowerCase() };
  }
  return { isException: false, label: '' };
}

export default function JudicialVerifyPage() {
  const { dossierNumber: routeDossierNumber } = useParams<{ dossierNumber?: string }>();
  const [searchParams] = useSearchParams();
  const location = useLocation();
  const navigate = useNavigate();

  // Refs for focus management, intersection observer, and race-condition guards
  const summaryBarRef = useRef<HTMLDivElement>(null);
  const verifyAnotherBtnRef = useRef<HTMLButtonElement>(null);
  const docketInputRef = useRef<HTMLInputElement>(null);
  const qrInputRef = useRef<HTMLInputElement>(null);
  const resultSectionRef = useRef<HTMLElement>(null);
  const bannerHeadingRef = useRef<HTMLHeadingElement>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const pdfChooseBtnRef = useRef<HTMLButtonElement | null>(null);
  const tabRefs = useRef<Record<'reference' | 'upload' | 'qr', HTMLButtonElement | null>>({
    reference: null,
    upload: null,
    qr: null,
  });
  const qrImageInputRef = useRef<HTMLInputElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  const activeRequestIdRef = useRef<number>(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const skipUrlSyncKeyRef = useRef<string | null>(null);
  const prevLocationKeyRef = useRef<string | null>(null);
  const moveFocusOnNextResultRef = useRef<boolean>(false);

  // Verification inputs and form state
  const hasUrlTargetOnInit = Boolean(
    routeDossierNumber || searchParams.get('ref') || searchParams.get('dossier')
  );
  const [isFormOpen, setIsFormOpen] = useState<boolean>(!hasUrlTargetOnInit);
  const [activeTab, setActiveTab] = useState<'reference' | 'upload' | 'qr'>('reference');
  const [dossierInput, setDossierInput] = useState<string>(
    routeDossierNumber || searchParams.get('dossier') || ''
  );
  const [qrInput, setQrInput] = useState<string>(searchParams.get('ref') || '');
  const [pendingPdfFile, setPendingPdfFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [formValidationMsg, setFormValidationMsg] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState<boolean>(false);
  const [cameraError, setCameraError] = useState<string | null>(null);

  // Result & failure state
  const [loading, setLoading] = useState<boolean>(false);
  const [failure, setFailure] = useState<PageFailureState | null>(null);
  const [result, setResult] = useState<PublicDossierResponse | null>(null);
  const [verifiedAtIso, setVerifiedAtIso] = useState<string | null>(null);
  const [lastAttempt, setLastAttempt] = useState<LastAttempt | null>(null);

  // Accordions & inner expansions
  const [isDesktopWidth, setIsDesktopWidth] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1024 : true
  );
  const [isStickyViewport, setIsStickyViewport] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth < 900 : false
  );
  const [checksOpen, setChecksOpen] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.innerWidth >= 1024 : true
  );
  const [evidenceOpen, setEvidenceOpen] = useState<boolean>(false);
  const [custodyOpen, setCustodyOpen] = useState<boolean>(false);
  const [openTechnicalIds, setOpenTechnicalIds] = useState<Record<string, boolean>>({});
  const [expandedExhibits, setExpandedExhibits] = useState<Record<string, boolean>>({});
  const [showAllCustody, setShowAllCustody] = useState<boolean>(false);

  // Sticky mobile/small-tablet bottom bar visibility state
  const [topSummaryOutOfView, setTopSummaryOutOfView] = useState<boolean>(false);
  const [isKeyboardVisible, setIsKeyboardVisible] = useState<boolean>(false);

  // Browser tab title
  useEffect(() => {
    const previousTitle = document.title;
    document.title = 'Verify a court dossier | CIPHORA';
    return () => {
      document.title = previousTitle;
    };
  }, []);

  // Track responsive widths & virtual keyboard presence
  useEffect(() => {
    const handleResize = () => {
      setIsDesktopWidth(window.innerWidth >= 1024);
      setIsStickyViewport(window.innerWidth < 900);
    };
    window.addEventListener('resize', handleResize);

    const vv = window.visualViewport;
    const handleViewport = () => {
      if (!vv) return;
      setIsKeyboardVisible(window.innerHeight - vv.height > 150);
    };
    if (vv) {
      vv.addEventListener('resize', handleViewport);
    }

    return () => {
      window.removeEventListener('resize', handleResize);
      if (vv) vv.removeEventListener('resize', handleViewport);
    };
  }, []);

  // Keep accordion defaults aligned when crossing desktop (1024px) breakpoint
  useEffect(() => {
    setChecksOpen(isDesktopWidth);
    if (!isDesktopWidth) {
      setEvidenceOpen(false);
      setCustodyOpen(false);
    }
  }, [isDesktopWidth]);

  // IntersectionObserver for top summary bar (sticky bottom bar appears ONLY when scrolled out of view)
  useEffect(() => {
    const el = summaryBarRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      setTopSummaryOutOfView(false);
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[0];
        setTopSummaryOutOfView(!entry.isIntersecting && entry.boundingClientRect.bottom < 80);
      },
      { threshold: 0 }
    );
    observer.observe(el);
    return () => observer.disconnect();
  }, [isFormOpen, result, failure, loading]);

  const getBaseVerifyPath = useCallback(
    () => (location.pathname.startsWith('/verify-exhibit') ? '/verify-exhibit' : '/verify'),
    [location.pathname]
  );

  const abortActiveRequest = useCallback(() => {
    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
      abortControllerRef.current = null;
    }
  }, []);

  const stopCamera = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => {
    return () => {
      stopCamera();
      abortActiveRequest();
    };
  }, [stopCamera, abortActiveRequest]);

  useEffect(() => {
    if (activeTab !== 'qr') {
      stopCamera();
    }
  }, [activeTab, stopCamera]);

  const focusFirstFormInput = useCallback((tab: 'reference' | 'upload' | 'qr') => {
    requestAnimationFrame(() => {
      if (tab === 'reference') docketInputRef.current?.focus();
      else if (tab === 'qr') qrInputRef.current?.focus();
      else pdfChooseBtnRef.current?.focus();
    });
  }, []);

  const handleMethodKeyDown = (e: KeyboardEvent<HTMLButtonElement>, currentId: 'reference' | 'upload' | 'qr') => {
    const order: Array<'reference' | 'upload' | 'qr'> = ['reference', 'upload', 'qr'];
    const idx = order.indexOf(currentId);
    let nextId: 'reference' | 'upload' | 'qr' | null = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextId = order[(idx + 1) % order.length];
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextId = order[(idx - 1 + order.length) % order.length];
    } else if (e.key === 'Home') {
      nextId = order[0];
    } else if (e.key === 'End') {
      nextId = order[order.length - 1];
    }
    if (nextId) {
      e.preventDefault();
      setActiveTab(nextId);
      setFormValidationMsg(null);
      requestAnimationFrame(() => tabRefs.current[nextId!]?.focus());
    }
  };

  const resetAccordionStateForNewResult = useCallback(() => {
    setChecksOpen(window.innerWidth >= 1024);
    setEvidenceOpen(false);
    setCustodyOpen(false);
    setOpenTechnicalIds({});
    setExpandedExhibits({});
    setShowAllCustody(false);
  }, []);

  const beginVerificationRequest = useCallback(
    (
      source: 'reference' | 'upload' | 'qr',
      opts?: { dossierText?: string; qrText?: string; file?: File }
    ) => {
      abortActiveRequest();
      const controller = new AbortController();
      abortControllerRef.current = controller;

      const requestId = activeRequestIdRef.current + 1;
      activeRequestIdRef.current = requestId;

      setLoading(true);
      setFailure(null);
      setResult(null);
      setVerifiedAtIso(null);
      setFormValidationMsg(null);
      setCameraError(null);
      resetAccordionStateForNewResult();

      if (source === 'reference') {
        setQrInput('');
        setPendingPdfFile(null);
        if (fileInputRef.current) fileInputRef.current.value = '';
        if (opts?.dossierText !== undefined) setDossierInput(opts.dossierText);
      } else if (source === 'qr') {
        setDossierInput('');
        setPendingPdfFile(null);
        if (fileInputRef.current) fileInputRef.current.value = '';
        if (opts?.qrText !== undefined) setQrInput(opts.qrText);
      } else if (source === 'upload') {
        setDossierInput('');
        setQrInput('');
        if (opts?.file) setPendingPdfFile(opts.file);
      }

      return { requestId, signal: controller.signal };
    },
    [abortActiveRequest, resetAccordionStateForNewResult]
  );

  const pushVerifyUrl = useCallback(
    (targetUrl: string, replace = false) => {
      const currentFull = `${location.pathname}${location.search}`;
      if (targetUrl !== currentFull) {
        skipUrlSyncKeyRef.current = targetUrl;
        navigate(targetUrl, { replace });
      }
    },
    [location.pathname, location.search, navigate]
  );

  const focusAndScrollResultBanner = useCallback(() => {
    if (!moveFocusOnNextResultRef.current) return;
    moveFocusOnNextResultRef.current = false;
    requestAnimationFrame(() => {
      const behavior: ScrollBehavior = prefersReducedMotion() ? 'auto' : 'smooth';
      if (resultSectionRef.current) {
        const rect = resultSectionRef.current.getBoundingClientRect();
        if (rect.top < 72 || rect.top > window.innerHeight * 0.6) {
          window.scrollTo({
            top: Math.max(0, window.scrollY + rect.top - 84),
            behavior,
          });
        }
      }
      bannerHeadingRef.current?.focus({ preventScroll: true });
    });
  }, []);

  const handleReferenceSubmit = useCallback(
    async (dossierNum: string, fromRouteSync = false) => {
      const clean = dossierNum.trim();
      if (!clean) {
        setFormValidationMsg('Enter a court dossier reference number.');
        docketInputRef.current?.focus();
        return;
      }

      const normalized = clean.toUpperCase();
      setLastAttempt({ method: 'reference', value: normalized });

      if (!fromRouteSync) {
        moveFocusOnNextResultRef.current = true;
        pushVerifyUrl(`${getBaseVerifyPath()}/${encodeURIComponent(normalized)}`);
      }

      const { requestId, signal } = beginVerificationRequest('reference', {
        dossierText: normalized,
      });

      try {
        const response = await axios.get<PublicDossierResponse>(
          `/api/public/dossiers/${encodeURIComponent(normalized)}/verify`,
          { signal }
        );
        if (requestId !== activeRequestIdRef.current) return;

        const canonicalNum = response.data?.dossier_number || normalized;
        setResult(response.data);
        setVerifiedAtIso(new Date().toISOString());
        setDossierInput(canonicalNum);
        setIsFormOpen(false);
        focusAndScrollResultBanner();
      } catch (err: any) {
        if (
          requestId !== activeRequestIdRef.current ||
          axios.isCancel(err) ||
          err?.code === 'ERR_CANCELED' ||
          err?.name === 'CanceledError'
        ) {
          return;
        }
        setResult(null);
        const status = err?.response?.status;
        if (status === 404) {
          setFailure({ kind: 'not_found', referenceTried: normalized });
        } else if (status === 429) {
          setFailure({ kind: 'rate_limit', referenceTried: normalized });
        } else {
          setFailure({ kind: 'error', referenceTried: normalized });
        }
        setIsFormOpen(false);
        focusAndScrollResultBanner();
      } finally {
        if (requestId === activeRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [beginVerificationRequest, focusAndScrollResultBanner, getBaseVerifyPath, pushVerifyUrl]
  );

  const handleQrSubmit = useCallback(
    async (rawInput: string, fromRouteSync = false) => {
      const parsed = parseScannedQrInput(rawInput);
      if (parsed.type === 'dossier') {
        setDossierInput(parsed.value);
        await handleReferenceSubmit(parsed.value, fromRouteSync);
        return;
      }

      const token = parsed.type === 'cqrf' ? parsed.value : rawInput.trim();
      if (!token) {
        setFormValidationMsg('Enter a QR code value or verification link.');
        qrInputRef.current?.focus();
        return;
      }

      setLastAttempt({ method: 'qr', value: token });
      if (!fromRouteSync) {
        moveFocusOnNextResultRef.current = true;
        pushVerifyUrl(`${getBaseVerifyPath()}?ref=${encodeURIComponent(token)}`);
      }

      const { requestId, signal } = beginVerificationRequest('qr', { qrText: token });

      try {
        const response = await axios.get<PublicDossierResponse>(
          `/api/public/verify/${encodeURIComponent(token)}`,
          { signal }
        );
        if (requestId !== activeRequestIdRef.current) return;

        setResult(response.data);
        setVerifiedAtIso(new Date().toISOString());
        if (response.data?.dossier_number) {
          setDossierInput(response.data.dossier_number);
        }
        setIsFormOpen(false);
        focusAndScrollResultBanner();
      } catch (err: any) {
        if (
          requestId !== activeRequestIdRef.current ||
          axios.isCancel(err) ||
          err?.code === 'ERR_CANCELED' ||
          err?.name === 'CanceledError'
        ) {
          return;
        }
        setResult(null);
        const status = err?.response?.status;
        if (status === 404 || status === 400 || status === 410) {
          setFailure({ kind: 'not_found', referenceTried: shortenHex(token, 12, 8) });
        } else if (status === 429) {
          setFailure({ kind: 'rate_limit', referenceTried: shortenHex(token, 12, 8) });
        } else {
          setFailure({ kind: 'error', referenceTried: shortenHex(token, 12, 8) });
        }
        setIsFormOpen(false);
        focusAndScrollResultBanner();
      } finally {
        if (requestId === activeRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [
      beginVerificationRequest,
      focusAndScrollResultBanner,
      getBaseVerifyPath,
      handleReferenceSubmit,
      pushVerifyUrl,
    ]
  );

  const handleFileUpload = useCallback(
    async (file: File) => {
      if (!file.name.toLowerCase().endsWith('.pdf')) {
        setFormValidationMsg('Only PDF court dossier files are accepted.');
        return;
      }

      setLastAttempt({ method: 'upload', file });
      moveFocusOnNextResultRef.current = true;

      const basePath = getBaseVerifyPath();
      if (`${location.pathname}${location.search}` !== basePath) {
        pushVerifyUrl(basePath);
      }

      const { requestId, signal } = beginVerificationRequest('upload', { file });

      const formData = new FormData();
      formData.append('file', file);

      try {
        const response = await axios.post<PublicDossierResponse>(
          '/api/public/dossiers/verify-upload',
          formData,
          { headers: { 'Content-Type': 'multipart/form-data' }, signal }
        );
        if (requestId !== activeRequestIdRef.current) return;

        setResult(response.data);
        setVerifiedAtIso(new Date().toISOString());
        if (response.data?.dossier_number) {
          setDossierInput(response.data.dossier_number);
        }
        setIsFormOpen(false);
        focusAndScrollResultBanner();
      } catch (err: any) {
        if (
          requestId !== activeRequestIdRef.current ||
          axios.isCancel(err) ||
          err?.code === 'ERR_CANCELED' ||
          err?.name === 'CanceledError'
        ) {
          return;
        }
        setResult(null);
        const status = err?.response?.status;
        if (status === 404) {
          setFailure({ kind: 'not_found', referenceTried: file.name });
        } else if (status === 429) {
          setFailure({ kind: 'rate_limit', referenceTried: file.name });
        } else {
          setFailure({ kind: 'error', referenceTried: file.name });
        }
        setIsFormOpen(false);
        focusAndScrollResultBanner();
      } finally {
        if (requestId === activeRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [
      beginVerificationRequest,
      focusAndScrollResultBanner,
      getBaseVerifyPath,
      location.pathname,
      location.search,
      pushVerifyUrl,
    ]
  );

  const handleFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    setFormValidationMsg(null);
    if (activeTab === 'reference') {
      handleReferenceSubmit(dossierInput, false);
    } else if (activeTab === 'qr') {
      handleQrSubmit(qrInput, false);
    } else {
      if (!pendingPdfFile) {
        setFormValidationMsg('Choose a PDF court dossier file to verify.');
        pdfChooseBtnRef.current?.focus();
        return;
      }
      handleFileUpload(pendingPdfFile);
    }
  };

  const handleTryAgain = () => {
    if (!lastAttempt) {
      setFailure(null);
      setIsFormOpen(true);
      focusFirstFormInput(activeTab);
      return;
    }
    if (lastAttempt.method === 'reference' && lastAttempt.value) {
      handleReferenceSubmit(lastAttempt.value, true);
    } else if (lastAttempt.method === 'qr' && lastAttempt.value) {
      handleQrSubmit(lastAttempt.value, true);
    } else if (lastAttempt.method === 'upload' && lastAttempt.file) {
      handleFileUpload(lastAttempt.file);
    }
  };

  const handleOpenVerifyAnother = (scrollTopFirst = false) => {
    setFormValidationMsg(null);
    setIsFormOpen(true);
    if (scrollTopFirst) {
      window.scrollTo({
        top: 0,
        behavior: prefersReducedMotion() ? 'auto' : 'smooth',
      });
    }
    focusFirstFormInput(activeTab);
  };

  const startCameraScan = async () => {
    setCameraError(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setCameraError('Live camera access is unavailable here. Upload a QR image or paste the QR code value instead.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
      streamRef.current = stream;
      setCameraActive(true);
      setTimeout(() => {
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          videoRef.current.play().catch(() => {});
          const tick = () => {
            const vid = videoRef.current;
            const cvs = canvasRef.current;
            if (!vid || !cvs || !streamRef.current) return;
            if (vid.readyState === vid.HAVE_ENOUGH_DATA && vid.videoWidth > 0) {
              cvs.width = vid.videoWidth;
              cvs.height = vid.videoHeight;
              const ctx = cvs.getContext('2d');
              if (ctx) {
                ctx.drawImage(vid, 0, 0, cvs.width, cvs.height);
                const imgData = ctx.getImageData(0, 0, cvs.width, cvs.height);
                const decoded = jsQR(imgData.data, imgData.width, imgData.height);
                if (decoded?.data) {
                  stopCamera();
                  setQrInput(decoded.data);
                  handleQrSubmit(decoded.data);
                  return;
                }
              }
            }
            rafRef.current = requestAnimationFrame(tick);
          };
          rafRef.current = requestAnimationFrame(tick);
        }
      }, 60);
    } catch (err: any) {
      stopCamera();
      setCameraError(
        err?.name === 'NotAllowedError'
          ? 'Camera permission was denied. Upload a QR image or paste the code instead.'
          : 'Could not start the camera. Upload a QR image or paste the code instead.'
      );
    }
  };

  const handleQrImageUpload = (file: File) => {
    setFormValidationMsg(null);
    setCameraError(null);
    const img = new Image();
    const objectUrl = URL.createObjectURL(file);
    img.onload = () => {
      try {
        const cvs = canvasRef.current || document.createElement('canvas');
        cvs.width = img.width || 400;
        cvs.height = img.height || 400;
        const ctx = cvs.getContext('2d');
        if (!ctx) {
          setFormValidationMsg('Could not read the selected image.');
          return;
        }
        ctx.fillStyle = '#FFFFFF';
        ctx.fillRect(0, 0, cvs.width, cvs.height);
        ctx.drawImage(img, 0, 0, cvs.width, cvs.height);
        const imgData = ctx.getImageData(0, 0, cvs.width, cvs.height);
        const decoded = jsQR(imgData.data, imgData.width, imgData.height);
        if (!decoded?.data) {
          setFormValidationMsg('No readable QR code was found in that image.');
          return;
        }
        setQrInput(decoded.data);
        handleQrSubmit(decoded.data);
      } finally {
        URL.revokeObjectURL(objectUrl);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      setFormValidationMsg('Unsupported or unreadable QR image file.');
    };
    img.src = objectUrl;
  };

  // Sync URL params and browser Back/Forward navigation
  useEffect(() => {
    const fullLocationKey = `${location.pathname}${location.search}`;
    if (skipUrlSyncKeyRef.current === fullLocationKey) {
      skipUrlSyncKeyRef.current = null;
      prevLocationKeyRef.current = fullLocationKey;
      return;
    }
    skipUrlSyncKeyRef.current = null;

    const prevKey = prevLocationKeyRef.current;
    prevLocationKeyRef.current = fullLocationKey;

    const refToken = searchParams.get('ref');
    if (refToken) {
      setActiveTab('qr');
      setIsFormOpen(false);
      handleQrSubmit(refToken, true);
      return;
    }

    const target = routeDossierNumber || searchParams.get('dossier');
    if (target) {
      setActiveTab('reference');
      setIsFormOpen(false);
      handleReferenceSubmit(target, true);
      return;
    }

    if (prevKey !== null && prevKey !== fullLocationKey) {
      abortActiveRequest();
      activeRequestIdRef.current += 1;
      setLoading(false);
      setFailure(null);
      setResult(null);
      setVerifiedAtIso(null);
      setDossierInput('');
      setQrInput('');
      setPendingPdfFile(null);
      setFormValidationMsg(null);
      setIsFormOpen(true);
      resetAccordionStateForNewResult();
    }
  }, [
    abortActiveRequest,
    handleQrSubmit,
    handleReferenceSubmit,
    location.pathname,
    location.search,
    resetAccordionStateForNewResult,
    routeDossierNumber,
    searchParams,
  ]);

  // Derived result state
  const summary = result?.verification_summary;
  const p4 = summary?.plane_4_physical_evidence;
  const exhibits = result?.exhibits || [];
  const custodyTimeline = result?.custody_timeline || [];

  const isRevoked = Boolean(
    result &&
      (result.is_revoked ||
        summary?.plane_3_database_sync?.is_revoked ||
        result.status?.toUpperCase() === 'REVOKED' ||
        summary?.lifecycle_status?.toUpperCase() === 'REVOKED')
  );
  const isValid = Boolean(result && summary && summary.overall_authentic && !isRevoked);

  const checks = result && summary ? buildVerificationChecks(result, summary, isRevoked) : [];
  const checksSummary = checks.length > 0 ? summarizeChecks(checks) : '';

  // Evidence summary (counts verified vs exceptions cleanly without repeated pills)
  const verifiedExhibitCount = exhibits.filter((ex) => {
    const match = p4?.exhibits_checked?.find((c) => c.exhibit_code === ex.exhibit_code);
    return match ? match.verified : p4?.verified === true;
  }).length;
  const evidenceCheckedAvailable = Boolean(
    summary && summary.verification_mode !== 'UPLOADED_PDF' && p4?.verified !== null
  );
  const evidenceExceptions = exhibits.length - verifiedExhibitCount;
  const evidenceSummary =
    exhibits.length === 0
      ? 'No exhibits listed'
      : !evidenceCheckedAvailable
        ? `${exhibits.length} ${exhibits.length === 1 ? 'exhibit' : 'exhibits'}, file check not available`
        : verifiedExhibitCount === exhibits.length
          ? `${exhibits.length} ${exhibits.length === 1 ? 'exhibit' : 'exhibits'}, all verified`
          : `${exhibits.length} ${exhibits.length === 1 ? 'exhibit' : 'exhibits'}, ${verifiedExhibitCount} verified, ${evidenceExceptions} ${evidenceExceptions === 1 ? 'exception' : 'exceptions'}`;

  // Custody summary & latest 3 events
  const custodyExceptionsCount = custodyTimeline.filter((ev) => isCustodyException(ev).isException).length;
  const custodySummary =
    custodyTimeline.length === 0
      ? 'No custody events recorded'
      : custodyExceptionsCount === 0
        ? `${custodyTimeline.length} ${custodyTimeline.length === 1 ? 'event' : 'events'}, all verified`
        : `${custodyTimeline.length} ${custodyTimeline.length === 1 ? 'event' : 'events'}, ${custodyExceptionsCount} ${custodyExceptionsCount === 1 ? 'exception' : 'exceptions'}`;

  const visibleCustodyEvents = showAllCustody
    ? custodyTimeline
    : custodyTimeline.slice(-3);

  // Single controlled banner data
  let bannerLabel = '';
  let bannerDateText = '';
  let bannerSentence = '';
  let bannerBorderClass = 'border-[#2B2B34]';
  let bannerBgClass = 'bg-[#111113]';
  let bannerPillClass = 'bg-[#1C1C22] text-[#E4E4E7] border-[#3A3A44]';
  let docButtonLabel: string | null = null;
  let docButtonIsPrimary = false;

  if (result && summary) {
    if (isValid) {
      bannerLabel = 'Verified';
      bannerDateText = formatDateTimeIST(verifiedAtIso);
      bannerSentence = 'This dossier matches the court record.';
      bannerBgClass = 'bg-[#0F1712]';
      bannerBorderClass = 'border-[#1F5134]';
      bannerPillClass = 'bg-[#12261A] text-[#86EFAC] border-[#22C55E]/50';
      docButtonLabel = 'Download verification certificate';
      docButtonIsPrimary = true;
    } else if (isRevoked) {
      bannerLabel = 'Revoked';
      bannerDateText = result.revoked_at
        ? formatDateOnlyIST(result.revoked_at)
        : formatDateTimeIST(verifiedAtIso);
      bannerSentence = 'This dossier was revoked by the issuing office. Do not rely on it.';
      bannerBgClass = 'bg-[#1C1011]';
      bannerBorderClass = 'border-[#E5484D]/55';
      bannerPillClass = 'bg-[#2B1215] text-[#FCA5A5] border-[#E5484D]/60';
      docButtonLabel = 'Download revocation notice';
      docButtonIsPrimary = false;
    } else {
      bannerLabel = 'Document has been altered';
      bannerDateText = formatDateTimeIST(verifiedAtIso);
      bannerSentence =
        'This file does not match the court record. Do not rely on it. Contact the issuing office for a new copy.';
      bannerBgClass = 'bg-[#1C1011]';
      bannerBorderClass = 'border-[#E5484D]/55';
      bannerPillClass = 'bg-[#2B1215] text-[#FCA5A5] border-[#E5484D]/60';
      docButtonLabel = null;
    }
  }

  const certificateUrl = result
    ? `/api/public/dossiers/${encodeURIComponent(result.dossier_number)}/certificate`
    : '#';

  const currentSummaryReference =
    result?.dossier_number ||
    failure?.referenceTried ||
    lastAttempt?.value ||
    lastAttempt?.file?.name ||
    dossierInput.trim() ||
    qrInput.trim() ||
    '';

  const hasActiveContext = Boolean(result || failure || currentSummaryReference);
  const resultRenderKey = result && summary
    ? `${result.dossier_number}:${summary.verification_mode}:${result.version ?? 1}:${result.status}:${result.submitted_pdf_sha256 || result.public_reference || ''}`
    : 'none';

  const showBottomStickyBar =
    isStickyViewport &&
    topSummaryOutOfView &&
    !isFormOpen &&
    !isKeyboardVisible &&
    hasActiveContext;

  // Shared key facts rows (ordered cleanly)
  const keyFacts = result
    ? [
        {
          id: 'dossier-ref',
          label: 'Dossier reference',
          value: result.dossier_number,
          mono: true,
          copyValue: result.dossier_number,
          spanTwoMobile: true,
        },
        {
          id: 'fir-ref',
          label: 'FIR reference',
          value: result.case_fir_no || 'Not available',
          mono: true,
        },
        {
          id: 'case',
          label: 'Case',
          value: result.crime_offense || 'Not available',
        },
        {
          id: 'exhibits',
          label: 'Certified exhibits',
          value: `${result.exhibit_count ?? exhibits.length} (${
            result.dossier_scope === 'CASE_BUNDLE' ? 'Case bundle' : 'Single exhibit'
          })`,
        },
        {
          id: 'institution',
          label: 'Issuing institution',
          value: result.issuing_institution || 'Not available',
        },
        {
          id: 'issued-on',
          label: 'Issued on',
          value: formatDateTimeIST(result.issued_at || result.issuance_timestamp_utc),
        },
        {
          id: 'public-ref',
          label: 'Public reference',
          value: result.public_reference
            ? shortenHex(result.public_reference, 10, 8)
            : 'Not issued',
          mono: true,
          fullValueTitle: result.public_reference || undefined,
          copyValue: result.public_reference || undefined,
        },
      ]
    : [];

  const renderDocumentButton = (extraClass = '') => {
    if (!docButtonLabel || !result) return null;
    return (
      <a
        href={certificateUrl}
        download={`CIPHORA_${isRevoked ? 'Revocation_Notice' : 'Certificate'}_${result.dossier_number}.pdf`}
        className={`h-11 px-5 rounded-[10px] text-[14px] font-semibold inline-flex items-center justify-center whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] ${
          docButtonIsPrimary
            ? 'bg-[#16291D] hover:bg-[#1D3526] border border-[#22C55E]/60 text-[#F5F5F5]'
            : 'bg-[#18181D] hover:border-[#52525E] border border-[#3A3A44] text-[#F5F5F5]'
        } ${extraClass}`}
      >
        {docButtonLabel}
      </a>
    );
  };

  const renderAccordions = () => (
    <div className="space-y-3">
      {/* Accordion 1: Verification checks */}
      <div className="bg-[#111113] border border-[#232329] rounded-[14px]">
        <button
          type="button"
          onClick={() => setChecksOpen((prev) => !prev)}
          aria-expanded={checksOpen}
          className="group w-full min-h-[64px] px-5 py-3 flex items-center justify-between gap-4 text-left cursor-pointer rounded-[14px] hover:bg-white/[0.02] transition-colors"
        >
          <div className="min-w-0">
            <div className="text-[15.5px] font-semibold text-[#F5F5F5]">Verification checks</div>
            <div className="text-[13px] text-[#A3A3A3] mt-0.5">{checksSummary}</div>
          </div>
          <span className="text-[13px] font-semibold text-[#D4D4D8] group-hover:text-[#F5F5F5] group-hover:underline underline-offset-4 shrink-0">
            {checksOpen ? 'Hide' : 'Show'}
          </span>
        </button>

        {checksOpen && (
          <div className="px-5 pb-5 pt-2 border-t border-white/[0.07] divide-y divide-white/[0.06]">
            {checks.map((chk) => {
              const techOpen = Boolean(openTechnicalIds[chk.id]);
              return (
                <div key={chk.id} className="py-4 first:pt-3 last:pb-1 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="text-[14.5px] font-semibold text-[#F5F5F5]">{chk.label}</div>
                    <span
                      className={`inline-flex items-center px-2.5 py-0.5 rounded-[6px] text-[12px] font-semibold border ${getOutcomeBadgeClasses(chk.outcome)}`}
                    >
                      {chk.outcome}
                    </span>
                  </div>

                  <p className="text-[16px] md:text-[14px] text-[#CFC9BB] leading-relaxed max-w-[72ch]">
                    {chk.sentence}
                  </p>

                  <div>
                    <button
                      type="button"
                      onClick={() =>
                        setOpenTechnicalIds((prev) => ({ ...prev, [chk.id]: !prev[chk.id] }))
                      }
                      aria-expanded={techOpen}
                      className="min-h-[44px] md:min-h-0 inline-flex items-center text-[13px] md:text-[12.5px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] underline-offset-4 hover:underline cursor-pointer rounded-[4px]"
                    >
                      {techOpen ? 'Hide technical details' : 'Show technical details'}
                    </button>

                    {techOpen && (
                      <div className="mt-2.5 p-3.5 rounded-[10px] bg-[#0B0B0D] border border-white/[0.07]">
                        {chk.technicalFields.map((field) => (
                          <TechnicalDetailsRow key={field.label} field={field} />
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Accordion 2: Evidence */}
      <div className="bg-[#111113] border border-[#232329] rounded-[14px]">
        <button
          type="button"
          onClick={() => setEvidenceOpen((prev) => !prev)}
          aria-expanded={evidenceOpen}
          className="group w-full min-h-[64px] px-5 py-3 flex items-center justify-between gap-4 text-left cursor-pointer rounded-[14px] hover:bg-white/[0.02] transition-colors"
        >
          <div className="min-w-0">
            <div className="text-[15.5px] font-semibold text-[#F5F5F5]">Evidence</div>
            <div className="text-[13px] text-[#A3A3A3] mt-0.5">{evidenceSummary}</div>
          </div>
          <span className="text-[13px] font-semibold text-[#D4D4D8] group-hover:text-[#F5F5F5] group-hover:underline underline-offset-4 shrink-0">
            {evidenceOpen ? 'Hide' : 'Show'}
          </span>
        </button>

        {evidenceOpen && (
          <div className="px-5 pb-5 pt-2 border-t border-white/[0.07] divide-y divide-white/[0.06]">
            {exhibits.length === 0 ? (
              <p className="py-4 text-[14px] text-[#A3A3A3]">
                No evidence exhibits are listed on this dossier record.
              </p>
            ) : (
              exhibits.map((ex, idx) => {
                const key = ex.exhibit_code || String(idx);
                const isOpen = Boolean(expandedExhibits[key]);
                const p4Match = p4?.exhibits_checked?.find(
                  (c) => c.exhibit_code === ex.exhibit_code
                );
                const isRowVerified = p4Match ? p4Match.verified : p4?.verified === true;
                const resultWord = !evidenceCheckedAvailable
                  ? 'Not checked'
                  : isRowVerified
                    ? 'Verified'
                    : 'Mismatch';
                const isException = evidenceCheckedAvailable && !isRowVerified;

                return (
                  <div key={key} className="py-3.5 first:pt-3 last:pb-1">
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                      <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                        <span className="text-[13px] font-mono font-semibold text-[#E4E4E7] shrink-0">
                          {ex.exhibit_code}
                        </span>
                        <span className="text-[14.5px] font-medium text-[#F5F5F5] [overflow-wrap:anywhere]">
                          {formatExhibitLabel(ex.logical_filename, ex.exhibit_code)}
                        </span>
                      </div>

                      <div className="flex items-center justify-between sm:justify-end gap-3 shrink-0">
                        {isException ? (
                          <span className="inline-flex items-center px-2.5 py-0.5 rounded-[6px] text-[12px] font-semibold border bg-[#2B1215] text-[#FCA5A5] border-[#E5484D]/55">
                            {resultWord}
                          </span>
                        ) : (
                          <span className="text-[13px] font-medium text-[#A3A3A3]">
                            {resultWord}
                          </span>
                        )}

                        <button
                          type="button"
                          onClick={() =>
                            setExpandedExhibits((prev) => ({ ...prev, [key]: !prev[key] }))
                          }
                          aria-expanded={isOpen}
                          className="min-h-[44px] md:min-h-[36px] px-3 rounded-[8px] border border-[#333333] hover:border-[#4A4A55] text-[13px] md:text-[12.5px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:underline underline-offset-4 cursor-pointer transition-colors"
                        >
                          {isOpen ? 'Hide proof' : 'Inspect proof'}
                        </button>
                      </div>
                    </div>

                    {isOpen && (
                      <div className="mt-3 p-3.5 rounded-[10px] bg-[#0B0B0D] border border-white/[0.07] space-y-2">
                        <TechnicalDetailsRow
                          field={{
                            label: 'Stored file name',
                            value: ex.logical_filename,
                            copyable: false,
                          }}
                        />
                        <TechnicalDetailsRow
                          field={{
                            label: 'Exhibit SHA-256 baseline',
                            value: ex.baseline_sha256,
                            copyable: true,
                          }}
                        />
                        {ex.md5_hash && (
                          <TechnicalDetailsRow
                            field={{
                              label: 'MD5 digest',
                              value: ex.md5_hash,
                              copyable: true,
                            }}
                          />
                        )}
                        {ex.leaf_sha256 && (
                          <TechnicalDetailsRow
                            field={{
                              label: 'RFC 6962 leaf digest',
                              value: ex.leaf_sha256,
                              copyable: true,
                            }}
                          />
                        )}
                        {(ex.inclusion_proof || []).length > 0 && (
                          <div className="pt-2 space-y-1.5">
                            <div className="text-[12px] font-semibold text-[#A3A3A3]">
                              Merkle inclusion proof path ({ex.inclusion_proof?.length} sibling steps)
                            </div>
                            {ex.inclusion_proof?.map((step, sIdx) => (
                              <div
                                key={sIdx}
                                className="flex items-center justify-between gap-2 px-3 py-2 rounded-[8px] bg-[#111113] border border-white/[0.06]"
                              >
                                <div className="min-w-0 text-[13px] font-mono text-[#CFC9BB] [overflow-wrap:anywhere]">
                                  <span className="text-[#E4E4E7] mr-2">
                                    [{step.position.toUpperCase()}]
                                  </span>
                                  {step.hash}
                                </div>
                                <CopyButton
                                  value={step.hash}
                                  ariaLabel={`Copy proof step ${sIdx + 1}`}
                                />
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        )}
      </div>

      {/* Accordion 3: Custody timeline */}
      <div className="bg-[#111113] border border-[#232329] rounded-[14px]">
        <button
          type="button"
          onClick={() => setCustodyOpen((prev) => !prev)}
          aria-expanded={custodyOpen}
          className="group w-full min-h-[64px] px-5 py-3 flex items-center justify-between gap-4 text-left cursor-pointer rounded-[14px] hover:bg-white/[0.02] transition-colors"
        >
          <div className="min-w-0">
            <div className="text-[15.5px] font-semibold text-[#F5F5F5]">Custody timeline</div>
            <div className="text-[13px] text-[#A3A3A3] mt-0.5">{custodySummary}</div>
          </div>
          <span className="text-[13px] font-semibold text-[#D4D4D8] group-hover:text-[#F5F5F5] group-hover:underline underline-offset-4 shrink-0">
            {custodyOpen ? 'Hide' : 'Show'}
          </span>
        </button>

        {custodyOpen && (
          <div className="px-5 pb-5 pt-2 border-t border-white/[0.07]">
            {custodyTimeline.length === 0 ? (
              <p className="py-4 text-[14px] text-[#A3A3A3]">
                No custody events are recorded in this dossier snapshot.
              </p>
            ) : (
              <div className="divide-y divide-white/[0.06]">
                {visibleCustodyEvents.map((ev, i) => {
                  const exception = isCustodyException(ev);
                  return (
                    <div
                      key={ev.custody_sequence ?? i}
                      className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[13px] font-mono font-semibold text-[#E4E4E7]">
                            {ev.exhibit_code || 'EXH-01'}
                          </span>
                          <span className="text-[14.5px] font-medium text-[#F5F5F5]">
                            {formatActionLabel(ev.action_type)}
                          </span>
                        </div>
                        <div className="text-[13px] font-mono text-[#A3A3A3] mt-0.5">
                          {formatDateTimeIST(ev.event_timestamp)}
                        </div>
                      </div>

                      {exception.isException && (
                        <span className="self-start sm:self-auto inline-flex items-center px-2.5 py-0.5 rounded-[6px] text-[12px] font-semibold border bg-[#2B1215] text-[#FCA5A5] border-[#E5484D]/55 shrink-0">
                          {exception.label}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {custodyTimeline.length > 3 && (
              <div className="pt-3 mt-1 border-t border-white/[0.06]">
                <button
                  type="button"
                  onClick={() => setShowAllCustody((prev) => !prev)}
                  aria-expanded={showAllCustody}
                  className="min-h-[40px] px-3.5 rounded-[8px] border border-[#333333] hover:border-[#4A4A55] text-[13px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:underline underline-offset-4 cursor-pointer transition-colors"
                >
                  {showAllCustody
                    ? 'Show latest 3 events'
                    : `Show all ${custodyTimeline.length} events`}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );

  const lookupMethodMeta: Record<
    'reference' | 'upload' | 'qr',
    { label: string; hint: string }
  > = {
    reference: {
      label: 'Dossier or public reference number',
      hint: 'Printed on the dossier cover sheet (DOS-...) or embedded in its public QR identifier (CQRF....).',
    },
    upload: {
      label: 'Signed court dossier PDF',
      hint: 'PDF only, up to 20 MB. Verification compares the embedded manifest and exhibit digest.',
    },
    qr: {
      label: 'QR code text or verification link',
      hint: 'Paste the scanned QR text, or upload a QR image / scan directly using your camera.',
    },
  };

  const renderLookupForm = (compactDrawer: boolean) => (
    <div
      className={`w-full rounded-[14px] bg-[#111113] border ${
        compactDrawer ? 'border-[#2B2B34] p-6 space-y-5' : 'border-[#232329] p-6 md:p-7 space-y-5'
      }`}
    >
      {compactDrawer ? (
        <div className="flex items-center justify-between gap-3">
          <span className="text-[15px] font-semibold text-[#F5F5F5]">
            Check another court dossier
          </span>
          <button
            type="button"
            onClick={() => {
              setIsFormOpen(false);
              setFormValidationMsg(null);
              requestAnimationFrame(() => verifyAnotherBtnRef.current?.focus());
            }}
            className="min-h-[44px] sm:min-h-0 inline-flex items-center text-[13.5px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:underline underline-offset-4 cursor-pointer rounded-[4px] px-1 py-0.5"
          >
            Cancel
          </button>
        </div>
      ) : (
        <div className="space-y-1">
          <h2 className="text-[17px] font-semibold text-[#F5F5F5] tracking-[-0.01em]">
            Verify a dossier record
          </h2>
          <p className="text-[13.5px] text-[#A3A3A3]">
            Choose a verification method and submit the dossier reference, PDF document, or QR payload.
          </p>
        </div>
      )}

      <form onSubmit={handleFormSubmit} className="space-y-4">
        {/* Row 1: Method selector (3 equal-width separate buttons, never squished beside the input) */}
        <div className={compactDrawer ? 'max-w-[500px]' : 'w-full'}>
          <div
            role="tablist"
            aria-label="Verification method"
            className="grid grid-cols-3 gap-2.5 w-full"
          >
            {(
              [
                { id: 'reference', label: 'Docket reference' },
                { id: 'upload', label: 'PDF file' },
                { id: 'qr', label: 'QR code' },
              ] as const
            ).map((m) => {
              const isSelected = activeTab === m.id;
              return (
                <button
                  key={m.id}
                  ref={(el) => {
                    tabRefs.current[m.id] = el;
                  }}
                  type="button"
                  role="tab"
                  aria-selected={isSelected}
                  tabIndex={isSelected ? 0 : -1}
                  onKeyDown={(e) => handleMethodKeyDown(e, m.id)}
                  onClick={() => {
                    setActiveTab(m.id);
                    setFormValidationMsg(null);
                  }}
                  className={`min-w-0 h-11 sm:h-12 px-2 sm:px-4 rounded-[10px] border text-[13px] sm:text-[14px] font-semibold leading-[1.15] min-[440px]:whitespace-nowrap inline-flex items-center justify-center text-center transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-[#F5C542]/10 border-[#F5C542] text-[#F5C542]'
                      : 'bg-[#0B0B0D] border-[#2E2E36] text-[#E4E4E7] hover:bg-white/[0.04]'
                  }`}
                >
                  {m.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Row 2: Active method label + input + single solid gold Verify button */}
        <div className="space-y-2">
          <label
            htmlFor={
              activeTab === 'reference'
                ? 'dossier-reference-input'
                : activeTab === 'upload'
                  ? 'pdf-upload'
                  : 'qr-code-input'
            }
            className="block text-[13px] font-medium text-[#D4D4D8]"
          >
            {lookupMethodMeta[activeTab].label}
          </label>

          <div className="flex flex-col sm:flex-row sm:items-center gap-3">
            <div className="w-full sm:flex-1 min-w-0">
              {activeTab === 'reference' && (
                <input
                  ref={docketInputRef}
                  id="dossier-reference-input"
                  type="text"
                  aria-label="Docket reference"
                  value={dossierInput}
                  onChange={(e) => setDossierInput(e.target.value)}
                  placeholder="e.g. DOS-20261218-C50-8E36FED0"
                  className="w-full h-12 px-3.5 rounded-[10px] bg-[#0B0B0D] border border-[#2E2E36] text-[15px] font-mono uppercase text-[#F5F5F5] placeholder:font-sans placeholder:text-[13.5px] sm:placeholder:text-[15px] placeholder:normal-case placeholder:tracking-normal placeholder:text-[#9A9AA4] focus-visible:border-[#F5C542]"
                />
              )}

              {activeTab === 'upload' && (
                <div
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDragActive(true);
                  }}
                  onDragLeave={() => setDragActive(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDragActive(false);
                    const dropped = e.dataTransfer.files?.[0];
                    if (dropped) {
                      setPendingPdfFile(dropped);
                      setFormValidationMsg(null);
                    }
                  }}
                  className={`w-full min-h-[48px] px-3 py-1.5 rounded-[10px] border flex items-center gap-3 transition-colors ${
                    dragActive
                      ? 'border-[#F5C542] bg-[#F5C542]/10'
                      : 'border-[#2E2E36] bg-[#0B0B0D]'
                  }`}
                >
                  <input
                    ref={fileInputRef}
                    type="file"
                    id="pdf-upload"
                    accept=".pdf,application/pdf"
                    className="hidden"
                    onChange={(e) => {
                      const selected = e.target.files?.[0];
                      if (selected) {
                        setPendingPdfFile(selected);
                        setFormValidationMsg(null);
                      }
                      e.target.value = '';
                    }}
                  />
                  <button
                    ref={pdfChooseBtnRef}
                    type="button"
                    onClick={() => fileInputRef.current?.click()}
                    className="h-9 px-3.5 rounded-[8px] border border-[#3A3A44] bg-[#16161A] hover:bg-white/[0.04] hover:border-[#4A4A55] text-[13.5px] font-medium text-[#F5F5F5] shrink-0 whitespace-nowrap cursor-pointer transition-colors"
                  >
                    Choose a PDF
                  </button>
                  <span
                    className={`text-[14px] min-w-0 flex-1 truncate ${
                      pendingPdfFile ? 'text-[#F5F5F5] font-medium' : 'text-[#9A9AA4]'
                    }`}
                    title={pendingPdfFile?.name}
                  >
                    {pendingPdfFile ? pendingPdfFile.name : 'No file selected'}
                  </span>
                </div>
              )}

              {activeTab === 'qr' && (
                <input
                  ref={qrInputRef}
                  id="qr-code-input"
                  type="text"
                  aria-label="QR code"
                  value={qrInput}
                  onChange={(e) => setQrInput(e.target.value)}
                  placeholder="Paste the QR code text or verification link"
                  className="w-full h-12 px-3.5 rounded-[10px] bg-[#0B0B0D] border border-[#2E2E36] text-[15px] font-mono text-[#F5F5F5] placeholder:font-sans placeholder:text-[15px] placeholder:tracking-normal placeholder:text-[#9A9AA4] focus-visible:border-[#F5C542]"
                />
              )}
            </div>

            {/* Only solid gold control in the form (48px height, min-width 116px) */}
            <button
              type="submit"
              disabled={loading}
              className="w-full sm:w-auto min-w-[116px] h-12 px-6 rounded-[10px] bg-[var(--gold)] hover:bg-[#FFD84D] text-[var(--gold-ink)] text-[14px] font-semibold shrink-0 whitespace-nowrap disabled:opacity-50 cursor-pointer transition-colors"
            >
              {loading ? 'Verifying...' : 'Verify'}
            </button>
          </div>

          <p className="text-[13px] text-[#9A9AA4] leading-relaxed">
            {lookupMethodMeta[activeTab].hint}
          </p>
        </div>

        {activeTab === 'qr' && (
          <div className="space-y-3 pt-0.5">
            <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-center gap-2.5">
              <input
                ref={qrImageInputRef}
                type="file"
                accept="image/*"
                className="hidden"
                onChange={(e) => {
                  const selected = e.target.files?.[0];
                  if (selected) handleQrImageUpload(selected);
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                onClick={() => qrImageInputRef.current?.click()}
                className="w-full sm:w-auto min-h-[44px] sm:min-h-0 sm:h-10 px-4 rounded-[8px] border border-[#333333] bg-transparent hover:bg-white/[0.04] hover:border-[#4A4A55] text-[13.5px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:underline underline-offset-4 inline-flex items-center justify-center whitespace-nowrap cursor-pointer transition-colors"
              >
                Upload QR image
              </button>

              {cameraActive ? (
                <button
                  type="button"
                  onClick={stopCamera}
                  className="w-full sm:w-auto min-h-[44px] sm:min-h-0 sm:h-10 px-4 rounded-[8px] border border-[#E5484D]/50 bg-transparent hover:bg-[#2B1215]/50 text-[13.5px] font-medium text-[#FCA5A5] hover:underline underline-offset-4 inline-flex items-center justify-center whitespace-nowrap cursor-pointer transition-colors"
                >
                  Stop camera
                </button>
              ) : (
                <button
                  type="button"
                  onClick={startCameraScan}
                  className="w-full sm:w-auto min-h-[44px] sm:min-h-0 sm:h-10 px-4 rounded-[8px] border border-[#333333] bg-transparent hover:bg-white/[0.04] hover:border-[#4A4A55] text-[13.5px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:underline underline-offset-4 inline-flex items-center justify-center whitespace-nowrap cursor-pointer transition-colors"
                >
                  Scan with camera
                </button>
              )}
            </div>

            {cameraActive && (
              <video
                ref={videoRef}
                className="w-full max-w-[420px] h-48 object-cover rounded-[10px] border border-[#26262C] bg-black"
                muted
                playsInline
              />
            )}
            {cameraError && (
              <p className="text-[13px] text-[#FCA5A5]">{cameraError}</p>
            )}
          </div>
        )}

        {formValidationMsg && (
          <p role="alert" className="text-[13px] text-[#FCA5A5]">
            {formValidationMsg}
          </p>
        )}

        {!compactDrawer && (
          <div className="pt-4 border-t border-white/[0.07] text-[12.5px] text-[#8A8A96]">
            Read-only public verification. No file contents or lookup entries are retained outside temporary integrity processing.
          </div>
        )}
      </form>
    </div>
  );

  return (
    <PublicInfoLayout activePage="verify" showBackLink={false} showVerifyCallout={false}>
      <canvas ref={canvasRef} className="hidden" />

      <div
        className={`space-y-8 text-left ${
          showBottomStickyBar ? 'pb-24 min-[900px]:pb-0' : ''
        }`}
      >
        {/* Back to sign in (32px below header via main's pt-8, 16px above H1) + Page Heading */}
        <div>
          <div className="mb-4">
            <Link
              to="/login"
              className="inline-flex items-center min-h-[44px] sm:min-h-0 -my-2.5 sm:my-0 text-[14px] font-medium text-[#A3A3A3] hover:text-[#F5F5F5] hover:underline underline-offset-4 transition-colors rounded-[4px]"
            >
              Back to sign in
            </Link>
          </div>
          <header className="space-y-2 max-w-[760px]">
            <h1 className="text-[28px] md:text-[32px] font-extrabold text-[#F5F5F5] tracking-[-0.02em] leading-[1.18]">
              Verify a court dossier
            </h1>
            <p className="text-[16px] md:text-[15px] text-[#A3A3A3] leading-relaxed">
              Check whether a court dossier matches the official record.
            </p>
          </header>
        </div>

        {/* 1.1 Summary bar with in-place form card when active; 2-column authoritative layout on initial landing */}
        {!hasActiveContext && !loading ? (
          <section
            ref={summaryBarRef}
            aria-label="Dossier verification portal"
            className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_360px] xl:grid-cols-[minmax(0,1fr)_380px] gap-6 lg:gap-8 items-start"
          >
            <div className="min-w-0">{renderLookupForm(false)}</div>

            <aside
              aria-label="What gets verified"
              className="bg-[#111113] border border-[#232329] rounded-[14px] p-6 space-y-4"
            >
              <div className="space-y-1">
                <h2 className="text-[16px] font-semibold text-[#F5F5F5]">
                  What gets verified
                </h2>
                <p className="text-[13px] text-[#A3A3A3] leading-relaxed">
                  Each check validates the submitted record against sealed court evidence and public keys.
                </p>
              </div>

              <ol className="divide-y divide-white/[0.06]">
                <li className="py-3 first:pt-1 last:pb-0 flex items-start gap-3">
                  <span className="font-mono text-[12px] text-[#8A8A96] pt-0.5 shrink-0">
                    01
                  </span>
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[14px] font-semibold text-[#F5F5F5]">
                      Digital signature
                    </div>
                    <p className="text-[13px] text-[#A3A3A3] leading-relaxed">
                      Confirms Ed25519 signature authenticity against authorized judicial signing keys.
                    </p>
                  </div>
                </li>
                <li className="py-3 first:pt-1 last:pb-0 flex items-start gap-3">
                  <span className="font-mono text-[12px] text-[#8A8A96] pt-0.5 shrink-0">
                    02
                  </span>
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[14px] font-semibold text-[#F5F5F5]">
                      Document &amp; exhibit integrity
                    </div>
                    <p className="text-[13px] text-[#A3A3A3] leading-relaxed">
                      Checks SHA-256 exhibit digests and RFC 6962 inclusion proofs for tampering.
                    </p>
                  </div>
                </li>
                <li className="py-3 first:pt-1 last:pb-0 flex items-start gap-3">
                  <span className="font-mono text-[12px] text-[#8A8A96] pt-0.5 shrink-0">
                    03
                  </span>
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[14px] font-semibold text-[#F5F5F5]">
                      Custody &amp; revocation status
                    </div>
                    <p className="text-[13px] text-[#A3A3A3] leading-relaxed">
                      Reviews the chain-of-custody snapshot and checks if the dossier was revoked.
                    </p>
                  </div>
                </li>
                <li className="py-3 first:pt-1 last:pb-0 flex items-start gap-3">
                  <span className="font-mono text-[12px] text-[#8A8A96] pt-0.5 shrink-0">
                    04
                  </span>
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-[14px] font-semibold text-[#F5F5F5]">
                      Blockchain ledger anchor
                    </div>
                    <p className="text-[13px] text-[#A3A3A3] leading-relaxed">
                      Matches sealed dossier digests against the forensic smart contract anchor.
                    </p>
                  </div>
                </li>
              </ol>
            </aside>
          </section>
        ) : (
          <section
            ref={summaryBarRef}
            aria-label="Dossier lookup controls"
            onKeyDown={(e) => {
              if (e.key === 'Escape' && isFormOpen && hasActiveContext) {
                e.preventDefault();
                setIsFormOpen(false);
                setFormValidationMsg(null);
                requestAnimationFrame(() => verifyAnotherBtnRef.current?.focus());
              }
            }}
          >
            {!isFormOpen && hasActiveContext ? (
              <div className="px-6 py-3.5 rounded-[12px] bg-[#111113] border border-[#232329] flex items-center justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <div className="text-[12.5px] text-[#A3A3A3]">Dossier reference</div>
                  <div
                    className="text-[14px] md:text-[15px] font-mono font-semibold text-[#F5F5F5] truncate"
                    title={currentSummaryReference}
                  >
                    {currentSummaryReference}
                  </div>
                </div>
                <button
                  ref={verifyAnotherBtnRef}
                  type="button"
                  onClick={() => handleOpenVerifyAnother(false)}
                  className="min-h-[44px] sm:min-h-0 sm:h-10 px-4 rounded-[8px] border border-[#3A3A44] bg-[#16161A] hover:border-[#4A4A55] hover:bg-white/[0.04] text-[13.5px] font-semibold text-[#F5F5F5] shrink-0 whitespace-nowrap cursor-pointer transition-colors"
                >
                  Verify another
                </button>
              </div>
            ) : (
              renderLookupForm(true)
            )}
          </section>
        )}

        {/* Live Result Region */}
        <section ref={resultSectionRef} aria-live="polite" aria-busy={loading} className="space-y-8">
          {/* Skeleton Loading State */}
          {loading && (
            <div className="space-y-8" aria-label="Loading verification result">
              <div className="p-6 rounded-[14px] bg-[#111113] border border-[#232329] space-y-3 animate-pulse">
                <div className="h-5 w-44 rounded bg-[#222228]" />
                <div className="h-6 w-3/4 rounded bg-[#222228]" />
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_340px] lg:gap-8 gap-6 items-start">
                <div className="space-y-3 animate-pulse">
                  <div className="h-16 rounded-[14px] bg-[#111113] border border-[#232329]" />
                  <div className="h-16 rounded-[14px] bg-[#111113] border border-[#232329]" />
                  <div className="h-16 rounded-[14px] bg-[#111113] border border-[#232329]" />
                </div>
                <div className="p-6 rounded-[14px] bg-[#111113] border border-[#232329] space-y-4 animate-pulse">
                  <div className="h-5 w-36 rounded bg-[#222228]" />
                  <div className="h-4 w-full rounded bg-[#222228]" />
                  <div className="h-4 w-5/6 rounded bg-[#222228]" />
                  <div className="h-4 w-2/3 rounded bg-[#222228]" />
                </div>
              </div>
            </div>
          )}

          {/* Not Found or Error Banner (no key facts, no sections) */}
          {!loading && failure && (
            <div
              role="status"
              className="p-5 md:p-6 rounded-[14px] bg-[#111113] border border-[#2E2E36] flex flex-col min-[1100px]:flex-row min-[1100px]:items-center justify-between gap-4"
            >
              <div className="space-y-2 max-w-[760px]">
                <div className="flex flex-wrap items-center gap-3">
                  <span className="inline-flex items-center px-2.5 py-0.5 rounded-[6px] text-[12px] font-semibold border bg-[#1C1C22] text-[#E4E4E7] border-[#3A3A44]">
                    {failure.kind === 'not_found'
                      ? 'Not found'
                      : failure.kind === 'rate_limit'
                        ? 'Too many requests'
                        : 'Unavailable'}
                  </span>
                </div>
                <h2
                  ref={bannerHeadingRef}
                  tabIndex={-1}
                  className="text-[17px] md:text-[18px] font-semibold text-[#F5F5F5] focus:outline-none"
                >
                  {failure.kind === 'not_found'
                    ? 'No dossier matches this reference. Check the number and try again.'
                    : failure.kind === 'rate_limit'
                      ? 'Too many verification requests were sent. Please wait a minute and try again.'
                      : 'We could not check this right now.'}
                </h2>
              </div>

              {failure.kind !== 'not_found' && (
                <div className="shrink-0">
                  <button
                    type="button"
                    onClick={handleTryAgain}
                    className="h-11 px-5 rounded-[10px] border border-[#3A3A44] bg-[#18181D] hover:border-[#F5C542] text-[14px] font-semibold text-[#F5F5F5] cursor-pointer transition-colors"
                  >
                    Try again
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Active Verified / Revoked / Altered Result */}
          {!loading && result && summary && (
            <div key={resultRenderKey} className="space-y-8">
              {/* 1.2 ONE Status Banner spanning container width */}
              <div
                className={`p-5 md:p-6 rounded-[14px] border flex flex-col min-[1100px]:flex-row min-[1100px]:items-center justify-between gap-4 ${bannerBgClass} ${bannerBorderClass}`}
              >
                <div className="space-y-2 max-w-[760px]">
                  <div className="flex flex-wrap items-center gap-3">
                    <span
                      className={`inline-flex items-center px-2.5 py-0.5 rounded-[6px] text-[12px] font-semibold border ${bannerPillClass}`}
                    >
                      {bannerLabel}
                    </span>
                    <span className="text-[13px] text-[#CFC9BB]">{bannerDateText}</span>
                  </div>
                  <h2
                    ref={bannerHeadingRef}
                    tabIndex={-1}
                    className="text-[17px] md:text-[18px] font-semibold text-[#F5F5F5] leading-snug focus:outline-none"
                  >
                    {bannerSentence}
                  </h2>
                </div>

                {docButtonLabel && (
                  <div className="shrink-0">
                    {renderDocumentButton('w-full md:w-auto')}
                  </div>
                )}
              </div>

              {/* Desktop: 2-column grid (Accordions left + Sticky Dossier details right);
                  Tablet (<1024px): Single column max-w-760px (Key facts 2-col card, then collapsed accordions);
                  Mobile (<768px): Single column (Compact 2-col key facts with Dossier ref spanning 2 cols, then collapsed accordions) */}
              {isDesktopWidth ? (
                <div className="grid grid-cols-[minmax(0,1fr)_340px] gap-8 items-start">
                  {/* Main Left Column: 3 Accordions */}
                  <div className="min-w-0 max-w-[760px]">{renderAccordions()}</div>

                  {/* Sticky Right Card: Dossier details + Document button */}
                  <aside
                    aria-label="Dossier details"
                    className="sticky top-[88px] bg-[#111113] border border-[#232329] rounded-[14px] p-6 space-y-5"
                  >
                    <h3 className="text-[16px] font-semibold text-[#F5F5F5]">Dossier details</h3>

                    <dl className="space-y-4">
                      {keyFacts.map((item) => (
                        <div key={item.id} className="space-y-1">
                          <dt className="flex items-center justify-between gap-2 min-w-0">
                            <span className="text-[12.5px] font-medium text-[#A3A3A3]">
                              {item.label}
                            </span>
                            {item.copyValue && (
                              <CopyButton
                                value={item.copyValue}
                                ariaLabel={`Copy ${item.label}`}
                              />
                            )}
                          </dt>
                          <dd className="min-w-0">
                            <span
                              title={item.fullValueTitle || item.value}
                              className={`${
                                item.mono ? 'font-mono text-[13.5px]' : 'text-[15px]'
                              } font-semibold text-[#F5F5F5] [overflow-wrap:anywhere]`}
                            >
                              {item.value}
                            </span>
                          </dd>
                        </div>
                      ))}
                    </dl>

                    {docButtonLabel && (
                      <div className="pt-2 border-t border-white/[0.07]">
                        {renderDocumentButton('w-full')}
                      </div>
                    )}
                  </aside>
                </div>
              ) : (
                <div className="max-w-[760px] mx-auto w-full space-y-8">
                  {/* Tablet & Mobile Key Facts Card (2-column grid; Dossier reference spans 2 cols on mobile) */}
                  <section
                    aria-label="Dossier details"
                    className="bg-[#111113] border border-[#232329] rounded-[14px] p-4 md:p-6 space-y-4"
                  >
                    <h3 className="text-[16px] font-semibold text-[#F5F5F5]">Dossier details</h3>

                    <dl className="grid grid-cols-2 gap-x-4 md:gap-x-6 gap-y-4">
                      {keyFacts.map((item) => (
                        <div
                          key={item.id}
                          className={`min-w-0 space-y-1 ${
                            item.spanTwoMobile ? 'col-span-2 md:col-span-1' : ''
                          }`}
                        >
                          <dt className="flex items-center justify-between gap-2 min-w-0">
                            <span className="text-[13px] font-medium text-[#A3A3A3]">
                              {item.label}
                            </span>
                            {item.copyValue && (
                              <CopyButton
                                value={item.copyValue}
                                ariaLabel={`Copy ${item.label}`}
                              />
                            )}
                          </dt>
                          <dd className="min-w-0">
                            <span
                              title={item.fullValueTitle || item.value}
                              className={`${
                                item.mono ? 'font-mono text-[13.5px]' : 'text-[15px]'
                              } font-semibold text-[#F5F5F5] [overflow-wrap:anywhere]`}
                            >
                              {item.value}
                            </span>
                          </dd>
                        </div>
                      ))}
                    </dl>
                  </section>

                  {renderAccordions()}
                </div>
              )}
            </div>
          )}
        </section>
      </div>

      {/* Fixed Bottom Sticky Bar (< 900px only, when top Verify another scrolled out of view & form closed) */}
      {showBottomStickyBar && (
        <div
          data-testid="sticky-verify-bar"
          className="fixed bottom-0 inset-x-0 z-40 bg-[#111113] border-t border-[#2A2A32] px-4 md:px-6 pt-3 pb-[max(12px,env(safe-area-inset-bottom))]"
        >
          <div className="max-w-[760px] mx-auto">
            <button
              type="button"
              onClick={() => handleOpenVerifyAnother(true)}
              className="w-full h-12 rounded-[10px] border border-[#3A3A44] bg-[#18181D] hover:border-[#52525E] text-[#F5F5F5] text-[15px] font-semibold cursor-pointer transition-colors"
            >
              Verify another
            </button>
          </div>
        </div>
      )}
    </PublicInfoLayout>
  );
}
