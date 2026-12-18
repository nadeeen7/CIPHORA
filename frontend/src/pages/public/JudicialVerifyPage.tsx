import { useState, useEffect, useCallback, useRef } from 'react';
import type { FormEvent, KeyboardEvent } from 'react';
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import axios from 'axios';
import jsQR from 'jsqr';
import {
  ArrowLeft,
  Check,
  CheckCircle2,
  Clock,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import { CiphoraLogo } from '../../components/BrandGraphics';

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

type VerifyMethod = 'reference' | 'upload' | 'qr';
type PageFailureKind = 'not_found' | 'error' | 'rate_limit';

interface PageFailureState {
  kind: PageFailureKind;
  detailMessage: string;
}

interface LastAttempt {
  method: VerifyMethod;
  value?: string;
  file?: File;
}

type CheckState = 'passed' | 'pending' | 'failed';

interface FourCheckItem {
  id: 'signature' | 'digests' | 'custody' | 'ledger';
  num: string;
  label: string;
  state: CheckState;
  text: string;
  sentence: string;
  statusLabel: string;
  metaFields: Array<{ label: string; value?: string | null; copyable?: boolean }>;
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

function shortenHex(val?: string | null, start = 12, end = 8): string {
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

function formatTimeOnlyIST(iso?: string | null): string {
  const date = iso ? new Date(iso) : new Date();
  if (Number.isNaN(date.getTime())) return '';
  const parts = new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Kolkata',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(date);
  const map: Record<string, string> = {};
  for (const p of parts) {
    map[p.type] = p.value;
  }
  return `${map.hour}:${map.minute}`;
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

function formatActionLabel(raw?: string | null): string {
  if (!raw) return 'Recorded event';
  const clean = raw.replace(/_/g, ' ').trim().toLowerCase();
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function isBackForwardNavigation(): boolean {
  if (typeof window === 'undefined' || !window.performance?.getEntriesByType) return false;
  const entries = window.performance.getEntriesByType('navigation') as PerformanceNavigationTiming[];
  return entries?.[0]?.type === 'back_forward';
}

function CopyTextButton({ value, ariaLabel }: { value: string; ariaLabel?: string }) {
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
      className="min-h-[28px] inline-flex items-center px-2 rounded-[6px] border border-[#2C2C31] bg-[#0F0F11] text-[12px] font-medium text-[#D4D4D8] hover:text-[#F5F5F5] hover:border-[#3E3E46] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] transition-colors shrink-0"
    >
      {copied ? 'Copied' : 'Copy'}
    </button>
  );
}

function StatusBadgePill({ state, label }: { state: CheckState; label: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-[6px] border text-[12px] font-semibold shrink-0 ${
        state === 'passed'
          ? 'bg-[#0F1F15] border-[#22C55E]/45 text-[#86EFAC]'
          : state === 'pending'
            ? 'bg-[#221A0C] border-[#F59E0B]/45 text-[#FCD34D]'
            : 'bg-[#241113] border-[#E5484D]/55 text-[#FCA5A5]'
      }`}
    >
      {state === 'passed' && <Check className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
      {state === 'pending' && <Clock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
      {state === 'failed' && <X className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />}
      <span>{label}</span>
    </span>
  );
}

function evaluateFourChecks(
  result: PublicDossierResponse,
  summary: VerificationSummary,
  isRevoked: boolean
): {
  bannerStatus: 'verified' | 'partial' | 'failed';
  bannerTitle: string;
  bannerSubtitle: string;
  checks: FourCheckItem[];
} {
  const p1 = summary.plane_1_digital_signature;
  const p2 = summary.plane_2_manifest_and_artifact;
  const p3 = summary.plane_3_database_sync;
  const p4 = summary.plane_4_physical_evidence;
  const p5 = summary.plane_5_blockchain;

  const sigPassed = Boolean(p1?.verified);
  const storageOk =
    summary.verification_mode === 'UPLOADED_PDF' ||
    p4?.status === 'VERIFIED_AUTHENTIC';
  const digestPassed = Boolean(p2?.verified && storageOk);
  const custodyPassed = Boolean(
    !isRevoked && p3?.verified && (p3?.custody_drift_events ?? 0) === 0
  );

  const p5Status = (p5?.status || '').toUpperCase();
  let ledgerState: CheckState;
  let ledgerText: string;
  let ledgerSentence: string;
  let ledgerLabel: string;

  if (p5Status === 'MISMATCH') {
    ledgerState = 'failed';
    ledgerText = 'Ledger anchor mismatch';
    ledgerSentence = 'The recorded blockchain digest differs from the registered evidence hash.';
    ledgerLabel = 'Failed';
  } else if (p5Status === 'MATCH') {
    ledgerState = 'passed';
    ledgerText = 'Ledger anchor verified';
    ledgerSentence = 'On-chain smart contract anchor matches the sealed evidence fingerprint.';
    ledgerLabel = 'Passed';
  } else if (p5Status === 'BLOCKCHAIN_OFFLINE' || p5?.node_connected === false) {
    ledgerState = 'pending';
    ledgerText = 'Pending: waiting for the blockchain service. Retry shortly.';
    ledgerSentence = 'Pending: waiting for the blockchain service. Retry shortly.';
    ledgerLabel = 'Pending';
  } else {
    ledgerState = 'pending';
    ledgerText = 'Not anchored on chain yet';
    ledgerSentence = 'Ledger node is online, but this dossier does not have a confirmed on-chain transaction yet.';
    ledgerLabel = 'Pending';
  }

  const checks: FourCheckItem[] = [
    {
      id: 'signature',
      num: '01',
      label: 'Digital signature',
      state: sigPassed ? 'passed' : 'failed',
      text: sigPassed ? 'Digital signature valid' : 'Digital signature invalid',
      sentence: sigPassed
        ? 'Ed25519 signature verified against an authorized CIPHORA judicial key.'
        : 'Ed25519 signature did not match an authorized judicial key.',
      statusLabel: sigPassed ? 'Passed' : 'Failed',
      metaFields: [
        {
          label: 'Algorithm',
          value: p1?.algorithm || result.cryptographic_attestation?.signing_algorithm || 'Ed25519',
        },
        {
          label: 'Key ID',
          value: p1?.signing_key_id || result.cryptographic_attestation?.signing_key_id,
          copyable: true,
        },
        {
          label: 'Key fingerprint',
          value: p1?.public_key_fingerprint || result.cryptographic_attestation?.public_key_fingerprint,
          copyable: true,
        },
      ],
    },
    {
      id: 'digests',
      num: '02',
      label: 'Document integrity',
      state: digestPassed ? 'passed' : 'failed',
      text: digestPassed ? 'Exhibit digests match' : 'Exhibit digests mismatch',
      sentence: digestPassed
        ? 'Canonical manifest SHA-256, PDF digest, and RFC 6962 inclusion proofs match.'
        : 'Manifest, PDF, or stored evidence baseline hash differs from the court record.',
      statusLabel: digestPassed ? 'Passed' : 'Failed',
      metaFields: [
        {
          label: 'Manifest SHA-256',
          value: p2?.registered_manifest_sha256 || result.cryptographic_attestation?.manifest_sha256,
          copyable: true,
        },
        {
          label: 'Registered PDF SHA-256',
          value: p2?.artifact_details?.registered_pdf_sha256 || result.cryptographic_attestation?.pdf_sha256,
          copyable: true,
        },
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
      num: '03',
      label: 'Custody and revocation',
      state: custodyPassed ? 'passed' : 'failed',
      text: custodyPassed
        ? 'Custody chain intact · Not revoked'
        : isRevoked
          ? 'Dossier revoked — do not rely'
          : 'Custody chain invalid',
      sentence: isRevoked
        ? 'This dossier was formally revoked by the issuing office and must not be relied upon.'
        : custodyPassed
          ? `All ${p3?.snapshot_custody_events ?? 0} sealed custody events match the live court registry.`
          : 'Live custody history differs from the certified dossier snapshot.',
      statusLabel: isRevoked ? 'Failed' : custodyPassed ? 'Passed' : 'Failed',
      metaFields: [
        {
          label: 'Registry status',
          value: p3?.dossier_status || result.status,
        },
        {
          label: 'Custody events (snapshot / live)',
          value: `${p3?.snapshot_custody_events ?? 0} / ${p3?.current_custody_events ?? 0} (drift: ${p3?.custody_drift_events ?? 0})`,
        },
      ],
    },
    {
      id: 'ledger',
      num: '04',
      label: 'Ledger anchor',
      state: ledgerState,
      text: ledgerText,
      sentence: ledgerSentence,
      statusLabel: ledgerLabel,
      metaFields: [
        ...(result.blockchain_anchor?.contract_address
          ? [{ label: 'Smart contract', value: result.blockchain_anchor.contract_address, copyable: true }]
          : []),
        ...(result.blockchain_anchor?.transaction_hash
          ? [{ label: 'Transaction hash', value: result.blockchain_anchor.transaction_hash, copyable: true }]
          : []),
        ...(result.blockchain_anchor?.block_number != null
          ? [{ label: 'Block number', value: String(result.blockchain_anchor.block_number) }]
          : []),
      ],
    },
  ];

  const anyFailed =
    !sigPassed || !digestPassed || !custodyPassed || ledgerState === 'failed';

  if (anyFailed) {
    return {
      bannerStatus: 'failed',
      bannerTitle: 'Verification failed',
      bannerSubtitle: isRevoked
        ? 'This court dossier was revoked by the issuing office and is no longer valid for reliance.'
        : 'One or more integrity or signature checks did not match the sealed official record.',
      checks,
    };
  }

  if (ledgerState === 'passed') {
    return {
      bannerStatus: 'verified',
      bannerTitle: 'Record verified',
      bannerSubtitle: 'All four cryptographic, custody, and ledger checks passed.',
      checks,
    };
  }

  return {
    bannerStatus: 'partial',
    bannerTitle: 'Partially verified',
    bannerSubtitle:
      p5Status === 'BLOCKCHAIN_OFFLINE' || p5?.node_connected === false
        ? 'Signature, exhibit digests, and custody checks passed. Pending: waiting for the blockchain service.'
        : 'Signature, exhibit digests, and custody checks passed. This dossier has no confirmed on-chain anchor yet.',
    checks,
  };
}

export default function JudicialVerifyPage() {
  const { dossierNumber: routeDossierNumber } = useParams<{ dossierNumber?: string }>();
  const [searchParams] = useSearchParams();
  const location = useLocation();
  const navigate = useNavigate();

  const docketInputRef = useRef<HTMLInputElement>(null);
  const qrInputRef = useRef<HTMLInputElement>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const pdfChooseBtnRef = useRef<HTMLButtonElement | null>(null);
  const qrImageInputRef = useRef<HTMLInputElement | null>(null);
  const tabRefs = useRef<Record<VerifyMethod, HTMLButtonElement | null>>({
    reference: null,
    upload: null,
    qr: null,
  });
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  const activeRequestIdRef = useRef<number>(0);
  const abortControllerRef = useRef<AbortController | null>(null);
  const initialDeepLinkHandledRef = useRef<boolean>(false);

  // Inputs always start empty
  const [activeTab, setActiveTab] = useState<VerifyMethod>('reference');
  const [dossierInput, setDossierInput] = useState<string>('');
  const [qrInput, setQrInput] = useState<string>('');
  const [pendingPdfFile, setPendingPdfFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState<boolean>(false);
  const [formValidationMsg, setFormValidationMsg] = useState<string | null>(null);
  const [cameraActive, setCameraActive] = useState<boolean>(false);
  const [cameraError, setCameraError] = useState<string | null>(null);

  // Verification outcome state
  const [loading, setLoading] = useState<boolean>(false);
  const [failure, setFailure] = useState<PageFailureState | null>(null);
  const [result, setResult] = useState<PublicDossierResponse | null>(null);
  const [verifiedAtIso, setVerifiedAtIso] = useState<string | null>(null);
  const [lastAttempt, setLastAttempt] = useState<LastAttempt | null>(null);
  const [ledgerStatus, setLedgerStatus] = useState<{
    online: boolean | null;
    syncedAtIso: string | null;
  }>({ online: null, syncedAtIso: null });

  const getBaseVerifyPath = useCallback(
    () => (location.pathname.startsWith('/verify-exhibit') ? '/verify-exhibit' : '/verify'),
    [location.pathname]
  );

  // Live ledger telemetry check (never forged)
  useEffect(() => {
    let active = true;
    axios
      .get<{ connected?: boolean; checked_at_utc?: string }>('/api/public/ledger-status')
      .then((res) => {
        if (!active) return;
        setLedgerStatus({
          online: Boolean(res.data?.connected),
          syncedAtIso: res.data?.checked_at_utc || new Date().toISOString(),
        });
      })
      .catch(() => {
        if (!active) return;
        setLedgerStatus({ online: false, syncedAtIso: null });
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const previousTitle = document.title;
    document.title = 'Court Dossier Verification | CIPHORA';
    return () => {
      document.title = previousTitle;
    };
  }, []);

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

  const resetAllVerificationState = useCallback(
    (nextTab: VerifyMethod = 'reference', shouldFocusInput = false) => {
      abortActiveRequest();
      activeRequestIdRef.current += 1;
      stopCamera();

      setActiveTab(nextTab);
      setDossierInput('');
      setQrInput('');
      setPendingPdfFile(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      if (qrImageInputRef.current) qrImageInputRef.current.value = '';

      setLoading(false);
      setFailure(null);
      setResult(null);
      setVerifiedAtIso(null);
      setLastAttempt(null);
      setFormValidationMsg(null);
      setCameraError(null);

      if (shouldFocusInput) {
        requestAnimationFrame(() => {
          if (nextTab === 'reference') docketInputRef.current?.focus();
          else if (nextTab === 'qr') qrInputRef.current?.focus();
          else pdfChooseBtnRef.current?.focus();
        });
      }
    },
    [abortActiveRequest, stopCamera]
  );

  const clearResultOnNewInput = useCallback(() => {
    if (result || failure || verifiedAtIso) {
      setResult(null);
      setFailure(null);
      setVerifiedAtIso(null);
    }
    setFormValidationMsg(null);
  }, [result, failure, verifiedAtIso]);

  const handleSelectMethod = useCallback(
    (nextTab: VerifyMethod) => {
      resetAllVerificationState(nextTab, false);
    },
    [resetAllVerificationState]
  );

  const handleMethodKeyDown = (e: KeyboardEvent<HTMLButtonElement>, currentId: VerifyMethod) => {
    const order: VerifyMethod[] = ['reference', 'upload', 'qr'];
    const idx = order.indexOf(currentId);
    let nextId: VerifyMethod | null = null;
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
      handleSelectMethod(nextId);
      requestAnimationFrame(() => tabRefs.current[nextId!]?.focus());
    }
  };

  const beginVerificationRequest = useCallback(() => {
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

    return { requestId, signal: controller.signal };
  }, [abortActiveRequest]);

  const executeReferenceVerify = useCallback(
    async (rawRef: string) => {
      const clean = rawRef.trim();
      if (!clean) {
        setFormValidationMsg('Enter a court dossier reference number.');
        docketInputRef.current?.focus();
        return;
      }

      const normalized = clean.toUpperCase();
      setLastAttempt({ method: 'reference', value: normalized });

      const { requestId, signal } = beginVerificationRequest();

      try {
        const response = await axios.get<PublicDossierResponse>(
          `/api/public/dossiers/${encodeURIComponent(normalized)}/verify`,
          { signal }
        );
        if (requestId !== activeRequestIdRef.current) return;

        setResult(response.data);
        setVerifiedAtIso(new Date().toISOString());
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
          setFailure({
            kind: 'not_found',
            detailMessage: 'No court dossier matches this reference number. Check the value and try again.',
          });
        } else if (status === 429) {
          setFailure({
            kind: 'rate_limit',
            detailMessage: 'Too many verification requests were sent. Please wait a minute and try again.',
          });
        } else {
          setFailure({
            kind: 'error',
            detailMessage: 'Verification service is temporarily unavailable. Please try again.',
          });
        }
      } finally {
        if (requestId === activeRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [beginVerificationRequest]
  );

  const executeQrVerify = useCallback(
    async (rawInput: string) => {
      const parsed = parseScannedQrInput(rawInput);
      if (parsed.type === 'dossier') {
        await executeReferenceVerify(parsed.value);
        return;
      }

      const token = parsed.type === 'cqrf' ? parsed.value : rawInput.trim();
      if (!token) {
        setFormValidationMsg('Enter a QR code value or verification link.');
        qrInputRef.current?.focus();
        return;
      }

      setLastAttempt({ method: 'qr', value: token });
      const { requestId, signal } = beginVerificationRequest();

      try {
        const response = await axios.get<PublicDossierResponse>(
          `/api/public/verify/${encodeURIComponent(token)}`,
          { signal }
        );
        if (requestId !== activeRequestIdRef.current) return;

        setResult(response.data);
        setVerifiedAtIso(new Date().toISOString());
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
          setFailure({
            kind: 'not_found',
            detailMessage: 'No court dossier matches this QR token. Check the code and try again.',
          });
        } else if (status === 429) {
          setFailure({
            kind: 'rate_limit',
            detailMessage: 'Too many verification requests were sent. Please wait a minute and try again.',
          });
        } else {
          setFailure({
            kind: 'error',
            detailMessage: 'Verification service is temporarily unavailable. Please try again.',
          });
        }
      } finally {
        if (requestId === activeRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [beginVerificationRequest, executeReferenceVerify]
  );

  const executePdfVerify = useCallback(
    async (file: File) => {
      if (!file.name.toLowerCase().endsWith('.pdf')) {
        setFormValidationMsg('Only PDF court dossier files are accepted.');
        return;
      }

      setLastAttempt({ method: 'upload', file });
      const { requestId, signal } = beginVerificationRequest();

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
        const apiError = err?.response?.data?.error;
        if (status === 404) {
          setFailure({
            kind: 'not_found',
            detailMessage: 'The uploaded PDF could not be matched to any registered court dossier.',
          });
        } else if (status === 422 || status === 400 || status === 413) {
          setFailure({
            kind: 'error',
            detailMessage: apiError || 'The submitted file is not a valid court dossier PDF.',
          });
        } else if (status === 429) {
          setFailure({
            kind: 'rate_limit',
            detailMessage: 'Too many verification requests were sent. Please wait a minute and try again.',
          });
        } else {
          setFailure({
            kind: 'error',
            detailMessage: 'Verification service is temporarily unavailable. Please try again.',
          });
        }
      } finally {
        if (requestId === activeRequestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [beginVerificationRequest]
  );

  // Handle direct deep-link routes once on non-back_forward open (inputs stay clean)
  useEffect(() => {
    if (initialDeepLinkHandledRef.current) return;
    initialDeepLinkHandledRef.current = true;

    if (isBackForwardNavigation()) {
      resetAllVerificationState('reference', false);
      if (routeDossierNumber || searchParams.get('ref') || searchParams.get('dossier')) {
        navigate(getBaseVerifyPath(), { replace: true });
      }
      return;
    }

    const refParam = searchParams.get('ref');
    const dossierParam = routeDossierNumber || searchParams.get('dossier');
    if (refParam) {
      executeQrVerify(refParam);
    } else if (dossierParam) {
      executeReferenceVerify(dossierParam);
    }
  }, [
    executeQrVerify,
    executeReferenceVerify,
    getBaseVerifyPath,
    navigate,
    resetAllVerificationState,
    routeDossierNumber,
    searchParams,
  ]);

  useEffect(() => {
    const handlePageShow = (event: PageTransitionEvent) => {
      if (event.persisted || isBackForwardNavigation()) {
        resetAllVerificationState('reference', false);
      }
    };
    const handlePopState = () => {
      resetAllVerificationState('reference', false);
    };

    window.addEventListener('pageshow', handlePageShow);
    window.addEventListener('popstate', handlePopState);
    return () => {
      window.removeEventListener('pageshow', handlePageShow);
      window.removeEventListener('popstate', handlePopState);
    };
  }, [resetAllVerificationState]);

  const handleFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    setFormValidationMsg(null);
    if (activeTab === 'reference') {
      executeReferenceVerify(dossierInput);
    } else if (activeTab === 'qr') {
      executeQrVerify(qrInput);
    } else {
      if (!pendingPdfFile) {
        setFormValidationMsg('Choose a PDF court dossier file to verify.');
        pdfChooseBtnRef.current?.focus();
        return;
      }
      executePdfVerify(pendingPdfFile);
    }
  };

  const handleVerifyAnotherDossier = () => {
    resetAllVerificationState('reference', true);
    const basePath = getBaseVerifyPath();
    if (`${location.pathname}${location.search}` !== basePath) {
      navigate(basePath, { replace: true });
    }
  };

  const handleRetryLastAttempt = () => {
    if (!lastAttempt) return;
    if (lastAttempt.method === 'reference' && lastAttempt.value) {
      executeReferenceVerify(lastAttempt.value);
    } else if (lastAttempt.method === 'qr' && lastAttempt.value) {
      executeQrVerify(lastAttempt.value);
    } else if (lastAttempt.method === 'upload' && lastAttempt.file) {
      executePdfVerify(lastAttempt.file);
    }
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
                  executeQrVerify(decoded.data);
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
    clearResultOnNewInput();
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
        executeQrVerify(decoded.data);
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

  const summary = result?.verification_summary;
  const p4 = summary?.plane_4_physical_evidence;
  const isRevoked = Boolean(
    result &&
      (result.is_revoked ||
        summary?.plane_3_database_sync?.is_revoked ||
        result.status?.toUpperCase() === 'REVOKED' ||
        summary?.lifecycle_status?.toUpperCase() === 'REVOKED')
  );
  const evaluated = result && summary ? evaluateFourChecks(result, summary, isRevoked) : null;
  const exhibits = result?.exhibits || [];
  const custodyTimeline = result?.custody_timeline || [];

  const certificateUrl = result
    ? `/api/public/dossiers/${encodeURIComponent(result.dossier_number)}/certificate`
    : '#';

  const hasResultOrLoading = Boolean(loading || failure || (result && evaluated));

  const fieldLabel =
    activeTab === 'reference'
      ? 'Dossier reference number'
      : activeTab === 'upload'
        ? 'Court dossier PDF file'
        : 'QR code text or verification link';

  const fieldHelper =
    activeTab === 'reference'
      ? 'Found on the dossier cover sheet, or inside its QR code.'
      : activeTab === 'upload'
        ? 'PDF files up to 15 MB. Checked in memory without saving to disk.'
        : 'Paste a QR verification payload, upload a QR image, or scan with your camera.';

  const fieldHtmlFor =
    activeTab === 'reference'
      ? 'dossier-reference-input'
      : activeTab === 'upload'
        ? 'pdf-upload'
        : 'qr-code-input';

  const effectiveLedgerOnline: boolean | null = summary?.plane_5_blockchain
    ? Boolean(summary.plane_5_blockchain.node_connected)
    : ledgerStatus.online;
  const effectiveLedgerTime = formatTimeOnlyIST(verifiedAtIso || ledgerStatus.syncedAtIso);

  const scopeOverview = [
    {
      num: '01',
      title: 'Digital signature',
      desc: 'Ed25519 court seal verified against active public signing keys.',
    },
    {
      num: '02',
      title: 'Document integrity',
      desc: 'SHA-256 digests, PDF artifact hash, and RFC 6962 inclusion proofs.',
    },
    {
      num: '03',
      title: 'Custody and revocation',
      desc: 'Sealed chain-of-custody events and active revocation status.',
    },
    {
      num: '04',
      title: 'Ledger anchor',
      desc: 'Cryptographic fingerprint verified against the on-chain contract.',
    },
  ];

  return (
    <div className="min-h-screen bg-[#0B0B0D] text-[#F5F5F5] flex flex-col font-sans selection:bg-[#F5C542]/30">
      <canvas ref={canvasRef} className="hidden" />

      {/* Header (#0E0E10): logo left, live ledger telemetry + Help right */}
      <header className="h-16 bg-[#0E0E10] border-b border-[#2C2C31]">
        <div className="max-w-[1120px] mx-auto w-full h-full px-6 flex items-center justify-between gap-2 sm:gap-4">
          <Link
            to="/login"
            className="flex items-center shrink-0 rounded-[8px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0E0E10]"
          >
            <CiphoraLogo
              className="w-7 h-7 sm:w-8 sm:h-8"
              showText
              textClassName="text-sm sm:text-base"
            />
          </Link>

          <div className="flex items-center gap-3 sm:gap-4 shrink-0 min-w-0">
            {effectiveLedgerOnline !== null && (
              <div
                aria-label="Blockchain ledger status"
                className="inline-flex items-center gap-2 text-[12px] sm:text-[13px] font-medium whitespace-nowrap"
              >
                <span
                  aria-hidden="true"
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    effectiveLedgerOnline ? 'bg-[#22C55E]' : 'bg-[#F59E0B]'
                  }`}
                />
                <span className={effectiveLedgerOnline ? 'text-[#D4D4D8]' : 'text-[#FCD34D]'}>
                  {effectiveLedgerOnline ? (
                    <>
                      Ledger synced
                      {effectiveLedgerTime && (
                        <span className="hidden min-[460px]:inline">
                          {` ${effectiveLedgerTime} IST`}
                        </span>
                      )}
                    </>
                  ) : (
                    'Ledger offline'
                  )}
                </span>
              </div>
            )}

            <Link
              to="/help"
              className="min-h-[44px] inline-flex items-center px-2 rounded-[8px] text-[14px] font-medium text-[#A8A8B0] hover:text-[#F5F5F5] hover:underline underline-offset-4 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0E0E10]"
            >
              Help
            </Link>
          </div>
        </div>
      </header>

      {/* Main Content: solid #0B0B0D (no yellow haze), wide balanced max-w-[1120px] container */}
      <main className="flex-1 w-full">
        <div className="max-w-[1120px] mx-auto w-full px-6 py-4 flex flex-col gap-5 text-left">
          {/* Plain Back link + Left-aligned Title Block */}
          <div className="space-y-2">
            <div className="flex justify-start">
              <Link
                to="/login"
                className="min-h-[44px] inline-flex items-center gap-2 text-[14px] font-medium text-[#A8A8B0] hover:text-[#F5C542] focus-visible:text-[#F5C542] rounded-[8px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] focus-visible:ring-offset-2 focus-visible:ring-offset-[#0B0B0D]"
              >
                <ArrowLeft className="w-4 h-4 shrink-0" aria-hidden="true" />
                <span>Back to sign in</span>
              </Link>
            </div>

            <header className="space-y-2">
              <p className="text-[12px] font-bold tracking-[0.14em] uppercase text-[#F5C542]">
                PUBLIC VERIFICATION
              </p>
              <h1 className="text-[28px] sm:text-[34px] font-extrabold text-[#F5F5F5] tracking-[-0.02em] leading-[1.15]">
                Court Dossier Verification
              </h1>
              <p className="text-[15px] text-[#A8A8B0] max-w-[600px] leading-relaxed">
                Confirm that a court dossier matches the official, sealed record.
              </p>
            </header>
          </div>

          {/* Balanced Grid: When idle, Form left + What is Checked right (fits laptop screen above fold cleanly).
              When result/loading is active, Form full-width top + Detailed Dossier Verification Report below! */}
          <div
            className={
              hasResultOrLoading
                ? 'space-y-6'
                : 'grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_380px] gap-6 items-stretch'
            }
          >
            {/* Primary Verification Card */}
            <section
              aria-label="Court dossier verification card"
              className="w-full bg-[#151518] border border-[#2C2C31] rounded-[16px] overflow-hidden flex flex-col justify-between"
            >
              <div>
                {/* Card Header Row */}
                <div className="bg-[#18181B] px-6 py-4 border-b border-[#2C2C31] flex items-center justify-between gap-4">
                  <div className="flex items-center gap-3 min-w-0">
                    <div className="w-9 h-9 rounded-[10px] bg-[#F5C542]/10 border border-[#F5C542]/25 flex items-center justify-center shrink-0">
                      <ShieldCheck className="w-5 h-5 text-[#F5C542]" aria-hidden="true" />
                    </div>
                    <div className="min-w-0">
                      <h2 className="text-[15.5px] font-semibold text-[#F5F5F5] leading-snug">
                        Verify a dossier record
                      </h2>
                      <p className="text-[13px] text-[#A8A8B0]">
                        Choose how you want to check it
                      </p>
                    </div>
                  </div>
                </div>

                {/* Form Body */}
                <div className="p-6">
                  <form onSubmit={handleFormSubmit} autoComplete="off" className="space-y-4">
                    {/* Method Segmented Control: dark active tint + gold border so ONLY "Verify" is solid gold */}
                    <div
                      role="tablist"
                      aria-label="Verification method"
                      className={`${
                        hasResultOrLoading ? 'max-w-[520px]' : 'w-full'
                      } bg-[#0F0F11] border border-[#2C2C31] p-1.5 rounded-[12px] grid grid-cols-3 gap-2`}
                    >
                      {(
                        [
                          { id: 'reference', label: 'Reference' },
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
                            onClick={() => handleSelectMethod(m.id)}
                            className={`min-h-[44px] px-2 sm:px-4 rounded-[8px] border text-[13.5px] sm:text-[14px] font-semibold transition-colors cursor-pointer inline-flex items-center justify-center whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] ${
                              isSelected
                                ? 'bg-[#1D1A11] border-[#F5C542]/75 text-[#F5C542]'
                                : 'bg-transparent border-transparent text-[#A8A8B0] hover:text-[#F5F5F5] hover:bg-white/[0.04]'
                            }`}
                          >
                            {m.label}
                          </button>
                        );
                      })}
                    </div>

                    {/* Input + Verify Row */}
                    <div className="space-y-2">
                      <label
                        htmlFor={fieldHtmlFor}
                        className="block text-[14px] font-semibold text-[#F5F5F5]"
                      >
                        {fieldLabel}
                      </label>

                      <div className="flex flex-col sm:flex-row sm:items-stretch gap-3">
                        <div className="w-full sm:flex-1 min-w-0">
                          {activeTab === 'reference' && (
                            <input
                              ref={docketInputRef}
                              id="dossier-reference-input"
                              type="text"
                              autoComplete="off"
                              spellCheck={false}
                              value={dossierInput}
                              onChange={(e) => {
                                setDossierInput(e.target.value);
                                clearResultOnNewInput();
                              }}
                              placeholder="e.g. DOS-20261218-C50-8E36FED0"
                              className="w-full h-[52px] min-h-[52px] px-4 rounded-[10px] bg-[#0F0F11] border border-[#2C2C31] font-mono text-[15px] uppercase text-[#F5F5F5] placeholder:font-sans placeholder:text-[14px] sm:placeholder:text-[15px] placeholder:normal-case placeholder:text-[#A8A8B0] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] focus-visible:border-[#F5C542]"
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
                                  clearResultOnNewInput();
                                }
                              }}
                              className={`w-full min-h-[52px] h-[52px] px-3 rounded-[10px] bg-[#0F0F11] border flex items-center gap-3 transition-colors ${
                                dragActive ? 'border-[#F5C542]' : 'border-[#2C2C31]'
                              }`}
                            >
                              <input
                                ref={fileInputRef}
                                id="pdf-upload"
                                type="file"
                                accept=".pdf,application/pdf"
                                className="sr-only"
                                onChange={(e) => {
                                  const selected = e.target.files?.[0];
                                  if (selected) {
                                    setPendingPdfFile(selected);
                                    clearResultOnNewInput();
                                  }
                                  e.target.value = '';
                                }}
                              />
                              <button
                                ref={pdfChooseBtnRef}
                                type="button"
                                onClick={() => fileInputRef.current?.click()}
                                className="h-9 px-3 rounded-[8px] border border-[#2C2C31] bg-[#151518] hover:border-[#3E3E46] hover:bg-white/[0.04] text-[13.5px] font-medium text-[#F5F5F5] shrink-0 whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] transition-colors"
                              >
                                Choose a PDF
                              </button>
                              <span
                                className={`text-[14px] min-w-0 flex-1 truncate ${
                                  pendingPdfFile ? 'text-[#F5F5F5] font-medium' : 'text-[#A8A8B0]'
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
                              autoComplete="off"
                              spellCheck={false}
                              value={qrInput}
                              onChange={(e) => {
                                setQrInput(e.target.value);
                                clearResultOnNewInput();
                              }}
                              placeholder="Paste the QR code text or verification link"
                              className="w-full h-[52px] min-h-[52px] px-4 rounded-[10px] bg-[#0F0F11] border border-[#2C2C31] font-mono text-[15px] text-[#F5F5F5] placeholder:font-sans placeholder:text-[14px] sm:placeholder:text-[15px] placeholder:text-[#A8A8B0] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] focus-visible:border-[#F5C542]"
                            />
                          )}
                        </div>

                        <button
                          type="submit"
                          disabled={loading}
                          className="w-full sm:w-auto min-w-[128px] h-[52px] min-h-[52px] px-6 rounded-[10px] bg-[#F5C542] hover:bg-[#FFD84D] text-[#1A1400] text-[15px] font-semibold shrink-0 whitespace-nowrap cursor-pointer disabled:opacity-50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] focus-visible:ring-offset-2 focus-visible:ring-offset-[#151518]"
                        >
                          {loading ? 'Verifying...' : 'Verify'}
                        </button>
                      </div>

                      <p className="text-[13px] text-[#A8A8B0] leading-relaxed">{fieldHelper}</p>
                    </div>

                    {activeTab === 'qr' && (
                      <div className="space-y-3">
                        <div className="grid grid-cols-1 sm:flex sm:flex-wrap items-center gap-3">
                          <input
                            ref={qrImageInputRef}
                            type="file"
                            accept="image/*"
                            aria-label="Upload QR image file"
                            className="sr-only"
                            onChange={(e) => {
                              const selected = e.target.files?.[0];
                              if (selected) handleQrImageUpload(selected);
                              e.target.value = '';
                            }}
                          />
                          <button
                            type="button"
                            onClick={() => qrImageInputRef.current?.click()}
                            className="w-full sm:w-auto min-h-[44px] px-4 rounded-[10px] border border-[#2C2C31] bg-[#0F0F11] hover:border-[#3E3E46] hover:bg-white/[0.04] text-[13.5px] font-medium text-[#E4E4E7] hover:text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] transition-colors"
                          >
                            Upload QR image
                          </button>

                          {cameraActive ? (
                            <button
                              type="button"
                              onClick={stopCamera}
                              className="w-full sm:w-auto min-h-[44px] px-4 rounded-[10px] border border-[#E5484D]/55 bg-[#241113] text-[13.5px] font-medium text-[#FCA5A5] inline-flex items-center justify-center whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] transition-colors"
                            >
                              Stop camera
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={startCameraScan}
                              className="w-full sm:w-auto min-h-[44px] px-4 rounded-[10px] border border-[#2C2C31] bg-[#0F0F11] hover:border-[#3E3E46] hover:bg-white/[0.04] text-[13.5px] font-medium text-[#E4E4E7] hover:text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] transition-colors"
                            >
                              Scan with camera
                            </button>
                          )}
                        </div>

                        {cameraActive && (
                          <video
                            ref={videoRef}
                            className="w-full max-w-[420px] h-48 object-cover rounded-[10px] border border-[#2C2C31] bg-black"
                            muted
                            playsInline
                          />
                        )}
                        {cameraError && (
                          <p role="alert" className="text-[13px] text-[#FCA5A5]">
                            {cameraError}
                          </p>
                        )}
                      </div>
                    )}

                    {formValidationMsg && (
                      <div
                        role="alert"
                        className="flex items-center gap-2 text-[13.5px] text-[#FCA5A5]"
                      >
                        <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
                        <span>{formValidationMsg}</span>
                      </div>
                    )}
                  </form>
                </div>
              </div>

              {/* Card Footer Strip */}
              <div className="bg-[#111114] border-t border-[#2C2C31] px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-[12px] text-[#A8A8B0]">
                <div className="flex flex-wrap items-center gap-3">
                  <span>Read-only</span>
                  <span aria-hidden="true">&middot;</span>
                  <span>Files checked in memory, never stored</span>
                </div>
                <span className="font-mono text-[#D4D4D8]">Ed25519 &middot; SHA-256</span>
              </div>
            </section>

            {/* Right Sidebar on Idle Landing: Compact What is Checked overview */}
            {!hasResultOrLoading && (
              <aside
                aria-label="What is checked"
                className="bg-[#151518] border border-[#2C2C31] rounded-[16px] p-6 flex flex-col justify-between gap-4"
              >
                <div className="space-y-1">
                  <p className="text-[11.5px] font-bold tracking-[0.12em] uppercase text-[#A8A8B0]">
                    WHAT IS CHECKED
                  </p>
                  <h2 className="text-[15.5px] font-semibold text-[#F5F5F5]">
                    Four-plane dossier verification
                  </h2>
                </div>

                <ol className="divide-y divide-[#2C2C31] flex-1 flex flex-col justify-between">
                  {scopeOverview.map((item) => (
                    <li key={item.num} className="py-3 first:pt-1 last:pb-0 flex items-start gap-3">
                      <span className="font-mono text-[12px] font-bold text-[#F5C542] pt-0.5 shrink-0">
                        {item.num}
                      </span>
                      <div className="min-w-0 space-y-0.5">
                        <div className="text-[13.5px] font-semibold text-[#F5F5F5]">
                          {item.title}
                        </div>
                        <p className="text-[12.5px] text-[#A8A8B0] leading-relaxed">
                          {item.desc}
                        </p>
                      </div>
                    </li>
                  ))}
                </ol>
              </aside>
            )}
          </div>

          {/* Live Detailed Results Region (shown automatically right after clicking Verify) */}
          {hasResultOrLoading && (
            <section aria-live="polite" aria-busy={loading} className="space-y-6">
              {/* Loading skeleton */}
              {loading && (
                <div
                  aria-label="Verifying court dossier"
                  className="bg-[#151518] border border-[#2C2C31] rounded-[16px] p-6 space-y-3 animate-pulse"
                >
                  <div className="flex items-center gap-2 text-[14px] font-medium text-[#A8A8B0]">
                    <Clock className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>Checking cryptographic signatures, exhibits, custody, and ledger anchor...</span>
                  </div>
                  <div className="h-4 w-2/3 rounded bg-[#1E1E24]" />
                  <div className="h-4 w-1/2 rounded bg-[#1E1E24]" />
                </div>
              )}

              {/* Failure banner (Not Found / Error / Rate limit) */}
              {!loading && failure && (
                <div
                  role="status"
                  className="bg-[#241113] border border-[#E5484D]/55 rounded-[16px] p-6 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="space-y-2 min-w-0">
                    <div className="flex flex-wrap items-center gap-3">
                      <div className="flex items-center gap-2 text-[#FCA5A5]">
                        <XCircle className="w-5 h-5 shrink-0" aria-hidden="true" />
                        <h2 className="text-[17px] font-bold">Verification failed</h2>
                      </div>
                      <StatusBadgePill
                        state="failed"
                        label={
                          failure.kind === 'not_found'
                            ? 'Not found'
                            : failure.kind === 'rate_limit'
                              ? 'Rate limited'
                              : 'Unavailable'
                        }
                      />
                    </div>
                    <p className="text-[14px] text-[#F5F5F5] leading-relaxed">
                      {failure.detailMessage}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 shrink-0">
                    <button
                      type="button"
                      onClick={handleVerifyAnotherDossier}
                      className="min-h-[44px] px-4 rounded-[10px] border border-[#2C2C31] bg-[#0F0F11] hover:border-[#F5C542] text-[14px] font-semibold text-[#F5F5F5] cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                    >
                      Verify another dossier
                    </button>
                    {failure.kind !== 'not_found' && lastAttempt && (
                      <button
                        type="button"
                        onClick={handleRetryLastAttempt}
                        className="min-h-[44px] px-4 rounded-[10px] border border-[#2C2C31] bg-[#151518] hover:bg-white/[0.04] text-[14px] font-medium text-[#E4E4E7] cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                      >
                        Retry check
                      </button>
                    )}
                  </div>
                </div>
              )}

              {/* Verified / Partially Verified / Failed Detailed Dossier View */}
              {!loading && result && summary && evaluated && (
                <div className="space-y-6">
                  {/* Overall Verdict Banner + Action Buttons */}
                  <div
                    role="status"
                    className={`rounded-[16px] border p-6 flex flex-col lg:flex-row lg:items-center justify-between gap-4 ${
                      evaluated.bannerStatus === 'verified'
                        ? 'bg-[#0F1F15] border-[#22C55E]/45'
                        : evaluated.bannerStatus === 'partial'
                          ? 'bg-[#221A0C] border-[#F59E0B]/45'
                          : 'bg-[#241113] border-[#E5484D]/55'
                    }`}
                  >
                    <div className="space-y-2 min-w-0">
                      <div className="flex flex-wrap items-center gap-3">
                        <div className="flex items-center gap-2">
                          {evaluated.bannerStatus === 'verified' && (
                            <CheckCircle2 className="w-5 h-5 shrink-0 text-[#4ADE80]" aria-hidden="true" />
                          )}
                          {evaluated.bannerStatus === 'partial' && (
                            <Clock className="w-5 h-5 shrink-0 text-[#FBBF24]" aria-hidden="true" />
                          )}
                          {evaluated.bannerStatus === 'failed' && (
                            <XCircle className="w-5 h-5 shrink-0 text-[#FCA5A5]" aria-hidden="true" />
                          )}
                          <h2
                            className={`text-[18px] font-bold ${
                              evaluated.bannerStatus === 'verified'
                                ? 'text-[#86EFAC]'
                                : evaluated.bannerStatus === 'partial'
                                  ? 'text-[#FCD34D]'
                                  : 'text-[#FCA5A5]'
                            }`}
                          >
                            {evaluated.bannerTitle}
                          </h2>
                        </div>
                        <span className="text-[13px] text-[#D4D4D8]">
                          Checked {formatDateTimeIST(verifiedAtIso)}
                        </span>
                      </div>
                      <p className="text-[14px] text-[#F5F5F5] leading-relaxed">
                        {evaluated.bannerSubtitle}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 shrink-0">
                      <button
                        type="button"
                        onClick={handleVerifyAnotherDossier}
                        className="min-h-[44px] px-4 rounded-[10px] border border-[#2C2C31] bg-[#0F0F11] hover:border-[#F5C542] text-[14px] font-semibold text-[#F5F5F5] cursor-pointer whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                      >
                        Verify another dossier
                      </button>

                      {(evaluated.bannerStatus === 'verified' ||
                        evaluated.bannerStatus === 'partial' ||
                        isRevoked) && (
                        <a
                          href={certificateUrl}
                          download={`CIPHORA_${isRevoked ? 'Revocation_Notice' : 'Certificate'}_${result.dossier_number}.pdf`}
                          className="min-h-[44px] px-4 rounded-[10px] border border-[#2C2C31] bg-[#151518] hover:border-[#3E3E46] hover:bg-white/[0.04] text-[14px] font-semibold text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                        >
                          {isRevoked ? 'Download revocation notice' : 'Download certificate'}
                        </a>
                      )}
                    </div>
                  </div>

                  {/* Detailed Dossier Grid: Left (4 Checks + Exhibits + Custody), Right (Full Dossier Details) */}
                  <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_360px] gap-6 items-start">
                    {/* Left Column: Detailed Checks, Certified Exhibits, Custody Timeline */}
                    <div className="space-y-6 min-w-0">
                      {/* 4 Detailed Verification Cards */}
                      <div className="bg-[#151518] border border-[#2C2C31] rounded-[16px] p-6 space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-[16px] font-semibold text-[#F5F5F5]">
                            Cryptographic &amp; integrity checks
                          </h3>
                          <span className="text-[12.5px] font-mono text-[#A8A8B0]">
                            Mode: {summary.verification_mode === 'UPLOADED_PDF' ? 'Uploaded PDF' : 'Registry Lookup'}
                          </span>
                        </div>

                        <div className="divide-y divide-[#2C2C31]">
                          {evaluated.checks.map((chk) => (
                            <div key={chk.id} className="py-4 first:pt-1 last:pb-0 space-y-3">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex items-center gap-2.5 min-w-0">
                                  <span className="font-mono text-[12px] font-bold text-[#F5C542]">
                                    {chk.num}
                                  </span>
                                  <h4 className="text-[14.5px] font-semibold text-[#F5F5F5]">
                                    {chk.label}
                                  </h4>
                                </div>
                                <StatusBadgePill state={chk.state} label={chk.statusLabel} />
                              </div>

                              <p className="text-[13.5px] text-[#CFC9BB] leading-relaxed">
                                {chk.sentence}
                              </p>

                              {chk.metaFields.length > 0 && (
                                <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-3 rounded-[10px] bg-[#0F0F11] border border-[#2C2C31] text-[12.5px]">
                                  {chk.metaFields.map((f) => (
                                    <div key={f.label} className="min-w-0 space-y-1">
                                      <dt className="text-[#A8A8B0]">{f.label}</dt>
                                      <dd className="flex items-center justify-between gap-2 min-w-0 font-mono text-[#F5F5F5]">
                                        <span className="truncate" title={f.value || undefined}>
                                          {f.copyable && f.value ? shortenHex(f.value, 14, 10) : f.value || 'Not available'}
                                        </span>
                                        {f.copyable && f.value && (
                                          <CopyTextButton value={f.value} ariaLabel={`Copy ${f.label}`} />
                                        )}
                                      </dd>
                                    </div>
                                  ))}
                                </dl>
                              )}
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Certified Exhibits Detailed Card */}
                      <div className="bg-[#151518] border border-[#2C2C31] rounded-[16px] p-6 space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-[16px] font-semibold text-[#F5F5F5]">
                            Certified exhibits ({exhibits.length})
                          </h3>
                          <span className="text-[12.5px] text-[#A8A8B0]">
                            SHA-256 baseline &amp; RFC 6962 proof
                          </span>
                        </div>

                        {exhibits.length === 0 ? (
                          <p className="text-[13.5px] text-[#A8A8B0]">
                            No exhibit items were included in this dossier payload.
                          </p>
                        ) : (
                          <ul className="divide-y divide-[#2C2C31]">
                            {exhibits.map((ex, idx) => {
                              const p4Match = p4?.exhibits_checked?.find(
                                (c) => c.exhibit_code === ex.exhibit_code
                              );
                              const fileCheckAvailable =
                                summary.verification_mode !== 'UPLOADED_PDF' && p4?.verified !== null;
                              const rowVerified = p4Match ? p4Match.verified : p4?.verified === true;
                              const badgeState: CheckState = !fileCheckAvailable
                                ? 'pending'
                                : rowVerified
                                  ? 'passed'
                                  : 'failed';
                              const badgeLabel = !fileCheckAvailable
                                ? 'Manifest only'
                                : rowVerified
                                  ? 'Verified'
                                  : 'Mismatch';

                              return (
                                <li key={ex.exhibit_code || idx} className="py-4 first:pt-1 last:pb-0 space-y-2">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="min-w-0 flex flex-wrap items-baseline gap-2.5">
                                      <span className="font-mono text-[13px] font-bold text-[#F5C542]">
                                        {ex.exhibit_code}
                                      </span>
                                      <span className="text-[14px] font-semibold text-[#F5F5F5] [overflow-wrap:anywhere]">
                                        {formatExhibitLabel(ex.logical_filename, ex.exhibit_code)}
                                      </span>
                                    </div>
                                    <StatusBadgePill state={badgeState} label={badgeLabel} />
                                  </div>

                                  {ex.baseline_sha256 && (
                                    <div className="flex flex-wrap items-center justify-between gap-2 text-[12.5px] bg-[#0F0F11] border border-[#2C2C31] rounded-[8px] px-3 py-2">
                                      <span className="text-[#A8A8B0]">SHA-256 baseline</span>
                                      <div className="flex items-center gap-2 min-w-0 font-mono text-[#E4E4E7]">
                                        <span className="truncate" title={ex.baseline_sha256}>
                                          {shortenHex(ex.baseline_sha256, 16, 12)}
                                        </span>
                                        <CopyTextButton
                                          value={ex.baseline_sha256}
                                          ariaLabel={`Copy ${ex.exhibit_code} SHA-256`}
                                        />
                                      </div>
                                    </div>
                                  )}
                                </li>
                              );
                            })}
                          </ul>
                        )}
                      </div>

                      {/* Custody Timeline Detailed Card */}
                      <div className="bg-[#151518] border border-[#2C2C31] rounded-[16px] p-6 space-y-4">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <h3 className="text-[16px] font-semibold text-[#F5F5F5]">
                            Chain of custody ({custodyTimeline.length})
                          </h3>
                          <span className="text-[12.5px] text-[#A8A8B0]">Sealed dossier snapshot</span>
                        </div>

                        {custodyTimeline.length === 0 ? (
                          <p className="text-[13.5px] text-[#A8A8B0]">
                            No chain-of-custody events recorded in this snapshot.
                          </p>
                        ) : (
                          <ol className="divide-y divide-[#2C2C31]">
                            {custodyTimeline.map((ev, idx) => (
                              <li
                                key={`${ev.custody_sequence ?? idx}`}
                                className="py-3 first:pt-1 last:pb-0 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[13px]"
                              >
                                <div className="flex flex-wrap items-center gap-2 min-w-0">
                                  <span className="font-mono text-[12px] font-bold text-[#F5C542]">
                                    #{ev.custody_sequence ?? idx + 1}
                                  </span>
                                  <span className="font-medium text-[#F5F5F5]">
                                    {formatActionLabel(ev.action_type)}
                                  </span>
                                  {ev.exhibit_code && (
                                    <span className="font-mono text-[12px] text-[#A8A8B0]">
                                      ({ev.exhibit_code})
                                    </span>
                                  )}
                                </div>

                                <div className="flex flex-wrap items-center gap-3 text-[12.5px] text-[#A8A8B0] shrink-0">
                                  {ev.integrity_status && <span>{formatActionLabel(ev.integrity_status)}</span>}
                                  {ev.event_timestamp && <span>{formatDateTimeIST(ev.event_timestamp)}</span>}
                                </div>
                              </li>
                            ))}
                          </ol>
                        )}
                      </div>
                    </div>

                    {/* Right Column: Full Dossier Metadata Summary Card */}
                    <aside
                      aria-label="Dossier details"
                      className="lg:sticky lg:top-6 bg-[#151518] border border-[#2C2C31] rounded-[16px] p-6 space-y-5"
                    >
                      <div className="space-y-1 border-b border-[#2C2C31] pb-4">
                        <h3 className="text-[16px] font-semibold text-[#F5F5F5]">
                          Dossier details
                        </h3>
                        <p className="text-[12.5px] text-[#A8A8B0]">
                          Official registry record metadata
                        </p>
                      </div>

                      <dl className="space-y-4 text-[13.5px]">
                        <div className="space-y-1">
                          <dt className="flex items-center justify-between gap-2 text-[12.5px] text-[#A8A8B0]">
                            <span>Dossier reference</span>
                            <CopyTextButton
                              value={result.dossier_number}
                              ariaLabel="Copy dossier reference"
                            />
                          </dt>
                          <dd className="font-mono font-semibold text-[#F5F5F5] [overflow-wrap:anywhere]">
                            {result.dossier_number}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="text-[12.5px] text-[#A8A8B0]">FIR reference</dt>
                          <dd className="font-mono font-semibold text-[#F5F5F5]">
                            {result.case_fir_no || 'Not available'}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="text-[12.5px] text-[#A8A8B0]">Case offense / description</dt>
                          <dd className="font-medium text-[#F5F5F5]">
                            {result.crime_offense || 'Not available'}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="text-[12.5px] text-[#A8A8B0]">Issuing institution</dt>
                          <dd className="font-medium text-[#F5F5F5]">
                            {result.issuing_institution || 'Not available'}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="text-[12.5px] text-[#A8A8B0]">Scope &amp; version</dt>
                          <dd className="font-medium text-[#F5F5F5]">
                            {`v${result.version ?? 1} · ${
                              result.dossier_scope === 'CASE_BUNDLE' ? 'Case bundle' : 'Single exhibit'
                            } (${result.exhibit_count ?? exhibits.length})`}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="text-[12.5px] text-[#A8A8B0]">Registry status</dt>
                          <dd className="font-semibold text-[#F5F5F5]">
                            {formatActionLabel(result.status)}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="text-[12.5px] text-[#A8A8B0]">Issued on</dt>
                          <dd className="font-medium text-[#F5F5F5]">
                            {formatDateTimeIST(result.issued_at || result.issuance_timestamp_utc)}
                          </dd>
                        </div>

                        <div className="space-y-1">
                          <dt className="flex items-center justify-between gap-2 text-[12.5px] text-[#A8A8B0]">
                            <span>Public QR reference</span>
                            {result.public_reference && (
                              <CopyTextButton
                                value={result.public_reference}
                                ariaLabel="Copy public QR reference"
                              />
                            )}
                          </dt>
                          <dd
                            className="font-mono text-[13px] text-[#E4E4E7] truncate"
                            title={result.public_reference || undefined}
                          >
                            {result.public_reference
                              ? shortenHex(result.public_reference, 12, 8)
                              : 'Not issued'}
                          </dd>
                        </div>
                      </dl>
                    </aside>
                  </div>
                </div>
              )}
            </section>
          )}
        </div>
      </main>

      {/* Footer: copyright left, Privacy and Contact right */}
      <footer className="mt-auto border-t border-[#2C2C31] bg-[#0B0B0D]">
        <div className="max-w-[1120px] mx-auto w-full px-6 min-h-[56px] py-3 flex flex-col sm:flex-row items-center justify-between gap-3 text-[12.5px] text-[#A8A8B0]">
          <div>&copy; 2026 CIPHORA &middot; Every Trace Matters</div>
          <nav aria-label="Footer links" className="flex items-center gap-6">
            <Link
              to="/privacy"
              className="hover:text-[#F5F5F5] hover:underline underline-offset-4 transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Privacy
            </Link>
            <Link
              to="/help#contact-support"
              className="hover:text-[#F5F5F5] hover:underline underline-offset-4 transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Contact
            </Link>
          </nav>
        </div>
      </footer>
    </div>
  );
}
