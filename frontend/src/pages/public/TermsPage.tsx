import { Link } from 'react-router-dom';
import PublicInfoLayout from '../../components/PublicInfoLayout';

const TERMS_SECTIONS = [
  {
    id: 'purpose',
    number: '01',
    title: 'Purpose and scope of CIPHORA',
    body: (
      <p>
        CIPHORA (&ldquo;Every Trace Matters&rdquo;) is a digital forensic evidence management and verification platform operated for accredited law enforcement stations, forensic laboratories, hospital medico-legal wings, attending medical officers, platform administrators, and authorized judicial reviewers. These Terms &amp; Conditions govern institutional access to all portals, evidence registries, custody workflows, examination records, court dossiers, and public verification interfaces.
      </p>
    ),
  },
  {
    id: 'authorized-access',
    number: '02',
    title: 'Authorized access and acceptable use',
    body: (
      <div className="space-y-2.5">
        <p>
          Authenticated system access is strictly limited to vetted personnel holding an administrator-approved institutional account aligned with their assigned operational role (<code className="text-[#F5C542] font-mono">Police</code>, <code className="text-[#F5C542] font-mono">Hospital</code>, <code className="text-[#F5C542] font-mono">Lab</code>, <code className="text-[#F5C542] font-mono">Doctor</code>, or <code className="text-[#F5C542] font-mono">Admin</code>).
        </p>
        <ul className="list-disc list-inside space-y-1 text-[#CFC9BB]">
          <li>Pending, rejected, locked, or deactivated accounts are denied authenticated access.</li>
          <li>Users must not probe unauthorized API routes, enumerate identifiers, bypass role-based controls, inject unverified payloads, or upload deceptive or synthetic material as genuine operational evidence.</li>
          <li>Public access via <Link to="/verify-exhibit" className="text-[#F5C542] hover:underline">/verify-exhibit</Link> is provided solely to verify issued court dossiers and exhibits within configured rate limits.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'account-security',
    number: '03',
    title: 'User responsibilities and account security',
    body: (
      <div className="space-y-2.5">
        <p>
          Account holders are individually responsible for safeguarding authentication credentials, active JWT sessions, and custodian transfer tokens issued under their identity.
        </p>
        <ul className="list-disc list-inside space-y-1 text-[#CFC9BB]">
          <li>Credential sharing, generic shared logins across distinct officers, and leaving unattended unlocked sessions are prohibited.</li>
          <li>Accounts with administrator-issued temporary passwords must complete mandatory password updates meeting CIPHORA complexity requirements upon sign-in.</li>
          <li>Consecutive failed authentication attempts trigger automated temporary lockouts and security audit alerts; suspected compromise must be reported immediately to a system administrator.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'evidence-handling',
    number: '04',
    title: 'Evidence submission and handling responsibilities',
    body: (
      <p>
        Submitting officers, medical examiners, and laboratory personnel remain responsible for the lawful collection, accurate case/FIR linkage, physical sealing, classification, and completeness of submitted evidence files and clinical or laboratory findings. CIPHORA records and verifies digital representations and provenance metadata submitted by authorized users; it does not independently validate physical seizure legality or external chain events prior to digital registration.
      </p>
    ),
  },
  {
    id: 'integrity-hashing',
    number: '05',
    title: 'Evidence integrity, SHA-256 hashing, and chain-of-custody limitations',
    body: (
      <div className="space-y-2.5">
        <p>
          Upon evidence registration, CIPHORA computes a cryptographic <strong className="text-[#F5F5F5]">SHA-256 baseline digest</strong> of the uploaded binary exhibit and links subsequent custody handshakes, laboratory examinations, and court dossiers to that baseline.
        </p>
        <ul className="list-disc list-inside space-y-1 text-[#CFC9BB]">
          <li>SHA-256 verification establishes whether stored or re-submitted bytes match the baseline recorded at registration; it cannot detect inaccuracies introduced before initial upload or external copying of unencrypted source files outside CIPHORA.</li>
          <li>Two-party custody transfers require single-use cryptographic handshake tokens and explicit recipient acknowledgment; if an operational transfer is cancelled or expires, recovery requires administrator review and audited authorization.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'signatures-blockchain',
    number: '06',
    title: 'Digital signatures and blockchain verification',
    body: (
      <div className="space-y-2.5">
        <p>
          Finalized examination reports, custody milestones, and Court Dossiers rely on domain-separated <strong className="text-[#F5F5F5]">RFC 6962 Merkle proofs</strong>, persistent <strong className="text-[#F5F5F5]">Ed25519 asymmetric signatures</strong>, HMAC-protected verification references (CQRF), and optional Ethereum/Ganache smart-contract anchor references.
        </p>
        <p className="text-[#CFC9BB]">
          Blockchain node unavailability marks the optional anchoring tier as offline for that check and is reported distinctly from cryptographic tamper detection. Cryptographic validation confirms mathematical consistency with registered keys and manifests at verification time and does not inspect external private-key custody beyond configured keystore status.
        </p>
      </div>
    ),
  },
  {
    id: 'audit-logging',
    number: '07',
    title: 'Audit logging and institutional accountability',
    body: (
      <p>
        All authentication outcomes, user approvals, status changes, evidence registrations, custody handshakes, examination completions, dossier issuances/revocations, unauthorized access denials, and public verification lookups are recorded in append-only server-side audit logs containing actor identifier, role, action classification, timestamp, and non-sensitive operational metadata. By accessing CIPHORA, users acknowledge continuous monitoring and audit retention.
      </p>
    ),
  },
  {
    id: 'privacy-reference',
    number: '08',
    title: 'Privacy and data-handling reference',
    body: (
      <p>
        Collection and handling of institutional personnel credentials, departmental affiliations, audit telemetry, and case-related metadata are governed by the{' '}
        <Link to="/privacy" className="text-[#F5C542] font-medium hover:underline">
          CIPHORA Privacy &amp; Data Handling Policy
        </Link>
        . Public dossier verification endpoints omit non-essential personnel PII where restricted.
      </p>
    ),
  },
  {
    id: 'availability',
    number: '09',
    title: 'Platform availability and operational limitations',
    body: (
      <p>
        CIPHORA depends on institutional PostgreSQL database connectivity, configured keystores, and (where enabled) local or networked blockchain RPC nodes. System components may undergo scheduled maintenance, rate limiting (such as per-IP authentication throttles and public verification lookup caps), or transient service interruptions. Institutions should maintain independent evidentiary backups and standard operating continuity procedures.
      </p>
    ),
  },
  {
    id: 'disclaimer',
    number: '10',
    title: 'Legal disclaimer',
    body: (
      <p className="text-[#CFC9BB]">
        CIPHORA is provided on an operational, as-available basis as an evidentiary tracking and cryptographic verification tool. Use of this platform does not substitute for qualified forensic examination judgment, statutory chain-of-custody testimony, or judicial review. CIPHORA makes no express or implied representation guaranteeing legal admissibility in any court or jurisdiction, nor does usage constitute independent third-party accreditation or regulatory certification.
      </p>
    ),
  },
];

export default function TermsPage() {
  return (
    <PublicInfoLayout activePage="terms" showBackLink showVerifyCallout>
      {/* Title Block */}
      <section className="space-y-3 border-b border-[#232329] pb-6">
        <h1 className="text-3xl sm:text-4xl font-extrabold text-[#F5F5F5] tracking-tight">
          Terms &amp; Conditions
        </h1>
        <p className="text-sm text-[#A3A3A3] max-w-[70ch] leading-relaxed">
          Operational conditions, cryptographic boundaries, and legal terms governing CIPHORA.
        </p>
      </section>

      {/* Sections */}
      <div className="space-y-4">
        {TERMS_SECTIONS.map((sec) => (
          <section
            key={sec.id}
            id={sec.id}
            className="p-6 space-y-2.5 bg-[#111113] border border-[#232329] rounded-[12px]"
          >
            <div className="flex items-baseline gap-2.5 min-w-0">
              <span className="text-[11px] font-mono font-semibold text-[#C9A86A]">
                {sec.number}
              </span>
              <h2 className="text-base font-bold text-[#F5F5F5]">{sec.title}</h2>
            </div>
            <div className="text-[13.5px] leading-relaxed text-[#A3A3A3] max-w-[76ch]">
              {sec.body}
            </div>
          </section>
        ))}
      </div>
    </PublicInfoLayout>
  );
}
