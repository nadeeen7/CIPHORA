import { Link } from 'react-router-dom';
import PublicInfoLayout from '../../components/PublicInfoLayout';

const PRIVACY_SECTIONS = [
  {
    id: 'institutional-data',
    number: '01',
    title: 'Institutional identity and registration information',
    body: (
      <p>
        CIPHORA collects institutional user data required for identity verification and role-based access control, including username, display name, email address, phone number, assigned role, departmental affiliation, and associated police station, hospital, or laboratory entity. Passwords are stored using adaptive cryptographic password hashing (<code className="text-[#F5C542] font-mono">scrypt</code> or compatible legacy verification hashes) and are never exposed via API responses or audit logs.
      </p>
    ),
  },
  {
    id: 'evidence-records',
    number: '02',
    title: 'Evidentiary files, examination findings, and dossier metadata',
    body: (
      <p>
        Registered case files, forensic exhibits, custody transfer manifests, medical findings, forensic tool parameters, and Court Dossier records are stored solely to maintain evidentiary continuity, cryptographic verification, and institutional accountability. Original SHA-256 baselines, custody timelines, signed examination findings, and finalized dossier records are preserved against unlogged alteration.
      </p>
    ),
  },
  {
    id: 'audit-telemetry',
    number: '03',
    title: 'Server-side security and audit logging',
    body: (
      <p>
        Authentication successes and failures, account lockouts, administrative approvals, password updates, custody transfers, unauthorized resource denials, and dossier verifications generate tamper-evident server-side audit entries recording actor ID, role, event action, timestamp, outcome, and source IP address where safely available. Sensitive credentials, JWT tokens, and private cryptographic keys are redacted and excluded from logs.
      </p>
    ),
  },
  {
    id: 'public-disclosure',
    number: '04',
    title: 'Public verification and PII minimization',
    body: (
      <p>
        The Public Judicial Verification Portal (<Link to="/verify-exhibit" className="text-[#F5C542] hover:underline">/verify-exhibit</Link>) allows authorized court participants to validate docket integrity, signatures, Merkle proofs, and exhibit hashes without staff login. Public verification payloads exclude internal credential hashes, private institutional contact details, and unauthorized cross-case records.
      </p>
    ),
  },
  {
    id: 'retention-access',
    number: '05',
    title: 'Access controls, retention, and governance',
    body: (
      <p>
        Access to case records, custody timelines, anomalies, and examinations is enforced server-side according to authenticated user role, institutional ownership, and active session validation. Rather than destructive account deletion that would break forensic attribution, deactivated staff accounts retain read-only historical provenance for evidentiary traceability.
      </p>
    ),
  },
  {
    id: 'terms-link',
    number: '06',
    title: 'Related policies and contact channel',
    body: (
      <p>
        For institutional onboarding, role assignment corrections, or credential resets, contact your designated CIPHORA system administrator. Operational boundaries and legal disclaimers are detailed in{' '}
        <Link to="/terms" className="text-[#F5C542] font-medium hover:underline">
          Terms &amp; Conditions
        </Link>
        .
      </p>
    ),
  },
];

export default function PrivacyPage() {
  return (
    <PublicInfoLayout activePage="privacy" showBackLink showVerifyCallout>
      {/* Title Block */}
      <section className="space-y-3 border-b border-[#232329] pb-6">
        <h1 className="text-3xl sm:text-4xl font-extrabold text-[#F5F5F5] tracking-tight">
          Privacy &amp; data handling policy
        </h1>
        <p className="text-sm text-[#A3A3A3] max-w-[70ch] leading-relaxed">
          How CIPHORA processes institutional user identities, case records, and audit telemetry.
        </p>
      </section>

      {/* Sections */}
      <div className="space-y-4">
        {PRIVACY_SECTIONS.map((sec) => (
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
