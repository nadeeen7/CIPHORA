import { useEffect, useMemo, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { ChevronDown } from 'lucide-react';
import PublicInfoLayout from '../../components/PublicInfoLayout';

interface HelpSection {
  id: string;
  shortLabel: string;
  title: string;
  keywords: string;
  content: React.ReactNode;
}

const HELP_SECTIONS: HelpSection[] = [
  {
    id: 'evidence-registration',
    shortLabel: 'Evidence registration',
    title: 'Evidence registration and upload guidance',
    keywords: 'register upload fir physical digital sha-256 baseline digest police',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          Investigating officers register seized physical or digital items under an active FIR/case in the Police Dashboard. Accurate registration creates the cryptographic anchor for every downstream workflow.
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Case association:</strong> Select or register the governing FIR record and specify item category (<span className="text-[#F5C542]">Digital</span> or <span className="text-[#F5C542]">Physical</span>), packaging seal description, and collection notes.</li>
          <li><strong className="text-[#F5F5F5]">Canonical hashing on upload:</strong> Digital uploads are hashed directly in memory using <code className="text-[#F5C542] font-mono">SHA-256</code> before disk storage, recording the immutable baseline digest alongside upload metadata.</li>
          <li><strong className="text-[#F5F5F5]">Baseline preservation:</strong> Once registered, baseline SHA-256 digests are locked and cannot be silently overwritten by subsequent transfers or edits.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'integrity-and-hashing',
    shortLabel: 'Integrity and hashing',
    title: 'Evidence integrity and hash verification',
    keywords: 'hash sha256 verify tamper disk offline anomaly continuity',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          CIPHORA verifies byte-level integrity using decoupled SHA-256 verification across stored exhibits, manifests, and audit timelines.
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Baseline re-verification:</strong> Authorized custodians and auditors can trigger live SHA-256 recomputation against the stored physical file on disk to confirm zero byte modification.</li>
          <li><strong className="text-[#F5F5F5]">Offline resilience:</strong> If the optional Ethereum/Ganache node is unreachable, local cryptographic digest verification succeeds honestly as verified-offline rather than falsely flagging evidence tampering.</li>
          <li><strong className="text-[#F5F5F5]">Anomaly detection:</strong> Mismatched digests, missing files, or broken custody transitions raise security alerts in Continuity and Anomaly Intelligence.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'chain-of-custody',
    shortLabel: 'Chain of custody',
    title: 'Chain-of-custody workflow and handshakes',
    keywords: 'custody transfer handshake token reference police hospital lab doctor',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          Custody ownership transitions only through explicit two-party cryptographic handshakes between accredited roles (<strong className="text-[#F5F5F5]">Police to Hospital or Laboratory</strong>, and <strong className="text-[#F5F5F5]">Hospital and Doctor</strong> allocations).
        </p>
        <ol className="list-decimal list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Initiation:</strong> Sender selects the target agency and generates a single-use 32-byte transfer token and unique reference code (e.g., <code className="text-[#F5C542] font-mono">TRF-20261102-ABCD</code>).</li>
          <li><strong className="text-[#F5F5F5]">Pre-transfer hash check:</strong> Disk artifact integrity is re-verified before transfer dispatch.</li>
          <li><strong className="text-[#F5F5F5]">Recipient intake:</strong> Receiving hospital or lab staff acknowledge intake via token or handshake workflow, updating custody status (e.g., <code className="text-[#F5C542] font-mono">IN LABORATORY CUSTODY</code>) and logging an immutable event.</li>
          <li><strong className="text-[#F5F5F5]">Recovery approvals:</strong> Cancelled or expired transfers never rewrite ownership automatically; replacement transfers require audited administrator recovery approval.</li>
        </ol>
      </div>
    ),
  },
  {
    id: 'forensic-examination',
    shortLabel: 'Forensic examinations',
    title: 'Forensic and medical examination guidance',
    keywords: 'examination nist sp 800-86 autopsy ftk reproducibility medical doctor',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          Laboratory analysts and approved hospital doctors execute examinations strictly within their custodial scope.
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Forensic laboratory runs:</strong> Record NIST SP 800-86 fields—methodology/standard, tool name and version, OS environment, execution parameters, findings, and output artifact SHA-256 digests.</li>
          <li><strong className="text-[#F5F5F5]">Reproducibility checks:</strong> Repeat verification runs compare parameters and output digests (<code className="text-[#e8dcc0] font-mono">DETERMINISTIC_REPRODUCIBLE</code> vs divergence diagnostics).</li>
          <li><strong className="text-[#F5F5F5]">Custody separation:</strong> Completing an examination transitions examination status to <code className="text-[#F5C542] font-mono">COMPLETED</code> without altering physical custody ownership until an explicit return or transfer occurs.</li>
          <li><strong className="text-[#F5F5F5]">Medical examinations:</strong> Hospital-allocated Doctors review orders, record clinical observations, sign medical reports, and return custody where assigned.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'court-dossiers',
    shortLabel: 'Court dossiers',
    title: 'Court dossier issuance and verification',
    keywords: 'dossier bundle ed25519 rfc 6962 merkle pdf json-ld revoke',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          Authorized Admin and Police personnel compile finalized cases and verified exhibits into Court Dossiers (single-exhibit or multi-exhibit <code className="text-[#F5C542] font-mono">CASE_BUNDLE</code>, e.g., <code className="text-[#F5C542] font-mono">DOS-2026-0104</code>).
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Canonical manifest and Merkle tree:</strong> Exhibits, SHA-256 baselines, custody events, and examination summaries are assembled into a canonical JSON-LD manifest and domain-separated <strong className="text-[#F5F5F5]">RFC 6962 Merkle tree</strong>.</li>
          <li><strong className="text-[#F5F5F5]">Ed25519 signature and PDF export:</strong> Dossiers are signed using CIPHORA&rsquo;s persistent Ed25519 keypair, producing downloadable judicial PDF certificates and JSON-LD exports.</li>
          <li><strong className="text-[#F5F5F5]">Multi-plane validation:</strong> Registered dossiers undergo live validation across signature, manifest checksum, database sync, physical evidence integrity, and optional blockchain anchoring. Revoked dossiers are visibly rejected.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'qr-and-public-verification',
    shortLabel: 'QR and public portal',
    title: 'QR and public dossier verification guidance',
    keywords: 'qr cqrf public portal pdf upload docket reference camera',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          Judges, prosecutors, defense counsel, and court clerks can verify dossiers at{' '}
          <Link to="/verify-exhibit" className="text-[#F5C542] hover:underline font-mono">/verify-exhibit</Link>{' '}
          without signing in, using four verification methods:
        </p>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
          <div className="p-3 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
            <strong className="text-[#F5C542] block mb-1">Docket reference</strong>
            Look up by docket number (e.g., <code className="text-[11px] font-mono">DOS-2026-0104</code>).
          </div>
          <div className="p-3 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
            <strong className="text-[#F5C542] block mb-1">PDF exhibit upload</strong>
            Upload an exported Court Dossier PDF to validate embedded hashes and signatures.
          </div>
          <div className="p-3 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
            <strong className="text-[#F5C542] block mb-1">QR scan or image</strong>
            Scan printed dossier QR codes or upload a QR image containing a verification link.
          </div>
          <div className="p-3 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
            <strong className="text-[#F5C542] block mb-1">CQRF code lookup</strong>
            Enter the HMAC-protected <code className="text-[11px] font-mono">CQRF.*</code> token printed beneath the dossier QR code.
          </div>
        </div>
      </div>
    ),
  },
  {
    id: 'security-and-access',
    shortLabel: 'Account security',
    title: 'Security and account-access guidance',
    keywords: 'login password reset approval pending lockout role session 8 hours',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          CIPHORA enforces role-based isolation across staff accounts (<code className="text-[#F5C542] font-mono">Police</code>, <code className="text-[#F5C542] font-mono">Hospital</code>, <code className="text-[#F5C542] font-mono">Lab</code>, <code className="text-[#F5C542] font-mono">Doctor</code>) via{' '}
          <Link to="/login" className="text-[#F5C542] hover:underline">/login</Link>, and administrator oversight via{' '}
          <Link to="/admin/login" className="text-[#F5C542] hover:underline">/admin/login</Link>.
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Administrator approval:</strong> New registrations remain <code className="text-[#F5C542] font-mono">pending</code> until verified and approved by an administrator.</li>
          <li><strong className="text-[#F5F5F5]">Password policy:</strong> Passwords require at least 8 characters with uppercase, lowercase, digits, and special symbols. Temporary passwords require immediate rotation on login.</li>
          <li><strong className="text-[#F5F5F5]">Lockout and sessions:</strong> Five consecutive failed logins trigger a 15-minute lockout and security audit alert. Standard sessions expire after 8 hours unless extended on trusted workstations.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'admin-oversight',
    shortLabel: 'Admin oversight',
    title: 'Administrator portal and hospital linking',
    keywords: 'admin doctor hospital link allocation department audit kms',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          Administrators oversee user approvals, Staff and Department associations, system health diagnostics, custody recovery requests, federation trust keys, and server-side audit logs.
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Doctor allocation eligibility:</strong> For a Hospital Admin to allocate a Medical Officer, the doctor account must be <code className="text-[#F5C542] font-mono">Approved</code>, <code className="text-[#F5C542] font-mono">Active</code>, and linked to that hospital.</li>
          <li><strong className="text-[#F5F5F5]">Core vs optional health:</strong> API, PostgreSQL, and KMS health determine core availability; local blockchain anchoring status is tracked independently.</li>
        </ul>
      </div>
    ),
  },
  {
    id: 'troubleshooting',
    shortLabel: 'Troubleshooting',
    title: 'Common errors and troubleshooting',
    keywords: 'error rate limit 429 invalid tampered pending approval locked file size',
    content: (
      <div className="space-y-2.5 text-[13px] leading-relaxed text-[#A3A3A3]">
        <div className="p-3.5 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
          <h4 className="font-bold text-[#EF4444]">Invalid or tampered public verification reference</h4>
          <p className="mt-1">
            Ensure docket reference numbers use hyphens instead of spaces (e.g., <code className="text-[#F5C542] font-mono">DOS-2026-0104</code>) and confirm the complete CQRF token was submitted.
          </p>
        </div>

        <div className="p-3.5 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
          <h4 className="font-bold text-[#C9A86A]">Your account registration is pending administrator approval</h4>
          <p className="mt-1">
            Your registration has been saved safely. An administrator must approve your account in Admin User Management before sign-in is enabled.
          </p>
        </div>

        <div className="p-3.5 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
          <h4 className="font-bold text-[#C9A86A]">Account locked or HTTP 429 rate limit exceeded</h4>
          <p className="mt-1">
            Authentication and verification endpoints enforce rate limits (HTTP 429 with <code className="text-[#F5C542] font-mono">Retry-After</code>) and 15-minute lockouts after 5 failed password attempts. Wait for the window to expire before retrying.
          </p>
        </div>

        <div className="p-3.5 rounded-[8px] bg-[#0C0C0E] border border-[#232329]">
          <h4 className="font-bold text-[#C9A86A]">Submitted PDF size limit or offline blockchain</h4>
          <p className="mt-1">
            PDF exhibit verification enforces configured maximum file size limits (up to 15 MB on upload verification). If optional Ganache RPC is offline, SHA-256 and Ed25519 signature checks continue working while Plane 5 reports offline.
          </p>
        </div>
      </div>
    ),
  },
  {
    id: 'contact-support',
    shortLabel: 'Contact support',
    title: 'Contact support',
    keywords: 'contact support administrator help desk password reset approval escalation',
    content: (
      <div className="space-y-3 text-[13px] leading-relaxed text-[#A3A3A3]">
        <p>
          For account approval, role assignments, password resets, or institutional technical assistance, contact your designated agency or platform system administrator.
        </p>
        <ul className="list-disc list-inside space-y-1.5 text-[#CFC9BB]">
          <li><strong className="text-[#F5F5F5]">Account &amp; credential issues:</strong> Administrators can verify pending registrations, reset temporary passwords, and link approved Medical Officers to hospitals via <Link to="/admin/login" className="text-[#F5C542] hover:underline">/admin/login</Link>.</li>
          <li><strong className="text-[#F5F5F5]">Custody handshake recovery:</strong> If an evidence transfer expires or requires intervention, initiate a custody recovery request from your dashboard for administrator review.</li>
        </ul>
      </div>
    ),
  },
];

export default function HelpPage() {
  const location = useLocation();
  const [searchQuery, setSearchQuery] = useState('');
  const [activeId, setActiveId] = useState<string>('evidence-registration');
  const [openId, setOpenId] = useState<string>('evidence-registration');

  useEffect(() => {
    const prevTitle = document.title;
    document.title = 'Help';
    return () => {
      document.title = prevTitle;
    };
  }, []);

  const filteredSections = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return HELP_SECTIONS;
    return HELP_SECTIONS.filter(
      (sec) =>
        sec.title.toLowerCase().includes(q) ||
        sec.shortLabel.toLowerCase().includes(q) ||
        sec.keywords.toLowerCase().includes(q)
    );
  }, [searchQuery]);

  useEffect(() => {
    const rawHash = location.hash.replace(/^#/, '').trim();
    if (rawHash && HELP_SECTIONS.some((s) => s.id === rawHash)) {
      setActiveId(rawHash);
      setOpenId(rawHash);
      const target = document.getElementById(rawHash);
      if (target) {
        setTimeout(() => target.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
      }
    }
  }, [location.hash]);

  const handleSelectNav = (id: string) => {
    setActiveId(id);
    setOpenId(id);
    if (typeof window !== 'undefined') {
      window.history.replaceState(null, '', `#${id}`);
    }
    const el = document.getElementById(id);
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }
  };

  return (
    <PublicInfoLayout activePage="help" showBackLink showVerifyCallout>
      {/* Title Block */}
      <section className="space-y-3 border-b border-[#232329] pb-6">
        <h1 className="text-3xl sm:text-4xl font-extrabold text-[#F5F5F5] tracking-tight">
          Help
        </h1>
        <p className="text-sm text-[#A3A3A3] max-w-[70ch] leading-relaxed">
          Operational guidance for evidence registration, hashing, dossiers, and account security.
        </p>
      </section>

      {/* Two-Column Layout: Sticky Left Index (240px) + Right Content (max 760px) */}
      <div className="grid grid-cols-1 lg:grid-cols-[240px_minmax(0,760px)] gap-8 lg:gap-10 items-start">
        {/* Left Navigation List (horizontal scroll on mobile, sticky 240px column on desktop) */}
        <aside aria-label="Help sections" className="lg:sticky lg:top-24 min-w-0">
          <nav className="flex lg:flex-col gap-2 lg:gap-1 overflow-x-auto lg:overflow-visible pb-2 lg:pb-0">
            {HELP_SECTIONS.map((sec) => {
              const isActive = activeId === sec.id;
              return (
                <button
                  key={sec.id}
                  type="button"
                  onClick={() => handleSelectNav(sec.id)}
                  className={`text-left text-[13px] py-2 pl-3 pr-3 whitespace-nowrap lg:whitespace-normal transition-colors cursor-pointer shrink-0 border-b-2 lg:border-b-0 lg:border-l-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] ${
                    isActive
                      ? 'border-[#F5C542] text-[#F5C542] font-semibold'
                      : 'border-transparent lg:border-[#232329] text-[#8E8E98] hover:text-[#F5F5F5]'
                  }`}
                >
                  {sec.shortLabel}
                </button>
              );
            })}
          </nav>
        </aside>

        {/* Right Content Column */}
        <div className="min-w-0 max-w-[760px] space-y-4">
          {/* Search Help Input */}
          <div>
            <label htmlFor="help-search" className="sr-only">
              Search help
            </label>
            <input
              id="help-search"
              type="search"
              value={searchQuery}
              onChange={(e) => {
                const nextQ = e.target.value;
                setSearchQuery(nextQ);
                if (nextQ.trim()) {
                  const firstMatch = HELP_SECTIONS.find(
                    (s) =>
                      s.title.toLowerCase().includes(nextQ.trim().toLowerCase()) ||
                      s.shortLabel.toLowerCase().includes(nextQ.trim().toLowerCase()) ||
                      s.keywords.toLowerCase().includes(nextQ.trim().toLowerCase())
                  );
                  if (firstMatch) {
                    setOpenId(firstMatch.id);
                    setActiveId(firstMatch.id);
                  }
                }
              }}
              placeholder="Search help"
              className="w-full h-11 px-4 rounded-[10px] bg-[#111113] border border-[#232329] text-[13.5px] text-[#F5F5F5] placeholder:text-[#71717A] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]/40 focus-visible:border-[#F5C542]"
            />
          </div>

          {filteredSections.length === 0 ? (
            <div className="p-6 rounded-[12px] bg-[#111113] border border-[#232329] text-[13px] text-[#A3A3A3]">
              No help sections match &ldquo;{searchQuery.trim()}&rdquo;.
            </div>
          ) : (
            <div className="space-y-3">
              {filteredSections.map((sec) => {
                const isOpen = openId === sec.id;
                return (
                  <section
                    key={sec.id}
                    id={sec.id}
                    className={`rounded-[12px] bg-[#111113] border overflow-hidden transition-colors scroll-mt-24 ${
                      isOpen ? 'border-[#F5C542]/50' : 'border-[#232329] hover:border-[#3A3A42]'
                    }`}
                  >
                    <button
                      type="button"
                      aria-expanded={isOpen}
                      onClick={() => {
                        const next = isOpen ? '' : sec.id;
                        setOpenId(next);
                        setActiveId(sec.id);
                        if (typeof window !== 'undefined') {
                          window.history.replaceState(null, '', `#${sec.id}`);
                        }
                      }}
                      className="w-full h-[60px] px-6 flex items-center justify-between gap-4 text-left cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
                    >
                      <span className="text-[14.5px] font-bold text-[#F5F5F5] truncate">
                        {sec.title}
                      </span>
                      <ChevronDown
                        className={`w-4 h-4 text-[#A3A3A3] shrink-0 transition-transform duration-200 ${
                          isOpen ? 'rotate-180 text-[#F5C542]' : ''
                        }`}
                        aria-hidden="true"
                      />
                    </button>

                    {isOpen && (
                      <div className="p-6 pt-2 border-t border-[#232329]">
                        {sec.content}
                      </div>
                    )}
                  </section>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </PublicInfoLayout>
  );
}
