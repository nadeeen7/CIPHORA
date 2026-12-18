import PublicInfoLayout from '../../components/PublicInfoLayout';

const CORE_PILLARS = [
  {
    title: 'Evidence integrity via SHA-256',
    body: 'Every physical and digital item is ingested through cryptographically bounded hashing. CIPHORA computes baseline SHA-256 digests immediately upon evidence registration, protecting byte-level integrity against post-seizure modification.',
  },
  {
    title: 'Cryptographic chain of custody',
    body: 'Evidence transfers utilize single-use 32-byte cryptographic tokens and handshake exchanges. Transfers require two-party authorization between police officers, medical examiners, and laboratory technicians, creating an auditable custody record.',
  },
  {
    title: 'Scientific reproducibility engine',
    body: 'Structured around NIST SP 800-86 standards for forensic tool provenance, CIPHORA tracks operating systems, tool versions, execution parameters, and output artifact digests to evaluate multi-factor reproducibility.',
  },
  {
    title: 'Blockchain and RFC 6962 Merkle anchoring',
    body: 'Evidence items and dossier manifests are batched into domain-separated RFC 6962 Merkle trees. Root hashes can be anchored into smart contracts on Ethereum ledger infrastructure for independent proof verification.',
  },
];

const VERIFICATION_PLANES = [
  { plane: 'Plane 1', title: 'Digital signature', desc: 'Ed25519 institutional asymmetric attestation and key fingerprint validation.' },
  { plane: 'Plane 2', title: 'Manifest digest', desc: 'Canonical JSON-LD manifest SHA-256 match and PDF exhibit checksum validation.' },
  { plane: 'Plane 3', title: 'Database sync', desc: 'Confirmation that dossier state matches live custody records without drift.' },
  { plane: 'Plane 4', title: 'Physical evidence', desc: 'Decoupled check ensuring stored evidence files remain identical to baseline.' },
  { plane: 'Plane 5', title: 'Blockchain proof', desc: 'Smart-contract state inquiry checking Merkle root anchoring when online.' },
];

export default function AboutPage() {
  return (
    <PublicInfoLayout activePage="about" showBackLink showVerifyCallout>
      {/* Hero Section */}
      <section className="space-y-3 border-b border-[#232329] pb-6">
        <h1 className="text-3xl sm:text-4xl font-extrabold text-[#F5F5F5] tracking-tight leading-tight">
          Every Evidence. Every Action.{' '}
          <span className="text-[var(--gold)]">Accounted For.</span>
        </h1>
        <p className="text-sm sm:text-base text-[#A3A3A3] max-w-[70ch] leading-relaxed">
          CIPHORA is a digital forensic evidence platform designed to eliminate chain-of-custody ambiguity and provide verifiable court dossiers.
        </p>
      </section>

      {/* Core Pillars Grid */}
      <section className="space-y-5">
        <div>
          <h2 className="text-lg font-bold text-[#F5F5F5]">Architecture and core capabilities</h2>
          <p className="text-xs text-[#A3A3A3] mt-0.5">
            Foundational cryptographic components powering the CIPHORA network.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {CORE_PILLARS.map((pillar) => (
            <div
              key={pillar.title}
              className="p-6 rounded-[12px] bg-[#111113] border border-[#232329] space-y-2"
            >
              <h3 className="text-base font-bold text-[#F5F5F5]">{pillar.title}</h3>
              <p className="text-[13px] text-[#A3A3A3] leading-relaxed">{pillar.body}</p>
            </div>
          ))}
        </div>
      </section>

      {/* 5-Plane Judicial Verification Breakdown */}
      <section className="p-6 sm:p-8 rounded-[16px] bg-[#111113] border border-[#232329] space-y-5">
        <div className="border-b border-[#232329] pb-4">
          <h2 className="text-lg font-bold text-[#F5F5F5]">Public judicial verification portal</h2>
          <p className="text-xs text-[#A3A3A3] mt-1">
            Decoupled 5-plane cryptographic audit for judges, prosecutors, and defense counsel.
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 text-xs">
          {VERIFICATION_PLANES.map((item) => (
            <div
              key={item.plane}
              className="p-4 rounded-[10px] bg-[#0C0C0E] border border-[#232329] space-y-1.5"
            >
              <span className="font-mono font-semibold text-[#F5C542] block">{item.plane}</span>
              <p className="font-semibold text-[#F5F5F5]">{item.title}</p>
              <p className="text-[#A3A3A3] text-[11.5px] leading-snug">{item.desc}</p>
            </div>
          ))}
        </div>
      </section>
    </PublicInfoLayout>
  );
}
