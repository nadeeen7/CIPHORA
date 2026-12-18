import { useState, useEffect, useCallback, useMemo } from 'react';
import axios from 'axios';
import {
  Globe2, Shield, ShieldCheck, CheckCircle2,
  RefreshCw, Layers, FileCode, Check, AlertTriangle, Download, ArrowUpRight
} from 'lucide-react';
import { getAuthToken } from '../utils/auth';
import StatusBadge from './common/StatusBadge';

interface Agency {
  agency_id: string;
  agency_name: string;
  jurisdiction: string;
  status: string;
  public_key_fingerprint: string;
  endpoint_url: string;
  allowed_operations: string[];
}

interface MerkleBatch {
  batch_id: string;
  created_at: string;
  leaf_count: number;
  merkle_root: string;
  blockchain_anchored: boolean;
  tx_hash: string | null;
}

interface FederationRequest {
  request_id: string;
  sender_agency_id: string;
  target_agency_id: string;
  dossier_number: string;
  purpose: string;
  transfer_mode: string;
  status: string;
  created_at: string;
  approved_at: string | null;
  rejection_reason: string | null;
  has_receipt: boolean;
}

export default function FederationAuditSection() {
  const [activeTab, setActiveTab] = useState<'agencies' | 'merkle' | 'requests' | 'export'>('agencies');
  const [loading, setLoading] = useState(false);
  const [agencies, setAgencies] = useState<Agency[]>([]);
  const [batches, setBatches] = useState<MerkleBatch[]>([]);
  const [requests, setRequests] = useState<FederationRequest[]>([]);

  // Merkle proof verification tester state
  const [testManifestHash, setTestManifestHash] = useState('');
  const [testProofJson, setTestProofJson] = useState('');
  const [testRoot, setTestRoot] = useState('');
  const [proofResult, setProofResult] = useState<any>(null);

  // Legal Export state
  const [exportDossierNumber, setExportDossierNumber] = useState('');
  const [exportResult, setExportResult] = useState<any>(null);
  const [exportError, setExportError] = useState('');
  const [loadError, setLoadError] = useState('');

  const authHeader = useMemo(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  const loadData = useCallback(async () => {
    setLoading(true);
    setLoadError('');
    try {
      const [agRes, btRes, reqRes] = await Promise.allSettled([
        axios.get('/api/federation/agencies', authHeader),
        axios.get('/api/federation/merkle/batches', authHeader),
        axios.get('/api/federation/requests', authHeader)
      ]);

      const errs: string[] = [];
      if (agRes.status === 'fulfilled') {
        setAgencies(agRes.value.data?.agencies || []);
      } else {
        setAgencies([]);
        errs.push(`Agencies: ${agRes.reason?.response?.data?.error || 'Failed to load'}`);
      }

      if (btRes.status === 'fulfilled') {
        setBatches(btRes.value.data?.batches || []);
      } else {
        setBatches([]);
        errs.push(`Merkle Batches: ${btRes.reason?.response?.data?.error || 'Failed to load'}`);
      }

      if (reqRes.status === 'fulfilled') {
        setRequests(reqRes.value.data?.requests || []);
      } else {
        setRequests([]);
        errs.push(`Exchange Requests: ${reqRes.reason?.response?.data?.error || 'Failed to load'}`);
      }

      if (errs.length > 0) {
        setLoadError(errs.join(' · '));
      }
    } catch (e: any) {
      console.error('Failed to load federation data:', e);
      setLoadError(e?.message || 'Unable to load cross-jurisdictional federation directory.');
    } finally {
      setLoading(false);
    }
  }, [authHeader]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleVerifyProof = async () => {
    try {
      const parsedProof = JSON.parse(testProofJson);
      const res = await axios.post('/api/federation/merkle/verify-proof', {
        manifest_hash: testManifestHash.trim(),
        proof: parsedProof,
        expected_root: testRoot.trim()
      }, authHeader);
      setProofResult(res.data);
    } catch (e: any) {
      setProofResult({ is_valid: false, error: e.response?.data?.error || e.message });
    }
  };

  const handleGenerateExport = async () => {
    if (!exportDossierNumber.trim()) return;
    setLoading(true);
    setExportError('');
    setExportResult(null);
    try {
      const res = await axios.get(`/api/federation/export/${encodeURIComponent(exportDossierNumber.trim())}`, authHeader);
      setExportResult(res.data);
    } catch (e: any) {
      setExportError(e.response?.data?.error || 'Failed to generate legal export.');
    } finally {
      setLoading(false);
    }
  };

  const downloadJsonLd = () => {
    if (!exportResult) return;
    const blob = new Blob([JSON.stringify(exportResult, null, 2)], { type: 'application/ld+json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `CIPHORA_LEGAL_EXHIBIT_${exportResult.exhibit_metadata?.dossier_number || 'EXHIBIT'}.jsonld`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      {/* Header & Tab Selector */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 p-5 rounded-2xl bg-[#19191C] border border-[#343438]">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-xl bg-[#222225] border border-[#343438] text-[#F5C542]">
            <Globe2 className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-[#F5F5F5]">Cross-Jurisdictional Federation & Remote Audit</h2>
            <p className="text-xs text-[#A3A3A3]">Multi-Agency Trust Directory, RFC 6962 Merkle Notarization & Legal Exhibit Export</p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <div className="flex rounded-xl bg-[#101012] border border-[#343438] p-1">
            <button
              onClick={() => setActiveTab('agencies')}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                activeTab === 'agencies' ? 'bg-[#F5C542] text-black shadow-md font-bold' : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
              }`}
            >
              Trusted Agencies ({agencies.length})
            </button>
            <button
              onClick={() => setActiveTab('merkle')}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                activeTab === 'merkle' ? 'bg-[#F5C542] text-black shadow-md font-bold' : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
              }`}
            >
              Merkle Notarization ({batches.length})
            </button>
            <button
              onClick={() => setActiveTab('requests')}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                activeTab === 'requests' ? 'bg-[#F5C542] text-black shadow-md font-bold' : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
              }`}
            >
              Exchange Requests ({requests.length})
            </button>
            <button
              onClick={() => setActiveTab('export')}
              className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                activeTab === 'export' ? 'bg-[#F5C542] text-black shadow-md font-bold' : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
              }`}
            >
              JSON-LD Export
            </button>
          </div>

          <button
            onClick={loadData}
            className="p-2 rounded-xl bg-[#222225] border border-[#343438] text-[#A3A3A3] hover:text-[#F5F5F5] transition-colors"
            title="Refresh Federation Directory"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {loadError && (
        <div className="p-3.5 rounded-xl bg-[#EF4444]/10 border border-[#EF4444]/30 text-xs text-[#EF4444] flex items-center justify-between gap-3">
          <span>Federation data warning: {loadError}</span>
          <button onClick={loadData} className="underline font-semibold shrink-0">Retry</button>
        </div>
      )}

      {/* Tab 1: Trusted Agencies Directory */}
      {activeTab === 'agencies' && (
        <div className="rounded-2xl border border-[#343438] bg-[#19191C] overflow-hidden">
          <div className="p-4 border-b border-[#343438] flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#F5F5F5] flex items-center gap-2">
              <Shield className="w-4 h-4 text-[#F5C542]" />
              Accredited Sovereign Peer Agencies
            </h3>
            <span className="text-xs text-[#8A8A92]">RFC 8032 Ed25519 Public Key Directory</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#343438] text-[#A3A3A3] bg-[#101012]">
                  <th className="p-3">Agency ID</th>
                  <th className="p-3">Organization Name</th>
                  <th className="p-3">Jurisdiction</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Ed25519 Fingerprint</th>
                  <th className="p-3">Allowed Operations</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#343438] text-[#A3A3A3]">
                {loading && agencies.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="p-6 text-center text-[#8A8A92]">
                      Loading accredited federation agencies...
                    </td>
                  </tr>
                ) : agencies.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="p-6 text-center text-[#8A8A92]">
                      No accredited peer agencies configured in federation directory.
                    </td>
                  </tr>
                ) : (
                  agencies.map((agy) => (
                  <tr key={agy.agency_id} className="hover:bg-[#222225]/40 transition-colors">
                    <td className="p-3 font-mono font-semibold text-[#F5C542]">{agy.agency_id}</td>
                    <td className="p-3 font-medium text-[#F5F5F5]">{agy.agency_name}</td>
                    <td className="p-3">{agy.jurisdiction}</td>
                    <td className="p-3">
                      <StatusBadge status={agy.status} />
                    </td>
                    <td className="p-3 font-mono text-slate-400">{agy.public_key_fingerprint}</td>
                    <td className="p-3">
                      <div className="flex flex-wrap gap-1">
                        {agy.allowed_operations.map((op) => (
                          <span key={op} className="px-1.5 py-0.5 rounded bg-white/5 text-[10px] text-slate-400 font-mono">
                            {op}
                          </span>
                        ))}
                      </div>
                    </td>
                  </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 2: Merkle Tree Batch Notarization */}
      {activeTab === 'merkle' && (
        <div className="space-y-6">
          <div className="rounded-2xl border border-[#343438] bg-[#19191C] overflow-hidden">
            <div className="p-4 border-b border-[#343438] flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[#F5F5F5] flex items-center gap-2">
                <Layers className="w-4 h-4 text-[#F5C542]" />
                RFC 6962 Merkle Batch Notarizations
              </h3>
              <span className="text-xs text-[#8A8A92]">Domain-Separated Cryptographic Hash Trees</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-[#343438] text-[#A3A3A3] bg-[#101012]">
                    <th className="p-3">Batch ID</th>
                    <th className="p-3">Leaves</th>
                    <th className="p-3">Merkle Root (SHA-256)</th>
                    <th className="p-3">Created At</th>
                    <th className="p-3">Blockchain Anchor</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#343438] text-[#A3A3A3]">
                  {batches.length === 0 ? (
                    <tr>
                      <td colSpan={5} className="p-6 text-center text-[#8A8A92]">
                        No Merkle batches created yet. Batches can be formed via the API or during automated periodic notarization.
                      </td>
                    </tr>
                  ) : (
                    batches.map((b) => (
                      <tr key={b.batch_id} className="hover:bg-[#222225]/40 transition-colors">
                        <td className="p-3 font-mono font-semibold text-[#F5C542]">{b.batch_id}</td>
                        <td className="p-3 font-bold text-[#F5F5F5]">{b.leaf_count} exhibits</td>
                        <td className="p-3 font-mono text-[11px] text-[#A3A3A3]">{b.merkle_root}</td>
                        <td className="p-3 text-[#A3A3A3]">{new Date(b.created_at).toLocaleString()}</td>
                        <td className="p-3">
                          {b.blockchain_anchored ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                              <CheckCircle2 className="w-3.5 h-3.5" /> Anchored
                            </span>
                          ) : (
                            <span className="text-slate-500">Local Ledger</span>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Interactive Inclusion Proof Verifier */}
          <div className="glass p-5 rounded-2xl border border-white/5 space-y-4">
            <h4 className="text-sm font-bold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Independent Merkle Inclusion Proof Verifier
            </h4>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="h-5 flex items-center text-xs font-semibold text-slate-400 mb-1.5">Manifest Hash (Leaf)</label>
                <input
                  type="text"
                  placeholder="64-character SHA-256 hash"
                  value={testManifestHash}
                  onChange={(e) => setTestManifestHash(e.target.value)}
                  className="w-full h-10 px-3 rounded-xl bg-black/40 border border-white/10 text-xs font-mono text-white focus:outline-none focus:border-[#F5C542]"
                />
              </div>
              <div>
                <label className="h-5 flex items-center text-xs font-semibold text-slate-400 mb-1.5">Expected Merkle Root</label>
                <input
                  type="text"
                  placeholder="Expected 64-character root"
                  value={testRoot}
                  onChange={(e) => setTestRoot(e.target.value)}
                  className="w-full h-10 px-3 rounded-xl bg-black/40 border border-white/10 text-xs font-mono text-white focus:outline-none focus:border-[#F5C542]"
                />
              </div>
            </div>
            <div>
              <label className="h-5 flex items-center text-xs font-semibold text-slate-400 mb-1.5">Inclusion Proof JSON</label>
              <textarea
                rows={3}
                placeholder='[{"position": "right", "hash": "..."}]'
                value={testProofJson}
                onChange={(e) => setTestProofJson(e.target.value)}
                className="textarea-field min-h-[85px] resize-y w-full px-3 py-2 rounded-xl bg-black/40 border border-white/10 text-xs font-mono text-white focus:outline-none focus:border-[#F5C542]"
              />
            </div>
            <div className="flex items-center justify-between">
              <button
                onClick={handleVerifyProof}
                className="btn-yellow px-4 py-2 rounded-xl text-xs font-bold transition-all"
              >
                Verify Inclusion Proof
              </button>
              {proofResult && (
                <div className={`text-xs font-bold flex items-center gap-1.5 ${proofResult.is_valid ? 'text-[var(--status-done-fg)]' : 'text-[var(--alert-fg)]'}`}>
                  {proofResult.is_valid ? (
                    <>
                      <Check className="w-4 h-4 text-[var(--gold)]" /> Cryptographically Included in Root!
                    </>
                  ) : (
                    <>
                      <AlertTriangle className="w-4 h-4" /> Proof Verification Failed: {proofResult.error || 'Root mismatch'}
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 3: Exchange Requests */}
      {activeTab === 'requests' && (
        <div className="rounded-2xl border border-[#343438] bg-[#19191C] overflow-hidden">
          <div className="p-4 border-b border-[#343438] flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#F5F5F5] flex items-center gap-2">
              <ArrowUpRight className="w-4 h-4 text-[#F5C542]" />
              Cross-Jurisdictional Evidence Exchange Requests
            </h3>
            <span className="text-xs text-[#8A8A92]">Mutual-Auth Signed Packets</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#343438] text-[#A3A3A3] bg-[#101012]">
                  <th className="p-3">Request ID</th>
                  <th className="p-3">Sender Agency</th>
                  <th className="p-3">Target Agency</th>
                  <th className="p-3">Dossier Number</th>
                  <th className="p-3">Purpose</th>
                  <th className="p-3">Status</th>
                  <th className="p-3">Receipt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#343438] text-[#A3A3A3]">
                {requests.length === 0 ? (
                  <tr>
                    <td colSpan={7} className="p-6 text-center text-[#8A8A92]">
                      No federation requests submitted in this session.
                    </td>
                  </tr>
                ) : (
                  requests.map((r) => (
                    <tr key={r.request_id} className="hover:bg-[#222225]/40 transition-colors">
                      <td className="p-3 font-mono font-semibold text-[#F5C542]">{r.request_id}</td>
                      <td className="p-3 font-mono">{r.sender_agency_id}</td>
                      <td className="p-3 font-mono">{r.target_agency_id}</td>
                      <td className="p-3 font-semibold text-[#F5F5F5]">{r.dossier_number}</td>
                      <td className="p-3 text-[#A3A3A3] max-w-xs truncate">{r.purpose}</td>
                      <td className="p-3">
                        <StatusBadge status={r.status} />
                      </td>
                      <td className="p-3">
                        {r.has_receipt ? (
                          <StatusBadge label="Signed" variant="done" />
                        ) : (
                          <span className="text-[var(--text-caption)]">None</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Tab 4: Standardized Legal Exhibit Export (JSON-LD) */}
      {activeTab === 'export' && (
        <div className="space-y-6">
          <div className="p-5 rounded-2xl border border-[#343438] bg-[#19191C] space-y-4">
            <h3 className="text-sm font-bold text-[#F5F5F5] flex items-center gap-2">
              <FileCode className="w-4 h-4 text-[#F5C542]" />
              Generate NIST OSAC-Aligned JSON-LD Legal Exhibit Package
            </h3>
            <p className="text-xs text-[#A3A3A3]">
              Exports certified evidentiary records including canonical manifest, digital signature, custody history,
              Merkle proof, and blockchain ledger references wrapped with a signed integrity digest.
            </p>

            <div className="flex gap-3">
              <input
                type="text"
                placeholder="Enter Dossier Number (e.g., DOS-20261102-R1-A1B2C3D4)"
                value={exportDossierNumber}
                onChange={(e) => setExportDossierNumber(e.target.value)}
                className="flex-1 h-10 px-4 rounded-xl bg-[#101012] border border-[#343438] text-xs font-mono text-[#F5F5F5] focus:outline-none focus:border-[#F5C542]"
              />
              <button
                onClick={handleGenerateExport}
                disabled={loading}
                className="btn-yellow text-xs h-10 px-5 flex items-center gap-2 rounded-xl"
              >
                {loading ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <FileCode className="w-3.5 h-3.5" />}
                Generate Exhibit
              </button>
            </div>

            {exportError && (
              <p className="text-xs text-red-400 font-semibold">{exportError}</p>
            )}

            {exportResult && (
              <div className="space-y-4 mt-4 pt-4 border-t border-white/5">
                <div className="flex items-center justify-between">
                  <div>
                    <h4 className="text-xs font-bold text-white">{exportResult.exhibit_metadata?.dossier_number} Exhibit Package</h4>
                    <p className="text-[11px] text-slate-400">Schema: {exportResult.schema_version} | Digest: {exportResult.export_integrity_digest?.slice(0, 16)}...</p>
                  </div>
                  <button
                    onClick={downloadJsonLd}
                    className="btn-yellow px-4 py-2 rounded-xl text-xs font-bold transition-all flex items-center gap-2"
                  >
                    <Download className="w-3.5 h-3.5" /> Download .jsonld
                  </button>
                </div>
                <div className="max-h-80 overflow-y-auto p-4 rounded-xl bg-black/60 border border-white/10 text-[11px] font-mono text-slate-300">
                  <pre>{JSON.stringify(exportResult, null, 2)}</pre>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
