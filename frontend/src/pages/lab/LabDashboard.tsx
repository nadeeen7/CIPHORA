import { useState, useEffect, useRef } from 'react';
import { motion } from 'framer-motion';
import axios from 'axios';
import {
  LayoutDashboard, Bell, User, FlaskConical, Upload, Hash, Link2,
  FolderOpen, CheckCircle, Clock, Loader2, AlertCircle, RefreshCw,
  FileText, Shield, Copy, Check
} from 'lucide-react';
import Sidebar from '../../components/Sidebar';
import { useNavigate, useLocation } from 'react-router-dom';

const navItems = [
  { label: 'Dashboard', path: '/lab/dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
  { label: 'Assigned Cases', path: '/lab/cases', icon: <FolderOpen className="w-4 h-4" /> },
  { label: 'Upload Report', path: '/lab/upload', icon: <Upload className="w-4 h-4" /> },
  { label: 'Hash Generator', path: '/lab/hash', icon: <Hash className="w-4 h-4" /> },
  { label: 'Blockchain', path: '/lab/blockchain', icon: <Link2 className="w-4 h-4" /> },
  { label: 'Notifications', path: '/lab/notifications', icon: <Bell className="w-4 h-4" /> },
  { label: 'Profile', path: '/lab/profile', icon: <User className="w-4 h-4" /> },
];

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };
  return (
    <button onClick={copy} className="p-1 text-slate-500 hover:text-sky-400 transition-colors">
      {copied ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
    </button>
  );
}

export default function LabDashboard() {
  const navigate = useNavigate();
  const location = useLocation();
  const currentPath = location.pathname;

  const [dashData, setDashData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  // Upload form
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadCaseId, setUploadCaseId] = useState('');
  const [uploadLoading, setUploadLoading] = useState(false);
  const [uploadResult, setUploadResult] = useState<any>(null);
  const [uploadError, setUploadError] = useState('');
  const fileInputRef = useRef<HTMLInputElement>(null);

  // Hash generator
  const [hashFile, setHashFile] = useState<File | null>(null);
  const [hashLoading, setHashLoading] = useState(false);
  const [hashResult, setHashResult] = useState<any>(null);

  const userStr = localStorage.getItem('user');
  const user = userStr ? JSON.parse(userStr) : { username: 'Lab', role: 'lab' };
  const token = localStorage.getItem('token');
  const authHeader = { headers: { Authorization: `Bearer ${token}` } };

  const fetchData = async () => {
    if (!dashData) setLoading(true);
    try {
      const res = await axios.get('/api/lab/dashboard', authHeader);
      setDashData(res.data);
    } catch (err: any) {
      if (err.response?.status === 401 || err.response?.status === 403) {
        localStorage.clear(); navigate('/user/login');
      }
      setError('Failed to load laboratory data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, [currentPath]);

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!uploadFile || !uploadCaseId) {
      setUploadError('Please select a file and choose a case.');
      return;
    }
    setUploadLoading(true);
    setUploadError('');
    setUploadResult(null);

    const formData = new FormData();
    formData.append('file', uploadFile);
    formData.append('crime_id', uploadCaseId);

    try {
      const res = await axios.post('/api/lab/upload-report', formData, {
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'multipart/form-data' }
      });
      setUploadResult(res.data);
      setUploadFile(null);
      setUploadCaseId('');
      fetchData();
    } catch (err: any) {
      setUploadError(err.response?.data?.error || 'Upload failed');
    } finally {
      setUploadLoading(false);
    }
  };

  const handleHashGenerate = async () => {
    if (!hashFile) return;
    setHashLoading(true);
    setHashResult(null);
    const formData = new FormData();
    formData.append('file', hashFile);
    try {
      const res = await axios.post('/api/lab/hash-file', formData, {
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'multipart/form-data' }
      });
      setHashResult(res.data);
    } catch (err: any) {
      alert(err.response?.data?.error || 'Hash generation failed');
    } finally {
      setHashLoading(false);
    }
  };

  const handleStoreBlockchain = async (report_id: number) => {
    try {
      const res = await axios.post(`/api/lab/store-blockchain/${report_id}`, {}, authHeader);
      alert(`Stored on Blockchain!\nTx Hash: ${res.data.tx_hash}\nSHA256: ${res.data.sha256}`);
      fetchData();
    } catch (err: any) {
      alert(err.response?.data?.error || 'Blockchain storage failed');
    }
  };

  if (loading && !dashData) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#050913]">
        <Loader2 className="w-10 h-10 text-sky-400 animate-spin" />
      </div>
    );
  }

  const metrics = dashData?.metrics || {};
  const cases = dashData?.assigned_cases || [];
  const reports = dashData?.reports || [];
  const lab = dashData?.lab || {};

  const getPageTitle = () => {
    if (currentPath.includes('/lab/cases')) return 'Assigned Cases Directory';
    if (currentPath.includes('/lab/upload')) return 'Upload Evidence Report';
    if (currentPath.includes('/lab/hash')) return 'Cryptographic Hash Generator';
    if (currentPath.includes('/lab/blockchain')) return 'Blockchain Evidence Ledger';
    if (currentPath.includes('/lab/notifications')) return 'Lab Notifications';
    if (currentPath.includes('/lab/profile')) return 'Laboratory Profile';
    return 'Laboratory Dashboard';
  };

  return (
    <div className="min-h-screen flex bg-[#050913]">
      <Sidebar navItems={navItems} role={user.role} username={user.username} />
      <main className="flex-1 lg:ml-[260px] min-h-screen">
        <div className="sticky top-0 z-30 glass border-b border-white/5 px-6 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-bold text-white">{getPageTitle()}</h1>
              <p className="text-xs text-slate-500">{lab.name || 'Forensic Laboratory'}</p>
            </div>
            <button onClick={fetchData} className="p-2 rounded-lg glass border border-white/10 text-slate-400 hover:text-white transition-colors">
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-6 space-y-6">
          {error && <div className="alert-error flex items-center gap-2"><AlertCircle className="w-4 h-4" />{error}</div>}

          {/* View: Overview Dashboard */}
          {(currentPath === '/lab/dashboard' || currentPath === '/lab' || currentPath === '/lab/') && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                {[
                  { title: 'Assigned Cases', value: metrics.total_assigned || 0, icon: <FolderOpen className="w-5 h-5 text-blue-400" />, color: 'bg-blue-500/10' },
                  { title: 'Reports Uploaded', value: metrics.total_reports || 0, icon: <FileText className="w-5 h-5 text-purple-400" />, color: 'bg-purple-500/10' },
                  { title: 'Pending Reports', value: metrics.pending_reports || 0, icon: <Clock className="w-5 h-5 text-yellow-400" />, color: 'bg-yellow-500/10' },
                ].map(card => (
                  <motion.div key={card.title} initial={{ opacity: 0, y: 15 }} animate={{ opacity: 1, y: 0 }}
                    whileHover={{ y: -2 }} className="metric-card">
                    <div className={`p-2.5 rounded-xl ${card.color} w-fit mb-3`}>{card.icon}</div>
                    <p className="text-2xl font-bold text-white">{card.value}</p>
                    <p className="text-sm text-slate-400 mt-1">{card.title}</p>
                  </motion.div>
                ))}
              </div>

              <div className="glass-card p-6">
                <div className="flex items-center justify-between mb-5">
                  <h2 className="text-base font-semibold text-white flex items-center gap-2">
                    <FileText className="w-4 h-4 text-sky-400" /> Uploaded Reports
                  </h2>
                  <button onClick={() => navigate('/lab/upload')} className="btn-primary text-xs py-1.5 px-3">
                    <Upload className="w-3.5 h-3.5" /> Upload Report
                  </button>
                </div>
                {reports.length === 0 ? (
                  <div className="text-center py-12 text-slate-500">
                    <Upload className="w-12 h-12 mx-auto mb-3 text-slate-700" />
                    <p>No reports uploaded yet</p>
                  </div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>File Name</th><th>Crime Type</th><th>FIR No.</th><th>Status</th><th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {reports.map((r: any) => (
                          <tr key={r.report_id}>
                            <td className="font-medium text-white text-xs font-mono">{r.file_name}</td>
                            <td>{r.crime_type}</td>
                            <td className="font-mono text-white">#{r.fir_no}</td>
                            <td><span className={`badge badge-${r.status === 'pending' ? 'pending' : 'verified'}`}>{r.status}</span></td>
                            <td>
                              {r.status !== 'blockchain_stored' && (
                                <button onClick={() => handleStoreBlockchain(r.report_id)}
                                  className="btn-secondary text-xs py-1 px-3 flex items-center gap-1">
                                  <Shield className="w-3 h-3" /> Store on Chain
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}

          {/* View: Assigned Cases */}
          {currentPath.includes('/lab/cases') && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                <FolderOpen className="w-4 h-4 text-sky-400" /> Assigned Forensic Cases
              </h2>
              {cases.length === 0 ? (
                <div className="text-center py-12 text-slate-500">No cases currently allocated</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>FIR No.</th><th>Crime Type</th><th>Status</th><th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {cases.map((c: any) => (
                        <tr key={c.id}>
                          <td className="font-mono text-white font-semibold">#{c.fir_no}</td>
                          <td className="text-slate-200">{c.crime_type}</td>
                          <td><span className="badge badge-approved">{c.status || 'Allocated'}</span></td>
                          <td>
                            <button onClick={() => { setUploadCaseId(String(c.case_id)); navigate('/lab/upload'); }}
                              className="btn-primary text-xs py-1 px-3">
                              Upload Evidence Report
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* View: Upload Report */}
          {currentPath.includes('/lab/upload') && (
            <div className="glass-card p-6 max-w-lg mx-auto">
              <h2 className="text-base font-semibold text-white mb-6 flex items-center gap-2">
                <Upload className="w-4.5 h-4.5 text-sky-400" /> Upload Evidence Report
              </h2>

              {uploadResult && (
                <motion.div initial={{ opacity: 0 }} animate={{ opacity: 1 }} className="alert-success mb-6 space-y-2">
                  <p className="font-semibold">✅ Report uploaded successfully!</p>
                  <div className="space-y-1 text-xs font-mono">
                    <div className="flex items-center gap-2">
                      <span className="text-slate-400">SHA256:</span>
                      <span className="truncate">{uploadResult.sha256}</span>
                      <CopyButton text={uploadResult.sha256} />
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-slate-400">MD5:</span>
                      <span>{uploadResult.md5}</span>
                      <CopyButton text={uploadResult.md5} />
                    </div>
                  </div>
                </motion.div>
              )}

              {uploadError && <div className="alert-error mb-4">{uploadError}</div>}

              <form onSubmit={handleUpload} className="space-y-4">
                <div>
                  <label className="block text-sm text-slate-400 mb-1.5">Select Assigned Case *</label>
                  <select value={uploadCaseId} onChange={e => setUploadCaseId(e.target.value)}
                    required className="input-field">
                    <option value="">-- Select assigned case --</option>
                    {cases.map((c: any) => (
                      <option key={c.id} value={c.case_id}>{c.crime_type} — FIR #{c.fir_no}</option>
                    ))}
                  </select>
                </div>

                <div onClick={() => fileInputRef.current?.click()}
                  className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-all ${
                    uploadFile ? 'border-sky-500/50 bg-sky-500/5' : 'border-slate-700 hover:border-slate-600 hover:bg-white/2'
                  }`}>
                  <Upload className="w-8 h-8 mx-auto mb-3 text-slate-500" />
                  {uploadFile ? (
                    <div>
                      <p className="text-sm font-medium text-sky-400">{uploadFile.name}</p>
                      <p className="text-xs text-slate-500 mt-1">{(uploadFile.size / 1024).toFixed(1)} KB</p>
                    </div>
                  ) : (
                    <div>
                      <p className="text-sm text-slate-400">Drop file here or click to browse</p>
                      <p className="text-xs text-slate-600 mt-1">PDF, Images, DOC, ZIP supported</p>
                    </div>
                  )}
                  <input ref={fileInputRef} type="file" className="hidden"
                    onChange={e => setUploadFile(e.target.files?.[0] || null)} />
                </div>

                <button type="submit" disabled={uploadLoading || !uploadFile} className="btn-primary w-full h-12 text-sm rounded-xl">
                  {uploadLoading ? <><Loader2 className="w-4 h-4 animate-spin" /> Uploading & Hashing...</> : 'Upload & Generate Hash'}
                </button>
              </form>
            </div>
          )}

          {/* View: Hash Generator */}
          {currentPath.includes('/lab/hash') && (
            <div className="glass-card p-6 max-w-lg mx-auto">
              <h2 className="text-base font-semibold text-white mb-6 flex items-center gap-2">
                <Hash className="w-4.5 h-4.5 text-sky-400" /> Standalone Hash Generator
              </h2>
              <p className="text-sm text-slate-400 mb-4">
                Generate SHA256 and MD5 hashes for any local file without submitting it as an official report.
              </p>
              <div className="space-y-4">
                <div onClick={() => document.getElementById('hashFileInput')?.click()}
                  className="border-2 border-dashed border-slate-700 rounded-xl p-8 text-center cursor-pointer hover:border-slate-600 transition-colors">
                  <Hash className="w-8 h-8 mx-auto mb-3 text-slate-500" />
                  {hashFile ? (
                    <p className="text-sm font-medium text-sky-400">{hashFile.name}</p>
                  ) : (
                    <p className="text-sm text-slate-400">Click to select file for hashing</p>
                  )}
                  <input id="hashFileInput" type="file" className="hidden"
                    onChange={e => { setHashFile(e.target.files?.[0] || null); setHashResult(null); }} />
                </div>

                <button onClick={handleHashGenerate} disabled={!hashFile || hashLoading} className="btn-primary w-full h-12 text-sm rounded-xl">
                  {hashLoading ? <><Loader2 className="w-4 h-4 animate-spin" /> Generating...</> : 'Generate Hashes'}
                </button>

                {hashResult && (
                  <div className="glass rounded-xl p-4 space-y-3">
                    <p className="text-sm font-semibold text-white mb-2">Hash Calculation Results:</p>
                    {[
                      { label: 'SHA-256', value: hashResult.sha256, color: 'text-sky-400' },
                      { label: 'MD5', value: hashResult.md5, color: 'text-purple-400' },
                    ].map(h => (
                      <div key={h.label} className="space-y-1">
                        <div className="flex items-center justify-between">
                          <span className={`text-xs font-bold ${h.color}`}>{h.label}</span>
                          <CopyButton text={h.value} />
                        </div>
                        <p className="text-xs font-mono text-slate-300 break-all bg-black/40 p-2.5 rounded-lg border border-white/5">
                          {h.value}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* View: Blockchain */}
          {currentPath.includes('/lab/blockchain') && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Link2 className="w-4.5 h-4.5 text-sky-400" /> Blockchain Evidence Storage Status
              </h2>
              <div className="space-y-3">
                {reports.map((r: any) => (
                  <div key={r.report_id} className="p-4 rounded-xl bg-white/3 border border-white/5 flex items-center justify-between">
                    <div>
                      <p className="text-sm font-medium text-white font-mono">{r.file_name}</p>
                      <p className="text-xs text-slate-400">FIR #{r.fir_no} — {r.crime_type}</p>
                    </div>
                    {r.status === 'blockchain_stored' ? (
                      <span className="badge badge-online">On-Chain</span>
                    ) : (
                      <button onClick={() => handleStoreBlockchain(r.report_id)} className="btn-secondary text-xs py-1 px-3">
                        Commit to Chain
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* View: Notifications */}
          {currentPath.includes('/lab/notifications') && (
            <div className="glass-card p-6 max-w-xl mx-auto">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Bell className="w-4.5 h-4.5 text-sky-400" /> Lab Notifications
              </h2>
              <div className="space-y-3">
                {cases.map((c: any) => (
                  <div key={c.id} className="p-3.5 rounded-xl bg-white/3 border border-white/5 flex justify-between items-center text-sm">
                    <div>
                      <p className="font-semibold text-white">Assigned Case FIR #{c.fir_no}</p>
                      <p className="text-xs text-slate-400">Crime Type: {c.crime_type}</p>
                    </div>
                    <span className="badge badge-pending">Active</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* View: Profile */}
          {currentPath.includes('/lab/profile') && (
            <div className="glass-card p-6 max-w-lg mx-auto space-y-4">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <FlaskConical className="w-4.5 h-4.5 text-sky-400" /> Laboratory Information
              </h2>
              <div className="space-y-3 text-sm">
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Lab Name</span>
                  <span className="text-white font-medium">{lab.name || 'Forensic Lab'}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Contact Email</span>
                  <span className="text-sky-400">{lab.email_id || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Phone</span>
                  <span className="text-white">{lab.phone_no || 'N/A'}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
