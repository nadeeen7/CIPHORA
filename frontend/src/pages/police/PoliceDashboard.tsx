import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import axios from 'axios';
import {
  LayoutDashboard, FolderOpen, Bell, User, Plus, MapPin, Loader2, CheckCircle, Clock,
  ChevronRight, Hospital, AlertCircle, RefreshCw, Search, Shield, Phone, Mail, Building
} from 'lucide-react';
import Sidebar from '../../components/Sidebar';
import { useNavigate, useLocation } from 'react-router-dom';

const navItems = [
  { label: 'Dashboard', path: '/police/dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
  { label: 'Create Case', path: '/police/create-case', icon: <Plus className="w-4 h-4" /> },
  { label: 'My Cases', path: '/police/cases', icon: <FolderOpen className="w-4 h-4" /> },
  { label: 'Assign Hospital', path: '/police/assign-hospital', icon: <Hospital className="w-4 h-4" /> },
  { label: 'Notifications', path: '/police/notifications', icon: <Bell className="w-4 h-4" /> },
  { label: 'Profile', path: '/police/profile', icon: <User className="w-4 h-4" /> },
];

export default function PoliceDashboard() {
  const navigate = useNavigate();
  const location = useLocation();
  const currentPath = location.pathname;

  const [dashData, setDashData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [createLoading, setCreateLoading] = useState(false);
  const [createError, setCreateError] = useState('');
  const [hospitals, setHospitals] = useState<any[]>([]);
  const [assignModal, setAssignModal] = useState<any>(null);
  const [assignLoading, setAssignLoading] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');

  const userStr = localStorage.getItem('user');
  const user = userStr ? JSON.parse(userStr) : { username: 'Officer', role: 'police' };
  const token = localStorage.getItem('token');
  const authHeader = { headers: { Authorization: `Bearer ${token}` } };

  const [caseForm, setCaseForm] = useState({
    crime_type: '', date_of_crime: '', description: '', fir_no: '',
    venue_place: '', venue_city: '', venue_state: ''
  });

  const fetchData = async () => {
    if (!dashData) setLoading(true);
    setError('');
    try {
      const [dashRes, hospRes] = await Promise.all([
        axios.get('/api/police/dashboard', authHeader),
        axios.get('/api/police/hospitals', authHeader),
      ]);
      setDashData(dashRes.data);
      setHospitals(hospRes.data.hospitals || []);
    } catch (err: any) {
      if (err.response?.status === 401 || err.response?.status === 403) {
        localStorage.clear();
        navigate('/user/login');
      }
      setError('Failed to load police station data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, [currentPath]);

  const handleCreateCase = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateLoading(true);
    setCreateError('');
    try {
      await axios.post('/api/police/cases', caseForm, authHeader);
      setCaseForm({ crime_type: '', date_of_crime: '', description: '', fir_no: '', venue_place: '', venue_city: '', venue_state: '' });
      await fetchData();
      navigate('/police/cases');
    } catch (err: any) {
      setCreateError(err.response?.data?.error || 'Failed to create case.');
    } finally {
      setCreateLoading(false);
    }
  };

  const handleAssignHospital = async (hospital_id: number) => {
    if (!assignModal) return;
    setAssignLoading(true);
    try {
      await axios.post('/api/police/assign-hospital', { crime_id: assignModal.crime_id, hospital_id }, authHeader);
      setAssignModal(null);
      fetchData();
    } catch (err: any) {
      alert(err.response?.data?.error || 'Assignment failed');
    } finally {
      setAssignLoading(false);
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
  const crimes = dashData?.crimes || [];
  const requests = dashData?.requests || [];
  const station = dashData?.station || {};

  const filteredCrimes = crimes.filter((c: any) =>
    c.crime_type?.toLowerCase().includes(searchTerm.toLowerCase()) ||
    String(c.fir_no).includes(searchTerm)
  );

  const getPageTitle = () => {
    if (currentPath.includes('/police/create-case')) return 'Register New Crime Case';
    if (currentPath.includes('/police/cases')) return 'Registered Cases Directory';
    if (currentPath.includes('/police/assign-hospital')) return 'Assign Case to Hospital';
    if (currentPath.includes('/police/notifications')) return 'Station Notifications';
    if (currentPath.includes('/police/profile')) return 'Station Profile & Credentials';
    return 'Police Station Dashboard';
  };

  return (
    <div className="min-h-screen flex bg-[#050913]">
      <Sidebar navItems={navItems} role={user.role} username={user.username} />

      <main className="flex-1 lg:ml-[260px] min-h-screen">
        {/* Top Bar */}
        <div className="sticky top-0 z-30 glass border-b border-white/5 px-6 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-bold text-white">{getPageTitle()}</h1>
              <p className="text-xs text-slate-500">{station.station_name || 'Police Station'}</p>
            </div>
            <div className="flex gap-3">
              <button onClick={fetchData} className="p-2 rounded-lg glass border border-white/10 text-slate-400 hover:text-white transition-colors">
                <RefreshCw className="w-4 h-4" />
              </button>
              <button onClick={() => navigate('/police/create-case')} className="btn-primary text-sm py-2">
                <Plus className="w-4 h-4" /> New Case
              </button>
            </div>
          </div>
        </div>

        <div className="p-6 space-y-6">
          {error && <div className="alert-error flex items-center gap-2"><AlertCircle className="w-4 h-4" />{error}</div>}

          {/* View: Overview / Dashboard */}
          {(currentPath === '/police/dashboard' || currentPath === '/police' || currentPath === '/police/') && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                {[
                  { title: 'Total Cases', value: metrics.total_cases || 0, icon: <FolderOpen className="w-5 h-5 text-blue-400" />, color: 'bg-blue-500/10' },
                  { title: 'Pending Requests', value: metrics.pending_requests || 0, icon: <Clock className="w-5 h-5 text-yellow-400" />, color: 'bg-yellow-500/10' },
                  { title: 'Approved Reports', value: metrics.approved_reports || 0, icon: <CheckCircle className="w-5 h-5 text-green-400" />, color: 'bg-green-500/10' },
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
                    <FolderOpen className="w-4 h-4 text-sky-400" /> Recent Station Cases
                  </h2>
                  <button onClick={() => navigate('/police/cases')} className="text-xs text-sky-400 hover:text-sky-300">View all</button>
                </div>
                {crimes.length === 0 ? (
                  <div className="text-center py-8 text-slate-500">No cases registered yet</div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>FIR No.</th><th>Crime Type</th><th>Date</th><th>Venue</th><th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {crimes.slice(0, 5).map((crime: any) => (
                          <tr key={crime.crime_id}>
                            <td className="font-mono text-white font-semibold">#{crime.fir_no}</td>
                            <td>{crime.crime_type}</td>
                            <td className="text-slate-400 text-xs">{new Date(crime.date_of_crime).toLocaleDateString()}</td>
                            <td className="text-slate-400 text-xs">{crime.venue_city}</td>
                            <td>
                              <button onClick={() => setAssignModal(crime)} className="btn-secondary text-xs py-1 px-3">
                                Assign Hospital
                              </button>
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

          {/* View: Create Case */}
          {currentPath.includes('/police/create-case') && (
            <div className="glass-card p-6 max-w-xl mx-auto">
              <h2 className="text-lg font-bold text-white mb-6 flex items-center gap-2">
                <Plus className="w-5 h-5 text-sky-400" /> Register New FIR Case
              </h2>
              {createError && <div className="alert-error mb-4">{createError}</div>}
              <form onSubmit={handleCreateCase} className="space-y-4">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="block text-sm text-slate-400 mb-1.5">FIR Number *</label>
                    <input type="number" required value={caseForm.fir_no}
                      onChange={e => setCaseForm({ ...caseForm, fir_no: e.target.value })}
                      className="input-field" placeholder="Enter FIR No." />
                  </div>
                  <div>
                    <label className="block text-sm text-slate-400 mb-1.5">Date of Crime *</label>
                    <input type="date" required value={caseForm.date_of_crime}
                      onChange={e => setCaseForm({ ...caseForm, date_of_crime: e.target.value })}
                      className="input-field" />
                  </div>
                </div>
                <div>
                  <label className="block text-sm text-slate-400 mb-1.5">Crime Category *</label>
                  <input type="text" required value={caseForm.crime_type}
                    onChange={e => setCaseForm({ ...caseForm, crime_type: e.target.value })}
                    className="input-field" placeholder="e.g. Homicide, Cybercrime, Assault" />
                </div>
                <div>
                  <label className="block text-sm text-slate-400 mb-1.5">Detailed Description *</label>
                  <textarea required value={caseForm.description}
                    onChange={e => setCaseForm({ ...caseForm, description: e.target.value })}
                    className="input-field py-3 min-h-[100px]" rows={3} placeholder="Brief summary of incident details..." />
                </div>
                <div className="grid grid-cols-3 gap-3">
                  <div>
                    <label className="block text-sm text-slate-400 mb-1.5">Place *</label>
                    <input type="text" required value={caseForm.venue_place}
                      onChange={e => setCaseForm({ ...caseForm, venue_place: e.target.value })}
                      className="input-field" placeholder="Place" />
                  </div>
                  <div>
                    <label className="block text-sm text-slate-400 mb-1.5">City *</label>
                    <input type="text" required value={caseForm.venue_city}
                      onChange={e => setCaseForm({ ...caseForm, venue_city: e.target.value })}
                      className="input-field" placeholder="City" />
                  </div>
                  <div>
                    <label className="block text-sm text-slate-400 mb-1.5">State *</label>
                    <input type="text" required value={caseForm.venue_state}
                      onChange={e => setCaseForm({ ...caseForm, venue_state: e.target.value })}
                      className="input-field" placeholder="State" />
                  </div>
                </div>
                <div className="pt-2">
                  <button type="submit" disabled={createLoading} className="btn-primary w-full h-12 text-sm font-semibold rounded-xl">
                    {createLoading ? <Loader2 className="w-5 h-5 animate-spin" /> : 'Submit FIR Registration'}
                  </button>
                </div>
              </form>
            </div>
          )}

          {/* View: My Cases & Assign Hospital */}
          {(currentPath.includes('/police/cases') || currentPath.includes('/police/assign-hospital')) && (
            <div className="glass-card p-6">
              <div className="flex items-center justify-between gap-4 mb-6">
                <h2 className="text-base font-semibold text-white flex items-center gap-2">
                  <FolderOpen className="w-4.5 h-4.5 text-sky-400" /> Station Cases Directory
                </h2>
                <div className="input-icon-wrapper w-64">
                  <Search className="input-icon-left w-4 h-4" />
                  <input type="text" value={searchTerm} onChange={e => setSearchTerm(e.target.value)}
                    placeholder="Filter cases..." className="input-field input-with-icon-left h-10 text-xs rounded-lg" />
                </div>
              </div>
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>FIR No.</th><th>Crime Type</th><th>Date</th><th>Venue</th><th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredCrimes.map((c: any) => (
                      <tr key={c.crime_id}>
                        <td className="font-mono text-white font-semibold">#{c.fir_no}</td>
                        <td>{c.crime_type}</td>
                        <td className="text-slate-400 text-xs">{new Date(c.date_of_crime).toLocaleDateString()}</td>
                        <td className="text-slate-400 text-xs">{c.venue_place}, {c.venue_city}</td>
                        <td>
                          <button onClick={() => setAssignModal(c)} className="btn-secondary text-xs py-1 px-3">
                            Assign Hospital
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* View: Notifications */}
          {currentPath.includes('/police/notifications') && (
            <div className="glass-card p-6 max-w-xl mx-auto">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Bell className="w-4.5 h-4.5 text-sky-400" /> Station Notifications
              </h2>
              <div className="space-y-3">
                {requests.map((r: any) => (
                  <div key={r.forensic_report_request_id} className="p-3.5 rounded-xl bg-white/3 border border-white/5 flex justify-between items-center text-sm">
                    <div>
                      <p className="font-semibold text-white">{r.hospital_name}</p>
                      <p className="text-xs text-slate-400">Forensic Request for Case #{r.crime_id}</p>
                    </div>
                    <span className={`badge badge-${r.status}`}>{r.status}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* View: Profile */}
          {currentPath.includes('/police/profile') && (
            <div className="glass-card p-6 max-w-lg mx-auto space-y-4">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <User className="w-4.5 h-4.5 text-sky-400" /> Police Station Credentials
              </h2>
              <div className="space-y-3 text-sm">
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Station Name</span>
                  <span className="text-white font-medium">{station.station_name || 'Police Station'}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">District</span>
                  <span className="text-white">{station.district || 'N/A'}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Contact Email</span>
                  <span className="text-sky-400">{station.email_id || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Phone Number</span>
                  <span className="text-white">{station.phone_no || 'N/A'}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* Assign Hospital Modal */}
      {assignModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
          <motion.div initial={{ opacity: 0, scale: 0.95 }} animate={{ opacity: 1, scale: 1 }}
            className="glass-card p-6 w-full max-w-md">
            <h2 className="text-lg font-bold text-white mb-2">Assign Hospital</h2>
            <p className="text-slate-400 text-sm mb-5">
              Case: <span className="text-white font-medium">{assignModal.crime_type}</span> (FIR #{assignModal.fir_no})
            </p>
            {hospitals.length === 0 ? (
              <div className="text-center py-6 text-slate-500">No approved hospitals available</div>
            ) : (
              <div className="space-y-2 max-h-64 overflow-y-auto">
                {hospitals.map((h: any) => (
                  <button key={h.hospital_id} onClick={() => handleAssignHospital(h.hospital_id)}
                    disabled={assignLoading}
                    className="w-full p-3 rounded-xl border border-white/10 bg-white/3 hover:border-sky-500/30 hover:bg-sky-500/5 text-left transition-all duration-200">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm font-medium text-white">{h.name}</p>
                        <p className="text-xs text-slate-500">{h.district}, {h.state}</p>
                      </div>
                      {assignLoading ? <Loader2 className="w-4 h-4 text-sky-400 animate-spin" /> :
                        <ChevronRight className="w-4 h-4 text-slate-600" />}
                    </div>
                  </button>
                ))}
              </div>
            )}
            <button onClick={() => setAssignModal(null)} className="btn-secondary w-full mt-4">Cancel</button>
          </motion.div>
        </div>
      )}
    </div>
  );
}
