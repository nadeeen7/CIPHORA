import { useState, useEffect } from 'react';
import { motion } from 'framer-motion';
import axios from 'axios';
import {
  LayoutDashboard, Bell, User, FlaskConical, CheckCircle, Clock, Loader2,
  ChevronRight, AlertCircle, RefreshCw, FolderOpen, Building2
} from 'lucide-react';
import Sidebar from '../../components/Sidebar';
import { useNavigate, useLocation } from 'react-router-dom';

const navItems = [
  { label: 'Dashboard', path: '/hospital/dashboard', icon: <LayoutDashboard className="w-4 h-4" /> },
  { label: 'Requests', path: '/hospital/requests', icon: <FolderOpen className="w-4 h-4" /> },
  { label: 'Assign Lab', path: '/hospital/assign-lab', icon: <FlaskConical className="w-4 h-4" /> },
  { label: 'Notifications', path: '/hospital/notifications', icon: <Bell className="w-4 h-4" /> },
  { label: 'Profile', path: '/hospital/profile', icon: <User className="w-4 h-4" /> },
];

export default function HospitalDashboard() {
  const navigate = useNavigate();
  const location = useLocation();
  const currentPath = location.pathname;

  const [dashData, setDashData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [assignModal, setAssignModal] = useState<any>(null);
  const [assignLoading, setAssignLoading] = useState(false);

  const userStr = localStorage.getItem('user');
  const user = userStr ? JSON.parse(userStr) : { username: 'Hospital', role: 'hospital' };
  const token = localStorage.getItem('token');
  const authHeader = { headers: { Authorization: `Bearer ${token}` } };

  const fetchData = async () => {
    if (!dashData) setLoading(true);
    try {
      const res = await axios.get('/api/hospital/dashboard', authHeader);
      setDashData(res.data);
    } catch (err: any) {
      if (err.response?.status === 401 || err.response?.status === 403) {
        localStorage.clear(); navigate('/user/login');
      }
      setError('Failed to load hospital data.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchData(); }, [currentPath]);

  const handleAssignLab = async (lab_id: number) => {
    if (!assignModal) return;
    setAssignLoading(true);
    try {
      await axios.post('/api/hospital/assign-lab', { case_id: assignModal.crime_id, lab_id }, authHeader);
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
  const requests = dashData?.requests || [];
  const labs = dashData?.labs || [];
  const hospital = dashData?.hospital || {};

  const getPageTitle = () => {
    if (currentPath.includes('/hospital/requests')) return 'Police Forensic Requests';
    if (currentPath.includes('/hospital/assign-lab')) return 'Assign Laboratory';
    if (currentPath.includes('/hospital/notifications')) return 'Hospital Notifications';
    if (currentPath.includes('/hospital/profile')) return 'Hospital Profile';
    return 'Hospital Dashboard';
  };

  return (
    <div className="min-h-screen flex bg-[#050913]">
      <Sidebar navItems={navItems} role={user.role} username={user.username} />
      <main className="flex-1 lg:ml-[260px] min-h-screen">
        <div className="sticky top-0 z-30 glass border-b border-white/5 px-6 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-bold text-white">{getPageTitle()}</h1>
              <p className="text-xs text-slate-500">{hospital.name || 'Hospital'}</p>
            </div>
            <button onClick={fetchData} className="p-2 rounded-lg glass border border-white/10 text-slate-400 hover:text-white transition-colors">
              <RefreshCw className="w-4 h-4" />
            </button>
          </div>
        </div>

        <div className="p-6 space-y-6">
          {error && <div className="alert-error flex items-center gap-2"><AlertCircle className="w-4 h-4" />{error}</div>}

          {/* View: Overview Dashboard */}
          {(currentPath === '/hospital/dashboard' || currentPath === '/hospital' || currentPath === '/hospital/') && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-3 gap-4">
                {[
                  { title: 'Pending Requests', value: metrics.pending_requests || 0, icon: <Clock className="w-5 h-5 text-yellow-400" />, color: 'bg-yellow-500/10' },
                  { title: 'Approved Requests', value: metrics.approved_requests || 0, icon: <CheckCircle className="w-5 h-5 text-green-400" />, color: 'bg-green-500/10' },
                  { title: 'Active Labs', value: metrics.total_labs || 0, icon: <FlaskConical className="w-5 h-5 text-purple-400" />, color: 'bg-purple-500/10' },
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
                <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                  <FolderOpen className="w-4 h-4 text-sky-400" /> Incoming Police Requests
                </h2>
                {requests.length === 0 ? (
                  <div className="text-center py-12 text-slate-500">No requests received yet</div>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Station</th><th>Crime Type</th><th>FIR No.</th><th>Date</th><th>Status</th><th>Actions</th>
                        </tr>
                      </thead>
                      <tbody>
                        {requests.map((req: any) => (
                          <tr key={req.forensic_report_request_id}>
                            <td className="font-medium text-white">{req.station_name}</td>
                            <td>{req.crime_type}</td>
                            <td className="font-mono text-white">#{req.fir_no}</td>
                            <td className="text-slate-500 text-xs">{new Date(req.date_of_crime).toLocaleDateString()}</td>
                            <td><span className={`badge badge-${req.status}`}>{req.status}</span></td>
                            <td>
                              {req.status === 'pending' && (
                                <button onClick={() => setAssignModal(req)} className="btn-secondary text-xs py-1 px-3">
                                  Assign Lab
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

          {/* View: Requests & Assign Lab */}
          {(currentPath.includes('/hospital/requests') || currentPath.includes('/hospital/assign-lab')) && (
            <div className="glass-card p-6">
              <h2 className="text-base font-semibold text-white mb-5 flex items-center gap-2">
                <FolderOpen className="w-4 h-4 text-sky-400" /> Police Requests & Lab Assignments
              </h2>
              <div className="overflow-x-auto">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Station</th><th>Crime Type</th><th>FIR No.</th><th>Date</th><th>Status</th><th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {requests.map((req: any) => (
                      <tr key={req.forensic_report_request_id}>
                        <td className="font-medium text-white">{req.station_name}</td>
                        <td>{req.crime_type}</td>
                        <td className="font-mono text-white">#{req.fir_no}</td>
                        <td className="text-slate-500 text-xs">{new Date(req.date_of_crime).toLocaleDateString()}</td>
                        <td><span className={`badge badge-${req.status}`}>{req.status}</span></td>
                        <td>
                          {req.status === 'pending' && (
                            <button onClick={() => setAssignModal(req)} className="btn-secondary text-xs py-1 px-3">
                              Assign Lab
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* View: Notifications */}
          {currentPath.includes('/hospital/notifications') && (
            <div className="glass-card p-6 max-w-xl mx-auto">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Bell className="w-4.5 h-4.5 text-sky-400" /> Hospital Notifications
              </h2>
              <div className="space-y-3">
                {requests.map((req: any) => (
                  <div key={req.forensic_report_request_id} className="p-3.5 rounded-xl bg-white/3 border border-white/5 flex justify-between items-center text-sm">
                    <div>
                      <p className="font-semibold text-white">Request from {req.station_name}</p>
                      <p className="text-xs text-slate-400">FIR #{req.fir_no} — {req.crime_type}</p>
                    </div>
                    <span className={`badge badge-${req.status}`}>{req.status}</span>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* View: Profile */}
          {currentPath.includes('/hospital/profile') && (
            <div className="glass-card p-6 max-w-lg mx-auto space-y-4">
              <h2 className="text-base font-semibold text-white mb-4 flex items-center gap-2">
                <Building2 className="w-4.5 h-4.5 text-sky-400" /> Hospital Information
              </h2>
              <div className="space-y-3 text-sm">
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Hospital Name</span>
                  <span className="text-white font-medium">{hospital.name || 'Hospital'}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">District</span>
                  <span className="text-white">{hospital.district || 'N/A'}</span>
                </div>
                <div className="flex justify-between border-b border-white/5 pb-2">
                  <span className="text-slate-400">Email</span>
                  <span className="text-sky-400">{hospital.email_id || 'N/A'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Phone</span>
                  <span className="text-white">{hospital.phone_no || 'N/A'}</span>
                </div>
              </div>
            </div>
          )}
        </div>
      </main>

      {/* Assign Lab Modal */}
      {assignModal && (
        <div className="fixed inset-0 bg-black/70 flex items-center justify-center z-50 p-4">
          <motion.div initial={{ opacity: 0, scale: 0.95 }} animate={{ opacity: 1, scale: 1 }}
            className="glass-card p-6 w-full max-w-md">
            <h2 className="text-lg font-bold text-white mb-2">Assign Laboratory</h2>
            <p className="text-slate-400 text-sm mb-5">
              Case: <span className="text-white">{assignModal.crime_type}</span> (FIR #{assignModal.fir_no})
            </p>
            {labs.length === 0 ? (
              <div className="text-center py-6 text-slate-500">No labs available in your hospital</div>
            ) : (
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {labs.map((lab: any) => (
                  <button key={lab.lab_id} onClick={() => handleAssignLab(lab.lab_id)}
                    disabled={assignLoading}
                    className="w-full p-3 rounded-xl border border-white/10 bg-white/3 hover:border-sky-500/30 hover:bg-sky-500/5 text-left transition-all">
                    <div className="flex items-center justify-between">
                      <div>
                        <p className="text-sm font-medium text-white">{lab.name}</p>
                        <p className="text-xs text-slate-500">{lab.phone_no}</p>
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
