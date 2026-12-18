import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import AnimatedBackground from './components/AnimatedBackground';
import ProtectedRoute from './components/ProtectedRoute';

// Auth Pages
import AdminLogin from './pages/auth/AdminLogin';
import UserLogin from './pages/auth/UserLogin';
import Register from './pages/auth/Register';

// Role Dashboards
import AdminDashboard from './pages/admin/AdminDashboard';
import PoliceDashboard from './pages/police/PoliceDashboard';
import HospitalDashboard from './pages/hospital/HospitalDashboard';
import LabDashboard from './pages/lab/LabDashboard';
import DoctorDashboard from './pages/doctor/DoctorDashboard';

// Public Judicial Verification Portal & Info Pages
import JudicialVerifyPage from './pages/public/JudicialVerifyPage';
import AboutPage from './pages/public/AboutPage';
import HelpPage from './pages/public/HelpPage';
import TermsPage from './pages/public/TermsPage';
import PrivacyPage from './pages/public/PrivacyPage';

function App() {
  return (
    <Router>
      <AnimatedBackground />
      <Routes>
        {/* Root: redirect to admin login */}
        <Route path="/" element={<Navigate to="/admin/login" replace />} />

        {/* Auth Routes */}
        <Route path="/login" element={<UserLogin />} />
        <Route path="/admin/login" element={<AdminLogin />} />
        <Route path="/user/login" element={<UserLogin />} />
        <Route path="/register" element={<Register />} />

        {/* Public Judicial Verification Routes (Unauthenticated) */}
        <Route path="/verify-exhibit" element={<JudicialVerifyPage />} />
        <Route path="/verify-exhibit/:dossierNumber" element={<JudicialVerifyPage />} />
        <Route path="/verify" element={<JudicialVerifyPage />} />
        <Route path="/verify/:dossierNumber" element={<JudicialVerifyPage />} />
        <Route path="/about" element={<AboutPage />} />
        <Route path="/help" element={<HelpPage />} />
        <Route path="/support" element={<Navigate to="/help" replace />} />
        <Route path="/help-evidence" element={<Navigate to="/help" replace />} />
        <Route path="/terms" element={<TermsPage />} />
        <Route path="/privacy" element={<PrivacyPage />} />

        {/* Admin Routes */}
        <Route path="/admin/dashboard" element={
          <ProtectedRoute allowedRoles={['admin']}>
            <AdminDashboard />
          </ProtectedRoute>
        } />
        <Route path="/admin/*" element={
          <ProtectedRoute allowedRoles={['admin']}>
            <AdminDashboard />
          </ProtectedRoute>
        } />

        {/* Police Routes */}
        <Route path="/police/dashboard" element={
            <ProtectedRoute allowedRoles={['police']}>
              <PoliceDashboard />
            </ProtectedRoute>
          } />
        <Route path="/police/dossiers" element={
            <ProtectedRoute allowedRoles={['police']}>
              <Navigate to="/police/dashboard" replace />
            </ProtectedRoute>
          } />
        <Route path="/police/court-dossier" element={
            <ProtectedRoute allowedRoles={['police']}>
              <Navigate to="/police/dashboard" replace />
            </ProtectedRoute>
          } />
        <Route path="/police/court-dossiers" element={
            <ProtectedRoute allowedRoles={['police']}>
              <Navigate to="/police/dashboard" replace />
            </ProtectedRoute>
          } />
        <Route path="/police/*" element={
          <ProtectedRoute allowedRoles={['police']}>
            <PoliceDashboard />
          </ProtectedRoute>
        } />

        {/* Hospital Routes */}
        <Route path="/hospital/dashboard" element={
          <ProtectedRoute allowedRoles={['hospital']}>
            <HospitalDashboard />
          </ProtectedRoute>
        } />
        <Route path="/hospital/*" element={
          <ProtectedRoute allowedRoles={['hospital']}>
            <HospitalDashboard />
          </ProtectedRoute>
        } />

        {/* Lab Routes */}
        <Route path="/lab/dashboard" element={
          <ProtectedRoute allowedRoles={['lab']}>
            <LabDashboard />
          </ProtectedRoute>
        } />
        <Route path="/lab/*" element={
          <ProtectedRoute allowedRoles={['lab']}>
            <LabDashboard />
          </ProtectedRoute>
        } />

        {/* Doctor Routes */}
        <Route path="/doctor/dashboard" element={
          <ProtectedRoute allowedRoles={['doctor']}>
            <DoctorDashboard />
          </ProtectedRoute>
        } />
        <Route path="/doctor/*" element={
          <ProtectedRoute allowedRoles={['doctor']}>
            <DoctorDashboard />
          </ProtectedRoute>
        } />

        {/* Fallback */}
        <Route path="*" element={<Navigate to="/admin/login" replace />} />
      </Routes>
    </Router>
  );
}

export default App;
