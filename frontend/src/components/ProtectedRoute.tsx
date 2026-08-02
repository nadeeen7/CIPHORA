import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';

const ROLE_DASHBOARD: Record<string, string> = {
  admin: '/admin/dashboard',
  police: '/police/dashboard',
  hospital: '/hospital/dashboard',
  lab: '/lab/dashboard',
  doctor: '/doctor/dashboard',
};

interface ProtectedRouteProps {
  children: React.ReactNode;
  allowedRoles: string[];
}

export default function ProtectedRoute({ children, allowedRoles }: ProtectedRouteProps) {
  const navigate = useNavigate();

  useEffect(() => {
    const token = localStorage.getItem('token');
    const userStr = localStorage.getItem('user');

    if (!token || !userStr) {
      navigate('/admin/login');
      return;
    }

    try {
      const user = JSON.parse(userStr);
      if (!allowedRoles.includes(user.role)) {
        // Redirect to their own dashboard
        const dest = ROLE_DASHBOARD[user.role] || '/admin/login';
        navigate(dest);
      }
    } catch {
      navigate('/admin/login');
    }
  }, [navigate, allowedRoles]);

  const token = localStorage.getItem('token');
  const userStr = localStorage.getItem('user');

  if (!token || !userStr) return null;

  try {
    const user = JSON.parse(userStr);
    if (!allowedRoles.includes(user.role)) return null;
  } catch {
    return null;
  }

  return <>{children}</>;
}

export function useCurrentUser() {
  const navigate = useNavigate();
  let token: string | null = null;
  let user: { username: string; role: string } | null = null;

  try {
    token = localStorage.getItem('token');
    const userStr = localStorage.getItem('user');
    if (userStr) user = JSON.parse(userStr);
  } catch { /* ignore */ }

  const logout = () => {
    localStorage.clear();
    sessionStorage.clear();
    navigate('/admin/login');
  };

  return { token, user, logout };
}
