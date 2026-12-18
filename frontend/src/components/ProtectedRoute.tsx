import { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearAuthSession, getAuthToken, getAuthTokenRole, getAuthUser } from '../utils/auth';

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

  const token = getAuthToken();
  const user = getAuthUser();
  const tokenRole = getAuthTokenRole(token);
  const roleConsistent = !tokenRole || !user?.role || tokenRole === user.role.trim().toLowerCase();
  const effectiveRole = tokenRole || user?.role?.trim().toLowerCase() || '';

  useEffect(() => {
    const isUserRoute = allowedRoles.some(r => ['police', 'hospital', 'lab', 'doctor'].includes(r));
    const targetLogin = isUserRoute ? '/user/login' : '/admin/login';

    if (!token || !user || !roleConsistent || !effectiveRole) {
      clearAuthSession();
      navigate(targetLogin, { replace: true });
      return;
    }

    if (!allowedRoles.includes(effectiveRole)) {
      // Redirect user strictly to their verified role dashboard
      const dest = ROLE_DASHBOARD[effectiveRole] || targetLogin;
      navigate(dest, { replace: true });
    }
  }, [navigate, allowedRoles, token, user, roleConsistent, effectiveRole]);

  if (!token || !user || !roleConsistent || !effectiveRole) return null;
  if (!allowedRoles.includes(effectiveRole)) return null;

  return <>{children}</>;
}
