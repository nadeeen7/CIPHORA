/**
 * Centralized authentication storage and session management for CIPHORA.
 * Supports persistent "Remember Me" sessions (localStorage, 30 days)
 * vs session-only logins (sessionStorage, cleared on browser close).
 */

export interface AuthUser {
  login_id?: number;
  user_id?: number;
  username: string;
  role: string;
  organization?: string;
  must_change_password?: boolean;
  status?: string;
}

export function clearAuthSession() {
  localStorage.removeItem('token');
  localStorage.removeItem('user');
  localStorage.removeItem('remember_me');
  localStorage.removeItem('mockRole');
  sessionStorage.removeItem('token');
  sessionStorage.removeItem('user');
  sessionStorage.removeItem('session_active');
}

export function isRememberMe(): boolean {
  return localStorage.getItem('remember_me') === 'true';
}

export function decodeJwtPayload(token: string): Record<string, any> | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 3) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const jsonPayload = decodeURIComponent(
      atob(base64)
        .split('')
        .map((c) => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
        .join('')
    );
    return JSON.parse(jsonPayload);
  } catch {
    return null;
  }
}

export function getAuthTokenRole(token?: string | null): string | null {
  const activeToken = token ?? getAuthToken();
  if (!activeToken) return null;
  const payload = decodeJwtPayload(activeToken);
  if (!payload || typeof payload.role !== 'string') return null;
  const normalized = payload.role.trim().toLowerCase();
  return normalized === 'laboratory' ? 'lab' : normalized;
}

export function getAuthToken(): string | null {
  const token = sessionStorage.getItem('token') || localStorage.getItem('token');
  if (!token) return null;

  // Validate JWT expiration on client side to avoid 401 redirect loops
  const payload = decodeJwtPayload(token);
  if (payload?.exp && Date.now() >= payload.exp * 1000) {
    // Token has expired: cleanly clear both storages
    clearAuthSession();
    return null;
  }

  return token;
}

export function getAuthUser(): AuthUser | null {
  const token = getAuthToken();
  if (!token) return null;

  try {
    const raw = sessionStorage.getItem('user') || localStorage.getItem('user');
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function getAuthHeaders(): { Authorization: string } | {} {
  const token = getAuthToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export function saveAuthSession(token: string, user: any, rememberMe: boolean) {
  if (rememberMe) {
    localStorage.setItem('token', token);
    localStorage.setItem('user', JSON.stringify(user));
    localStorage.setItem('remember_me', 'true');
    sessionStorage.removeItem('token');
    sessionStorage.removeItem('user');
    sessionStorage.removeItem('session_active');
  } else {
    sessionStorage.setItem('token', token);
    sessionStorage.setItem('user', JSON.stringify(user));
    sessionStorage.setItem('session_active', 'true');
    localStorage.removeItem('token');
    localStorage.removeItem('user');
    localStorage.removeItem('remember_me');
  }
}
