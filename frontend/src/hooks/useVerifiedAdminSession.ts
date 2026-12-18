import { useState, useEffect, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import {
  clearAuthSession,
  getAuthToken,
  getAuthTokenRole,
} from '../utils/auth';

function isApprovedAdminProfile(profileData: any): boolean {
  const login = profileData?.profile?.login;
  const role = String(login?.type || '').trim().toLowerCase();
  const status = String(login?.status || '').trim().toLowerCase();
  return role === 'admin' && (!status || status === 'approved' || status === 'active');
}

/**
 * Verifies against the backend (`/api/user/me`) whether the active browser
 * session belongs to an approved Administrator. Never trusts query parameters
 * or unverified frontend role storage alone.
 */
export function useVerifiedAdminSession() {
  const navigate = useNavigate();
  const [isVerifiedAdmin, setIsVerifiedAdmin] = useState<boolean>(false);
  const [checkingAdmin, setCheckingAdmin] = useState<boolean>(false);
  const activeCheckAbortRef = useRef<AbortController | null>(null);

  const verifySession = useCallback(async () => {
    if (activeCheckAbortRef.current) {
      activeCheckAbortRef.current.abort();
    }

    const token = getAuthToken();
    if (!token) {
      activeCheckAbortRef.current = null;
      setIsVerifiedAdmin(false);
      setCheckingAdmin(false);
      return false;
    }

    // Fast negative guard if JWT payload itself belongs to a non-admin role.
    // Always confirm claimed admin tokens with the backend session endpoint.
    const tokenRole = getAuthTokenRole(token);
    if (tokenRole && tokenRole !== 'admin') {
      activeCheckAbortRef.current = null;
      setIsVerifiedAdmin(false);
      setCheckingAdmin(false);
      return false;
    }

    const controller = new AbortController();
    activeCheckAbortRef.current = controller;
    setCheckingAdmin(true);

    try {
      const res = await axios.get('/api/user/me', {
        headers: { Authorization: `Bearer ${token}` },
        signal: controller.signal,
      });
      if (controller.signal.aborted) return false;

      const verified = isApprovedAdminProfile(res.data);
      setIsVerifiedAdmin(verified);
      return verified;
    } catch (err: any) {
      if (
        controller.signal.aborted ||
        axios.isCancel(err) ||
        err?.code === 'ERR_CANCELED' ||
        err?.name === 'CanceledError'
      ) {
        return false;
      }

      const status = err?.response?.status;
      if (status === 401 || status === 403) {
        clearAuthSession();
      }
      setIsVerifiedAdmin(false);
      return false;
    } finally {
      if (!controller.signal.aborted) {
        setCheckingAdmin(false);
      }
    }
  }, []);

  useEffect(() => {
    verifySession();

    const handleSync = () => {
      verifySession();
    };

    window.addEventListener('storage', handleSync);
    window.addEventListener('focus', handleSync);
    return () => {
      if (activeCheckAbortRef.current) {
        activeCheckAbortRef.current.abort();
      }
      window.removeEventListener('storage', handleSync);
      window.removeEventListener('focus', handleSync);
    };
  }, [verifySession]);

  const navigateToAdminDashboard = useCallback(async () => {
    const activeToken = getAuthToken();
    if (!activeToken) {
      clearAuthSession();
      setIsVerifiedAdmin(false);
      navigate('/admin/login', { replace: true });
      return;
    }

    try {
      const res = await axios.get('/api/user/me', {
        headers: { Authorization: `Bearer ${activeToken}` },
      });
      if (isApprovedAdminProfile(res.data)) {
        navigate('/admin/dashboard');
        return;
      }
      setIsVerifiedAdmin(false);
      navigate('/admin/login', { replace: true });
    } catch (err: any) {
      const status = err?.response?.status;
      if (status === 401 || status === 403) {
        clearAuthSession();
        setIsVerifiedAdmin(false);
        navigate('/admin/login', { replace: true });
        return;
      }
      navigate('/admin/dashboard');
    }
  }, [navigate]);

  return {
    isVerifiedAdmin,
    checkingAdmin,
    navigateToAdminDashboard,
    reverifyAdminSession: verifySession,
  };
}
