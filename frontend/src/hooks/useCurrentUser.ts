import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import { getAuthToken, getAuthUser, clearAuthSession } from '../utils/auth';

export function useCurrentUser() {
  const navigate = useNavigate();
  const token = getAuthToken();
  const user = getAuthUser();

  const logout = async () => {
    try {
      if (token) {
        await axios.post('/api/auth/logout', {}, {
          headers: { Authorization: `Bearer ${token}` }
        }).catch(() => { /* ignore */ });
      }
    } finally {
      clearAuthSession();
      navigate('/admin/login');
    }
  };

  return { token, user, logout };
}

export default useCurrentUser;

