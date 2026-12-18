import { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';
import axios from 'axios';
import {
  Menu, Bell, Shield, LogOut, ExternalLink,
  RefreshCw, ChevronDown, Check, Trash2, CheckCheck,
  Loader2, User, KeyRound, X, AlertCircle, CheckCircle2
} from 'lucide-react';
import Sidebar from './Sidebar';
import type { NavItem } from './Sidebar';
import { CiphoraLogo } from './BrandGraphics';
import { getAuthToken, clearAuthSession } from '../utils/auth';
import PasswordStrengthGuide from './PasswordStrengthGuide';
import { evaluatePasswordPolicy } from '../utils/passwordPolicy';

interface NotificationItem {
  id: number;
  login_id: number;
  is_read: boolean;
  created_at: string;
  relative_time: string;
  title: string;
  message: string;
  category: string;
  event_type: string;
  related_entity_type?: string;
  related_entity_id?: string;
  sender_name?: string;
  target_url?: string;
  metadata?: any;
}

interface AppLayoutProps {
  children: React.ReactNode;
  navItems: NavItem[];
  activeNavId: string;
  onSelectNav: (id: string, path?: string) => void;
  title: string;
  subtitle: string;
  role: string;
  username: string;
  kmsStatus?: string;
  blockchainStatus?: string;
  blockchainReason?: string;
  onRefresh?: () => void;
  refreshing?: boolean;
  polishedShell?: boolean;
  onRetrySystemStatus?: () => void;
}

export default function AppLayout({
  children,
  navItems,
  activeNavId,
  onSelectNav,
  title,
  subtitle,
  role,
  username,
  kmsStatus = 'HEALTHY',
  blockchainStatus = 'offline',
  blockchainReason,
  onRefresh,
  refreshing = false,
  polishedShell = false,
  onRetrySystemStatus,
}: AppLayoutProps) {
  const navigate = useNavigate();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(() => {
    try {
      return new URLSearchParams(window.location.search).get('menu') === 'open';
    } catch {
      return false;
    }
  });
  const [notifOpen, setNotifOpen] = useState(false);
  const [statusOpen, setStatusOpen] = useState(false);
  const [lastStatusCheckAt, setLastStatusCheckAt] = useState<number>(() => Date.now());
  const [, setClockTick] = useState(0);
  const [pwModalOpen, setPwModalOpen] = useState(false);
  const [pwCurrent, setPwCurrent] = useState('');
  const [pwNew, setPwNew] = useState('');
  const [pwConfirm, setPwConfirm] = useState('');
  const [pwLoading, setPwLoading] = useState(false);
  const [pwError, setPwError] = useState('');
  const [pwSuccess, setPwSuccess] = useState('');

  const profileRef = useRef<HTMLDivElement>(null);
  const notifRef = useRef<HTMLDivElement>(null);
  const statusRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const t = setInterval(() => setClockTick((c) => c + 1), 30000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    setLastStatusCheckAt(Date.now());
  }, [kmsStatus, blockchainStatus]);

  // Close dropdowns on outside click and Escape
  useEffect(() => {
    function handleClickOutside(event: MouseEvent) {
      if (profileRef.current && !profileRef.current.contains(event.target as Node)) {
        setProfileOpen(false);
      }
      if (notifRef.current && !notifRef.current.contains(event.target as Node)) {
        setNotifOpen(false);
      }
      if (statusRef.current && !statusRef.current.contains(event.target as Node)) {
        setStatusOpen(false);
      }
    }
    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setProfileOpen(false);
        setNotifOpen(false);
        setStatusOpen(false);
        setPwModalOpen(false);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, []);

  const handleLogout = async () => {
    const token = getAuthToken();
    if (token) {
      try {
        await axios.post('/api/auth/logout', {}, { headers: { Authorization: `Bearer ${token}` } });
      } catch {
        // Proceed with local sign-out even if session already expired
      }
    }
    clearAuthSession();
    navigate(role === 'admin' ? '/admin/login' : '/user/login');
  };

  const handlePasswordChangeSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwError('');
    setPwSuccess('');
    if (!pwCurrent || !pwNew || !pwConfirm) {
      setPwError('All password fields are required.');
      return;
    }
    const res = evaluatePasswordPolicy(pwNew, pwConfirm);
    if (!res.valid) {
      setPwError(res.error);
      return;
    }
    setPwLoading(true);
    try {
      await axios.post(
        '/api/user/change-password',
        {
          current_password: pwCurrent,
          new_password: pwNew,
          confirm_password: pwConfirm,
        },
        authHeader
      );
      setPwSuccess('Password updated successfully.');
      setPwCurrent('');
      setPwNew('');
      setPwConfirm('');
      setTimeout(() => {
        setPwModalOpen(false);
        setPwSuccess('');
      }, 1200);
    } catch (err: any) {
      setPwError(err.response?.data?.error || 'Failed to update password.');
    } finally {
      setPwLoading(false);
    }
  };

  const getRoleDisplayName = (r: string) => {
    switch (r?.toLowerCase()) {
      case 'admin': return 'Admin';
      case 'police': return 'Police Officer';
      case 'hospital': return 'Hospital Admin';
      case 'lab': return 'Lab Technician';
      case 'doctor': return 'Medical Doctor';
      default: return r || 'Officer';
    }
  };

  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [notifLoading, setNotifLoading] = useState(false);
  const [notifTab, setNotifTab] = useState<'all' | 'unread' | 'read'>('all');
  const [notifCategory, setNotifCategory] = useState<string>('ALL');

  const authHeader = useMemo(() => {
    const token = getAuthToken();
    return token ? { headers: { Authorization: `Bearer ${token}` } } : {};
  }, []);

  const fetchUnreadCount = useCallback(async () => {
    if (!getAuthToken()) return;
    try {
      const res = await axios.get('/api/user/notifications/unread-count', authHeader);
      if (typeof res.data?.unread_count === 'number') {
        setUnreadCount(res.data.unread_count);
      }
    } catch {
      // silent fallback
    }
  }, [authHeader]);

  const fetchNotifications = useCallback(async () => {
    if (!getAuthToken()) return;
    setNotifLoading(true);
    try {
      const params: any = { limit: 50 };
      if (notifCategory !== 'ALL') {
        params.category = notifCategory;
      }
      if (notifTab === 'unread') {
        params.unread_only = true;
      }
      const res = await axios.get('/api/user/notifications', { ...authHeader, params });
      if (Array.isArray(res.data?.notifications)) {
        let items: NotificationItem[] = res.data.notifications;
        if (notifTab === 'read') {
          items = items.filter(n => n.is_read);
        }
        setNotifications(items);
        if (typeof res.data?.unread_count === 'number') {
          setUnreadCount(res.data.unread_count);
        }
      }
    } catch {
      // silent fallback
    } finally {
      setNotifLoading(false);
    }
  }, [authHeader, notifCategory, notifTab]);

  // Periodic polling for unread count every 20s
  useEffect(() => {
    fetchUnreadCount();
    const interval = setInterval(fetchUnreadCount, 20000);
    return () => clearInterval(interval);
  }, [fetchUnreadCount]);

  // Fetch notifications whenever popover opens or filter changes
  useEffect(() => {
    if (notifOpen) {
      fetchNotifications();
    }
  }, [notifOpen, fetchNotifications]);

  const handleMarkAsRead = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation();
    try {
      await axios.post(`/api/user/notifications/${id}/read`, {}, authHeader);
      setNotifications(prev => prev.map(n => n.id === id ? { ...n, is_read: true } : n));
      setUnreadCount(prev => Math.max(0, prev - 1));
    } catch {
      // ignore
    }
  };

  const handleMarkAllAsRead = async () => {
    try {
      await axios.post('/api/user/notifications/read-all', {}, authHeader);
      setNotifications(prev => prev.map(n => ({ ...n, is_read: true })));
      setUnreadCount(0);
    } catch {
      // ignore
    }
  };

  const handleDeleteNotification = async (e: React.MouseEvent, id: number) => {
    e.stopPropagation();
    try {
      await axios.delete(`/api/user/notifications/${id}`, authHeader);
      setNotifications(prev => {
        const item = prev.find(n => n.id === id);
        if (item && !item.is_read) {
          setUnreadCount(c => Math.max(0, c - 1));
        }
        return prev.filter(n => n.id !== id);
      });
    } catch {
      // ignore
    }
  };

  const handleNotificationClick = async (notif: NotificationItem) => {
    if (!notif.is_read) {
      try {
        await axios.post(`/api/user/notifications/${notif.id}/read`, {}, authHeader);
        setNotifications(prev => prev.map(n => n.id === notif.id ? { ...n, is_read: true } : n));
        setUnreadCount(prev => Math.max(0, prev - 1));
      } catch {
        // ignore
      }
    }
    setNotifOpen(false);
    if (notif.target_url) {
      navigate(notif.target_url);
    }
  };

  const getCategoryBadgeClass = (cat: string) => {
    switch (cat) {
      case 'User Management':
        return 'bg-blue-500/10 text-blue-400 border-blue-500/30';
      case 'Case Management':
        return 'bg-purple-500/10 text-purple-400 border-purple-500/30';
      case 'Evidence Management':
        return 'bg-[#F5C542]/10 text-[#F5C542] border-[#F5C542]/30';
      case 'Custody Transfers':
        return 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30';
      case 'Custody Recovery':
        return 'bg-cyan-500/10 text-cyan-400 border-cyan-500/30';
      case 'Court & Forensic':
        return 'bg-rose-500/10 text-rose-400 border-rose-500/30';
      default:
        return 'bg-zinc-500/10 text-zinc-400 border-zinc-500/30';
    }
  };

  const formatRelativeChecked = (ts: number) => {
    const mins = Math.max(0, Math.floor((Date.now() - ts) / 60000));
    if (mins === 0) return 'Last checked just now';
    if (mins === 1) return 'Last checked 1 min ago';
    return `Last checked ${mins} min ago`;
  };

  if (polishedShell) {
    const kmsOnline = kmsStatus === 'HEALTHY' || kmsStatus === 'online';
    const bcOnline = blockchainStatus === 'online';
    const isChecking = kmsStatus === 'checking' || kmsStatus === 'loading' || blockchainStatus === 'checking' || blockchainStatus === 'loading';

    const statusSummary = !kmsOnline && !isChecking
      ? {
          label: 'Action needed',
          dotClass: 'bg-[#E5484D]',
          pillClass: 'bg-[#1C1011] border-[#E5484D]/50 text-[#E5484D]',
          impact: 'Key management is offline. Cryptographic signing actions require administrator attention.',
        }
      : !bcOnline && !isChecking
      ? {
          label: 'Degraded',
          dotClass: 'bg-[#F59E0B]',
          pillClass: 'bg-[#2A2418] border-[#4A3D22] text-[#F59E0B]',
          impact: blockchainReason || 'Exhibit registration, SHA-256 hashing, custody transfers, doctor assignments, and examinations still save to PostgreSQL. On-chain anchoring and live Ganache verification are paused while the node is offline.',
        }
      : {
          label: 'All systems normal',
          dotClass: 'bg-[#10B981]',
          pillClass: 'bg-[#0E1E17] border-[#10B981]/35 text-[#34D399]',
          impact: blockchainReason || 'Key management and blockchain anchoring services are operating normally.',
        };

    return (
      <div className="min-h-screen bg-[#0b0b0d] text-[#F5F5F5] flex flex-col font-sans">
        {/* Top Bar (64px) */}
        <header className="fixed top-0 left-0 right-0 z-40 h-16 bg-[#151518] border-b border-[#2c2c31] flex items-center justify-between">
          {/* Brand Zone (matches 260px sidebar on lg+) */}
          <div className="h-full flex items-center gap-3 px-4 lg:w-[260px] lg:border-r lg:border-[#2c2c31] shrink-0">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden min-h-[44px] px-3.5 rounded-lg border border-[#2c2c31] text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542]"
            >
              Menu
            </button>
            <button
              type="button"
              onClick={() => onSelectNav(navItems[0]?.id || 'dashboard', navItems[0]?.path)}
              className="flex items-center gap-3 text-left min-h-[44px] focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] rounded-lg px-1 py-0.5"
            >
              <CiphoraLogo className="w-8 h-8 shrink-0" />
              <div className="flex flex-col min-w-0">
                <span className="text-base font-extrabold tracking-wider text-[#F5F5F5] truncate">CIPHORA</span>
                <span className="text-[9px] font-bold tracking-[0.22em] text-[#f5c542] uppercase -mt-0.5 truncate">
                  Every Trace Matters
                </span>
              </div>
            </button>
          </div>

          {/* Right Controls: KMS, Blockchain, Notifications & User */}
          <div className="px-4 md:px-6 flex items-center gap-2.5 md:gap-3 ml-auto">
            {/* KMS Indicator */}
            <div
              className="hidden sm:inline-flex min-h-[44px] px-3 rounded-lg bg-[#151518] border border-[#2c2c31] items-center gap-2 text-xs font-medium whitespace-nowrap"
              title={kmsOnline ? 'Sovereign KMS is healthy' : 'Key management service unavailable'}
            >
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  isChecking
                    ? 'bg-[#a8a8b0] animate-pulse'
                    : kmsOnline
                    ? 'bg-[#10B981]'
                    : 'bg-[#E5484D]'
                }`}
              />
              <span className="text-[#a8a8b0]">KMS:</span>
              <span className="text-[#F5F5F5] font-semibold">
                {kmsStatus === 'checking' || kmsStatus === 'loading'
                  ? 'Checking'
                  : kmsOnline
                  ? 'Online'
                  : 'Offline'}
              </span>
            </div>

            {/* Blockchain Indicator + Offline Impact Popover */}
            <div className="relative" ref={statusRef}>
              <button
                type="button"
                aria-expanded={statusOpen}
                aria-haspopup="dialog"
                onClick={() => {
                  setStatusOpen((prev) => !prev);
                  setNotifOpen(false);
                  setProfileOpen(false);
                }}
                className="min-h-[44px] px-3 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-xs font-medium inline-flex items-center gap-2 whitespace-nowrap transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
              >
                <span
                  className={`w-2 h-2 rounded-full shrink-0 ${
                    isChecking
                      ? 'bg-[#a8a8b0] animate-pulse'
                      : bcOnline
                      ? 'bg-[#10B981]'
                      : 'bg-[#F59E0B]'
                  }`}
                />
                <span className="text-[#a8a8b0]">Blockchain:</span>
                <span className={`font-semibold ${bcOnline ? 'text-[#F5F5F5]' : isChecking ? 'text-[#a8a8b0]' : 'text-[#F59E0B]'}`}>
                  {blockchainStatus === 'checking' || blockchainStatus === 'loading'
                    ? 'Checking'
                    : bcOnline
                    ? 'Online'
                    : 'Offline'}
                </span>
              </button>

              {statusOpen && (
                <div
                  role="dialog"
                  aria-label="System and blockchain status details"
                  className="absolute right-0 mt-2 w-80 sm:w-96 rounded-xl bg-[#151518] border border-[#2c2c31] shadow-2xl p-4 z-50 space-y-3"
                >
                  <div className="flex items-center justify-between pb-2.5 border-b border-[#2c2c31]">
                    <span className="text-sm font-semibold text-[#F5F5F5]">Service Status</span>
                    <span className="text-[11px] text-[#a8a8b0]">{formatRelativeChecked(lastStatusCheckAt)}</span>
                  </div>

                  <div className="space-y-2 text-xs">
                    <div className="flex items-center justify-between py-1">
                      <span className="text-[#a8a8b0]">Key Management (KMS)</span>
                      <span className={`font-semibold ${kmsOnline ? 'text-[#10B981]' : 'text-[#E5484D]'}`}>
                        {kmsOnline ? 'Online' : 'Offline'}
                      </span>
                    </div>
                    <div className="flex items-center justify-between py-1">
                      <span className="text-[#a8a8b0]">Blockchain Anchoring</span>
                      <span className={`font-semibold ${bcOnline ? 'text-[#10B981]' : 'text-[#F59E0B]'}`}>
                        {bcOnline ? 'Online' : 'Offline'}
                      </span>
                    </div>
                  </div>

                  <div className="pt-2.5 border-t border-[#2c2c31] space-y-1.5 text-xs">
                    <p className="font-semibold text-[#F5F5F5]">
                      {bcOnline ? 'Operational status' : 'Impact while Blockchain is offline'}
                    </p>
                    <p className="text-[#a8a8b0] leading-relaxed">
                      {statusSummary.impact}
                    </p>
                  </div>

                  <div className="flex items-center justify-end gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => setStatusOpen(false)}
                      className="min-h-[44px] px-4 rounded-lg border border-[#2c2c31] text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap"
                    >
                      Close
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setLastStatusCheckAt(Date.now());
                        if (onRetrySystemStatus) onRetrySystemStatus();
                        else if (onRefresh) onRefresh();
                      }}
                      className="min-h-[44px] px-4 rounded-lg bg-[#1E1E22] border border-[#2c2c31] text-xs font-medium text-[#F5F5F5] hover:bg-[#27272D] whitespace-nowrap"
                    >
                      Retry Check
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Notifications Bell Icon */}
            <div className="relative" ref={notifRef}>
              <button
                type="button"
                aria-label={unreadCount > 0 ? `Notifications (${unreadCount} unread)` : 'Notifications'}
                title="Notifications"
                aria-expanded={notifOpen}
                onClick={() => {
                  setNotifOpen((prev) => !prev);
                  setStatusOpen(false);
                  setProfileOpen(false);
                }}
                className="relative min-h-[44px] min-w-[44px] px-3 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] text-[#a8a8b0] hover:text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
              >
                <Bell className="w-[18px] h-[18px]" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-[#f5c542] text-[#1A1400] text-[10px] font-bold font-mono inline-flex items-center justify-center shadow">
                    {unreadCount > 99 ? '99+' : unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-[420px] rounded-xl bg-[#151518] border border-[#2c2c31] shadow-2xl p-4 z-50">
                  <div className="flex items-center justify-between pb-3 border-b border-[#2c2c31]">
                    <div className="flex items-center gap-2">
                      <h3 className="text-sm font-semibold text-[#F5F5F5]">Notifications</h3>
                      {unreadCount > 0 && (
                        <span className="text-[11px] text-[#a8a8b0] bg-[#1E1E22] px-2 py-0.5 rounded-full border border-[#2c2c31] font-mono">
                          {unreadCount} unread
                        </span>
                      )}
                    </div>
                    {unreadCount > 0 && (
                      <button
                        type="button"
                        onClick={handleMarkAllAsRead}
                        className="text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] underline"
                      >
                        Mark all read
                      </button>
                    )}
                  </div>

                  <div className="pt-2.5 pb-2 border-b border-[#343438]/60 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1 bg-[#101012] p-0.5 rounded-lg border border-[#343438]">
                      {(['all', 'unread', 'read'] as const).map((tab) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setNotifTab(tab)}
                          className={`px-2.5 py-1 rounded text-xs capitalize transition-colors ${
                            notifTab === tab
                              ? 'bg-[#222225] text-[#F5F5F5] font-semibold'
                              : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                          }`}
                        >
                          {tab}
                        </button>
                      ))}
                    </div>

                    <select
                      value={notifCategory}
                      onChange={(e) => setNotifCategory(e.target.value)}
                      aria-label="Filter notifications by category"
                      className="text-xs bg-[#101012] border border-[#343438] text-[#F5F5F5] rounded-lg px-2.5 py-1 h-8"
                    >
                      <option value="ALL">All categories</option>
                      <option value="User Management">User management</option>
                      <option value="Case Management">Case management</option>
                      <option value="Evidence Management">Evidence management</option>
                      <option value="Custody Transfers">Custody transfers</option>
                      <option value="Custody Recovery">Custody recovery</option>
                      <option value="Court & Forensic">Court and forensic</option>
                    </select>
                  </div>

                  <div className="divide-y divide-[#343438]/50 max-h-80 overflow-y-auto custom-scrollbar mt-1">
                    {notifLoading ? (
                      <div className="py-8 text-center text-xs text-[#8A8A92]">Loading notifications...</div>
                    ) : notifications.length === 0 ? (
                      <div className="py-8 text-center text-xs text-[#8A8A92]">No notifications found.</div>
                    ) : (
                      notifications.map((n) => (
                        <div
                          key={n.id}
                          onClick={() => handleNotificationClick(n)}
                          className={`py-3 px-2 rounded-lg transition-colors cursor-pointer ${
                            !n.is_read ? 'bg-[#222225]/60 hover:bg-[#222225]' : 'hover:bg-[#222225]/40'
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <p className="text-xs font-semibold text-[#F5F5F5] truncate">{n.title}</p>
                            <span className="text-[11px] text-[#77726A] shrink-0 font-mono">{n.relative_time}</span>
                          </div>
                          <p className="text-xs text-[#A3A3A3] mt-1 line-clamp-2 leading-relaxed">{n.message}</p>
                          <div className="mt-2 flex items-center justify-between text-[11px] text-[#8A8A92]">
                            <span>{n.sender_name || 'System'}</span>
                            <div className="flex items-center gap-3">
                              {!n.is_read && (
                                <button
                                  type="button"
                                  onClick={(e) => handleMarkAsRead(e, n.id)}
                                  className="text-[#CFC9BB] hover:text-[#F5F5F5] underline"
                                >
                                  Mark read
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={(e) => handleDeleteNotification(e, n.id)}
                                className="text-[#A3A3A3] hover:text-[#E5484D] underline"
                              >
                                Dismiss
                              </button>
                            </div>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* User Menu (initial avatar, name, role, chevron) */}
            <div className="relative" ref={profileRef}>
              <button
                type="button"
                aria-expanded={profileOpen}
                onClick={() => {
                  setProfileOpen((prev) => !prev);
                  setStatusOpen(false);
                  setNotifOpen(false);
                }}
                className="min-h-[44px] px-3 rounded-lg border border-[#2c2c31] bg-[#151518] hover:bg-[#1E1E22] inline-flex items-center gap-2 whitespace-nowrap focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2"
              >
                <span className="w-6 h-6 rounded-full bg-[#1E1E22] border border-[#2c2c31] text-[#F5F5F5] text-xs font-bold inline-flex items-center justify-center shrink-0">
                  {username ? username.charAt(0).toUpperCase() : 'U'}
                </span>
                <span className="hidden md:inline-flex items-center gap-1.5 text-xs">
                  <span className="font-semibold text-[#F5F5F5] max-w-[140px] truncate">{username}</span>
                  <span className="text-[#a8a8b0]">·</span>
                  <span className="text-[#a8a8b0]">{getRoleDisplayName(role)}</span>
                </span>
                <ChevronDown className="w-3.5 h-3.5 text-[#a8a8b0] shrink-0" />
              </button>

              {profileOpen && (
                <div className="absolute right-0 mt-2 w-60 rounded-xl bg-[#151518] border border-[#2c2c31] shadow-2xl p-2 z-50">
                  <div className="px-3 py-2.5 border-b border-[#2c2c31]">
                    <p className="text-xs font-semibold text-[#F5F5F5] truncate">{username}</p>
                    <p className="text-[11px] text-[#a8a8b0] mt-0.5">{getRoleDisplayName(role)}</p>
                  </div>
                  <div className="py-1.5 space-y-0.5">
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        setPwError('');
                        setPwSuccess('');
                        setPwCurrent('');
                        setPwNew('');
                        setPwConfirm('');
                        setPwModalOpen(true);
                      }}
                      className="w-full min-h-[44px] text-left px-3 py-2 text-xs text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] rounded-lg"
                    >
                      Change password
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setProfileOpen(false);
                        navigate('/verify-exhibit');
                      }}
                      className="w-full min-h-[44px] text-left px-3 py-2 text-xs text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] rounded-lg"
                    >
                      Public verification portal
                    </button>
                  </div>
                  <div className="pt-1.5 border-t border-[#2c2c31]">
                    <button
                      type="button"
                      onClick={handleLogout}
                      className="w-full min-h-[44px] text-left px-3 py-2 text-xs font-semibold text-[#E5484D] hover:bg-[#1C1011] rounded-lg"
                    >
                      Sign out
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Sidebar (fixed 260px on desktop below top bar, off-canvas drawer below 1024px) */}
        <Sidebar
          navItems={navItems}
          activeId={activeNavId}
          onSelectNav={onSelectNav}
          role={role}
          username={username}
          collapsed={false}
          onToggleCollapse={() => {}}
          mobileOpen={mobileOpen}
          onCloseMobile={() => setMobileOpen(false)}
          polishedShell
          onLogout={handleLogout}
        />

        {/* Main Content */}
        <main className="flex-1 min-w-0 pt-16 lg:pl-[260px]">
          <div className="max-w-[1680px] w-full mx-auto px-4 md:px-6 py-6 space-y-6">
            {children}
          </div>
        </main>

        {/* Password Change Modal (icon-free) */}
        {pwModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80" role="dialog" aria-modal="true">
            <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-xl shadow-2xl">
              <div className="flex items-center justify-between border-b border-[#343438] pb-3">
                <h3 className="text-sm font-semibold text-[#F5F5F5]">Change account password</h3>
                <button
                  type="button"
                  onClick={() => setPwModalOpen(false)}
                  className="h-8 px-2.5 rounded-lg border border-[#333333] text-xs text-[#CFC9BB] hover:text-[#F5F5F5]"
                >
                  Close
                </button>
              </div>
              {pwError && (
                <div className="p-2.5 rounded-lg bg-[#1C1011] border border-[#E5484D]/40 text-xs text-[#E5484D]">{pwError}</div>
              )}
              {pwSuccess && (
                <div className="p-2.5 rounded-lg bg-[#26231D] border border-[#3E3829] text-xs text-[#E8DCC0]">{pwSuccess}</div>
              )}
              <form onSubmit={handlePasswordChangeSubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Current password</label>
                  <input
                    type="password"
                    value={pwCurrent}
                    onChange={(e) => setPwCurrent(e.target.value)}
                    placeholder="Enter current password"
                    className="input-field text-xs w-full"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">New password</label>
                  <input
                    type="password"
                    value={pwNew}
                    onChange={(e) => setPwNew(e.target.value)}
                    placeholder="Enter new password"
                    className="input-field text-xs w-full"
                    required
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Confirm new password</label>
                  <input
                    type="password"
                    value={pwConfirm}
                    onChange={(e) => setPwConfirm(e.target.value)}
                    placeholder="Re-enter new password"
                    className="input-field text-xs w-full"
                    required
                  />
                </div>
                <PasswordStrengthGuide password={pwNew} confirmPassword={pwConfirm} showConfirmCheck />
                <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#343438]">
                  <button type="button" onClick={() => setPwModalOpen(false)} className="btn-dark text-xs h-9 px-4">
                    Cancel
                  </button>
                  <button type="submit" disabled={pwLoading} className="btn-yellow text-xs h-9 px-4">
                    {pwLoading ? 'Updating...' : 'Update password'}
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
      </div>
    );
  }

  const mainPadding = collapsed ? 'lg:pl-20' : 'lg:pl-64';

  return (
    <div className="min-h-screen bg-[#0B0B0D] text-[#F5F5F5] flex flex-col font-sans">
      {/* Sidebar */}
      <Sidebar
        navItems={navItems}
        activeId={activeNavId}
        onSelectNav={onSelectNav}
        role={role}
        username={username}
        collapsed={collapsed}
        onToggleCollapse={() => setCollapsed(!collapsed)}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      {/* Main Content Area */}
      <div className={`flex-1 min-w-0 flex flex-col transition-all duration-300 ease-in-out ${mainPadding}`}>
        {/* Top Navigation Bar matching reference image */}
        <header className="sticky top-0 z-30 h-16 bg-[#151517] border-b border-[#343438] px-4 md:px-6 flex items-center justify-between">
          {/* Left: Mobile Toggle & Page Title */}
          <div className="flex items-center gap-3 md:gap-4 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="p-2 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="w-5 h-5" />
            </button>

            <div className="min-w-0">
              <h1 className="text-base md:text-lg font-bold text-[#F5F5F5] truncate leading-tight">
                {title}
              </h1>
              <p className="text-xs text-[#A3A3A3] truncate leading-tight hidden sm:block">
                {subtitle}
              </p>
            </div>
          </div>

          {/* Right: Actions, Statuses, Notifications & Profile */}
          <div className="flex items-center gap-2.5 md:gap-3.5">
            {/* Live System Health Chips */}
            <div className="hidden xl:flex items-center gap-2">
              <div className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#19191C] border border-[#343438] text-[11px] font-semibold text-[#A3A3A3]">
                <span className={`w-2 h-2 rounded-full ${
                  kmsStatus === 'HEALTHY'
                    ? 'bg-[#10B981]'
                    : kmsStatus === 'checking' || kmsStatus === 'loading'
                      ? 'bg-[#8A8A92] animate-pulse'
                      : 'bg-[#F59E0B]'
                }`} />
                <span>
                  KMS:{' '}
                  <strong className="text-[#F5F5F5]">
                    {kmsStatus === 'HEALTHY'
                      ? 'Online'
                      : kmsStatus === 'checking' || kmsStatus === 'loading'
                        ? 'Checking...'
                        : kmsStatus}
                  </strong>
                </span>
              </div>

              <button
                type="button"
                onClick={() => {
                  if (onRetrySystemStatus) onRetrySystemStatus();
                  else if (onRefresh) onRefresh();
                }}
                className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[#19191C] border border-[#343438] hover:border-[#F5C542]/50 text-[11px] font-semibold text-[#A3A3A3] transition-colors cursor-pointer"
                title={
                  blockchainStatus === 'checking' || blockchainStatus === 'loading'
                    ? 'Checking optional blockchain anchor connectivity...'
                    : blockchainReason || (blockchainStatus === 'online' ? 'Blockchain node & contract healthy' : 'Optional blockchain node offline or unavailable')
                }
              >
                <span className={`w-2 h-2 rounded-full ${
                  blockchainStatus === 'online'
                    ? 'bg-[#10B981]'
                    : blockchainStatus === 'checking' || blockchainStatus === 'loading'
                      ? 'bg-[#8A8A92] animate-pulse'
                      : 'bg-[#EF4444]'
                }`} />
                <span>
                  Blockchain:{' '}
                  <strong className="text-[#F5F5F5]">
                    {blockchainStatus === 'online'
                      ? 'Online'
                      : blockchainStatus === 'checking' || blockchainStatus === 'loading'
                        ? 'Checking...'
                        : 'Offline'}
                  </strong>
                </span>
              </button>
            </div>

            {/* Refresh Button if provided */}
            {onRefresh && (
              <button
                onClick={onRefresh}
                title="Refresh Dashboard Data"
                className="p-2 rounded-lg bg-[#19191C] hover:bg-[#222225] border border-[#343438] text-[#A3A3A3] hover:text-[#F5F5F5] transition-colors"
              >
                <RefreshCw className={`w-4 h-4 ${refreshing ? 'animate-spin text-[#F5C542]' : ''}`} />
              </button>
            )}

            {/* Notifications Popover */}
            <div className="relative" ref={notifRef}>
              <button
                onClick={() => setNotifOpen(!notifOpen)}
                className="p-2 rounded-lg bg-[#19191C] hover:bg-[#222225] border border-[#343438] text-[#A3A3A3] hover:text-[#F5F5F5] transition-colors relative"
                aria-label="View notifications"
                title="System Notifications"
              >
                <Bell className="w-4 h-4" />
                {unreadCount > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-[#F5C542] text-black font-bold text-[10px] flex items-center justify-center shadow-lg ring-2 ring-[#151517]">
                    {unreadCount > 99 ? '99+' : unreadCount}
                  </span>
                )}
              </button>

              {notifOpen && (
                <div className="absolute right-0 mt-2 w-80 sm:w-[440px] rounded-xl bg-[#19191C] border border-[#343438] shadow-2xl p-4 z-50 animate-fade-in">
                  {/* Top Header */}
                  <div className="flex items-center justify-between pb-3 border-b border-[#343438]">
                    <div className="flex items-center gap-2">
                      <Bell className="w-4 h-4 text-[#F5C542]" />
                      <h3 className="text-sm font-bold text-[#F5F5F5]">System Notifications</h3>
                      {unreadCount > 0 && (
                        <span className="text-[10px] font-bold text-[#F5C542] bg-[#F5C542]/10 px-2 py-0.5 rounded-full border border-[#F5C542]/20 font-mono">
                          {unreadCount} Unread
                        </span>
                      )}
                    </div>
                    {unreadCount > 0 && (
                      <button
                        onClick={handleMarkAllAsRead}
                        className="text-[11px] font-semibold text-[#F5C542] hover:underline flex items-center gap-1"
                        title="Mark all notifications as read"
                      >
                        <CheckCheck className="w-3.5 h-3.5" />
                        <span>Mark all read</span>
                      </button>
                    )}
                  </div>

                  {/* Filters: Tabs + Category */}
                  <div className="pt-2.5 pb-2 border-b border-[#343438]/60 space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      {/* Tabs: ALL, UNREAD, READ */}
                      <div className="flex items-center gap-1 bg-[#101012] p-0.5 rounded-lg border border-[#343438]">
                        {(['all', 'unread', 'read'] as const).map(tab => (
                          <button
                            key={tab}
                            onClick={() => setNotifTab(tab)}
                            className={`px-2.5 py-1 rounded text-[11px] font-medium uppercase tracking-wider transition-all ${
                              notifTab === tab
                                ? 'bg-[#F5C542] text-black font-bold'
                                : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
                            }`}
                          >
                            {tab}
                          </button>
                        ))}
                      </div>

                      {/* Category selector */}
                      <select
                        value={notifCategory}
                        onChange={(e) => setNotifCategory(e.target.value)}
                        className="text-[11px] bg-[#101012] border border-[#343438] text-[#F5F5F5] rounded-lg px-2 py-1 focus:outline-none focus:border-[#F5C542]"
                      >
                        <option value="ALL">All Categories</option>
                        <option value="User Management">User Management</option>
                        <option value="Case Management">Case Management</option>
                        <option value="Evidence Management">Evidence Management</option>
                        <option value="Custody Transfers">Custody Transfers</option>
                        <option value="Custody Recovery">Custody Recovery</option>
                        <option value="Court & Forensic">Court & Forensic</option>
                      </select>
                    </div>
                  </div>

                  {/* Notification Items List */}
                  <div className="divide-y divide-[#343438]/50 max-h-80 overflow-y-auto custom-scrollbar mt-1">
                    {notifLoading ? (
                      <div className="py-8 text-center text-xs text-[#8A8A92]">
                        <Loader2 className="w-4 h-4 animate-spin mx-auto text-[#F5C542] mb-1.5" />
                        Loading notifications...
                      </div>
                    ) : notifications.length === 0 ? (
                      <div className="py-8 text-center text-xs text-[#8A8A92]">
                        No notifications found.
                      </div>
                    ) : (
                      notifications.map((n) => (
                        <div
                          key={n.id}
                          onClick={() => handleNotificationClick(n)}
                          className={`py-3 px-2 rounded-lg transition-colors group cursor-pointer ${
                            !n.is_read ? 'bg-[#F5C542]/[0.03] hover:bg-[#F5C542]/[0.07]' : 'hover:bg-[#222225]/40'
                          }`}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="flex items-center gap-1.5 min-w-0">
                              {!n.is_read && (
                                <span className="w-2 h-2 rounded-full bg-[#F5C542] shrink-0" />
                              )}
                              <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase tracking-wider border ${getCategoryBadgeClass(n.category)}`}>
                                {n.category || 'General'}
                              </span>
                              <p className="text-xs font-bold text-[#F5F5F5] truncate">
                                {n.title}
                              </p>
                            </div>
                            <span className="text-[10px] text-[#8A8A92] shrink-0 font-mono">
                              {n.relative_time}
                            </span>
                          </div>

                          <p className="text-xs text-[#A3A3A3] mt-1 line-clamp-2 leading-relaxed">
                            {n.message}
                          </p>

                          <div className="mt-2 flex items-center justify-between text-[10px] text-[#8A8A92]">
                            <span className="flex items-center gap-1">
                              <User className="w-3 h-3 text-[#A3A3A3]" />
                              <span>{n.sender_name || 'System'}</span>
                            </span>

                            <div className="flex items-center gap-1 opacity-80 group-hover:opacity-100 transition-opacity">
                              {!n.is_read && (
                                <button
                                  type="button"
                                  onClick={(e) => handleMarkAsRead(e, n.id)}
                                  className="p-1 rounded bg-[#222225] hover:bg-[#343438] text-[#A3A3A3] hover:text-[#F5C542] transition-colors"
                                  title="Mark as read"
                                >
                                  <Check className="w-3 h-3" />
                                </button>
                              )}
                              <button
                                type="button"
                                onClick={(e) => handleDeleteNotification(e, n.id)}
                                className="p-1 rounded bg-[#222225] hover:bg-[#343438] text-[#A3A3A3] hover:text-red-400 transition-colors"
                                title="Dismiss notification"
                              >
                                <Trash2 className="w-3 h-3" />
                              </button>
                            </div>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              )}
            </div>

            {/* User Profile Pill matching reference image */}
            <div className="relative" ref={profileRef}>
              <button
                onClick={() => setProfileOpen(!profileOpen)}
                className="flex items-center gap-2.5 px-3 py-1.5 rounded-xl bg-[#19191C] hover:bg-[#222225] border border-[#343438] transition-colors"
              >
                <div className="w-6 h-6 rounded-full bg-[#F5C542] text-black font-extrabold text-[11px] flex items-center justify-center">
                  {username ? username.charAt(0).toUpperCase() : 'U'}
                </div>
                <span className="text-xs font-semibold text-[#F5F5F5] hidden sm:inline-block">
                  {getRoleDisplayName(role)}
                </span>
                <ChevronDown className="w-3.5 h-3.5 text-[#A3A3A3]" />
              </button>

              {/* Working Profile Dropdown Menu */}
              {profileOpen && (
                <div className="absolute right-0 mt-2 w-64 rounded-xl bg-[#19191C] border border-[#343438] shadow-2xl p-3 z-50 animate-in fade-in zoom-in-95 duration-150">
                  <div className="p-2 pb-3 border-b border-[#343438]">
                    <p className="text-sm font-bold text-[#F5F5F5] truncate">{username}</p>
                    <div className="flex items-center gap-2 mt-1">
                      <span className="text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded bg-[#F5C542]/20 text-[#F5C542] border border-[#F5C542]/30">
                        {getRoleDisplayName(role)}
                      </span>
                      <span className="text-[11px] text-[#10B981] flex items-center gap-1 font-medium">
                        <Check className="w-3 h-3" /> Active
                      </span>
                    </div>
                  </div>

                  <div className="py-2 space-y-1">
                    <button
                      onClick={() => {
                        setProfileOpen(false);
                        setPwError('');
                        setPwSuccess('');
                        setPwCurrent('');
                        setPwNew('');
                        setPwConfirm('');
                        setPwModalOpen(true);
                      }}
                      className="w-full text-left px-2.5 py-1.5 text-xs text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] rounded-lg flex items-center gap-2 transition-colors"
                    >
                      <KeyRound className="w-3.5 h-3.5 text-[#F5C542]" />
                      <span>Change Password</span>
                    </button>

                    <button
                      onClick={() => { setProfileOpen(false); navigate('/verify-exhibit'); }}
                      className="w-full text-left px-2.5 py-1.5 text-xs text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] rounded-lg flex items-center justify-between transition-colors"
                    >
                      <span className="flex items-center gap-2">
                        <Shield className="w-3.5 h-3.5 text-[#F5C542]" /> Public Verification Portal
                      </span>
                      <ExternalLink className="w-3 h-3" />
                    </button>

                    <div className="px-2.5 py-1.5 text-[11px] text-[#8A8A92]">
                      Security: <strong className="text-[#F5F5F5]">JWT HS256 (Fail-Closed)</strong>
                    </div>
                  </div>

                  <div className="pt-2 border-t border-[#343438]">
                    <button
                      onClick={handleLogout}
                      className="w-full px-2.5 py-2 text-xs font-bold text-[#EF4444] hover:bg-[#EF4444]/15 hover:text-[#EF4444] rounded-lg flex items-center gap-2 transition-colors"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      Sign Out
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </header>

        {/* Dynamic Dashboard Body */}
        <main className="flex-1 min-w-0 p-4 md:p-6 lg:p-8 max-w-7xl w-full mx-auto space-y-6">
          {children}
        </main>
      </div>

      {/* Authenticated Account Password Change Modal */}
      {pwModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
          <div className="ciphora-card w-full max-w-md p-6 space-y-4 border border-[#343438] bg-[#19191C] rounded-2xl shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#343438] pb-3">
              <div className="flex items-center gap-2.5">
                <KeyRound className="w-4 h-4 text-[#F5C542]" />
                <h3 className="text-sm font-bold text-[#F5F5F5]">Change Account Password</h3>
              </div>
              <button
                type="button"
                onClick={() => setPwModalOpen(false)}
                className="p-1 text-[#8A8A92] hover:text-[#F5F5F5]"
                aria-label="Close"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {pwError && (
              <div className="p-2.5 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/30 text-xs text-[#EF4444] flex items-center gap-2">
                <AlertCircle className="w-4 h-4 shrink-0" />
                <span>{pwError}</span>
              </div>
            )}
            {pwSuccess && (
              <div className="p-2.5 rounded-lg bg-[var(--status-done-bg)] border border-[var(--status-done-border)] text-xs text-[var(--status-done-fg)] flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0 text-[#F5C542]" />
                <span>{pwSuccess}</span>
              </div>
            )}

            <form onSubmit={handlePasswordChangeSubmit} className="space-y-3.5">
              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Current Password *</label>
                <input
                  type="password"
                  value={pwCurrent}
                  onChange={(e) => setPwCurrent(e.target.value)}
                  placeholder="Enter current password"
                  className="input-field text-xs w-full"
                  required
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">New Password *</label>
                <input
                  type="password"
                  value={pwNew}
                  onChange={(e) => setPwNew(e.target.value)}
                  placeholder="Enter strong new password"
                  className="input-field text-xs w-full"
                  required
                />
              </div>

              <div>
                <label className="block text-xs font-semibold text-[#A3A3A3] mb-1">Confirm New Password *</label>
                <input
                  type="password"
                  value={pwConfirm}
                  onChange={(e) => setPwConfirm(e.target.value)}
                  placeholder="Re-enter new password"
                  className="input-field text-xs w-full"
                  required
                />
              </div>

              <PasswordStrengthGuide
                password={pwNew}
                confirmPassword={pwConfirm}
                showConfirmCheck
              />

              <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#343438]">
                <button
                  type="button"
                  onClick={() => setPwModalOpen(false)}
                  className="btn-dark text-xs h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={pwLoading}
                  className="btn-yellow text-xs h-9 px-4 flex items-center gap-1.5"
                >
                  {pwLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>Update Password</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
