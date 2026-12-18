import type { ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { clearAuthSession } from '../utils/auth';
import {
  LogOut, ChevronLeft, ChevronRight, X
} from 'lucide-react';
import { CiphoraLogo } from './BrandGraphics';

export interface NavItem {
  id: string;
  label: string;
  path?: string;
  icon: ReactNode;
  badge?: string | number;
  badgeColor?: 'yellow' | 'red' | 'green' | 'amber';
}

interface SidebarProps {
  navItems: NavItem[];
  activeId: string;
  onSelectNav: (id: string, path?: string) => void;
  role: string;
  username: string;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  polishedShell?: boolean;
  onLogout?: () => void | Promise<void>;
}

export default function Sidebar({
  navItems,
  activeId,
  onSelectNav,
  role,
  username,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  polishedShell = false,
  onLogout,
}: SidebarProps) {
  const navigate = useNavigate();

  const handleLogout = () => {
    onCloseMobile();
    if (onLogout) {
      void onLogout();
      return;
    }
    clearAuthSession();
    navigate(role === 'admin' ? '/admin/login' : '/user/login');
  };

  const getRoleDisplayName = (r: string) => {
    switch (r.toLowerCase()) {
      case 'admin': return 'System Admin';
      case 'police': return 'Police Officer';
      case 'hospital': return 'Hospital Admin';
      case 'lab': return 'Lab Technician';
      case 'doctor': return 'Medical Doctor';
      default: return r;
    }
  };

  if (polishedShell) {
    return (
      <>
        {mobileOpen && (
          <div
            className="fixed inset-0 bg-black/70 z-40 lg:hidden"
            onClick={onCloseMobile}
          />
        )}

        <aside
          aria-label="Primary navigation"
          className={`fixed left-0 top-0 lg:top-16 h-screen lg:h-[calc(100vh-4rem)] w-[260px] bg-[#151518] border-r border-[#2c2c31] z-50 lg:z-30 flex flex-col transition-transform duration-200 ease-out ${
            mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'
          }`}
        >
          {/* Mobile drawer top bar */}
          <div className="h-16 px-4 border-b border-[#2c2c31] flex items-center justify-between lg:hidden shrink-0">
            <div className="flex items-center gap-3">
              <CiphoraLogo className="w-7 h-7 shrink-0" />
              <div className="flex flex-col">
                <span className="text-sm font-extrabold tracking-wider text-[#F5F5F5]">CIPHORA</span>
                <span className="text-[9px] font-bold tracking-[0.2em] text-[#f5c542] uppercase -mt-0.5">
                  Every Trace Matters
                </span>
              </div>
            </div>
            <button
              type="button"
              onClick={onCloseMobile}
              className="min-h-[44px] px-3 rounded-lg border border-[#2c2c31] text-xs font-medium text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] whitespace-nowrap focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542]"
            >
              Close
            </button>
          </div>

          <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1 custom-scrollbar">
            {navItems.map((item) => {
              const isActive = activeId === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectNav(item.id, item.path);
                    onCloseMobile();
                  }}
                  aria-current={isActive ? 'page' : undefined}
                  className={`w-full min-h-[44px] px-4 rounded-lg text-[13.5px] flex items-center text-left transition-colors focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542] focus-visible:outline-offset-2 ${
                    isActive
                      ? 'border-l-[3px] border-[#f5c542] bg-[#f5c542]/10 text-[#f5c542] font-semibold'
                      : 'text-[#a8a8b0] hover:text-[#F5F5F5] hover:bg-[#1E1E22] font-medium'
                  }`}
                >
                  <span className="truncate flex-1">{item.label}</span>
                  {item.badge !== undefined && (
                    <span className="ml-2 text-[11px] font-mono px-2 py-0.5 rounded-full bg-[#1E1E22] text-[#a8a8b0] border border-[#2c2c31]">
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Pinned Bottom Account / Logout Area (matching Police Dashboard sidebar) */}
          <div className="flex-shrink-0 p-3 border-t border-[#2c2c31] bg-[#151518]">
            <div className={`flex items-center gap-2.5 p-2 rounded-xl bg-[#19191C] border border-[#2c2c31] ${collapsed ? 'justify-center' : ''}`}>
              {!collapsed && (
                <>
                  <div className="w-8 h-8 rounded-full bg-[#F5C542] text-black font-extrabold text-xs flex items-center justify-center flex-shrink-0 shadow-sm">
                    {username ? username.charAt(0).toUpperCase() : 'H'}
                  </div>
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-semibold text-[#F5F5F5] truncate leading-tight">
                      {username || 'Hospital Admin'}
                    </p>
                    <p className="text-[10px] font-medium text-[#F5C542] truncate leading-tight mt-0.5">
                      {getRoleDisplayName(role)}
                    </p>
                  </div>
                </>
              )}
              <button
                type="button"
                onClick={handleLogout}
                title="Logout"
                aria-label="Logout"
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium text-[#A3A3A3] hover:text-[#EF4444] hover:bg-[#222225] active:bg-[#1C1011] active:text-[#EF4444] transition-colors shrink-0 focus-visible:outline focus-visible:outline-2 focus-visible:outline-[#f5c542]"
              >
                <LogOut className="w-4 h-4 shrink-0" />
                {!collapsed && <span>Logout</span>}
              </button>
            </div>
          </div>
        </aside>
      </>
    );
  }

  const sidebarWidth = collapsed ? 'w-20' : 'w-64';

  return (
    <>
      {/* Mobile Drawer Backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 bg-black/70 backdrop-blur-sm z-40 lg:hidden"
          onClick={onCloseMobile}
        />
      )}

      {/* Main Sidebar Component */}
      <aside
        className={`fixed top-0 left-0 h-screen bg-[#101012] border-r border-[#343438] z-50 flex flex-col transition-all duration-300 ease-in-out
          ${sidebarWidth}
          ${mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0'}
        `}
      >
        {/* Pinned Top Logo Header */}
        <div className="flex-shrink-0 h-16 px-4 border-b border-[#343438] flex items-center justify-between">
          <div
            className="flex items-center gap-3 cursor-pointer overflow-hidden"
            onClick={() => onSelectNav(navItems[0]?.id || 'dashboard', navItems[0]?.path)}
          >
            <CiphoraLogo className="w-8 h-8 flex-shrink-0" />
            {!collapsed && (
              <div className="flex flex-col min-w-0">
                <span className="text-base font-extrabold tracking-wider text-[#F5F5F5] font-sans truncate">
                  CIPHORA
                </span>
                <span className="text-[9px] font-bold tracking-[0.22em] text-[#F5C542] uppercase -mt-0.5 truncate">
                  Every Trace Matters
                </span>
              </div>
            )}
          </div>

          {/* Close button for mobile */}
          <button
            onClick={onCloseMobile}
            className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#F5F5F5] hover:bg-[#222225] lg:hidden"
            aria-label="Close Sidebar"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Independently Scrollable Navigation Area */}
        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1 custom-scrollbar">
          {navItems.map((item) => {
            const isActive = activeId === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectNav(item.id, item.path);
                  onCloseMobile();
                }}
                title={collapsed ? item.label : undefined}
                className={`sidebar-nav-item group relative ${
                  isActive ? 'active' : ''
                } ${collapsed ? 'justify-center px-0' : ''}`}
              >
                <span className={`flex-shrink-0 ${isActive ? 'text-black' : 'text-[#A3A3A3] group-hover:text-[#F5F5F5]'}`}>
                  {item.icon}
                </span>

                {!collapsed && (
                  <span className="truncate flex-1 text-left">
                    {item.label}
                  </span>
                )}

                {!collapsed && item.badge !== undefined && (
                  <span
                    className={`ml-auto text-[10px] font-bold px-1.5 py-0.5 rounded-full ${
                      isActive
                        ? 'bg-black text-[#F5C542]'
                        : item.badgeColor === 'red'
                        ? 'bg-[#EF4444]/20 text-[#EF4444] border border-[#EF4444]/30'
                        : item.badgeColor === 'green'
                        ? 'bg-[#10B981]/20 text-[#10B981] border border-[#10B981]/30'
                        : 'bg-[#F5C542]/20 text-[#F5C542] border border-[#F5C542]/30'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Pinned Bottom Account / Logout Area */}
        <div className="flex-shrink-0 p-3 border-t border-[#343438] bg-[#101012]">
          <div className={`flex items-center gap-2.5 p-2 rounded-xl bg-[#19191C] border border-[#343438] ${collapsed ? 'justify-center' : ''}`}>
            {/* User initial avatar */}
            <div className="w-8 h-8 rounded-full bg-[#F5C542] text-black font-extrabold text-xs flex items-center justify-center flex-shrink-0 shadow-sm">
              {username ? username.charAt(0).toUpperCase() : 'U'}
            </div>

            {!collapsed && (
              <div className="min-w-0 flex-1">
                <p className="text-xs font-semibold text-[#F5F5F5] truncate leading-tight">
                  {username || 'Officer'}
                </p>
                <p className="text-[10px] font-medium text-[#F5C542] truncate leading-tight mt-0.5">
                  {getRoleDisplayName(role)}
                </p>
              </div>
            )}

            {!collapsed && (
              <button
                onClick={handleLogout}
                title="Sign Out"
                className="p-1.5 rounded-lg text-[#A3A3A3] hover:text-[#EF4444] hover:bg-[#222225] transition-colors"
              >
                <LogOut className="w-4 h-4" />
              </button>
            )}
          </div>

          {/* Desktop Collapse / Expand Toggle */}
          <div className="hidden lg:flex items-center justify-end mt-2">
            <button
              onClick={onToggleCollapse}
              className="w-full py-1 text-[11px] font-medium text-[#8A8A92] hover:text-[#F5F5F5] flex items-center justify-center gap-1 rounded hover:bg-[#222225] transition-colors"
            >
              {collapsed ? (
                <ChevronRight className="w-4 h-4" />
              ) : (
                <>
                  <ChevronLeft className="w-4 h-4" />
                  <span>Collapse Menu</span>
                </>
              )}
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
