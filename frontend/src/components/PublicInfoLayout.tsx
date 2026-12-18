import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { CiphoraLogo } from './BrandGraphics';
import { useVerifiedAdminSession } from '../hooks/useVerifiedAdminSession';

export type PublicNavKey = 'verify' | 'about' | 'help' | 'privacy' | 'terms';

interface PublicInfoLayoutProps {
  activePage: PublicNavKey;
  showBackLink?: boolean;
  showVerifyCallout?: boolean;
  children: ReactNode;
}

export function VerificationCallout() {
  return (
    <section
      aria-label="Immediate dossier verification"
      className="w-full p-6 sm:p-8 rounded-[16px] bg-[#111113] border border-[#232329]"
    >
      <div className="grid grid-cols-1 min-[720px]:grid-cols-[minmax(0,1fr)_auto] items-center gap-6">
        <div className="min-w-0">
          <h2 className="text-base font-bold text-[#F5F5F5]">
            Need immediate dossier verification?
          </h2>
          <p className="text-[13.5px] text-[#A3A3A3] mt-1.5 max-w-[60ch] leading-relaxed">
            Audit any issued court dossier, QR token, or signed PDF exhibit directly without signing in.
          </p>
        </div>

        <div className="flex flex-col min-[720px]:flex-row items-center min-[720px]:justify-end gap-4 shrink-0">
          <Link
            to="/verify-exhibit"
            className="w-full min-[720px]:w-auto h-11 px-5 rounded-[10px] bg-[var(--gold)] hover:bg-[#FFD84D] text-[var(--gold-ink)] text-[13.5px] font-semibold inline-flex items-center justify-center whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#FFD84D]"
          >
            Verify evidence
          </Link>
          <Link
            to="/login"
            className="h-11 px-2 inline-flex items-center justify-center text-[13.5px] font-medium text-[#A3A3A3] hover:text-[#F5F5F5] hover:underline underline-offset-4 whitespace-nowrap transition-colors rounded-[6px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
          >
            Back to sign in
          </Link>
        </div>
      </div>
    </section>
  );
}

export default function PublicInfoLayout({
  activePage,
  showBackLink = true,
  showVerifyCallout = true,
  children,
}: PublicInfoLayoutProps) {
  const { isVerifiedAdmin, navigateToAdminDashboard } = useVerifiedAdminSession();

  return (
    <div className="min-h-screen bg-[#0B0B0D] text-[#F5F5F5] flex flex-col font-sans selection:bg-[#F5C542]/30">
      {/* Header aligned to identical 1200px container as page content */}
      <header className="h-16 bg-[#151517] border-b border-[#232329] sticky top-0 z-30">
        <div className="max-w-[1200px] mx-auto w-full h-full px-4 md:px-6 lg:px-8 flex items-center justify-between gap-2 sm:gap-4">
          <Link to={isVerifiedAdmin ? '/admin/dashboard' : '/login'} className="flex items-center shrink-0 min-w-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] rounded-[6px]">
            <CiphoraLogo className="w-7 h-7 sm:w-8 sm:h-8" showText textClassName="text-sm sm:text-base" />
          </Link>

          <nav aria-label="Public navigation" className="flex items-center gap-2 sm:gap-6 text-[12.5px] sm:text-[13px] font-medium shrink-0">
            <Link
              to="/verify-exhibit"
              className={`transition-colors whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] rounded-[4px] ${
                activePage === 'verify' ? 'text-[#F5C542] font-semibold' : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
              }`}
            >
              Verify
            </Link>
            <Link
              to="/help"
              className={`transition-colors whitespace-nowrap ${
                isVerifiedAdmin ? 'hidden sm:inline' : ''
              } focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] rounded-[4px] ${
                activePage === 'help' ? 'text-[#F5C542] font-semibold' : 'text-[#A3A3A3] hover:text-[#F5F5F5]'
              }`}
            >
              Help
            </Link>
            {isVerifiedAdmin ? (
              <button
                type="button"
                onClick={navigateToAdminDashboard}
                data-testid="back-to-admin-dashboard"
                className="h-9 px-2.5 sm:px-3.5 rounded-[8px] bg-[#1F1B14] border border-[#6B5820] hover:border-[#F5C542] text-[12px] sm:text-[13px] font-semibold text-[#F5C542] hover:text-[#FFD84D] inline-flex items-center justify-center whitespace-nowrap transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
              >
                ← Back to Admin Dashboard
              </button>
            ) : (
              <Link
                to="/login"
                className="h-9 px-2.5 sm:px-4 rounded-[8px] bg-[#1E1E22] border border-[#2E2E36] hover:border-[#F5C542]/60 text-[12.5px] sm:text-[13px] font-semibold text-[#F5F5F5] inline-flex items-center justify-center whitespace-nowrap transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
              >
                Sign in
              </Link>
            )}
          </nav>
        </div>
      </header>

      {/* Main Content Container (max-w-1200px, aligned with header logo and nav) */}
      <main className="flex-1 max-w-[1200px] mx-auto w-full px-4 md:px-6 lg:px-8 pt-8 pb-12">
        {showBackLink && !isVerifiedAdmin && (
          <div className="mb-6">
            <Link
              to="/login"
              className="inline-block text-[14px] font-medium text-[#8E8E98] hover:text-[#F5F5F5] hover:underline underline-offset-4 transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
            >
              Back to sign in
            </Link>
          </div>
        )}

        <div className="space-y-10">
          {children}
          {showVerifyCallout && <VerificationCallout />}
        </div>
      </main>

      {/* Footer aligned to identical 1200px container */}
      <footer className="mt-auto">
        <div className="max-w-[1200px] mx-auto w-full px-4 md:px-6 lg:px-8">
          <div className="border-t border-[#232329] min-h-[64px] py-3 flex flex-col sm:flex-row items-center justify-between gap-2.5 text-[12px] text-[#9A9AA4]">
            <div>
              <span>&copy; 2026 CIPHORA</span>
            </div>
            <nav aria-label="Footer navigation" className="flex flex-wrap items-center justify-center gap-6">
              <Link
                to="/privacy"
                className={`no-underline hover:underline underline-offset-4 transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] ${
                  activePage === 'privacy' ? 'text-[#F5C542]' : 'text-[#9A9AA4] hover:text-[#F5F5F5]'
                }`}
              >
                Privacy
              </Link>
              <Link
                to="/terms"
                className={`no-underline hover:underline underline-offset-4 transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] ${
                  activePage === 'terms' ? 'text-[#F5C542]' : 'text-[#9A9AA4] hover:text-[#F5F5F5]'
                }`}
              >
                Terms
              </Link>
              <Link
                to="/help"
                className={`no-underline hover:underline underline-offset-4 transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542] ${
                  activePage === 'help' ? 'text-[#F5C542]' : 'text-[#9A9AA4] hover:text-[#F5F5F5]'
                }`}
              >
                Help
              </Link>
              <Link
                to="/admin/login"
                className="text-[#9A9AA4] no-underline hover:underline underline-offset-4 hover:text-[#F5F5F5] transition-colors rounded-[4px] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#F5C542]"
              >
                Administrator access
              </Link>
            </nav>
          </div>
        </div>
      </footer>
    </div>
  );
}
