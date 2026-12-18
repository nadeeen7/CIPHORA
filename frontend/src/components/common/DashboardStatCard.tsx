import React from 'react';

interface DashboardStatCardProps {
  title: string;
  value: number | string;
  icon: React.ReactNode;
  subtitle?: string;
  badge?: string;
  variant?: 'default' | 'gold' | 'emerald' | 'rose' | 'amber';
  onClick?: () => void;
  className?: string;
}

export const DashboardStatCard: React.FC<DashboardStatCardProps> = ({
  title,
  value,
  icon,
  subtitle,
  badge,
  variant = 'default',
  onClick,
  className = ''
}) => {
  let borderColor = 'border-[#343438]';
  let valueColor = 'text-[#F5F5F5]';
  let iconBg = 'bg-[#222225] text-[#F5C542] border-[#343438]';

  switch (variant) {
    case 'gold':
      borderColor = 'border-[#6B5820]';
      valueColor = 'text-[#F5C542]';
      iconBg = 'bg-[#F5C542]/10 text-[#F5C542] border-[#6B5820]';
      break;
    case 'emerald':
      borderColor = 'border-[#3E3829]';
      valueColor = 'text-[#E8DCC0]';
      iconBg = 'bg-[#26231D] text-[#E8DCC0] border-[#3E3829]';
      break;
    case 'rose':
      borderColor = 'border-[#E5484D]/40';
      valueColor = 'text-[#E5484D]';
      iconBg = 'bg-[#1C1011] text-[#E5484D] border-[#E5484D]/40';
      break;
    case 'amber':
      borderColor = 'border-[#3A3020]';
      valueColor = 'text-[#C9A86A]';
      iconBg = 'bg-[#1F1B14] text-[#C9A86A] border-[#3A3020]';
      break;
  }

  return (
    <div
      onClick={onClick}
      className={`ciphora-card p-4 sm:p-5 flex items-center justify-between border ${borderColor} transition-all duration-200 ${
        onClick ? 'cursor-pointer hover:border-[#F5C542]/50 hover:bg-[#1E1E22]' : ''
      } ${className}`}
    >
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <p className="text-xs font-semibold text-[#A3A3A3] uppercase tracking-wider">{title}</p>
          {badge && (
            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded bg-[#222225] text-[#A3A3A3] border border-[#343438]">
              {badge}
            </span>
          )}
        </div>
        <p className={`text-2xl sm:text-3xl font-extrabold font-mono ${valueColor}`}>
          {value}
        </p>
        {subtitle && <p className="text-[11px] text-[#8A8A92]">{subtitle}</p>}
      </div>

      <div className={`p-3 rounded-xl border ${iconBg} shrink-0`}>
        {icon}
      </div>
    </div>
  );
};

export default DashboardStatCard;

