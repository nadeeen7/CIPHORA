import React from 'react';
import { Search } from 'lucide-react';

interface EmptyStateProps {
  icon?: React.ReactNode;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  className?: string;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  icon,
  title,
  description,
  actionLabel,
  onAction,
  className = ''
}) => {
  return (
    <div className={`text-center py-12 px-4 space-y-3 ${className}`}>
      <div className="w-12 h-12 mx-auto rounded-2xl bg-[#19191C] border border-[#343438] flex items-center justify-center text-[#8A8A92]">
        {icon || <Search className="w-6 h-6" />}
      </div>
      <div className="space-y-1 max-w-sm mx-auto">
        <h4 className="text-sm font-bold text-[#F5F5F5]">{title}</h4>
        <p className="text-xs text-[#8A8A92] leading-relaxed">{description}</p>
      </div>
      {actionLabel && onAction && (
        <div className="pt-2">
          <button
            type="button"
            onClick={onAction}
            className="btn-secondary text-xs h-8 px-3 inline-flex items-center gap-1.5"
          >
            <span>{actionLabel}</span>
          </button>
        </div>
      )}
    </div>
  );
};

export default EmptyState;

