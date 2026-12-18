import React, { useState, useEffect, useRef } from 'react';
import { Search, X, Loader2 } from 'lucide-react';

interface SearchInputProps {
  value: string;
  onChange: (value: string) => void;
  onSearch?: (value: string) => void;
  placeholder?: string;
  debounceMs?: number;
  loading?: boolean;
  className?: string;
  disabled?: boolean;
  autoFocus?: boolean;
}

export const SearchInput: React.FC<SearchInputProps> = ({
  value,
  onChange,
  onSearch,
  placeholder = 'Search Exhibit ID (EV-0050), Title, FIR, Serial, SHA-256...',
  debounceMs = 300,
  loading = false,
  className = '',
  disabled = false,
  autoFocus = false
}) => {
  const [localValue, setLocalValue] = useState(value);
  const inputRef = useRef<HTMLInputElement>(null);
  const timerRef = useRef<any>(null);

  useEffect(() => {
    setLocalValue(value);
  }, [value]);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = e.target.value;
    setLocalValue(val);
    onChange(val);

    if (timerRef.current) {
      clearTimeout(timerRef.current);
    }

    if (onSearch) {
      timerRef.current = setTimeout(() => {
        onSearch(val);
      }, debounceMs);
    }
  };

  const handleClear = () => {
    setLocalValue('');
    onChange('');
    if (onSearch) onSearch('');
    inputRef.current?.focus();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      handleClear();
    } else if (e.key === 'Enter' && onSearch) {
      if (timerRef.current) clearTimeout(timerRef.current);
      onSearch(localValue);
    }
  };

  return (
    <div className={`relative flex items-center w-full ${className}`}>
      {/* Centered Left Search Icon with guaranteed absolute positioning and clearance */}
      <div className="absolute left-3.5 top-1/2 -translate-y-1/2 flex items-center justify-center pointer-events-none text-[#8A8A92] z-10">
        {loading ? (
          <Loader2 className="w-4 h-4 animate-spin text-[#F5C542]" />
        ) : (
          <Search className="w-4 h-4" />
        )}
      </div>

      {/* Input element with style={{ paddingLeft: '2.75rem', paddingRight: '2.5rem' }} to completely prevent icon overlap */}
      <input
        ref={inputRef}
        type="text"
        value={localValue}
        onChange={handleChange}
        onKeyDown={handleKeyDown}
        placeholder={placeholder}
        disabled={disabled}
        autoFocus={autoFocus}
        style={{ paddingLeft: '2.75rem', paddingRight: '2.5rem' }}
        className="w-full h-10 text-xs rounded-xl bg-[#101012] border border-[#343438] text-[#F5F5F5] placeholder-[#71717A] focus:outline-none focus:border-[#F5C542] focus:ring-1 focus:ring-[#F5C542] transition-colors disabled:opacity-50 pl-11 pr-10"
      />

      {/* Right Clear Button */}
      {localValue && !disabled && (
        <button
          type="button"
          onClick={handleClear}
          aria-label="Clear search"
          className="absolute right-3 top-1/2 -translate-y-1/2 p-1 rounded-full text-[#8A8A92] hover:text-[#F5F5F5] hover:bg-[#222225] transition-colors z-10"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
};

export default SearchInput;
