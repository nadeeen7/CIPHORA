/**
 * Original Yellow Fingerprint Logo matching the official reference image:
 * Features 4 golden corner brackets, concentric biometric arches,
 * vertical ridge descenders, and a bright horizontal laser scanline.
 */
export function CiphoraFingerprintLogo({ className = 'w-12 h-12', showText = false, textClassName = '' }: { className?: string; showText?: boolean; textClassName?: string }) {
  return (
    <div className="flex items-center gap-3 select-none">
      <svg
        viewBox="0 0 100 100"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={className}
      >
        <defs>
          <filter id="laserGlow" x="-20%" y="-50%" width="140%" height="200%">
            <feGaussianBlur stdDeviation="2.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* 4 Golden Corner Brackets */}
        <g stroke="#F5C542" strokeWidth="4.5" strokeLinecap="round" strokeLinejoin="round">
          {/* Top-Left */}
          <path d="M12 28 V16 C12 13.8 13.8 12 16 12 H28" />
          {/* Top-Right */}
          <path d="M72 12 H84 C86.2 12 88 13.8 88 16 V28" />
          {/* Bottom-Left */}
          <path d="M12 72 V84 C12 86.2 13.8 88 16 88 H28" />
          {/* Bottom-Right */}
          <path d="M72 88 H84 C86.2 88 88 86.2 88 84 V72" />
        </g>

        {/* Concentric Golden Fingerprint Arches */}
        <g stroke="#F5C542" strokeWidth="3.2" strokeLinecap="round">
          {/* Outer Arch */}
          <path d="M30 48 C30 35 38 25 50 25 C62 25 70 35 70 48" />
          {/* Middle Arch */}
          <path d="M37 48 C37 39 42 32 50 32 C58 32 63 39 63 48" />
          {/* Inner Arch */}
          <path d="M44 48 C44 44 46 39 50 39 C54 39 56 44 56 48" />
          {/* Center Loop Core */}
          <path d="M50 44 V48" />

          {/* Vertical Ridge Extensions Below Scanline */}
          <line x1="37" y1="52" x2="37" y2="70" />
          <line x1="44" y1="52" x2="44" y2="75" />
          <line x1="50" y1="52" x2="50" y2="78" />
          <line x1="56" y1="52" x2="56" y2="75" />
          <line x1="63" y1="52" x2="63" y2="70" />
        </g>

        {/* Horizontal Laser Scanning Line */}
        <line
          x1="6"
          y1="50"
          x2="94"
          y2="50"
          stroke="#FFD84D"
          strokeWidth="3.5"
          strokeLinecap="round"
          filter="url(#laserGlow)"
        />
      </svg>

      {showText && (
        <div className="flex flex-col">
          <span className={`text-xl sm:text-2xl font-extrabold tracking-wider text-[#F5F5F5] font-sans ${textClassName}`}>
            CIPHORA
          </span>
          <span className="text-[9.5px] font-bold tracking-[0.25em] text-[#F5C542] uppercase -mt-0.5">
            EVERY TRACE MATTERS
          </span>
        </div>
      )}
    </div>
  );
}

export function CiphoraLogo({ className = 'w-8 h-8', showText = false, textClassName = '' }: { className?: string; showText?: boolean; textClassName?: string }) {
  // Delegate to official fingerprint bracket logo by default
  return <CiphoraFingerprintLogo className={className} showText={showText} textClassName={textClassName} />;
}

/**
 * Minimal, premium forensic visual for the login left-hand presentation.
 * Refined line-art fingerprint framed inside a subtle gold shield outline.
 */
export function FingerprintScannerGraphic({ className = 'w-32 h-32' }: { className?: string }) {
  return (
    <div className={`relative flex items-center justify-center ${className}`}>
      <svg
        viewBox="0 0 120 140"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="w-full h-full"
      >
        <defs>
          <linearGradient id="fpShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#FFD84D" stopOpacity="0.9" />
            <stop offset="100%" stopColor="#D4A72C" stopOpacity="0.6" />
          </linearGradient>
        </defs>

        {/* Subtle Shield Boundary Outline */}
        <path
          d="M60 10 L102 26 C102 68 80 104 60 122 C40 104 18 68 18 26 Z"
          fill="#101012"
          stroke="url(#fpShieldGrad)"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <path
          d="M60 18 L94 31 C94 65 76 96 60 110 C44 96 26 65 26 31 Z"
          fill="none"
          stroke="#F5C542"
          strokeWidth="1"
          strokeOpacity="0.25"
        />

        {/* Minimal Golden Fingerprint Line-Art */}
        <g stroke="#F5C542" strokeWidth="2.2" strokeLinecap="round">
          {/* Outer Ridge Loop */}
          <path
            d="M40 76 C40 50 48 38 60 38 C72 38 80 50 80 72"
            strokeOpacity="0.8"
          />
          {/* Middle Ridge Loop */}
          <path
            d="M46 84 C46 56 52 45 60 45 C68 45 74 56 74 80"
            strokeOpacity="0.95"
          />
          {/* Inner Ridge Loop */}
          <path
            d="M52 88 C52 64 55 52 60 52 C65 52 68 62 68 84"
            strokeOpacity="1"
          />
          {/* Center Trace Core */}
          <path
            d="M60 60 C60 72 60 86 60 92"
            strokeOpacity="1"
          />
          {/* Flanking biometric ridges */}
          <path
            d="M36 60 C36 46 44 32 60 32 C76 32 84 46 84 62"
            strokeOpacity="0.5"
          />
          <path
            d="M67 92 C67 96 65 100 62 102"
            strokeOpacity="0.7"
          />
          <path
            d="M53 94 C53 97 55 100 58 102"
            strokeOpacity="0.7"
          />
        </g>
      </svg>
    </div>
  );
}

export function GoldenWaveGraphic({ className = 'w-full h-12' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 800 120"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      preserveAspectRatio="none"
    >
      <defs>
        <linearGradient id="subtleWaveGrad" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stopColor="#D4A72C" stopOpacity="0" />
          <stop offset="50%" stopColor="#F5C542" stopOpacity="0.3" />
          <stop offset="100%" stopColor="#D4A72C" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path
        d="M0 90 C150 40 250 110 400 60 C550 10 650 90 800 50"
        stroke="url(#subtleWaveGrad)"
        strokeWidth="1.5"
      />
    </svg>
  );
}

/**
 * Subtle Yellow Dotted Wave Mesh matching the bottom visual in the reference design.
 */
export function YellowDottedWaveGraphic({ className = 'w-full h-24' }: { className?: string }) {
  const points1 = [
    [0, 110], [50, 105], [100, 95], [150, 80], [200, 65], [250, 50], [300, 42], [350, 38], [400, 40], [450, 46], [500, 56], [550, 70], [600, 85], [650, 98], [700, 105], [750, 110], [800, 112]
  ];
  const points2 = [
    [0, 115], [50, 110], [100, 102], [150, 90], [200, 75], [250, 60], [300, 50], [350, 45], [400, 48], [450, 55], [500, 68], [550, 82], [600, 95], [650, 105], [700, 112], [750, 116], [800, 118]
  ];
  const points3 = [
    [0, 120], [50, 116], [100, 108], [150, 98], [200, 85], [250, 72], [300, 62], [350, 56], [400, 58], [450, 65], [500, 78], [550, 92], [600, 104], [650, 112], [700, 118], [750, 120], [800, 120]
  ];

  return (
    <div className={`overflow-hidden select-none pointer-events-none ${className}`}>
      <svg
        viewBox="0 0 800 130"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="w-full h-full"
        preserveAspectRatio="none"
      >
        <defs>
          <linearGradient id="waveMeshGrad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#D4A72C" stopOpacity="0.05" />
            <stop offset="40%" stopColor="#FFD84D" stopOpacity="0.85" />
            <stop offset="70%" stopColor="#F5C542" stopOpacity="0.6" />
            <stop offset="100%" stopColor="#D4A72C" stopOpacity="0.05" />
          </linearGradient>
        </defs>

        {/* Continuous Flowing Curves */}
        <path
          d="M0 110 C200 60 300 35 450 50 C600 65 700 105 800 112"
          stroke="url(#waveMeshGrad)"
          strokeWidth="1.8"
          strokeDasharray="2 6"
        />
        <path
          d="M0 115 C200 70 300 45 450 58 C600 75 700 112 800 118"
          stroke="url(#waveMeshGrad)"
          strokeWidth="1.5"
          strokeDasharray="3 7"
          opacity="0.8"
        />
        <path
          d="M0 120 C200 80 300 55 450 68 C600 85 700 118 800 120"
          stroke="url(#waveMeshGrad)"
          strokeWidth="1.2"
          strokeDasharray="4 8"
          opacity="0.6"
        />

        {/* Luminous Particle Dots */}
        {points1.map(([x, y], idx) => (
          <circle key={`p1-${idx}`} cx={x} cy={y} r={idx % 2 === 0 ? 2 : 1.4} fill="#FFD84D" opacity={0.4 + (0.5 * Math.sin(idx))} />
        ))}
        {points2.map(([x, y], idx) => (
          <circle key={`p2-${idx}`} cx={x} cy={y} r={idx % 3 === 0 ? 2.2 : 1.2} fill="#F5C542" opacity={0.3 + (0.4 * Math.cos(idx))} />
        ))}
        {points3.map(([x, y], idx) => (
          <circle key={`p3-${idx}`} cx={x} cy={y} r={1.5} fill="#D4A72C" opacity={0.25} />
        ))}
      </svg>
    </div>
  );
}

/**
 * Minimal judicial cryptographic verification visual.
 * Replaces decorative 3D gavel with clean gold shield + verified document checkmark.
 */
export function JudicialVerificationGraphic({ className = 'w-48 h-48' }: { className?: string }) {
  return (
    <div className={`relative flex items-center justify-center ${className}`}>
      <svg
        viewBox="0 0 160 160"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="w-full h-full"
      >
        <defs>
          <linearGradient id="badgeShieldGrad" x1="0%" y1="0%" x2="100%" y2="100%">
            <stop offset="0%" stopColor="#FFD84D" />
            <stop offset="50%" stopColor="#F5C542" />
            <stop offset="100%" stopColor="#D4A72C" />
          </linearGradient>
        </defs>

        {/* Minimal Shield Outline */}
        <path
          d="M80 12 L132 30 C132 82 104 126 80 148 C56 126 28 82 28 30 Z"
          fill="#101012"
          stroke="url(#badgeShieldGrad)"
          strokeWidth="3"
          strokeLinejoin="round"
        />

        {/* Inset Line */}
        <path
          d="M80 24 L122 38 C122 80 98 116 80 134 C62 116 38 80 38 38 Z"
          fill="none"
          stroke="#F5C542"
          strokeWidth="1"
          strokeOpacity="0.3"
        />

        {/* Document Icon */}
        <rect
          x="58"
          y="46"
          width="44"
          height="58"
          rx="4"
          fill="#19191C"
          stroke="#F5C542"
          strokeWidth="2"
        />
        {/* Document lines */}
        <line x1="66" y1="58" x2="84" y2="58" stroke="#F5C542" strokeWidth="2" strokeLinecap="round" />
        <line x1="66" y1="68" x2="94" y2="68" stroke="#A3A3A3" strokeWidth="1.8" strokeLinecap="round" />
        <line x1="66" y1="76" x2="90" y2="76" stroke="#A3A3A3" strokeWidth="1.8" strokeLinecap="round" />

        {/* Verified Circular Checkmark Badge */}
        <circle cx="98" cy="98" r="16" fill="#10B981" />
        <path
          d="M91 98 L96 103 L106 93"
          stroke="#0B0B0D"
          strokeWidth="2.8"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </div>
  );
}

// Alias for backward compatibility if any legacy component imports Gavel3DGraphic
export const Gavel3DGraphic = JudicialVerificationGraphic;
