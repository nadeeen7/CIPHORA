export default function AnimatedBackground() {
  return (
    <div className="fixed inset-0 z-[-1] overflow-hidden pointer-events-none select-none bg-[#0B0B0D]">
      {/* Subtle Dark Gold Radial Glow - Top Left */}
      <div
        className="absolute -top-40 -left-40 w-[600px] h-[600px] rounded-full opacity-15"
        style={{
          background: 'radial-gradient(circle, rgba(245, 197, 66, 0.15) 0%, rgba(11, 11, 13, 0) 70%)',
        }}
      />

      {/* Subtle Charcoal / Gold Glow - Bottom Right */}
      <div
        className="absolute -bottom-40 -right-40 w-[700px] h-[700px] rounded-full opacity-10"
        style={{
          background: 'radial-gradient(circle, rgba(212, 167, 44, 0.12) 0%, rgba(11, 11, 13, 0) 70%)',
        }}
      />

      {/* Micro-dot grid pattern for cybersecurity feel */}
      <div
        className="absolute inset-0 opacity-[0.035]"
        style={{
          backgroundImage: 'radial-gradient(#F5C542 1px, transparent 1px)',
          backgroundSize: '32px 32px',
        }}
      />
    </div>
  );
}
