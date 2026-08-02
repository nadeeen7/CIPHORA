import { motion } from 'framer-motion';

const NODE_COUNT = 12;

function BlockchainNode({ x, y, delay }: { x: string; y: string; delay: number }) {
  return (
    <motion.div
      style={{ left: x, top: y, position: 'absolute' }}
      initial={{ opacity: 0, scale: 0 }}
      animate={{ opacity: [0, 0.6, 0], scale: [0.5, 1, 0.5] }}
      transition={{ duration: 4, delay, repeat: Infinity, ease: 'easeInOut' }}
      className="w-2 h-2 bg-sky-500 rounded-full"
    >
      <div className="absolute inset-0 bg-sky-400 rounded-full animate-ping opacity-60" />
    </motion.div>
  );
}

const nodes = Array.from({ length: NODE_COUNT }, (_, i) => ({
  x: `${(i * 8.3) % 100}%`,
  y: `${(i * 17 + 10) % 90}%`,
  delay: i * 0.4,
}));

export default function AnimatedBackground() {
  return (
    <div className="fixed inset-0 z-[-1] overflow-hidden" style={{ background: '#050913' }}>
      {/* Dark gradient base */}
      <div className="absolute inset-0 bg-gradient-to-br from-[#050913] via-[#0a1628] to-[#050913]" />

      {/* Hexagonal grid pattern */}
      <div className="absolute inset-0 hex-pattern opacity-60" />

      {/* Digital grid */}
      <div
        className="absolute inset-0 opacity-20"
        style={{
          backgroundImage:
            'linear-gradient(rgba(14, 165, 233, 0.08) 1px, transparent 1px), linear-gradient(90deg, rgba(14, 165, 233, 0.08) 1px, transparent 1px)',
          backgroundSize: '50px 50px',
        }}
      />

      {/* Ambient glow - top left */}
      <motion.div
        animate={{ scale: [1, 1.2, 1], opacity: [0.15, 0.25, 0.15] }}
        transition={{ duration: 10, repeat: Infinity, ease: 'easeInOut' }}
        className="absolute -top-1/4 -left-1/4 w-[600px] h-[600px] rounded-full"
        style={{ background: 'radial-gradient(circle, rgba(14,165,233,0.2) 0%, transparent 70%)' }}
      />

      {/* Ambient glow - bottom right */}
      <motion.div
        animate={{ scale: [1, 1.3, 1], opacity: [0.1, 0.2, 0.1] }}
        transition={{ duration: 14, repeat: Infinity, ease: 'easeInOut', delay: 3 }}
        className="absolute -bottom-1/4 -right-1/4 w-[800px] h-[800px] rounded-full"
        style={{ background: 'radial-gradient(circle, rgba(34,211,238,0.15) 0%, transparent 70%)' }}
      />

      {/* Center subtle glow */}
      <motion.div
        animate={{ opacity: [0.05, 0.12, 0.05] }}
        transition={{ duration: 8, repeat: Infinity, ease: 'easeInOut', delay: 1.5 }}
        className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[400px] h-[400px] rounded-full"
        style={{ background: 'radial-gradient(circle, rgba(14,165,233,0.25) 0%, transparent 70%)' }}
      />

      {/* Blockchain nodes */}
      {nodes.map((node, i) => (
        <BlockchainNode key={i} {...node} />
      ))}

      {/* Scanline effect */}
      <motion.div
        animate={{ y: ['-100%', '200%'] }}
        transition={{ duration: 8, repeat: Infinity, ease: 'linear', delay: 2 }}
        className="absolute inset-x-0 h-px opacity-10"
        style={{ background: 'linear-gradient(90deg, transparent, rgba(14,165,233,0.8), transparent)' }}
      />

      {/* Vignette */}
      <div
        className="absolute inset-0"
        style={{
          background: 'radial-gradient(ellipse at center, transparent 40%, rgba(0,0,0,0.6) 100%)',
        }}
      />
    </div>
  );
}
