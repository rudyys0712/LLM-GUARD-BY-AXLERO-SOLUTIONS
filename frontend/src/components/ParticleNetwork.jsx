import { useEffect, useRef } from "react";

/**
 * Signature Animated Particle Network Background
 *
 * - Floating particles with neon purple (#8B5CF6), electric cyan (#22D3EE),
 *   and subtle cobalt blue (#3B82F6) glow.
 * - Distance-attenuated connecting lines with gradient strokes.
 * - Depth layering (parallax scale, opacity, and gentle pointer drift).
 * - Automatically adapts density for mobile viewports and pauses when tab is hidden.
 * - Respects `prefers-reduced-motion: reduce` by rendering a static constellation.
 * - Fixed behind all UI elements with `pointer-events-none`.
 */
export default function ParticleNetwork() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;

    const ctx = canvas.getContext("2d", { alpha: true });
    if (!ctx) return undefined;

    const motionQuery = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reducedMotion = motionQuery.matches;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let particles = [];
    let animationId = null;
    let resizeTimeout = null;

    const pointer = { x: -9999, y: -9999, active: false };

    const PALETTE = [
      { r: 139, g: 92, b: 246 },  // Neon Purple
      { r: 34, g: 211, b: 238 },  // Electric Cyan
      { r: 59, g: 130, b: 246 },  // Cyber Blue
    ];

    const createParticles = () => {
      const isMobile = width < 768;
      const area = width * height;
      const baseCount = Math.round(area / (isMobile ? 28000 : 21000));
      const count = Math.max(isMobile ? 22 : 38, Math.min(baseCount, isMobile ? 38 : 78));

      particles = Array.from({ length: count }, (_, idx) => {
        const depth = 0.35 + Math.random() * 0.65; // 0.35 (far) -> 1.0 (near)
        const color = PALETTE[idx % PALETTE.length];
        const speedBase = (isMobile ? 0.16 : 0.24) * depth;
        const angle = Math.random() * Math.PI * 2;
        return {
          x: Math.random() * width,
          y: Math.random() * height,
          vx: Math.cos(angle) * speedBase,
          vy: Math.sin(angle) * speedBase,
          radius: (1.1 + Math.random() * 1.6) * depth,
          depth,
          color,
          alpha: 0.28 + depth * 0.45,
          pulsePhase: Math.random() * Math.PI * 2,
        };
      });
    };

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      createParticles();
    };

    const drawFrame = (time = 0) => {
      ctx.clearRect(0, 0, width, height);

      const isMobile = width < 768;
      const maxDist = isMobile ? 115 : 155;
      const maxDistSq = maxDist * maxDist;
      const pointerRadius = 170;
      const pointerRadiusSq = pointerRadius * pointerRadius;

      // Update positions (unless reduced motion)
      if (!reducedMotion) {
        for (let i = 0; i < particles.length; i += 1) {
          const p = particles[i];
          p.x += p.vx;
          p.y += p.vy;

          // Gentle pointer repulsion/drift without harsh snapping
          if (pointer.active) {
            const dx = p.x - pointer.x;
            const dy = p.y - pointer.y;
            const distSq = dx * dx + dy * dy;
            if (distSq > 1 && distSq < pointerRadiusSq) {
              const dist = Math.sqrt(distSq);
              const force = ((pointerRadius - dist) / pointerRadius) * 0.035 * p.depth;
              p.x += (dx / dist) * force * 6;
              p.y += (dy / dist) * force * 6;
            }
          }

          // Smooth wrap-around edges
          if (p.x < -24) p.x = width + 24;
          else if (p.x > width + 24) p.x = -24;

          if (p.y < -24) p.y = height + 24;
          else if (p.y > height + 24) p.y = -24;
        }
      }

      // Draw connecting lines between nearby particles
      ctx.lineWidth = 0.85;
      for (let i = 0; i < particles.length; i += 1) {
        const a = particles[i];
        for (let j = i + 1; j < particles.length; j += 1) {
          const b = particles[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const distSq = dx * dx + dy * dy;
          if (distSq >= maxDistSq) continue;

          const dist = Math.sqrt(distSq);
          const proximity = 1 - dist / maxDist;
          const depthFactor = (a.depth + b.depth) * 0.5;
          const lineAlpha = proximity * proximity * 0.28 * depthFactor;

          if (lineAlpha < 0.015) continue;

          const grad = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
          grad.addColorStop(0, `rgba(${a.color.r}, ${a.color.g}, ${a.color.b}, ${lineAlpha})`);
          grad.addColorStop(1, `rgba(${b.color.r}, ${b.color.g}, ${b.color.b}, ${lineAlpha})`);

          ctx.strokeStyle = grad;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }

      // Draw particles with soft glow halos
      for (let i = 0; i < particles.length; i += 1) {
        const p = particles[i];
        const pulse = reducedMotion
          ? 1
          : 0.82 + 0.18 * Math.sin(time * 0.0016 + p.pulsePhase);
        const alpha = p.alpha * pulse;
        const glowRadius = p.radius * (p.depth > 0.75 ? 5.2 : 3.8);

        const glow = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, glowRadius);
        glow.addColorStop(0, `rgba(${p.color.r}, ${p.color.g}, ${p.color.b}, ${alpha * 0.65})`);
        glow.addColorStop(0.45, `rgba(${p.color.r}, ${p.color.g}, ${p.color.b}, ${alpha * 0.18})`);
        glow.addColorStop(1, `rgba(${p.color.r}, ${p.color.g}, ${p.color.b}, 0)`);

        ctx.fillStyle = glow;
        ctx.beginPath();
        ctx.arc(p.x, p.y, glowRadius, 0, Math.PI * 2);
        ctx.fill();

        // Bright core
        ctx.fillStyle = `rgba(248, 250, 252, ${Math.min(1, alpha + 0.18)})`;
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.radius * 0.72, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    const tick = (time) => {
      drawFrame(time);
      if (!reducedMotion && !document.hidden) {
        animationId = window.requestAnimationFrame(tick);
      } else {
        animationId = null;
      }
    };

    const startLoop = () => {
      if (animationId !== null) window.cancelAnimationFrame(animationId);
      if (reducedMotion) {
        drawFrame(0);
      } else if (!document.hidden) {
        animationId = window.requestAnimationFrame(tick);
      }
    };

    const handleResize = () => {
      window.clearTimeout(resizeTimeout);
      resizeTimeout = window.setTimeout(() => {
        resize();
        if (reducedMotion) drawFrame(0);
      }, 120);
    };

    const handlePointerMove = (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
      pointer.active = true;
    };

    const handlePointerLeave = () => {
      pointer.active = false;
    };

    const handleVisibilityChange = () => {
      if (document.hidden) {
        if (animationId !== null) {
          window.cancelAnimationFrame(animationId);
          animationId = null;
        }
      } else {
        startLoop();
      }
    };

    const handleMotionChange = (e) => {
      reducedMotion = e.matches;
      startLoop();
    };

    resize();
    startLoop();

    window.addEventListener("resize", handleResize, { passive: true });
    window.addEventListener("pointermove", handlePointerMove, { passive: true });
    window.addEventListener("pointerleave", handlePointerLeave, { passive: true });
    document.addEventListener("visibilitychange", handleVisibilityChange);
    motionQuery.addEventListener("change", handleMotionChange);

    return () => {
      if (animationId !== null) window.cancelAnimationFrame(animationId);
      window.clearTimeout(resizeTimeout);
      window.removeEventListener("resize", handleResize);
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("pointerleave", handlePointerLeave);
      document.removeEventListener("visibilitychange", handleVisibilityChange);
      motionQuery.removeEventListener("change", handleMotionChange);
    };
  }, []);

  return (
    <div
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0 overflow-hidden"
    >
      {/* Subtle static ambient nebula orbs */}
      <div className="absolute -left-32 -top-32 h-[34rem] w-[34rem] rounded-full bg-[#8B5CF6]/[0.09] blur-[140px]" />
      <div className="absolute -right-24 top-1/4 h-[30rem] w-[30rem] rounded-full bg-[#22D3EE]/[0.07] blur-[140px]" />
      <div className="absolute bottom-0 left-1/3 h-[26rem] w-[26rem] rounded-full bg-[#3B82F6]/[0.06] blur-[140px]" />

      {/* Subtle cyber coordinate grid */}
      <div className="cyber-grid-overlay absolute inset-0 opacity-60" />

      {/* Animated Particle Network Canvas */}
      <canvas ref={canvasRef} className="absolute inset-0 block h-full w-full" />
    </div>
  );
}
