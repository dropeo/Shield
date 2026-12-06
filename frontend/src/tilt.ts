// Inclinação 3D que segue o cursor: uma mola por eixo (resposta 0,55 s, amortecimento 0,8), interrompível.
// Só com mouse e sem "reduzir movimento"; no toque o elemento fica parado. Devolve a função de limpeza.
export function tilt(el: HTMLElement, max = 10): () => void {
  if (!matchMedia("(hover: hover) and (pointer: fine)").matches || matchMedia("(prefers-reduced-motion: reduce)").matches) {
    return () => {};
  }
  const glare = el.querySelector<HTMLElement>(".glare");
  const w = (2 * Math.PI) / 0.55;
  const k = w * w;
  const c = 2 * 0.8 * w;
  const rx = { pos: 0, vel: 0, target: 0 };
  const ry = { pos: 0, vel: 0, target: 0 };
  let raf = 0;
  let last = 0;
  const frame = (t: number) => {
    const dt = Math.min((t - last) / 1000, 1 / 30);
    last = t;
    let moving = false;
    for (const a of [rx, ry]) {
      a.vel += (k * (a.target - a.pos) - c * a.vel) * dt;
      a.pos += a.vel * dt;
      if (Math.abs(a.vel) > 0.01 || Math.abs(a.target - a.pos) > 0.01) moving = true;
    }
    el.style.transform = `rotateX(${rx.pos}deg) rotateY(${ry.pos}deg)`;
    if (glare) glare.style.background = `radial-gradient(circle at ${50 + ry.pos * 4}% ${50 - rx.pos * 4}%, rgba(255, 255, 255, .09), transparent 55%)`;
    raf = moving ? requestAnimationFrame(frame) : 0;
  };
  const kick = () => {
    if (!raf) {
      last = performance.now();
      raf = requestAnimationFrame(frame);
    }
  };
  const clamp = (v: number) => Math.max(-1, Math.min(1, v));
  const onMove = (e: PointerEvent) => {
    const r = el.getBoundingClientRect();
    rx.target = -clamp((e.clientY - (r.top + r.height / 2)) / (innerHeight / 2)) * max;
    ry.target = clamp((e.clientX - (r.left + r.width / 2)) / (innerWidth / 2)) * max * 1.3;
    kick();
  };
  const onLeave = () => {
    rx.target = ry.target = 0;
    kick();
  };
  addEventListener("pointermove", onMove);
  document.documentElement.addEventListener("pointerleave", onLeave);
  return () => {
    removeEventListener("pointermove", onMove);
    document.documentElement.removeEventListener("pointerleave", onLeave);
    cancelAnimationFrame(raf);
  };
}
