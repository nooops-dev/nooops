import { useEffect, useRef, useState } from "react";

const PHOSPHOR_ICONS: Record<string, string> = {
  lock: '<rect x="40" y="88" width="176" height="128" rx="8" opacity="0.22"/><path d="M208,80H176V56a48,48,0,0,0-96,0V80H48A16,16,0,0,0,32,96V208a16,16,0,0,0,16,16H208a16,16,0,0,0,16-16V96A16,16,0,0,0,208,80ZM96,56a32,32,0,0,1,64,0V80H96ZM208,208H48V96H208Zm-68-56a12,12,0,1,1-12-12A12,12,0,0,1,140,152Z"/>',
  description:
    '<polygon points="152 32 152 88 208 88 152 32" opacity="0.22"/><path d="M213.66,82.34l-56-56A8,8,0,0,0,152,24H56A16,16,0,0,0,40,40V216a16,16,0,0,0,16,16H200a16,16,0,0,0,16-16V88A8,8,0,0,0,213.66,82.34ZM160,51.31,188.69,80H160ZM200,216H56V40h88V88a8,8,0,0,0,8,8h48Zm-32-80a8,8,0,0,1-8,8H96a8,8,0,0,1,0-16h64A8,8,0,0,1,168,136Zm0,32a8,8,0,0,1-8,8H96a8,8,0,0,1,0-16h64A8,8,0,0,1,168,168Z"/>',
  verified_user:
    '<path d="M216,56v56c0,96-88,120-88,120S40,208,40,112V56a8,8,0,0,1,8-8H208A8,8,0,0,1,216,56Z" opacity="0.22"/><path d="M208,40H48A16,16,0,0,0,32,56v56c0,52.72,25.52,84.67,46.93,102.19,23.06,18.86,46,25.27,47,25.53a8,8,0,0,0,4.2,0c1-.26,23.91-6.67,47-25.53C198.48,196.67,224,164.72,224,112V56A16,16,0,0,0,208,40Zm0,72c0,46.51-22.27,74.8-41.1,90.21A132.51,132.51,0,0,1,128,223.71a132.51,132.51,0,0,1-38.9-21.5C70.27,186.8,48,158.51,48,112V56H208ZM82.34,141.66l24,24a8,8,0,0,0,11.32,0l56-56a8,8,0,0,0-11.32-11.32L112,148.69l-18.34-18.35a8,8,0,0,0-11.32,11.32Z"/>',
  water_drop:
    '<path d="M208,144c0,72-80,80-80,80s-80-8-80-80c0-64,80-128,80-128S208,80,208,144Z" opacity="0.22"/><path d="M174,47.75a254.19,254.19,0,0,0-41.45-38.3,8,8,0,0,0-9.18,0A254.19,254.19,0,0,0,82,47.75C54.51,79.32,40,112.6,40,144a88,88,0,0,0,176,0C216,112.6,201.49,79.32,174,47.75ZM128,216a72.08,72.08,0,0,1-72-72c0-57.23,55.47-105,72-118,16.53,13,72,60.75,72,118A72.08,72.08,0,0,1,128,216Z"/>',
  key: '<circle cx="88" cy="168" r="44" opacity="0.22"/><path d="M216.57,39.43A8,8,0,0,0,208,36H176a8,8,0,0,0-5.66,2.34l-72.4,72.4A52,52,0,1,0,145.26,158l14.74-14.74V128h24V104h24V80l10.34-10.34A8,8,0,0,0,220,64V48A8,8,0,0,0,216.57,39.43ZM88,200a36,36,0,1,1,36-36A36,36,0,0,1,88,200Z"/>',
  devices:
    '<rect x="32" y="56" width="128" height="96" rx="8" opacity="0.22"/><path d="M208,80H168V56a16,16,0,0,0-16-16H40A16,16,0,0,0,24,56V168H16a8,8,0,0,0,0,16H144a8,8,0,0,0,0-16H40V56H152V80a16,16,0,0,0-16,16V208a16,16,0,0,0,16,16h56a16,16,0,0,0,16-16V96A16,16,0,0,0,208,80Zm0,128H152V96h56Z"/>',
  terminal:
    '<rect x="32" y="48" width="192" height="160" rx="8" opacity="0.22"/><path d="M216,40H40A16,16,0,0,0,24,56V200a16,16,0,0,0,16,16H216a16,16,0,0,0,16-16V56A16,16,0,0,0,216,40Zm0,160H40V56H216V200ZM117.66,133.66l-40,40a8,8,0,0,1-11.32-11.32L100.69,128,66.34,93.66A8,8,0,0,1,77.66,82.34l40,40A8,8,0,0,1,117.66,133.66ZM192,168a8,8,0,0,1-8,8H136a8,8,0,0,1,0-16h48A8,8,0,0,1,192,168Z"/>',
  shield:
    '<path d="M216,56v56c0,96-88,120-88,120S40,208,40,112V56a8,8,0,0,1,8-8H208A8,8,0,0,1,216,56Z" opacity="0.22"/><path d="M208,40H48A16,16,0,0,0,32,56v56c0,52.72,25.52,84.67,46.93,102.19,23.06,18.86,46,25.27,47,25.53a8,8,0,0,0,4.2,0c1-.26,23.91-6.67,47-25.53C198.48,196.67,224,164.72,224,112V56A16,16,0,0,0,208,40Zm0,72c0,46.51-22.27,74.8-41.1,90.21A132.51,132.51,0,0,1,128,223.71a132.51,132.51,0,0,1-38.9-21.5C70.27,186.8,48,158.51,48,112V56H208Z"/>',
  warning:
    '<path d="M225.73,184,141.73,40a16,16,0,0,0-27.46,0L30.27,184A16,16,0,0,0,44,208H212A16,16,0,0,0,225.73,184Z" opacity="0.22"/><path d="M236.8,188.09,149.35,36.22h0a24.76,24.76,0,0,0-42.7,0L19.2,188.09a23.51,23.51,0,0,0,0,23.72A24.35,24.35,0,0,0,40.55,224h174.9a24.35,24.35,0,0,0,21.33-12.19A23.51,23.51,0,0,0,236.8,188.09ZM222.93,203.8a8.5,8.5,0,0,1-7.48,4.2H40.55a8.5,8.5,0,0,1-7.48-4.2,7.59,7.59,0,0,1,0-7.72L120.52,44.21a8.75,8.75,0,0,1,15,0l87.45,151.87A7.59,7.59,0,0,1,222.93,203.8ZM120,144V104a8,8,0,0,1,16,0v40a8,8,0,0,1-16,0Zm20,36a12,12,0,1,1-12-12A12,12,0,0,1,140,180Z"/>',
  cloud_done:
    '<path d="M160,48A80.07,80.07,0,0,0,85.62,98.37L85,99.83A56,56,0,0,0,24,152a56,56,0,0,0,56,56h80a80,80,0,0,0,0-160Z" opacity="0.22"/><path d="M160,40A88.09,88.09,0,0,0,81.29,88.67,64,64,0,1,0,72,216h88a88,88,0,0,0,0-176Zm0,160H72a48,48,0,0,1,0-96c1.1,0,2.2,0,3.29.11A88,88,0,0,0,72,128a8,8,0,0,0,16,0,72,72,0,1,1,72,72Zm29.66-85.66a8,8,0,0,1,0,11.32l-40,40a8,8,0,0,1-11.32,0l-20-20a8,8,0,0,1,11.32-11.32L144,148.69l34.34-34.35A8,8,0,0,1,189.66,114.34Z"/>',
  visibility_off:
    '<path d="M228,175a8,8,0,0,1-10.92-3l-19-33.2A123.23,123.23,0,0,1,162,155.46l5.87,35.22a8,8,0,0,1-6.58,9.21A8.4,8.4,0,0,1,160,200a8,8,0,0,1-7.88-6.69l-5.77-34.58a133.06,133.06,0,0,1-36.68,0l-5.77,34.58A8,8,0,0,1,96,200a8.4,8.4,0,0,1-1.32-.11,8,8,0,0,1-6.58-9.21L94,155.46a123.23,123.23,0,0,1-36.06-16.69L39,172A8,8,0,1,1,25.06,164l20-35a153.47,153.47,0,0,1-19.3-20A8,8,0,1,1,38.22,99c16.6,20.54,45.64,45,89.78,45s73.18-24.49,89.78-45A8,8,0,1,1,230.22,109a153.47,153.47,0,0,1-19.3,20l20,35A8,8,0,0,1,228,175Z"/>',
  check_circle:
    '<circle cx="128" cy="128" r="96" opacity="0.22"/><path d="M173.66,98.34a8,8,0,0,1,0,11.32l-56,56a8,8,0,0,1-11.32,0l-24-24a8,8,0,0,1,11.32-11.32L112,148.69l50.34-50.35A8,8,0,0,1,173.66,98.34ZM232,128A104,104,0,1,1,128,24,104.11,104.11,0,0,1,232,128Zm-16,0a88,88,0,1,0-88,88A88.1,88.1,0,0,0,216,128Z"/>',
  block:
    '<circle cx="128" cy="128" r="96" opacity="0.22"/><path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm88,104a87.62,87.62,0,0,1-20.53,56.34L71.66,60.53A88,88,0,0,1,216,128ZM40,128A87.62,87.62,0,0,1,60.53,71.66L184.34,195.47A88,88,0,0,1,40,128Z"/>',
  timer:
    '<circle cx="128" cy="128" r="96" opacity="0.22"/><path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm0,192a88,88,0,1,1,88-88A88.1,88.1,0,0,1,128,216Zm64-88a8,8,0,0,1-8,8H128a8,8,0,0,1-8-8V72a8,8,0,0,1,16,0v48h48A8,8,0,0,1,192,128Z"/>',
};

type Motif =
  | { icon: string; tone: string; text: string; dot?: false; strike?: false }
  | { dot: true; text: string }
  | { icon: string; tone: string; strike: true; struck: string; label: string };

const MOTIF_POOL: Motif[] = [
  { icon: "lock", tone: "rgba(75, 226, 119, 0.85)", text: "sk_live_••••8c12" },
  { icon: "description", tone: "rgba(255, 185, 95, 0.85)", strike: true, struck: "secrets.md", label: "vaulted" },
  { dot: true, text: "copper-falcon-pine" },
  { icon: "verified_user", tone: "rgba(75, 226, 119, 0.85)", text: "2FA · TOTP" },
  { icon: "water_drop", tone: "rgba(75, 226, 119, 0.85)", text: "Check device activity" },
  { icon: "key", tone: "rgba(75, 226, 119, 0.85)", text: "Device call limits" },
  { icon: "lock", tone: "rgba(75, 226, 119, 0.85)", text: "AES-256-GCM · AAD" },
  { icon: "devices", tone: "rgba(75, 226, 119, 0.85)", text: "RFC 8628 · device_code" },
  { icon: "terminal", tone: "rgba(75, 226, 119, 0.85)", text: "nooops call inference" },
  { icon: "shield", tone: "rgba(75, 226, 119, 0.85)", text: "Encrypted backup" },
  { icon: "warning", tone: "rgba(255, 180, 171, 0.85)", text: "non_inheritable" },
  { icon: "cloud_done", tone: "rgba(75, 226, 119, 0.85)", text: "Edge · .nps" },
  { icon: "visibility_off", tone: "rgba(75, 226, 119, 0.85)", text: "scoped device token" },
  { icon: "check_circle", tone: "rgba(75, 226, 119, 0.85)", text: "POST /v1/chat · 200" },
  { icon: "block", tone: "rgba(255, 180, 171, 0.85)", text: "POST /v1/refunds · 403" },
  { icon: "timer", tone: "rgba(255, 185, 95, 0.85)", text: "Device expiry" },
  { icon: "key", tone: "rgba(75, 226, 119, 0.85)", text: "nooops_dev_••••9f2a" },
  { icon: "verified_user", tone: "rgba(75, 226, 119, 0.85)", text: "5 tries · 15m lock" },
  { icon: "lock", tone: "rgba(75, 226, 119, 0.85)", text: "GET /v1/models · 200" },
  { icon: "terminal", tone: "rgba(75, 226, 119, 0.85)", text: "nooops env --scope" },
  { icon: "shield", tone: "rgba(75, 226, 119, 0.85)", text: "HTTPS requests" },
  { dot: true, text: "amber-cedar-lynx" },
  { icon: "timer", tone: "rgba(255, 185, 95, 0.85)", text: "lease · 8h remaining" },
  { icon: "verified_user", tone: "rgba(75, 226, 119, 0.85)", text: "Authenticator code" },
];

function renderMotif(el: HTMLElement, motif: Motif) {
  const mono = '"Spline Sans Mono", ui-monospace, SFMono-Regular, monospace';
  if ("dot" in motif && motif.dot) {
    el.innerHTML = `<span style="width:6px;height:6px;border-radius:9999px;background:rgba(75,226,119,0.85);display:inline-block"></span><span style="font-family:${mono};font-size:12px">${motif.text}</span>`;
    return;
  }
  const svg = `<svg aria-hidden="true" style="width:14px;height:14px;color:${motif.tone};flex-shrink:0" viewBox="0 0 256 256" fill="currentColor">${PHOSPHOR_ICONS[motif.icon] ?? ""}</svg>`;
  if ("strike" in motif && motif.strike) {
    el.innerHTML = `${svg}<span style="font-family:${mono};font-size:12px;text-decoration:line-through;opacity:0.75">${motif.struck}</span><span style="font-size:12px;color:rgba(75,226,119,0.9)">${motif.label}</span>`;
  } else {
    el.innerHTML = `${svg}<span style="font-family:${mono};font-size:12px">${motif.text}</span>`;
  }
}

export function InteractiveBackground({ avoidPanels = false }: { avoidPanels?: boolean } = {}) {
  const [preferences] = useState(() => typeof window === "undefined" ? null : window.matchMedia(
    "(prefers-reduced-motion: reduce), (forced-colors: active), (prefers-contrast: more), (prefers-reduced-transparency: reduce)",
  ));
  const isCalm = () => (preferences?.matches ?? true) || (typeof window !== "undefined" && localStorage.getItem("nooops-calm-bg") === "1");
  const [simplified, setSimplified] = useState(isCalm);
  useEffect(() => {
    const sync = () => setSimplified(isCalm());
    preferences?.addEventListener("change", sync);
    window.addEventListener("nooops-bg-pref", sync);
    sync();
    return () => {
      preferences?.removeEventListener("change", sync);
      window.removeEventListener("nooops-bg-pref", sync);
    };
  }, [preferences]);

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (simplified) return;
    const canvas = canvasRef.current;
    const motifStage = stageRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const isTouchOrMobile =
      window.matchMedia("(hover: none), (pointer: coarse)").matches ||
      window.innerWidth < 768;
    const spacing = 24;
    const dotRadius = 110;
    let dots: Array<{ hx: number; hy: number; x: number; y: number; vx: number; vy: number }> = [];
    let mouseX = -9999;
    let mouseY = -9999;
    let rafId = 0;
    let lastTime = 0;
    let lastFrameTime = 0;
    let lastInitW = 0;
    let motifCursor = 0;

    interface Chip {
      el: HTMLDivElement;
      slot: number;
      totalSlots: number;
      respawns: number;
      motifIdx: number;
      hw: number;
      hh: number;
      x: number;
      y: number;
      vxBase: number;
      vyBase: number;
      rx: number;
      ry: number;
      rvx: number;
      rvy: number;
      swayX: number;
      swayY: number;
      phase: number;
      swayAmp: number;
      swayFreq: number;
      baseOpacity: string;
    }
    const chips: Chip[] = [];

    const nextMotif = (exclude: Set<number>) => {
      for (let i = 0; i < MOTIF_POOL.length; i++) {
        const idx = motifCursor % MOTIF_POOL.length;
        motifCursor++;
        if (!exclude.has(idx)) return idx;
      }
      return motifCursor++ % MOTIF_POOL.length;
    };

    const initChips = () => {
      if (!motifStage) return;
      motifStage.innerHTML = "";
      chips.length = 0;
      const w = window.innerWidth;
      const h = window.innerHeight;
      lastInitW = w;
      const slots = [
        // Visible viewport (11 well-spaced chips)
        { x: w * 0.05, y: h * 0.10, vx: 15, vy: 5 },
        { x: w * 0.34, y: h * 0.11, vx: -14, vy: 6 },
        { x: w * 0.66, y: h * 0.12, vx: -16, vy: 4 },
        { x: w * 0.86, y: h * 0.19, vx: -15, vy: -5 },
        { x: w * 0.08, y: h * 0.38, vx: 16, vy: -4 },
        { x: w * 0.48, y: h * 0.36, vx: 14, vy: -6 },
        { x: w * 0.80, y: h * 0.44, vx: -17, vy: 5 },
        { x: w * 0.10, y: h * 0.66, vx: 15, vy: 5 },
        { x: w * 0.50, y: h * 0.68, vx: -15, vy: 5 },
        { x: w * 0.82, y: h * 0.72, vx: -15, vy: -6 },
        { x: w * 0.28, y: h * 0.86, vx: 15, vy: -5 },
        // Beyond screen borders, already gliding inward for infinite flow
        { x: -170, y: h * 0.24, vx: 17, vy: 4 },
        { x: -190, y: h * 0.72, vx: 16, vy: -5 },
        { x: w + 40, y: h * 0.28, vx: -17, vy: 5 },
        { x: w * 0.45, y: -48, vx: 7, vy: 15 },
      ];

      for (let i = 0; i < slots.length; i++) {
        const s = slots[i]!;
        const el = document.createElement("div");
        el.className =
          "glass-chip absolute top-0 left-0 px-2.5 py-1 rounded border-white/[0.08] text-[#A3ACB6]/70 flex items-center gap-1.5 will-change-transform whitespace-nowrap";
        const motifIdx = i % MOTIF_POOL.length;
        motifCursor = i + 1;
        renderMotif(el, MOTIF_POOL[motifIdx]!);
        const baseOpacity = (0.16 + (i % 4) * 0.025).toFixed(3);
        el.style.opacity = baseOpacity;
        el.style.filter = "blur(0.4px) saturate(0.85)";
        motifStage.appendChild(el);

        chips.push({
          el,
          slot: i,
          totalSlots: slots.length,
          respawns: 0,
          motifIdx,
          hw: (el.offsetWidth || 160) / 2,
          hh: (el.offsetHeight || 28) / 2,
          x: s.x,
          y: s.y,
          vxBase: s.vx,
          vyBase: s.vy,
          rx: 0,
          ry: 0,
          rvx: 0,
          rvy: 0,
          swayX: 0,
          swayY: 0,
          phase: i * 1.4,
          swayAmp: 7 + (i % 3) * 3,
          swayFreq: 0.0007 + (i % 4) * 0.00015,
          baseOpacity,
        });
        el.style.transform = `translate3d(${s.x.toFixed(1)}px, ${s.y.toFixed(1)}px, 0)`;
      }
    };

    const wrapChip = (c: Chip, w: number, h: number) => {
      const used = new Set(chips.map((item) => item.motifIdx));
      c.motifIdx = nextMotif(used);
      renderMotif(c.el, MOTIF_POOL[c.motifIdx]!);
      c.hw = (c.el.offsetWidth || 160) / 2;
      c.hh = (c.el.offsetHeight || 28) / 2;
      c.rx = 0;
      c.ry = 0;
      c.rvx = 0;
      c.rvy = 0;
      c.respawns += 1;

      const candidateCoords = [0.1, 0.26, 0.42, 0.58, 0.74, 0.9];
      const pickFarthest = (candidates: Array<{ x: number; y: number }>) => {
        let best = candidates[0]!;
        let bestScore = -1;
        for (const cand of candidates) {
          let minD = Infinity;
          for (const other of chips) {
            if (other === c) continue;
            const d = Math.hypot(cand.x - other.x, cand.y - other.y);
            if (d < minD) minD = d;
          }
          if (minD > bestScore) {
            bestScore = minD;
            best = cand;
          }
        }
        return best;
      };

      const speed = 14 + ((c.slot + c.respawns) % 5) * 2.5;
      if (c.x < -280) {
        const chosen = pickFarthest(candidateCoords.map((f) => ({ x: w + 40, y: h * f })));
        c.x = chosen.x;
        c.y = chosen.y;
        c.vxBase = -speed;
      } else if (c.x > w + 260) {
        const chosen = pickFarthest(candidateCoords.map((f) => ({ x: -220, y: h * f })));
        c.x = chosen.x;
        c.y = chosen.y;
        c.vxBase = speed;
      } else if (c.y < -90) {
        const chosen = pickFarthest(candidateCoords.map((f) => ({ x: w * f, y: h + 30 })));
        c.x = chosen.x;
        c.y = chosen.y;
        c.vyBase = -speed * 0.8;
      } else {
        const chosen = pickFarthest(candidateCoords.map((f) => ({ x: w * f, y: -50 })));
        c.x = chosen.x;
        c.y = chosen.y;
        c.vyBase = speed * 0.8;
      }
    };

    const evadeCursor = (c: Chip, applyImpulse: boolean) => {
      if (mouseX < -1000) return;
      const cx = c.x + c.swayX + c.rx + c.hw;
      const cy = c.y + c.swayY + c.ry + c.hh;
      let ox = cx - mouseX;
      let oy = cy - mouseY;
      if (Math.abs(ox) < 0.1 && Math.abs(oy) < 0.1) {
        ox = c.vxBase >= 0 ? 1 : -1;
        oy = 1;
      }
      const dxBox = Math.max(0, Math.abs(ox) - c.hw);
      const dyBox = Math.max(0, Math.abs(oy) - c.hh);
      const boxDist = Math.hypot(dxBox, dyBox);
      if (applyImpulse && boxDist < 150) {
        const force = (150 - boxDist) / 150;
        const push = force * force * 4.5;
        const len = Math.hypot(ox, oy) || 1;
        const nx = ox / len;
        const ny = oy / len;
        const side = (c.slot % 2 === 0 ? 1 : -1) * 0.35;
        c.rvx += (nx - ny * side) * push;
        c.rvy += (ny + nx * side) * push;
      }
    };

    const draw = () => {
      const w = window.innerWidth;
      const h = window.innerHeight;
      ctx.clearRect(0, 0, w, h);
      for (let i = 0; i < dots.length; i++) {
        const d = dots[i]!;
        const disp = Math.hypot(d.x - d.hx, d.y - d.hy);
        const t = Math.min(1, disp / 36);
        ctx.fillStyle =
          t > 0.05
            ? `rgba(75, 226, 119, ${(0.16 + t * 0.28).toFixed(2)})`
            : "rgba(163, 190, 178, 0.10)";
        ctx.beginPath();
        ctx.arc(d.x, d.y, 0.85 + t * 0.35, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = window.innerWidth;
      const h = window.innerHeight;
      canvas.width = w * dpr;
      canvas.height = h * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      dots = [];
      for (let y = spacing / 2; y < h; y += spacing) {
        for (let x = spacing / 2; x < w; x += spacing) {
          dots.push({ hx: x, hy: y, x, y, vx: 0, vy: 0 });
        }
      }
      draw();
      if (Math.abs(w - lastInitW) > 60) initChips();
    };

    const step = (now: number) => {
      if (now - lastFrameTime < 1000 / 30) {
        rafId = requestAnimationFrame(step);
        return;
      }
      lastFrameTime = now;
      const dt = lastTime ? Math.min(0.05, (now - lastTime) / 1000) : 0.016;
      lastTime = now;
      const w = window.innerWidth;
      const h = window.innerHeight;

      if (!isTouchOrMobile) {
        let dotsMoving = false;
        for (let i = 0; i < dots.length; i++) {
          const d = dots[i]!;
          const dx = d.x - mouseX;
          const dy = d.y - mouseY;
          const dist = Math.hypot(dx, dy);
          if (dist < dotRadius && dist > 0.1) {
            const force = (dotRadius - dist) / dotRadius;
            const push = force * force * 3.2;
            d.vx += (dx / dist) * push;
            d.vy += (dy / dist) * push;
          }
          d.vx += (d.hx - d.x) * 0.08;
          d.vy += (d.hy - d.y) * 0.08;
          d.vx *= 0.8;
          d.vy *= 0.8;
          d.x += d.vx;
          d.y += d.vy;
          if (
            Math.abs(d.vx) > 0.04 ||
            Math.abs(d.vy) > 0.04 ||
            Math.abs(d.x - d.hx) > 0.1 ||
            Math.abs(d.y - d.hy) > 0.1
          ) {
            dotsMoving = true;
          }
        }
        if (dotsMoving || mouseX > -1000) draw();
      }

      for (let i = 0; i < chips.length; i++) {
        const a = chips[i]!;
        const ax = a.x + a.swayX + a.rx + a.hw;
        const ay = a.y + a.swayY + a.ry + a.hh;
        for (let j = i + 1; j < chips.length; j++) {
          const b = chips[j]!;
          const bx = b.x + b.swayX + b.rx + b.hw;
          const by = b.y + b.swayY + b.ry + b.hh;
          let ox = ax - bx;
          let oy = ay - by;
          if (Math.abs(ox) < 0.5 && Math.abs(oy) < 0.5) {
            ox = i % 2 === 0 ? 1 : -1;
            oy = j % 2 === 0 ? 1 : -1;
          }
          const dxBox = Math.max(0, Math.abs(ox) - (a.hw + b.hw));
          const dyBox = Math.max(0, Math.abs(oy) - (a.hh + b.hh));
          const boxDist = Math.hypot(dxBox, dyBox);
          const minSpace = 115;
          if (boxDist < minSpace) {
            const force = (minSpace - boxDist) / minSpace;
            const len = Math.hypot(ox, oy) || 1;
            const nx = ox / len;
            const ny = oy / len;
            const push = force * force * 1.1;
            a.rvx += nx * push;
            a.rvy += ny * push;
            b.rvx -= nx * push;
            b.rvy -= ny * push;
            // Steer base velocities gently apart and keep speed in a calm range
            const steer = force * 24 * dt;
            a.vxBase += nx * steer;
            a.vyBase += ny * steer;
            b.vxBase -= nx * steer;
            b.vyBase -= ny * steer;
            for (const chip of [a, b]) {
              const spd = Math.hypot(chip.vxBase, chip.vyBase) || 1;
              const clamped = Math.max(12, Math.min(24, spd));
              chip.vxBase = (chip.vxBase / spd) * clamped;
              chip.vyBase = (chip.vyBase / spd) * clamped;
            }
          }
        }
      }

      const panelRects: DOMRect[] = [];
      if (avoidPanels && !isTouchOrMobile) {
        const panels = document.querySelectorAll<HTMLElement>(
          ".glass-panel, .glass-surface, [data-sprite-avoid]",
        );
        for (let p = 0; p < panels.length; p++) {
          panelRects.push(panels[p]!.getBoundingClientRect());
        }
      }

      for (let i = 0; i < chips.length; i++) {
        const c = chips[i]!;
        c.x += c.vxBase * dt;
        c.y += c.vyBase * dt;
        c.swayY = Math.sin(now * c.swayFreq + c.phase) * c.swayAmp;
        c.swayX = Math.cos(now * c.swayFreq * 0.7 + c.phase) * (c.swayAmp * 0.45);
        if (!isTouchOrMobile) evadeCursor(c, true);

        let insidePanel = false;
        if (panelRects.length > 0) {
          const cx = c.x + c.swayX + c.rx + c.hw;
          const cy = c.y + c.swayY + c.ry + c.hh;
          const pad = 22;
          for (let p = 0; p < panelRects.length; p++) {
            const pr = panelRects[p]!;
            const left = pr.left - pad;
            const right = pr.right + pad;
            const top = pr.top - pad;
            const bottom = pr.bottom + pad;
            if (cx + c.hw > left && cx - c.hw < right && cy + c.hh > top && cy - c.hh < bottom) {
              // Steer gently out toward the nearest edge of the panel
              const dL = Math.abs(cx - left);
              const dR = Math.abs(right - cx);
              const dT = Math.abs(cy - top);
              const dB = Math.abs(bottom - cy);
              const m = Math.min(dL, dR, dT, dB);
              let nx = 0;
              let ny = 0;
              if (m === dL) nx = -1;
              else if (m === dR) nx = 1;
              else if (m === dT) ny = -1;
              else ny = 1;
              c.vxBase += nx * 18 * dt;
              c.vyBase += ny * 18 * dt;
              const spd = Math.hypot(c.vxBase, c.vyBase) || 1;
              const clamped = Math.max(12, Math.min(22, spd));
              c.vxBase = (c.vxBase / spd) * clamped;
              c.vyBase = (c.vyBase / spd) * clamped;
              if (cx + c.hw > pr.left && cx - c.hw < pr.right && cy + c.hh > pr.top && cy - c.hh < pr.bottom) {
                insidePanel = true;
              }
            }
          }
        }

        c.rvx += (0 - c.rx) * 0.03;
        c.rvy += (0 - c.ry) * 0.03;
        c.rvx *= 0.88;
        c.rvy *= 0.88;
        c.rx += c.rvx;
        c.ry += c.rvy;
        if (c.x < -280 || c.x > w + 260 || c.y < -90 || c.y > h + 90) {
          wrapChip(c, w, h);
        }
        c.el.style.opacity = insidePanel ? "0" : c.baseOpacity;
        c.el.style.transition = "opacity 220ms ease";
        c.el.style.transform = `translate3d(${(c.x + c.swayX + c.rx).toFixed(1)}px, ${(c.y + c.swayY + c.ry).toFixed(1)}px, 0)`;
      }

      // Drive multi-sprite caustics & edge refraction smoothly on desktop (skip on touch/mobile to prevent scroll jitter)
      if (!isTouchOrMobile) {
        const glassEls = document.querySelectorAll<HTMLElement>(".glass-panel, .glass-surface");
        for (let g = 0; g < glassEls.length; g++) {
          const gel = glassEls[g]!;
          const r = gel.getBoundingClientRect();
          const nearby: Array<{ slot: number; x: number; y: number; a: number; c: string }> = [];
          for (let i = 0; i < chips.length; i++) {
            const c = chips[i]!;
            const cx = c.x + c.swayX + c.rx + c.hw;
            const cy = c.y + c.swayY + c.ry + c.hh;
            const clampedX = Math.max(r.left, Math.min(r.right, cx));
            const clampedY = Math.max(r.top, Math.min(r.bottom, cy));
            const d = Math.hypot(cx - clampedX, cy - clampedY);
            if (d < 300) {
              const rawT = 1 - d / 300;
              const a = rawT * rawT * (3 - 2 * rawT);
              const motif = MOTIF_POOL[c.motifIdx];
              let col = "75, 226, 119";
              if (motif && "tone" in motif) {
                if (motif.tone.includes("255, 185, 95")) col = "255, 185, 95";
                else if (motif.tone.includes("255, 180, 171")) col = "255, 180, 171";
              }
              nearby.push({ slot: c.slot, x: cx - r.left, y: cy - r.top, a, c: col });
            }
          }
          // Keep top 4 by intensity, then sort stably by sprite slot so lights never jump between slots
          nearby.sort((u, v) => v.a - u.a);
          const active = nearby.slice(0, 4).sort((u, v) => u.slot - v.slot);
          for (let k = 0; k < 4; k++) {
            const item = active[k];
            if (item) {
              gel.style.setProperty(`--s${k}x`, `${item.x.toFixed(1)}px`);
              gel.style.setProperty(`--s${k}y`, `${item.y.toFixed(1)}px`);
              gel.style.setProperty(`--s${k}a`, item.a.toFixed(3));
              gel.style.setProperty(`--s${k}c`, item.c);
            } else {
              gel.style.setProperty(`--s${k}a`, "0");
            }
          }
        }
      }

      rafId = requestAnimationFrame(step);
    };

    const onMove = (e: MouseEvent) => {
      mouseX = e.clientX;
      mouseY = e.clientY;
      document.documentElement.style.setProperty("--mx", `${mouseX}px`);
      document.documentElement.style.setProperty("--my", `${mouseY}px`);
      document.querySelectorAll<HTMLElement>(".glass-panel, .glass-surface").forEach((el) => {
        const r = el.getBoundingClientRect();
        el.style.setProperty("--gx", `${mouseX - r.left}px`);
        el.style.setProperty("--gy", `${mouseY - r.top}px`);
      });
    };

    const onLeave = () => {
      mouseX = -9999;
      mouseY = -9999;
    };

    const onVisibilityChange = () => {
      if (document.hidden) {
        if (rafId) cancelAnimationFrame(rafId);
        rafId = 0;
        lastTime = 0;
        lastFrameTime = 0;
      } else if (!rafId) {
        rafId = requestAnimationFrame(step);
      }
    };

    resize();
    window.addEventListener("resize", resize, { passive: true });
    document.addEventListener("visibilitychange", onVisibilityChange);
    if (!document.hidden) rafId = requestAnimationFrame(step);
    if (!isTouchOrMobile) {
      window.addEventListener("mousemove", onMove, { passive: true });
      window.addEventListener("mouseleave", onLeave, { passive: true });
    }

    return () => {
      if (rafId) cancelAnimationFrame(rafId);
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseleave", onLeave);
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      document.documentElement.style.removeProperty("--mx");
      document.documentElement.style.removeProperty("--my");
      document.querySelectorAll<HTMLElement>(".glass-panel, .glass-surface").forEach(el => {
        el.style.removeProperty("--gx");
        el.style.removeProperty("--gy");
        for (let k = 0; k < 4; k++) {
          el.style.removeProperty(`--s${k}x`);
          el.style.removeProperty(`--s${k}y`);
          el.style.removeProperty(`--s${k}a`);
          el.style.removeProperty(`--s${k}c`);
        }
      });
      motifStage?.replaceChildren();
    };
  }, [avoidPanels, simplified]);

  if (simplified) {
    return <div aria-hidden="true" className="fixed inset-0 pointer-events-none z-0 overflow-hidden"><div className="ambient-field absolute inset-0" /></div>;
  }

  return (
    <div aria-hidden="true" className="fixed inset-0 pointer-events-none z-0 overflow-hidden">
      <div className="ambient-field absolute inset-0" />
      <div className="ambient-orb ambient-orb-a orb-drift-a" />
      <div className="ambient-orb ambient-orb-b orb-drift-b" />
      <canvas ref={canvasRef} className="absolute inset-0 w-full h-full" />
      <div className="absolute inset-0 bg-cursor-aura" />
      <div ref={stageRef} className="hidden md:block" />
    </div>
  );
}
