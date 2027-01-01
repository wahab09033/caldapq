import React, { useEffect, useRef, useState } from "react";
import { motion } from "motion/react";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Layers,
  Lock,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  XCircle,
} from "lucide-react";

interface LandingPageProps {
  onLaunchApp: (initialTab?: string, scanAddress?: string) => void;
  onOpenLegal: (kind: "privacy" | "terms") => void;
}

interface Chapter {
  id: string;
  label: string;
  title: string;
  subtitle: string;
  badge: string;
  footerLeft: string;
  footerRight: string;
}

type ArchKey = "ml" | "slh" | "assets" | "protocols" | "recovery" | "registry";

const CHAPTER_DURATION_MS = 4400;

const CHAPTERS: Chapter[] = [
  {
    id: "overview",
    label: "Overview",
    title: "Security Overview",
    subtitle: "CaldaPQ Dual-PQ Vault · 0x4eF9...8B12",
    badge: "5/5 checks · Live RPC",
    footerLeft: "ML-DSA-65 (9,006g) · SLH-DSA-128s (30,000g)",
    footerRight: "Unknown never reads as Safe",
  },
  {
    id: "scanner",
    label: "Scanner (4D)",
    title: "4D Exposure Intelligence",
    subtitle: "Evidence-backed risk separation with explicit coverage limits",
    badge: "5-Tier Risk Scale",
    footerLeft: "Checks: 5 attempted · 4 completed · 1 unsupported",
    footerRight: "Reproducible RPC & Onchain Evidence",
  },
  {
    id: "vaults",
    label: "Vaults",
    title: "Dual-PQ Treasury Vault",
    subtitle: "13-field canonical digest · Bucketed rolling limits · Zero EOA bypass",
    badge: "Policy v3 · Nonce 14",
    footerLeft: "keccak256(mlDsaPubKey) stored in 1 slot (96.7% gas saved)",
    footerRight: "Chain 196 Precompile Native",
  },
  {
    id: "protocols",
    label: "Protocols",
    title: "Selector-Scoped Ownable Guard",
    subtitle: "Enforcing function-level PQ policies on 0x1E4a...5d40",
    badge: "Read-Back Verified",
    footerLeft: "target.owner() == OwnableAuthorityAdapter",
    footerRight: "Zero arbitrary external call surface",
  },
  {
    id: "recovery",
    label: "Recovery",
    title: "Freeze & Guardian Recovery",
    subtitle: "5-State Fail-Closed Containment · Independent Cold Key Rotation",
    badge: "STATE: RECOVERY_PENDING",
    footerLeft: "Threshold: 2 of 3 PQ Guardians · 72h Delay",
    footerRight: "Post-recovery unfreeze requires separate signature",
  },
  {
    id: "registry",
    label: "Registry",
    title: "Onchain Protection Registry",
    subtitle: "Independently verifiable attestations on X Layer Mainnet (196)",
    badge: "3 Verified Attestations",
    footerLeft: "Immutable contract state · Zero offchain claims",
    footerRight: "Chain 196 Queryable",
  },
];

const ARCH_ORDER: ArchKey[] = [
  "ml",
  "slh",
  "assets",
  "protocols",
  "recovery",
  "registry",
];

const ARCH_NOTES: Record<ArchKey, string> = {
  ml: "ML-DSA-65 (0x786C...0100, 9,006 gas) authorizes routine OKB and ERC-20 transfers within per-asset rolling limits.",
  slh: "SLH-DSA-SHA2-128s (0x786C...0101, 30,000 gas) stays in cold reserve for instant emergency freeze, policy updates, and dual-sign.",
  assets:
    "Native OKB (sentinel 0xEeee...EEeE) and allowlisted ERC-20 assets enforced under bucketed raw-unit SpendWindows.",
  protocols:
    "Selector-scoped Ownable authority wraps target.owner() with onchain read-back verification and zero arbitrary call surface.",
  recovery:
    "Optional threshold PQ guardians (snapshotted at proposal time) replace compromised cold keys after a mandatory 72h delay.",
  registry:
    "Records PQCredentialRegistered, PQVaultActive, and ProtocolAuthorityProtected directly in verifiable X Layer contract state.",
};

const TRACE_MAP: Record<ArchKey, ArchKey[]> = {
  ml: ["ml", "assets", "protocols"],
  slh: ["slh", "recovery", "protocols"],
  assets: ["ml", "assets"],
  protocols: ["ml", "slh", "protocols"],
  recovery: ["slh", "recovery"],
  registry: ["ml", "slh", "registry"],
};

export const LandingPage: React.FC<LandingPageProps> = ({
  onLaunchApp,
  onOpenLegal,
}) => {
  const [scanInput, setScanInput] = useState("");
  const [scanError, setScanError] = useState<string | null>(null);
  const [chapterIdx, setChapterIdx] = useState(0);
  const [scoreDisplay, setScoreDisplay] = useState(92);
  const [motionEnabled, setMotionEnabled] = useState(true);
  const [blockHeight, setBlockHeight] = useState(79_991_092);
  const [activeArch, setActiveArch] = useState<ArchKey>("ml");
  const [archPaused, setArchPaused] = useState(false);
  const [cursorActive, setCursorActive] = useState(false);

  const landingRootRef = useRef<HTMLDivElement | null>(null);
  const cursorGlowRef = useRef<HTMLDivElement | null>(null);
  const showcaseShellRef = useRef<HTMLDivElement | null>(null);
  const timerRef = useRef<number | null>(null);
  const rafRef = useRef<number | null>(null);

  // Full-page luminous cursor aura + per-surface liquid-glass specular sheen tracking
  useEffect(() => {
    const root = landingRootRef.current;
    if (!root) return;

    let targetX = window.innerWidth * 0.5;
    let targetY = window.innerHeight * 0.3;
    let curX = targetX;
    let curY = targetY;
    let glowRaf = 0;

    const animateGlow = () => {
      curX += (targetX - curX) * 0.22;
      curY += (targetY - curY) * 0.22;
      if (cursorGlowRef.current) {
        cursorGlowRef.current.style.setProperty("--cursor-x", `${curX.toFixed(1)}px`);
        cursorGlowRef.current.style.setProperty("--cursor-y", `${curY.toFixed(1)}px`);
      }
      glowRaf = requestAnimationFrame(animateGlow);
    };

    const handlePointerMove = (e: PointerEvent) => {
      if (e.pointerType === "touch" || !motionEnabled) return;
      targetX = e.clientX;
      targetY = e.clientY;
      setCursorActive(true);

      // Update local --mx / --my on any hovered .glass-sheen surface
      const targetEl = e.target as HTMLElement | null;
      const sheenCard = targetEl?.closest?.(".glass-sheen") as HTMLElement | null;
      if (sheenCard) {
        const rect = sheenCard.getBoundingClientRect();
        sheenCard.style.setProperty("--mx", `${(e.clientX - rect.left).toFixed(1)}px`);
        sheenCard.style.setProperty("--my", `${(e.clientY - rect.top).toFixed(1)}px`);
      }

      // Also update showcase sheen when pointer glides over .stage-stack
      const shell = showcaseShellRef.current;
      if (shell && targetEl?.closest?.(".stage-stack")) {
        const sRect = shell.getBoundingClientRect();
        shell.style.setProperty("--mx", `${(e.clientX - sRect.left).toFixed(1)}px`);
        shell.style.setProperty("--my", `${(e.clientY - sRect.top).toFixed(1)}px`);
      }
    };

    const handlePointerLeave = () => {
      setCursorActive(false);
    };

    glowRaf = requestAnimationFrame(animateGlow);
    root.addEventListener("pointermove", handlePointerMove, { passive: true });
    root.addEventListener("pointerleave", handlePointerLeave, { passive: true });

    return () => {
      cancelAnimationFrame(glowRaf);
      root.removeEventListener("pointermove", handlePointerMove);
      root.removeEventListener("pointerleave", handlePointerLeave);
    };
  }, [motionEnabled]);

  useEffect(() => {
    document.documentElement.classList.toggle("motion-paused", !motionEnabled);
    return () => {
      document.documentElement.classList.remove("motion-paused");
    };
  }, [motionEnabled]);

  // Self-scheduling 6-chapter choreographed hero showcase (works regardless of Windows MinAnimate=0)
  useEffect(() => {
    if (!motionEnabled) {
      setScoreDisplay(92);
      return;
    }

    if (chapterIdx === 0) {
      const startTs = performance.now();
      const durationMs = 780;
      const tick = (now: number) => {
        const t = Math.min(1, (now - startTs) / durationMs);
        const eased = 1 - Math.pow(1 - t, 4);
        setScoreDisplay(Math.round(92 * eased));
        if (t < 1) {
          rafRef.current = requestAnimationFrame(tick);
        }
      };
      rafRef.current = requestAnimationFrame(tick);
    }

    timerRef.current = window.setTimeout(() => {
      setChapterIdx((prev) => (prev + 1) % CHAPTERS.length);
    }, CHAPTER_DURATION_MS);

    return () => {
      if (timerRef.current !== null) clearTimeout(timerRef.current);
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    };
  }, [chapterIdx, motionEnabled]);

  // Live X Layer block ticker inside showcase sidebar
  useEffect(() => {
    if (!motionEnabled) return;
    const id = window.setInterval(() => {
      setBlockHeight((b) => b + 1);
    }, 2400);
    return () => clearInterval(id);
  }, [motionEnabled]);

  // Band 3 continuous glowing circuit node cycle
  useEffect(() => {
    if (!motionEnabled || archPaused) return;
    const id = window.setInterval(() => {
      setActiveArch((prev) => {
        const i = ARCH_ORDER.indexOf(prev);
        return ARCH_ORDER[(i + 1) % ARCH_ORDER.length]!;
      });
    }, 3800);
    return () => clearInterval(id);
  }, [motionEnabled, archPaused]);

  const handleHeroScanSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = scanInput.trim();
    if (!cleaned) {
      onLaunchApp("scanner");
      return;
    }
    if (!/^0x[0-9a-fA-F]{40}$/.test(cleaned)) {
      setScanError("Enter a valid 40-hex-character 0x EVM address on X Layer.");
      return;
    }
    setScanError(null);
    onLaunchApp("scanner", cleaned);
  };

  const activeChapter = CHAPTERS[chapterIdx]!;
  const hotTraces = new Set<ArchKey>(TRACE_MAP[activeArch]);
  const gaugeCirc = Math.round(2 * Math.PI * 52);
  const gaugeOffset = Math.round(gaugeCirc * (1 - scoreDisplay / 100));

  return (
    <div ref={landingRootRef} className="landing-root">
      {/* Full-page pointer-tracked luminous warm copper-ivory glow */}
      <div
        ref={cursorGlowRef}
        className={`landing-cursor-glow ${cursorActive && motionEnabled ? "is-active" : ""}`}
        aria-hidden="true"
      />

      {/* Floating Frosted Pill Header */}
      <header className="landing-nav-wrap">
        <nav className="landing-nav glass-pill glass-sheen" aria-label="Primary navigation">
          <span className="sheen-layer" aria-hidden="true" />
          <a
            href="#top"
            className="brand-lockup"
            onClick={(e) => {
              e.preventDefault();
              window.scrollTo({ top: 0, behavior: "smooth" });
            }}
          >
            <img
              src="/assets/caldapq-logo-256.png"
              alt="CaldaPQ Mark I"
              className="brand-mark"
            />
            <span className="brand-name">CaldaPQ</span>
          </a>

          <div className="landing-nav-links">
            <a href="#pillars">Product</a>
            <a href="#architecture">Architecture</a>
            <a href="#tiers">B2B &amp; API</a>
            <a
              href="#top"
              onClick={(e) => {
                e.preventDefault();
                onLaunchApp("scanner");
              }}
            >
              4D Scanner
            </a>
          </div>

          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => onLaunchApp("overview")}
          >
            Launch App
            <ArrowRight size={14} />
          </button>
        </nav>
      </header>

      {/* Band 1: Centered Hero + Inline Free Live Scanner + Stacked 6-Chapter Choreographed Showcase */}
      <section id="top" className="hero-section">
        <div className="hero-eyebrow">
          <span>POST-QUANTUM SECURITY INFRASTRUCTURE · X LAYER CHAIN 196</span>
        </div>

        <motion.h1
          className="hero-title serif"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.34 }}
        >
          The next layer of <em>security.</em>
        </motion.h1>

        <p className="hero-subtitle">
          Measure onchain quantum exposure with reproducible evidence, secure assets inside
          non-upgradeable dual-algorithm vaults, and guard Ownable protocol authority directly on
          X Layer native FIPS 204 and FIPS 205 precompiles.
        </p>

        <form className="scanner-capsule-row" onSubmit={handleHeroScanSubmit}>
          <div className="scanner-capsule glass-pill glass-sheen">
            <span className="sheen-layer" aria-hidden="true" />
            <Search size={16} color="#7c7369" />
            <input
              type="text"
              value={scanInput}
              onChange={(e) => {
                setScanInput(e.target.value);
                if (scanError) setScanError(null);
              }}
              placeholder="0x... wallet or contract address on X Layer (free, no gas)"
              aria-label="X Layer address to scan"
              className="mono"
            />
            <button type="submit" className="btn btn-primary btn-sm">
              Scan Address
              <ArrowRight size={14} />
            </button>
          </div>
          <a href="#architecture" className="btn btn-outline">
            Explore Architecture
          </a>
        </form>

        {scanError && (
          <p
            role="alert"
            style={{
              color: "var(--risk-critical)",
              fontSize: 12.5,
              fontWeight: 600,
              marginBottom: 10,
            }}
          >
            {scanError}
          </p>
        )}

        <div className="hero-sample-row">
          <span>
            100% free read-only check on X Layer Mainnet (196) · Zero gas · Paste any EOA, vault,
            or Ownable contract.
          </span>
        </div>

        {/* Stacked Multi-Card Depth Wrapper + Non-Interactive 6-Chapter Choreographed Showcase */}
        <div className="stage-stack">
          <div
            ref={showcaseShellRef}
            className="showcase-shell"
            aria-label="Automated 6-chapter CaldaPQ product walkthrough"
          >
            <span className="sheen-layer" aria-hidden="true" />
            <div className="showcase-progress-bar">
              {CHAPTERS.map((ch, idx) => (
                <div
                  key={`${ch.id}-${idx === chapterIdx ? chapterIdx : "idle"}`}
                  className={`showcase-seg ${
                    idx < chapterIdx
                      ? "is-done"
                      : idx === chapterIdx
                        ? "is-active"
                        : ""
                  }`}
                >
                  <div className="showcase-seg-fill" />
                </div>
              ))}
            </div>

            <div className="showcase-grid">
              <aside className="showcase-rail">
                <div>
                  <div className="brand-lockup" style={{ padding: "4px 8px" }}>
                    <img
                      src="/assets/caldapq-logo-256.png"
                      alt="CaldaPQ"
                      className="brand-mark"
                      style={{ width: 24, height: 24 }}
                    />
                    <span className="brand-name" style={{ fontSize: 17, color: "#fff" }}>
                      CaldaPQ
                    </span>
                  </div>

                  <div className="showcase-rail-nav">
                    <div
                      className="showcase-rail-pill"
                      style={{ transform: `translate3d(0, ${chapterIdx * 42}px, 0)` }}
                    />
                    {CHAPTERS.map((ch, idx) => (
                      <div
                        key={ch.id}
                        className={`showcase-rail-item ${idx === chapterIdx ? "is-active" : ""}`}
                      >
                        <span>{ch.label}</span>
                        <span
                          className="mono"
                          style={{
                            fontSize: 12,
                            color:
                              idx === chapterIdx
                                ? "rgba(223, 162, 111, 0.88)"
                                : "rgba(243, 237, 229, 0.34)",
                          }}
                        >
                          0{idx + 1}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div
                  style={{
                    borderTop: "1px solid rgba(255,255,255,0.1)",
                    paddingTop: 12,
                    fontSize: 12,
                    color: "rgba(244,238,230,0.76)",
                  }}
                >
                  <div style={{ display: "flex", alignItems: "center", gap: 7, color: "#4ade80" }}>
                    <span className="dot-live-pulse" />
                    <strong className="mono" style={{ color: "#ffffff" }}>
                      X Layer · 196
                    </strong>
                  </div>
                  <div className="mono" style={{ fontSize: 12, marginTop: 4, opacity: 0.72 }}>
                    Block #{blockHeight.toLocaleString("en-US")}
                  </div>
                </div>
              </aside>

              <div className="showcase-stage">
                {motionEnabled && <div key={`beam-${chapterIdx}`} className="scan-beam" />}

                <div key={`scene-${chapterIdx}`} className="showcase-scene-inner">
                  <div className="showcase-scene-head">
                    <div>
                      <div style={{ fontSize: 18, fontWeight: 700, color: "var(--ink)" }}>
                        {activeChapter.title}
                      </div>
                      <div style={{ fontSize: 12.5, color: "var(--muted-foreground)" }}>
                        {activeChapter.subtitle}
                      </div>
                    </div>
                    <span className="badge badge-emerald">
                      <span className="dot-live-pulse" />
                      {activeChapter.badge}
                    </span>
                  </div>

                  {/* Scene 0: Overview */}
                  {chapterIdx === 0 && (
                    <div className="showcase-body">
                      <div
                        className="showcase-card"
                        style={{ alignItems: "center", textAlign: "center", justifyContent: "space-between" }}
                      >
                        <div
                          style={{
                            width: "100%",
                            display: "flex",
                            justifyContent: "space-between",
                            fontSize: 12,
                            color: "var(--muted-foreground)",
                          }}
                        >
                          <span>Protection Score</span>
                          <span className="mono">Chain 196</span>
                        </div>
                        <svg width="136" height="136" viewBox="0 0 132 132" aria-hidden="true">
                          <circle
                            cx="66"
                            cy="66"
                            r="52"
                            fill="rgba(255,255,255,0.52)"
                            stroke="rgba(22,20,18,0.08)"
                            strokeWidth="10"
                          />
                          <circle
                            cx="66"
                            cy="66"
                            r="52"
                            fill="none"
                            stroke="#1e7346"
                            strokeWidth="10"
                            strokeLinecap="round"
                            strokeDasharray={gaugeCirc}
                            strokeDashoffset={gaugeOffset}
                            transform="rotate(-90 66 66)"
                          />
                          <text
                            x="66"
                            y="65"
                            textAnchor="middle"
                            fill="#161412"
                            fontSize="31"
                            fontWeight="700"
                            className="num"
                          >
                            {scoreDisplay}
                          </text>
                          <text x="66" y="83" textAnchor="middle" fill="#6f675f" fontSize="12.5">
                            / 100
                          </text>
                        </svg>
                        <span className="badge badge-emerald">Scoped: PQ Vault Active</span>
                        <p style={{ fontSize: 12, color: "var(--ink-soft)" }}>
                          Dual verification (ML-DSA-65 + SLH-DSA-128s) active on Chain 196.
                        </p>
                      </div>

                      <div className="showcase-card" style={{ justifyContent: "space-between" }}>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5, fontWeight: 600 }}>
                          <span>4D Exposure Breakdown</span>
                          <span style={{ color: "var(--copper)" }}>5-Tier Rank Scale</span>
                        </div>
                        <div style={{ display: "flex", flexDirection: "column", gap: 11 }}>
                          {[
                            { label: "1. Public-Key Exposure", val: "12/100 · LOW", pct: 12, color: "var(--risk-low)" },
                            { label: "2. Authorization Weakness", val: "8/100 · LOW", pct: 8, color: "var(--risk-low)" },
                            { label: "3. Asset Exposure", val: "24/100 · LOW", pct: 24, color: "var(--risk-low)" },
                            { label: "4. PQ Protection Scale", val: "96/100 · VERIFIED", pct: 96, color: "var(--teal)" },
                          ].map((row) => (
                            <div key={row.label}>
                              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                                <span>{row.label}</span>
                                <span className="mono" style={{ color: row.color, fontWeight: 600 }}>
                                  {row.val}
                                </span>
                              </div>
                              <div className="meter-track">
                                <div className="meter-fill" style={{ width: `${row.pct}%`, background: row.color }} />
                              </div>
                            </div>
                          ))}
                        </div>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, borderTop: "1px solid var(--border)", paddingTop: 8 }}>
                          <span className="mono" style={{ color: "var(--muted-foreground)" }}>EV-14 · Policy v3</span>
                          <span className="mono" style={{ color: "var(--emerald)", fontWeight: 600 }}>Verified State</span>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Scene 1: 4D Scanner */}
                  {chapterIdx === 1 && (
                    <div className="showcase-card" style={{ flex: 1, justifyContent: "center", gap: 10 }}>
                      {[
                        { name: "1. Public-Key Exposure", note: "Controller EOA nonce 89 on X Layer", val: "84/100 · HIGH", pct: 84, color: "var(--risk-high)" },
                        { name: "2. Authorization Weakness", note: "owner() resolves to classical EOA with zero PQ gate", val: "92/100 · CRITICAL", pct: 92, color: "var(--risk-critical)" },
                        { name: "3. Asset Exposure", note: "Active ERC-20 supply with privileged mint/pause", val: "58/100 · MODERATE", pct: 58, color: "var(--risk-moderate)" },
                        { name: "4. PQ Protection Scale", note: "No CaldaPQ vault or precompile verifier detected", val: "0/100 · NOT FOUND", pct: 4, color: "var(--risk-unknown)" },
                      ].map((row, idx) => (
                        <div key={row.name} style={{ animation: `rowCascade 340ms var(--ease-out-expo) ${idx * 90}ms both` }}>
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
                            <strong>{row.name}</strong>
                            <span className="mono" style={{ color: row.color, fontWeight: 700 }}>{row.val}</span>
                          </div>
                          <div style={{ fontSize: 12, color: "var(--muted-foreground)" }}>{row.note}</div>
                          <div className="meter-track">
                            <div className="meter-fill" style={{ width: `${row.pct}%`, background: row.color }} />
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Scene 2: Vaults */}
                  {chapterIdx === 2 && (
                    <div className="showcase-body">
                      <div className="showcase-card" style={{ justifyContent: "space-between" }}>
                        <div style={{ fontSize: 12, fontWeight: 700, color: "var(--copper)" }}>
                          13-FIELD CANONICAL ENVELOPE
                        </div>
                        <div className="mono" style={{ fontSize: 12, lineHeight: 1.75, color: "var(--ink-soft)" }}>
                          <div>domain: keccak256("CALDAPQ") v2</div>
                          <div>chainId: 196 · nonce: 14 · policy: v3</div>
                          <div>asset: 0xEeee...EEeE (Native OKB)</div>
                          <div>amount: 1.5000 OKB (Routine ML-DSA)</div>
                        </div>
                        <div>
                          <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                            <span>24h Rolling Bucket</span>
                            <span className="mono">14.5 / 25.0 OKB</span>
                          </div>
                          <div className="meter-track">
                            <div className="meter-fill" style={{ width: "58%", background: "var(--copper)" }} />
                          </div>
                        </div>
                      </div>

                      <div className="showcase-card" style={{ justifyContent: "center", gap: 10 }}>
                        <div className="pipe-step pipe-step--emerald" style={{ ["--d" as any]: "80ms" }}>
                          <div>
                            <strong style={{ display: "block", fontSize: 12.5 }}>1. Local Client Signing</strong>
                            <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>@noble/post-quantum RAM</span>
                          </div>
                          <span className="mono" style={{ color: "var(--emerald)", fontWeight: 700 }}>3,309B</span>
                        </div>
                        <div className="pipe-step pipe-step--emerald" style={{ ["--d" as any]: "240ms" }}>
                          <div>
                            <strong style={{ display: "block", fontSize: 12.5 }}>2. ML-DSA-65 Precompile (...0100)</strong>
                            <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>5,293B · 9,006 gas staticcall</span>
                          </div>
                          <span className="mono" style={{ color: "var(--emerald)", fontWeight: 700 }}>0x01</span>
                        </div>
                        <div className="pipe-step pipe-step--copper" style={{ ["--d" as any]: "400ms" }}>
                          <div>
                            <strong style={{ display: "block", fontSize: 12.5 }}>3. Vault State Settlement</strong>
                            <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>Nonce #14 consumed · CEI locked</span>
                          </div>
                          <span className="mono" style={{ color: "var(--copper)", fontWeight: 700 }}>SETTLED</span>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Scene 3: Protocols (Tight 4-row Selector Allowlist, zero empty gap!) */}
                  {chapterIdx === 3 && (
                    <div className="showcase-card" style={{ flex: 1, justifyContent: "center", gap: 10 }}>
                      <div className="pipe-step pipe-step--emerald" style={{ ["--d" as any]: "60ms" }}>
                        <span className="mono" style={{ fontSize: 12.5 }}>0x8456cb59 · pause()</span>
                        <span className="mono" style={{ fontSize: 12, color: "var(--emerald)", fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <CheckCircle2 size={14} /> SLH-DSA COLD · ALLOWED
                        </span>
                      </div>
                      <div className="pipe-step pipe-step--emerald" style={{ ["--d" as any]: "180ms" }}>
                        <span className="mono" style={{ fontSize: 12.5 }}>0x40c10f19 · mint(address,uint256)</span>
                        <span className="mono" style={{ fontSize: 12, color: "var(--emerald)", fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <CheckCircle2 size={14} /> DUAL-PQ SIGN · ALLOWED
                        </span>
                      </div>
                      <div className="pipe-step pipe-step--copper" style={{ ["--d" as any]: "300ms" }}>
                        <span className="mono" style={{ fontSize: 12.5 }}>0xf2fde38b · transferOwnership(address)</span>
                        <span className="mono" style={{ fontSize: 12, color: "var(--copper)", fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <CheckCircle2 size={14} /> 72H DELAY + COLD SLH-DSA
                        </span>
                      </div>
                      <div className="pipe-step pipe-step--crimson" style={{ ["--d" as any]: "420ms" }}>
                        <span className="mono" style={{ fontSize: 12.5, color: "#991b1b", fontWeight: 600 }}>0x* · arbitraryCall(bytes)</span>
                        <span className="mono" style={{ fontSize: 12, color: "#b91c1c", fontWeight: 700, display: "inline-flex", alignItems: "center", gap: 6 }}>
                          <XCircle size={14} /> HARD SEVERED · REVERTED
                        </span>
                      </div>
                    </div>
                  )}

                  {/* Scene 4: Recovery (5-State Track + 3 Guardian Cards) */}
                  {chapterIdx === 4 && (
                    <div className="showcase-card" style={{ flex: 1, justifyContent: "space-between" }}>
                      <div className="state-track">
                        <div className="state-rail">
                          <div className="state-rail-fill" />
                        </div>
                        {[
                          { lbl: "ACTIVE", cls: "is-passed" },
                          { lbl: "FROZEN", cls: "is-passed" },
                          { lbl: "PENDING", cls: "is-current" },
                          { lbl: "EXEC", cls: "" },
                          { lbl: "DONE", cls: "" },
                        ].map((s) => (
                          <div key={s.lbl} className={`state-node ${s.cls}`}>
                            <span className="state-dot" />
                            <span className="mono" style={{ fontSize: 12, fontWeight: 600 }}>
                              {s.lbl}
                            </span>
                          </div>
                        ))}
                      </div>

                      <div style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: 10 }}>
                        {[
                          { g: "Guardian 01", st: "SIGNED", c: "var(--emerald)" },
                          { g: "Guardian 02", st: "SIGNED", c: "var(--emerald)" },
                          { g: "Guardian 03", st: "STANDBY", c: "var(--muted-foreground)" },
                        ].map((gd, idx) => (
                          <div
                            key={gd.g}
                            className={`pipe-step ${idx < 2 ? "pipe-step--emerald" : ""}`}
                            style={{ flexDirection: "column", alignItems: "flex-start", gap: 4, ["--d" as any]: `${120 + idx * 120}ms` }}
                          >
                            <div style={{ width: "100%", display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
                              <strong>{gd.g}</strong>
                              <span className="mono" style={{ color: gd.c, fontWeight: 700, fontSize: 12 }}>{gd.st}</span>
                            </div>
                            <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>SLH-DSA-128s</span>
                          </div>
                        ))}
                      </div>

                      <div>
                        <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                          <span>Mandatory Timelock &amp; Dual-PQ Challenge Veto</span>
                          <span className="mono" style={{ color: "var(--copper)", fontWeight: 600 }}>
                            72h Delay · 48h Veto Window
                          </span>
                        </div>
                        <div className="meter-track">
                          <div className="meter-fill" style={{ width: "62%", background: "var(--copper)" }} />
                        </div>
                      </div>
                    </div>
                  )}

                  {/* Scene 5: Registry */}
                  {chapterIdx === 5 && (
                    <div className="showcase-card" style={{ flex: 1, justifyContent: "center", gap: 11 }}>
                      {[
                        { type: "PQVaultActive", sub: "0x4eF9...8B12 · Policy v3 · ML-DSA + SLH-DSA", blk: "Block #79,991,088", cls: "pipe-step--emerald", c: "var(--emerald)" },
                        { type: "ProtocolAuthorityProtected", sub: "0x1E4a...5d40 · Ownable Read-Back Verified", blk: "Block #79,991,090", cls: "pipe-step--emerald", c: "var(--teal)" },
                        { type: "PQCredentialRegistered", sub: "0x71C9...9A4E · PQ Key Commitment Only", blk: "Block #79,991,092", cls: "pipe-step--copper", c: "var(--copper)" },
                      ].map((rec, idx) => (
                        <div key={rec.type} className={`pipe-step ${rec.cls}`} style={{ ["--d" as any]: `${100 + idx * 140}ms` }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                            <CheckCircle2 size={16} color={rec.c} />
                            <div>
                              <strong style={{ display: "block", fontSize: 13 }}>{rec.type}</strong>
                              <span className="mono" style={{ fontSize: 12, color: "var(--muted-foreground)" }}>{rec.sub}</span>
                            </div>
                          </div>
                          <span className="mono" style={{ fontSize: 12, color: rec.c, fontWeight: 700 }}>{rec.blk}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="showcase-footer-bar">
                    <span className="mono">{activeChapter.footerLeft}</span>
                    <span>{activeChapter.footerRight}</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Band 2: 5-Pillar Hairline Strip */}
      <section id="pillars" className="pillars-band">
        <div className="pillars-strip">
          {[
            {
              icon: <Search size={18} color="var(--copper)" />,
              title: "Exposure Intelligence",
              desc: "Four independent risk dimensions with reproducible RPC evidence and explicit coverage limits.",
            },
            {
              icon: <Shield size={18} color="var(--copper)" />,
              title: "Quantum-Secure Treasury",
              desc: "Non-upgradeable vault enforcing ML-DSA-65 routine spend and SLH-DSA-128s dual approval.",
            },
            {
              icon: <Layers size={18} color="var(--copper)" />,
              title: "Protocol Protection",
              desc: "Selector-scoped Ownable authority adapter with onchain owner() read-back verification.",
            },
            {
              icon: <RotateCcw size={18} color="var(--copper)" />,
              title: "Independent Recovery",
              desc: "Optional PQ guardians snapshotted at proposal time so a stolen cold key cannot block recovery.",
            },
            {
              icon: <ShieldCheck size={18} color="var(--copper)" />,
              title: "Onchain Transparency",
              desc: "Domain-bound registry attestations that supersede automatically on every key rotation.",
            },
          ].map((p) => (
            <div key={p.title} className="pillar-cell glass-sheen">
              <span className="sheen-layer" aria-hidden="true" />
              {p.icon}
              <h3>{p.title}</h3>
              <p>{p.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Band 3: Sculpted Smoked-Obsidian Architecture Diagram with Animated Photon Streams */}
      <section id="architecture" className="arch-band">
        <div className="arch-inner">
          <div>
            <div
              className="mono"
              style={{
                fontSize: 12,
                letterSpacing: "0.1em",
                color: "var(--copper-hi)",
                marginBottom: 12,
              }}
            >
              BUILT FOR WHAT IS NEXT
            </div>
            <h2 className="serif" style={{ fontSize: 40, lineHeight: 1.08, marginBottom: 14 }}>
              Post-quantum by <em style={{ color: "var(--copper-hi)" }}>design.</em>
            </h2>
            <p style={{ fontSize: 14, color: "rgba(244,238,230,0.78)", marginBottom: 20 }}>
              CaldaPQ combines X Layer&apos;s native NIST FIPS 204 and FIPS 205 precompiles with
              strict non-upgradeable Solidity custody. Zero EOA admin keys, zero upgrade proxies,
              zero arbitrary external calls.
            </p>
            <button
              type="button"
              className="btn btn-outline"
              style={{
                background: "rgba(255,255,255,0.06)",
                color: "#f4eee6",
                borderColor: "rgba(223,162,111,0.5)",
              }}
              onClick={() => onLaunchApp("vaults")}
            >
              Inspect Vault Architecture
              <ArrowRight size={14} />
            </button>
          </div>

          <div className="arch-diagram-card glass-sheen glass-sheen-dark">
            <span className="sheen-layer" aria-hidden="true" />
            <div className="arch-diagram">
              <div className="arch-col-left">
                <button
                  type="button"
                  className={`arch-node ${activeArch === "ml" ? "is-lit" : ""}`}
                  onClick={() => {
                    setArchPaused(true);
                    setActiveArch("ml");
                  }}
                >
                  <div className="arch-node-title">ML-DSA-65</div>
                  <div className="arch-node-meta mono">FIPS 204 · 9,006g</div>
                </button>
                <button
                  type="button"
                  className={`arch-node ${activeArch === "slh" ? "is-lit" : ""}`}
                  onClick={() => {
                    setArchPaused(true);
                    setActiveArch("slh");
                  }}
                >
                  <div className="arch-node-title">SLH-DSA-128s</div>
                  <div className="arch-node-meta mono">FIPS 205 · 30,000g</div>
                </button>
              </div>

              <svg className="arch-svg-connector" viewBox="0 0 36 144" fill="none" aria-hidden="true">
                <path
                  id="lp-trace-ml"
                  className={`trace-base ${hotTraces.has("ml") ? "is-hot" : ""}`}
                  d="M0 34 H14 C18 34 18 38 18 42 V66 C18 70 22 72 26 72 H36"
                />
                <path
                  className={`trace-stream ${hotTraces.has("ml") ? "is-hot" : ""}`}
                  d="M0 34 H14 C18 34 18 38 18 42 V66 C18 70 22 72 26 72 H36"
                />
                <path
                  id="lp-trace-slh"
                  className={`trace-base ${hotTraces.has("slh") ? "is-hot" : ""}`}
                  d="M0 110 H14 C18 110 18 106 18 102 V78 C18 74 22 72 26 72 H36"
                />
                <path
                  className={`trace-stream ${hotTraces.has("slh") ? "is-hot" : ""}`}
                  d="M0 110 H14 C18 110 18 106 18 102 V78 C18 74 22 72 26 72 H36"
                />
                <circle cx="33" cy="72" r="2.8" fill="#E6A971" />
                {motionEnabled && (
                  <>
                    <circle r="3.2" fill="#FFF4E4">
                      <animateMotion dur="1.7s" repeatCount="indefinite">
                        <mpath href="#lp-trace-ml" />
                      </animateMotion>
                    </circle>
                    <circle r="2.6" fill="#DFA26F">
                      <animateMotion dur="2.4s" begin="0.8s" repeatCount="indefinite">
                        <mpath href="#lp-trace-slh" />
                      </animateMotion>
                    </circle>
                  </>
                )}
              </svg>

              <div className="arch-core">
                <img
                  src="/assets/caldapq-logo-256.png"
                  alt="CaldaPQ Vault"
                  style={{ width: 36, height: 36, borderRadius: 10 }}
                />
                <div className="serif" style={{ fontSize: 16, fontWeight: 700, color: "#fff" }}>
                  CaldaPQ
                </div>
                <div style={{ fontSize: 12, color: "var(--copper-hi)" }}>Immutable Vault</div>
              </div>

              <svg className="arch-svg-connector" viewBox="0 0 36 144" fill="none" aria-hidden="true">
                <path
                  id="lp-trace-assets"
                  className={`trace-base ${hotTraces.has("assets") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 68 16 64 V22 C16 18 20 18 24 18 H36"
                />
                <path
                  className={`trace-stream ${hotTraces.has("assets") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 68 16 64 V22 C16 18 20 18 24 18 H36"
                />
                <path
                  id="lp-trace-protocols"
                  className={`trace-base ${hotTraces.has("protocols") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 68 16 64 V56 C16 54 20 54 24 54 H36"
                />
                <path
                  className={`trace-stream ${hotTraces.has("protocols") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 68 16 64 V56 C16 54 20 54 24 54 H36"
                />
                <path
                  id="lp-trace-recovery"
                  className={`trace-base ${hotTraces.has("recovery") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 76 16 80 V88 C16 90 20 90 24 90 H36"
                />
                <path
                  className={`trace-stream ${hotTraces.has("recovery") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 76 16 80 V88 C16 90 20 90 24 90 H36"
                />
                <path
                  id="lp-trace-registry"
                  className={`trace-base ${hotTraces.has("registry") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 76 16 80 V122 C16 126 20 126 24 126 H36"
                />
                <path
                  className={`trace-stream ${hotTraces.has("registry") ? "is-hot" : ""}`}
                  d="M0 72 H12 C16 72 16 76 16 80 V122 C16 126 20 126 24 126 H36"
                />
                <circle cx="3" cy="72" r="2.8" fill="#E6A971" />
                {motionEnabled && (
                  <>
                    <circle r="3" fill="#FFF4E4">
                      <animateMotion dur="1.9s" begin="0.3s" repeatCount="indefinite">
                        <mpath href="#lp-trace-assets" />
                      </animateMotion>
                    </circle>
                    <circle r="2.5" fill="#DFA26F">
                      <animateMotion dur="2.3s" begin="0.9s" repeatCount="indefinite">
                        <mpath href="#lp-trace-protocols" />
                      </animateMotion>
                    </circle>
                    <circle r="2.5" fill="#DFA26F">
                      <animateMotion dur="2.6s" begin="1.5s" repeatCount="indefinite">
                        <mpath href="#lp-trace-recovery" />
                      </animateMotion>
                    </circle>
                    <circle r="2.5" fill="#DFA26F">
                      <animateMotion dur="2.4s" begin="0.6s" repeatCount="indefinite">
                        <mpath href="#lp-trace-registry" />
                      </animateMotion>
                    </circle>
                  </>
                )}
              </svg>

              <div className="arch-col-right">
                {(
                  [
                    ["assets", "Assets", <Lock key="l" size={14} color="#dfa26f" />],
                    ["protocols", "Protocols", <Layers key="p" size={14} color="#dfa26f" />],
                    ["recovery", "Recovery", <RotateCcw key="r" size={14} color="#dfa26f" />],
                    ["registry", "Registry", <Activity key="a" size={14} color="#dfa26f" />],
                  ] as Array<[ArchKey, string, React.ReactNode]>
                ).map(([k, lbl, ico]) => (
                  <button
                    key={k}
                    type="button"
                    className={`arch-out-item ${activeArch === k ? "is-lit" : ""}`}
                    onClick={() => {
                      setArchPaused(true);
                      setActiveArch(k);
                    }}
                  >
                    {ico}
                    <span>{lbl}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="arch-caption-row">
              <span>{ARCH_NOTES[activeArch]}</span>
              <span className="mono" style={{ color: "var(--copper-hi)", whiteSpace: "nowrap" }}>
                Chain 196 Native
              </span>
            </div>
          </div>

          <div className="arch-metrics">
            <div className="mono" style={{ fontSize: 12, letterSpacing: "0.08em", color: "var(--copper-hi)" }}>
              VERIFIED CONTRACT GUARANTEES
            </div>
            <div className="arch-metric-grid">
              <div>
                <div className="serif num" style={{ fontSize: 28, fontWeight: 600 }}>
                  100%
                </div>
                <div style={{ fontSize: 12, color: "rgba(244,238,230,0.72)" }}>
                  Non-Upgradeable
                </div>
              </div>
              <div>
                <div className="serif num" style={{ fontSize: 28, fontWeight: 600 }}>
                  0
                </div>
                <div style={{ fontSize: 12, color: "rgba(244,238,230,0.72)" }}>
                  EOA Admin Keys
                </div>
              </div>
              <div>
                <div className="serif num" style={{ fontSize: 28, fontWeight: 600 }}>
                  2
                </div>
                <div style={{ fontSize: 12, color: "rgba(244,238,230,0.72)" }}>
                  PQ Precompiles
                </div>
              </div>
            </div>
            <div style={{ fontSize: 12.5, color: "rgba(244,238,230,0.76)" }}>
              Protected operations execute strictly through onchain ML-DSA-65 and SLH-DSA-128s
              authorization rules. Your EVM wallet pays gas transport only.
            </div>
          </div>
        </div>
      </section>

      {/* Band 4: Liquid-Glass Commercialization Tiers (with Smoked-Obsidian Glowing Center Tier) */}
      <section id="tiers" className="tiers-band">
        <div style={{ textAlign: "center", maxWidth: 680, margin: "0 auto" }}>
          <span className="badge badge-copper" style={{ marginBottom: 12 }}>
            ALL PLANS $0 DURING X LAYER POST-QUANTUM SEASON BETA
          </span>
          <h2 className="serif" style={{ fontSize: 38, lineHeight: 1.15 }}>
            Free for individuals. Built for protocols.
          </h2>
          <p style={{ color: "var(--ink-soft)", marginTop: 10 }}>
            Every individual X Layer wallet can scan addresses, generate keys, and deploy immutable
            PQ vaults at zero protocol fee. Commercial plans fund protocol monitoring, SLAs, and
            high-throughput Exposure API access.
          </p>
        </div>

        <div className="tiers-grid">
          <div className="glass-panel tier-card glass-sheen">
            <span className="sheen-layer" aria-hidden="true" />
            <div style={{ position: "relative", zIndex: 2 }}>
              <div className="mono" style={{ fontSize: 12, color: "var(--copper)", fontWeight: 600 }}>
                01 / INDIVIDUALS &amp; HOLDERS
              </div>
              <div className="serif num" style={{ fontSize: 38, fontWeight: 600, margin: "10px 0 4px" }}>
                $0 <span style={{ fontSize: 14, fontWeight: 500, color: "var(--muted-foreground)" }}>/ forever</span>
              </div>
              <p style={{ fontSize: 13, color: "var(--ink-soft)", marginBottom: 16 }}>
                Non-custodial personal post-quantum vault and free unlimited 4D scanning.
              </p>
              <ul className="tier-list">
                <li><CheckCircle2 size={15} color="var(--emerald)" /> Unlimited free 4D Exposure Scans</li>
                <li><CheckCircle2 size={15} color="var(--emerald)" /> Immutable ML-DSA + SLH-DSA Vault</li>
                <li><CheckCircle2 size={15} color="var(--emerald)" /> AES-256-GCM Encrypted Offline Backup</li>
                <li><CheckCircle2 size={15} color="var(--emerald)" /> Optional PQ Guardian Recovery</li>
              </ul>
            </div>
            <button
              type="button"
              className="btn btn-outline"
              onClick={() => onLaunchApp("vaults")}
            >
              Launch Personal Vault
            </button>
          </div>

          <div className="tier-card tier-card--obsidian glass-sheen glass-sheen-dark">
            <span className="sheen-layer" aria-hidden="true" />
            <span className="tier-rim-glint" aria-hidden="true" />
            <div style={{ position: "relative", zIndex: 2 }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
                <span className="mono" style={{ fontSize: 12, color: "var(--copper-hi)", fontWeight: 600 }}>
                  02 / PROTOCOL &amp; DAO GUARD
                </span>
                <span
                  className="mono"
                  style={{
                    fontSize: 12,
                    padding: "3px 9px",
                    borderRadius: 999,
                    background: "rgba(223,162,111,0.16)",
                    border: "1px solid rgba(223,162,111,0.44)",
                    color: "#f6dec8",
                  }}
                >
                  Core B2B
                </span>
              </div>
              <div className="serif num" style={{ fontSize: 38, fontWeight: 600, margin: "10px 0 4px", color: "#fff" }}>
                $149 <span style={{ fontSize: 14, fontWeight: 500, color: "rgba(247,242,235,0.68)" }}>USDT/mo ($0 Beta)</span>
              </div>
              <p style={{ fontSize: 13, color: "rgba(247,242,235,0.78)", marginBottom: 16 }}>
                Protect Ownable admin authority and treasury policies across DeFi deployments.
              </p>
              <ul className="tier-list" style={{ color: "rgba(247,242,235,0.88)" }}>
                <li><CheckCircle2 size={15} color="#dfa26f" /> Dedicated Selector-Scoped Ownable Adapter</li>
                <li><CheckCircle2 size={15} color="#dfa26f" /> Verified Registry Attestation Badges</li>
                <li><CheckCircle2 size={15} color="#dfa26f" /> Real-Time Freeze &amp; Proposal Alerts</li>
                <li><CheckCircle2 size={15} color="#dfa26f" /> Multi-Guardian Snapshot Coordination</li>
              </ul>
            </div>
            <button
              type="button"
              className="btn"
              style={{
                position: "relative",
                zIndex: 2,
                background: "#f6f0e8",
                color: "#141210",
                fontWeight: 700,
              }}
              onClick={() => onLaunchApp("protocols")}
            >
              Protect a Protocol
              <ArrowRight size={14} />
            </button>
          </div>

          <div className="glass-panel tier-card glass-sheen">
            <span className="sheen-layer" aria-hidden="true" />
            <div style={{ position: "relative", zIndex: 2 }}>
              <div className="mono" style={{ fontSize: 12, color: "var(--copper)", fontWeight: 600 }}>
                03 / PLATFORM &amp; EXPOSURE API
              </div>
              <div className="serif num" style={{ fontSize: 38, fontWeight: 600, margin: "10px 0 4px" }}>
                $499 <span style={{ fontSize: 14, fontWeight: 500, color: "var(--muted-foreground)" }}>USDT/mo ($0 Beta)</span>
              </div>
              <p style={{ fontSize: 13, color: "var(--ink-soft)", marginBottom: 16 }}>
                Embed CaldaPQ 4D Quantum Exposure intelligence directly inside wallets and exchanges.
              </p>
              <ul className="tier-list">
                <li><CheckCircle2 size={15} color="var(--copper)" /> High-Throughput REST Scanner API</li>
                <li><CheckCircle2 size={15} color="var(--copper)" /> Block-Aware Reproducible Evidence JSON</li>
                <li><CheckCircle2 size={15} color="var(--copper)" /> Webhook Posture Drift Monitoring</li>
                <li><CheckCircle2 size={15} color="var(--copper)" /> Dedicated X Layer Archive Indexing</li>
              </ul>
            </div>
            <button
              type="button"
              className="btn btn-outline"
              onClick={() => onLaunchApp("scanner")}
            >
              Explore Scanner API
            </button>
          </div>
        </div>
      </section>

      <footer className="landing-footer">
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <img
            src="/assets/caldapq-logo-256.png"
            alt="CaldaPQ"
            style={{ width: 22, height: 22, borderRadius: 6 }}
          />
          <span>
            CaldaPQ v2.0 · Unaudited Beta on X Layer (Chain 196 / Testnet 1952). Contracts are
            non-upgradeable.
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <button
            type="button"
            className="btn btn-outline btn-sm"
            onClick={() => setMotionEnabled((v) => !v)}
          >
            <Cpu size={13} />
            Motion: {motionEnabled ? "On" : "Reduced"}
          </button>
          <a
            href="/privacy"
            className="btn btn-ghost btn-sm"
            onClick={(e) => {
              e.preventDefault();
              onOpenLegal("privacy");
            }}
          >
            Privacy
          </a>
          <a
            href="/terms"
            className="btn btn-ghost btn-sm"
            onClick={(e) => {
              e.preventDefault();
              onOpenLegal("terms");
            }}
          >
            Terms
          </a>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => onLaunchApp("registry")}
          >
            Registry &amp; Attestations
          </button>
        </div>
      </footer>
    </div>
  );
};
