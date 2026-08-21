import React, { useState, useEffect, useRef, useCallback, useMemo } from "react";
import {
  Home, Search, Heart, MessageCircle, Send, Bookmark, User, Camera, X,
  LogOut, Play, Pause, Image as ImageIcon, MoreHorizontal, Check, CheckCheck,
  Sparkles, Zap, LayoutGrid, Volume2, VolumeX, Mic, Video, RefreshCw, ArrowLeft,
  Plus, Film, Lock, Mail, Eye, EyeOff, AtSign, Loader2, Music, Compass, MapPin,
  Aperture, SlidersHorizontal, Shield, ShieldCheck, KeyRound, Command, Palette,
  Bell, Trash2, Undo2, Flag, EyeOff as Hide, Download, Timer, Grid3x3,
  Type, Sun, Moon, Accessibility, AlertTriangle, Fingerprint, ChevronRight, Settings
} from "lucide-react";

/* ══════════════════════════════════════════════════════════════════════════
   AURA v2 — a social platform that treats your data like it's yours

   SECURITY MODEL (all client-side, all verifiable in this file)
     · Passwords never stored. PBKDF2-SHA256, 210k iterations, 16-byte random
       salt per account → only salt + derived hash persist.
     · Verification uses a constant-time comparison (no early exit).
     · Your posts, chats and drafts are sealed with AES-GCM 256 using a key
       derived from your password. Storage holds ciphertext + IV, nothing else.
     · Sessions expire on idle and re-lock behind the password. The vault key
       lives only in memory and is dropped on lock.
     · Failed sign-ins back off exponentially and lock the account temporarily.
     · Every piece of user text is normalised, de-zero-widthed, length-capped
       and escaped before it renders. Links are http/https only, noopener.

   DESIGN
     Signature: every post carries its own tint. The dominant colour of the
     image bleeds into the page behind the card, so scrolling the feed feels
     like walking past lit windows. Four aurora themes recolour the whole app.
   ══════════════════════════════════════════════════════════════════════════ */

/* ───────────────────────────── theme engine ───────────────────────────── */
const THEMES = {
  aurora: { label: "Aurora", ink: "#070912", veil: "#0F1226", a: "#7C5CFF", b: "#23E0C8", c: "#FF7A59", mist: "#A5AECB", dim: "#5A6183", line: "rgba(165,174,203,0.14)" },
  ember:  { label: "Ember",  ink: "#0B0705", veil: "#1A100B", a: "#FF7A59", b: "#FBBF24", c: "#F472B6", mist: "#C6B4A6", dim: "#7A6455", line: "rgba(198,180,166,0.16)" },
  frost:  { label: "Frost",  ink: "#050B12", veil: "#0C1522", a: "#38BDF8", b: "#A78BFA", c: "#22D3EE", mist: "#9FB3C8", dim: "#5B7189", line: "rgba(159,179,200,0.16)" },
  bloom:  { label: "Bloom",  ink: "#0C0512", veil: "#170A1F", a: "#F472B6", b: "#A78BFA", c: "#FBBF24", mist: "#C4AFD0", dim: "#7B6188", line: "rgba(196,175,208,0.16)" },
};
const V = (n) => `var(--au-${n})`;
const themeVars = (key, scale) => {
  const t = THEMES[key] || THEMES.aurora;
  return {
    "--au-ink": t.ink, "--au-veil": t.veil, "--au-a": t.a, "--au-b": t.b,
    "--au-c": t.c, "--au-mist": t.mist, "--au-dim": t.dim, "--au-line": t.line,
    "--au-grad": `linear-gradient(120deg, ${t.a}, ${t.b} 60%, ${t.c})`,
    fontSize: scale + "px",
  };
};

/* ──────────────────────────────── crypto ──────────────────────────────── */
const TE = new TextEncoder(), TD = new TextDecoder();
const ITER_PW = 210000, ITER_VAULT = 120000;

const b64 = (buf) => {
  const bytes = new Uint8Array(buf); let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
};
const unb64 = (str) => Uint8Array.from(atob(str), (ch) => ch.charCodeAt(0));
const randBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

const baseKey = (pw) => crypto.subtle.importKey("raw", TE.encode(pw), "PBKDF2", false, ["deriveBits", "deriveKey"]);

async function derivePasswordHash(pw, saltBytes) {
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: saltBytes, iterations: ITER_PW, hash: "SHA-256" }, await baseKey(pw), 256);
  return new Uint8Array(bits);
}
async function createCredential(pw) {
  const salt = randBytes(16);
  const hash = await derivePasswordHash(pw, salt);
  return { salt: b64(salt), hash: b64(hash), iter: ITER_PW, alg: "PBKDF2-SHA256" };
}
/* constant time: always walks every byte */
const equalBytes = (x, y) => {
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
};
async function verifyCredential(pw, cred) {
  const got = await derivePasswordHash(pw, unb64(cred.salt));
  return equalBytes(got, unb64(cred.hash));
}
async function deriveVaultKey(pw, saltB64) {
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: unb64(saltB64), iterations: ITER_VAULT, hash: "SHA-256" },
    await baseKey(pw + "::vault"), { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}
async function seal(key, data) {
  const iv = randBytes(12);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, TE.encode(JSON.stringify(data)));
  return { v: 2, iv: b64(iv), ct: b64(ct) };
}
async function unseal(key, box) {
  const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, key, unb64(box.ct));
  return JSON.parse(TD.decode(pt));
}

/* password quality — heuristic, no library, no network */
const WEAK = ["password", "123456", "qwerty", "letmein", "admin", "welcome", "iloveyou", "111111", "abc123", "monkey", "dragon", "aura"];
function strengthOf(pw) {
  if (!pw) return { score: 0, label: "Empty", tips: ["Start typing"] };
  const lower = pw.toLowerCase();
  if (WEAK.some((w) => lower === w || lower.startsWith(w))) return { score: 0, label: "Too common", tips: ["This one is on every cracking list"] };
  let score = 0;
  const tips = [];
  pw.length >= 12 ? (score += 2) : pw.length >= 8 ? (score += 1) : tips.push("Use 12+ characters");
  /[a-z]/.test(pw) && /[A-Z]/.test(pw) ? score++ : tips.push("Mix upper and lower case");
  /\d/.test(pw) ? score++ : tips.push("Add a number");
  /[^A-Za-z0-9]/.test(pw) ? score++ : tips.push("Add a symbol");
  if (/(.)\1{2,}/.test(pw)) { score--; tips.push("Avoid repeated runs like aaa"); }
  if (/^\d+$/.test(pw)) { score--; tips.push("Digits only is guessable"); }
  score = Math.max(0, Math.min(5, score));
  return { score, label: ["Very weak", "Weak", "Fair", "Good", "Strong", "Excellent"][score], tips };
}

/* ─────────────────────────── input hardening ──────────────────────────── */
const ZERO_WIDTH = /[\u200B-\u200D\uFEFF\u2060\u180E]/g;
const CTRL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
function clean(input, max = 2200) {
  return String(input == null ? "" : input)
    .normalize("NFKC").replace(ZERO_WIDTH, "").replace(CTRL, "")
    .replace(/</g, "‹").replace(/>/g, "›")
    .replace(/\s{4,}/g, "   ").slice(0, max).trim();
}
const cleanHandle = (h) => clean(h, 24).toLowerCase().replace(/[^a-z0-9._]/g, "").replace(/^[._]+/, "");
const safeHref = (u) => { try { const p = new URL(u); return p.protocol === "http:" || p.protocol === "https:" ? p.href : null; } catch { return null; } };
/* renders text with linkified http(s) only — never dangerouslySetInnerHTML */
const RichText = ({ text, tint }) => {
  const parts = String(text).split(/(\s+)/);
  return (
    <>
      {parts.map((p, i) => {
        const href = /^https?:\/\//i.test(p) ? safeHref(p) : null;
        if (href) return <a key={i} href={href} target="_blank" rel="noopener noreferrer nofollow" style={{ color: tint || V("b") }}>{p.replace(/^https?:\/\//, "")}</a>;
        if (/^[#@][\w.]+$/.test(p)) return <span key={i} style={{ color: tint || V("b") }}>{p}</span>;
        return <span key={i}>{p}</span>;
      })}
    </>
  );
};

/* ───────────────────────────── storage layer ──────────────────────────── */
const raw = {
  async get(k) { try { const r = await window.storage.get(k); return r ? JSON.parse(r.value) : null; } catch { return null; } },
  async set(k, v) { try { await window.storage.set(k, JSON.stringify(v)); return true; } catch { return false; } },
  async del(k) { try { await window.storage.delete(k); } catch { /* noop */ } },
};
const K_ACCOUNTS = "aura2:accounts";      // { handle: {cred, profile, createdAt} } — no secrets
const K_PREFS = "aura2:prefs";            // theme, motion, sound, scale — not sensitive
const K_VAULT = (h) => `aura2:vault:${h}`; // AES-GCM ciphertext only
const K_GUARD = "aura2:guard";            // failed attempt counters

/* ──────────────────────────── generative media ────────────────────────── */
const enc = (svg) => `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
const hash = (s) => { let h = 2166136261; const t = String(s); for (let i = 0; i < t.length; i++) { h ^= t.charCodeAt(i); h = Math.imul(h, 16777619); } return Math.abs(h); };
const PALETTES = [
  ["#7C5CFF", "#23E0C8", "#0B1030"], ["#FF7A59", "#7C5CFF", "#140B24"],
  ["#23E0C8", "#3B82F6", "#04121C"], ["#F472B6", "#7C5CFF", "#1A0A20"],
  ["#FBBF24", "#FF7A59", "#1C1005"], ["#34D399", "#23E0C8", "#04180F"],
  ["#60A5FA", "#A78BFA", "#0A0D2A"], ["#FB7185", "#FBBF24", "#210A12"],
];
const tintOf = (seed) => PALETTES[hash(seed) % PALETTES.length][0];

const avatar = (seed) => {
  const h = hash(seed), [c1, c2] = PALETTES[h % PALETTES.length];
  const t = String(seed).replace(/[^a-zA-Z]/g, "").slice(0, 2).toUpperCase() || "AU";
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${c1}"/><stop offset="1" stop-color="${c2}"/></linearGradient></defs><rect width="200" height="200" rx="100" fill="url(#g)"/><circle cx="${h % 200}" cy="${(h * 3) % 200}" r="70" fill="#fff" opacity="0.12"/><text x="100" y="129" font-family="Outfit,Inter,sans-serif" font-size="76" font-weight="600" fill="#fff" text-anchor="middle" opacity="0.95">${t}</text></svg>`);
};
const artwork = (seed, w = 900, h = 900) => {
  const n = hash(seed), p = PALETTES[n % PALETTES.length];
  const blobs = Array.from({ length: 6 }, (_, k) => {
    const m = hash(seed + "b" + k);
    return `<circle cx="${m % w}" cy="${(m * 7) % h}" r="${100 + (m % 260)}" fill="${p[k % 2]}" opacity="0.5"/>`;
  }).join("");
  const rays = Array.from({ length: 3 }, (_, k) => {
    const m = hash(seed + "r" + k);
    return `<rect x="${m % w}" y="-120" width="${20 + (m % 90)}" height="${h + 240}" fill="#ffffff" opacity="0.05" transform="rotate(${(m % 50) - 25} ${w / 2} ${h / 2})"/>`;
  }).join("");
  return enc(`<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}"><defs><filter id="f"><feGaussianBlur stdDeviation="70"/></filter><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${p[2]}"/><stop offset="1" stop-color="${p[0]}"/></linearGradient></defs><rect width="${w}" height="${h}" fill="url(#bg)"/><g filter="url(#f)">${blobs}</g>${rays}</svg>`);
};
/* average colour of a canvas → the post's tint */
function tintFromCanvas(cvs) {
  try {
    const s = document.createElement("canvas"); s.width = 12; s.height = 12;
    const ctx = s.getContext("2d"); ctx.drawImage(cvs, 0, 0, 12, 12);
    const d = ctx.getImageData(0, 0, 12, 12).data;
    let r = 0, g = 0, b = 0;
    for (let i = 0; i < d.length; i += 4) { r += d[i]; g += d[i + 1]; b += d[i + 2]; }
    const n = d.length / 4, lift = (x) => Math.min(255, Math.round((x / n) * 1.35 + 26));
    return `rgb(${lift(r)}, ${lift(g)}, ${lift(b)})`;
  } catch { return "#7C5CFF"; }
}

/* ───────────────────────────── seed world ─────────────────────────────── */
const PEOPLE = [
  { u: "nova.ray", n: "Nova Ray", bio: "light chaser · 35mm · dhaka↔oslo", verified: true },
  { u: "kai.builds", n: "Kai Rahman", bio: "shipping small things daily", verified: false },
  { u: "lumen.studio", n: "Lumen Studio", bio: "we make rooms glow", verified: true },
  { u: "ayesha.x", n: "Ayesha Karim", bio: "film photos + cold coffee", verified: false },
  { u: "drone.diary", n: "Drone Diary", bio: "300m up, every sunday", verified: true },
  { u: "tanvir", n: "Tanvir Hasan", bio: "bass player. bad cook.", verified: false },
  { u: "mint.cafe", n: "Mint Café", bio: "banani · 8am–11pm", verified: false },
  { u: "rafi.shots", n: "Rafi Ahmed", bio: "street, rain, neon", verified: true },
];
const findUser = (u, me) => (me && u === me.u ? me : PEOPLE.find((p) => p.u === u) || { u, n: u, bio: "", verified: false });
const CAPTIONS = [
  "shot this at 5:41am and then went straight back to sleep",
  "the whole roll was blurry except this one. keeping it #filmisnotdead",
  "day 214 of building in public — the hard part was never the code",
  "she said pick a filter, i picked all of them",
  "rooftop, one cup of tea, zero plans",
  "monsoon does this to the city every year and i still stop walking",
  "new lens. first frame. no edits.",
  "we opened at 8 and sold out by 3 — thank you, seriously",
];
const PLACES = ["Dhaka, Bangladesh", "Banani", "Cox's Bazar", "Oslo, Norway", "Old Town", "Rooftop 9F", ""];

const seedPosts = () => Array.from({ length: 10 }, (_, i) => {
  const p = PEOPLE[i % PEOPLE.length], h = hash("post" + i);
  return {
    id: "p" + i, user: p.u, media: artwork("post" + i), type: i % 4 === 1 ? "reel" : "photo",
    tint: tintOf("post" + i), caption: CAPTIONS[i % CAPTIONS.length], place: PLACES[h % PLACES.length],
    likes: 120 + (h % 9000), liked: false, saved: false, ts: Date.now() - (i + 1) * 3600000 * (1 + (h % 20)),
    comments: [
      { id: "c" + i + "a", user: PEOPLE[(i + 3) % PEOPLE.length].u, text: "this is unreal", ts: Date.now() - 3600000 },
      { id: "c" + i + "b", user: PEOPLE[(i + 5) % PEOPLE.length].u, text: "ok but where is this 👀", ts: Date.now() - 1800000 },
    ],
    audio: i % 4 === 1 ? "original audio · " + p.u : null,
  };
});
const seedStories = () => PEOPLE.slice(0, 7).map((p) => ({
  user: p.u, seen: false,
  slides: Array.from({ length: 1 + (hash(p.u) % 3) }, (_, k) => ({
    media: artwork("story" + p.u + k, 720, 1280),
    text: k === 0 ? ["good morning", "on location", "look at this light", "day off", "new work ↓"][hash(p.u + k) % 5] : "",
  })),
}));
const REPLIES = ["haha okay okay that's fair", "send me the location?", "i'm heading out in 20, usual spot", "no way you actually did it 😭", "just saw your post, that last frame is insane", "call me when you're free", "🔥🔥", "i'll check and get back to you"];
const seedChats = () => PEOPLE.slice(0, 6).map((p, i) => ({
  id: "t" + i, user: p.u, online: i % 3 === 0,
  messages: [
    { id: "m0", from: p.u, text: "yo, you free this weekend?", ts: Date.now() - 7200000, seen: true },
    { id: "m1", from: "me", text: "should be, why?", ts: Date.now() - 7100000, seen: true },
    { id: "m2", from: p.u, text: REPLIES[i % REPLIES.length], ts: Date.now() - 600000 * (i + 1), seen: i > 1 },
  ],
}));
const seedNotifs = () => Array.from({ length: 9 }, (_, i) => {
  const p = PEOPLE[(i + 2) % PEOPLE.length];
  const kinds = ["liked your post", "started following you", "commented: “this is unreal”", "mentioned you in a comment", "liked your reel"];
  return { id: "n" + i, user: p.u, text: kinds[i % kinds.length], ts: Date.now() - i * 5400000, follow: i % 5 === 1, thumb: artwork("post" + (i % 10)) };
});

/* ──────────────────────────────── utils ───────────────────────────────── */
const ago = (ts) => {
  const s = Math.floor((Date.now() - ts) / 1000);
  if (s < 60) return "now";
  if (s < 3600) return Math.floor(s / 60) + "m";
  if (s < 86400) return Math.floor(s / 3600) + "h";
  if (s < 604800) return Math.floor(s / 86400) + "d";
  return Math.floor(s / 604800) + "w";
};
const compact = (n) => (n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(1) + "K" : String(n));
const px = (n) => n + "px";

/* ═════════════════════════════ primitives ═════════════════════════════ */

/* soft UI sound, off by default, generated — no audio files */
function useChime(enabled) {
  const ctxRef = useRef(null);
  return useCallback((freq = 660, dur = 0.07) => {
    if (!enabled) return;
    try {
      if (!ctxRef.current) ctxRef.current = new (window.AudioContext || window.webkitAudioContext)();
      const ac = ctxRef.current, o = ac.createOscillator(), g = ac.createGain();
      o.type = "sine"; o.frequency.value = freq;
      g.gain.setValueAtTime(0.0001, ac.currentTime);
      g.gain.exponentialRampToValueAtTime(0.06, ac.currentTime + 0.01);
      g.gain.exponentialRampToValueAtTime(0.0001, ac.currentTime + dur);
      o.connect(g); g.connect(ac.destination); o.start(); o.stop(ac.currentTime + dur + 0.02);
    } catch { /* audio unavailable */ }
  }, [enabled]);
}

class Boundary extends React.Component {
  constructor(p) { super(p); this.state = { err: null }; }
  static getDerivedStateFromError(err) { return { err }; }
  render() {
    if (!this.state.err) return this.props.children;
    return (
      <div className="flex min-h-screen flex-col items-center justify-center gap-4 px-8 text-center" style={{ background: "#070912", color: "#fff" }}>
        <AlertTriangle size={30} color="#FF7A59" />
        <p style={{ fontSize: 15 }}>Something in the interface stopped responding.</p>
        <p style={{ fontSize: 13, color: "#A5AECB", maxWidth: 340 }}>Your saved data is untouched. Reload to pick up where you left off.</p>
        <button onClick={() => this.setState({ err: null })} className="rounded-full px-5 py-2.5 font-semibold" style={{ background: "#7C5CFF", fontSize: 14 }}>Try again</button>
      </div>
    );
  }
}

const Avatar = ({ u, size = 40, ring = false, seen = false, onClick, label }) => {
  const inner = (
    <>
      {ring && (
        <span className="absolute inset-0 rounded-full" style={{
          padding: 2,
          background: seen ? "rgba(150,160,190,0.35)" : `conic-gradient(from 0deg, ${V("a")}, ${V("b")}, ${V("c")}, ${V("a")})`,
          WebkitMask: "linear-gradient(#000 0 0) content-box, linear-gradient(#000 0 0)",
          WebkitMaskComposite: "xor", maskComposite: "exclude",
        }} />
      )}
      <img src={avatar(u)} alt="" className="rounded-full object-cover" style={{ width: size, height: size, padding: ring ? 4 : 0 }} />
    </>
  );
  const style = { width: size, height: size };
  return onClick
    ? <button onClick={onClick} aria-label={label || `Open ${u}'s profile`} className="relative shrink-0 rounded-full" style={style}>{inner}</button>
    : <span className="relative inline-block shrink-0 rounded-full" style={style}>{inner}</span>;
};

const Glass = ({ children, className = "", style = {} }) => (
  <div className={`rounded-3xl ${className}`} style={{
    background: "linear-gradient(160deg, rgba(255,255,255,0.07), rgba(255,255,255,0.02))",
    border: `1px solid ${V("line")}`, backdropFilter: "blur(18px)", ...style,
  }}>{children}</div>
);

const Skeleton = ({ h = 16, w = "100%", r = 8 }) => (
  <span className="au-shimmer block" style={{ height: h, width: w, borderRadius: r }} />
);

const FeedSkeleton = () => (
  <div className="px-4 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
    <div className="mb-3 flex items-center gap-3"><Skeleton h={38} w={38} r={99} /><div className="flex-1"><Skeleton h={11} w="38%" /><div style={{ height: 6 }} /><Skeleton h={9} w="22%" /></div></div>
    <Skeleton h={280} r={18} />
    <div style={{ height: 12 }} /><Skeleton h={11} w="60%" />
  </div>
);

/* modal shell: ESC to close, focus trap, restores focus, aria-modal */
const Sheet = ({ children, onClose, label, align = "center", width = 520 }) => {
  const box = useRef(null), prev = useRef(null);
  useEffect(() => {
    prev.current = document.activeElement;
    const node = box.current;
    if (node) { const f = node.querySelector("input,textarea,button,[tabindex]"); f && f.focus(); }
    const key = (e) => {
      if (e.key === "Escape") { e.stopPropagation(); onClose(); return; }
      if (e.key !== "Tab" || !node) return;
      const els = [...node.querySelectorAll('a[href],button:not([disabled]),textarea,input,select,[tabindex]:not([tabindex="-1"])')].filter((el) => el.offsetParent !== null);
      if (!els.length) return;
      const first = els[0], last = els[els.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    };
    document.addEventListener("keydown", key, true);
    return () => { document.removeEventListener("keydown", key, true); prev.current && prev.current.focus && prev.current.focus(); };
  }, [onClose]);
  return (
    <div role="dialog" aria-modal="true" aria-label={label} onMouseDown={onClose}
      className={`fixed inset-0 z-50 flex justify-center ${align === "bottom" ? "items-end sm:items-center" : "items-center"}`}
      style={{ background: "rgba(3,4,10,0.74)", backdropFilter: "blur(6px)" }}>
      <div ref={box} onMouseDown={(e) => e.stopPropagation()} className="au-rise w-full" style={{ maxWidth: width }}>{children}</div>
    </div>
  );
};

/* ─────────────────────── the aurora field (signature) ─────────────────── */
const AuroraField = ({ intensity = 1, motion = true, theme = "aurora" }) => {
  const ref = useRef(null), raf = useRef(0);
  useEffect(() => {
    const cvs = ref.current; if (!cvs) return;
    const ctx = cvs.getContext("2d"); if (!ctx) return;
    const t3 = THEMES[theme] || THEMES.aurora;
    let w = 0, h = 0, t = 0;
    const fit = () => {
      const d = Math.min(window.devicePixelRatio || 1, 2);
      w = cvs.clientWidth; h = cvs.clientHeight;
      cvs.width = Math.max(1, w * d); cvs.height = Math.max(1, h * d); ctx.setTransform(d, 0, 0, d, 0, 0);
    };
    fit();
    const ribbons = [
      { c: t3.a, amp: 0.16, sp: 0.00035, y: 0.34, th: 190 },
      { c: t3.b, amp: 0.12, sp: 0.00052, y: 0.52, th: 150 },
      { c: t3.c, amp: 0.09, sp: 0.00028, y: 0.68, th: 120 },
    ];
    const draw = () => {
      if (motion) t += 16;
      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = "lighter";
      ribbons.forEach((r, i) => {
        ctx.beginPath();
        for (let x = -20; x <= w + 20; x += 12) {
          const y = h * r.y + Math.sin(x * 0.004 + t * r.sp + i) * h * r.amp + Math.sin(x * 0.011 - t * r.sp * 1.7) * h * r.amp * 0.35;
          x === -20 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
        }
        const g = ctx.createLinearGradient(0, 0, w, 0);
        g.addColorStop(0, "transparent"); g.addColorStop(0.5, r.c); g.addColorStop(1, "transparent");
        ctx.strokeStyle = g; ctx.lineWidth = r.th * intensity;
        ctx.globalAlpha = 0.1 * intensity; ctx.filter = "blur(40px)"; ctx.stroke();
      });
      ctx.filter = "none"; ctx.globalAlpha = 1; ctx.globalCompositeOperation = "source-over";
      raf.current = requestAnimationFrame(draw);
    };
    draw();
    window.addEventListener("resize", fit);
    return () => { cancelAnimationFrame(raf.current); window.removeEventListener("resize", fit); };
  }, [intensity, motion, theme]);
  return <canvas ref={ref} aria-hidden="true" className="pointer-events-none absolute inset-0 h-full w-full" />;
};

const Wordmark = ({ size = 34, tag = true, spin = true }) => (
  <div className="flex items-center gap-2">
    <svg width={size} height={size} viewBox="0 0 48 48" className="shrink-0" aria-hidden="true">
      <defs><linearGradient id={"wm" + size} x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stopColor={V("a")} /><stop offset="0.55" stopColor={V("b")} /><stop offset="1" stopColor={V("c")} />
      </linearGradient></defs>
      <circle cx="24" cy="24" r="19" fill="none" stroke={`url(#wm${size})`} strokeWidth="3" strokeLinecap="round"
        strokeDasharray="94 26" className={spin ? "au-spin" : ""} style={{ transformOrigin: "24px 24px" }} />
      <circle cx="24" cy="24" r="9.5" fill="none" stroke={`url(#wm${size})`} strokeWidth="3" />
      <circle cx="33.5" cy="14.5" r="2.6" fill={V("c")} />
    </svg>
    {tag && <span className="au-display" style={{ fontSize: size * 0.7, color: "#fff" }}>aura</span>}
  </div>
);

/* pill button */
const Btn = ({ children, onClick, kind = "ghost", full, disabled, style = {}, ...rest }) => {
  const base = { fontSize: 14, fontWeight: 600, borderRadius: 999, padding: "10px 18px", transition: "transform .12s ease, opacity .12s" };
  const kinds = {
    solid: { background: V("grad"), color: "#07090f" },
    ghost: { background: "transparent", color: "#fff", border: `1px solid ${V("line")}` },
    quiet: { background: "rgba(255,255,255,0.06)", color: "#fff" },
    danger: { background: "rgba(255,77,79,0.14)", color: "#FF7A7A", border: "1px solid rgba(255,122,122,0.35)" },
  };
  return (
    <button onClick={onClick} disabled={disabled} {...rest}
      className={`inline-flex items-center justify-center gap-2 active:scale-95 disabled:opacity-50 ${full ? "w-full" : ""}`}
      style={{ ...base, ...kinds[kind], ...style }}>{children}</button>
  );
};

/* ═══════════════════════════════ AUTH ═══════════════════════════════════ */
const StrengthBar = ({ pw }) => {
  const s = strengthOf(pw);
  const colors = ["#FF4D4F", "#FF7A59", "#FBBF24", "#23E0C8", "#23E0C8", "#7C5CFF"];
  return (
    <div className="mt-2">
      <div className="flex gap-1" aria-hidden="true">
        {[0, 1, 2, 3, 4].map((i) => (
          <span key={i} className="h-1 flex-1 rounded-full" style={{ background: i < s.score ? colors[s.score] : "rgba(255,255,255,0.12)", transition: "background .2s" }} />
        ))}
      </div>
      <p className="mt-1.5 flex items-center justify-between" style={{ fontSize: 12, color: V("mist") }}>
        <span aria-live="polite">{s.label}</span>
        {s.tips[0] && s.score < 4 && <span style={{ color: V("dim") }}>{s.tips[0]}</span>}
      </p>
    </div>
  );
};

const Field = ({ icon, value, onChange, placeholder, type = "text", onEnter, autoFocus, id, hint }) => {
  const [show, setShow] = useState(false);
  const isPw = type === "password";
  return (
    <div className="au-field group relative">
      <span className="absolute top-1/2 -translate-y-1/2" style={{ left: 16, color: V("mist") }} aria-hidden="true">{icon}</span>
      <input id={id} autoFocus={autoFocus} value={value} placeholder={placeholder} aria-label={placeholder}
        type={isPw ? (show ? "text" : "password") : type}
        autoComplete={isPw ? "current-password" : "off"} autoCapitalize="none" spellCheck="false"
        onChange={(e) => onChange(e.target.value)} onKeyDown={(e) => e.key === "Enter" && onEnter && onEnter()}
        className="w-full rounded-2xl outline-none"
        style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 15, padding: "15px 46px 15px 46px" }} />
      {isPw && (
        <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide password" : "Show password"}
          className="absolute top-1/2 -translate-y-1/2" style={{ right: 14, color: V("mist") }}>
          {show ? <EyeOff size={18} /> : <Eye size={18} />}
        </button>
      )}
      {hint && <p style={{ fontSize: 12, color: V("dim"), marginTop: 6, paddingLeft: 4 }}>{hint}</p>}
    </div>
  );
};

const AuthScreen = ({ onSession, theme, motion }) => {
  const [mode, setMode] = useState("in");
  const [handle, setHandle] = useState("");
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [accounts, setAccounts] = useState({});
  const [guard, setGuard] = useState({});
  const [ready, setReady] = useState(false);
  const [enter, setEnter] = useState(false);

  useEffect(() => {
    (async () => {
      setAccounts((await raw.get(K_ACCOUNTS)) || {});
      setGuard((await raw.get(K_GUARD)) || {});
      setReady(true); setTimeout(() => setEnter(true), 60);
    })();
  }, []);

  const lockedFor = (h) => {
    const g = guard[h];
    if (!g || !g.until || g.until < Date.now()) return 0;
    return Math.ceil((g.until - Date.now()) / 1000);
  };

  const bumpGuard = async (h, ok) => {
    const next = { ...guard };
    if (ok) delete next[h];
    else {
      const fails = ((next[h] && next[h].fails) || 0) + 1;
      /* exponential backoff after the 3rd miss: 15s, 30s, 60s, 120s … capped 15m */
      const wait = fails >= 3 ? Math.min(900, 15 * Math.pow(2, fails - 3)) * 1000 : 0;
      next[h] = { fails, until: wait ? Date.now() + wait : 0, last: Date.now() };
    }
    setGuard(next); await raw.set(K_GUARD, next);
  };

  const submit = async () => {
    setErr(""); setNote("");
    const h = cleanHandle(handle);
    if (h.length < 3) return setErr("Usernames are at least 3 characters — letters, numbers, dots and underscores.");
    const wait = lockedFor(h);
    if (wait) return setErr(`Too many attempts. Try again in ${wait}s.`);

    if (mode === "up") {
      if (accounts[h]) return setErr("That username is taken on this device. Pick another or sign in.");
      if (strengthOf(pw).score < 2) return setErr("Choose a stronger password — 12+ characters with a mix of cases and a number.");
      if (pw !== pw2) return setErr("The two passwords don't match.");
      setBusy("Deriving your key (210,000 rounds)…");
      try {
        const cred = await createCredential(pw);
        const key = await deriveVaultKey(pw, cred.salt);
        const profile = { u: h, n: h, bio: "new here", verified: false, joined: Date.now() };
        const next = { ...accounts, [h]: { cred, profile, createdAt: Date.now() } };
        await raw.set(K_ACCOUNTS, next);
        onSession({ me: profile, key, cred, fresh: true });
      } catch (e) { setErr("Your browser blocked the crypto engine. Try a different browser."); }
      setBusy("");
      return;
    }

    const acct = accounts[h];
    setBusy("Checking…");
    /* even on unknown accounts we burn the same work — no timing oracle */
    const cred = acct ? acct.cred : { salt: b64(randBytes(16)), hash: b64(randBytes(32)), iter: ITER_PW };
    let ok = false;
    try { ok = await verifyCredential(pw, cred); } catch { /* fall through */ }
    setBusy("");
    if (!acct || !ok) {
      await bumpGuard(h, false);
      const fails = ((guard[h] && guard[h].fails) || 0) + 1;
      return setErr(fails >= 3 ? "Wrong username or password. Further attempts are being slowed down." : "Wrong username or password.");
    }
    await bumpGuard(h, true);
    setBusy("Unsealing your vault…");
    try {
      const key = await deriveVaultKey(pw, cred.salt);
      onSession({ me: acct.profile, key, cred, fresh: false });
    } catch { setErr("Could not unseal the vault with that password."); }
    setBusy("");
  };

  const known = Object.keys(accounts);

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden" style={{ background: V("ink"), padding: "40px 20px" }}>
      <AuroraField intensity={1} motion={motion} theme={theme} />
      <div className="pointer-events-none absolute inset-0" style={{
        opacity: 0.35,
        backgroundImage: "linear-gradient(rgba(165,174,203,0.06) 1px, transparent 1px), linear-gradient(90deg, rgba(165,174,203,0.06) 1px, transparent 1px)",
        backgroundSize: "56px 56px",
        maskImage: "radial-gradient(ellipse at center, #000 20%, transparent 72%)",
        WebkitMaskImage: "radial-gradient(ellipse at center, #000 20%, transparent 72%)",
      }} />

      <div className="relative z-10 w-full" style={{ maxWidth: 410 }}>
        <div className="mb-8 text-center" style={{ transition: "all .7s cubic-bezier(.2,.8,.3,1)", transform: enter ? "none" : "translateY(24px)", opacity: enter ? 1 : 0 }}>
          <div className="mb-5 flex justify-center"><Wordmark size={62} tag={false} spin={motion} /></div>
          <h1 className="au-display" style={{ fontSize: 42, lineHeight: 1, color: "#fff" }}>aura</h1>
          <p style={{ marginTop: 12, fontSize: 15, color: V("mist") }}>Post the light you find.</p>
        </div>

        <Glass style={{ padding: 24, boxShadow: `0 30px 80px -30px ${THEMES[theme].a}88` }}>
          <div className="relative mb-6 grid grid-cols-2 rounded-2xl p-1" style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}` }}>
            <span className="absolute rounded-xl" style={{
              top: 4, bottom: 4, width: "calc(50% - 4px)", background: V("grad"),
              transform: mode === "in" ? "translateX(4px)" : "translateX(calc(100% + 4px))", transition: "transform .3s cubic-bezier(.2,.8,.3,1)",
            }} />
            {[["in", "Sign in"], ["up", "Create account"]].map(([k, label]) => (
              <button key={k} onClick={() => { setMode(k); setErr(""); }} className="relative z-10 rounded-xl py-2.5"
                style={{ fontSize: 14, fontWeight: 500, color: mode === k ? "#07090f" : V("mist") }}>{label}</button>
            ))}
          </div>

          <div className="space-y-3">
            <Field icon={<AtSign size={18} />} value={handle} onChange={(v) => setHandle(v.slice(0, 24))} placeholder="username" onEnter={submit} />
            <Field icon={<Lock size={18} />} value={pw} onChange={setPw} placeholder="password" type="password" onEnter={submit} />
            {mode === "up" && (
              <>
                <StrengthBar pw={pw} />
                <Field icon={<KeyRound size={18} />} value={pw2} onChange={setPw2} placeholder="repeat password" type="password" onEnter={submit} />
              </>
            )}
          </div>

          {err && <p role="alert" className="mt-3 flex items-start gap-2" style={{ fontSize: 13, color: "#FF9A7A" }}><AlertTriangle size={15} className="mt-0.5 shrink-0" />{err}</p>}
          {note && <p className="mt-3" style={{ fontSize: 13, color: V("b") }}>{note}</p>}

          <Btn kind="solid" full onClick={submit} disabled={!!busy || !ready} style={{ marginTop: 20, padding: "15px 18px", fontSize: 15 }}>
            {busy ? <><Loader2 size={17} className="animate-spin" /> {busy}</> : mode === "in" ? "Sign in" : "Create account"}
          </Btn>

          {mode === "in" && known.length > 0 && (
            <div className="mt-4 flex flex-wrap items-center gap-2">
              <span style={{ fontSize: 12, color: V("dim") }}>On this device:</span>
              {known.slice(0, 4).map((h) => (
                <button key={h} onClick={() => setHandle(h)} className="flex items-center gap-1.5 rounded-full px-2.5 py-1"
                  style={{ border: `1px solid ${V("line")}`, fontSize: 12, color: "#fff" }}>
                  <Avatar u={h} size={16} /> {h}
                </button>
              ))}
            </div>
          )}

          <div className="my-5 flex items-center gap-3" style={{ fontSize: 12, color: V("dim") }}>
            <span className="h-px flex-1" style={{ background: V("line") }} /> or <span className="h-px flex-1" style={{ background: V("line") }} />
          </div>

          <Btn full onClick={() => onSession({ me: { u: "guest", n: "Guest", bio: "just looking around", verified: false }, key: null, cred: null, guest: true })}>
            <Sparkles size={16} style={{ color: V("b") }} /> Look around as a guest
          </Btn>
        </Glass>

        <div className="mt-5 flex items-start gap-2.5 rounded-2xl px-4 py-3" style={{ border: `1px solid ${V("line")}`, background: "rgba(255,255,255,0.03)" }}>
          <ShieldCheck size={16} style={{ color: V("b"), marginTop: 2, flexShrink: 0 }} />
          <p style={{ fontSize: 12, lineHeight: 1.5, color: V("mist") }}>
            Your password is never stored. It's stretched with PBKDF2-SHA256 (210,000 rounds) and only the derived hash is kept.
            Posts and messages are sealed with AES-GCM using a key that exists only while you're signed in.
          </p>
        </div>
      </div>
    </div>
  );
};

/* ─────────────────────────── idle lock screen ─────────────────────────── */
const LockScreen = ({ me, cred, onUnlock, onSignOut, reason }) => {
  const [pw, setPw] = useState(""), [err, setErr] = useState(""), [busy, setBusy] = useState(false);
  const go = async () => {
    setBusy(true); setErr("");
    try {
      const ok = await verifyCredential(pw, cred);
      if (!ok) { setErr("That password doesn't match."); setBusy(false); return; }
      onUnlock(await deriveVaultKey(pw, cred.salt));
    } catch { setErr("Unlock failed."); }
    setBusy(false);
  };
  return (
    <div className="fixed inset-0 z-[70] flex items-center justify-center" style={{ background: "rgba(4,5,12,0.96)", backdropFilter: "blur(10px)" }}>
      <div className="w-full px-6" style={{ maxWidth: 380 }}>
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <span className="flex items-center justify-center rounded-full" style={{ width: 64, height: 64, background: "rgba(255,255,255,0.06)", border: `1px solid ${V("line")}` }}>
            <Lock size={26} style={{ color: V("b") }} />
          </span>
          <Avatar u={me.u} size={54} ring />
          <div>
            <p className="au-display" style={{ fontSize: 20, color: "#fff" }}>{me.u}</p>
            <p style={{ fontSize: 13, color: V("mist") }}>{reason || "Locked after inactivity. Your vault key was discarded."}</p>
          </div>
        </div>
        <Field icon={<KeyRound size={18} />} value={pw} onChange={setPw} placeholder="password" type="password" onEnter={go} autoFocus />
        {err && <p role="alert" style={{ fontSize: 13, color: "#FF9A7A", marginTop: 10 }}>{err}</p>}
        <Btn kind="solid" full onClick={go} disabled={busy} style={{ marginTop: 16, padding: "14px 18px" }}>
          {busy ? <><Loader2 size={16} className="animate-spin" /> Unsealing…</> : "Unlock"}
        </Btn>
        <Btn full onClick={onSignOut} style={{ marginTop: 10 }}><LogOut size={15} /> Sign out instead</Btn>
      </div>
    </div>
  );
};

/* ═══════════════════════════ CAMERA STUDIO v2 ═══════════════════════════ */
const FILTERS = [
  { id: "none", name: "Raw", css: "" },
  { id: "aurora", name: "Aurora", css: "saturate(1.45) contrast(1.08) hue-rotate(-12deg) brightness(1.04)" },
  { id: "ember", name: "Ember", css: "sepia(0.42) saturate(1.6) contrast(1.12) brightness(1.03)" },
  { id: "frost", name: "Frost", css: "saturate(0.75) contrast(1.15) brightness(1.1) hue-rotate(180deg)" },
  { id: "mono", name: "Mono", css: "grayscale(1) contrast(1.22) brightness(1.05)" },
  { id: "film", name: "Film 400", css: "sepia(0.22) contrast(1.28) saturate(0.9) brightness(0.97)" },
  { id: "neon", name: "Neon", css: "saturate(2.1) contrast(1.25) hue-rotate(25deg)" },
  { id: "faded", name: "Faded", css: "contrast(0.85) saturate(0.8) brightness(1.14)" },
  { id: "noir", name: "Noir", css: "grayscale(1) contrast(1.7) brightness(0.88)" },
  { id: "dream", name: "Dream", css: "blur(0.6px) saturate(1.3) brightness(1.08) contrast(0.95)" },
];
const DEFAULT_ADJ = { bright: 1, contrast: 1, sat: 1, warm: 0 };
const adjCss = (a) => `brightness(${a.bright}) contrast(${a.contrast}) saturate(${a.sat}) sepia(${a.warm})`;
const fullCss = (preset, a) => `${preset.css} ${adjCss(a)}`.trim();

const Slider = ({ label, value, min, max, step, onChange, suffix = "" }) => (
  <label className="block">
    <span className="mb-1 flex items-center justify-between" style={{ fontSize: 12, color: V("mist") }}>
      {label}<span className="au-mono" style={{ color: "#fff" }}>{Math.round(value * 100) / 100}{suffix}</span>
    </span>
    <input type="range" min={min} max={max} step={step} value={value} aria-label={label}
      onChange={(e) => onChange(parseFloat(e.target.value))} className="au-range w-full" />
  </label>
);

const CameraStudio = ({ onPublish, onExit, chime }) => {
  const videoRef = useRef(null), canvasRef = useRef(null), streamRef = useRef(null);
  const recRef = useRef(null), chunksRef = useRef([]), rafRef = useRef(0), tickRef = useRef(null);
  const [facing, setFacing] = useState("user");
  const [fx, setFx] = useState(1);
  const [adj, setAdj] = useState(DEFAULT_ADJ);
  const [showAdj, setShowAdj] = useState(false);
  const [grid, setGrid] = useState(false);
  const [timer, setTimer] = useState(0);
  const [count, setCount] = useState(0);
  const [mode, setMode] = useState("photo");
  const [live, setLive] = useState(false);
  const [err, setErr] = useState("");
  const [rec, setRec] = useState(false);
  const [secs, setSecs] = useState(0);
  const [shot, setShot] = useState(null);
  const [caption, setCaption] = useState("");
  const [place, setPlace] = useState("");
  const [alt, setAlt] = useState("");
  const [overlay, setOverlay] = useState("");
  const [flash, setFlash] = useState(false);

  const cssRef = useRef(""); useEffect(() => { cssRef.current = fullCss(FILTERS[fx], adj); }, [fx, adj]);
  const facingRef = useRef("user"); useEffect(() => { facingRef.current = facing; }, [facing]);
  const overlayRef = useRef(""); useEffect(() => { overlayRef.current = overlay; }, [overlay]);

  const stop = useCallback(() => {
    cancelAnimationFrame(rafRef.current);
    if (streamRef.current) streamRef.current.getTracks().forEach((t) => t.stop());
    streamRef.current = null; setLive(false);
  }, []);

  const loop = useCallback(() => {
    const v = videoRef.current, c = canvasRef.current;
    if (v && c && v.videoWidth) {
      if (c.width !== v.videoWidth) { c.width = v.videoWidth; c.height = v.videoHeight; }
      const ctx = c.getContext("2d");
      ctx.save();
      ctx.filter = cssRef.current || "none";
      if (facingRef.current === "user") { ctx.translate(c.width, 0); ctx.scale(-1, 1); }
      ctx.drawImage(v, 0, 0, c.width, c.height);
      ctx.restore();
      const text = overlayRef.current;
      if (text) {
        ctx.save();
        const size = Math.round(c.width / 16);
        ctx.font = `600 ${size}px Outfit, Inter, sans-serif`;
        ctx.textAlign = "center"; ctx.shadowColor = "rgba(0,0,0,0.55)"; ctx.shadowBlur = size / 2;
        ctx.fillStyle = "#fff"; ctx.fillText(text.slice(0, 40), c.width / 2, c.height - size * 1.4);
        ctx.restore();
      }
    }
    rafRef.current = requestAnimationFrame(loop);
  }, []);

  const start = useCallback(async (dir) => {
    setErr("");
    try {
      stop();
      const s = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: dir, width: { ideal: 1280 }, height: { ideal: 1280 } }, audio: true,
      });
      streamRef.current = s;
      if (videoRef.current) { videoRef.current.srcObject = s; await videoRef.current.play().catch(() => {}); }
      setLive(true); cancelAnimationFrame(rafRef.current); loop();
    } catch (e) {
      setErr(e && e.name === "NotAllowedError"
        ? "Camera access is off for this page. Turn it on in your browser's site settings, or pick a photo from your device."
        : "No camera available here. You can still pick a photo or video from your device.");
      setLive(false);
    }
  }, [loop, stop]);

  useEffect(() => { start(facing); return stop; }, [facing, start, stop]);
  useEffect(() => () => { clearInterval(tickRef.current); }, []);

  /* downscale + compress so the vault stays small */
  const compress = (source, max = 1080) => {
    const ratio = Math.min(1, max / Math.max(source.width, source.height));
    const out = document.createElement("canvas");
    out.width = Math.round(source.width * ratio); out.height = Math.round(source.height * ratio);
    out.getContext("2d").drawImage(source, 0, 0, out.width, out.height);
    return { url: out.toDataURL("image/jpeg", 0.82), tint: tintFromCanvas(out) };
  };

  const doSnap = () => {
    const c = canvasRef.current; if (!c || !c.width) return;
    setFlash(true); chime(880); setTimeout(() => setFlash(false), 180);
    const { url, tint } = compress(c);
    setShot({ type: "photo", url, tint });
  };
  const snap = () => {
    if (!timer) return doSnap();
    setCount(timer);
    const t = setInterval(() => setCount((n) => {
      if (n <= 1) { clearInterval(t); doSnap(); return 0; }
      chime(520, 0.05); return n - 1;
    }), 1000);
  };

  const startRec = () => {
    const c = canvasRef.current; if (!c || !c.captureStream) return setErr("This browser can't record from a canvas.");
    const s = c.captureStream(30);
    (streamRef.current ? streamRef.current.getAudioTracks() : []).forEach((t) => s.addTrack(t));
    const mime = ["video/webm;codecs=vp9,opus", "video/webm;codecs=vp8,opus", "video/webm", "video/mp4"]
      .find((m) => window.MediaRecorder && MediaRecorder.isTypeSupported(m));
    try {
      const r = new MediaRecorder(s, mime ? { mimeType: mime } : undefined);
      chunksRef.current = [];
      r.ondataavailable = (e) => e.data.size && chunksRef.current.push(e.data);
      r.onstop = () => setShot({ type: "video", url: URL.createObjectURL(new Blob(chunksRef.current, { type: mime || "video/webm" })), tint: tintFromCanvas(c) });
      r.start(); recRef.current = r; setRec(true); setSecs(0); chime(440);
      tickRef.current = setInterval(() => setSecs((x) => (x >= 59 ? (stopRec(), x) : x + 1)), 1000);
    } catch { setErr("Recording isn't supported in this browser. Photos still work."); }
  };
  const stopRec = () => {
    if (recRef.current && recRef.current.state !== "inactive") recRef.current.stop();
    clearInterval(tickRef.current); setRec(false); chime(330);
  };

  const pickFile = (e) => {
    const f = e.target.files && e.target.files[0]; if (!f) return;
    if (f.size > 25 * 1024 * 1024) return setErr("That file is over 25 MB. Pick something smaller.");
    const url = URL.createObjectURL(f);
    if (f.type.startsWith("video")) { setShot({ type: "video", url, tint: "#7C5CFF" }); return; }
    if (!f.type.startsWith("image")) return setErr("That file type isn't supported. Use an image or a video.");
    const img = new Image();
    img.onload = () => {
      const c = document.createElement("canvas");
      c.width = img.width; c.height = img.height;
      const ctx = c.getContext("2d"); ctx.filter = cssRef.current || "none"; ctx.drawImage(img, 0, 0);
      setShot({ type: "photo", ...compress(c) });
      URL.revokeObjectURL(url);
    };
    img.onerror = () => setErr("That image couldn't be read.");
    img.src = url;
  };

  /* ── review ── */
  if (shot) {
    const over = 2200 - caption.length;
    return (
      <div className="flex min-h-screen flex-col" style={{ background: V("ink") }}>
        <header className="flex items-center justify-between px-4 py-3" style={{ borderBottom: `1px solid ${V("line")}` }}>
          <button onClick={() => setShot(null)} className="flex items-center gap-1.5" style={{ fontSize: 14, color: V("mist") }}>
            <ArrowLeft size={18} /> Retake
          </button>
          <span className="au-display" style={{ fontSize: 17, color: "#fff" }}>New post</span>
          <Btn kind="solid" onClick={() => { onPublish({ ...shot, caption: clean(caption), place: clean(place, 60), alt: clean(alt, 120) }); setShot(null); setCaption(""); setPlace(""); setAlt(""); }}>Share</Btn>
        </header>
        <div className="mx-auto w-full flex-1 overflow-y-auto p-4" style={{ maxWidth: 520, paddingBottom: 110 }}>
          <div className="overflow-hidden rounded-3xl" style={{ border: `1px solid ${V("line")}`, boxShadow: `0 24px 70px -30px ${shot.tint}` }}>
            {shot.type === "photo"
              ? <img src={shot.url} alt="Your capture" className="w-full" />
              : <video src={shot.url} controls autoPlay loop playsInline className="w-full" />}
          </div>
          <textarea value={caption} onChange={(e) => setCaption(e.target.value.slice(0, 2200))} rows={3} placeholder="Write a caption…" aria-label="Caption"
            className="mt-4 w-full resize-none rounded-2xl outline-none"
            style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 15, padding: 16 }} />
          <p className="au-mono mt-1 text-right" style={{ fontSize: 11, color: over < 200 ? V("c") : V("dim") }}>{over} left</p>
          <div className="relative mt-3">
            <MapPin size={17} className="absolute top-1/2 -translate-y-1/2" style={{ left: 16, color: V("mist") }} />
            <input value={place} onChange={(e) => setPlace(e.target.value)} placeholder="Add a location" aria-label="Location"
              className="w-full rounded-2xl outline-none" style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 15, padding: "14px 16px 14px 44px" }} />
          </div>
          <div className="relative mt-3">
            <Accessibility size={17} className="absolute top-1/2 -translate-y-1/2" style={{ left: 16, color: V("mist") }} />
            <input value={alt} onChange={(e) => setAlt(e.target.value)} placeholder="Describe this for screen readers" aria-label="Alt text"
              className="w-full rounded-2xl outline-none" style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 15, padding: "14px 16px 14px 44px" }} />
          </div>
          <p className="mt-3 flex items-start gap-2" style={{ fontSize: 12, color: V("dim") }}>
            <ShieldCheck size={14} style={{ marginTop: 2, flexShrink: 0, color: V("b") }} />
            Sealed with your vault key before it touches storage.
          </p>
        </div>
      </div>
    );
  }

  /* ── capture ── */
  return (
    <div className="relative flex min-h-screen flex-col" style={{ background: "#04060E" }}>
      <header className="absolute inset-x-0 top-0 z-20 flex items-center justify-between px-4 py-3">
        <button onClick={onExit} aria-label="Close camera" className="rounded-full p-2 text-white" style={{ background: "rgba(0,0,0,0.5)", backdropFilter: "blur(8px)" }}><X size={20} /></button>
        <div className="flex items-center gap-2 rounded-full px-3 py-1.5" style={{ background: "rgba(0,0,0,0.5)", backdropFilter: "blur(8px)" }}>
          <Aperture size={15} style={{ color: V("b") }} />
          <span className="au-mono" style={{ fontSize: 12, color: "#fff" }}>{FILTERS[fx].name}</span>
        </div>
        <div className="flex gap-2">
          <button onClick={() => setGrid(!grid)} aria-label="Toggle guides" className="rounded-full p-2" style={{ background: "rgba(0,0,0,0.5)", color: grid ? THEMES.aurora.b : "#fff" }}><Grid3x3 size={19} /></button>
          <button onClick={() => setTimer(timer === 0 ? 3 : timer === 3 ? 10 : 0)} aria-label="Self timer" className="relative rounded-full p-2" style={{ background: "rgba(0,0,0,0.5)", color: timer ? THEMES.aurora.b : "#fff" }}>
            <Timer size={19} />{timer > 0 && <span className="au-mono absolute -bottom-1 -right-1 rounded-full px-1" style={{ fontSize: 9, background: V("b"), color: "#000" }}>{timer}</span>}
          </button>
          <button onClick={() => setFacing(facing === "user" ? "environment" : "user")} aria-label="Flip camera" className="rounded-full p-2 text-white" style={{ background: "rgba(0,0,0,0.5)" }}><RefreshCw size={19} /></button>
        </div>
      </header>

      <div className="relative flex-1 overflow-hidden">
        <video ref={videoRef} playsInline muted className="hidden" />
        <canvas ref={canvasRef} className="h-full w-full object-cover" style={{ minHeight: "58vh" }} />
        {grid && (
          <div className="pointer-events-none absolute inset-0" aria-hidden="true">
            {[33.33, 66.66].map((p) => <span key={"v" + p} className="absolute inset-y-0" style={{ left: p + "%", width: 1, background: "rgba(255,255,255,0.25)" }} />)}
            {[33.33, 66.66].map((p) => <span key={"h" + p} className="absolute inset-x-0" style={{ top: p + "%", height: 1, background: "rgba(255,255,255,0.25)" }} />)}
          </div>
        )}
        {flash && <div className="absolute inset-0 bg-white au-flash" />}
        {count > 0 && (
          <div className="absolute inset-0 flex items-center justify-center">
            <span className="au-display au-pop" style={{ fontSize: 92, color: "#fff", textShadow: "0 8px 40px rgba(0,0,0,.6)" }}>{count}</span>
          </div>
        )}
        {rec && (
          <div className="absolute left-1/2 z-20 flex -translate-x-1/2 items-center gap-2 rounded-full px-3 py-1.5" style={{ top: 64, background: "rgba(0,0,0,0.6)" }}>
            <span className="au-pulse rounded-full" style={{ width: 8, height: 8, background: "#FF3B30" }} />
            <span className="au-mono" style={{ fontSize: 13, color: "#fff" }}>0:{String(secs).padStart(2, "0")}</span>
            <span style={{ fontSize: 11, color: "rgba(255,255,255,.6)" }}>/ 1:00</span>
          </div>
        )}
        {!live && (
          <div className="absolute inset-0 z-10 flex flex-col items-center justify-center gap-4 px-8 text-center" style={{ background: "rgba(4,6,14,0.93)" }}>
            <Camera size={38} style={{ color: V("a") }} />
            <p style={{ fontSize: 14, lineHeight: 1.6, color: V("mist"), maxWidth: 320 }}>{err || "Starting the camera…"}</p>
            {err && (
              <div className="flex flex-col items-center gap-3">
                <Btn onClick={() => start(facing)}>Try again</Btn>
                <label className="cursor-pointer rounded-full px-5 py-2.5" style={{ background: V("grad"), color: "#07090f", fontSize: 14, fontWeight: 600 }}>
                  Choose from device<input type="file" accept="image/*,video/*" onChange={pickFile} className="hidden" />
                </label>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="relative z-20" style={{ background: "linear-gradient(to top, #04060E 55%, transparent)", paddingTop: 12, paddingBottom: 24 }}>
        {showAdj ? (
          <div className="mx-auto space-y-3 px-6 pb-4" style={{ maxWidth: 420 }}>
            <div className="flex items-center justify-between">
              <span className="au-display" style={{ color: "#fff", fontSize: 15 }}>Adjust</span>
              <button onClick={() => setAdj(DEFAULT_ADJ)} style={{ fontSize: 12, color: V("b") }}>Reset</button>
            </div>
            <Slider label="Brightness" value={adj.bright} min={0.5} max={1.6} step={0.02} onChange={(v) => setAdj({ ...adj, bright: v })} />
            <Slider label="Contrast" value={adj.contrast} min={0.5} max={1.8} step={0.02} onChange={(v) => setAdj({ ...adj, contrast: v })} />
            <Slider label="Saturation" value={adj.sat} min={0} max={2.2} step={0.02} onChange={(v) => setAdj({ ...adj, sat: v })} />
            <Slider label="Warmth" value={adj.warm} min={0} max={0.8} step={0.02} onChange={(v) => setAdj({ ...adj, warm: v })} />
            <input value={overlay} onChange={(e) => setOverlay(clean(e.target.value, 40))} placeholder="Burn a line of text into the shot"
              aria-label="Text overlay" className="w-full rounded-2xl outline-none"
              style={{ background: "rgba(255,255,255,0.06)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 14, padding: "12px 14px" }} />
          </div>
        ) : (
          <div className="mb-4 flex gap-2.5 overflow-x-auto px-4 au-noscroll">
            {FILTERS.map((f, i) => (
              <button key={f.id} onClick={() => { setFx(i); chime(700, 0.04); }} className="shrink-0 text-center" aria-label={`Filter ${f.name}`} aria-pressed={i === fx}>
                <div className="overflow-hidden rounded-2xl" style={{ width: 56, height: 56, border: i === fx ? `2px solid ${THEMES.aurora.b}` : `1px solid ${V("line")}`, transform: i === fx ? "scale(1.06)" : "none", transition: "transform .15s" }}>
                  <img src={artwork("fx" + f.id, 120, 120)} alt="" className="h-full w-full object-cover" style={{ filter: f.css || "none" }} />
                </div>
                <span className="mt-1.5 block" style={{ fontSize: 11, color: i === fx ? "#fff" : V("mist") }}>{f.name}</span>
              </button>
            ))}
          </div>
        )}

        <div className="mb-4 flex justify-center gap-6">
          {[["photo", "Photo"], ["video", "Video"]].map(([m, l]) => (
            <button key={m} onClick={() => { if (rec) stopRec(); setMode(m); }} className="relative pb-1"
              style={{ fontSize: 13, fontWeight: 500, color: mode === m ? "#fff" : V("mist") }}>
              {l}{mode === m && <span className="absolute inset-x-0 rounded-full" style={{ bottom: -2, height: 2, background: V("b") }} />}
            </button>
          ))}
        </div>

        <div className="flex items-center justify-center" style={{ gap: 40 }}>
          <label className="cursor-pointer rounded-2xl p-3" style={{ border: `1px solid ${V("line")}`, color: V("mist") }} aria-label="Pick from device">
            <ImageIcon size={20} /><input type="file" accept="image/*,video/*" onChange={pickFile} className="hidden" />
          </label>
          <button onClick={() => (mode === "photo" ? snap() : rec ? stopRec() : startRec())} disabled={!live || count > 0}
            aria-label={mode === "photo" ? "Take photo" : rec ? "Stop recording" : "Start recording"}
            className="relative flex items-center justify-center rounded-full active:scale-95 disabled:opacity-40" style={{ width: 74, height: 74 }}>
            <span className="absolute inset-0 rounded-full" style={{ border: `3px solid ${rec ? "#FF3B30" : "rgba(255,255,255,0.9)"}` }} />
            <span style={{ width: rec ? 26 : 58, height: rec ? 26 : 58, borderRadius: rec ? 8 : 999, background: rec ? "#FF3B30" : mode === "video" ? THEMES.aurora.c : "#fff", transition: "all .2s" }} />
          </button>
          <button onClick={() => setShowAdj(!showAdj)} className="rounded-2xl p-3" aria-label="Adjustments" aria-pressed={showAdj}
            style={{ border: `1px solid ${showAdj ? THEMES.aurora.b : V("line")}`, color: showAdj ? THEMES.aurora.b : V("mist") }}>
            <SlidersHorizontal size={20} />
          </button>
        </div>
      </div>
    </div>
  );
};

/* ══════════════════════════════ STORIES ═══════════════════════════════ */
const StoryRail = ({ stories, me, onOpen, onCreate }) => (
  <div className="flex gap-4 overflow-x-auto px-4 py-4 au-noscroll" style={{ borderBottom: `1px solid ${V("line")}` }}>
    <button onClick={onCreate} className="flex shrink-0 flex-col items-center gap-1.5" style={{ width: 68 }}>
      <span className="relative">
        <Avatar u={me.u} size={62} />
        <span className="absolute flex items-center justify-center rounded-full" style={{ bottom: -2, right: -2, width: 24, height: 24, background: V("grad"), border: `2px solid ${V("ink")}`, color: "#07090f" }}>
          <Plus size={14} strokeWidth={3} />
        </span>
      </span>
      <span className="w-full truncate text-center" style={{ fontSize: 11, color: V("mist") }}>Your story</span>
    </button>
    {stories.map((s, i) => (
      <button key={s.user} onClick={() => onOpen(i)} className="flex shrink-0 flex-col items-center gap-1.5" style={{ width: 68 }}>
        <Avatar u={s.user} size={62} ring seen={s.seen} />
        <span className="w-full truncate text-center" style={{ fontSize: 11, color: s.seen ? V("dim") : "#fff" }}>{s.user}</span>
      </button>
    ))}
  </div>
);

const StoryViewer = ({ stories, index, onClose, onSeen, motion }) => {
  const [i, setI] = useState(index), [k, setK] = useState(0), [paused, setPaused] = useState(false), [p, setP] = useState(0);
  useEffect(() => { setK(0); setP(0); onSeen(stories[i].user); }, [i]);
  useEffect(() => {
    if (paused) return;
    const t = setInterval(() => setP((x) => {
      if (x >= 100) {
        if (k < stories[i].slides.length - 1) { setK(k + 1); return 0; }
        if (i < stories.length - 1) { setI(i + 1); return 0; }
        onClose(); return 100;
      }
      return x + (motion ? 2 : 4);
    }), 60);
    return () => clearInterval(t);
  }, [i, k, paused, stories, onClose, motion]);
  useEffect(() => {
    const key = (e) => { if (e.key === "Escape") onClose(); if (e.key === "ArrowRight") fwd(); if (e.key === "ArrowLeft") back(); };
    window.addEventListener("keydown", key); return () => window.removeEventListener("keydown", key);
  });
  const s = stories[i], slide = s.slides[k];
  const back = () => (k > 0 ? (setK(k - 1), setP(0)) : i > 0 ? setI(i - 1) : null);
  const fwd = () => (k < s.slides.length - 1 ? (setK(k + 1), setP(0)) : i < stories.length - 1 ? setI(i + 1) : onClose());
  return (
    <div role="dialog" aria-modal="true" aria-label={`Story from ${s.user}`} className="fixed inset-0 z-50 flex items-center justify-center" style={{ background: "rgba(3,4,10,0.97)" }}>
      <div className="relative h-full w-full overflow-hidden sm:rounded-3xl" style={{ maxWidth: 430, maxHeight: "94vh" }}>
        <img src={slide.media} alt="" className="h-full w-full object-cover" />
        <div className="absolute inset-x-0 top-0" style={{ height: 150, background: "linear-gradient(to bottom, rgba(0,0,0,0.75), transparent)" }} />
        <div className="absolute flex gap-1" style={{ left: 12, right: 12, top: 12 }}>
          {s.slides.map((_, idx) => (
            <span key={idx} className="flex-1 overflow-hidden rounded-full" style={{ height: 3, background: "rgba(255,255,255,0.25)" }}>
              <span className="block h-full bg-white" style={{ width: idx < k ? "100%" : idx === k ? p + "%" : "0%" }} />
            </span>
          ))}
        </div>
        <div className="absolute flex items-center gap-2.5" style={{ left: 12, right: 12, top: 30 }}>
          <Avatar u={s.user} size={34} />
          <span style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>{s.user}</span>
          <span className="au-mono" style={{ fontSize: 12, color: "rgba(255,255,255,0.6)" }}>{2 + k}h</span>
          <span className="ml-auto flex items-center gap-1">
            <button onClick={() => setPaused(!paused)} aria-label={paused ? "Play" : "Pause"} className="p-2 text-white">{paused ? <Play size={17} /> : <Pause size={17} />}</button>
            <button onClick={onClose} aria-label="Close story" className="p-2 text-white"><X size={20} /></button>
          </span>
        </div>
        {slide.text && <div className="absolute inset-x-0 px-8 text-center" style={{ top: "34%" }}>
          <span className="au-display" style={{ fontSize: 30, color: "#fff", textShadow: "0 4px 30px rgba(0,0,0,0.5)" }}>{slide.text}</span>
        </div>}
        <button onClick={back} aria-label="Previous" className="absolute inset-y-0 left-0 w-1/3" />
        <button onClick={fwd} aria-label="Next" className="absolute inset-y-0 right-0 w-1/3" />
        <div className="absolute flex items-center gap-3" style={{ left: 16, right: 16, bottom: 20 }}>
          <input placeholder={`Reply to ${s.user}…`} aria-label="Reply to story" className="flex-1 rounded-full outline-none"
            style={{ background: "rgba(255,255,255,0.12)", border: "1px solid rgba(255,255,255,0.22)", color: "#fff", fontSize: 14, padding: "12px 20px" }} />
          <button className="text-white" aria-label="Like story"><Heart size={24} /></button>
        </div>
      </div>
    </div>
  );
};

/* ═══════════════════════════════ POST ═════════════════════════════════ */
const Media = ({ post, className = "", muted = true }) =>
  post.type === "video"
    ? <video src={post.media} className={className} autoPlay loop muted={muted} playsInline aria-label={post.alt || "Video post"} />
    : <img src={post.media} alt={post.alt || `Post by ${post.user}`} className={className} loading="lazy" />;

const PostCard = ({ post, me, onLike, onSave, onOpenComments, onOpenProfile, onDelete, onReport, onHide }) => {
  const [burst, setBurst] = useState(false), [expanded, setExpanded] = useState(false), [menu, setMenu] = useState(false);
  const tap = useRef(0);
  const author = findUser(post.user, me);
  const mine = post.user === me.u;
  const tint = post.tint || tintOf(post.id);

  const doubleTap = () => {
    const now = Date.now();
    if (now - tap.current < 320) { if (!post.liked) onLike(post.id); setBurst(true); setTimeout(() => setBurst(false), 700); }
    tap.current = now;
  };

  return (
    <article className="relative" style={{ borderBottom: `1px solid ${V("line")}`, paddingBottom: 8 }}>
      {/* signature: the post's own light spills onto the page */}
      <span aria-hidden="true" className="pointer-events-none absolute" style={{ inset: "10% -12% 30% -12%", background: `radial-gradient(60% 50% at 50% 40%, ${tint}, transparent 70%)`, opacity: 0.18, filter: "blur(60px)" }} />
      <div className="relative flex items-center gap-3 px-4 py-3">
        <Avatar u={post.user} size={38} ring seen onClick={() => onOpenProfile(post.user)} />
        <div className="min-w-0 flex-1" style={{ lineHeight: 1.25 }}>
          <button onClick={() => onOpenProfile(post.user)} className="flex items-center gap-1" style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>
            {post.user}
            {author.verified && <span className="flex items-center justify-center rounded-full" style={{ width: 14, height: 14, background: V("b") }}><Check size={9} strokeWidth={4} color="#07090f" /></span>}
          </button>
          {post.place && <span style={{ fontSize: 12, color: V("mist") }}>{post.place}</span>}
        </div>
        <button onClick={() => setMenu(!menu)} aria-label="Post options" aria-expanded={menu} className="p-1" style={{ color: V("mist") }}><MoreHorizontal size={20} /></button>
        {menu && (
          <>
            <button className="fixed inset-0 z-10 cursor-default" aria-hidden="true" onClick={() => setMenu(false)} />
            <div className="absolute z-20 overflow-hidden rounded-2xl au-rise" style={{ right: 12, top: 48, width: 200, background: V("veil"), border: `1px solid ${V("line")}` }}>
              {(mine
                ? [[<Trash2 size={16} key="d" />, "Delete post", () => onDelete(post.id), "#FF7A7A"]]
                : [[<Hide size={16} key="h" />, "Hide this post", () => onHide(post.id), "#fff"],
                   [<Flag size={16} key="f" />, "Report", () => onReport(post.user), "#FF7A7A"]]
              ).map(([icon, label, fn, color]) => (
                <button key={label} onClick={() => { setMenu(false); fn(); }} className="flex w-full items-center gap-3 px-4 py-3 text-left" style={{ fontSize: 14, color }}>{icon}{label}</button>
              ))}
              <button onClick={() => { setMenu(false); onSave(post.id); }} className="flex w-full items-center gap-3 px-4 py-3 text-left" style={{ fontSize: 14, color: "#fff", borderTop: `1px solid ${V("line")}` }}>
                <Bookmark size={16} />{post.saved ? "Remove from saved" : "Save"}
              </button>
            </div>
          </>
        )}
      </div>

      <div className="relative select-none" onClick={doubleTap} style={{ overflow: "hidden" }}>
        <Media post={post} className="w-full object-cover" />
        {burst && <span className="pointer-events-none absolute inset-0 flex items-center justify-center"><Heart size={110} fill="#fff" color="#fff" className="au-burst" /></span>}
        {post.type === "video" && post.audio && (
          <span className="absolute flex items-center gap-1.5 rounded-full px-2.5 py-1" style={{ left: 12, bottom: 12, background: "rgba(0,0,0,0.5)" }}>
            <Music size={12} color="#fff" /><span style={{ fontSize: 11, color: "#fff" }}>{post.audio}</span>
          </span>
        )}
      </div>

      <div className="relative flex items-center gap-4 px-4 pt-3">
        <button onClick={() => onLike(post.id)} aria-label={post.liked ? "Unlike" : "Like"} aria-pressed={post.liked} className="active:scale-90">
          <Heart size={25} fill={post.liked ? "#FF3B5C" : "none"} color={post.liked ? "#FF3B5C" : "#fff"} />
        </button>
        <button onClick={() => onOpenComments(post.id)} aria-label="Comments" className="active:scale-90"><MessageCircle size={25} color="#fff" /></button>
        <button aria-label="Share" className="active:scale-90"><Send size={24} color="#fff" /></button>
        <button onClick={() => onSave(post.id)} aria-label={post.saved ? "Unsave" : "Save"} aria-pressed={post.saved} className="ml-auto active:scale-90">
          <Bookmark size={24} fill={post.saved ? "#fff" : "none"} color="#fff" />
        </button>
      </div>

      <div className="relative px-4" style={{ paddingTop: 10 }}>
        <p className="au-mono" style={{ fontSize: 13, fontWeight: 500, color: "#fff" }}>{compact(post.likes)} likes</p>
        <p style={{ fontSize: 14, lineHeight: 1.45, marginTop: 4, color: "#DDE2F0" }}>
          <span style={{ fontWeight: 600, color: "#fff" }}>{post.user}</span>{" "}
          <RichText text={expanded || post.caption.length < 92 ? post.caption : post.caption.slice(0, 90) + "…"} tint={tint} />
          {!expanded && post.caption.length >= 92 && <button onClick={() => setExpanded(true)} style={{ color: V("dim"), marginLeft: 4 }}>more</button>}
        </p>
        {post.comments.length > 0 && (
          <button onClick={() => onOpenComments(post.id)} className="mt-1.5 block" style={{ fontSize: 13, color: V("dim") }}>
            View all {post.comments.length} comments
          </button>
        )}
        <p className="au-mono" style={{ fontSize: 11, marginTop: 6, paddingBottom: 4, letterSpacing: ".06em", textTransform: "uppercase", color: V("dim") }}>{ago(post.ts)} ago</p>
      </div>
    </article>
  );
};

/* ════════════════════════════ COMMENTS ════════════════════════════════ */
const CommentSheet = ({ post, me, onClose, onAdd, onOpenProfile }) => {
  const [text, setText] = useState("");
  const endRef = useRef(null);
  useEffect(() => { endRef.current && endRef.current.scrollIntoView({ behavior: "smooth" }); }, [post.comments.length]);
  const send = () => { const t = clean(text, 500); if (t) { onAdd(post.id, t); setText(""); } };
  return (
    <Sheet onClose={onClose} label="Comments" align="bottom">
      <div className="flex flex-col rounded-t-3xl sm:rounded-3xl" style={{ height: "76vh", background: V("veil"), border: `1px solid ${V("line")}` }}>
        <div className="flex items-center justify-between px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
          <span className="au-display" style={{ fontSize: 17, color: "#fff" }}>Comments</span>
          <button onClick={onClose} aria-label="Close comments" style={{ color: V("mist") }}><X size={20} /></button>
        </div>
        <div className="flex-1 space-y-4 overflow-y-auto px-5 py-4">
          <div className="flex gap-3">
            <Avatar u={post.user} size={34} onClick={() => onOpenProfile(post.user)} />
            <p style={{ fontSize: 14, lineHeight: 1.45, color: "#DDE2F0" }}><span style={{ fontWeight: 600, color: "#fff" }}>{post.user}</span> <RichText text={post.caption} /></p>
          </div>
          {post.comments.map((c) => (
            <div key={c.id} className="flex gap-3">
              <Avatar u={c.user} size={34} onClick={() => onOpenProfile(c.user)} />
              <div className="min-w-0 flex-1">
                <p style={{ fontSize: 14, lineHeight: 1.45, color: "#DDE2F0" }}><span style={{ fontWeight: 600, color: "#fff" }}>{c.user}</span> <RichText text={c.text} /></p>
                <p className="au-mono" style={{ fontSize: 11, marginTop: 4, color: V("dim") }}>{ago(c.ts)} · Reply</p>
              </div>
              <button aria-label="Like comment" className="pt-1" style={{ color: V("dim") }}><Heart size={14} /></button>
            </div>
          ))}
          <div ref={endRef} />
        </div>
        <div className="flex items-center gap-3 px-4 py-3" style={{ borderTop: `1px solid ${V("line")}` }}>
          <Avatar u={me.u} size={34} />
          <input value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && send()}
            placeholder="Add a comment…" aria-label="Add a comment" maxLength={500}
            className="flex-1 bg-transparent outline-none" style={{ fontSize: 14, color: "#fff" }} />
          <button disabled={!text.trim()} onClick={send} style={{ fontSize: 14, fontWeight: 600, color: V("b"), opacity: text.trim() ? 1 : 0.4 }}>Post</button>
        </div>
      </div>
    </Sheet>
  );
};

/* ═══════════════════════════════ EXPLORE ══════════════════════════════ */
const Explore = ({ posts, onOpenPost, onOpenProfile, loading }) => {
  const [q, setQ] = useState(""), [tab, setTab] = useState("top"), [recent, setRecent] = useState([]);
  const term = clean(q, 40).toLowerCase();
  const people = PEOPLE.filter((p) => !term || p.u.includes(term) || p.n.toLowerCase().includes(term));
  const tags = ["#nightwalk", "#filmisnotdead", "#buildinpublic", "#dhakadiaries", "#goldenhour", "#rooftops", "#neon", "#monsoon"].filter((t) => !term || t.includes(term));
  const hits = posts.filter((p) => !term || p.caption.toLowerCase().includes(term) || p.user.includes(term));
  const remember = (t) => setRecent((r) => [t, ...r.filter((x) => x !== t)].slice(0, 6));
  return (
    <div style={{ paddingBottom: 96 }}>
      <div className="sticky top-0 z-20 px-4 py-3" style={{ background: "rgba(7,9,18,0.85)", backdropFilter: "blur(14px)", borderBottom: `1px solid ${V("line")}` }}>
        <div className="relative">
          <Search size={17} className="absolute top-1/2 -translate-y-1/2" style={{ left: 15, color: V("dim") }} />
          <input value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && term && remember(term)}
            placeholder="Search people, tags, captions" aria-label="Search" className="w-full rounded-2xl outline-none"
            style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 14, padding: "12px 40px 12px 42px" }} />
          {q && <button onClick={() => setQ("")} aria-label="Clear search" className="absolute top-1/2 -translate-y-1/2" style={{ right: 12, color: V("dim") }}><X size={16} /></button>}
        </div>
        {term && (
          <div className="mt-3 flex gap-2">
            {[["top", "Top"], ["people", "People"], ["tags", "Tags"]].map(([k, l]) => (
              <button key={k} onClick={() => setTab(k)} className="rounded-full px-4 py-1.5"
                style={{ fontSize: 13, background: tab === k ? "rgba(255,255,255,0.1)" : "transparent", border: `1px solid ${tab === k ? V("a") : V("line")}`, color: tab === k ? "#fff" : V("mist") }}>{l}</button>
            ))}
          </div>
        )}
      </div>

      {!term && recent.length > 0 && (
        <div className="flex flex-wrap gap-2 px-4 py-3">
          {recent.map((r) => <button key={r} onClick={() => setQ(r)} className="rounded-full px-3 py-1.5" style={{ fontSize: 12, color: V("mist"), border: `1px solid ${V("line")}` }}>{r}</button>)}
        </div>
      )}

      {term && tab === "people" && (
        <div>
          {people.length === 0 && <p className="px-4 py-10 text-center" style={{ fontSize: 14, color: V("dim") }}>No one here by that name. Try fewer letters.</p>}
          {people.map((p) => (
            <button key={p.u} onClick={() => onOpenProfile(p.u)} className="flex w-full items-center gap-3 px-4 py-3 text-left" style={{ borderBottom: `1px solid ${V("line")}` }}>
              <Avatar u={p.u} size={46} />
              <span className="min-w-0">
                <span className="block" style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>{p.u}</span>
                <span className="block truncate" style={{ fontSize: 13, color: V("dim") }}>{p.n} · {p.bio}</span>
              </span>
            </button>
          ))}
        </div>
      )}

      {term && tab === "tags" && tags.map((t) => (
        <div key={t} className="flex items-center gap-3 px-4 py-3" style={{ borderBottom: `1px solid ${V("line")}` }}>
          <span className="flex items-center justify-center rounded-full" style={{ width: 44, height: 44, border: `1px solid ${V("line")}`, fontSize: 18, color: "#fff" }}>#</span>
          <span><span className="block" style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>{t}</span>
            <span className="au-mono block" style={{ fontSize: 12, color: V("dim") }}>{compact(hash(t) % 400000)} posts</span></span>
        </div>
      ))}

      {(!term || tab === "top") && (
        loading ? (
          <div className="grid grid-cols-3" style={{ gap: 3, padding: 3 }}>
            {Array.from({ length: 9 }).map((_, i) => <Skeleton key={i} h={120} r={4} />)}
          </div>
        ) : (
          <div className="grid grid-cols-3" style={{ gap: 3, padding: 3 }}>
            {hits.map((p, i) => (
              <button key={p.id} onClick={() => onOpenPost(p.id)} className={`relative overflow-hidden ${i % 7 === 3 ? "col-span-2 row-span-2" : ""}`}
                style={{ aspectRatio: "1/1" }} aria-label={`Open post by ${p.user}`}>
                <Media post={p} className="h-full w-full object-cover" />
                {p.type !== "photo" && <Film size={16} className="absolute text-white" style={{ right: 8, top: 8 }} />}
              </button>
            ))}
            {hits.length === 0 && <p className="col-span-3 px-4 py-12 text-center" style={{ fontSize: 14, color: V("dim") }}>Nothing matches that yet.</p>}
          </div>
        )
      )}
    </div>
  );
};

/* ════════════════════════════════ REELS ═══════════════════════════════ */
const Reels = ({ posts, onLike, onSave, onOpenComments, onOpenProfile, onCreate }) => {
  const [muted, setMuted] = useState(true);
  const reels = posts.filter((p) => p.type === "reel" || p.type === "video");
  if (!reels.length) return (
    <div className="flex flex-col items-center justify-center gap-4 px-8 text-center" style={{ minHeight: "70vh" }}>
      <Film size={30} style={{ color: V("a") }} />
      <p style={{ fontSize: 14, color: V("mist") }}>No reels yet. Record one and it lands here.</p>
      <Btn kind="solid" onClick={onCreate}><Camera size={16} /> Open camera</Btn>
    </div>
  );
  return (
    <div className="au-snap overflow-y-auto" style={{ height: "calc(100vh - 104px)" }}>
      {reels.map((p) => (
        <section key={p.id} className="au-snap-item relative flex items-center justify-center overflow-hidden" style={{ height: "100%" }}>
          <Media post={p} muted={muted} className="absolute inset-0 h-full w-full object-cover" />
          <div className="absolute inset-0" style={{ background: "linear-gradient(to top, rgba(4,6,14,0.85) 8%, transparent 45%)" }} />
          <button onClick={() => setMuted(!muted)} aria-label={muted ? "Unmute" : "Mute"} className="absolute rounded-full p-2.5 text-white" style={{ right: 16, top: 16, background: "rgba(0,0,0,0.5)" }}>
            {muted ? <VolumeX size={18} /> : <Volume2 size={18} />}
          </button>
          <div className="absolute flex flex-col items-center gap-5" style={{ right: 12, bottom: 24 }}>
            <button onClick={() => onLike(p.id)} className="flex flex-col items-center gap-1 text-white active:scale-90" aria-label="Like">
              <Heart size={28} fill={p.liked ? "#FF3B5C" : "none"} color={p.liked ? "#FF3B5C" : "#fff"} />
              <span className="au-mono" style={{ fontSize: 11 }}>{compact(p.likes)}</span>
            </button>
            <button onClick={() => onOpenComments(p.id)} className="flex flex-col items-center gap-1 text-white active:scale-90" aria-label="Comments">
              <MessageCircle size={28} /><span className="au-mono" style={{ fontSize: 11 }}>{p.comments.length}</span>
            </button>
            <button className="text-white active:scale-90" aria-label="Share"><Send size={26} /></button>
            <button onClick={() => onSave(p.id)} className="text-white active:scale-90" aria-label="Save"><Bookmark size={26} fill={p.saved ? "#fff" : "none"} /></button>
            <span className="au-spin-slow overflow-hidden rounded-lg" style={{ width: 36, height: 36, border: "2px solid #fff", marginTop: 4 }}>
              <img src={avatar(p.user)} alt="" className="h-full w-full object-cover" />
            </span>
          </div>
          <div className="absolute" style={{ left: 16, right: 76, bottom: 28 }}>
            <button onClick={() => onOpenProfile(p.user)} className="mb-2 flex items-center gap-2">
              <Avatar u={p.user} size={34} />
              <span style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>{p.user}</span>
              <span className="rounded-full px-2.5 py-1" style={{ fontSize: 11, fontWeight: 500, color: "#fff", border: "1px solid rgba(255,255,255,0.5)" }}>Follow</span>
            </button>
            <p style={{ fontSize: 13.5, lineHeight: 1.45, color: "rgba(255,255,255,0.95)" }}><RichText text={p.caption} tint="#fff" /></p>
            {p.audio && <p className="mt-2 flex items-center gap-1.5" style={{ fontSize: 12, color: "rgba(255,255,255,0.8)" }}><Music size={12} />{p.audio}</p>}
          </div>
        </section>
      ))}
    </div>
  );
};

/* ════════════════════════════════ CHAT ════════════════════════════════ */
const ChatPanel = ({ chats, me, onSend, onOpenProfile, open, setOpen, chime }) => {
  const [text, setText] = useState(""), [q, setQ] = useState(""), [typing, setTyping] = useState(false);
  const endRef = useRef(null);
  const thread = chats.find((c) => c.id === open);
  useEffect(() => { endRef.current && endRef.current.scrollIntoView({ behavior: "smooth" }); }, [thread && thread.messages.length, typing]);

  const send = () => {
    const t = clean(text, 1000); if (!t || !thread) return;
    onSend(thread.id, t); setText(""); chime(760, 0.05); setTyping(true);
    setTimeout(() => { setTyping(false); onSend(thread.id, REPLIES[hash(thread.id + Date.now()) % REPLIES.length], true); chime(520, 0.06); }, 1400 + Math.random() * 900);
  };

  if (thread) return (
    <div className="flex flex-col" style={{ height: "calc(100vh - 104px)" }}>
      <header className="flex items-center gap-3 px-3 py-3" style={{ borderBottom: `1px solid ${V("line")}` }}>
        <button onClick={() => setOpen(null)} aria-label="Back to messages" className="p-1 text-white"><ArrowLeft size={22} /></button>
        <Avatar u={thread.user} size={38} onClick={() => onOpenProfile(thread.user)} />
        <div style={{ lineHeight: 1.25 }}>
          <p style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>{thread.user}</p>
          <p style={{ fontSize: 12, color: thread.online ? V("b") : V("mist") }}>{thread.online ? "Active now" : "Active 2h ago"}</p>
        </div>
        <span className="ml-auto flex items-center gap-2" style={{ fontSize: 11, color: V("dim") }}><Lock size={12} /> sealed</span>
      </header>
      <div className="flex-1 space-y-2.5 overflow-y-auto px-4 py-5">
        {thread.messages.map((m) => {
          const mine = m.from === "me";
          return (
            <div key={m.id} className={`flex items-end gap-2 ${mine ? "justify-end" : "justify-start"}`}>
              {!mine && <Avatar u={thread.user} size={26} />}
              <div style={{ maxWidth: "76%" }}>
                <div className="rounded-3xl" style={mine
                  ? { background: V("grad"), color: "#07090f", borderBottomRightRadius: 8, padding: "10px 16px", fontSize: 14.5, lineHeight: 1.4 }
                  : { background: "rgba(255,255,255,0.07)", color: "#fff", border: `1px solid ${V("line")}`, borderBottomLeftRadius: 8, padding: "10px 16px", fontSize: 14.5, lineHeight: 1.4 }}>
                  <RichText text={m.text} tint={mine ? "#07090f" : undefined} />
                </div>
                <p className={`au-mono flex items-center gap-1 ${mine ? "justify-end" : ""}`} style={{ fontSize: 10.5, marginTop: 4, color: V("dim") }}>
                  {ago(m.ts)} {mine && (m.seen ? <CheckCheck size={12} style={{ color: V("b") }} /> : <Check size={12} />)}
                </p>
              </div>
            </div>
          );
        })}
        {typing && (
          <div className="flex items-end gap-2">
            <Avatar u={thread.user} size={26} />
            <div className="flex gap-1 rounded-3xl" style={{ background: "rgba(255,255,255,0.07)", border: `1px solid ${V("line")}`, padding: "14px 16px" }}>
              {[0, 1, 2].map((d) => <span key={d} className="au-dot rounded-full" style={{ width: 6, height: 6, background: V("mist"), animationDelay: d * 0.15 + "s" }} />)}
            </div>
          </div>
        )}
        <div ref={endRef} />
      </div>
      <div className="flex items-center gap-2 px-3 py-3" style={{ borderTop: `1px solid ${V("line")}` }}>
        <input value={text} onChange={(e) => setText(e.target.value)} onKeyDown={(e) => e.key === "Enter" && send()}
          placeholder="Message…" aria-label="Write a message" maxLength={1000} className="flex-1 rounded-full outline-none"
          style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 14.5, padding: "12px 18px" }} />
        {text.trim()
          ? <button onClick={send} className="px-2" style={{ fontSize: 14, fontWeight: 600, color: V("b") }}>Send</button>
          : <span className="flex gap-3 pr-2" style={{ color: V("mist") }}><Mic size={21} /><ImageIcon size={21} /><Heart size={21} /></span>}
      </div>
    </div>
  );

  const list = chats.filter((c) => c.user.includes(clean(q, 24).toLowerCase()));
  return (
    <div style={{ paddingBottom: 96 }}>
      <div className="px-4 py-3" style={{ borderBottom: `1px solid ${V("line")}` }}>
        <div className="relative">
          <Search size={17} className="absolute top-1/2 -translate-y-1/2" style={{ left: 15, color: V("dim") }} />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search messages" aria-label="Search messages"
            className="w-full rounded-2xl outline-none" style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 14, padding: "12px 16px 12px 42px" }} />
        </div>
      </div>
      <div className="flex gap-4 overflow-x-auto px-4 py-4 au-noscroll" style={{ borderBottom: `1px solid ${V("line")}` }}>
        {PEOPLE.slice(0, 7).map((p) => (
          <span key={p.u} className="flex shrink-0 flex-col items-center gap-1.5" style={{ width: 64 }}>
            <span className="relative"><Avatar u={p.u} size={58} ring />
              {hash(p.u) % 2 === 0 && <span className="absolute rounded-full" style={{ bottom: 4, right: 4, width: 12, height: 12, background: V("b"), border: `2px solid ${V("ink")}` }} />}
            </span>
            <span className="w-full truncate text-center" style={{ fontSize: 11, color: V("mist") }}>{p.u}</span>
          </span>
        ))}
      </div>
      {list.map((c) => {
        const last = c.messages[c.messages.length - 1];
        const unread = !last.seen && last.from !== "me";
        return (
          <button key={c.id} onClick={() => setOpen(c.id)} className="flex w-full items-center gap-3 px-4 py-3 text-left">
            <span className="relative"><Avatar u={c.user} size={54} />
              {c.online && <span className="absolute rounded-full" style={{ bottom: 2, right: 2, width: 14, height: 14, background: V("b"), border: `2px solid ${V("ink")}` }} />}</span>
            <span className="min-w-0 flex-1">
              <span className="block" style={{ fontSize: 14.5, fontWeight: 600, color: "#fff" }}>{c.user}</span>
              <span className="block truncate" style={{ fontSize: 13, color: unread ? "#fff" : V("mist") }}>
                {last.from === "me" ? "You: " : ""}{last.text} · <span className="au-mono">{ago(last.ts)}</span>
              </span>
            </span>
            {unread ? <span className="rounded-full" style={{ width: 10, height: 10, background: V("a") }} /> : <Camera size={20} style={{ color: V("dim") }} />}
          </button>
        );
      })}
    </div>
  );
};

/* ═══════════════════════════ NOTIFICATIONS ════════════════════════════ */
const Notifications = ({ notifs, following, onFollow, onOpenProfile }) => (
  <div style={{ paddingBottom: 96 }}>
    {[["This week", notifs.slice(0, 4)], ["Earlier", notifs.slice(4)]].map(([label, items]) => items.length > 0 && (
      <div key={label}>
        <h3 className="au-mono px-4" style={{ fontSize: 11, letterSpacing: ".14em", textTransform: "uppercase", color: V("dim"), padding: "20px 16px 8px" }}>{label}</h3>
        {items.map((n) => (
          <div key={n.id} className="flex items-center gap-3 px-4" style={{ paddingTop: 10, paddingBottom: 10 }}>
            <Avatar u={n.user} size={44} onClick={() => onOpenProfile(n.user)} />
            <p className="min-w-0 flex-1" style={{ fontSize: 13.5, lineHeight: 1.4, color: "#DDE2F0" }}>
              <span style={{ fontWeight: 600, color: "#fff" }}>{n.user}</span> {n.text}{" "}
              <span className="au-mono" style={{ fontSize: 11, color: V("dim") }}>{ago(n.ts)}</span>
            </p>
            {n.follow
              ? <Btn kind={following.includes(n.user) ? "ghost" : "solid"} onClick={() => onFollow(n.user)} style={{ padding: "7px 14px", fontSize: 13 }}>
                  {following.includes(n.user) ? "Following" : "Follow"}
                </Btn>
              : <img src={n.thumb} alt="" className="rounded-lg object-cover" style={{ width: 44, height: 44 }} />}
          </div>
        ))}
      </div>
    ))}
  </div>
);

/* ══════════════════════════════ PROFILE ═══════════════════════════════ */
const Profile = ({ handle, me, posts, following, onFollow, onBack, onOpenPost, onMessage, onOpenSettings, onCreate }) => {
  const isMe = handle === me.u;
  const person = findUser(handle, me);
  const [tab, setTab] = useState("grid");
  const mine = posts.filter((p) => p.user === handle);
  const shown = tab === "saved" ? posts.filter((p) => p.saved) : tab === "reels" ? mine.filter((p) => p.type !== "photo") : mine;
  const stats = [["Posts", mine.length], ["Followers", compact(1200 + (hash(handle) % 90000))], ["Following", compact(180 + (hash(handle + "f") % 900))]];
  return (
    <div style={{ paddingBottom: 96 }}>
      <header className="flex items-center gap-3 px-4 py-3" style={{ borderBottom: `1px solid ${V("line")}` }}>
        {!isMe && <button onClick={onBack} aria-label="Back" className="text-white"><ArrowLeft size={22} /></button>}
        <span className="au-display flex items-center gap-1.5" style={{ fontSize: 17, color: "#fff" }}>
          {person.u}
          {person.verified && <span className="flex items-center justify-center rounded-full" style={{ width: 16, height: 16, background: V("b") }}><Check size={10} strokeWidth={4} color="#07090f" /></span>}
        </span>
        {isMe && <button onClick={onOpenSettings} aria-label="Settings" className="ml-auto flex items-center gap-1.5" style={{ fontSize: 13, color: V("mist") }}><Settings size={18} /> Settings</button>}
      </header>

      <div className="relative overflow-hidden px-4" style={{ paddingTop: 24, paddingBottom: 20 }}>
        <span aria-hidden="true" className="pointer-events-none absolute" style={{ inset: "-90px 0 auto 0", height: 220, opacity: 0.4, filter: "blur(50px)", background: `radial-gradient(60% 60% at 30% 50%, ${V("a")}, transparent), radial-gradient(50% 50% at 75% 40%, ${V("b")}, transparent)` }} />
        <div className="relative flex items-center gap-6">
          <Avatar u={person.u} size={88} ring />
          <div className="grid flex-1 grid-cols-3 text-center">
            {stats.map(([l, v]) => (
              <span key={l}><span className="au-mono block" style={{ fontSize: 17, fontWeight: 600, color: "#fff" }}>{v}</span>
                <span className="block" style={{ fontSize: 12, color: V("mist") }}>{l}</span></span>
            ))}
          </div>
        </div>
        <div className="relative" style={{ marginTop: 16 }}>
          <p style={{ fontSize: 14, fontWeight: 600, color: "#fff" }}>{person.n}</p>
          <p style={{ fontSize: 13.5, lineHeight: 1.4, color: V("mist") }}>{person.bio}</p>
        </div>
        <div className="relative mt-4 flex gap-2">
          {isMe ? (
            <><Btn full onClick={onCreate}><Camera size={15} /> New post</Btn><Btn full onClick={onOpenSettings}><Shield size={15} /> Privacy</Btn></>
          ) : (
            <><Btn full kind={following.includes(handle) ? "ghost" : "solid"} onClick={() => onFollow(handle)}>{following.includes(handle) ? "Following" : "Follow"}</Btn>
              <Btn full onClick={() => onMessage(handle)}>Message</Btn></>
          )}
        </div>
      </div>

      <div className="flex" style={{ borderTop: `1px solid ${V("line")}` }}>
        {[["grid", <LayoutGrid size={19} key="g" />, "Posts"], ["reels", <Film size={19} key="r" />, "Reels"], ...(isMe ? [["saved", <Bookmark size={19} key="s" />, "Saved"]] : [])].map(([k, icon, label]) => (
          <button key={k} onClick={() => setTab(k)} aria-label={label} aria-pressed={tab === k} className="flex flex-1 justify-center py-3"
            style={{ color: tab === k ? "#fff" : V("dim"), borderBottom: tab === k ? `2px solid ${V("b")}` : "2px solid transparent" }}>{icon}</button>
        ))}
      </div>

      <div className="grid grid-cols-3" style={{ gap: 3, padding: 3 }}>
        {shown.map((p) => (
          <button key={p.id} onClick={() => onOpenPost(p.id)} className="relative aspect-square overflow-hidden" aria-label={`Open post from ${ago(p.ts)} ago`}>
            <Media post={p} className="h-full w-full object-cover" />
            {p.type !== "photo" && <Film size={15} className="absolute text-white" style={{ right: 8, top: 8 }} />}
          </button>
        ))}
      </div>
      {shown.length === 0 && (
        <div className="flex flex-col items-center gap-3 px-8 text-center" style={{ paddingTop: 56, paddingBottom: 56 }}>
          <p style={{ fontSize: 14, color: V("dim"), maxWidth: 300 }}>
            {tab === "saved" ? "Nothing saved yet. Tap the bookmark on any post to keep it here." : isMe ? "Your grid is empty. The camera is one tap away." : "No posts yet."}
          </p>
          {isMe && tab !== "saved" && <Btn kind="solid" onClick={onCreate}><Camera size={15} /> Open camera</Btn>}
        </div>
      )}
    </div>
  );
};

/* ══════════════════════════════ SETTINGS ══════════════════════════════ */
const Row = ({ icon, title, sub, right, onClick }) => (
  <div onClick={onClick} className="flex items-center gap-3 px-5 py-3.5" style={{ borderBottom: `1px solid ${V("line")}`, cursor: onClick ? "pointer" : "default" }}>
    <span style={{ color: V("mist") }}>{icon}</span>
    <span className="min-w-0 flex-1">
      <span className="block" style={{ fontSize: 14, color: "#fff" }}>{title}</span>
      {sub && <span className="block" style={{ fontSize: 12, color: V("dim"), lineHeight: 1.4 }}>{sub}</span>}
    </span>
    {right}
  </div>
);
const Toggle = ({ on, onChange, label }) => (
  <button role="switch" aria-checked={on} aria-label={label} onClick={() => onChange(!on)} className="relative rounded-full"
    style={{ width: 46, height: 26, background: on ? V("grad") : "rgba(255,255,255,0.14)", transition: "background .2s" }}>
    <span className="absolute rounded-full bg-white" style={{ width: 20, height: 20, top: 3, left: on ? 23 : 3, transition: "left .2s cubic-bezier(.2,.8,.3,1)" }} />
  </button>
);

const Settings2 = ({ me, prefs, setPrefs, cred, guest, sessionLeft, signIns, blocked, setBlocked, muted, setMuted, onClose, onLock, onSignOut, onExport, onWipe, onRekey }) => {
  const [section, setSection] = useState("appearance");
  const [oldPw, setOldPw] = useState(""), [newPw, setNewPw] = useState(""), [pwMsg, setPwMsg] = useState(""), [pwBusy, setPwBusy] = useState(false);
  const [word, setWord] = useState("");
  const [confirmWipe, setConfirmWipe] = useState(false);

  const changePassword = async () => {
    setPwMsg(""); setPwBusy(true);
    try {
      if (!(await verifyCredential(oldPw, cred))) { setPwMsg("Current password is wrong."); setPwBusy(false); return; }
      if (strengthOf(newPw).score < 2) { setPwMsg("The new password is too weak."); setPwBusy(false); return; }
      const nextCred = await createCredential(newPw);
      const nextKey = await deriveVaultKey(newPw, nextCred.salt);
      await onRekey(nextCred, nextKey);
      setPwMsg("Password changed and your vault was re-sealed with the new key.");
      setOldPw(""); setNewPw("");
    } catch { setPwMsg("Could not change the password."); }
    setPwBusy(false);
  };

  const SECTIONS = [["appearance", "Appearance", <Palette size={16} key="p" />], ["privacy", "Privacy & safety", <Shield size={16} key="s" />], ["security", "Security", <Fingerprint size={16} key="f" />], ["data", "Your data", <Download size={16} key="d" />]];

  return (
    <Sheet onClose={onClose} label="Settings" width={560}>
      <div className="overflow-hidden rounded-3xl" style={{ background: V("veil"), border: `1px solid ${V("line")}`, maxHeight: "86vh", display: "flex", flexDirection: "column" }}>
        <div className="flex items-center justify-between px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
          <span className="au-display" style={{ fontSize: 18, color: "#fff" }}>Settings</span>
          <button onClick={onClose} aria-label="Close settings" style={{ color: V("mist") }}><X size={20} /></button>
        </div>
        <div className="flex gap-2 overflow-x-auto px-4 py-3 au-noscroll" style={{ borderBottom: `1px solid ${V("line")}` }}>
          {SECTIONS.map(([k, label, icon]) => (
            <button key={k} onClick={() => setSection(k)} className="flex shrink-0 items-center gap-1.5 rounded-full px-3.5 py-2"
              style={{ fontSize: 13, color: section === k ? "#fff" : V("mist"), background: section === k ? "rgba(255,255,255,0.08)" : "transparent", border: `1px solid ${section === k ? V("a") : V("line")}` }}>
              {icon}{label}
            </button>
          ))}
        </div>

        <div className="flex-1 overflow-y-auto">
          {section === "appearance" && (
            <>
              <div className="px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
                <p className="mb-3" style={{ fontSize: 13, color: V("mist") }}>Theme</p>
                <div className="grid grid-cols-4 gap-2">
                  {Object.entries(THEMES).map(([k, t]) => (
                    <button key={k} onClick={() => setPrefs({ ...prefs, theme: k })} aria-pressed={prefs.theme === k} className="rounded-2xl p-2"
                      style={{ border: `1px solid ${prefs.theme === k ? t.b : V("line")}`, background: t.ink }}>
                      <span className="mb-2 block rounded-lg" style={{ height: 34, background: `linear-gradient(120deg, ${t.a}, ${t.b} 60%, ${t.c})` }} />
                      <span className="block" style={{ fontSize: 11, color: prefs.theme === k ? "#fff" : t.mist }}>{t.label}</span>
                    </button>
                  ))}
                </div>
              </div>
              <Row icon={<Type size={17} />} title="Display size" sub="Scales the entire interface, not just text"
                right={<div className="flex gap-1">{[15, 16, 18].map((s) => (
                  <button key={s} onClick={() => setPrefs({ ...prefs, scale: s })} className="rounded-lg px-2.5 py-1"
                    style={{ fontSize: 12, color: prefs.scale === s ? "#07090f" : "#fff", background: prefs.scale === s ? V("grad") : "rgba(255,255,255,0.08)" }}>{s === 15 ? "S" : s === 16 ? "M" : "L"}</button>
                ))}</div>} />
              <Row icon={<Zap size={17} />} title="Motion" sub="Ambient aurora and transitions" right={<Toggle on={prefs.motion} onChange={(v) => setPrefs({ ...prefs, motion: v })} label="Motion" />} />
              <Row icon={<Volume2 size={17} />} title="Interface sounds" sub="Soft tones on capture and send" right={<Toggle on={prefs.sound} onChange={(v) => setPrefs({ ...prefs, sound: v })} label="Sounds" />} />
              <Row icon={<Sun size={17} />} title="High contrast" sub="Stronger borders and brighter text" right={<Toggle on={prefs.contrast} onChange={(v) => setPrefs({ ...prefs, contrast: v })} label="High contrast" />} />
            </>
          )}

          {section === "privacy" && (
            <>
              <Row icon={<Lock size={17} />} title="Private account" sub="Only people you approve can see your posts" right={<Toggle on={prefs.private} onChange={(v) => setPrefs({ ...prefs, private: v })} label="Private account" />} />
              <Row icon={<Hide size={17} />} title="Hide like counts" sub="You'll still see your own" right={<Toggle on={prefs.hideLikes} onChange={(v) => setPrefs({ ...prefs, hideLikes: v })} label="Hide like counts" />} />
              <div className="px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
                <p style={{ fontSize: 14, color: "#fff" }}>Muted words</p>
                <p style={{ fontSize: 12, color: V("dim"), marginTop: 2 }}>Posts and comments containing these are hidden from your feed.</p>
                <div className="mt-3 flex gap-2">
                  <input value={word} onChange={(e) => setWord(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && word.trim()) { setMuted([...new Set([...muted, clean(word, 24).toLowerCase()])]); setWord(""); } }}
                    placeholder="Add a word" aria-label="Add a muted word" className="flex-1 rounded-xl outline-none"
                    style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 13, padding: "10px 14px" }} />
                  <Btn onClick={() => { if (word.trim()) { setMuted([...new Set([...muted, clean(word, 24).toLowerCase()])]); setWord(""); } }}>Add</Btn>
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  {muted.map((w) => (
                    <button key={w} onClick={() => setMuted(muted.filter((x) => x !== w))} className="flex items-center gap-1.5 rounded-full px-3 py-1.5"
                      style={{ fontSize: 12, color: "#fff", border: `1px solid ${V("line")}` }}>{w} <X size={12} /></button>
                  ))}
                  {muted.length === 0 && <span style={{ fontSize: 12, color: V("dim") }}>Nothing muted yet.</span>}
                </div>
              </div>
              <div className="px-5 py-4">
                <p style={{ fontSize: 14, color: "#fff" }}>Blocked accounts</p>
                <div className="mt-3 flex flex-wrap gap-2">
                  {blocked.map((b) => (
                    <button key={b} onClick={() => setBlocked(blocked.filter((x) => x !== b))} className="flex items-center gap-2 rounded-full px-3 py-1.5"
                      style={{ fontSize: 12, color: "#fff", border: `1px solid ${V("line")}` }}><Avatar u={b} size={16} /> {b} <span style={{ color: V("b") }}>Unblock</span></button>
                  ))}
                  {blocked.length === 0 && <span style={{ fontSize: 12, color: V("dim") }}>No one is blocked.</span>}
                </div>
              </div>
            </>
          )}

          {section === "security" && (
            <>
              <div className="px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
                <div className="flex items-start gap-3 rounded-2xl p-4" style={{ background: "rgba(35,224,200,0.07)", border: `1px solid ${V("line")}` }}>
                  <ShieldCheck size={18} style={{ color: V("b"), marginTop: 2 }} />
                  <div>
                    <p style={{ fontSize: 14, color: "#fff" }}>{guest ? "Guest session — nothing is saved" : "Vault sealed with AES-GCM 256"}</p>
                    <p className="au-mono" style={{ fontSize: 11.5, color: V("mist"), marginTop: 4, lineHeight: 1.6 }}>
                      {guest ? "Sign up to keep your posts between visits." : `PBKDF2-SHA256 · ${(cred && cred.iter || ITER_PW).toLocaleString()} rounds · 16-byte salt`}
                    </p>
                  </div>
                </div>
              </div>
              <Row icon={<Timer size={17} />} title="Auto-lock" sub="Idle time before the vault key is dropped"
                right={<div className="flex gap-1">{[5, 15, 60].map((m) => (
                  <button key={m} onClick={() => setPrefs({ ...prefs, lockMins: m })} className="rounded-lg px-2.5 py-1"
                    style={{ fontSize: 12, color: prefs.lockMins === m ? "#07090f" : "#fff", background: prefs.lockMins === m ? V("grad") : "rgba(255,255,255,0.08)" }}>{m}m</button>
                ))}</div>} />
              <Row icon={<Lock size={17} />} title="Lock now" sub={guest ? "Not available for guests" : `Session locks in ${sessionLeft}`} right={<ChevronRight size={17} />} onClick={guest ? undefined : onLock} />
              {!guest && (
                <div className="px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
                  <p style={{ fontSize: 14, color: "#fff" }}>Change password</p>
                  <p style={{ fontSize: 12, color: V("dim"), marginTop: 2 }}>Your vault is decrypted and re-sealed with the new key.</p>
                  <div className="mt-3 space-y-2">
                    <input value={oldPw} onChange={(e) => setOldPw(e.target.value)} type="password" placeholder="Current password" aria-label="Current password"
                      className="w-full rounded-xl outline-none" style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 13, padding: "11px 14px" }} />
                    <input value={newPw} onChange={(e) => setNewPw(e.target.value)} type="password" placeholder="New password" aria-label="New password"
                      className="w-full rounded-xl outline-none" style={{ background: "rgba(255,255,255,0.05)", border: `1px solid ${V("line")}`, color: "#fff", fontSize: 13, padding: "11px 14px" }} />
                    {newPw && <StrengthBar pw={newPw} />}
                    <Btn kind="solid" full onClick={changePassword} disabled={pwBusy || !oldPw || !newPw}>{pwBusy ? <><Loader2 size={15} className="animate-spin" /> Re-sealing…</> : "Change password"}</Btn>
                    {pwMsg && <p style={{ fontSize: 12.5, color: pwMsg.startsWith("Password changed") ? V("b") : "#FF9A7A" }}>{pwMsg}</p>}
                  </div>
                </div>
              )}
              <div className="px-5 py-4">
                <p style={{ fontSize: 14, color: "#fff" }}>Recent sign-ins</p>
                <div className="mt-2 space-y-1.5">
                  {signIns.slice(0, 5).map((s, i) => (
                    <p key={i} className="au-mono flex items-center justify-between" style={{ fontSize: 11.5, color: V("mist") }}>
                      <span>{new Date(s.ts).toLocaleString()}</span><span style={{ color: s.ok ? V("b") : "#FF9A7A" }}>{s.ok ? "success" : "failed"}</span>
                    </p>
                  ))}
                  {signIns.length === 0 && <p style={{ fontSize: 12, color: V("dim") }}>This is your first session.</p>}
                </div>
              </div>
            </>
          )}

          {section === "data" && (
            <>
              <Row icon={<Download size={17} />} title="Export everything" sub="Plain JSON of your posts, chats and settings" right={<ChevronRight size={17} />} onClick={onExport} />
              <Row icon={<LogOut size={17} />} title="Sign out" sub="Drops the vault key from memory" right={<ChevronRight size={17} />} onClick={onSignOut} />
              <div className="px-5 py-5">
                <p style={{ fontSize: 14, color: "#FF9A7A" }}>Delete everything on this device</p>
                <p style={{ fontSize: 12, color: V("dim"), marginTop: 4, lineHeight: 1.5 }}>Removes your account record, the sealed vault and all preferences. This cannot be undone.</p>
                {confirmWipe
                  ? <div className="mt-3 flex gap-2"><Btn kind="danger" onClick={onWipe}><Trash2 size={15} /> Yes, erase it all</Btn><Btn onClick={() => setConfirmWipe(false)}>Cancel</Btn></div>
                  : <Btn kind="danger" onClick={() => setConfirmWipe(true)} style={{ marginTop: 12 }}><Trash2 size={15} /> Erase this device</Btn>}
              </div>
            </>
          )}
        </div>
      </div>
    </Sheet>
  );
};

/* ═══════════════════════ COMMAND PALETTE (⌘K) ═════════════════════════ */
const Palette2 = ({ actions, onClose }) => {
  const [q, setQ] = useState(""), [sel, setSel] = useState(0);
  const list = actions.filter((a) => a.label.toLowerCase().includes(q.toLowerCase().trim()));
  useEffect(() => { setSel(0); }, [q]);
  const run = (a) => { onClose(); a.run(); };
  return (
    <Sheet onClose={onClose} label="Command palette" width={520}>
      <div className="overflow-hidden rounded-3xl" style={{ background: V("veil"), border: `1px solid ${V("line")}` }}>
        <div className="flex items-center gap-3 px-5 py-4" style={{ borderBottom: `1px solid ${V("line")}` }}>
          <Command size={18} style={{ color: V("b") }} />
          <input autoFocus value={q} onChange={(e) => setQ(e.target.value)} placeholder="Jump to anything" aria-label="Command palette"
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") { e.preventDefault(); setSel((s) => Math.min(s + 1, list.length - 1)); }
              if (e.key === "ArrowUp") { e.preventDefault(); setSel((s) => Math.max(s - 1, 0)); }
              if (e.key === "Enter" && list[sel]) run(list[sel]);
            }}
            className="flex-1 bg-transparent outline-none" style={{ fontSize: 16, color: "#fff" }} />
          <span className="au-mono rounded px-2 py-1" style={{ fontSize: 11, color: V("dim"), border: `1px solid ${V("line")}` }}>esc</span>
        </div>
        <div style={{ maxHeight: 340, overflowY: "auto" }}>
          {list.map((a, i) => (
            <button key={a.label} onMouseEnter={() => setSel(i)} onClick={() => run(a)}
              className="flex w-full items-center gap-3 px-5 py-3 text-left"
              style={{ background: i === sel ? "rgba(255,255,255,0.07)" : "transparent" }}>
              <span style={{ color: i === sel ? "#fff" : V("mist") }}>{a.icon}</span>
              <span className="flex-1" style={{ fontSize: 14, color: "#fff" }}>{a.label}</span>
              {a.hint && <span className="au-mono" style={{ fontSize: 11, color: V("dim") }}>{a.hint}</span>}
            </button>
          ))}
          {list.length === 0 && <p className="px-5 py-8 text-center" style={{ fontSize: 13, color: V("dim") }}>No command matches that.</p>}
        </div>
      </div>
    </Sheet>
  );
};

const Shortcuts = ({ onClose }) => (
  <Sheet onClose={onClose} label="Keyboard shortcuts" width={420}>
    <div className="rounded-3xl px-6 py-6" style={{ background: V("veil"), border: `1px solid ${V("line")}` }}>
      <div className="mb-4 flex items-center justify-between">
        <span className="au-display" style={{ fontSize: 18, color: "#fff" }}>Keyboard</span>
        <button onClick={onClose} aria-label="Close" style={{ color: V("mist") }}><X size={20} /></button>
      </div>
      {[["⌘ / Ctrl + K", "Command palette"], ["G then H", "Home"], ["G then E", "Explore"], ["G then M", "Messages"], ["G then P", "Profile"], ["C", "Open camera"], ["L", "Lock the vault"], ["?", "This sheet"], ["Esc", "Close anything"]].map(([k, v]) => (
        <div key={k} className="flex items-center justify-between py-2" style={{ borderBottom: `1px solid ${V("line")}` }}>
          <span style={{ fontSize: 13.5, color: "#fff" }}>{v}</span>
          <span className="au-mono rounded px-2 py-1" style={{ fontSize: 11, color: V("mist"), border: `1px solid ${V("line")}` }}>{k}</span>
        </div>
      ))}
    </div>
  </Sheet>
);

/* ════════════════════════════════ SHELL ═══════════════════════════════ */
const NAV = [
  { k: "home", icon: Home, label: "Home" },
  { k: "explore", icon: Compass, label: "Search" },
  { k: "camera", icon: Camera, label: "Create" },
  { k: "reels", icon: Film, label: "Reels" },
  { k: "chat", icon: MessageCircle, label: "Chat" },
];
const DEFAULT_PREFS = { theme: "aurora", scale: 16, motion: true, sound: false, contrast: false, private: false, hideLikes: false, lockMins: 15 };

function AuraApp() {
  /* session */
  const [session, setSession] = useState(null);   // { me, key, cred, guest }
  const [locked, setLocked] = useState(false);
  const [prefs, setPrefs] = useState(DEFAULT_PREFS);
  const [booting, setBooting] = useState(true);
  const [loadingFeed, setLoadingFeed] = useState(true);

  /* content */
  const [posts, setPosts] = useState([]);
  const [stories, setStories] = useState(seedStories);
  const [chats, setChats] = useState(seedChats);
  const [notifs] = useState(seedNotifs);
  const [following, setFollowing] = useState(["nova.ray", "lumen.studio"]);
  const [blocked, setBlocked] = useState([]);
  const [muted, setMuted] = useState([]);
  const [hidden, setHidden] = useState([]);
  const [signIns, setSignIns] = useState([]);

  /* ui */
  const [tab, setTab] = useState("home");
  const [profile, setProfile] = useState(null);
  const [storyAt, setStoryAt] = useState(null);
  const [commentsFor, setCommentsFor] = useState(null);
  const [viewing, setViewing] = useState(null);
  const [openThread, setOpenThread] = useState(null);
  const [showSettings, setShowSettings] = useState(false);
  const [showPalette, setShowPalette] = useState(false);
  const [showKeys, setShowKeys] = useState(false);
  const [toast, setToast] = useState(null);
  const [tick, setTick] = useState(0);

  const chime = useChime(prefs.sound);
  const activity = useRef(Date.now());
  const trash = useRef({});

  /* ── boot: preferences only (not sensitive) ── */
  useEffect(() => { (async () => { setPrefs({ ...DEFAULT_PREFS, ...((await raw.get(K_PREFS)) || {}) }); setBooting(false); })(); }, []);
  useEffect(() => { if (!booting) raw.set(K_PREFS, prefs); }, [prefs, booting]);

  /* ── unseal the vault when a session opens ── */
  const openVault = useCallback(async (s) => {
    setLoadingFeed(true);
    let data = null;
    if (s.key) {
      const box = await raw.get(K_VAULT(s.me.u));
      if (box) { try { data = await unseal(s.key, box); } catch { data = null; } }
    }
    setPosts(data && data.posts ? data.posts : seedPosts());
    setChats(data && data.chats ? data.chats : seedChats());
    setFollowing(data && data.following ? data.following : ["nova.ray", "lumen.studio"]);
    setBlocked(data && data.blocked ? data.blocked : []);
    setMuted(data && data.muted ? data.muted : []);
    setSignIns([{ ts: Date.now(), ok: true }, ...((data && data.signIns) || [])].slice(0, 12));
    setTimeout(() => setLoadingFeed(false), 420);
  }, []);

  const startSession = async (s) => { setSession(s); activity.current = Date.now(); await openVault(s); };

  /* ── seal on change (debounced); blob: media is session-only by design ── */
  useEffect(() => {
    if (!session || !session.key || loadingFeed) return;
    const t = setTimeout(async () => {
      const safePosts = posts.filter((p) => !String(p.media).startsWith("blob:"));
      const box = await seal(session.key, { posts: safePosts, chats, following, blocked, muted, signIns, v: 2 });
      await raw.set(K_VAULT(session.me.u), box);
    }, 700);
    return () => clearTimeout(t);
  }, [posts, chats, following, blocked, muted, signIns, session, loadingFeed]);

  /* ── idle auto-lock ── */
  useEffect(() => {
    if (!session || session.guest || locked) return;
    const bump = () => { activity.current = Date.now(); };
    ["pointerdown", "keydown", "wheel", "touchstart"].forEach((e) => window.addEventListener(e, bump, { passive: true }));
    const id = setInterval(() => {
      setTick((t) => t + 1);
      if (Date.now() - activity.current > prefs.lockMins * 60000) lockNow();
    }, 15000);
    return () => { clearInterval(id); ["pointerdown", "keydown", "wheel", "touchstart"].forEach((e) => window.removeEventListener(e, bump)); };
  }, [session, locked, prefs.lockMins]);

  const lockNow = () => {
    if (!session || session.guest) return;
    setSession((s) => ({ ...s, key: null }));  /* key leaves memory */
    setLocked(true); setShowSettings(false); setShowPalette(false);
  };
  const unlock = (key) => { setSession((s) => ({ ...s, key })); setLocked(false); activity.current = Date.now(); };
  const signOut = () => { setSession(null); setLocked(false); setPosts([]); setTab("home"); setProfile(null); };

  const sessionLeft = (() => {
    if (!session || session.guest) return "—";
    const left = Math.max(0, prefs.lockMins * 60000 - (Date.now() - activity.current));
    return Math.floor(left / 60000) + "m " + String(Math.floor((left % 60000) / 1000)).padStart(2, "0") + "s";
  })();

  /* ── toasts with undo ── */
  const say = (text, undo) => { setToast({ text, undo, id: Date.now() }); setTimeout(() => setToast((t) => (t && t.id && Date.now() - t.id >= 4500 ? null : t)), 4600); };

  /* ── actions ── */
  const like = (id) => { chime(880, 0.05); setPosts((ps) => ps.map((p) => (p.id === id ? { ...p, liked: !p.liked, likes: p.likes + (p.liked ? -1 : 1) } : p))); };
  const save = (id) => setPosts((ps) => ps.map((p) => { if (p.id !== id) return p; say(p.saved ? "Removed from saved" : "Saved to your profile"); return { ...p, saved: !p.saved }; }));
  const addComment = (id, text) => setPosts((ps) => ps.map((p) => (p.id === id ? { ...p, comments: [...p.comments, { id: "c" + Date.now(), user: session.me.u, text, ts: Date.now() }] } : p)));
  const follow = (u) => setFollowing((f) => (f.includes(u) ? f.filter((x) => x !== u) : [...f, u]));
  const removePost = (id) => {
    const gone = posts.find((p) => p.id === id); if (!gone) return;
    trash.current[id] = gone;
    setPosts((ps) => ps.filter((p) => p.id !== id));
    setCommentsFor(null); setViewing(null);
    say("Post deleted", () => { setPosts((ps) => [trash.current[id], ...ps].sort((a, b) => b.ts - a.ts)); setToast(null); });
  };
  const report = (u) => { setBlocked((b) => [...new Set([...b, u])]); say(`Reported and blocked ${u}`, () => { setBlocked((b) => b.filter((x) => x !== u)); setToast(null); }); };
  const hidePost = (id) => { setHidden((h) => [...h, id]); say("Post hidden", () => { setHidden((h) => h.filter((x) => x !== id)); setToast(null); }); };

  const publish = ({ type, url, caption, place, alt, tint }) => {
    setPosts((ps) => [{
      id: "own" + Date.now(), user: session.me.u, media: url, type: type === "video" ? "video" : "photo",
      tint: tint || "#7C5CFF", caption: caption || "", place: place || "", alt: alt || "", likes: 0, liked: false,
      saved: false, ts: Date.now(), comments: [], audio: type === "video" ? "original audio · " + session.me.u : null,
    }, ...ps]);
    setTab("home"); say(session.guest ? "Posted — guest posts vanish when you leave" : "Posted and sealed");
  };

  const sendMsg = (tid, text, incoming = false) => setChats((cs) => cs.map((c) => (c.id === tid
    ? { ...c, messages: [...c.messages, { id: "m" + Date.now() + Math.random(), from: incoming ? c.user : "me", text, ts: Date.now(), seen: false }] } : c)));

  const rekey = async (nextCred, nextKey) => {
    const accounts = (await raw.get(K_ACCOUNTS)) || {};
    accounts[session.me.u] = { ...accounts[session.me.u], cred: nextCred };
    await raw.set(K_ACCOUNTS, accounts);
    const safePosts = posts.filter((p) => !String(p.media).startsWith("blob:"));
    await raw.set(K_VAULT(session.me.u), await seal(nextKey, { posts: safePosts, chats, following, blocked, muted, signIns, v: 2 }));
    setSession((s) => ({ ...s, key: nextKey, cred: nextCred }));
  };

  const exportAll = () => {
    const data = { exportedAt: new Date().toISOString(), account: session.me, prefs, posts, chats, following, blocked, muted };
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const a = document.createElement("a"); a.href = url; a.download = `aura-${session.me.u}-${Date.now()}.json`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
    say("Export downloaded");
  };
  const wipe = async () => {
    await raw.del(K_VAULT(session.me.u));
    const accounts = (await raw.get(K_ACCOUNTS)) || {}; delete accounts[session.me.u];
    await raw.set(K_ACCOUNTS, accounts); await raw.del(K_PREFS); await raw.del(K_GUARD);
    setShowSettings(false); signOut(); setPrefs(DEFAULT_PREFS);
  };

  /* ── keyboard ── */
  const goRef = useRef(false);
  useEffect(() => {
    if (!session || locked) return;
    const onKey = (e) => {
      const typing = /INPUT|TEXTAREA/.test(e.target.tagName);
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setShowPalette(true); return; }
      if (typing) return;
      if (e.key === "?") { setShowKeys(true); return; }
      if (e.key.toLowerCase() === "g") { goRef.current = true; setTimeout(() => (goRef.current = false), 900); return; }
      if (goRef.current) {
        const map = { h: "home", e: "explore", m: "chat", p: "me", r: "reels" };
        const t = map[e.key.toLowerCase()];
        if (t) { setTab(t); setProfile(null); goRef.current = false; }
        return;
      }
      if (e.key.toLowerCase() === "c") { setTab("camera"); setProfile(null); }
      if (e.key.toLowerCase() === "l") lockNow();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [session, locked]);

  const theme = prefs.theme, motion = prefs.motion;
  const shell = { ...themeVars(theme, prefs.scale), zoom: prefs.scale / 16, background: V("ink"), color: "#fff", fontFamily: "Inter, ui-sans-serif, system-ui, sans-serif" };

  if (booting) return <div style={{ ...themeVars(DEFAULT_PREFS.theme, 16), minHeight: "100vh", background: THEMES.aurora.ink }} />;
  if (!session) return <div style={shell}><AuraStyles contrast={prefs.contrast} /><AuthScreen onSession={startSession} theme={theme} motion={motion} /></div>;

  const me = session.me;
  const visible = posts
    .filter((p) => !blocked.includes(p.user) && !hidden.includes(p.id))
    .filter((p) => !muted.some((w) => p.caption.toLowerCase().includes(w)));
  const post = posts.find((p) => p.id === commentsFor);
  const viewPost = posts.find((p) => p.id === viewing);
  const title = { home: "aura", explore: "Search", reels: "Reels", chat: "Messages", alerts: "Activity", me: "Profile" }[tab];

  const commands = [
    { label: "Go home", icon: <Home size={16} />, hint: "G H", run: () => { setTab("home"); setProfile(null); } },
    { label: "Search and explore", icon: <Compass size={16} />, hint: "G E", run: () => { setTab("explore"); setProfile(null); } },
    { label: "Open camera", icon: <Camera size={16} />, hint: "C", run: () => { setTab("camera"); setProfile(null); } },
    { label: "Messages", icon: <MessageCircle size={16} />, hint: "G M", run: () => { setTab("chat"); setProfile(null); } },
    { label: "Reels", icon: <Film size={16} />, hint: "G R", run: () => { setTab("reels"); setProfile(null); } },
    { label: "My profile", icon: <User size={16} />, hint: "G P", run: () => { setTab("me"); setProfile(null); } },
    { label: "Activity", icon: <Bell size={16} />, run: () => { setTab("alerts"); setProfile(null); } },
    { label: "Settings", icon: <Settings size={16} />, run: () => setShowSettings(true) },
    { label: "Switch theme", icon: <Palette size={16} />, run: () => { const ks = Object.keys(THEMES); setPrefs({ ...prefs, theme: ks[(ks.indexOf(theme) + 1) % ks.length] }); } },
    { label: prefs.motion ? "Turn motion off" : "Turn motion on", icon: <Zap size={16} />, run: () => setPrefs({ ...prefs, motion: !prefs.motion }) },
    { label: "Lock the vault", icon: <Lock size={16} />, hint: "L", run: lockNow },
    { label: "Export my data", icon: <Download size={16} />, run: exportAll },
    { label: "Keyboard shortcuts", icon: <Command size={16} />, hint: "?", run: () => setShowKeys(true) },
    { label: "Sign out", icon: <LogOut size={16} />, run: signOut },
  ];

  return (
    <div className="relative" style={{ ...shell, minHeight: "100vh" }}>
      <AuraStyles contrast={prefs.contrast} />
      {motion && <div className="pointer-events-none fixed inset-0" style={{ opacity: 0.55 }}><AuroraField intensity={0.45} motion={motion} theme={theme} /></div>}

      {/* desktop rail */}
      <aside className="fixed inset-y-0 left-0 z-30 hidden flex-col px-4 py-6 md:flex"
        style={{ width: 236, borderRight: `1px solid ${V("line")}`, background: "rgba(7,9,18,0.72)", backdropFilter: "blur(16px)" }}>
        <div className="mb-8 px-2"><Wordmark size={32} spin={motion} /></div>
        <nav className="flex flex-col gap-1" aria-label="Primary">
          {[...NAV, { k: "alerts", icon: Bell, label: "Activity" }, { k: "me", icon: User, label: "Profile" }].map((n) => {
            const on = tab === n.k && !profile;
            return (
              <button key={n.k} onClick={() => { setTab(n.k); setProfile(null); }} aria-current={on ? "page" : undefined}
                className="flex items-center gap-4 rounded-2xl px-3 py-3"
                style={{ fontSize: 15, color: on ? "#fff" : V("mist"), background: on ? "rgba(255,255,255,0.06)" : "transparent" }}>
                <n.icon size={22} strokeWidth={on ? 2.4 : 1.8} />{n.label}
              </button>
            );
          })}
        </nav>
        <Btn kind="solid" full style={{ marginTop: 20, padding: "12px 18px" }} onClick={() => { setTab("camera"); setProfile(null); }}><Zap size={16} /> New post</Btn>
        <button onClick={() => setShowPalette(true)} className="mt-3 flex items-center gap-2 rounded-2xl px-3 py-2.5" style={{ border: `1px solid ${V("line")}`, color: V("mist"), fontSize: 13 }}>
          <Command size={15} /> Jump to… <span className="au-mono ml-auto" style={{ fontSize: 11 }}>⌘K</span>
        </button>
        <div className="mt-auto flex items-center gap-3 rounded-2xl p-2" style={{ border: `1px solid ${V("line")}` }}>
          <Avatar u={me.u} size={38} onClick={() => { setTab("me"); setProfile(null); }} />
          <span className="min-w-0 flex-1" style={{ lineHeight: 1.25 }}>
            <span className="block truncate" style={{ fontSize: 13, fontWeight: 600 }}>{me.u}</span>
            <span className="flex items-center gap-1 truncate" style={{ fontSize: 11, color: session.guest ? V("c") : V("b") }}>
              {session.guest ? "guest session" : <><ShieldCheck size={11} /> sealed</>}
            </span>
          </span>
          <button onClick={() => setShowSettings(true)} aria-label="Settings" style={{ color: V("mist") }}><Settings size={17} /></button>
        </div>
      </aside>

      <main className="relative z-10 md:pl-60">
        <div className="mx-auto w-full" style={{ maxWidth: 600 }}>
          <div>
            {tab !== "camera" && tab !== "reels" && !profile && (
              <header className="sticky top-0 z-20 flex items-center justify-between px-4 py-3 md:hidden"
                style={{ background: "rgba(7,9,18,0.85)", backdropFilter: "blur(14px)", borderBottom: `1px solid ${V("line")}` }}>
                {tab === "home" ? <Wordmark size={28} spin={motion} /> : <span className="au-display" style={{ fontSize: 20 }}>{title}</span>}
                <div className="flex items-center gap-4">
                  <button onClick={() => setShowPalette(true)} aria-label="Command palette"><Command size={21} color="#fff" /></button>
                  <button onClick={() => setTab("alerts")} aria-label="Activity" className="relative">
                    <Bell size={22} color={tab === "alerts" ? THEMES[theme].c : "#fff"} />
                    <span className="absolute rounded-full" style={{ right: -1, top: -1, width: 8, height: 8, background: V("c") }} />
                  </button>
                  <button onClick={() => setShowSettings(true)} aria-label="Settings"><Settings size={21} color="#fff" /></button>
                </div>
              </header>
            )}

            {session.guest && tab === "home" && !profile && (
              <div className="flex items-center gap-2.5 px-4 py-2.5" style={{ background: "rgba(255,122,89,0.1)", borderBottom: `1px solid ${V("line")}` }}>
                <AlertTriangle size={15} style={{ color: V("c") }} />
                <p style={{ fontSize: 12.5, color: V("mist") }}>Guest session — nothing is saved when you leave.</p>
                <button onClick={signOut} className="ml-auto" style={{ fontSize: 12.5, fontWeight: 600, color: V("b") }}>Create account</button>
              </div>
            )}

            {profile ? (
              <Profile handle={profile} me={me} posts={visible} following={following} onFollow={follow} onBack={() => setProfile(null)}
                onOpenPost={setViewing} onMessage={() => { setProfile(null); setTab("chat"); }} onOpenSettings={() => setShowSettings(true)} onCreate={() => setTab("camera")} />
            ) : tab === "home" ? (
              <>
                <StoryRail stories={stories} me={me} onOpen={setStoryAt} onCreate={() => setTab("camera")} />
                <div style={{ paddingBottom: 96 }}>
                  {loadingFeed ? <><FeedSkeleton /><FeedSkeleton /></> : visible.map((p) => (
                    <PostCard key={p.id} post={prefs.hideLikes ? { ...p, likes: p.liked ? 1 : 0 } : p} me={me} onLike={like} onSave={save}
                      onOpenComments={setCommentsFor} onOpenProfile={(u) => setProfile(u)} onDelete={removePost} onReport={report} onHide={hidePost} />
                  ))}
                  {!loadingFeed && visible.length === 0 && (
                    <div className="flex flex-col items-center gap-3 px-8 text-center" style={{ paddingTop: 64 }}>
                      <p style={{ fontSize: 14, color: V("dim") }}>Your feed is empty — muted words or blocks may be hiding everything.</p>
                      <Btn kind="solid" onClick={() => setTab("camera")}><Camera size={15} /> Post something</Btn>
                    </div>
                  )}
                  {!loadingFeed && visible.length > 0 && <p className="px-6 text-center" style={{ paddingTop: 40, paddingBottom: 40, fontSize: 13, color: V("dim") }}>You're all caught up. Go make something.</p>}
                </div>
              </>
            ) : tab === "explore" ? (
              <Explore posts={visible} onOpenPost={setViewing} onOpenProfile={(u) => setProfile(u)} loading={loadingFeed} />
            ) : tab === "reels" ? (
              <Reels posts={visible} onLike={like} onSave={save} onOpenComments={setCommentsFor} onOpenProfile={(u) => setProfile(u)} onCreate={() => setTab("camera")} />
            ) : tab === "chat" ? (
              <ChatPanel chats={chats.filter((c) => !blocked.includes(c.user))} me={me} onSend={sendMsg} onOpenProfile={(u) => setProfile(u)} open={openThread} setOpen={setOpenThread} chime={chime} />
            ) : tab === "alerts" ? (
              <Notifications notifs={notifs.filter((n) => !blocked.includes(n.user))} following={following} onFollow={follow} onOpenProfile={(u) => setProfile(u)} />
            ) : tab === "me" ? (
              <Profile handle={me.u} me={me} posts={posts} following={following} onFollow={follow} onBack={() => setTab("home")}
                onOpenPost={setViewing} onMessage={() => setTab("chat")} onOpenSettings={() => setShowSettings(true)} onCreate={() => setTab("camera")} />
            ) : (
              <CameraStudio onPublish={publish} onExit={() => setTab("home")} chime={chime} />
            )}
          </div>
        </div>
      </main>

      {tab !== "camera" && (
        <nav aria-label="Primary" className="fixed inset-x-0 bottom-0 z-30 flex items-center justify-around md:hidden"
          style={{ background: "rgba(7,9,18,0.92)", backdropFilter: "blur(18px)", borderTop: `1px solid ${V("line")}`, padding: "10px 8px" }}>
          {NAV.map((n) => {
            const on = tab === n.k && !profile;
            return (
              <button key={n.k} onClick={() => { setTab(n.k); setProfile(null); }} aria-label={n.label} aria-current={on ? "page" : undefined} className="relative flex flex-col items-center gap-1 px-4 py-1">
                {n.k === "camera"
                  ? <span className="flex items-center justify-center rounded-2xl" style={{ width: 36, height: 36, background: V("grad") }}><Plus size={20} color="#07090f" strokeWidth={2.6} /></span>
                  : <n.icon size={24} strokeWidth={on ? 2.5 : 1.8} color={on ? "#fff" : THEMES[theme].dim} fill={on && n.k === "home" ? "#fff" : "none"} />}
                {on && n.k !== "camera" && <span className="absolute rounded-full" style={{ bottom: -2, width: 4, height: 4, background: V("b") }} />}
              </button>
            );
          })}
          <button onClick={() => { setTab("me"); setProfile(null); }} aria-label="Profile" className="px-3"><Avatar u={me.u} size={26} ring={tab === "me"} /></button>
        </nav>
      )}

      {storyAt !== null && <StoryViewer stories={stories} index={storyAt} motion={motion} onClose={() => setStoryAt(null)} onSeen={(u) => setStories((ss) => ss.map((s) => (s.user === u ? { ...s, seen: true } : s)))} />}
      {post && <CommentSheet post={post} me={me} onClose={() => setCommentsFor(null)} onAdd={addComment} onOpenProfile={(u) => { setCommentsFor(null); setProfile(u); }} />}
      {viewPost && (
        <Sheet onClose={() => setViewing(null)} label="Post" width={560}>
          <div className="overflow-hidden rounded-3xl" style={{ background: V("veil"), border: `1px solid ${V("line")}`, maxHeight: "88vh", overflowY: "auto" }}>
            <PostCard post={viewPost} me={me} onLike={like} onSave={save} onOpenComments={setCommentsFor} onOpenProfile={(u) => { setViewing(null); setProfile(u); }} onDelete={removePost} onReport={report} onHide={hidePost} />
          </div>
        </Sheet>
      )}
      {showSettings && (
        <Settings2 me={me} prefs={prefs} setPrefs={setPrefs} cred={session.cred} guest={session.guest} sessionLeft={sessionLeft} signIns={signIns}
          blocked={blocked} setBlocked={setBlocked} muted={muted} setMuted={setMuted} onClose={() => setShowSettings(false)}
          onLock={() => { setShowSettings(false); lockNow(); }} onSignOut={() => { setShowSettings(false); signOut(); }}
          onExport={exportAll} onWipe={wipe} onRekey={rekey} />
      )}
      {showPalette && <Palette2 actions={commands} onClose={() => setShowPalette(false)} />}
      {showKeys && <Shortcuts onClose={() => setShowKeys(false)} />}
      {locked && <LockScreen me={me} cred={session.cred} onUnlock={unlock} onSignOut={signOut} />}

      {toast && (
        <div role="status" aria-live="polite" className="au-rise fixed left-1/2 z-[60] flex -translate-x-1/2 items-center gap-3 rounded-full"
          style={{ bottom: 96, background: "rgba(15,18,38,0.96)", border: `1px solid ${V("line")}`, padding: "10px 18px", fontSize: 13, color: "#fff" }}>
          {toast.text}
          {toast.undo && <button onClick={toast.undo} className="flex items-center gap-1" style={{ fontWeight: 600, color: V("b") }}><Undo2 size={14} /> Undo</button>}
          <button onClick={() => setToast(null)} aria-label="Dismiss" style={{ color: V("dim") }}><X size={14} /></button>
        </div>
      )}
    </div>
  );
}

export default function Aura() {
  return <Boundary><AuraApp /></Boundary>;
}

/* ═══════════════════════════════ STYLES ═══════════════════════════════ */
function AuraStyles({ contrast }) {
  return (
    <style>{`
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@400;500;600;700&family=Inter:wght@400;500;600&family=Space+Grotesk:wght@400;500;600&display=swap');
.au-display{font-family:'Outfit',ui-sans-serif,system-ui,sans-serif;font-weight:600;letter-spacing:-0.02em}
.au-mono{font-family:'Space Grotesk',ui-monospace,monospace}
.au-noscroll::-webkit-scrollbar{display:none}
.au-noscroll{scrollbar-width:none}
::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-thumb{background:rgba(165,174,203,0.22);border-radius:99px}
input,textarea,button{font-family:inherit}
button:focus-visible,input:focus-visible,textarea:focus-visible,a:focus-visible{outline:2px solid var(--au-b);outline-offset:2px;border-radius:6px}
${contrast ? "*{border-color:rgba(255,255,255,.4) !important} .au-mono,p,span{color:#fff !important}" : ""}
@keyframes auSpin{to{transform:rotate(360deg)}}
.au-spin{animation:auSpin 9s linear infinite}
.au-spin-slow{animation:auSpin 6s linear infinite}
@keyframes auBurst{0%{transform:scale(.2);opacity:0}18%{transform:scale(1.15);opacity:1}42%{transform:scale(.95)}100%{transform:scale(1.35);opacity:0}}
.au-burst{animation:auBurst .7s cubic-bezier(.2,.8,.3,1) forwards;filter:drop-shadow(0 6px 24px rgba(0,0,0,.5))}
@keyframes auRise{from{transform:translateY(16px);opacity:0}to{transform:translateY(0);opacity:1}}
.au-rise{animation:auRise .26s cubic-bezier(.2,.8,.3,1)}
@keyframes auPop{0%{transform:scale(.6);opacity:0}40%{transform:scale(1.1);opacity:1}100%{transform:scale(1);opacity:.9}}
.au-pop{animation:auPop .5s cubic-bezier(.2,.8,.3,1)}
@keyframes auFlash{from{opacity:.9}to{opacity:0}}
.au-flash{animation:auFlash .18s ease-out forwards}
@keyframes auPulse{50%{opacity:.25}}
.au-pulse{animation:auPulse 1s ease-in-out infinite}
@keyframes auDot{0%,60%,100%{transform:translateY(0);opacity:.45}30%{transform:translateY(-4px);opacity:1}}
.au-dot{animation:auDot 1.1s ease-in-out infinite}
@keyframes auShimmer{0%{background-position:-320px 0}100%{background-position:320px 0}}
.au-shimmer{background:linear-gradient(90deg,rgba(255,255,255,.04),rgba(255,255,255,.11),rgba(255,255,255,.04));background-size:320px 100%;animation:auShimmer 1.3s linear infinite}
.au-snap{scroll-snap-type:y mandatory}
.au-snap-item{scroll-snap-align:start}
.au-range{-webkit-appearance:none;appearance:none;height:4px;border-radius:99px;background:rgba(255,255,255,.14);outline:none}
.au-range::-webkit-slider-thumb{-webkit-appearance:none;width:18px;height:18px;border-radius:99px;background:var(--au-b);cursor:pointer;box-shadow:0 2px 10px rgba(0,0,0,.4)}
.au-range::-moz-range-thumb{width:18px;height:18px;border:none;border-radius:99px;background:var(--au-b);cursor:pointer}
@media (prefers-reduced-motion:reduce){*{animation-duration:.01ms !important;transition-duration:.01ms !important}}
    `}</style>
  );
}
