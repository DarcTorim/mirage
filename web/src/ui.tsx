import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { LuCheck, LuCopy, LuX, LuCircleCheck, LuTriangleAlert } from "react-icons/lu";
import { encodeQR, qrPath } from "./qr";

// ---------- API ----------
export class ApiError extends Error {
  constructor(public status: number, msg: string, public data?: any) { super(msg); }
}

// ---------- текущий админ ----------
export type Me = { user: string; role: "admin" | "viewer"; totp: boolean; version: string; https: boolean };
export const MeCtx = createContext<Me>({ user: "", role: "viewer", totp: false, version: "", https: true });
export const useMe = () => useContext(MeCtx);
export const useCanEdit = () => useContext(MeCtx).role === "admin";

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown } = {}): Promise<T> {
  const res = await fetch("api/" + path, {
    method: opts.method ?? (opts.body !== undefined ? "POST" : "GET"),
    headers: opts.body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    credentials: "same-origin",
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) throw new ApiError(res.status, data?.error ?? res.statusText, data);
  return data as T;
}

// ---------- форматирование ----------
export function bytes(n: number): string {
  if (!n) return "0 Б";
  const u = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return `${(n / 1024 ** i).toFixed(i ? 1 : 0)} ${u[i]}`;
}
export function rate(n: number): string {
  const bits = n * 8;
  if (bits < 1e3) return `${bits.toFixed(0)} бит/с`;
  if (bits < 1e6) return `${(bits / 1e3).toFixed(1)} Кбит/с`;
  if (bits < 1e9) return `${(bits / 1e6).toFixed(1)} Мбит/с`;
  return `${(bits / 1e9).toFixed(2)} Гбит/с`;
}
export function ago(iso?: string | null): string {
  if (!iso || iso.startsWith("0001")) return "никогда";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "только что";
  if (s < 3600) return `${Math.floor(s / 60)} мин назад`;
  if (s < 86400) return `${Math.floor(s / 3600)} ч назад`;
  return `${Math.floor(s / 86400)} дн назад`;
}
export function uptime(sec: number): string {
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return d ? `${d} д ${h} ч` : h ? `${h} ч ${m} мин` : `${m} мин`;
}
export function date(iso?: string | null): string {
  return iso ? new Date(iso).toLocaleDateString("ru-RU", { day: "2-digit", month: "2-digit", year: "numeric" }) : "бессрочно";
}
export function flag(cc?: string): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return "🌐";
  return String.fromCodePoint(...cc.toUpperCase().split("").map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

// ---------- тосты ----------
type Toast = { id: number; text: string; err?: boolean };
const ToastCtx = createContext<(text: string, err?: boolean) => void>(() => {});
export const useToast = () => useContext(ToastCtx);

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [items, setItems] = useState<Toast[]>([]);
  const push = useMemo(() => (text: string, err = false) => {
    const id = Date.now() + Math.random();
    setItems((x) => [...x, { id, text, err }]);
    setTimeout(() => setItems((x) => x.filter((t) => t.id !== id)), err ? 6000 : 3000);
  }, []);
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="toasts" role="status">
        {items.map((t) => (
          <div key={t.id} className={"toast" + (t.err ? " err" : "")}>
            {t.err ? <LuTriangleAlert color="var(--err)" /> : <LuCircleCheck color="var(--ok)" />}
            {t.text}
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  );
}

// ---------- примитивы ----------
export function Modal(props: { title: React.ReactNode; onClose: () => void; children: React.ReactNode; footer?: React.ReactNode; wide?: boolean }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && props.onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [props.onClose]);
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && props.onClose()}>
      <div className={"modal" + (props.wide ? " wide" : "")} role="dialog" aria-modal="true">
        <div className="modal-head">
          <h2>{props.title}</h2>
          <button className="btn ghost icon" onClick={props.onClose} aria-label="Закрыть"><LuX /></button>
        </div>
        <div className="modal-body">{props.children}</div>
        {props.footer && <div className="modal-foot">{props.footer}</div>}
      </div>
    </div>
  );
}

export function Switch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label?: React.ReactNode }) {
  return (
    <label className="switch">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <i />
      {label && <span>{label}</span>}
    </label>
  );
}

export function Field({ label, hint, children }: { label: string; hint?: React.ReactNode; children: React.ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    ta.remove();
    return ok;
  }
}

export function CopyButton({ text, label, className = "btn sm icon ghost" }: { text: string; label?: string; className?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className={className}
      title="Скопировать"
      onClick={async () => { if (await copyText(text)) { setDone(true); setTimeout(() => setDone(false), 1400); } }}
    >
      {done ? <LuCheck color="var(--ok)" /> : <LuCopy />}
      {label}
    </button>
  );
}

export function Code({ children, copy = true }: { children: string; copy?: boolean }) {
  return (
    <div className="code">
      {children}
      {copy && <CopyButton text={children} />}
    </div>
  );
}

export function QR({ value, size = 220 }: { value: string; size?: number }) {
  const q = useMemo(() => {
    try { return qrPath(encodeQR(value, value.length > 600 ? 0 : 1)); } catch { return null; }
  }, [value]);
  if (!q) return <div className="muted">Слишком длинно для QR</div>;
  return (
    <svg className="qr" width={size} height={size} viewBox={`0 0 ${q.size} ${q.size}`} shapeRendering="crispEdges" role="img" aria-label="QR-код">
      <rect width={q.size} height={q.size} fill="#fff" />
      <path d={q.d} fill="#05080c" />
    </svg>
  );
}

/** Маленький area-график для потока трафика. */
export function Sparkline({ data, color = "var(--accent)", height = 44 }: { data: number[]; color?: string; height?: number }) {
  const w = 200;
  const max = Math.max(1, ...data);
  const pts = data.map((v, i) => [(i / Math.max(1, data.length - 1)) * w, height - 2 - (v / max) * (height - 6)]);
  const line = pts.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + "," + p[1].toFixed(1)).join("");
  const id = useMemo(() => "g" + Math.random().toString(36).slice(2), []);
  return (
    <svg viewBox={`0 0 ${w} ${height}`} width="100%" height={height} preserveAspectRatio="none" aria-hidden>
      <defs>
        <linearGradient id={id} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor={color} stopOpacity="0.35" />
          <stop offset="1" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      {data.length > 1 && <>
        <path d={`${line}L${w},${height}L0,${height}Z`} fill={`url(#${id})`} />
        <path d={line} fill="none" stroke={color} strokeWidth="1.6" vectorEffect="non-scaling-stroke" />
      </>}
    </svg>
  );
}

export function useInterval(fn: () => void, ms: number, deps: unknown[] = []) {
  useEffect(() => {
    fn();
    const t = setInterval(fn, ms);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
}

/** Полоса использования (трафик/лимит). */
export function Usage({ used, limit }: { used: number; limit: number }) {
  const pct = limit > 0 ? Math.min(100, (used / limit) * 100) : 0;
  const color = pct > 90 ? "var(--err)" : pct > 70 ? "var(--warn)" : undefined;
  return (
    <div style={{ minWidth: 120 }}>
      <div style={{ fontSize: 12.5 }}>{bytes(used)}<span className="dim"> / {limit > 0 ? bytes(limit) : "∞"}</span></div>
      {limit > 0 && <div className="bar"><i style={{ width: pct + "%", ...(color ? { background: color } : {}) }} /></div>}
    </div>
  );
}

/** Столбчатый график трафика по часам. */
export function HistChart({ points }: { points: { at: string; up: number; down: number }[] }) {
  const [hover, setHover] = useState<number | null>(null);
  if (!points.length) return <div className="dim">Данных пока нет</div>;
  const max = Math.max(1, ...points.map((p) => p.up + p.down));
  const w = 1000, h = 150, bw = w / points.length;
  const hp = hover !== null ? points[hover] : null;
  return (
    <div style={{ position: "relative" }}>
      <svg viewBox={`0 0 ${w} ${h}`} width="100%" height={h} preserveAspectRatio="none" onMouseLeave={() => setHover(null)} role="img" aria-label="Трафик по часам">
        {points.map((p, i) => {
          const dh = (p.down / max) * (h - 8), uh = (p.up / max) * (h - 8);
          return (
            <g key={i} onMouseEnter={() => setHover(i)}>
              <rect x={i * bw} y={0} width={bw} height={h} fill="transparent" />
              <rect x={i * bw + bw * 0.15} y={h - dh - uh} width={bw * 0.7} height={dh} fill="var(--accent)" opacity={hover === i ? 1 : 0.75} rx={1.5} />
              <rect x={i * bw + bw * 0.15} y={h - uh} width={bw * 0.7} height={uh} fill="var(--accent-2)" opacity={hover === i ? 1 : 0.85} rx={1.5} />
            </g>
          );
        })}
      </svg>
      <div className="row between dim" style={{ fontSize: 11.5, marginTop: 4 }}>
        <span>{new Date(points[0].at).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })}</span>
        <span>{hp ? `${new Date(hp.at).toLocaleString("ru-RU", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })} · ↓ ${bytes(hp.down)} · ↑ ${bytes(hp.up)}` : "наведите на столбец"}</span>
        <span>сейчас</span>
      </div>
    </div>
  );
}

export function useErr() {
  const toast = useToast();
  return useCallback((e: unknown) => toast(e instanceof Error ? e.message : String(e), true), [toast]);
}

export function Head({ title, sub, children }: { title: string; sub?: React.ReactNode; children?: React.ReactNode }) {
  return (
    <div className="page-head">
      <div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>
      <div className="row wrap">{children}</div>
    </div>
  );
}

