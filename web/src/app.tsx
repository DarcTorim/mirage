import React, { useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  LuLayoutDashboard, LuServer, LuUsers, LuRadar, LuSettings, LuLogOut, LuPlus, LuTrash2, LuRefreshCw,
  LuKeyRound, LuShuffle, LuTerminal, LuFileJson, LuActivity, LuArrowDown, LuArrowUp, LuPlug, LuQrCode,
  LuPencil, LuCalendarPlus, LuPower, LuSearch, LuShield, LuGlobe, LuZap, LuWaves, LuInfo,
  LuScrollText, LuTriangleAlert, LuShieldCheck, LuSend, LuRotateCcw, LuLock,
} from "react-icons/lu";
import "./styles.css";
import {
  api, ApiError, ago, bytes, Code, CopyButton, date, Field, flag, HistChart, Me, MeCtx, Modal, QR, rate, Sparkline, Switch,
  ToastProvider, Usage, uptime, useCanEdit, useInterval, useMe, useToast,
} from "./ui";
import { Audit, Settings } from "./settings";
import { Head, useErr } from "./ui";

// ---------- типы ----------
type Reality = { enabled: boolean; port: number; sni: string; sniPool: string[]; autoRotate: boolean; publicKey: string; shortIds: string[] };
type Hy2 = { enabled: boolean; port: number; obfs: boolean; obfsPassword: string; masquerade: string; upMbps: number; downMbps: number };
type Node = {
  id: string; name: string; address: string; country: string; enabled: boolean; certSha256: string; tlsDomain: string;
  reality: Reality; hysteria2: Hy2; tuic: { enabled: boolean; port: number };
  anytls: { enabled: boolean; port: number; sni: string }; cdn: { enabled: boolean; port: number; domain: string; path: string };
  status: { lastSeen: string; version: string; singBox: string; singBoxUp: boolean; load1: number; memUsedPct: number; uptimeSec: number; rxBytes: number; txBytes: number; rxRate: number; txRate: number; connections: number; lastError: string };
  online: boolean; installCmd: string; users: number; health: "ok" | "degraded" | "blocked" | "unknown";
};
type User = {
  id: string; name: string; uuid: string; enabled: boolean; expiresAt?: string | null; nodeIds: string[] | null;
  note: string; lastSub?: string | null; createdAt: string; subUrl: string; active: boolean;
  trafficLimit: number; usedUp: number; usedDown: number; resetDay: number; overLimit: boolean; tgLink?: string; telegramId?: number;
};
type ProbeResult = { probeId: string; nodeId: string; transport: string; ok: boolean; verdict: string; latencyMs: number; bytes: number; detail: string; at: string };
type Probe = { id: string; name: string; location: string; lastSeen: string; online: boolean; installCmd: string; results: ProbeResult[] };
type Event = { at: string; level: string; message: string; actor?: string };
type Overview = {
  Nodes: number; NodesOnline: number; Users: number; UsersActive: number; Probes: number; Connections: number;
  RxRate: number; TxRate: number; RxTotal: number; TxTotal: number; Events: Event[]; NodeList: Node[] | null; Version: string;
  Hist: { at: string; up: number; down: number }[] | null; TopUsers: { name: string; used: number; limit: number }[] | null;
};

const TRANSPORTS: { key: "reality" | "anytls" | "hysteria2" | "tuic" | "cdn"; label: string; proto: string }[] = [
  { key: "reality", label: "Reality", proto: "TCP" },
  { key: "anytls", label: "AnyTLS", proto: "TCP" },
  { key: "hysteria2", label: "Hysteria2", proto: "UDP" },
  { key: "tuic", label: "TUIC", proto: "UDP" },
  { key: "cdn", label: "CDN", proto: "WS" },
];

function useRoute(): [string, (r: string) => void] {
  const get = () => location.hash.replace(/^#\/?/, "") || "dashboard";
  const [r, setR] = useState(get);
  useEffect(() => {
    const h = () => setR(get());
    window.addEventListener("hashchange", h);
    return () => window.removeEventListener("hashchange", h);
  }, []);
  return [r, (x) => (location.hash = "/" + x)];
}


// ---------- корень ----------
function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  useEffect(() => { api("me").then(setMe).catch(() => setMe(null)); }, []);
  if (me === undefined) return null;
  if (me === null) return <Login onDone={() => api("me").then(setMe)} />;
  return <MeCtx.Provider value={me}><Shell me={me} onLogout={() => api("logout", { body: {} }).finally(() => setMe(null))} /></MeCtx.Provider>;
}

function Login({ onDone }: { onDone: () => void }) {
  const [user, setUser] = useState("admin");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [need2fa, setNeed2fa] = useState(false);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  return (
    <div className="login">
      <form className="card" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr("");
        try { await api("login", { body: { user, password, code } }); onDone(); }
        catch (x) {
          if (x instanceof ApiError && x.data?.need2fa) setNeed2fa(true);
          else setErr((x as Error).message);
        } finally { setBusy(false); }
      }}>
        <div className="brand" style={{ padding: 0 }}><div className="brand-mark"><LuWaves /></div><span>Mirage</span></div>
        <p className="muted" style={{ margin: 0 }}>{need2fa ? "Введите код из приложения-аутентификатора" : "Вход в панель управления"}</p>
        {!need2fa && <>
          <Field label="Логин"><input className="input" value={user} onChange={(e) => setUser(e.target.value)} autoComplete="username" /></Field>
          <Field label="Пароль"><input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus /></Field>
        </>}
        {need2fa && <Field label="Код 2FA"><input className="input mono" inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} autoComplete="one-time-code" autoFocus style={{ fontSize: 20, letterSpacing: 6, textAlign: "center", height: 46 }} /></Field>}
        {err && <div className="badge err" style={{ height: "auto", padding: "6px 10px" }}>{err}</div>}
        <button className="btn primary" disabled={busy}>{need2fa ? "Подтвердить" : "Войти"}</button>
      </form>
    </div>
  );
}

const NAV = [
  { id: "dashboard", label: "Обзор", icon: LuLayoutDashboard },
  { id: "nodes", label: "Ноды", icon: LuServer },
  { id: "users", label: "Пользователи", icon: LuUsers },
  { id: "probes", label: "Пробы DPI", icon: LuRadar },
  { id: "audit", label: "Журнал", icon: LuScrollText },
  { id: "settings", label: "Настройки", icon: LuSettings },
];

function Shell({ me, onLogout }: { me: Me; onLogout: () => void }) {
  const [route] = useRoute();
  const Page = { dashboard: Dashboard, nodes: Nodes, users: Users, probes: Probes, audit: Audit, settings: Settings }[route.split("/")[0]] ?? Dashboard;
  return (
    <div className="shell">
      <aside className="side">
        <div className="brand"><div className="brand-mark"><LuWaves size={17} /></div><span>Mirage</span></div>
        <nav className="nav">
          {NAV.map((n) => (
            <a key={n.id} href={"#/" + n.id} className={route.startsWith(n.id) ? "active" : ""}><n.icon /><span>{n.label}</span></a>
          ))}
          <a href="#" onClick={(e) => { e.preventDefault(); onLogout(); }}><LuLogOut /><span>Выйти</span></a>
        </nav>
        <div className="side-foot">{me.user}{me.role === "viewer" && " (наблюдатель)"} · v{me.version}</div>
      </aside>
      <main className="main">
        {!me.https && (
          <div className="banner warn"><LuTriangleAlert /> Панель открыта по HTTP: пароль и cookie передаются открытым текстом. Поставьте HTTPS (скрипт установки делает это через Caddy) и укажите https-адрес в настройках.</div>
        )}
        {me.role === "admin" && !me.totp && route === "dashboard" && (
          <div className="banner info"><LuShieldCheck /> Включите двухфакторную аутентификацию: <a href="#/settings/security">Настройки → Безопасность</a></div>
        )}
        <Page />
      </main>
    </div>
  );
}

export function Empty({ icon: Icon, text, children }: { icon: React.ComponentType; text: string; children?: React.ReactNode }) {
  return <div className="card empty"><Icon /><div>{text}</div>{children}</div>;
}

// ---------- обзор ----------
function Dashboard() {
  const [o, setO] = useState<Overview | null>(null);
  const [hist, setHist] = useState<{ rx: number[]; tx: number[] }>({ rx: [], tx: [] });
  useInterval(() => {
    api<Overview>("overview").then((x) => {
      setO(x);
      setHist((h) => ({ rx: [...h.rx, x.RxRate].slice(-60), tx: [...h.tx, x.TxRate].slice(-60) }));
    }).catch(() => {});
  }, 5000);
  if (!o) return null;
  const nodes = o.NodeList ?? [];
  return (
    <>
      <Head title="Обзор" sub="Состояние сети в реальном времени, обновляется каждые 5 секунд" />
      <div className="grid cols-4">
        <div className="card stat"><div className="label"><LuServer /> Ноды онлайн</div><div className="value">{o.NodesOnline}<span className="dim"> / {o.Nodes}</span></div><div className="sub">проб DPI: {o.Probes}</div></div>
        <div className="card stat"><div className="label"><LuUsers /> Активные пользователи</div><div className="value">{o.UsersActive}<span className="dim"> / {o.Users}</span></div><div className="sub">{o.Connections} открытых соединений</div></div>
        <div className="card stat"><div className="label"><LuArrowDown /> Входящий</div><div className="value">{rate(o.RxRate)}</div><Sparkline data={hist.rx} /></div>
        <div className="card stat"><div className="label"><LuArrowUp /> Исходящий</div><div className="value">{rate(o.TxRate)}</div><Sparkline data={hist.tx} color="var(--accent-2)" /></div>
      </div>
      <div className="grid" style={{ gridTemplateColumns: "minmax(0,1.4fr) minmax(0,1fr)", marginTop: 14 }}>
        <div className="card">
          <div className="card-head"><h2>Трафик сети</h2><div className="row dim" style={{ fontSize: 12 }}><span className="dot" style={{ background: "var(--accent)" }} /> входящий <span className="dot" style={{ background: "var(--accent-2)", marginLeft: 8 }} /> исходящий</div></div>
          <HistChart points={(o.Hist ?? []).slice(-72)} />
        </div>
        <div className="card">
          <div className="card-head"><h2>Топ по трафику</h2><a href="#/users" className="btn sm ghost">Все</a></div>
          <div className="stack" style={{ gap: 10 }}>
            {(o.TopUsers ?? []).length === 0 && <div className="dim">Трафика пока нет</div>}
            {(o.TopUsers ?? []).map((u) => (
              <div key={u.name} className="row between"><b className="ellipsis">{u.name}</b><Usage used={u.used} limit={u.limit} /></div>
            ))}
          </div>
        </div>
      </div>
      <div className="grid" style={{ gridTemplateColumns: "minmax(0,1.4fr) minmax(0,1fr)", marginTop: 14 }}>
        <div className="card">
          <div className="card-head"><h2>Ноды</h2><a href="#/nodes" className="btn sm ghost">Все ноды</a></div>
          {nodes.length === 0 ? <div className="muted">Пока нет нод. <a href="#/nodes">Добавьте первую</a> — это одна команда на сервере.</div> : (
            <table className="table"><tbody>
              {nodes.map((n) => (
                <tr key={n.id}>
                  <td style={{ width: 24 }}><span className={"dot " + (n.online ? "ok" : "err")} /></td>
                  <td><b>{flag(n.country)} {n.name}</b><div className="dim mono">{n.address}</div></td>
                  <td><HealthBadge h={n.health} /></td>
                  <td className="muted">{n.online ? `${n.status.connections} соед.` : ago(n.status.lastSeen)}</td>
                  <td className="muted" style={{ textAlign: "right" }}>{n.online ? rate(n.status.rxRate + n.status.txRate) : "—"}</td>
                </tr>
              ))}
            </tbody></table>
          )}
          <div className="row" style={{ marginTop: 14, gap: 18 }}>
            <span className="muted">Всего через ноды: <b style={{ color: "var(--text)" }}>{bytes(o.RxTotal + o.TxTotal)}</b></span>
          </div>
        </div>
        <div className="card">
          <div className="card-head"><h2>События</h2></div>
          <div className="events">
            {o.Events.length === 0 && <div className="muted">Событий пока нет</div>}
            {o.Events.map((e, i) => (
              <div className="event" key={i}>
                <span className={"dot " + (e.level === "error" ? "err" : e.level === "warn" ? "warn" : "")} style={e.level === "info" ? { background: "var(--info)" } : {}} />
                <span>{e.message}{e.actor && e.actor !== "system" && <span className="dim"> · {e.actor}</span>}</span>
                <time>{new Date(e.at).toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit" })}</time>
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}

function HealthBadge({ h }: { h: Node["health"] }) {
  const m = { ok: ["ok", "проходит DPI"], degraded: ["warn", "частично"], blocked: ["err", "блокируется"], unknown: ["", "нет данных проб"] }[h];
  return <span className={"badge " + m[0]}>{m[1]}</span>;
}

// ---------- ноды ----------
function Nodes() {
  const [nodes, setNodes] = useState<Node[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [edit, setEdit] = useState<Node | null>(null);
  const [install, setInstall] = useState<Node | null>(null);
  const [cfg, setCfg] = useState<{ node: Node; json: string } | null>(null);
  const toast = useToast();
  const onErr = useErr();
  const load = () => api<Node[]>("nodes").then(setNodes).catch(onErr);
  const canEdit = useCanEdit();
  const me = useMe();
  useInterval(load, 8000);

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try { await fn(); toast(ok); load(); } catch (e) { onErr(e); }
  };

  return (
    <>
      <Head title="Ноды" sub="Серверы с sing-box. Агент сам получает конфиг, следит за процессом и шлёт метрики">
        {canEdit && <button className="btn primary" onClick={() => setAdding(true)}><LuPlus /> Добавить ноду</button>}
      </Head>
      {nodes && nodes.length === 0 && (
        <Empty icon={LuServer} text="Нод пока нет. Добавьте сервер — панель выдаст команду установки">
          <button className="btn primary" onClick={() => setAdding(true)}><LuPlus /> Добавить ноду</button>
        </Empty>
      )}
      <div className="grid cards">
        {nodes?.map((n) => (
          <div className="card node-card" key={n.id}>
            <div className="row between">
              <div className="node-title">
                <span className="flag">{flag(n.country)}</span>
                <div><h2>{n.name}</h2><div className="dim mono">{n.address}</div></div>
              </div>
              <div className="row">
                <span className={"dot " + (n.online ? "ok" : "err")} />
                <span className="muted">{n.online ? "онлайн" : n.status.lastSeen.startsWith("0001") ? "не установлена" : "офлайн"}</span>
              </div>
            </div>
            <div className="row wrap" style={{ gap: 6 }}>
              {TRANSPORTS.map((t) => n[t.key].enabled && <span key={t.key} className="chip on">{t.label} <span className="dim" style={{ marginLeft: 5 }}>{t.key === "cdn" ? "443" : (n[t.key] as { port: number }).port}/{t.proto}</span></span>)}
            </div>
            {n.reality.enabled && <div className="muted" style={{ fontSize: 12.5 }}><LuShield style={{ verticalAlign: -2 }} /> Маска Reality: <b className="mono" style={{ color: "var(--text)" }}>{n.reality.sni}</b>{n.reality.autoRotate && <span className="dim"> · авто-ротация</span>}</div>}
            <div className="meters">
              <div className="meter"><span>Нагрузка</span><b>{n.online ? n.status.load1.toFixed(2) : "—"}</b></div>
              <div className="meter"><span>Память</span><b>{n.online ? n.status.memUsedPct.toFixed(0) + "%" : "—"}</b><div className="bar"><i style={{ width: (n.online ? n.status.memUsedPct : 0) + "%" }} /></div></div>
              <div className="meter"><span>Соединения</span><b>{n.online ? n.status.connections : "—"}</b></div>
              <div className="meter"><span>Скорость</span><b>{n.online ? rate(n.status.rxRate + n.status.txRate) : "—"}</b></div>
            </div>
            <div className="row wrap" style={{ gap: 8 }}>
              <HealthBadge h={n.health} />
              {n.online && <span className={"badge " + (n.status.singBoxUp ? "ok" : "err")}>sing-box {n.status.singBox || ""} {n.status.singBoxUp ? "работает" : "остановлен"}</span>}
              {n.online && <span className="badge">аптайм {uptime(n.status.uptimeSec)}</span>}
              {n.online && n.status.version && n.status.version !== me.version && <span className="badge warn" title="Включите автообновление в настройках">агент {n.status.version} → {me.version}</span>}
              {n.tlsDomain && <span className="badge info"><LuLock size={11} /> {n.tlsDomain}</span>}
              <span className="badge">{n.users} польз.</span>
              {!n.enabled && <span className="badge warn">выключена в подписках</span>}
            </div>
            {n.status.lastError && <div className="badge err" style={{ height: "auto", padding: "6px 10px", whiteSpace: "normal" }}>{n.status.lastError}</div>}
            {canEdit && <div className="row wrap" style={{ gap: 6 }}>
              <button className="btn sm" onClick={() => setEdit(n)}><LuPencil /> Настроить</button>
              <button className="btn sm" onClick={() => setInstall(n)}><LuTerminal /> Установка</button>
              <button className="btn sm ghost" title="Конфиг sing-box" onClick={async () => {
                try { const j = await api(`nodes/${n.id}/config`); setCfg({ node: n, json: JSON.stringify(j, null, 2) }); } catch (e) { onErr(e); }
              }}><LuFileJson /></button>
              <button className="btn sm ghost" title="Сменить маску" onClick={() => act(() => api(`nodes/${n.id}/rotate-sni`, { body: {} }), "Маска переключена")}><LuShuffle /></button>
              <button className="btn sm ghost" title="Перевыпустить ключи" onClick={() => confirm("Перевыпустить ключи? Всем клиентам нужно будет обновить подписку.") && act(() => api(`nodes/${n.id}/rotate-keys`, { body: {} }), "Ключи перевыпущены")}><LuKeyRound /></button>
              <button className="btn sm ghost danger" title="Удалить" onClick={() => confirm(`Удалить ноду «${n.name}»?`) && act(() => api(`nodes/${n.id}`, { method: "DELETE" }), "Нода удалена")}><LuTrash2 /></button>
            </div>}
          </div>
        ))}
      </div>
      {adding && <AddNode onClose={() => setAdding(false)} onCreated={(n) => { setAdding(false); load(); setInstall(n); }} />}
      {edit && <EditNode node={edit} onClose={() => setEdit(null)} onSaved={() => { setEdit(null); load(); }} />}
      {install && (
        <Modal title={`Установка: ${install.name}`} onClose={() => setInstall(null)}>
          <p className="muted" style={{ margin: 0 }}>Выполните на сервере ноды (Debian, Ubuntu и любой Linux с systemd, amd64 или arm64). Скрипт поставит sing-box и агента, включит BBR и откроет порты в ufw/firewalld.</p>
          <Code>{install.installCmd}</Code>
          <div className="row muted" style={{ fontSize: 12.5 }}><LuInfo /> Нода станет «онлайн» через 10–20 секунд. Конфиг применяется автоматически при каждом изменении в панели.</div>
        </Modal>
      )}
      {cfg && <Modal wide title={`sing-box: ${cfg.node.name}`} onClose={() => setCfg(null)}><pre className="code">{cfg.json}<CopyButton text={cfg.json} /></pre></Modal>}
    </>
  );
}

function AddNode({ onClose, onCreated }: { onClose: () => void; onCreated: (n: Node) => void }) {
  const [f, setF] = useState({ name: "", address: "", country: "" });
  const onErr = useErr();
  return (
    <Modal title="Новая нода" onClose={onClose} footer={<>
      <button className="btn ghost" onClick={onClose}>Отмена</button>
      <button className="btn primary" onClick={async () => { try { onCreated(await api<Node>("nodes", { body: f })); } catch (e) { onErr(e); } }}>Создать</button>
    </>}>
      <div className="form-grid">
        <Field label="Название"><input className="input" placeholder="Франкфурт-1" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoFocus /></Field>
        <Field label="Страна (ISO)" hint="DE, NL, FI…"><input className="input" maxLength={2} value={f.country} onChange={(e) => setF({ ...f, country: e.target.value })} /></Field>
      </div>
      <Field label="Публичный IP или домен"><input className="input mono" placeholder="203.0.113.10" value={f.address} onChange={(e) => setF({ ...f, address: e.target.value })} /></Field>
      <div className="muted" style={{ fontSize: 12.5 }}>Ключи Reality, пароли и пути сгенерируются автоматически. По умолчанию включены Reality, AnyTLS и Hysteria2. Остальное настраивается позже.</div>
    </Modal>
  );
}

function num(v: string) { const n = parseInt(v, 10); return Number.isFinite(n) ? n : 0; }

function EditNode({ node, onClose, onSaved }: { node: Node; onClose: () => void; onSaved: () => void }) {
  const [n, setN] = useState<Node>(() => structuredClone(node));
  const [pool, setPool] = useState(node.reality.sniPool.join("\n"));
  const [check, setCheck] = useState<any>(null);
  const [checking, setChecking] = useState(false);
  const onErr = useErr();
  const toast = useToast();
  const set = <K extends keyof Node>(k: K, v: Partial<Node[K]>) => setN((x) => ({ ...x, [k]: typeof v === "object" ? { ...(x[k] as object), ...v } : v }));

  const save = async () => {
    try {
      await api(`nodes/${n.id}`, { method: "PUT", body: { ...n, reality: { ...n.reality, sniPool: pool.split(/\s+/).filter(Boolean) } } });
      toast("Сохранено. Нода применит конфиг в течение 15 секунд");
      onSaved();
    } catch (e) { onErr(e); }
  };
  const checkSNI = async (sni: string) => {
    setChecking(true); setCheck(null);
    try { setCheck(await api("tools/check-sni", { body: { sni } })); } catch (e) { onErr(e); } finally { setChecking(false); }
  };

  return (
    <Modal wide title={`Настройка: ${node.name}`} onClose={onClose} footer={<>
      <button className="btn ghost" onClick={onClose}>Отмена</button>
      <button className="btn primary" onClick={save}>Сохранить</button>
    </>}>
      <div className="form-grid">
        <Field label="Название"><input className="input" value={n.name} onChange={(e) => setN({ ...n, name: e.target.value })} /></Field>
        <Field label="Адрес"><input className="input mono" value={n.address} onChange={(e) => setN({ ...n, address: e.target.value })} /></Field>
        <Field label="Страна"><input className="input" maxLength={2} value={n.country} onChange={(e) => setN({ ...n, country: e.target.value })} /></Field>
      </div>
      <Switch checked={n.enabled} onChange={(v) => setN({ ...n, enabled: v })} label="Отдавать ноду в подписках" />
      <Field label="Домен ноды для настоящего сертификата (необязательно)" hint="A-запись → IP ноды. Сертификат выпустит sing-box через Let's Encrypt (DNS-01 Cloudflare: токен задаётся в Настройки → Сертификаты). Тогда Hysteria2, TUIC и AnyTLS работают без insecure.">
        <input className="input mono" placeholder="node1.example.com" value={n.tlsDomain ?? ""} onChange={(e) => setN({ ...n, tlsDomain: e.target.value.trim() })} />
      </Field>

      <div className={"section" + (n.reality.enabled ? "" : " off")}>
        <div className="section-head">
          <div><h3><LuShield style={{ verticalAlign: -2 }} /> VLESS + Reality + Vision</h3><p>Главный транспорт. Настоящий TLS 1.3 с отпечатком Chrome; зонд цензора видит реальный сайт-маску</p></div>
          <Switch checked={n.reality.enabled} onChange={(v) => set("reality", { enabled: v })} />
        </div>
        <div className="form-grid">
          <Field label="Порт (TCP)"><input className="input" value={n.reality.port} onChange={(e) => set("reality", { port: num(e.target.value) })} /></Field>
          <Field label="Маска (SNI)">
            <div className="row">
              <input className="input mono" value={n.reality.sni} onChange={(e) => set("reality", { sni: e.target.value })} />
              <button className="btn" disabled={checking} onClick={() => checkSNI(n.reality.sni)}>{checking ? "…" : "Проверить"}</button>
            </div>
          </Field>
        </div>
        {check && (
          <div className="row wrap" style={{ gap: 6 }}>
            <span className={"badge " + (check.suitable ? "ok" : "err")}>{check.suitable ? "подходит" : "не подходит"}</span>
            <span className={"badge " + (check.tls13 ? "ok" : "err")}>TLS 1.3</span>
            <span className={"badge " + (check.x25519 ? "ok" : "err")}>X25519</span>
            <span className={"badge " + (check.h2 ? "ok" : "warn")}>HTTP/2</span>
            {check.latencyMs > 0 && <span className="badge">{check.latencyMs} мс от панели</span>}
            {check.issues.map((i: string) => <span key={i} className="badge warn" style={{ whiteSpace: "normal", height: "auto" }}>{i}</span>)}
          </div>
        )}
        <Field label="Пул масок для ротации" hint="По одному домену в строке. Если пробы фиксируют блокировку 3 раза подряд, маска переключается на следующую">
          <textarea className="input" rows={4} value={pool} onChange={(e) => setPool(e.target.value)} />
        </Field>
        <Switch checked={n.reality.autoRotate} onChange={(v) => set("reality", { autoRotate: v })} label="Авто-ротация маски по сигналам проб" />
        <div className="dim mono" style={{ fontSize: 11.5 }}>pbk: {n.reality.publicKey} · sid: {n.reality.shortIds.join(", ")}</div>
      </div>

      <div className={"section" + (n.anytls.enabled ? "" : " off")}>
        <div className="section-head">
          <div><h3><LuZap style={{ verticalAlign: -2 }} /> AnyTLS</h3><p>TLS-туннель с настраиваемым паддингом: размеры пакетов не похожи на прокси-трафик</p></div>
          <Switch checked={n.anytls.enabled} onChange={(v) => set("anytls", { enabled: v })} />
        </div>
        <div className="form-grid">
          <Field label="Порт (TCP)"><input className="input" value={n.anytls.port} onChange={(e) => set("anytls", { port: num(e.target.value) })} /></Field>
          <Field label="SNI"><input className="input mono" value={n.anytls.sni} onChange={(e) => set("anytls", { sni: e.target.value })} /></Field>
        </div>
      </div>

      <div className={"section" + (n.hysteria2.enabled ? "" : " off")}>
        <div className="section-head">
          <div><h3><LuActivity style={{ verticalAlign: -2 }} /> Hysteria2</h3><p>QUIC с агрессивным контролем перегрузки, быстрый на плохих и мобильных сетях. Для зонда выглядит как HTTP/3-сайт</p></div>
          <Switch checked={n.hysteria2.enabled} onChange={(v) => set("hysteria2", { enabled: v })} />
        </div>
        <div className="form-grid">
          <Field label="Порт (UDP)"><input className="input" value={n.hysteria2.port} onChange={(e) => set("hysteria2", { port: num(e.target.value) })} /></Field>
          <Field label="Маскировка (сайт)"><input className="input mono" value={n.hysteria2.masquerade} onChange={(e) => set("hysteria2", { masquerade: e.target.value })} /></Field>
          <Field label="Лимит ↑ Мбит/с" hint="0 — без лимита"><input className="input" value={n.hysteria2.upMbps} onChange={(e) => set("hysteria2", { upMbps: num(e.target.value) })} /></Field>
          <Field label="Лимит ↓ Мбит/с"><input className="input" value={n.hysteria2.downMbps} onChange={(e) => set("hysteria2", { downMbps: num(e.target.value) })} /></Field>
        </div>
        <Switch checked={n.hysteria2.obfs} onChange={(v) => set("hysteria2", { obfs: v })} label="Salamander-обфускация (пакеты превращаются в шум; помогает, если QUIC режут по сигнатуре)" />
      </div>

      <div className={"section" + (n.tuic.enabled ? "" : " off")}>
        <div className="section-head">
          <div><h3><LuWaves style={{ verticalAlign: -2 }} /> TUIC v5</h3><p>Ещё один QUIC-транспорт с BBR. Резерв на случай, если Hysteria2 начнут распознавать</p></div>
          <Switch checked={n.tuic.enabled} onChange={(v) => set("tuic", { enabled: v })} />
        </div>
        <Field label="Порт (UDP)"><input className="input" value={n.tuic.port} onChange={(e) => set("tuic", { port: num(e.target.value) })} /></Field>
      </div>

      <div className={"section" + (n.cdn.enabled ? "" : " off")}>
        <div className="section-head">
          <div><h3><LuGlobe style={{ verticalAlign: -2 }} /> Через CDN (VLESS + WebSocket)</h3><p>Последний рубеж: трафик идёт к IP CDN, поэтому работает даже при блокировке IP ноды и при белых списках</p></div>
          <Switch checked={n.cdn.enabled} onChange={(v) => set("cdn", { enabled: v })} />
        </div>
        <div className="form-grid">
          <Field label="Домен в CDN" hint="Запись A → IP ноды, проксирование включено"><input className="input mono" placeholder="cdn.example.com" value={n.cdn.domain} onChange={(e) => set("cdn", { domain: e.target.value })} /></Field>
          <Field label="Порт origin" hint="Cloudflare: 2053, 2083, 2087, 2096, 8443"><input className="input" value={n.cdn.port} onChange={(e) => set("cdn", { port: num(e.target.value) })} /></Field>
          <Field label="Путь"><input className="input mono" value={n.cdn.path} onChange={(e) => set("cdn", { path: e.target.value })} /></Field>
        </div>
        <div className="dim" style={{ fontSize: 12 }}>В Cloudflare: SSL/TLS → режим Full; Network → WebSockets включены; Origin Rule, который переписывает порт на порт origin.</div>
      </div>
    </Modal>
  );
}

// ---------- пользователи ----------
function Users() {
  const [users, setUsers] = useState<User[] | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [q, setQ] = useState("");
  const [form, setForm] = useState<User | "new" | null>(null);
  const [share, setShare] = useState<User | null>(null);
  const toast = useToast();
  const onErr = useErr();
  const load = () => api<User[]>("users").then(setUsers).catch(onErr);
  useEffect(() => { load(); api<Node[]>("nodes").then(setNodes).catch(() => {}); }, []);
  const act = async (fn: () => Promise<unknown>, ok: string) => { try { await fn(); toast(ok); load(); } catch (e) { onErr(e); } };
  const list = useMemo(() => (users ?? []).filter((u) => u.name.toLowerCase().includes(q.toLowerCase()) || u.note.toLowerCase().includes(q.toLowerCase())), [users, q]);
  const nodeName = (id: string) => nodes.find((n) => n.id === id)?.name ?? id;
  const canEdit = useCanEdit();

  return (
    <>
      <Head title="Пользователи" sub="У каждого пользователя одна ссылка-подписка: она работает в любом клиенте на любой платформе">
        <div className="row" style={{ position: "relative" }}>
          <LuSearch style={{ position: "absolute", left: 10, color: "var(--dim)" }} />
          <input className="input" style={{ paddingLeft: 32, width: 220 }} placeholder="Поиск" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {canEdit && <button className="btn primary" onClick={() => setForm("new")}><LuPlus /> Пользователь</button>}
      </Head>
      {users && users.length === 0 ? (
        <Empty icon={LuUsers} text="Пользователей пока нет"><button className="btn primary" onClick={() => setForm("new")}><LuPlus /> Создать</button></Empty>
      ) : (
        <div className="card table-wrap">
          <table className="table">
            <thead><tr><th>Имя</th><th>Статус</th><th>Трафик</th><th>Действует до</th><th>Ноды</th><th>Обновлял подписку</th><th /></tr></thead>
            <tbody>
              {list.map((u) => (
                <tr key={u.id}>
                  <td><b>{u.name}</b>{u.note && <div className="dim" style={{ fontSize: 12 }}>{u.note}</div>}</td>
                  <td>{u.active ? <span className="badge ok">активен</span> : !u.enabled ? <span className="badge">выключен</span> : u.overLimit ? <span className="badge warn">лимит</span> : <span className="badge err">истёк</span>}
                    {u.telegramId ? <div className="dim" style={{ fontSize: 11, marginTop: 3 }}>Telegram ✓</div> : null}</td>
                  <td><Usage used={u.usedUp + u.usedDown} limit={u.trafficLimit} />{u.resetDay > 0 && <div className="dim" style={{ fontSize: 11 }}>сброс {u.resetDay}-го</div>}</td>
                  <td className="muted">{date(u.expiresAt)}</td>
                  <td className="muted">{!u.nodeIds?.length ? "все" : u.nodeIds.map(nodeName).join(", ")}</td>
                  <td className="muted">{ago(u.lastSub)}</td>
                  <td>
                    <div className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                      <button className="btn sm" onClick={() => setShare(u)}><LuQrCode /> Подписка</button>
                      {canEdit && <>
                      <button className="btn sm ghost icon" title="Сбросить трафик" onClick={() => confirm(`Обнулить счётчик трафика «${u.name}»?`) && act(() => api(`users/${u.id}/reset-traffic`, { body: {} }), "Трафик сброшен")}><LuRotateCcw /></button>
                      <button className="btn sm ghost icon" title="+30 дней" onClick={() => act(() => api(`users/${u.id}`, { method: "PUT", body: { days: 30, note: u.note } }), "Продлено на 30 дней")}><LuCalendarPlus /></button>
                      <button className="btn sm ghost icon" title={u.enabled ? "Выключить" : "Включить"} onClick={() => act(() => api(`users/${u.id}`, { method: "PUT", body: { enabled: !u.enabled, note: u.note } }), u.enabled ? "Выключен" : "Включён")}><LuPower /></button>
                      <button className="btn sm ghost icon" title="Изменить" onClick={() => setForm(u)}><LuPencil /></button>
                      <button className="btn sm ghost icon" title="Перевыпустить ключи и ссылку" onClick={() => confirm("Старая ссылка перестанет работать. Продолжить?") && act(() => api(`users/${u.id}/reset`, { body: {} }), "Ключи и ссылка перевыпущены")}><LuRefreshCw /></button>
                      <button className="btn sm ghost icon danger" title="Удалить" onClick={() => confirm(`Удалить «${u.name}»?`) && act(() => api(`users/${u.id}`, { method: "DELETE" }), "Удалён")}><LuTrash2 /></button>
                      </>}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {form && <UserForm user={form === "new" ? null : form} nodes={nodes} onClose={() => setForm(null)} onSaved={(u) => { setForm(null); load(); if (form === "new") setShare(u); }} />}
      {share && <ShareModal user={share} onClose={() => setShare(null)} />}
    </>
  );
}

function UserForm({ user, nodes, onClose, onSaved }: { user: User | null; nodes: Node[]; onClose: () => void; onSaved: (u: User) => void }) {
  const [name, setName] = useState(user?.name ?? "");
  const [days, setDays] = useState(user ? 0 : 30);
  const [forever, setForever] = useState(user ? !user.expiresAt : false);
  const [note, setNote] = useState(user?.note ?? "");
  const [sel, setSel] = useState<string[]>(user?.nodeIds ?? []);
  const [limitGb, setLimitGb] = useState(user ? Math.round((user.trafficLimit / 2 ** 30) * 10) / 10 : 0);
  const [resetDay, setResetDay] = useState(user ? user.resetDay : 1);
  const onErr = useErr();
  const toggle = (id: string) => setSel((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  const submit = async () => {
    const body: Record<string, unknown> = { name, note, nodeIds: sel, days: forever ? -1 : days, limitGb, resetDay };
    try {
      const u = user ? await api<User>(`users/${user.id}`, { method: "PUT", body }) : await api<User>("users", { body: { ...body, days: forever ? 0 : days } });
      onSaved(u);
    } catch (e) { onErr(e); }
  };
  return (
    <Modal title={user ? `Пользователь ${user.name}` : "Новый пользователь"} onClose={onClose} footer={<>
      <button className="btn ghost" onClick={onClose}>Отмена</button>
      <button className="btn primary" onClick={submit}>{user ? "Сохранить" : "Создать"}</button>
    </>}>
      <Field label="Имя" hint="Латиница, кириллица, цифры, «_.-»"><input className="input" value={name} onChange={(e) => setName(e.target.value)} autoFocus /></Field>
      <div className="form-grid">
        <Field label={user ? "Продлить на, дней" : "Срок, дней"} hint={user?.expiresAt ? `Сейчас до ${date(user.expiresAt)}` : undefined}>
          <input className="input" type="number" min={0} disabled={forever} value={days} onChange={(e) => setDays(num(e.target.value))} />
        </Field>
        <div className="field" style={{ alignContent: "end", paddingBottom: 8 }}><Switch checked={forever} onChange={setForever} label="Бессрочно" /></div>
      </div>
      <div className="form-grid">
        <Field label="Лимит трафика, ГБ" hint="0 — без лимита. При исчерпании пользователь отключается до сброса">
          <input className="input" type="number" min={0} step="0.1" value={limitGb} onChange={(e) => setLimitGb(parseFloat(e.target.value) || 0)} />
        </Field>
        <Field label="Сброс счётчика" hint="Каждый месяц в этот день (1–28)">
          <select className="input" value={resetDay} onChange={(e) => setResetDay(num(e.target.value))}>
            <option value={0}>не сбрасывать</option>
            {Array.from({ length: 28 }, (_, i) => <option key={i + 1} value={i + 1}>{i + 1}-го числа</option>)}
          </select>
        </Field>
      </div>
      <Field label="Доступные ноды" hint="Ничего не выбрано — доступны все ноды, включая будущие">
        <div className="row wrap" style={{ gap: 6 }}>
          {nodes.map((n) => <span key={n.id} className={"chip sel" + (sel.includes(n.id) ? " on" : "")} onClick={() => toggle(n.id)}>{flag(n.country)} {n.name}</span>)}
          {nodes.length === 0 && <span className="dim">Нод пока нет</span>}
        </div>
      </Field>
      <Field label="Заметка"><input className="input" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Например, телефон мамы" /></Field>
    </Modal>
  );
}

function ShareModal({ user, onClose }: { user: User; onClose: () => void }) {
  const url = user.subUrl;
  const [mirrors, setMirrors] = useState<string[]>([]);
  useEffect(() => {
    fetch(new URL(url).pathname + "?format=info").then((r) => r.json()).then((x) => setMirrors(x.mirrors ?? [])).catch(() => {});
  }, [url]);
  return (
    <Modal title={`Подписка: ${user.name}`} onClose={onClose}>
      <div className="row" style={{ alignItems: "flex-start", gap: 20, flexWrap: "wrap" }}>
        <QR value={url} size={200} />
        <div className="grow stack" style={{ minWidth: 240 }}>
          <div className="muted">Отсканируйте QR в клиенте или отправьте ссылку. Если открыть её в браузере, покажется страница с инструкциями и кнопками импорта для каждой платформы.</div>
          <Code>{url}</Code>
          <div className="row wrap" style={{ gap: 6 }}>
            <a className="btn sm" href={url} target="_blank" rel="noreferrer"><LuGlobe /> Страница пользователя</a>
            <CopyButton className="btn sm" text={url + "?format=singbox"} label="sing-box" />
            <CopyButton className="btn sm" text={url + "?format=clash"} label="Clash" />
          </div>
          {mirrors.length > 0 && <div className="stack" style={{ gap: 6 }}>
            <div className="dim" style={{ fontSize: 12.5 }}>Зеркала: если основной домен заблокируют, подписка обновится по ним</div>
            {mirrors.map((m) => <Code key={m}>{m}</Code>)}
          </div>}
          {user.tgLink && <div className="row wrap" style={{ gap: 6 }}>
            <a className="btn sm" href={user.tgLink} target="_blank" rel="noreferrer"><LuSend /> Привязать Telegram</a>
            <CopyButton className="btn sm" text={user.tgLink} label="Ссылка для бота" />
            {user.telegramId ? <span className="badge ok">привязан</span> : null}
          </div>}
        </div>
      </div>
    </Modal>
  );
}

// ---------- пробы ----------
function Probes() {
  const [probes, setProbes] = useState<Probe[] | null>(null);
  const [nodes, setNodes] = useState<Node[]>([]);
  const [adding, setAdding] = useState(false);
  const [f, setF] = useState({ name: "", location: "" });
  const [created, setCreated] = useState<Probe | null>(null);
  const onErr = useErr();
  const toast = useToast();
  const load = () => { api<Probe[]>("probes").then(setProbes).catch(onErr); api<Node[]>("nodes").then(setNodes).catch(() => {}); };
  useInterval(load, 15000);
  const tests = ["reality", "anytls", "hysteria2", "tuic", "cdn"] as const;
  const verdictText: Record<string, string> = { ok: "проходит", blocked: "блок", throttled: "троттлинг", timeout: "таймаут", error: "ошибка" };

  return (
    <>
      <Head title="Пробы DPI" sub="Маленькие агенты внутри сети с цензурой: проверяют каждые 5 минут, проходят ли ноды через ТСПУ">
        {useCanEdit() && <button className="btn primary" onClick={() => setAdding(true)}><LuPlus /> Проба</button>}
      </Head>
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="row" style={{ alignItems: "flex-start" }}>
          <LuInfo style={{ flex: "none", marginTop: 3, color: "var(--info)" }} />
          <div className="muted" style={{ fontSize: 13 }}>
            Пробу ставят на машину <b style={{ color: "var(--text)" }}>внутри</b> проверяемой сети: домашний сервер, Raspberry Pi или VPS у российского провайдера.
            Для Reality проба скачивает страницу маски через IP ноды и ловит обрыв «после ~16 КБ», типичный для ТСПУ.
            Если блокировка держится три проверки подряд, панель сама переключает маску ноды.
          </div>
        </div>
      </div>
      {probes?.length === 0 && <Empty icon={LuRadar} text="Проб пока нет" />}
      <div className="stack">
        {probes?.map((p) => (
          <div className="card" key={p.id}>
            <div className="card-head">
              <div className="row">
                <span className={"dot " + (p.online ? "ok" : "err")} />
                <div><h2>{p.name}</h2><div className="dim">{p.location || "—"} · отчёт {ago(p.lastSeen)}</div></div>
              </div>
              <div className="row">
                {p.installCmd && <CopyButton className="btn sm" text={p.installCmd} label="Команда установки" />}
                <button className="btn sm ghost icon danger" onClick={async () => { if (!confirm("Удалить пробу?")) return; try { await api(`probes/${p.id}`, { method: "DELETE" }); toast("Удалена"); load(); } catch (e) { onErr(e); } }}><LuTrash2 /></button>
              </div>
            </div>
            <div className="table-wrap">
              <table className="table">
                <thead><tr><th>Нода</th>{tests.map((t) => <th key={t}>{t}</th>)}</tr></thead>
                <tbody>
                  {nodes.map((n) => (
                    <tr key={n.id}>
                      <td><b>{flag(n.country)} {n.name}</b></td>
                      {tests.map((t) => {
                        const r = p.results.find((x) => x.nodeId === n.id && x.transport === t);
                        if (!r) return <td key={t}><span className="cell none">—</span></td>;
                        const cls = r.ok ? "ok" : r.verdict === "throttled" || r.verdict === "timeout" ? "warn" : "err";
                        return <td key={t} title={r.detail}><span className={"cell " + cls}>{verdictText[r.verdict] ?? r.verdict}{r.ok && ` · ${r.latencyMs} мс`}</span><div className="dim" style={{ fontSize: 11 }}>{ago(r.at)}</div></td>;
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </div>
      {adding && (
        <Modal title="Новая проба" onClose={() => setAdding(false)} footer={<>
          <button className="btn ghost" onClick={() => setAdding(false)}>Отмена</button>
          <button className="btn primary" onClick={async () => { try { const p = await api<Probe>("probes", { body: f }); setAdding(false); setCreated(p); load(); } catch (e) { onErr(e); } }}>Создать</button>
        </>}>
          <Field label="Название"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Дом" autoFocus /></Field>
          <Field label="Где стоит" hint="Город и провайдер: так проще понимать, где именно блокируют"><input className="input" value={f.location} onChange={(e) => setF({ ...f, location: e.target.value })} placeholder="Москва, МТС" /></Field>
        </Modal>
      )}
      {created && (
        <Modal title={`Установка пробы «${created.name}»`} onClose={() => setCreated(null)}>
          <p className="muted" style={{ margin: 0 }}>Выполните на машине внутри проверяемой сети (Linux с systemd):</p>
          <Code>{created.installCmd}</Code>
        </Modal>
      )}
    </>
  );
}

// глобальная обработка истёкшей сессии
window.addEventListener("unhandledrejection", (e) => { if (e.reason instanceof ApiError && e.reason.status === 401) location.reload(); });

createRoot(document.getElementById("root")!).render(<ToastProvider><App /></ToastProvider>);
