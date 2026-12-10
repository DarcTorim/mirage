import React, { useEffect, useRef, useState } from "react";
import {
  LuSettings, LuLock, LuSend, LuUsers, LuShieldCheck, LuDatabase, LuPlug, LuTrash2, LuDownload, LuUpload,
  LuPlus, LuSearch, LuKeyRound, LuRefreshCw,
} from "react-icons/lu";
import { api, ago, bytes, Code, CopyButton, Field, Head, Modal, QR, Switch, useCanEdit, useErr, useMe, useToast } from "./ui";

type Settings = {
  panelUrl: string; basePath: string; subTitle: string; splitRu: boolean; blockAds: boolean; singBoxVersion: string;
  mirrorUrls: string[] | null; requireHttps: boolean; autoUpdate: boolean; acmeEmail: string; cfToken: string;
  metricsToken: string; feedToken: string; backupKeep: number;
  telegram: { botToken: string; adminChatId: number; alerts: boolean; userBot: boolean; botName: string };
};

const TABS = [
  { id: "general", label: "Основное", icon: LuSettings, admin: true },
  { id: "certs", label: "Сертификаты", icon: LuLock, admin: true },
  { id: "telegram", label: "Telegram", icon: LuSend, admin: true },
  { id: "admins", label: "Админы", icon: LuUsers, admin: true },
  { id: "security", label: "Безопасность", icon: LuShieldCheck, admin: false },
  { id: "backups", label: "Бэкапы", icon: LuDatabase, admin: true },
  { id: "integrations", label: "Интеграции", icon: LuPlug, admin: true },
];

export function Settings() {
  const canEdit = useCanEdit();
  const tabs = TABS.filter((t) => canEdit || !t.admin);
  const cur = location.hash.split("/")[2] || tabs[0].id;
  const tab = tabs.find((t) => t.id === cur) ?? tabs[0];
  const [s, setS] = useState<Settings | null>(null);
  const [detected, setDetected] = useState("");
  const onErr = useErr();
  const toast = useToast();
  useEffect(() => {
    if (canEdit) api("settings").then((x) => { setS(x.settings); setDetected(x.detectedUrl); }).catch(onErr);
  }, []);
  const save = async (patch?: Partial<Settings>) => {
    try {
      const x = await api("settings", { method: "PUT", body: { ...s, ...patch } });
      setS(x.settings);
      toast("Сохранено");
    } catch (e) { onErr(e); }
  };
  const props = { s: s!, setS, save };
  return (
    <>
      <Head title="Настройки" />
      <div className="tabs" style={{ marginBottom: 16 }}>
        {tabs.map((t) => <button key={t.id} className={t.id === tab.id ? "on" : ""} onClick={() => (location.hash = "/settings/" + t.id)}><t.icon />{t.label}</button>)}
      </div>
      {tab.id === "security" ? <Security /> : tab.id === "admins" ? <Admins /> : tab.id === "backups" ? <Backups /> : !s ? null :
        tab.id === "general" ? <General {...props} detected={detected} /> :
        tab.id === "certs" ? <Certs {...props} /> :
        tab.id === "telegram" ? <Telegram {...props} /> :
        <Integrations {...props} />}
    </>
  );
}

type P = { s: Settings; setS: (s: Settings) => void; save: (p?: Partial<Settings>) => Promise<void> };

function General({ s, setS, save, detected }: P & { detected: string }) {
  const [mirrors, setMirrors] = useState((s.mirrorUrls ?? []).join("\n"));
  return (
    <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", alignItems: "start" }}>
      <div className="card stack">
        <h2>Панель и подписки</h2>
        <Field label="Публичный адрес панели" hint={`Из него строятся ссылки подписок и команды установки. Пусто — по запросу (сейчас ${detected})`}>
          <input className="input mono" placeholder="https://panel.example.com" value={s.panelUrl} onChange={(e) => setS({ ...s, panelUrl: e.target.value })} />
        </Field>
        <Field label="Зеркала подписки" hint="По одному адресу в строке: второй домен или домен за CDN, указывающий на эту панель. Пользователи увидят их на своей странице и в боте — пригодятся, если основной домен заблокируют.">
          <textarea className="input" rows={3} placeholder="https://sub.example.net" value={mirrors} onChange={(e) => setMirrors(e.target.value)} />
        </Field>
        <Field label="Название профиля в клиентах"><input className="input" value={s.subTitle} onChange={(e) => setS({ ...s, subTitle: e.target.value })} /></Field>
        <Switch checked={s.splitRu} onChange={(v) => setS({ ...s, splitRu: v })} label="Российские сайты и IP — напрямую, мимо VPN" />
        <Switch checked={s.blockAds} onChange={(v) => setS({ ...s, blockAds: v })} label="Блокировать рекламу и трекеры на клиенте" />
        <div><button className="btn primary" onClick={() => save({ mirrorUrls: mirrors.split(/\s+/).filter(Boolean) })}>Сохранить</button></div>
      </div>
      <div className="card stack">
        <h2>Ноды и агенты</h2>
        <Field label="Версия sing-box" hint="Ставится на новые ноды; при включённом автообновлении — и на существующие"><input className="input mono" value={s.singBoxVersion} onChange={(e) => setS({ ...s, singBoxVersion: e.target.value })} /></Field>
        <Switch checked={s.autoUpdate} onChange={(v) => setS({ ...s, autoUpdate: v })} label="Автообновление: агенты и sing-box на нодах подтягиваются до версий панели" />
        <div className="dim" style={{ fontSize: 12.5 }}>Агент скачивает бинарь у панели и сверяет SHA-256; новый sing-box сначала проверяет текущий конфиг и только потом подменяет старый.</div>
        <Switch checked={s.requireHttps} onChange={(v) => setS({ ...s, requireHttps: v })} label="Принимать агентов и пробы только по HTTPS" />
        <div className="dim" style={{ fontSize: 12.5 }}>Запросы агентов в любом случае подписаны HMAC: секрет ноды по сети не передаётся, перехваченный запрос нельзя повторить.</div>
        <div className="row muted" style={{ fontSize: 12.5 }}><LuPlug /> Путь панели: <code>{s.basePath}</code></div>
        <div><button className="btn primary" onClick={() => save({ mirrorUrls: mirrors.split(/\s+/).filter(Boolean) })}>Сохранить</button></div>
      </div>
    </div>
  );
}

function Certs({ s, setS, save }: P) {
  return (
    <div className="card stack" style={{ maxWidth: 720 }}>
      <h2>Настоящие сертификаты (Let's Encrypt)</h2>
      <p className="muted" style={{ margin: 0 }}>
        По умолчанию Hysteria2, TUIC и AnyTLS работают с самоподписанным сертификатом ноды, и клиенты подключаются с <code>insecure</code>.
        Если у ноды есть домен (поле «Домен ноды» в её настройках), sing-box сам выпустит и будет продлевать сертификат через DNS-01 в Cloudflare —
        порты 80/443 для этого не нужны, и Reality на 443 не мешает.
      </p>
      <Field label="Email для Let's Encrypt"><input className="input" value={s.acmeEmail} onChange={(e) => setS({ ...s, acmeEmail: e.target.value })} placeholder="admin@example.com" /></Field>
      <Field label="Cloudflare API token" hint="Права: Zone → DNS → Edit для нужной зоны. Хранится только в панели и уходит в конфиг sing-box нод с доменом.">
        <input className="input mono" value={s.cfToken} onChange={(e) => setS({ ...s, cfToken: e.target.value })} placeholder="••••" />
      </Field>
      <div><button className="btn primary" onClick={() => save()}>Сохранить</button></div>
    </div>
  );
}

function Telegram({ s, setS, save }: P) {
  const onErr = useErr();
  const toast = useToast();
  const tg = s.telegram;
  const set = (p: Partial<Settings["telegram"]>) => setS({ ...s, telegram: { ...tg, ...p } });
  return (
    <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", alignItems: "start" }}>
      <div className="card stack">
        <h2>Бот</h2>
        <Field label="Токен бота" hint="Создайте бота у @BotFather и вставьте токен">
          <input className="input mono" value={tg.botToken} onChange={(e) => set({ botToken: e.target.value })} placeholder="123456:ABC…" />
        </Field>
        {tg.botName && <div className="badge ok">@{tg.botName}</div>}
        <Field label="Chat ID администратора" hint="Напишите боту /id — он ответит вашим chat id">
          <input className="input mono" value={tg.adminChatId || ""} onChange={(e) => set({ adminChatId: parseInt(e.target.value) || 0 })} />
        </Field>
        <Switch checked={tg.alerts} onChange={(v) => set({ alerts: v })} label="Алерты админу: нода упала, блокировка, неудачный вход, исчерпан лимит" />
        <Switch checked={tg.userBot} onChange={(v) => set({ userBot: v })} label="Бот для пользователей: подписка, срок, трафик, напоминание за 3 дня до окончания" />
        <div className="row">
          <button className="btn primary" onClick={() => save()}>Сохранить</button>
          <button className="btn" onClick={async () => { try { await save(); await api("settings/telegram-test", { body: {} }); toast("Тестовое сообщение отправлено"); } catch (e) { onErr(e); } }}><LuSend /> Проверить</button>
        </div>
      </div>
      <div className="card stack">
        <h2>Как это работает</h2>
        <ul className="muted" style={{ margin: 0, paddingLeft: 18, display: "grid", gap: 6 }}>
          <li>У каждого пользователя есть ссылка-приглашение <code>t.me/бот?start=код</code> — она в окне «Подписка».</li>
          <li>После привязки пользователь получает свою ссылку командой <code>/sub</code>, а <code>/status</code> показывает срок и трафик.</li>
          <li>Администратор в своём чате может писать <code>/stats</code>.</li>
          <li>События собираются пачками по 10 секунд, чтобы не было спама.</li>
          <li>Панель ходит в api.telegram.org — если она стоит в России, Bot API может быть недоступен.</li>
        </ul>
      </div>
    </div>
  );
}

type AdminRow = { name: string; role: string; totpEnabled: boolean; lastLogin?: string; createdAt: string };

function Admins() {
  const [list, setList] = useState<AdminRow[]>([]);
  const [add, setAdd] = useState(false);
  const [f, setF] = useState({ name: "", password: "", role: "viewer" });
  const me = useMe();
  const onErr = useErr();
  const toast = useToast();
  const load = () => api<AdminRow[]>("admins").then(setList).catch(onErr);
  useEffect(() => { load(); }, []);
  const act = async (fn: () => Promise<unknown>, ok: string) => { try { await fn(); toast(ok); load(); } catch (e) { onErr(e); } };
  return (
    <div className="card">
      <div className="card-head">
        <div><h2>Администраторы</h2><div className="dim" style={{ fontSize: 12.5 }}>«Наблюдатель» видит всё, кроме секретов, и ничего не меняет — подходит для поддержки</div></div>
        <button className="btn primary" onClick={() => setAdd(true)}><LuPlus /> Добавить</button>
      </div>
      <table className="table">
        <thead><tr><th>Имя</th><th>Роль</th><th>2FA</th><th>Последний вход</th><th /></tr></thead>
        <tbody>
          {list.map((a) => (
            <tr key={a.name}>
              <td><b>{a.name}</b>{a.name === me.user && <span className="dim"> (вы)</span>}</td>
              <td>
                <select className="input" style={{ width: 150, height: 30 }} value={a.role} disabled={a.name === me.user}
                  onChange={(e) => act(() => api(`admins/${encodeURIComponent(a.name)}`, { method: "PUT", body: { role: e.target.value } }), "Роль изменена")}>
                  <option value="admin">admin</option><option value="viewer">наблюдатель</option>
                </select>
              </td>
              <td>{a.totpEnabled ? <span className="badge ok">включена</span> : <span className="badge warn">нет</span>}</td>
              <td className="muted">{ago(a.lastLogin)}</td>
              <td>
                <div className="row" style={{ gap: 4, justifyContent: "flex-end" }}>
                  {a.totpEnabled && a.name !== me.user && <button className="btn sm ghost" onClick={() => confirm(`Сбросить 2FA для ${a.name}?`) && act(() => api(`admins/${encodeURIComponent(a.name)}`, { method: "PUT", body: { reset2fa: true } }), "2FA сброшена")}><LuKeyRound /> Сбросить 2FA</button>}
                  {a.name !== me.user && <button className="btn sm ghost icon danger" onClick={() => confirm(`Удалить ${a.name}?`) && act(() => api(`admins/${encodeURIComponent(a.name)}`, { method: "DELETE" }), "Удалён")}><LuTrash2 /></button>}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {add && (
        <Modal title="Новый администратор" onClose={() => setAdd(false)} footer={<>
          <button className="btn ghost" onClick={() => setAdd(false)}>Отмена</button>
          <button className="btn primary" onClick={() => act(() => api("admins", { body: f }), "Добавлен").then(() => setAdd(false))}>Создать</button>
        </>}>
          <Field label="Имя"><input className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} autoFocus /></Field>
          <Field label="Пароль" hint="Минимум 10 символов"><input className="input" type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="new-password" /></Field>
          <Field label="Роль">
            <select className="input" value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
              <option value="viewer">наблюдатель — только просмотр</option><option value="admin">admin — полный доступ</option>
            </select>
          </Field>
        </Modal>
      )}
    </div>
  );
}

function Security() {
  const me = useMe();
  const [pw, setPw] = useState({ current: "", new: "" });
  const [setup, setSetup] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState("");
  const [totp, setTotp] = useState(me.totp);
  const onErr = useErr();
  const toast = useToast();
  return (
    <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", alignItems: "start" }}>
      <div className="card stack">
        <h2>Двухфакторная аутентификация</h2>
        {totp ? <>
          <div className="badge ok" style={{ width: "fit-content" }}>2FA включена</div>
          <Field label="Чтобы отключить, введите текущий код"><input className="input mono" maxLength={6} value={code} onChange={(e) => setCode(e.target.value)} /></Field>
          <div><button className="btn danger" onClick={async () => { try { await api("account/totp/disable", { body: { code } }); setTotp(false); setCode(""); toast("2FA отключена"); } catch (e) { onErr(e); } }}>Отключить 2FA</button></div>
        </> : setup ? <>
          <p className="muted" style={{ margin: 0 }}>Отсканируйте QR в Google Authenticator, Aegis, 1Password или Bitwarden, затем введите код.</p>
          <div className="row" style={{ gap: 18, alignItems: "flex-start", flexWrap: "wrap" }}>
            <QR value={setup.uri} size={180} />
            <div className="stack grow" style={{ minWidth: 200 }}>
              <div className="dim" style={{ fontSize: 12.5 }}>Или введите ключ вручную:</div>
              <Code>{setup.secret}</Code>
              <Field label="Код из приложения"><input className="input mono" inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} autoFocus /></Field>
              <div><button className="btn primary" onClick={async () => { try { await api("account/totp/enable", { body: { code } }); setTotp(true); setSetup(null); setCode(""); toast("2FA включена"); } catch (e) { onErr(e); } }}>Включить</button></div>
            </div>
          </div>
        </> : <>
          <p className="muted" style={{ margin: 0 }}>Даже если пароль утечёт, без кода с телефона войти не получится.</p>
          <div><button className="btn primary" onClick={async () => { try { setSetup(await api("account/totp/setup", { body: {} })); } catch (e) { onErr(e); } }}><LuShieldCheck /> Настроить 2FA</button></div>
        </>}
      </div>
      <div className="card stack">
        <h2>Пароль</h2>
        <Field label="Текущий пароль"><input className="input" type="password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} autoComplete="current-password" /></Field>
        <Field label="Новый пароль" hint="Минимум 10 символов. Ваши остальные сессии будут завершены"><input className="input" type="password" value={pw.new} onChange={(e) => setPw({ ...pw, new: e.target.value })} autoComplete="new-password" /></Field>
        <div><button className="btn" onClick={async () => { try { await api("account/password", { body: pw }); setPw({ current: "", new: "" }); toast("Пароль изменён"); } catch (e) { onErr(e); } }}>Сменить пароль</button></div>
      </div>
    </div>
  );
}

type Backup = { name: string; size: number; at: string };

function Backups() {
  const [list, setList] = useState<Backup[]>([]);
  const file = useRef<HTMLInputElement>(null);
  const onErr = useErr();
  const toast = useToast();
  const load = () => api<Backup[]>("backups").then(setList).catch(onErr);
  useEffect(() => { load(); }, []);
  return (
    <div className="card">
      <div className="card-head">
        <div><h2>Бэкапы</h2><div className="dim" style={{ fontSize: 12.5 }}>Автоматически раз в сутки; хранятся на сервере панели. В бэкапе ключи нод и пользователей — храните его как секрет.</div></div>
        <div className="row">
          <button className="btn" onClick={() => file.current?.click()}><LuUpload /> Восстановить из файла</button>
          <button className="btn primary" onClick={async () => { try { await api("backups", { body: {} }); toast("Бэкап создан"); load(); } catch (e) { onErr(e); } }}><LuPlus /> Создать сейчас</button>
        </div>
      </div>
      <input ref={file} type="file" accept="application/json,.json" hidden onChange={async (e) => {
        const f = e.target.files?.[0];
        e.target.value = "";
        if (!f || !confirm(`Заменить текущую базу содержимым «${f.name}»? Текущее состояние сначала сохранится в бэкап.`)) return;
        try {
          const res = await fetch("api/backups/restore", { method: "POST", headers: { "Content-Type": "application/json" }, body: await f.text() });
          const j = await res.json();
          if (!res.ok) throw new Error(j.error);
          toast("База восстановлена");
          setTimeout(() => location.reload(), 800);
        } catch (x) { onErr(x); }
      }} />
      <table className="table">
        <thead><tr><th>Файл</th><th>Размер</th><th>Создан</th><th /></tr></thead>
        <tbody>
          {list.length === 0 && <tr><td colSpan={4} className="dim">Бэкапов пока нет</td></tr>}
          {list.map((b) => (
            <tr key={b.name}>
              <td className="mono">{b.name}</td>
              <td className="muted">{bytes(b.size)}</td>
              <td className="muted">{new Date(b.at).toLocaleString("ru-RU")}</td>
              <td style={{ textAlign: "right" }}><a className="btn sm" href={"api/backups/" + b.name}><LuDownload /> Скачать</a></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Integrations({ s, setS }: P) {
  const onErr = useErr();
  const origin = (s.panelUrl || location.origin).replace(/\/$/, "");
  const rotate = async (which: "metrics" | "feed") => {
    if ((which === "metrics" ? s.metricsToken : s.feedToken) && !confirm("Старый токен перестанет работать. Продолжить?")) return;
    try {
      const { token } = await api(`settings/token/${which}`, { body: {} });
      setS({ ...s, [which === "metrics" ? "metricsToken" : "feedToken"]: token });
    } catch (e) { onErr(e); }
  };
  const scrape = `scrape_configs:
  - job_name: mirage
    scheme: ${origin.startsWith("https") ? "https" : "http"}
    metrics_path: /metrics
    authorization:
      credentials: ${s.metricsToken || "<токен>"}
    static_configs:
      - targets: ["${origin.replace(/^https?:\/\//, "")}"]`;
  return (
    <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(380px, 1fr))", alignItems: "start" }}>
      <div className="card stack">
        <h2>Prometheus / Grafana</h2>
        <p className="muted" style={{ margin: 0 }}>Метрики нод, пользователей и проб в формате Prometheus. Без токена адрес отвечает заглушкой.</p>
        {s.metricsToken ? <pre className="code">{scrape}<CopyButton text={scrape} /></pre> : <div className="dim">Метрики выключены</div>}
        <div><button className="btn" onClick={() => rotate("metrics")}><LuRefreshCw /> {s.metricsToken ? "Перевыпустить токен" : "Включить метрики"}</button></div>
      </div>
      <div className="card stack">
        <h2>Фид для tspu-globe</h2>
        <p className="muted" style={{ margin: 0 }}>Обезличенные результаты проб за сутки: город и провайдер пробы, страна ноды, транспорт, вердикт. Без IP и имён нод — можно показывать на публичной карте.</p>
        {s.feedToken ? <Code>{`${origin}/api/feed/probes?token=${s.feedToken}`}</Code> : <div className="dim">Фид выключен</div>}
        <div><button className="btn" onClick={() => rotate("feed")}><LuRefreshCw /> {s.feedToken ? "Перевыпустить токен" : "Включить фид"}</button></div>
      </div>
    </div>
  );
}

// ---------- журнал ----------
type Ev = { at: string; level: string; message: string; actor?: string };

export function Audit() {
  const [q, setQ] = useState("");
  const [level, setLevel] = useState("");
  const [list, setList] = useState<Ev[]>([]);
  const onErr = useErr();
  useEffect(() => {
    const t = setTimeout(() => api<Ev[]>(`audit?q=${encodeURIComponent(q)}&level=${level}`).then(setList).catch(onErr), 200);
    return () => clearTimeout(t);
  }, [q, level]);
  return (
    <>
      <Head title="Журнал" sub="Действия админов, события нод и проб. Хранятся последние 1000 записей">
        <div className="row" style={{ position: "relative" }}>
          <LuSearch style={{ position: "absolute", left: 10, color: "var(--dim)" }} />
          <input className="input" style={{ paddingLeft: 32, width: 240 }} placeholder="Поиск по тексту или автору" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        <select className="input" style={{ width: 160 }} value={level} onChange={(e) => setLevel(e.target.value)}>
          <option value="">все уровни</option><option value="info">info</option><option value="warn">warn</option><option value="error">error</option>
        </select>
      </Head>
      <div className="card table-wrap">
        <table className="table">
          <thead><tr><th style={{ width: 170 }}>Время</th><th style={{ width: 70 }} /><th>Событие</th><th>Кто</th></tr></thead>
          <tbody>
            {list.map((e, i) => (
              <tr key={i}>
                <td className="mono dim">{new Date(e.at).toLocaleString("ru-RU")}</td>
                <td><span className={"badge " + (e.level === "error" ? "err" : e.level === "warn" ? "warn" : "info")}>{e.level}</span></td>
                <td>{e.message}</td>
                <td className="mono muted">{e.actor}</td>
              </tr>
            ))}
            {list.length === 0 && <tr><td colSpan={4} className="dim">Ничего не найдено</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}
