import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { LuSmartphone, LuMonitor, LuLaptop, LuApple, LuRouter, LuDownload, LuQrCode, LuWaves, LuSend } from "react-icons/lu";
import "./styles.css";
import { Code, CopyButton, QR, Usage } from "./ui";

type Info = {
  title: string; user: string; active: boolean; expires: string;
  links: { Name: string; Transport: string; URL: string }[] | null;
  urls: { auto: string; links: string; singbox: string; clash: string };
  used: number; limit: number; overLimit: boolean; mirrors: string[] | null; telegram: string;
};

type App = { name: string; note: string; import?: (i: Info) => string; get?: string };

const enc = encodeURIComponent;
const A = {
  hiddify: { name: "Hiddify", note: "Проще всего: всё автоматически", import: (i: Info) => `hiddify://import/${i.urls.links}#${enc(i.title)}`, get: "https://github.com/hiddify/hiddify-app/releases" },
  singbox: { name: "sing-box", note: "Официальный клиент, профиль с автовыбором канала", import: (i: Info) => `sing-box://import-remote-profile?url=${enc(i.urls.singbox)}#${enc(i.title)}`, get: "https://github.com/SagerNet/sing-box/releases" },
  v2rayng: { name: "v2rayNG", note: "Классика для Android", import: (i: Info) => `v2rayng://install-sub?url=${enc(i.urls.links)}&name=${enc(i.title)}`, get: "https://github.com/2dust/v2rayNG/releases" },
  v2rayn: { name: "v2rayN", note: "Добавьте ссылку: Подписки → Настройки подписок", get: "https://github.com/2dust/v2rayN/releases" },
  flclash: { name: "FlClash", note: "Clash-клиент, профиль mihomo", import: (i: Info) => `clash://install-config?url=${enc(i.urls.clash)}&name=${enc(i.title)}`, get: "https://github.com/chen08209/FlClash/releases" },
  verge: { name: "Clash Verge Rev", note: "Clash-клиент для ПК", import: (i: Info) => `clash://install-config?url=${enc(i.urls.clash)}&name=${enc(i.title)}`, get: "https://github.com/clash-verge-rev/clash-verge-rev/releases" },
  streisand: { name: "Streisand", note: "Бесплатный, в App Store", import: (i: Info) => `streisand://import/${i.urls.links}#${enc(i.title)}` },
  happ: { name: "Happ", note: "Бесплатный, в App Store и Google Play", import: (i: Info) => `happ://add/${i.urls.links}` },
  shadowrocket: { name: "Shadowrocket", note: "Платный, в App Store", import: (i: Info) => `sub://${btoa(i.urls.links)}` },
  stash: { name: "Stash", note: "Платный, профиль mihomo", import: (i: Info) => `stash://install-config?url=${enc(i.urls.clash)}` },
} satisfies Record<string, App>;

const PLATFORMS: { id: string; label: string; icon: React.ComponentType; apps: App[] }[] = [
  { id: "android", label: "Android", icon: LuSmartphone, apps: [A.hiddify, A.happ, A.v2rayng, A.singbox, A.flclash] },
  { id: "ios", label: "iPhone / iPad", icon: LuApple, apps: [A.streisand, A.happ, A.singbox, A.hiddify, A.shadowrocket, A.stash] },
  { id: "windows", label: "Windows", icon: LuMonitor, apps: [A.hiddify, A.v2rayn, A.verge, A.flclash] },
  { id: "mac", label: "macOS", icon: LuLaptop, apps: [A.hiddify, A.singbox, A.verge, A.flclash, A.streisand] },
  { id: "linux", label: "Linux", icon: LuMonitor, apps: [A.hiddify, A.verge, A.flclash, A.singbox] },
  { id: "router", label: "Роутер", icon: LuRouter, apps: [] },
];

function guessPlatform(): string {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return "android";
  if (/iPhone|iPad|iPod/i.test(ua)) return "ios";
  if (/Mac/i.test(ua)) return "mac";
  if (/Win/i.test(ua)) return "windows";
  if (/Linux/i.test(ua)) return "linux";
  return "android";
}

function Page() {
  const [info, setInfo] = useState<Info | null>(null);
  const [err, setErr] = useState("");
  const [pf, setPf] = useState(guessPlatform);
  const [openQR, setOpenQR] = useState<string | null>(null);
  useEffect(() => {
    fetch(location.pathname + "?format=info").then((r) => r.json()).then(setInfo).catch(() => setErr("Не удалось загрузить подписку"));
  }, []);
  if (err) return <div className="sub-wrap"><div className="card">{err}</div></div>;
  if (!info) return null;
  const platform = PLATFORMS.find((p) => p.id === pf)!;
  return (
    <div className="sub-wrap">
      <div className="card sub-hero">
        <div className="stack">
          <div className="brand" style={{ padding: 0 }}><div className="brand-mark"><LuWaves size={17} /></div><span>{info.title}</span></div>
          <h1>Привет, {info.user}</h1>
          <div className="row wrap">
            {info.active ? <span className="badge ok">подписка активна</span> : info.overLimit ? <span className="badge warn">трафик исчерпан</span> : <span className="badge err">подписка неактивна</span>}
            <span className="badge">до: {info.expires}</span>
            <span className="badge">{info.links?.length ?? 0} точек входа</span>
          </div>
          <p className="muted" style={{ margin: 0 }}>
            Это ваша личная ссылка, никому её не передавайте. Установите приложение, нажмите «Импорт» или отсканируйте QR-код.
            Клиент сам выберет самый быстрый из рабочих каналов и переключится, если какой-то начнут блокировать.
          </p>
          <div><div className="dim" style={{ fontSize: 12.5, marginBottom: 4 }}>Трафик</div><Usage used={info.used} limit={info.limit} /></div>
          <Code>{info.urls.auto}</Code>
          {(info.mirrors ?? []).length > 0 && <details>
            <summary className="muted" style={{ cursor: "pointer", fontSize: 13 }}>Запасные адреса подписки</summary>
            <div className="stack" style={{ gap: 6, marginTop: 8 }}>{info.mirrors!.map((m) => <Code key={m}>{m}</Code>)}</div>
          </details>}
          {info.telegram && <div><a className="btn sm" href={info.telegram} target="_blank" rel="noreferrer"><LuSend /> Напоминания и статус в Telegram</a></div>}
        </div>
        <QR value={info.urls.auto} size={200} />
      </div>

      <div className="card stack">
        <div className="tabs">
          {PLATFORMS.map((p) => <button key={p.id} className={p.id === pf ? "on" : ""} onClick={() => setPf(p.id)}><p.icon />{p.label}</button>)}
        </div>
        {platform.id === "router" ? (
          <div className="stack">
            <p className="muted" style={{ margin: 0 }}>OpenWrt и другие роутеры с sing-box или mihomo (OpenClash, podkop, homeproxy). Укажите подходящую ссылку как удалённый профиль:</p>
            <div><div className="dim" style={{ marginBottom: 4 }}>sing-box</div><Code>{info.urls.singbox}</Code></div>
            <div><div className="dim" style={{ marginBottom: 4 }}>mihomo / Clash Meta</div><Code>{info.urls.clash}</Code></div>
          </div>
        ) : (
          <div className="apps">
            {platform.apps.map((a) => (
              <div className="app" key={a.name}>
                <div><b>{a.name}</b><div className="dim" style={{ fontSize: 12.5 }}>{a.note}</div></div>
                <div className="row">
                  {a.import && <a className="btn sm primary" href={a.import(info)}>Импорт</a>}
                  {a.get && <a className="btn sm" href={a.get} target="_blank" rel="noreferrer"><LuDownload /> Скачать</a>}
                  {!a.import && <CopyButton className="btn sm" text={info.urls.links} label="Ссылка" />}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-head"><h2>Отдельные подключения</h2><span className="dim">для ручной настройки</span></div>
        {(info.links ?? []).map((l) => (
          <div key={l.URL}>
            <div className="link-row">
              <span className="chip on">{l.Transport}</span>
              <span className="ellipsis">{l.Name}</span>
              <div className="row" style={{ gap: 4 }}>
                <button className="btn sm ghost icon" title="QR" onClick={() => setOpenQR(openQR === l.URL ? null : l.URL)}><LuQrCode /></button>
                <CopyButton text={l.URL} />
              </div>
            </div>
            {openQR === l.URL && <div style={{ padding: "6px 0 14px" }}><QR value={l.URL} size={240} /></div>}
          </div>
        ))}
        {!info.links?.length && <div className="muted">Нет доступных подключений</div>}
      </div>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(<Page />);
