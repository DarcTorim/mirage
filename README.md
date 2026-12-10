# Mirage

[![CI](https://github.com/DarcTorim/mirage/actions/workflows/ci.yml/badge.svg)](https://github.com/DarcTorim/mirage/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.24-00ADD8)
![License](https://img.shields.io/badge/license-MIT-green)

Self-hosted система обхода DPI. Состоит из **панели управления**, **агентов на нодах** и **проб**: пробы изнутри сети с цензурой проверяют, проходят ли ноды через ТСПУ.
Один статический бинарь на Go без внешних зависимостей, интерфейс на React встроен в него же.

```bash
docker compose --profile demo up demo     # или: go run ./cmd/mirage demo
# → http://localhost:8080/demo/   admin / demo-mirage-2026
```

![Обзор](docs/screenshots/dashboard.png)

## Архитектура

```
                    ┌──────────────────── панель (mirage panel) ────────────────────┐
  браузер админа ──▶│ UI · REST · роли и 2FA · аудит · бэкапы · /metrics · фид       │──▶ Telegram
                    │ подписки /s/… (+ зеркала) · установка /i/… · авто-ротация масок │    (алерты, бот)
                    └──────▲───────────────────────▲───────────────────────▲─────────┘
     подписанные HMAC      │ heartbeat, трафик     │ конфиг, обновления    │ цели/результаты
                    ┌──────┴──────┐         ┌──────┴──────┐         ┌──────┴──────┐
                    │ нода: agent │   ...   │ нода: agent │         │ проба (РФ)  │
                    │ + sing-box  │         │ + sing-box  │         │ TCP/TLS/QUIC│
                    └──────▲──────┘         └─────────────┘         └─────────────┘
                           │ Reality · AnyTLS · Hysteria2 · TUIC · CDN
           клиенты на любой платформе: sing-box, Hiddify, v2rayN/NG, Clash, Streisand, Happ…
```

## Возможности

| Область | Что есть |
|---|---|
| **Транспорты** | VLESS + Reality + Vision, AnyTLS, Hysteria2 (+Salamander), TUIC v5, VLESS + WebSocket через CDN |
| **Маскировка** | TLS 1.3 с отпечатком Chrome; зонд цензора получает настоящий сайт-маску; проверка пригодности маски; пул масок с **авто-ротацией** по сигналам проб |
| **Клиенты** | Одна ссылка на пользователя, формат выбирается по User-Agent: ссылки, профиль sing-box (TUN, автовыбор канала, раздельная маршрутизация RU), профиль mihomo. В браузере ссылка открывает страницу с QR и кнопками импорта для 6 платформ |
| **Пользователи** | Срок, **лимит трафика**, ежемесячный сброс, привязка к нодам, учёт трафика по пользователю, перевыпуск ключей |
| **Ноды** | Установка одной командой; **самообновление** агента (с проверкой SHA-256) и sing-box (с проверкой конфига перед заменой); **Let's Encrypt** через DNS-01 Cloudflare; BBR; метрики |
| **Пробы** | Reality (с детектом обрыва «после ~16 КБ»), AnyTLS, CDN, **UDP/QUIC** (Version Negotiation) |
| **Устойчивость подписки** | **Зеркала**: запасные домены на странице пользователя и в боте |
| **Безопасность** | Секретный путь панели и заглушка nginx; **роли** admin/наблюдатель; **TOTP 2FA**; PBKDF2; сессии привязаны к паролю; **журнал аудита**; ограничение перебора паролей и ссылок; **HMAC-подпись** запросов агентов с защитой от повтора; режим «только HTTPS» |
| **Операции** | **Ежедневные бэкапы**, скачивание и восстановление из UI или CLI; **Prometheus** `/metrics`; **Telegram**: алерты админу, бот пользователям (`/sub`, `/status`, напоминание за 3 дня) |
| **Интеграции** | Обезличенный фид результатов проб для [tspu-globe](#фид-для-tspu-globe) |
| **mirage/1** | Эталонное ядро собственного транспорта: аутентификация в `session_id`, защита от повторов, недельные ключи, кадры с паддингом и тестовые векторы ([docs/PROTOCOL.md](docs/PROTOCOL.md)) |

## Установка

```bash
# 1. Сборка (Go 1.24+, Node 20+) — или скачайте релиз из GitHub Releases
make release                     # dist/mirage-linux-{amd64,arm64}

# 2. Панель: systemd + Caddy с автоматическим HTTPS
scp dist/mirage-linux-* root@panel:/root/
ssh root@panel 'bash -s' < deploy/install-panel.sh /root/mirage-linux-amd64 panel.example.com
#    или Docker: PANEL_DOMAIN=panel.example.com docker compose up -d

# 3. В панели: Ноды → «Добавить ноду» → выполнить выданную команду на сервере ноды
curl -fsSL https://panel.example.com/i/node/<token> | sudo bash

# 4. Пользователи → «Пользователь» → отправить ссылку, QR или приглашение в Telegram
# 5. Пробы DPI → «Проба» → поставить на домашний сервер или российский VPS
```

После установки стоит сделать четыре вещи:
1. В разделе **Настройки → Безопасность** включить 2FA.
2. В разделе **Настройки → Основное** указать https-адрес панели, добавить зеркало подписки и включить автообновление нод.
3. В разделе **Настройки → Telegram** указать токен бота и chat id, затем нажать «Проверить».
4. При желании в разделе **Настройки → Сертификаты** указать Cloudflare token и задать нодам домены, чтобы получить настоящие сертификаты.

## CLI

```
mirage panel   [-listen :8080] [-data /var/lib/mirage] [-cert f -key f]
mirage agent   [-config /etc/mirage/agent.json]
mirage probe   [-config /etc/mirage/probe.json] [-interval 5m] [-once]
mirage demo    [-listen :8080]
mirage reset-admin [-data …] [-user name]   # новый пароль, 2FA сбрасывается
mirage restore -data … backup.json          # восстановление при остановленной панели
```

## Клиенты

| Платформа | Рекомендуемые |
|---|---|
| Android | Hiddify, Happ, v2rayNG, sing-box, FlClash |
| iOS / iPadOS | Streisand, Happ, sing-box, Hiddify, Shadowrocket, Stash |
| Windows | Hiddify, v2rayN, Clash Verge Rev, FlClash |
| macOS | Hiddify, sing-box, Clash Verge Rev, FlClash, Streisand |
| Linux | Hiddify, Clash Verge Rev, FlClash, sing-box |
| Роутеры | OpenWrt: sing-box, OpenClash, podkop, homeproxy |

AnyTLS и TUIC поддерживаются ядрами sing-box и mihomo, но не всеми клиентами на xray. Если клиент не понимает протокол, он пропускает эту ссылку, остальные работают.

## Интеграции

### Prometheus

```yaml
scrape_configs:
  - job_name: mirage
    scheme: https
    metrics_path: /metrics
    authorization: { credentials: <токен из Настройки → Интеграции> }
    static_configs: [{ targets: ["panel.example.com"] }]
```

Метрики: `mirage_node_up`, `mirage_node_connections`, `mirage_node_{rx,tx}_bytes_total`, `mirage_user_{up,down}_bytes`, `mirage_user_limit_bytes`, `mirage_probe_ok`, `mirage_probe_latency_ms` и др.

### Фид для tspu-globe

`GET /api/feed/probes?token=…` отдаёт результаты проб за сутки без IP и имён нод, поэтому их можно показывать на публичной карте:

```json
{"generated":"…","items":[{"probeLocation":"Москва, МТС","nodeCountry":"DE","transport":"reality","ok":false,"verdict":"throttled","latencyMs":0,"at":"…"}]}
```

## Как устроен учёт трафика

Каждому пользователю на ноде соответствует свой `direct`-outbound (`u:<имя>`) и правило `auth_user`. Агент раз в 3 секунды читает clash API sing-box и суммирует приращения байтов по тегу цепочки, а панель копит их и отключает пользователя при исчерпании лимита. Байты соединения, закрывшегося между двумя опросами, после последнего опроса не учитываются, поэтому счётчик немного занижен (обычно меньше 1–2 %).

## Разработка

```bash
cd web && npm install && npm run build && cd ..   # фронтенд → internal/web/dist
go test ./...                                     # unit + e2e на httptest, ~20 с
go run ./cmd/mirage demo                          # панель с живыми демо-данными
```

```
cmd/mirage/          точка входа
internal/api/        HTTP: админ-API, роли/2FA, подписки, агенты, пробы, бэкапы, метрики, Telegram
internal/agent/      демон ноды: конфиг, учёт трафика, самообновление, сертификат
internal/probe/      измеритель DPI (TCP/TLS/QUIC)
internal/sign/       HMAC-подпись машинных запросов
internal/singbox/    серверный конфиг sing-box 1.12+
internal/sub/        клиентские форматы
internal/mirage1/    ядро собственного транспорта
internal/store/      модель и JSON-хранилище
internal/keys/       X25519, UUID, PBKDF2, TOTP
internal/demo/       демо-данные
web/src/             React-панель, страница подписки, QR-энкодер
```

## Ограничения

- Конфиги проверены тестами и реальным агентом, но **на боевом sing-box и через настоящий ТСПУ проект пока не обкатан**. Агент не применит конфиг, который отверг `sing-box check`, и покажет ошибку в панели.
- Хранилище — один JSON-файл с атомарной записью. Его хватает на десятки нод и тысячи пользователей. Переход на SQLite — в планах.
- QUIC-проба проверяет доступность UDP и ответ QUIC-стека, но не полное рукопожатие с SNI.
- mirage/1 пока реализован только как ядро. Встраивание в uTLS и sing-box — следующий этап.

## Лицензия

MIT
