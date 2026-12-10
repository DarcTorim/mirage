package api

import (
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"mirage/internal/store"
	"mirage/internal/sub"
)

var htmlEsc = html.EscapeString

// telegram — алерты админу и бот для пользователей. Работает через Bot API (long polling).
type telegram struct {
	s      *Server
	http   *http.Client
	events chan store.Event
	base   string // https://api.telegram.org — переопределяется в тестах
	mu     sync.Mutex
}

func newTelegram(s *Server) *telegram {
	return &telegram{s: s, http: &http.Client{Timeout: 70 * time.Second}, events: make(chan store.Event, 200), base: "https://api.telegram.org"}
}

func (t *telegram) cfg() store.Telegram {
	var c store.Telegram
	t.s.st.Read(func(db *store.DB) { c = db.Settings.Telegram })
	return c
}

func (t *telegram) call(token, method string, params url.Values, out any) error {
	resp, err := t.http.PostForm(t.base+"/bot"+token+"/"+method, params)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var env struct {
		OK          bool            `json:"ok"`
		Description string          `json:"description"`
		Result      json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return err
	}
	if !env.OK {
		return fmt.Errorf("telegram: %s", env.Description)
	}
	if out != nil {
		return json.Unmarshal(env.Result, out)
	}
	return nil
}

func (t *telegram) send(chat int64, text string) error {
	c := t.cfg()
	if c.BotToken == "" || chat == 0 {
		return nil
	}
	return t.call(c.BotToken, "sendMessage", url.Values{
		"chat_id": {fmt.Sprint(chat)}, "text": {text}, "parse_mode": {"HTML"}, "disable_web_page_preview": {"true"},
	}, nil)
}

// sink — вызывается из store под блокировкой, поэтому только кладёт в очередь.
func (t *telegram) sink(e store.Event) {
	if e.Level == "info" {
		return
	}
	select {
	case t.events <- e:
	default:
	}
}

// alertLoop собирает события в пачки по 10 секунд, чтобы не спамить.
func (t *telegram) alertLoop() {
	var batch []store.Event
	tick := time.NewTicker(10 * time.Second)
	for {
		select {
		case e := <-t.events:
			batch = append(batch, e)
		case <-tick.C:
			if len(batch) == 0 {
				continue
			}
			c := t.cfg()
			if c.Alerts && c.AdminChatID != 0 {
				var b strings.Builder
				for _, e := range batch {
					icon := "⚠️"
					if e.Level == "error" {
						icon = "🛑"
					}
					fmt.Fprintf(&b, "%s %s", icon, htmlEsc(e.Message))
					if e.Actor != "" && e.Actor != "system" {
						fmt.Fprintf(&b, " <i>(%s)</i>", htmlEsc(e.Actor))
					}
					b.WriteString("\n")
				}
				if err := t.send(c.AdminChatID, b.String()); err != nil {
					log.Printf("telegram: %v", err)
				}
			}
			batch = batch[:0]
		}
	}
}

type tgUpdate struct {
	UpdateID int64 `json:"update_id"`
	Message  *struct {
		Text string `json:"text"`
		Chat struct {
			ID int64 `json:"id"`
		} `json:"chat"`
	} `json:"message"`
}

// botLoop — long polling. Включается, когда задан токен и включён бот или алерты.
func (t *telegram) botLoop() {
	for {
		c := t.cfg()
		if c.BotToken == "" || (!c.UserBot && !c.Alerts) {
			time.Sleep(15 * time.Second)
			continue
		}
		if c.BotName == "" {
			t.fillBotName(c.BotToken)
		}
		var offset int64
		t.s.st.Read(func(db *store.DB) { offset = db.TGOffset })
		var ups []tgUpdate
		err := t.call(c.BotToken, "getUpdates", url.Values{"offset": {fmt.Sprint(offset)}, "timeout": {"50"}}, &ups)
		if err != nil {
			log.Printf("telegram getUpdates: %v", err)
			time.Sleep(20 * time.Second)
			continue
		}
		for _, u := range ups {
			if u.Message != nil {
				t.handle(c, u.Message.Chat.ID, strings.TrimSpace(u.Message.Text))
			}
			t.s.st.UpdateNoSave(func(db *store.DB) { db.TGOffset = u.UpdateID + 1 })
		}
	}
}

func (t *telegram) fillBotName(token string) {
	var me struct {
		Username string `json:"username"`
	}
	if err := t.call(token, "getMe", nil, &me); err == nil {
		_ = t.s.st.Update(func(db *store.DB) error { db.Settings.Telegram.BotName = me.Username; return nil })
	}
}

// handle обрабатывает команду. Возвращает ответ (для тестов) и отправляет его.
func (t *telegram) handle(c store.Telegram, chat int64, text string) string {
	reply := t.answer(c, chat, text)
	if reply != "" {
		_ = t.send(chat, reply)
	}
	return reply
}

func (t *telegram) answer(c store.Telegram, chat int64, text string) string {
	cmd, arg, _ := strings.Cut(text, " ")
	cmd = strings.ToLower(strings.SplitN(cmd, "@", 2)[0])
	isAdmin := chat == c.AdminChatID && chat != 0

	switch cmd {
	case "/id":
		return fmt.Sprintf("Ваш chat id: <code>%d</code>\nУкажите его в настройках панели, чтобы получать алерты.", chat)
	case "/stats":
		if !isAdmin {
			return ""
		}
		var b strings.Builder
		t.s.st.Read(func(db *store.DB) {
			on := 0
			for _, n := range db.Nodes {
				st := "🔴"
				if online(n) {
					st, on = "🟢", on+1
				}
				fmt.Fprintf(&b, "%s %s %s — %d соед.\n", st, sub.Flag(n.Country), htmlEsc(n.Name), n.Status.Connections)
			}
			act := 0
			for _, u := range db.Users {
				if u.Active(time.Now()) {
					act++
				}
			}
			b.WriteString(fmt.Sprintf("\nНоды онлайн: %d/%d · пользователи: %d/%d", on, len(db.Nodes), act, len(db.Users)))
		})
		return b.String()
	}
	if !c.UserBot {
		return ""
	}

	var u *store.User
	var base string
	var mirrors []string
	if cmd == "/start" && arg != "" {
		t.s.st.Update(func(db *store.DB) error {
			for _, x := range db.Users {
				if x.LinkCode != "" && x.LinkCode == arg {
					x.TelegramID = chat
					db.AddEvent("info", "Пользователь «"+x.Name+"» привязал Telegram")
					cp := *x
					u = &cp
				}
			}
			return nil
		})
		if u == nil {
			return "Код не найден. Попросите у администратора новую ссылку."
		}
	}
	t.s.st.Read(func(db *store.DB) {
		base, mirrors = db.Settings.PanelURL, db.Settings.MirrorURLs
		if u == nil {
			for _, x := range db.Users {
				if x.TelegramID == chat {
					cp := *x
					u = &cp
				}
			}
		}
	})
	if u == nil {
		return "Этот чат не привязан к подписке. Откройте ссылку-приглашение от администратора."
	}
	status := func() string {
		st := "🟢 активна"
		if !u.Active(time.Now()) {
			st = "🔴 неактивна"
		}
		lim := "без лимита"
		if u.TrafficLimit > 0 {
			lim = fmt.Sprintf("из %.1f ГБ", float64(u.TrafficLimit)/(1<<30))
		}
		return fmt.Sprintf("<b>%s</b>\nПодписка: %s\nДо: %s\nТрафик: %.2f ГБ %s",
			htmlEsc(u.Name), st, sub.Expiry(u), float64(u.Used())/(1<<30), lim)
	}
	links := func() string {
		if base == "" {
			return "Ссылка появится, когда администратор укажет адрес панели."
		}
		s := fmt.Sprintf("Ваша подписка:\n<code>%s/s/%s</code>", base, u.SubToken)
		for _, m := range mirrors {
			s += fmt.Sprintf("\nЗеркало: <code>%s/s/%s</code>", m, u.SubToken)
		}
		return s + "\n\nОткройте ссылку в браузере — там инструкции и кнопки импорта для вашего устройства."
	}
	switch cmd {
	case "/start":
		return "👋 Готово, Telegram привязан.\n\n" + status() + "\n\n" + links() + "\n\nКоманды: /status, /sub"
	case "/status":
		return status()
	case "/sub":
		return links()
	}
	return "Команды: /status — срок и трафик, /sub — ссылка на подписку"
}

func (s *Server) telegramTest(w http.ResponseWriter, r *http.Request) {
	c := s.tg.cfg()
	if c.BotToken == "" {
		writeErr(w, 400, "не задан токен бота")
		return
	}
	s.tg.fillBotName(c.BotToken)
	if c.AdminChatID == 0 {
		writeErr(w, 400, "токен принят, но не задан chat id админа — напишите боту /id")
		return
	}
	if err := s.tg.send(c.AdminChatID, "✅ Mirage: тестовое сообщение. Алерты будут приходить сюда."); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}
