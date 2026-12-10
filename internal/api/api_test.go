package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mirage/internal/keys"
	"mirage/internal/sign"
	"mirage/internal/store"
)

func TestMain(m *testing.M) {
	backgroundJobs = false
	os.Exit(m.Run())
}

type env struct {
	t    *testing.T
	srv  *httptest.Server
	st   *store.Store
	base string // секретный путь
	pass string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "db.json"))
	if err != nil {
		t.Fatal(err)
	}
	_, pass, base, err := Bootstrap(st)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, dir).Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, srv: srv, st: st, base: base, pass: pass}
}

// client — браузер админа с cookie.
type client struct {
	e *env
	c *http.Client
}

func (e *env) client() *client {
	jar, _ := cookiejar.New(nil)
	return &client{e: e, c: &http.Client{Jar: jar}}
}

func (c *client) do(method, path string, body any) (int, []byte) {
	c.e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.e.srv.URL+c.e.base+"api/"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.c.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (c *client) must(method, path string, body any, out any) {
	c.e.t.Helper()
	code, b := c.do(method, path, body)
	if code != 200 {
		c.e.t.Fatalf("%s %s → %d %s", method, path, code, b)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			c.e.t.Fatal(err)
		}
	}
}

func (c *client) login(user, pass, code string) int {
	st, _ := c.do("POST", "login", map[string]string{"user": user, "password": pass, "code": code})
	return st
}

// machine — подписанный запрос агента или пробы.
func (e *env) machine(secret, method, path string, body any) (int, []byte) {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(b))
	req.Header.Set(sign.Header, sign.Make(secret, method, path, b, time.Now()))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)
	adm := e.client()
	if adm.login("admin", "wrong", "") != 401 {
		t.Fatal("неверный пароль принят")
	}
	if adm.login("admin", e.pass, "") != 200 {
		t.Fatal("вход не удался")
	}

	var node struct {
		ID, Token string
	}
	adm.must("POST", "nodes", map[string]string{"name": "Test", "address": "203.0.113.5", "country": "DE"}, &node)
	limit := 1.0 // ГБ
	var user struct {
		ID     string
		SubURL string `json:"subUrl"`
	}
	adm.must("POST", "users", map[string]any{"name": "ivan", "days": 30, "limitGb": limit}, &user)

	// --- агент: подпись, повтор, Bearer по HTTP ---
	hb := map[string]any{"version": Version, "singBox": "1.12.12", "singBoxUp": true,
		"users": map[string]any{"ivan": map[string]uint64{"up": 1 << 20, "down": 100 << 20}}}
	b, _ := json.Marshal(hb)
	req, _ := http.NewRequest("POST", e.srv.URL+"/api/agent/heartbeat", bytes.NewReader(b))
	req.Header.Set(sign.Header, sign.Make(node.Token, "POST", "/api/agent/heartbeat", b, time.Now()))
	resp, _ := http.DefaultClient.Do(req)
	var reply struct{ ConfigHash string }
	_ = json.NewDecoder(resp.Body).Decode(&reply)
	resp.Body.Close()
	if resp.StatusCode != 200 || reply.ConfigHash == "" {
		t.Fatalf("heartbeat: %d", resp.StatusCode)
	}
	// тот же запрос повторно — отказ
	req2, _ := http.NewRequest("POST", e.srv.URL+"/api/agent/heartbeat", bytes.NewReader(b))
	req2.Header = req.Header.Clone()
	resp2, _ := http.DefaultClient.Do(req2)
	resp2.Body.Close()
	if resp2.StatusCode != 401 {
		t.Fatalf("повтор подписанного запроса принят: %d", resp2.StatusCode)
	}
	req3, _ := http.NewRequest("POST", e.srv.URL+"/api/agent/heartbeat", bytes.NewReader(b))
	req3.Header.Set("Authorization", "Bearer "+node.Token)
	resp3, _ := http.DefaultClient.Do(req3)
	resp3.Body.Close()
	if resp3.StatusCode != 401 {
		t.Fatalf("Bearer по HTTP принят: %d", resp3.StatusCode)
	}

	// --- трафик и лимит ---
	var users []struct {
		UsedUp, UsedDown uint64
		OverLimit        bool `json:"overLimit"`
		Active           bool `json:"active"`
	}
	adm.must("GET", "users", nil, &users)
	if users[0].UsedDown != 100<<20 || users[0].UsedUp != 1<<20 {
		t.Fatalf("трафик не учтён: %+v", users[0])
	}
	code, cfg := e.machine(node.Token, "GET", "/api/agent/config", nil)
	if code != 200 || !strings.Contains(string(cfg), `"u:ivan"`) {
		t.Fatalf("в конфиге нет персонального outbound: %d", code)
	}
	e.machine(node.Token, "POST", "/api/agent/heartbeat", map[string]any{"version": Version,
		"users": map[string]any{"ivan": map[string]uint64{"down": 1 << 30}}})
	adm.must("GET", "users", nil, &users)
	if !users[0].OverLimit || users[0].Active {
		t.Fatalf("лимит не сработал: %+v", users[0])
	}
	_, cfg = e.machine(node.Token, "GET", "/api/agent/config", nil)
	if strings.Contains(string(cfg), `"ivan"`) {
		t.Fatal("пользователь сверх лимита остался в конфиге ноды")
	}
	adm.must("POST", "users/"+user.ID+"/reset-traffic", map[string]any{}, nil)
	_, cfg = e.machine(node.Token, "GET", "/api/agent/config", nil)
	if !strings.Contains(string(cfg), `"ivan"`) {
		t.Fatal("после сброса трафика пользователь не вернулся")
	}

	// --- подписка ---
	subPath := strings.TrimPrefix(user.SubURL, e.srv.URL)
	r, _ := http.NewRequest("GET", e.srv.URL+subPath, nil)
	r.Header.Set("User-Agent", "v2rayNG/1.9")
	sresp, _ := http.DefaultClient.Do(r)
	raw, _ := io.ReadAll(sresp.Body)
	sresp.Body.Close()
	links, _ := base64.StdEncoding.DecodeString(string(raw))
	if !strings.Contains(string(links), "vless://") || !strings.Contains(sresp.Header.Get("Subscription-Userinfo"), "total=1073741824") {
		t.Fatalf("подписка: %q / %q", links, sresp.Header.Get("Subscription-Userinfo"))
	}

	// --- проба и авто-ротация маски ---
	var probe struct{ Token string }
	adm.must("POST", "probes", map[string]string{"name": "Дом", "location": "Москва"}, &probe)
	code, tb := e.machine(probe.Token, "GET", "/api/probe/targets", nil)
	if code != 200 || !strings.Contains(string(tb), "hysteria2") {
		t.Fatalf("цели пробы: %d %s", code, tb)
	}
	var before []struct{ Reality struct{ SNI string } }
	adm.must("GET", "nodes", nil, &before)
	for i := 0; i < 3; i++ {
		e.machine(probe.Token, "POST", "/api/probe/results", []map[string]any{{"nodeId": node.ID, "transport": "reality", "ok": false, "verdict": "throttled"}})
	}
	var after []struct{ Reality struct{ SNI string } }
	adm.must("GET", "nodes", nil, &after)
	if before[0].Reality.SNI == after[0].Reality.SNI {
		t.Fatal("маска не сменилась после трёх провалов")
	}

	// --- наблюдатель ---
	adm.must("POST", "admins", map[string]string{"name": "watcher", "password": "watcher-pass-123", "role": "viewer"}, nil)
	v := e.client()
	if v.login("watcher", "watcher-pass-123", "") != 200 {
		t.Fatal("вход наблюдателя")
	}
	if c, _ := v.do("POST", "users", map[string]string{"name": "x"}); c != 403 {
		t.Fatalf("наблюдатель создал пользователя: %d", c)
	}
	if c, _ := v.do("GET", "settings", nil); c != 403 {
		t.Fatalf("наблюдатель прочитал настройки: %d", c)
	}
	var vn []struct {
		Token      string
		InstallCmd string `json:"installCmd"`
		Reality    struct{ PrivateKey string }
	}
	v.must("GET", "nodes", nil, &vn)
	if vn[0].Token != "" || vn[0].InstallCmd != "" || vn[0].Reality.PrivateKey != "" {
		t.Fatal("наблюдатель видит секреты ноды")
	}

	// --- 2FA ---
	var setup struct{ Secret string }
	adm.must("POST", "account/totp/setup", map[string]any{}, &setup)
	adm.must("POST", "account/totp/enable", map[string]string{"code": keys.TOTPCode(setup.Secret, time.Now())}, nil)
	c2 := e.client()
	if c2.login("admin", e.pass, "") != 401 {
		t.Fatal("вход без кода 2FA")
	}
	if c2.login("admin", e.pass, "000000") != 401 && keys.TOTPCode(setup.Secret, time.Now()) != "000000" {
		t.Fatal("неверный код принят")
	}
	if c2.login("admin", e.pass, keys.TOTPCode(setup.Secret, time.Now())) != 200 {
		t.Fatal("верный код отвергнут")
	}

	// --- метрики ---
	if rr, _ := http.Get(e.srv.URL + "/metrics"); rr.StatusCode != 404 {
		t.Fatal("метрики без токена")
	}
	var tok struct{ Token string }
	adm.must("POST", "settings/token/metrics", map[string]any{}, &tok)
	mr, _ := http.Get(e.srv.URL + "/metrics?token=" + tok.Token)
	mb, _ := io.ReadAll(mr.Body)
	if !strings.Contains(string(mb), `mirage_user_down_bytes{user="ivan"}`) {
		t.Fatalf("метрики: %s", mb)
	}

	// --- бэкап и восстановление ---
	var bk struct{ Name string }
	adm.must("POST", "backups", map[string]any{}, &bk)
	code, data := adm.do("GET", "backups/"+bk.Name, nil)
	if code != 200 || !json.Valid(data) {
		t.Fatal("скачивание бэкапа")
	}
	adm.must("DELETE", "users/"+user.ID, nil, nil)
	req4, _ := http.NewRequest("POST", e.srv.URL+e.base+"api/backups/restore", bytes.NewReader(data))
	req4.Header.Set("Content-Type", "application/json")
	resp4, _ := adm.c.Do(req4)
	resp4.Body.Close()
	adm.must("GET", "users", nil, &users)
	if resp4.StatusCode != 200 || len(users) != 1 {
		t.Fatalf("восстановление: %d, пользователей %d", resp4.StatusCode, len(users))
	}

	// --- аудит ---
	var ev []store.Event
	adm.must("GET", "audit?q=watcher", nil, &ev)
	if len(ev) == 0 || !strings.Contains(ev[0].Actor+ev[0].Message, "watcher") {
		t.Fatal("в журнале нет действий с наблюдателем")
	}
}

func TestSubBruteforceLimited(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 31; i++ {
		resp, _ := http.Get(e.srv.URL + "/s/guess" + string(rune('a'+i%26)))
		resp.Body.Close()
	}
	// после 30 промахов даже существующая ссылка с этого IP отвечает заглушкой
	adm := e.client()
	adm.login("admin", e.pass, "")
	var u struct {
		SubURL string `json:"subUrl"`
	}
	adm.must("POST", "users", map[string]any{"name": "a"}, &u)
	resp, _ := http.Get(u.SubURL)
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "nginx") {
		t.Fatal("перебор ссылок не ограничен")
	}
}

func TestTelegramBot(t *testing.T) {
	e := newEnv(t)
	var sent []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		sent = append(sent, r.Form.Get("text"))
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	defer fake.Close()
	srv := New(e.st, t.TempDir())
	srv.tg.base = fake.URL
	var code string
	_ = e.st.Update(func(db *store.DB) error {
		db.Settings.PanelURL = "https://panel.example.com"
		db.Settings.Telegram = store.Telegram{BotToken: "x", UserBot: true, AdminChatID: 1}
		u := &store.User{ID: "u1", Name: "ivan", SubToken: "TOK", Enabled: true, LinkCode: "abc123"}
		db.Users = append(db.Users, u)
		code = u.LinkCode
		return nil
	})
	c := srv.tg.cfg()
	if r := srv.tg.answer(c, 555, "/sub"); !strings.Contains(r, "не привязан") {
		t.Fatalf("непривязанный чат получил ответ: %q", r)
	}
	if r := srv.tg.answer(c, 555, "/start "+code); !strings.Contains(r, "https://panel.example.com/s/TOK") {
		t.Fatalf("привязка: %q", r)
	}
	if r := srv.tg.answer(c, 555, "/status"); !strings.Contains(r, "ivan") {
		t.Fatalf("статус: %q", r)
	}
	if r := srv.tg.answer(c, 555, "/stats"); r != "" {
		t.Fatal("/stats доступен не админу")
	}
	if r := srv.tg.answer(c, 1, "/stats"); !strings.Contains(r, "Ноды онлайн") {
		t.Fatalf("/stats админу: %q", r)
	}
	if err := srv.tg.send(1, "hi"); err != nil || len(sent) == 0 {
		t.Fatal("отправка через Bot API")
	}
}

func TestMonthlyReset(t *testing.T) {
	e := newEnv(t)
	srv := New(e.st, t.TempDir())
	last := time.Date(2026, 10, 20, 0, 0, 0, 0, time.UTC)
	_ = e.st.Update(func(db *store.DB) error {
		db.Users = append(db.Users, &store.User{ID: "1", Name: "a", Enabled: true, ResetDay: 5, UsedDown: 100, TrafficLimit: 50, LastReset: &last})
		return nil
	})
	srv.monthlyReset(time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC))
	var used uint64
	e.st.Read(func(db *store.DB) { used = db.Users[0].UsedDown })
	if used != 100 {
		t.Fatal("сброс раньше дня сброса")
	}
	srv.monthlyReset(time.Date(2026, 11, 5, 0, 10, 0, 0, time.UTC))
	e.st.Read(func(db *store.DB) { used = db.Users[0].UsedDown })
	if used != 0 {
		t.Fatal("ежемесячный сброс не сработал")
	}
}
