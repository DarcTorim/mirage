// Package api — HTTP-сервер панели: UI, REST API, подписки, API агентов и проб.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"mirage/internal/keys"
	"mirage/internal/sign"
	"mirage/internal/store"
	"mirage/internal/web"
)

const Version = "0.2.0"

// backgroundJobs выключается в тестах: фоновые задачи пишут в каталог данных.
var backgroundJobs = true

type Server struct {
	st       *store.Store
	dataDir  string
	web      fs.FS
	limiter  *loginLimiter
	subLimit *loginLimiter // перебор ссылок подписки
	verifier *sign.Verifier
	mux      *http.ServeMux
	shaMu    sync.Mutex
	shaCache map[string]string
	tg       *telegram
}

// Bootstrap создаёт администратора и секреты при первом запуске.
// Возвращает пароль, если он был сгенерирован.
func Bootstrap(st *store.Store) (user, pass, base string, err error) {
	err = st.Update(func(db *store.DB) error {
		s := &db.Settings
		if s.SessionSecret == "" {
			s.SessionSecret = keys.Token(32)
		}
		if s.BasePath == "" {
			s.BasePath = "/" + strings.ToLower(keys.Hex(6)) + "/"
		}
		if s.SubTitle == "" {
			s.SubTitle = "Mirage"
		}
		if s.SingBoxVer == "" {
			s.SingBoxVer = "1.12.12"
			s.SplitRU = true
		}
		if s.BackupKeep == 0 {
			s.BackupKeep = 14
		}
		// миграция со старой схемы с одним админом
		if len(s.Admins) == 0 && s.AdminUser != "" && s.AdminPassHash != "" {
			s.Admins = []*store.Admin{{Name: s.AdminUser, PassHash: s.AdminPassHash, Role: "admin", CreatedAt: time.Now().UTC()}}
		}
		s.AdminUser, s.AdminPassHash = "", ""
		if len(s.Admins) == 0 {
			pass = keys.Password(16)
			s.Admins = []*store.Admin{{Name: "admin", PassHash: keys.HashPassword(pass), Role: "admin", CreatedAt: time.Now().UTC()}}
			db.AddEvent("info", "Панель инициализирована")
		}
		for _, u := range db.Users {
			if u.LinkCode == "" {
				u.LinkCode = keys.Hex(6)
			}
		}
		user, base = s.Admins[0].Name, s.BasePath
		return nil
	})
	return
}

func New(st *store.Store, dataDir string) *Server {
	s := &Server{st: st, dataDir: dataDir, web: web.FS(), limiter: newLoginLimiter(), subLimit: &loginLimiter{hits: map[string][]time.Time{}, max: 30}, // за одним NAT много клиентов
		verifier: sign.NewVerifier(), mux: http.NewServeMux(), shaCache: map[string]string{}}
	s.tg = newTelegram(s)
	store.EventSink = s.tg.sink
	s.routes()
	if backgroundJobs {
		go s.flushLoop()
		go s.tg.alertLoop()
		go s.tg.botLoop()
		go s.jobs()
	}
	return s
}

func (s *Server) Handler() http.Handler { return securityHeaders(s.mux) }

func (s *Server) basePath() string {
	var b string
	s.st.Read(func(db *store.DB) { b = db.Settings.BasePath })
	return b
}

func (s *Server) routes() {
	m := s.mux
	bp := s.basePath()

	// --- публичное: подписки, установка, агенты, пробы ---
	m.HandleFunc("GET /s/_/{file}", s.subAsset)
	m.HandleFunc("GET /s/{token}", s.subscription)
	m.HandleFunc("GET /i/node/{token}", s.installNode)
	m.HandleFunc("GET /i/probe/{token}", s.installProbe)
	m.HandleFunc("GET /dl/{file}", s.download)
	m.HandleFunc("POST /api/agent/heartbeat", s.agentHeartbeat)
	m.HandleFunc("GET /api/agent/config", s.agentConfig)
	m.HandleFunc("GET /api/probe/targets", s.probeTargets)
	m.HandleFunc("POST /api/probe/results", s.probeResults)

	// --- панель под секретным путём ---
	api := bp + "api/"
	m.HandleFunc("POST "+api+"login", s.login)
	m.HandleFunc("POST "+api+"logout", s.logout)
	m.HandleFunc("GET "+api+"me", s.auth(s.me))
	m.HandleFunc("GET "+api+"overview", s.auth(s.overview))

	m.HandleFunc("GET "+api+"nodes", s.auth(s.listNodes))
	m.HandleFunc("POST "+api+"nodes", s.auth(s.createNode))
	m.HandleFunc("PUT "+api+"nodes/{id}", s.auth(s.updateNode))
	m.HandleFunc("DELETE "+api+"nodes/{id}", s.auth(s.deleteNode))
	m.HandleFunc("POST "+api+"nodes/{id}/rotate-keys", s.auth(s.rotateKeys))
	m.HandleFunc("POST "+api+"nodes/{id}/rotate-sni", s.auth(s.rotateSNIHandler))
	m.HandleFunc("GET "+api+"nodes/{id}/config", s.auth(s.nodeConfigPreview))

	m.HandleFunc("GET "+api+"users", s.auth(s.listUsers))
	m.HandleFunc("POST "+api+"users", s.auth(s.createUser))
	m.HandleFunc("PUT "+api+"users/{id}", s.auth(s.updateUser))
	m.HandleFunc("DELETE "+api+"users/{id}", s.auth(s.deleteUser))
	m.HandleFunc("POST "+api+"users/{id}/reset", s.auth(s.resetUser))

	m.HandleFunc("GET "+api+"probes", s.auth(s.listProbes))
	m.HandleFunc("POST "+api+"probes", s.auth(s.createProbe))
	m.HandleFunc("DELETE "+api+"probes/{id}", s.auth(s.deleteProbe))

	m.HandleFunc("POST "+api+"users/{id}/reset-traffic", s.auth(s.resetTraffic))

	m.HandleFunc("GET "+api+"settings", s.adminOnly(s.getSettings))
	m.HandleFunc("PUT "+api+"settings", s.adminOnly(s.putSettings))
	m.HandleFunc("POST "+api+"settings/token/{which}", s.adminOnly(s.rotateToken))
	m.HandleFunc("POST "+api+"settings/telegram-test", s.adminOnly(s.telegramTest))
	m.HandleFunc("POST "+api+"tools/check-sni", s.auth(s.checkSNIHandler))

	m.HandleFunc("POST "+api+"account/password", s.auth(s.changePassword))
	m.HandleFunc("POST "+api+"account/totp/setup", s.auth(s.totpSetup))
	m.HandleFunc("POST "+api+"account/totp/enable", s.auth(s.totpToggle(true)))
	m.HandleFunc("POST "+api+"account/totp/disable", s.auth(s.totpToggle(false)))
	m.HandleFunc("GET "+api+"admins", s.adminOnly(s.listAdmins))
	m.HandleFunc("POST "+api+"admins", s.adminOnly(s.createAdmin))
	m.HandleFunc("PUT "+api+"admins/{name}", s.adminOnly(s.updateAdmin))
	m.HandleFunc("DELETE "+api+"admins/{name}", s.adminOnly(s.deleteAdmin))
	m.HandleFunc("GET "+api+"audit", s.auth(s.audit))

	m.HandleFunc("GET "+api+"backups", s.adminOnly(s.listBackups))
	m.HandleFunc("POST "+api+"backups", s.adminOnly(s.createBackup))
	m.HandleFunc("GET "+api+"backups/{name}", s.adminOnly(s.downloadBackup))
	m.HandleFunc("POST "+api+"backups/restore", s.adminOnly(s.restoreBackup))

	// метрики и фид — по токену, вне секретного пути не светятся без него
	m.HandleFunc("GET /metrics", s.metrics)
	m.HandleFunc("GET /api/feed/probes", s.feed)

	m.HandleFunc("GET "+bp+"{file...}", s.spa)
	if strings.TrimSuffix(bp, "/") != "" {
		m.Handle("GET "+strings.TrimSuffix(bp, "/"), http.RedirectHandler(bp, http.StatusMovedPermanently))
	}

	// всё остальное — нейтральная заглушка, чтобы сканер видел обычный веб-сервер
	m.HandleFunc("/", decoy)
}

// ---------- статика ----------

func (s *Server) spa(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if name == "" || !strings.Contains(name, ".") {
		name = "index.html"
	}
	s.serveFile(w, r, name)
}

func (s *Server) subAsset(w http.ResponseWriter, r *http.Request) {
	f := r.PathValue("file")
	if !strings.HasPrefix(f, "sub.") {
		http.NotFound(w, r)
		return
	}
	s.serveFile(w, r, f)
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, name string) {
	b, err := fs.ReadFile(s.web, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch filepath.Ext(name) {
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
	case ".js":
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	case ".css":
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	}
	_, _ = w.Write(b)
}

const decoyHTML = `<!DOCTYPE html><html><head><title>Welcome to nginx!</title></head><body>
<h1>Welcome to nginx!</h1><p>If you see this page, the nginx web server is successfully installed and working.</p>
</body></html>`

func decoy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "nginx")
	if r.URL.Path != "/" {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n"))
		return
	}
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte(decoyHTML))
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'")
		h.ServeHTTP(w, r)
	})
}

// ---------- сессии ----------

const cookieName = "mrg_s"

type ctxKey int

const adminKey ctxKey = 1

// sessionAdmin — копия учётной записи текущего админа.
func sessionAdmin(r *http.Request) store.Admin {
	a, _ := r.Context().Value(adminKey).(store.Admin)
	return a
}

// actor — «кто» для журнала аудита.
func actor(r *http.Request) string {
	return sessionAdmin(r).Name + "@" + clientIP(r)
}

// auth — любой вошедший админ; изменяющие запросы — только роль admin.
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := s.validSession(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "не авторизован")
			return
		}
		if r.Method != http.MethodGet {
			// защита от CSRF: изменяющие запросы только с того же origin
			if o := r.Header.Get("Origin"); o != "" && !sameHost(o, r.Host) {
				writeErr(w, http.StatusForbidden, "чужой origin")
				return
			}
			if a.Role != "admin" && !strings.HasSuffix(r.URL.Path, "/account/password") &&
				!strings.Contains(r.URL.Path, "/account/totp") {
				writeErr(w, http.StatusForbidden, "у роли «наблюдатель» нет прав на изменения")
				return
			}
		}
		next(w, r.WithContext(context.WithValue(r.Context(), adminKey, a)))
	}
}

// adminOnly — только роль admin (в том числе для чтения: секреты, бэкапы).
func (s *Server) adminOnly(next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		if sessionAdmin(r).Role != "admin" {
			writeErr(w, http.StatusForbidden, "нужна роль admin")
			return
		}
		next(w, r)
	})
}

func sameHost(origin, host string) bool {
	o := strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
	return o == host
}

// sessionKey — ключ подписи cookie: общий секрет + хеш пароля админа,
// поэтому смена пароля завершает все сессии именно этого админа.
func sessionKey(secret string, a *store.Admin) string { return secret + "|" + a.PassHash }

func (s *Server) validSession(r *http.Request) (store.Admin, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return store.Admin{}, false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return store.Admin{}, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() >= exp {
		return store.Admin{}, false
	}
	var out store.Admin
	var ok bool
	s.st.Read(func(db *store.DB) {
		a := db.Admin(parts[0])
		if a == nil {
			return
		}
		if keys.Verify(sessionKey(db.Settings.SessionSecret, a), parts[0]+"."+parts[1], parts[2]) {
			out, ok = *a, true
		}
	})
	return out, ok
}

func (s *Server) setSession(w http.ResponseWriter, r *http.Request, name string) {
	var key, bp string
	s.st.Read(func(db *store.DB) {
		if a := db.Admin(name); a != nil {
			key = sessionKey(db.Settings.SessionSecret, a)
		}
		bp = db.Settings.BasePath
	})
	exp := time.Now().Add(7 * 24 * time.Hour)
	payload := name + "." + strconv.FormatInt(exp.Unix(), 10)
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: payload + "." + keys.Sign(key, payload),
		Path: bp, Expires: exp, HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: isHTTPS(r),
	})
}

func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// ---------- ограничение подбора пароля ----------

type loginLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
	max  int
}

func newLoginLimiter() *loginLimiter { return &loginLimiter{hits: map[string][]time.Time{}, max: 8} }

func (l *loginLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	var keep []time.Time
	for _, t := range l.hits[ip] {
		if now.Sub(t) < 15*time.Minute {
			keep = append(keep, t)
		}
	}
	l.hits[ip] = keep
	return len(keep) < l.max
}

func (l *loginLimiter) fail(ip string) {
	l.mu.Lock()
	l.hits[ip] = append(l.hits[ip], time.Now())
	l.mu.Unlock()
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Real-IP"); xff != "" {
		return xff
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

// ---------- утилиты ----------

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		return errors.New("нужен Content-Type: application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

// panelURL — внешний адрес панели: из настроек или из запроса.
func (s *Server) panelURL(r *http.Request) string {
	var u string
	s.st.Read(func(db *store.DB) { u = db.Settings.PanelURL })
	if u != "" {
		return strings.TrimSuffix(u, "/")
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) flushLoop() {
	for range time.Tick(30 * time.Second) {
		if err := s.st.Flush(); err != nil {
			log.Printf("flush: %v", err)
		}
	}
}

func (s *Server) binaryPath(arch string) (string, error) {
	// бинарь под свою архитектуру — это сам запущенный файл; остальные лежат в <data>/bin
	if exe, err := os.Executable(); err == nil && arch == runtimeArch() {
		return exe, nil
	}
	p := filepath.Join(s.dataDir, "bin", "mirage-linux-"+arch)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("нет бинаря для %s: положите его в %s", arch, p)
	}
	return p, nil
}

// binarySHA — SHA-256 бинаря агента для архитектуры (кешируется по mtime).
func (s *Server) binarySHA(arch string) (string, error) {
	if arch == "" {
		arch = "amd64"
	}
	p, err := s.binaryPath(arch)
	if err != nil {
		return "", err
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	key := p + "|" + st.ModTime().String()
	s.shaMu.Lock()
	defer s.shaMu.Unlock()
	if v, ok := s.shaCache[key]; ok {
		return v, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	v := hex.EncodeToString(sum[:])
	s.shaCache[key] = v
	return v, nil
}
