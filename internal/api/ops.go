package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"mirage/internal/store"
)

// ---------- фоновые задачи ----------

// jobs — раз в 5 минут: ежемесячный сброс трафика, напоминания об окончании, ежедневный бэкап.
func (s *Server) jobs() {
	for {
		s.monthlyReset(time.Now().UTC())
		s.expiryReminders(time.Now().UTC())
		if err := s.dailyBackup(time.Now().UTC()); err != nil {
			log.Printf("бэкап: %v", err)
		}
		time.Sleep(5 * time.Minute)
	}
}

// resetMoment — момент сброса в текущем месяце.
func resetMoment(now time.Time, day int) time.Time {
	return time.Date(now.Year(), now.Month(), day, 0, 0, 0, 0, time.UTC)
}

func (s *Server) monthlyReset(now time.Time) {
	_ = s.st.Update(func(db *store.DB) error {
		for _, u := range db.Users {
			if u.ResetDay <= 0 {
				continue
			}
			if u.LastReset == nil { // отсчёт начинается сейчас, без внезапного обнуления
				t := now
				u.LastReset = &t
				continue
			}
			m := resetMoment(now, u.ResetDay)
			if now.Before(m) || (u.LastReset != nil && !u.LastReset.Before(m)) {
				continue
			}
			was := u.OverLimit()
			u.UsedUp, u.UsedDown = 0, 0
			t := now
			u.LastReset = &t
			if was {
				db.AddEvent("info", "Ежемесячный сброс: «"+u.Name+"» снова активен")
			}
		}
		return nil
	})
}

func (s *Server) expiryReminders(now time.Time) {
	type msg struct {
		chat int64
		text string
	}
	var out []msg
	_ = s.st.Update(func(db *store.DB) error {
		if !db.Settings.Telegram.UserBot || db.Settings.Telegram.BotToken == "" {
			return nil
		}
		for _, u := range db.Users {
			if u.TelegramID == 0 || u.ExpiresAt == nil || u.NotifiedExp || !u.Enabled {
				continue
			}
			left := u.ExpiresAt.Sub(now)
			if left > 0 && left < 72*time.Hour {
				u.NotifiedExp = true
				out = append(out, msg{u.TelegramID, fmt.Sprintf("⏳ Подписка «%s» заканчивается %s. Напишите администратору, чтобы продлить.",
					htmlEsc(u.Name), u.ExpiresAt.In(msk).Format("02.01 в 15:04"))})
			}
		}
		return nil
	})
	for _, m := range out {
		s.tg.send(m.chat, m.text)
	}
}

var msk = time.FixedZone("MSK", 3*3600)

// ---------- бэкапы ----------

var backupRe = regexp.MustCompile(`^mirage-\d{8}-\d{6}\.json$`)

func (s *Server) backupDir() string { return filepath.Join(s.dataDir, "backups") }

func (s *Server) makeBackup(now time.Time) (string, error) {
	b, err := s.st.Snapshot()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(s.backupDir(), 0o700); err != nil {
		return "", err
	}
	name := "mirage-" + now.Format("20060102-150405") + ".json"
	if err := os.WriteFile(filepath.Join(s.backupDir(), name), b, 0o600); err != nil {
		return "", err
	}
	s.pruneBackups()
	return name, nil
}

func (s *Server) backupNames() []string {
	ents, _ := os.ReadDir(s.backupDir())
	var names []string
	for _, e := range ents {
		if backupRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	return names
}

func (s *Server) pruneBackups() {
	keep := 14
	s.st.Read(func(db *store.DB) {
		if db.Settings.BackupKeep > 0 {
			keep = db.Settings.BackupKeep
		}
	})
	names := s.backupNames()
	for i := keep; i < len(names); i++ {
		_ = os.Remove(filepath.Join(s.backupDir(), names[i]))
	}
}

func (s *Server) dailyBackup(now time.Time) error {
	names := s.backupNames()
	if len(names) > 0 && strings.HasPrefix(names[0], "mirage-"+now.Format("20060102")) {
		return nil
	}
	_, err := s.makeBackup(now)
	return err
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Name string    `json:"name"`
		Size int64     `json:"size"`
		At   time.Time `json:"at"`
	}
	out := []item{}
	for _, n := range s.backupNames() {
		st, err := os.Stat(filepath.Join(s.backupDir(), n))
		if err == nil {
			out = append(out, item{n, st.Size(), st.ModTime()})
		}
	}
	writeJSON(w, out)
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	name, err := s.makeBackup(time.Now().UTC())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = s.st.Update(func(db *store.DB) error { db.AddAudit("info", actor(r), "Создан бэкап "+name); return nil })
	writeJSON(w, map[string]string{"name": name})
}

func (s *Server) downloadBackup(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !backupRe.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	_ = s.st.Update(func(db *store.DB) error { db.AddAudit("warn", actor(r), "Скачан бэкап "+name); return nil })
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Type", "application/json")
	http.ServeFile(w, r, filepath.Join(s.backupDir(), name))
}

// restoreBackup принимает JSON базы (содержимое бэкапа). Перед заменой делается бэкап текущего состояния.
func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<20))
	if err != nil {
		writeErr(w, 400, "файл слишком большой")
		return
	}
	var probe store.DB
	if err := json.Unmarshal(b, &probe); err != nil {
		writeErr(w, 400, "это не бэкап Mirage: "+err.Error())
		return
	}
	if len(probe.Settings.Admins) == 0 && probe.Settings.AdminPassHash == "" {
		writeErr(w, 400, "в бэкапе нет администраторов — восстановление заблокировано")
		return
	}
	if probe.Settings.BasePath != s.basePath() {
		writeErr(w, 400, errors.New("путь панели в бэкапе другой: восстановите через CLI (mirage restore) и перезапустите").Error())
		return
	}
	prev, err := s.makeBackup(time.Now().UTC())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.st.Replace(b); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, _, _, _ = Bootstrap(s.st) // миграции схемы для старых бэкапов
	who := actor(r)
	_ = s.st.Update(func(db *store.DB) error {
		db.AddAudit("warn", who, "База восстановлена из бэкапа (предыдущее состояние: "+prev+")")
		return nil
	})
	writeJSON(w, map[string]string{"ok": "true", "previous": prev})
}

// ---------- Prometheus ----------

func promEsc(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	var tok string
	s.st.Read(func(db *store.DB) { tok = db.Settings.MetricsToken })
	got := bearer(r)
	if got == "" {
		got = r.URL.Query().Get("token")
	}
	if tok == "" || got != tok {
		decoy(w, r)
		return
	}
	var b strings.Builder
	line := func(name, labels string, v any) { fmt.Fprintf(&b, "%s{%s} %v\n", name, labels, v) }
	b.WriteString("# HELP mirage_node_up Нода на связи (heartbeat < 60 с)\n# TYPE mirage_node_up gauge\n")
	s.st.Read(func(db *store.DB) {
		now := time.Now()
		active := 0
		for _, n := range db.Nodes {
			l := fmt.Sprintf(`node="%s",country="%s"`, promEsc(n.Name), promEsc(n.Country))
			up := 0
			if online(n) {
				up = 1
			}
			line("mirage_node_up", l, up)
			line("mirage_node_singbox_up", l, map[bool]int{true: 1, false: 0}[n.Status.SingBoxUp && up == 1])
			line("mirage_node_connections", l, n.Status.Connections)
			line("mirage_node_load1", l, n.Status.Load1)
			line("mirage_node_memory_used_percent", l, n.Status.MemUsedPct)
			line("mirage_node_rx_bytes_total", l, n.Status.RxBytes)
			line("mirage_node_tx_bytes_total", l, n.Status.TxBytes)
		}
		for _, u := range db.Users {
			if u.Active(now) {
				active++
			}
			l := fmt.Sprintf(`user="%s"`, promEsc(u.Name))
			line("mirage_user_up_bytes", l, u.UsedUp)
			line("mirage_user_down_bytes", l, u.UsedDown)
			if u.TrafficLimit > 0 {
				line("mirage_user_limit_bytes", l, u.TrafficLimit)
			}
		}
		line("mirage_users_active", "", active)
		line("mirage_users_total", "", len(db.Users))
		for _, res := range db.Results {
			n := db.Node(res.NodeID)
			var p *store.Probe
			for _, x := range db.Probes {
				if x.ID == res.ProbeID {
					p = x
				}
			}
			if n == nil || p == nil {
				continue
			}
			l := fmt.Sprintf(`probe="%s",node="%s",transport="%s"`, promEsc(p.Name), promEsc(n.Name), res.Transport)
			line("mirage_probe_ok", l, map[bool]int{true: 1, false: 0}[res.OK])
			line("mirage_probe_latency_ms", l, res.LatencyMs)
		}
	})
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
}

// ---------- фид для tspu-globe ----------

// FeedItem — обезличенный результат пробы: без IP и имён нод.
type FeedItem struct {
	ProbeLocation string    `json:"probeLocation"`
	NodeCountry   string    `json:"nodeCountry"`
	Transport     string    `json:"transport"`
	OK            bool      `json:"ok"`
	Verdict       string    `json:"verdict"`
	LatencyMs     int64     `json:"latencyMs"`
	At            time.Time `json:"at"`
}

func (s *Server) feed(w http.ResponseWriter, r *http.Request) {
	var tok string
	s.st.Read(func(db *store.DB) { tok = db.Settings.FeedToken })
	if tok == "" || r.URL.Query().Get("token") != tok {
		decoy(w, r)
		return
	}
	out := []FeedItem{}
	s.st.Read(func(db *store.DB) {
		loc := map[string]string{}
		for _, p := range db.Probes {
			loc[p.ID] = p.Location
		}
		for _, res := range db.Results {
			n := db.Node(res.NodeID)
			if n == nil || time.Since(res.At) > 24*time.Hour {
				continue
			}
			out = append(out, FeedItem{loc[res.ProbeID], n.Country, res.Transport, res.OK, res.Verdict, res.LatencyMs, res.At})
		}
	})
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "max-age=60")
	writeJSON(w, map[string]any{"generated": time.Now().UTC(), "items": out})
}
