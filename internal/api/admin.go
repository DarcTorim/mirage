package api

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"mirage/internal/keys"
	"mirage/internal/singbox"
	"mirage/internal/store"
)

func runtimeArch() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	return runtime.GOARCH
}

// ---------- вход ----------

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limiter.allow(ip) {
		writeErr(w, http.StatusTooManyRequests, "слишком много попыток, подождите 15 минут")
		return
	}
	var req struct{ User, Password, Code string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var adm store.Admin
	var found bool
	s.st.Read(func(db *store.DB) {
		if a := db.Admin(req.User); a != nil {
			adm, found = *a, true
		}
	})
	if !found || !keys.CheckPassword(adm.PassHash, req.Password) {
		s.limiter.fail(ip)
		time.Sleep(400 * time.Millisecond)
		_ = s.st.Update(func(db *store.DB) error {
			db.AddAudit("warn", req.User+"@"+ip, "Неудачный вход")
			return nil
		})
		writeErr(w, http.StatusUnauthorized, "неверный логин или пароль")
		return
	}
	if adm.TOTPEnabled {
		if req.Code == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"введите код из приложения-аутентификатора","need2fa":true}`))
			return
		}
		if !keys.TOTPVerify(adm.TOTPSecret, req.Code, time.Now()) {
			s.limiter.fail(ip)
			writeErr(w, http.StatusUnauthorized, "неверный код 2FA")
			return
		}
	}
	_ = s.st.Update(func(db *store.DB) error {
		if a := db.Admin(adm.Name); a != nil {
			now := time.Now().UTC()
			a.LastLogin = &now
		}
		db.AddAudit("info", adm.Name+"@"+ip, "Вход в панель")
		return nil
	})
	s.setSession(w, r, adm.Name)
	writeJSON(w, map[string]string{"user": adm.Name})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: s.basePath(), MaxAge: -1})
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	a := sessionAdmin(r)
	var https bool
	var panelURL string
	s.st.Read(func(db *store.DB) { panelURL = db.Settings.PanelURL })
	https = isHTTPS(r) || strings.HasPrefix(panelURL, "https://")
	writeJSON(w, map[string]any{"user": a.Name, "role": a.Role, "totp": a.TOTPEnabled, "version": Version, "https": https})
}

// ---------- обзор ----------

type nodeView struct {
	*store.Node
	Online     bool   `json:"online"`
	InstallCmd string `json:"installCmd"`
	Users      int    `json:"users"`
	Health     string `json:"health"` // ok | degraded | blocked | unknown
}

func online(n *store.Node) bool { return time.Since(n.Status.LastSeen) < 60*time.Second }

func (s *Server) nodeHealth(db *store.DB, n *store.Node) string {
	var seen, bad int
	for _, res := range db.Results {
		if res.NodeID != n.ID || time.Since(res.At) > time.Hour {
			continue
		}
		seen++
		if !res.OK {
			bad++
		}
	}
	switch {
	case seen == 0:
		return "unknown"
	case bad == 0:
		return "ok"
	case bad == seen:
		return "blocked"
	}
	return "degraded"
}

func (s *Server) viewNode(db *store.DB, base string, n *store.Node) nodeView {
	cnt := 0
	now := time.Now()
	for _, u := range db.Users {
		if u.Active(now) && u.Allowed(n.ID) {
			cnt++
		}
	}
	nc := *n
	nc.Reality.PrivateKey, nc.ClashSecret = "", ""
	return nodeView{
		Node: &nc, Online: online(n), Users: cnt, Health: s.nodeHealth(db, n),
		InstallCmd: fmt.Sprintf("curl -fsSL %s/i/node/%s | sudo bash", base, n.Token),
	}
}

type topUser struct {
	Name  string `json:"name"`
	Used  uint64 `json:"used"`
	Limit uint64 `json:"limit"`
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	type out struct {
		Nodes, NodesOnline, Users, UsersActive, Probes, Connections int
		RxRate, TxRate                                              float64
		RxTotal, TxTotal                                            uint64
		Events                                                      []store.Event
		NodeList                                                    []nodeView
		Version                                                     string
		Hist                                                        []store.TrafficPoint
		TopUsers                                                    []topUser
	}
	var o out
	s.st.Read(func(db *store.DB) {
		now := time.Now()
		o.Nodes, o.Users, o.Probes = len(db.Nodes), len(db.Users), len(db.Probes)
		for _, n := range db.Nodes {
			v := s.viewNode(db, base, n)
			o.NodeList = append(o.NodeList, v)
			if v.Online {
				o.NodesOnline++
				o.Connections += n.Status.Connections
				o.RxRate += n.Status.RxRate
				o.TxRate += n.Status.TxRate
			}
			o.RxTotal += n.Status.RxBytes
			o.TxTotal += n.Status.TxBytes
		}
		for _, u := range db.Users {
			if u.Active(now) {
				o.UsersActive++
			}
		}
		for _, u := range db.Users {
			if u.Used() > 0 {
				o.TopUsers = append(o.TopUsers, topUser{u.Name, u.Used(), u.TrafficLimit})
			}
		}
		sort.Slice(o.TopUsers, func(i, j int) bool { return o.TopUsers[i].Used > o.TopUsers[j].Used })
		if len(o.TopUsers) > 8 {
			o.TopUsers = o.TopUsers[:8]
		}
		ev := db.Events
		if len(ev) > 30 {
			ev = ev[len(ev)-30:]
		}
		o.Events = slices.Clone(ev)
		slices.Reverse(o.Events)
	})
	o.Version = Version
	stripNodes(r, o.NodeList)
	s.st.Read(func(db *store.DB) { o.Hist = append([]store.TrafficPoint(nil), db.Hist...) })
	writeJSON(w, o)
}

// ---------- ноды ----------

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	var out []nodeView
	s.st.Read(func(db *store.DB) {
		for _, n := range db.Nodes {
			out = append(out, s.viewNode(db, base, n))
		}
	})
	if out == nil {
		out = []nodeView{}
	}
	stripNodes(r, out)
	writeJSON(w, out)
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-:\[\]]{1,253}$`)

func (s *Server) createNode(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	var req struct{ Name, Address, Country string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Address = strings.Trim(strings.TrimSpace(req.Address), "[]")
	if req.Name == "" || !hostRe.MatchString(req.Address) {
		writeErr(w, http.StatusBadRequest, "нужны имя и корректный адрес (IP или домен)")
		return
	}
	n, err := singbox.DefaultNode(req.Name, req.Address)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	n.Country = strings.ToUpper(strings.TrimSpace(req.Country))
	var v nodeView
	_ = s.st.Update(func(db *store.DB) error {
		db.Nodes = append(db.Nodes, n)
		db.AddAudit("info", actor(r), "Добавлена нода «"+n.Name+"»")
		v = s.viewNode(db, base, n)
		return nil
	})
	writeJSON(w, v)
}

func validateNode(n *store.Node) error {
	if strings.TrimSpace(n.Name) == "" || !hostRe.MatchString(n.Address) {
		return errors.New("некорректное имя или адрес")
	}
	tcp, udp := map[int]string{}, map[int]string{}
	check := func(m map[int]string, on bool, port int, name string) error {
		if !on {
			return nil
		}
		if port < 1 || port > 65535 {
			return fmt.Errorf("%s: неверный порт %d", name, port)
		}
		if other, ok := m[port]; ok {
			return fmt.Errorf("порт %d занят: %s и %s", port, other, name)
		}
		m[port] = name
		return nil
	}
	for _, err := range []error{
		check(tcp, n.Reality.Enabled, n.Reality.Port, "Reality"),
		check(tcp, n.AnyTLS.Enabled, n.AnyTLS.Port, "AnyTLS"),
		check(tcp, n.CDN.Enabled, n.CDN.Port, "CDN"),
		check(udp, n.Hysteria2.Enabled, n.Hysteria2.Port, "Hysteria2"),
		check(udp, n.TUIC.Enabled, n.TUIC.Port, "TUIC"),
	} {
		if err != nil {
			return err
		}
	}
	if n.Reality.Enabled && !hostRe.MatchString(n.Reality.SNI) {
		return errors.New("Reality: укажите SNI-маску")
	}
	if n.CDN.Enabled && (n.CDN.Domain == "" || !strings.HasPrefix(n.CDN.Path, "/")) {
		return errors.New("CDN: нужны домен и путь, начинающийся с /")
	}
	return nil
}

func (s *Server) updateNode(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	id := r.PathValue("id")
	var in store.Node
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var v nodeView
	err := s.st.Update(func(db *store.DB) error {
		n := db.Node(id)
		if n == nil {
			return errNotFound
		}
		upd := *n
		upd.Name, upd.Address, upd.Country, upd.Enabled = strings.TrimSpace(in.Name), strings.Trim(in.Address, "[] "), strings.ToUpper(in.Country), in.Enabled
		// ключи, токены и статус клиент изменить не может
		rk := upd.Reality
		upd.Reality = in.Reality
		upd.Reality.PrivateKey, upd.Reality.PublicKey, upd.Reality.ShortIDs = rk.PrivateKey, rk.PublicKey, rk.ShortIDs
		upd.Reality.SNIPool = cleanList(in.Reality.SNIPool)
		upd.Hysteria2 = in.Hysteria2
		if upd.Hysteria2.ObfsPass == "" {
			upd.Hysteria2.ObfsPass = keys.Password(20)
		}
		upd.TUIC, upd.AnyTLS, upd.CDN = in.TUIC, in.AnyTLS, in.CDN
		upd.TLSDomain = strings.ToLower(strings.TrimSpace(in.TLSDomain))
		if upd.TLSDomain != "" && (!hostRe.MatchString(upd.TLSDomain) || !strings.Contains(upd.TLSDomain, ".")) {
			return errors.New("домен ноды указан неверно")
		}
		if err := validateNode(&upd); err != nil {
			return err
		}
		*n = upd
		db.AddAudit("info", actor(r), "Изменена нода «"+n.Name+"»")
		v = s.viewNode(db, base, n)
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, v)
}

func cleanList(in []string) []string {
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && hostRe.MatchString(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

var errNotFound = errors.New("не найдено")

func writeStoreErr(w http.ResponseWriter, err error) {
	if errors.Is(err, errNotFound) {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.st.Update(func(db *store.DB) error {
		i := slices.IndexFunc(db.Nodes, func(n *store.Node) bool { return n.ID == id })
		if i < 0 {
			return errNotFound
		}
		db.AddAudit("warn", actor(r), "Удалена нода «"+db.Nodes[i].Name+"»")
		db.Nodes = slices.Delete(db.Nodes, i, i+1)
		for k, res := range db.Results {
			if res.NodeID == id {
				delete(db.Results, k)
			}
		}
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) rotateKeys(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.st.Update(func(db *store.DB) error {
		n := db.Node(id)
		if n == nil {
			return errNotFound
		}
		priv, pub, err := keys.X25519()
		if err != nil {
			return err
		}
		n.Reality.PrivateKey, n.Reality.PublicKey = priv, pub
		n.Reality.ShortIDs = []string{keys.Hex(4), keys.Hex(8)}
		n.Hysteria2.ObfsPass = keys.Password(20)
		n.CDN.Path = "/" + keys.Hex(8)
		db.AddAudit("warn", actor(r), "Перевыпущены ключи ноды «"+n.Name+"»: клиентам нужно обновить подписку")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// rotateSNI переключает маску на следующую из пула. Вызывать под write-lock.
func rotateSNI(db *store.DB, n *store.Node, reason string) bool {
	pool := n.Reality.SNIPool
	if len(pool) == 0 {
		return false
	}
	i := slices.Index(pool, n.Reality.SNI)
	next := pool[(i+1)%len(pool)]
	if next == n.Reality.SNI {
		return false
	}
	db.AddEvent("warn", fmt.Sprintf("Нода «%s»: маска %s → %s (%s)", n.Name, n.Reality.SNI, next, reason))
	n.Reality.SNI = next
	return true
}

func (s *Server) rotateSNIHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var sni string
	err := s.st.Update(func(db *store.DB) error {
		n := db.Node(id)
		if n == nil {
			return errNotFound
		}
		if !rotateSNI(db, n, "вручную") {
			return errors.New("пул масок пуст или в нём одна маска")
		}
		sni = n.Reality.SNI
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]string{"sni": sni})
}

func (s *Server) nodeConfigPreview(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body []byte
	s.st.Read(func(db *store.DB) {
		if n := db.Node(id); n != nil {
			body, _ = singbox.Marshal(singbox.ServerConfig(n, db.Users, db.Settings))
		}
	})
	if body == nil {
		writeErr(w, 404, "не найдено")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// ---------- пользователи ----------

type userView struct {
	*store.User
	SubURL    string `json:"subUrl"`
	Active    bool   `json:"active"`
	OverLimit bool   `json:"overLimit"`
	TGLink    string `json:"tgLink,omitempty"`
}

// botName — имя бота для ссылок привязки. Вызывать ВНЕ блокировок хранилища.
func (s *Server) botName() string {
	var bot string
	s.st.Read(func(db *store.DB) {
		if db.Settings.Telegram.UserBot {
			bot = db.Settings.Telegram.BotName
		}
	})
	return bot
}

func (s *Server) viewUser(base, bot string, u *store.User) userView {
	tg := ""
	if bot != "" && u.LinkCode != "" {
		tg = "https://t.me/" + bot + "?start=" + u.LinkCode
	}
	return userView{User: u, SubURL: base + "/s/" + u.SubToken, OverLimit: u.OverLimit(), TGLink: tg, Active: u.Active(time.Now())}
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	bot := s.botName()
	out := []userView{}
	s.st.Read(func(db *store.DB) {
		for _, u := range db.Users {
			out = append(out, s.viewUser(base, bot, u))
		}
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	writeJSON(w, out)
}

var nameRe = regexp.MustCompile(`^[\p{L}\p{N}_.\-]{1,40}$`)

type userReq struct {
	Name      string     `json:"name"`
	Enabled   *bool      `json:"enabled"`
	ExpiresAt *time.Time `json:"expiresAt"`
	Days      int        `json:"days"`
	NodeIDs   []string   `json:"nodeIds"`
	Note      string     `json:"note"`
	LimitGB   *float64   `json:"limitGb"`  // nil — не менять, 0 — без лимита
	ResetDay  *int       `json:"resetDay"` // nil — не менять
}

func applyTraffic(u *store.User, req userReq) error {
	if req.LimitGB != nil {
		if *req.LimitGB < 0 || *req.LimitGB > 1e6 {
			return errors.New("лимит: от 0 до 1 000 000 ГБ")
		}
		u.TrafficLimit = uint64(*req.LimitGB * (1 << 30))
	}
	if req.ResetDay != nil {
		if *req.ResetDay < 0 || *req.ResetDay > 28 {
			return errors.New("день сброса: 1–28 или 0")
		}
		u.ResetDay = *req.ResetDay
		if u.ResetDay > 0 && u.LastReset == nil {
			now := time.Now().UTC()
			u.LastReset = &now // отсчёт с момента включения, без немедленного сброса
		}
	}
	return nil
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	bot := s.botName()
	var req userReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !nameRe.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "имя: буквы, цифры, «_.-», до 40 символов")
		return
	}
	u := &store.User{
		ID: keys.Hex(6), Name: req.Name, UUID: keys.UUID(), Password: keys.Password(24),
		SubToken: keys.Token(18), Enabled: true, NodeIDs: req.NodeIDs, Note: req.Note,
		CreatedAt: time.Now().UTC(), LinkCode: keys.Hex(6),
	}
	if err := applyTraffic(u, req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Days > 0 {
		t := time.Now().Add(time.Duration(req.Days) * 24 * time.Hour).UTC()
		u.ExpiresAt = &t
	} else if req.ExpiresAt != nil {
		u.ExpiresAt = req.ExpiresAt
	}
	err := s.st.Update(func(db *store.DB) error {
		for _, x := range db.Users {
			if strings.EqualFold(x.Name, u.Name) {
				return errors.New("пользователь с таким именем уже есть")
			}
		}
		db.Users = append(db.Users, u)
		db.AddAudit("info", actor(r), "Добавлен пользователь «"+u.Name+"»")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, s.viewUser(base, bot, u))
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	bot := s.botName()
	id := r.PathValue("id")
	var req userReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var v userView
	err := s.st.Update(func(db *store.DB) error {
		u := db.User(id)
		if u == nil {
			return errNotFound
		}
		if req.Name != "" && req.Name != u.Name {
			if !nameRe.MatchString(req.Name) {
				return errors.New("недопустимое имя")
			}
			for _, x := range db.Users {
				if x.ID != u.ID && strings.EqualFold(x.Name, req.Name) {
					return errors.New("имя занято")
				}
			}
			u.Name = req.Name
		}
		if req.Enabled != nil {
			u.Enabled = *req.Enabled
		}
		if req.Days > 0 {
			base := time.Now()
			if u.ExpiresAt != nil && u.ExpiresAt.After(base) {
				base = *u.ExpiresAt
			}
			t := base.Add(time.Duration(req.Days) * 24 * time.Hour).UTC()
			u.ExpiresAt = &t
			u.NotifiedExp = false
		} else if req.Days < 0 {
			u.ExpiresAt = nil // бессрочно
		} else if req.ExpiresAt != nil {
			u.ExpiresAt = req.ExpiresAt
		}
		if req.NodeIDs != nil {
			u.NodeIDs = req.NodeIDs
		}
		u.Note = req.Note
		if err := applyTraffic(u, req); err != nil {
			return err
		}
		v = s.viewUser(base, bot, u)
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, v)
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.st.Update(func(db *store.DB) error {
		i := slices.IndexFunc(db.Users, func(u *store.User) bool { return u.ID == id })
		if i < 0 {
			return errNotFound
		}
		db.AddAudit("warn", actor(r), "Удалён пользователь «"+db.Users[i].Name+"»")
		db.Users = slices.Delete(db.Users, i, i+1)
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// resetUser перевыпускает UUID, пароль и ссылку подписки (если ссылка утекла).
func (s *Server) resetUser(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	bot := s.botName()
	id := r.PathValue("id")
	var v userView
	err := s.st.Update(func(db *store.DB) error {
		u := db.User(id)
		if u == nil {
			return errNotFound
		}
		u.UUID, u.Password, u.SubToken = keys.UUID(), keys.Password(24), keys.Token(18)
		db.AddAudit("warn", actor(r), "Перевыпущены ключи пользователя «"+u.Name+"»")
		v = s.viewUser(base, bot, u)
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, v)
}

// ---------- пробы ----------

type probeView struct {
	*store.Probe
	Online     bool                 `json:"online"`
	InstallCmd string               `json:"installCmd"`
	Results    []*store.ProbeResult `json:"results"`
}

func (s *Server) listProbes(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	out := []probeView{}
	s.st.Read(func(db *store.DB) {
		for _, p := range db.Probes {
			v := probeView{Probe: p, Online: time.Since(p.LastSeen) < 15*time.Minute,
				InstallCmd: fmt.Sprintf("curl -fsSL %s/i/probe/%s | sudo bash", base, p.Token),
				Results:    []*store.ProbeResult{}}
			for _, res := range db.Results {
				if res.ProbeID == p.ID {
					v.Results = append(v.Results, res)
				}
			}
			sort.Slice(v.Results, func(i, j int) bool {
				return v.Results[i].NodeID+v.Results[i].Transport < v.Results[j].NodeID+v.Results[j].Transport
			})
			if sessionAdmin(r).Role != "admin" {
				v.InstallCmd = ""
				pc := *p
				pc.Token = ""
				v.Probe = &pc
			}
			out = append(out, v)
		}
	})
	writeJSON(w, out)
}

func (s *Server) createProbe(w http.ResponseWriter, r *http.Request) {
	base := s.panelURL(r)
	var req struct{ Name, Location string }
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "нужно имя пробы")
		return
	}
	p := &store.Probe{ID: keys.Hex(6), Name: strings.TrimSpace(req.Name), Location: req.Location, Token: keys.Token(24)}
	_ = s.st.Update(func(db *store.DB) error {
		db.Probes = append(db.Probes, p)
		db.AddAudit("info", actor(r), "Добавлена проба «"+p.Name+"»")
		return nil
	})
	writeJSON(w, probeView{Probe: p, InstallCmd: fmt.Sprintf("curl -fsSL %s/i/probe/%s | sudo bash", base, p.Token)})
}

func (s *Server) deleteProbe(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.st.Update(func(db *store.DB) error {
		i := slices.IndexFunc(db.Probes, func(p *store.Probe) bool { return p.ID == id })
		if i < 0 {
			return errNotFound
		}
		db.Probes = slices.Delete(db.Probes, i, i+1)
		for k, res := range db.Results {
			if res.ProbeID == id {
				delete(db.Results, k)
			}
		}
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- настройки ----------

// settingsView — настройки без секретов.
func settingsView(st store.Settings) store.Settings {
	st.AdminPassHash, st.SessionSecret, st.Admins = "", "", nil
	if st.CFToken != "" {
		st.CFToken = "••••" + st.CFToken[max(0, len(st.CFToken)-4):]
	}
	if st.Telegram.BotToken != "" {
		st.Telegram.BotToken = "••••" + st.Telegram.BotToken[max(0, len(st.Telegram.BotToken)-4):]
	}
	return st
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	var st store.Settings
	s.st.Read(func(db *store.DB) { st = db.Settings })
	writeJSON(w, map[string]any{"settings": settingsView(st), "sniPool": singbox.DefaultSNIPool, "detectedUrl": s.panelURL(r)})
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var in store.Settings
	if err := readJSON(r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	masked := func(v string) bool { return strings.HasPrefix(v, "••••") }
	_ = s.st.Update(func(db *store.DB) error {
		st := &db.Settings
		st.PanelURL = strings.TrimSuffix(strings.TrimSpace(in.PanelURL), "/")
		st.SubTitle = strings.TrimSpace(in.SubTitle)
		st.SplitRU, st.BlockAds = in.SplitRU, in.BlockAds
		if v := strings.TrimPrefix(strings.TrimSpace(in.SingBoxVer), "v"); v != "" {
			st.SingBoxVer = v
		}
		var mirrors []string
		for _, m := range in.MirrorURLs {
			if m = strings.TrimSuffix(strings.TrimSpace(m), "/"); strings.HasPrefix(m, "http") {
				mirrors = append(mirrors, m)
			}
		}
		st.MirrorURLs = mirrors
		st.RequireHTTPS, st.AutoUpdate = in.RequireHTTPS, in.AutoUpdate
		st.ACMEEmail = strings.TrimSpace(in.ACMEEmail)
		if !masked(in.CFToken) {
			st.CFToken = strings.TrimSpace(in.CFToken)
		}
		if in.BackupKeep > 0 {
			st.BackupKeep = min(in.BackupKeep, 365)
		}
		tg := in.Telegram
		if masked(tg.BotToken) {
			tg.BotToken = st.Telegram.BotToken
		}
		if tg.BotToken != st.Telegram.BotToken {
			tg.BotName = ""
		} else {
			tg.BotName = st.Telegram.BotName
		}
		st.Telegram = tg
		db.AddAudit("info", actor(r), "Изменены настройки")
		return nil
	})
	s.getSettings(w, r)
}

// rotateToken — новые токены метрик и фида.
func (s *Server) rotateToken(w http.ResponseWriter, r *http.Request) {
	which := r.PathValue("which")
	var tok string
	err := s.st.Update(func(db *store.DB) error {
		tok = keys.Token(24)
		switch which {
		case "metrics":
			db.Settings.MetricsToken = tok
		case "feed":
			db.Settings.FeedToken = tok
		default:
			return errNotFound
		}
		db.AddAudit("warn", actor(r), "Выпущен новый токен: "+which)
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]string{"token": tok})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	var req struct{ Current, New string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.New) < 10 {
		writeErr(w, http.StatusBadRequest, "новый пароль — минимум 10 символов")
		return
	}
	me := sessionAdmin(r).Name
	err := s.st.Update(func(db *store.DB) error {
		a := db.Admin(me)
		if a == nil || !keys.CheckPassword(a.PassHash, req.Current) {
			return errors.New("текущий пароль неверен")
		}
		a.PassHash = keys.HashPassword(req.New) // старые сессии этого админа перестают быть валидными
		db.AddAudit("warn", actor(r), "Изменён пароль")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	s.setSession(w, r, me)
	writeJSON(w, map[string]bool{"ok": true})
}

// resetTraffic обнуляет счётчик трафика пользователя.
func (s *Server) resetTraffic(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.st.Update(func(db *store.DB) error {
		u := db.User(id)
		if u == nil {
			return errNotFound
		}
		now := time.Now().UTC()
		u.UsedUp, u.UsedDown, u.LastReset = 0, 0, &now
		db.AddAudit("info", actor(r), "Сброшен трафик «"+u.Name+"»")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// stripForViewer прячет секреты от роли «наблюдатель».
func stripNodes(r *http.Request, nodes []nodeView) {
	if sessionAdmin(r).Role == "admin" {
		return
	}
	for i := range nodes {
		nodes[i].Token, nodes[i].InstallCmd = "", ""
	}
}
