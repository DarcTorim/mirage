package api

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/template"
	"time"

	"mirage/internal/sign"
	"mirage/internal/singbox"
	"mirage/internal/store"
	"mirage/internal/sub"
)

// ---------- подписка ----------

func (s *Server) subscription(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	ip := clientIP(r)
	if !s.subLimit.allow(ip) {
		decoy(w, r) // перебор ссылок: отвечаем как обычный сервер
		return
	}
	format := sub.DetectFormat(r.UserAgent(), r.URL.Query().Get("format"))
	if r.URL.Query().Get("format") == "info" {
		format = "info"
	}
	var (
		u     store.User
		eps   []sub.Endpoint
		st    store.Settings
		found bool
	)
	s.st.UpdateNoSave(func(db *store.DB) {
		p := db.UserBySub(tok)
		if p == nil {
			return
		}
		found = true
		if format != "html" && format != "info" {
			now := time.Now().UTC()
			p.LastSub = &now
		}
		u, st = *p, db.Settings
		if p.Active(time.Now()) {
			// копии нод, чтобы не держать лок во время сериализации
			for _, ep := range sub.Endpoints(p, db.Nodes, db.Settings) {
				nc := *ep.Node
				ep.Node = &nc
				eps = append(eps, ep)
			}
		}
	})
	if !found {
		s.subLimit.fail(ip)
		decoy(w, r)
		return
	}
	title := st.SubTitle
	if title == "" {
		title = "Mirage"
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Profile-Title", "base64:"+base64.StdEncoding.EncodeToString([]byte(title)))
	h.Set("Profile-Update-Interval", "6")
	h.Set("Subscription-Userinfo", sub.UserInfoHeader(&u))
	h.Set("Profile-Web-Page-Url", s.panelURL(r)+"/s/"+tok)

	switch format {
	case "html":
		s.serveFile(w, r, "sub.html")
	case "info":
		type link struct{ Name, Transport, URL string }
		var links []link
		for _, ep := range eps {
			links = append(links, link{ep.Name, ep.Transport, sub.Link(ep, &u)})
		}
		base := s.panelURL(r) + "/s/" + tok
		var mirrors []string
		for _, m := range st.MirrorURLs {
			mirrors = append(mirrors, m+"/s/"+tok)
		}
		tgLink := ""
		if st.Telegram.UserBot && st.Telegram.BotName != "" && u.LinkCode != "" {
			tgLink = "https://t.me/" + st.Telegram.BotName + "?start=" + u.LinkCode
		}
		writeJSON(w, map[string]any{
			"title": title, "user": u.Name, "active": u.Active(time.Now()), "expires": sub.Expiry(&u),
			"used": u.Used(), "limit": u.TrafficLimit, "overLimit": u.OverLimit(),
			"mirrors": mirrors, "telegram": tgLink,
			"links": links,
			"urls": map[string]string{
				"auto": base, "links": base + "?format=links", "singbox": base + "?format=singbox", "clash": base + "?format=clash",
			},
		})
	case "singbox":
		h.Set("Content-Type", "application/json; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="mirage.json"`)
		_, _ = w.Write(sub.SingBox(&u, eps, st))
	case "clash":
		h.Set("Content-Type", "text/yaml; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="mirage.yaml"`)
		_, _ = w.Write(sub.Mihomo(&u, eps, st))
	default:
		h.Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(sub.Base64(&u, eps)))
	}
}

// ---------- установка ----------

func (s *Server) installNode(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	var ok bool
	var ver string
	s.st.Read(func(db *store.DB) { ok = db.NodeByToken(tok) != nil; ver = db.Settings.SingBoxVer })
	if !ok {
		decoy(w, r)
		return
	}
	s.renderScript(w, nodeScript, map[string]string{"Panel": s.panelURL(r), "Token": tok, "SingBox": ver})
}

func (s *Server) installProbe(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	var ok bool
	s.st.Read(func(db *store.DB) { ok = db.ProbeByToken(tok) != nil })
	if !ok {
		decoy(w, r)
		return
	}
	s.renderScript(w, probeScript, map[string]string{"Panel": s.panelURL(r), "Token": tok})
}

func (s *Server) renderScript(w http.ResponseWriter, tpl *template.Template, data map[string]string) {
	for k, v := range data {
		if strings.ContainsAny(v, "\"'`$\\\n") {
			http.Error(w, "bad "+k, 400)
			return
		}
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_ = tpl.Execute(w, data)
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	f := r.PathValue("file")
	arch, ok := strings.CutPrefix(f, "mirage-linux-")
	if !ok || (arch != "amd64" && arch != "arm64") {
		http.NotFound(w, r)
		return
	}
	p, err := s.binaryPath(arch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	fh, err := os.Open(p)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer fh.Close()
	st, _ := fh.Stat()
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, f, st.ModTime(), fh)
}

// ---------- API агента ----------

// Heartbeat — то, что агент присылает каждые 15 секунд.
type Heartbeat struct {
	Version     string               `json:"version"`
	Arch        string               `json:"arch"`
	SingBox     string               `json:"singBox"`
	SingBoxUp   bool                 `json:"singBoxUp"`
	Load1       float64              `json:"load1"`
	MemUsedPct  float64              `json:"memUsedPct"`
	UptimeSec   int64                `json:"uptimeSec"`
	RxBytes     uint64               `json:"rxBytes"`
	TxBytes     uint64               `json:"txBytes"`
	Connections int                  `json:"connections"`
	ConfigHash  string               `json:"configHash"`
	CertSHA256  string               `json:"certSha256"`
	LastError   string               `json:"lastError"`
	Users       map[string]userUsage `json:"users"`
}

type userUsage struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

func (s *Server) agentHeartbeat(w http.ResponseWriter, r *http.Request) {
	tok, body, ok := s.machineAuth(w, r, "node", 512<<10)
	if !ok {
		return
	}
	var hb Heartbeat
	if err := json.Unmarshal(body, &hb); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	var reply struct {
		ConfigHash     string `json:"configHash"`
		AgentVersion   string `json:"agentVersion,omitempty"`
		AgentSHA256    string `json:"agentSha256,omitempty"`
		SingBoxVersion string `json:"singBoxVersion,omitempty"`
	}
	var certChanged, autoUpdate bool
	s.st.UpdateNoSave(func(db *store.DB) {
		n := db.NodeByToken(tok)
		if n == nil {
			return
		}
		prev := n.Status
		now := time.Now().UTC()
		wasOnline := online(n)
		st := store.NodeStatus{
			LastSeen: now, Version: hb.Version, SingBox: hb.SingBox, SingBoxUp: hb.SingBoxUp,
			Load1: hb.Load1, MemUsedPct: hb.MemUsedPct, UptimeSec: hb.UptimeSec,
			RxBytes: hb.RxBytes, TxBytes: hb.TxBytes, Connections: hb.Connections,
			ConfigHash: hb.ConfigHash, LastError: hb.LastError,
		}
		if dt := now.Sub(prev.LastSeen).Seconds(); dt > 0 && dt < 120 && hb.RxBytes >= prev.RxBytes && hb.TxBytes >= prev.TxBytes {
			st.RxRate = float64(hb.RxBytes-prev.RxBytes) / dt
			st.TxRate = float64(hb.TxBytes-prev.TxBytes) / dt
			addHist(db, now, hb.TxBytes-prev.TxBytes, hb.RxBytes-prev.RxBytes)
		}
		n.Status = st
		if hb.CertSHA256 != "" && hb.CertSHA256 != n.CertSHA256 {
			n.CertSHA256, certChanged = hb.CertSHA256, true
		}
		if !wasOnline {
			db.AddAudit("info", "agent", "Нода «"+n.Name+"» на связи")
		}
		if hb.LastError != "" && hb.LastError != prev.LastError {
			db.AddAudit("error", "agent", "Нода «"+n.Name+"»: "+hb.LastError)
		}
		// трафик пользователей
		for name, use := range hb.Users {
			u := db.UserByName(name)
			if u == nil {
				continue
			}
			was := u.OverLimit()
			u.UsedUp += use.Up
			u.UsedDown += use.Down
			if !was && u.OverLimit() {
				db.AddEvent("warn", "Пользователь «"+u.Name+"» исчерпал лимит трафика — отключён до сброса")
			}
		}
		_, reply.ConfigHash = singbox.Marshal(singbox.ServerConfig(n, db.Users, db.Settings))
		if autoUpdate = db.Settings.AutoUpdate; autoUpdate {
			reply.SingBoxVersion = db.Settings.SingBoxVer
		}
	})
	if reply.ConfigHash == "" {
		writeErr(w, 401, "unknown node")
		return
	}
	if autoUpdate && hb.Version != "" && hb.Version != Version {
		if sum, err := s.binarySHA(hb.Arch); err == nil {
			reply.AgentVersion, reply.AgentSHA256 = Version, sum
		}
	}
	if certChanged {
		_ = s.st.Flush()
	}
	writeJSON(w, reply)
}

// addHist копит почасовой трафик сети за 7 дней.
func addHist(db *store.DB, now time.Time, up, down uint64) {
	hour := now.Truncate(time.Hour)
	if n := len(db.Hist); n > 0 && db.Hist[n-1].At.Equal(hour) {
		db.Hist[n-1].Up += up
		db.Hist[n-1].Down += down
		return
	}
	db.Hist = append(db.Hist, store.TrafficPoint{At: hour, Up: up, Down: down})
	if n := len(db.Hist); n > 24*7 {
		db.Hist = db.Hist[n-24*7:]
	}
}

func (s *Server) agentConfig(w http.ResponseWriter, r *http.Request) {
	tok, _, ok := s.machineAuth(w, r, "node", 0)
	if !ok {
		return
	}
	var body []byte
	s.st.Read(func(db *store.DB) {
		if n := db.NodeByToken(tok); n != nil {
			body, _ = singbox.Marshal(singbox.ServerConfig(n, db.Users, db.Settings))
		}
	})
	if body == nil {
		writeErr(w, 401, "unknown node")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

// ---------- API проб ----------

// ProbeTarget — что проверить пробе внутри сети с цензурой.
type ProbeTarget struct {
	NodeID    string `json:"nodeId"`
	Transport string `json:"transport"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	SNI       string `json:"sni"`
	Path      string `json:"path,omitempty"`
}

func (s *Server) probeTargets(w http.ResponseWriter, r *http.Request) {
	tok, _, ok := s.machineAuth(w, r, "probe", 0)
	if !ok {
		return
	}
	var out []ProbeTarget
	var found bool
	s.st.UpdateNoSave(func(db *store.DB) {
		p := db.ProbeByToken(tok)
		if p == nil {
			return
		}
		found = true
		p.LastSeen = time.Now().UTC()
		for _, n := range db.Nodes {
			if !n.Enabled {
				continue
			}
			if n.Reality.Enabled {
				out = append(out, ProbeTarget{n.ID, "reality", n.Address, n.Reality.Port, n.Reality.SNI, ""})
			}
			if n.AnyTLS.Enabled {
				out = append(out, ProbeTarget{n.ID, "anytls", n.Address, n.AnyTLS.Port, n.AnyTLS.SNI, ""})
			}
			if n.CDN.Enabled && n.CDN.Domain != "" {
				out = append(out, ProbeTarget{n.ID, "cdn", n.CDN.Domain, 443, n.CDN.Domain, n.CDN.Path})
			}
			// UDP: Salamander-обфускация отвечает только своим клиентам, поэтому такие порты не проверяем
			if n.Hysteria2.Enabled && !n.Hysteria2.Obfs {
				out = append(out, ProbeTarget{n.ID, "hysteria2", n.Address, n.Hysteria2.Port, "", ""})
			}
			if n.TUIC.Enabled {
				out = append(out, ProbeTarget{n.ID, "tuic", n.Address, n.TUIC.Port, "", ""})
			}
		}
	})
	if !found {
		writeErr(w, 401, "unknown probe")
		return
	}
	if out == nil {
		out = []ProbeTarget{}
	}
	writeJSON(w, out)
}

func (s *Server) probeResults(w http.ResponseWriter, r *http.Request) {
	tok, body, ok := s.machineAuth(w, r, "probe", 256<<10)
	if !ok {
		return
	}
	var results []store.ProbeResult
	if err := json.Unmarshal(body, &results); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	err := s.st.Update(func(db *store.DB) error {
		p := db.ProbeByToken(tok)
		if p == nil {
			return errNotFound
		}
		p.LastSeen = time.Now().UTC()
		for i := range results {
			res := results[i]
			n := db.Node(res.NodeID)
			if n == nil {
				continue
			}
			res.ProbeID, res.At = p.ID, time.Now().UTC()
			key := p.ID + "|" + res.NodeID + "|" + res.Transport
			prev := db.Results[key]
			db.Results[key] = &res
			if prev != nil && prev.OK != res.OK {
				lvl, word := "info", "снова доступен"
				if !res.OK {
					lvl, word = "warn", "недоступен ("+res.Verdict+")"
				}
				db.AddAudit(lvl, "probe", fmt.Sprintf("Проба «%s»: %s / %s %s", p.Name, n.Name, res.Transport, word))
			}
			if res.Transport != "reality" {
				continue
			}
			// авто-ротация маски: три провала подряд — переключаемся на следующий SNI из пула
			if res.OK {
				db.Fails[n.ID] = 0
			} else if res.Verdict == "blocked" || res.Verdict == "throttled" {
				db.Fails[n.ID]++
				if db.Fails[n.ID] >= 3 && n.Reality.AutoRotate {
					if rotateSNI(db, n, "проба фиксирует блокировку") {
						db.Fails[n.ID] = 0
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		writeErr(w, 401, "unknown probe")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// machineAuth проверяет подпись агента или пробы и возвращает их секрет и тело запроса.
// Голый Bearer-токен принимается только по HTTPS.
func (s *Server) machineAuth(w http.ResponseWriter, r *http.Request, kind string, maxBody int64) (string, []byte, bool) {
	var requireTLS bool
	s.st.Read(func(db *store.DB) { requireTLS = db.Settings.RequireHTTPS })
	if requireTLS && !isHTTPS(r) {
		writeErr(w, http.StatusForbidden, "панель принимает агентов только по HTTPS")
		return "", nil, false
	}
	var body []byte
	if maxBody > 0 {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err != nil {
			writeErr(w, 400, "слишком большое тело")
			return "", nil, false
		}
		body = b
	}
	secrets := func() []string {
		var out []string
		s.st.Read(func(db *store.DB) {
			if kind == "node" {
				for _, n := range db.Nodes {
					out = append(out, n.Token)
				}
			} else {
				for _, p := range db.Probes {
					out = append(out, p.Token)
				}
			}
		})
		return out
	}
	if h := r.Header.Get(sign.Header); h != "" {
		p, ok := sign.Parse(h)
		if ok {
			for _, sec := range secrets() {
				if sign.KeyID(sec) != p.KID {
					continue
				}
				if err := s.verifier.Verify(p, sec, r.Method, r.URL.Path, body, time.Now()); err != nil {
					writeErr(w, 401, err.Error())
					return "", nil, false
				}
				return sec, body, true
			}
		}
		writeErr(w, 401, "неизвестный ключ")
		return "", nil, false
	}
	if tok := bearer(r); tok != "" && isHTTPS(r) {
		for _, sec := range secrets() {
			if sec == tok {
				return sec, body, true
			}
		}
	}
	writeErr(w, 401, "нужна подпись запроса")
	return "", nil, false
}
