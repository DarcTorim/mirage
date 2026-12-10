package api

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// SNIReport — пригодность сайта в роли маски REALITY.
type SNIReport struct {
	SNI       string   `json:"sni"`
	Suitable  bool     `json:"suitable"`
	TLS13     bool     `json:"tls13"`
	X25519    bool     `json:"x25519"`
	H2        bool     `json:"h2"`
	Status    int      `json:"status"`
	Redirect  string   `json:"redirect,omitempty"`
	IPs       []string `json:"ips"`
	LatencyMs int64    `json:"latencyMs"`
	Issues    []string `json:"issues"`
}

// CheckSNI проверяет маску: TLS 1.3 + X25519 + HTTP/2 и отсутствие редиректа на чужой домен.
func CheckSNI(ctx context.Context, sni string) SNIReport {
	rep := SNIReport{SNI: sni, Issues: []string{}}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupHost(ctx, sni)
	if err != nil {
		rep.Issues = append(rep.Issues, "домен не резолвится")
		return rep
	}
	rep.IPs = ips

	start := time.Now()
	d := tls.Dialer{Config: &tls.Config{
		ServerName:       sni,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		NextProtos:       []string{"h2", "http/1.1"},
	}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(sni, "443"))
	if err != nil {
		rep.Issues = append(rep.Issues, "нет TLS 1.3 с X25519: "+shortErr(err))
		return rep
	}
	rep.LatencyMs = time.Since(start).Milliseconds()
	cs := conn.(*tls.Conn).ConnectionState()
	conn.Close()
	rep.TLS13 = cs.Version == tls.VersionTLS13
	rep.X25519 = rep.TLS13 // CurvePreferences ограничены X25519 — рукопожатие прошло, значит поддерживается
	rep.H2 = cs.NegotiatedProtocol == "h2"
	if !rep.H2 {
		rep.Issues = append(rep.Issues, "сервер не предлагает HTTP/2 — маска выглядит менее естественно")
	}

	cross := false
	cl := &http.Client{
		Timeout:       6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if resp, err := cl.Get("https://" + sni + "/"); err == nil {
		resp.Body.Close()
		rep.Status = resp.StatusCode
		if loc := resp.Header.Get("Location"); loc != "" {
			rep.Redirect = loc
			if !strings.Contains(loc, sni) && strings.HasPrefix(loc, "http") {
				cross = true
				rep.Issues = append(rep.Issues, "редирект на другой домен: "+loc)
			}
		}
	}
	if rep.LatencyMs > 300 {
		rep.Issues = append(rep.Issues, fmt.Sprintf("высокая задержка до маски (%d мс) — лучше сайт ближе к ноде", rep.LatencyMs))
	}
	rep.Suitable = rep.TLS13 && rep.X25519 && rep.H2 && !cross
	return rep
}

func shortErr(err error) string {
	s := err.Error()
	if len(s) > 120 {
		s = s[:120] + "…"
	}
	return s
}

func (s *Server) checkSNIHandler(w http.ResponseWriter, r *http.Request) {
	var req struct{ SNI string }
	if err := readJSON(r, &req); err != nil || !hostRe.MatchString(strings.TrimSpace(req.SNI)) {
		writeErr(w, 400, "укажите домен")
		return
	}
	writeJSON(w, CheckSNI(r.Context(), strings.TrimSpace(req.SNI)))
}
