// Package probe — измеритель доступности, который ставится внутри сети с DPI.
//
// Что проверяется для каждой ноды:
//
//   - reality: TCP → TLS с SNI-маской на IP ноды → скачивание страницы маски через ноду.
//     Нода отдаёт неавторизованным клиентам настоящий сайт, поэтому проба выкачивает
//     >32 КБ и ловит характерный для ТСПУ обрыв «после ~16 КБ» на зарубежные IP.
//
//   - anytls: TCP → TLS-рукопожатие.
//
//   - cdn: TLS к CDN-домену и HTTP-ответ.
//
//   - hysteria2/tuic: QUIC-пакет с зарезервированной версией → сервер обязан ответить
//     Version Negotiation (RFC 9000 §6). Ответ значит, что UDP-путь до ноды открыт и там QUIC.
package probe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"mirage/internal/sign"
)

type Config struct {
	Panel string `json:"panel"`
	Token string `json:"token"`
}

type Target struct {
	NodeID    string `json:"nodeId"`
	Transport string `json:"transport"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	SNI       string `json:"sni"`
	Path      string `json:"path"`
}

type Result struct {
	NodeID    string `json:"nodeId"`
	Transport string `json:"transport"`
	OK        bool   `json:"ok"`
	Verdict   string `json:"verdict"`
	LatencyMs int64  `json:"latencyMs"`
	Bytes     int64  `json:"bytes"`
	Detail    string `json:"detail"`
}

func Run(cfgPath string, interval time.Duration, once bool) error {
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	cl := &http.Client{Timeout: 20 * time.Second}
	for {
		if err := round(cl, c); err != nil {
			log.Printf("проба: %v", err)
		}
		if once {
			return nil
		}
		time.Sleep(interval)
	}
}

func round(cl *http.Client, c Config) error {
	req, _ := http.NewRequest("GET", c.Panel+"/api/probe/targets", nil)
	req.Header.Set(sign.Header, sign.Make(c.Token, "GET", "/api/probe/targets", nil, time.Now()))
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("панель недоступна: %w", err)
	}
	var targets []Target
	err = json.NewDecoder(resp.Body).Decode(&targets)
	resp.Body.Close()
	if err != nil {
		return err
	}
	results := make([]Result, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = Check(context.Background(), t)
		}()
	}
	wg.Wait()
	for _, r := range results {
		log.Printf("%s/%s: %s %dms %dB %s", r.NodeID, r.Transport, r.Verdict, r.LatencyMs, r.Bytes, r.Detail)
	}
	body, _ := json.Marshal(results)
	req, _ = http.NewRequest("POST", c.Panel+"/api/probe/results", bytes.NewReader(body))
	req.Header.Set(sign.Header, sign.Make(c.Token, "POST", "/api/probe/results", body, time.Now()))
	req.Header.Set("Content-Type", "application/json")
	resp, err = cl.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Check выполняет одну проверку.
func Check(ctx context.Context, t Target) Result {
	r := Result{NodeID: t.NodeID, Transport: t.Transport}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	if t.Transport == "hysteria2" || t.Transport == "tuic" {
		return checkQUIC(ctx, r, addr)
	}

	start := time.Now()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		r.Verdict, r.Detail = classify(err), "TCP: "+err.Error()
		return r
	}
	defer raw.Close()
	r.LatencyMs = time.Since(start).Milliseconds()

	conf := &tls.Config{ServerName: t.SNI, NextProtos: []string{"http/1.1"}, RootCAs: RootCAs}
	if t.Transport == "anytls" {
		conf.InsecureSkipVerify = true // на ноде самоподписанный сертификат
	}
	tc := tls.Client(raw, conf)
	_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
	if err := tc.HandshakeContext(ctx); err != nil {
		r.Verdict, r.Detail = "blocked", "TLS-рукопожатие оборвано: "+err.Error()
		if isTimeout(err) {
			r.Verdict = "timeout"
		}
		return r
	}
	if t.Transport == "anytls" {
		r.OK, r.Verdict, r.Detail = true, "ok", "TLS-рукопожатие прошло"
		return r
	}

	path := "/"
	if t.Transport == "cdn" {
		path = t.Path
	}
	// скачиваем как можно больше: обрыв в районе 14–20 КБ — признак троттлинга ТСПУ
	_ = tc.SetDeadline(time.Now().Add(12 * time.Second))
	fmt.Fprintf(tc, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n", path, t.SNI)
	br := bufio.NewReader(tc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		r.Verdict, r.Detail = "blocked", "нет HTTP-ответа: "+err.Error()
		return r
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 256<<10))
	resp.Body.Close()
	r.Bytes = n
	switch {
	case err != nil && isTimeout(err) && n >= 8<<10 && n <= 32<<10:
		r.Verdict = "throttled"
		r.Detail = fmt.Sprintf("соединение замерло после %d КБ — похоже на лимит ТСПУ", n>>10)
	case err != nil && !errors.Is(err, io.ErrUnexpectedEOF):
		r.Verdict, r.Detail = "error", fmt.Sprintf("обрыв после %d байт: %v", n, err)
	default:
		r.OK, r.Verdict = true, "ok"
		r.Detail = fmt.Sprintf("HTTP %d, получено %d КБ", resp.StatusCode, n>>10)
	}
	return r
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || strings.Contains(err.Error(), "deadline exceeded")
}

func classify(err error) string {
	s := err.Error()
	switch {
	case isTimeout(err):
		return "timeout"
	case strings.Contains(s, "refused"):
		return "error"
	case strings.Contains(s, "reset"):
		return "blocked"
	}
	return "error"
}

// RootCAs — корневые сертификаты для проверки маски (nil — системные; задаётся в тестах).
var RootCAs *x509.CertPool

// QUICProbePacket собирает Initial-подобный пакет с «жирной» версией 0x?a?a?a?a.
// Такие версии зарезервированы для принудительного согласования версий.
func QUICProbePacket() []byte {
	p := make([]byte, 1200) // меньше 1200 байт сервер обязан игнорировать
	_, _ = rand.Read(p)
	p[0] = 0xc0 | (p[0] & 0x0f)                  // long header, fixed bit
	copy(p[1:5], []byte{0x1a, 0x2a, 0x3a, 0x4a}) // зарезервированная версия
	p[5] = 8                                     // DCID len
	p[14] = 8                                    // SCID len
	return p
}

// IsVersionNegotiation — пакет является QUIC Version Negotiation.
func IsVersionNegotiation(b []byte) bool {
	return len(b) >= 7 && b[0]&0x80 != 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 && b[4] == 0
}

func checkQUIC(ctx context.Context, r Result, addr string) Result {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		r.Verdict, r.Detail = "error", err.Error()
		return r
	}
	defer c.Close()
	buf := make([]byte, 1500)
	for attempt := 0; attempt < 3; attempt++ {
		start := time.Now()
		if _, err := c.Write(QUICProbePacket()); err != nil {
			r.Verdict, r.Detail = "error", err.Error()
			return r
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := c.Read(buf)
		if errors.Is(err, syscall.ECONNREFUSED) {
			r.Verdict, r.Detail = "error", "порт закрыт (ICMP port unreachable)"
			return r
		}
		if err != nil {
			continue
		}
		r.LatencyMs = time.Since(start).Milliseconds()
		if IsVersionNegotiation(buf[:n]) {
			r.OK, r.Verdict, r.Detail = true, "ok", "QUIC отвечает (version negotiation)"
		} else {
			r.Verdict, r.Detail = "error", fmt.Sprintf("неожиданный UDP-ответ, %d байт", n)
		}
		return r
	}
	r.Verdict, r.Detail = "timeout", "нет ответа на QUIC: UDP режется по пути или порт закрыт"
	return r
}
