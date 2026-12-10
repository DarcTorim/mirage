// Package agent — демон на ноде: тянет конфиг из панели, управляет sing-box, шлёт метрики.
package agent

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"mirage/internal/sign"
	"mirage/internal/singbox"
)

type Config struct {
	Panel string `json:"panel"`
	Token string `json:"token"`
}

const (
	Dir        = "/etc/mirage"
	SingBoxCfg = Dir + "/sing-box.json"
	Unit       = "mirage-singbox"
)

type Agent struct {
	cfg     Config
	version string
	http    *http.Client
	hash    string
	lastErr string
	cert    string
	secret  string
	traffic *trafficMeter
	updMu   sync.Mutex
}

func Run(cfgPath, version string) error {
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	a := &Agent{cfg: c, version: version, http: &http.Client{Timeout: 60 * time.Second}, traffic: newTrafficMeter()}
	if a.cert, err = ensureCert(); err != nil {
		return fmt.Errorf("сертификат: %w", err)
	}
	a.loadLocal()
	log.Printf("агент %s: панель %s, сертификат %s…", version, c.Panel, a.cert[:16])
	go a.traffic.run(func() string { return a.secret })
	for {
		if err := a.tick(); err != nil {
			log.Printf("tick: %v", err)
		}
		time.Sleep(15 * time.Second)
	}
}

func (a *Agent) loadLocal() {
	b, err := os.ReadFile(SingBoxCfg)
	if err != nil {
		return
	}
	a.hash = hashOf(b)
	a.secret = clashSecret(b)
}

func hashOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:8])
}

func clashSecret(b []byte) string {
	var c struct {
		Experimental struct {
			ClashAPI struct {
				Secret string `json:"secret"`
			} `json:"clash_api"`
		} `json:"experimental"`
	}
	_ = json.Unmarshal(b, &c)
	return c.Experimental.ClashAPI.Secret
}

// do — подписанный запрос к панели (секрет ноды по сети не передаётся).
func (a *Agent) do(method, path string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(method, a.cfg.Panel+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set(sign.Header, sign.Make(a.cfg.Token, method, path, body, time.Now()))
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return a.http.Do(req)
}

// HeartbeatReply — ответ панели.
type HeartbeatReply struct {
	ConfigHash     string `json:"configHash"`
	AgentVersion   string `json:"agentVersion,omitempty"` // если задано и отличается — обновиться
	AgentSHA256    string `json:"agentSha256,omitempty"`
	SingBoxVersion string `json:"singBoxVersion,omitempty"`
}

func (a *Agent) tick() error {
	hb := a.collect()
	usage := a.traffic.take()
	hb.Users = usage
	body, _ := json.Marshal(hb)
	resp, err := a.do("POST", "/api/agent/heartbeat", body)
	if err != nil {
		a.traffic.giveBack(usage)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		a.traffic.giveBack(usage)
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("панель ответила %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var out HeartbeatReply
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if out.ConfigHash != "" && out.ConfigHash != a.hash {
		if err := a.applyConfig(); err != nil {
			a.lastErr = err.Error()
			return err
		}
		a.lastErr = ""
	} else if !serviceActive() && a.hash != "" {
		// sing-box упал — пробуем поднять
		_ = exec.Command("systemctl", "restart", Unit).Run()
	}
	go a.maybeUpdate(out, hb.SingBox)
	return nil
}

func (a *Agent) applyConfig() error {
	resp, err := a.do("GET", "/api/agent/config", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("конфиг: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	_ = os.MkdirAll(singbox.ACMEDir, 0o700)
	tmp := SingBoxCfg + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if out, err := exec.Command("sing-box", "check", "-c", tmp).CombinedOutput(); err != nil {
		return fmt.Errorf("sing-box отверг конфиг: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmp, SingBoxCfg); err != nil {
		return err
	}
	openFirewall(b)
	if out, err := exec.Command("systemctl", "enable", "--now", Unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl enable: %s", out)
	}
	if out, err := exec.Command("systemctl", "restart", Unit).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl restart: %s", out)
	}
	a.hash, a.secret = hashOf(b), clashSecret(b)
	log.Printf("применён конфиг %s", a.hash)
	return nil
}

// openFirewall открывает порты инбаундов, если на сервере включён ufw или firewalld.
func openFirewall(cfg []byte) {
	var c struct {
		Inbounds []struct {
			Type string `json:"type"`
			Port int    `json:"listen_port"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(cfg, &c) != nil {
		return
	}
	ufw := exec.Command("sh", "-c", "ufw status | grep -q 'Status: active'").Run() == nil
	fwd := exec.Command("firewall-cmd", "--state").Run() == nil
	for _, in := range c.Inbounds {
		proto := "tcp"
		if in.Type == "hysteria2" || in.Type == "tuic" {
			proto = "udp"
		}
		p := strconv.Itoa(in.Port) + "/" + proto
		if ufw {
			_ = exec.Command("ufw", "allow", p).Run()
		}
		if fwd {
			_ = exec.Command("firewall-cmd", "--permanent", "--add-port="+p).Run()
		}
	}
	if fwd {
		_ = exec.Command("firewall-cmd", "--reload").Run()
	}
}

// ---------- метрики ----------

type heartbeat struct {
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
	Users       map[string]UserUsage `json:"users,omitempty"` // трафик по пользователям с прошлого heartbeat
}

func (a *Agent) collect() heartbeat {
	h := heartbeat{Version: a.version, Arch: runtime.GOARCH, ConfigHash: a.hash, CertSHA256: a.cert, LastError: a.lastErr}
	h.SingBoxUp = serviceActive()
	if out, err := exec.Command("sing-box", "version").Output(); err == nil {
		if f := strings.Fields(strings.SplitN(string(out), "\n", 2)[0]); len(f) > 0 {
			h.SingBox = f[len(f)-1]
		}
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		h.Load1, _ = strconv.ParseFloat(strings.Fields(string(b))[0], 64)
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f, _ := strconv.ParseFloat(strings.Fields(string(b))[0], 64)
		h.UptimeSec = int64(f)
	}
	h.MemUsedPct = memUsed()
	h.RxBytes, h.TxBytes = netBytes()
	h.Connections = a.connections()
	return h
}

func serviceActive() bool {
	return exec.Command("systemctl", "is-active", "--quiet", Unit).Run() == nil
}

func memUsed() float64 {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0
	}
	defer f.Close()
	var total, avail float64
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 2 {
			continue
		}
		v, _ := strconv.ParseFloat(fs[1], 64)
		switch fs[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
		}
	}
	if total == 0 {
		return 0
	}
	return (total - avail) / total * 100
}

func netBytes() (rx, tx uint64) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		i := strings.Index(line, ":")
		if i < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:i])
		if iface == "lo" || strings.HasPrefix(iface, "docker") || strings.HasPrefix(iface, "veth") || strings.HasPrefix(iface, "br-") {
			continue
		}
		fs := strings.Fields(line[i+1:])
		if len(fs) < 9 {
			continue
		}
		r, _ := strconv.ParseUint(fs[0], 10, 64)
		t, _ := strconv.ParseUint(fs[8], 10, 64)
		rx += r
		tx += t
	}
	return
}

func (a *Agent) connections() int { return a.traffic.open() }

// ---------- самоподписанный сертификат для Hysteria2 / TUIC / AnyTLS / CDN-origin ----------

func ensureCert() (string, error) {
	certPath, keyPath := singbox.CertPath, singbox.KeyPath
	if b, err := os.ReadFile(certPath); err == nil {
		if blk, _ := pem.Decode(b); blk != nil {
			return fingerprint(blk.Bytes), nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "www.bing.com"},
		DNSNames:     []string{"www.bing.com"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", err
	}
	return fingerprint(der), nil
}

func fingerprint(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

var ErrNoConfig = errors.New("нет конфига")
