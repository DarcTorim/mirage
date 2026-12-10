package agent

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// maybeUpdate обновляет агента и sing-box до версий, которые указала панель.
func (a *Agent) maybeUpdate(r HeartbeatReply, haveSingBox string) {
	if !a.updMu.TryLock() {
		return // обновление уже идёт
	}
	defer a.updMu.Unlock()

	if r.SingBoxVersion != "" && haveSingBox != "" && strings.TrimPrefix(r.SingBoxVersion, "v") != haveSingBox {
		if err := a.updateSingBox(strings.TrimPrefix(r.SingBoxVersion, "v")); err != nil {
			a.lastErr = "обновление sing-box: " + err.Error()
			log.Print(a.lastErr)
		}
	}
	if r.AgentVersion != "" && r.AgentVersion != a.version && r.AgentSHA256 != "" {
		if err := a.updateSelf(r.AgentSHA256); err != nil {
			a.lastErr = "обновление агента: " + err.Error()
			log.Print(a.lastErr)
			return
		}
		log.Printf("агент обновлён до %s, перезапуск", r.AgentVersion)
		os.Exit(0) // systemd (Restart=always) поднимет новую версию
	}
}

func (a *Agent) updateSelf(wantSHA string) error {
	path := "/dl/mirage-linux-" + runtime.GOARCH
	resp, err := a.do("GET", path, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("панель: %s", resp.Status)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tmp := exe + ".new"
	if err := writeVerified(tmp, resp.Body, wantSHA); err != nil {
		return err
	}
	if out, err := exec.Command(tmp, "version").Output(); err != nil || len(out) == 0 {
		os.Remove(tmp)
		return errors.New("новый бинарь не запускается")
	}
	return os.Rename(tmp, exe)
}

func writeVerified(path string, r io.Reader, wantSHA string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(r, 200<<20))
	f.Close()
	if err != nil {
		os.Remove(path)
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); wantSHA != "" && got != wantSHA {
		os.Remove(path)
		return fmt.Errorf("контрольная сумма не совпала: %s", got[:12])
	}
	return nil
}

// updateSingBox скачивает релиз с GitHub, проверяет, что он запускается, и подменяет бинарь.
func (a *Agent) updateSingBox(ver string) error {
	arch := runtime.GOARCH
	url := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s.tar.gz", ver, ver, arch)
	cl := &http.Client{Timeout: 5 * time.Minute}
	resp, err := cl.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GitHub: %s", resp.Status)
	}
	bin, err := exec.LookPath("sing-box")
	if err != nil {
		bin = "/usr/local/bin/sing-box"
	}
	tmp := bin + ".new"
	if err := extractSingBox(resp.Body, tmp); err != nil {
		return err
	}
	out, err := exec.Command(tmp, "version").Output()
	if err != nil || !strings.Contains(string(out), ver) {
		os.Remove(tmp)
		return errors.New("скачанный sing-box не запускается")
	}
	if a.hash != "" {
		if out, err := exec.Command(tmp, "check", "-c", SingBoxCfg).CombinedOutput(); err != nil {
			os.Remove(tmp)
			return fmt.Errorf("новая версия отвергает текущий конфиг: %s", strings.TrimSpace(string(out)))
		}
	}
	if err := os.Rename(tmp, bin); err != nil {
		return err
	}
	log.Printf("sing-box обновлён до %s", ver)
	return exec.Command("systemctl", "restart", Unit).Run()
}

func extractSingBox(r io.Reader, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return errors.New("в архиве нет sing-box")
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg && filepath.Base(h.Name) == "sing-box" {
			return writeVerified(dst, tr, "")
		}
	}
}
