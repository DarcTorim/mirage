// Package sign — подпись запросов агентов и проб.
//
// Секрет ноды не передаётся по сети: каждый запрос несёт HMAC-SHA256 от
// метода, пути, времени и хеша тела. Перехват одного запроса (например, если
// панель по ошибке открыта по HTTP) не даёт ни секрета, ни возможности повтора:
// подпись живёт 2 минуты и запоминается сервером.
package sign

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const Header = "X-Mirage-Auth"

// Window — допустимое расхождение часов.
const Window = 2 * time.Minute

// KeyID — публичный идентификатор секрета (первые 8 байт SHA-256).
func KeyID(secret string) string {
	h := sha256.Sum256([]byte("mirage/kid:" + secret))
	return hex.EncodeToString(h[:8])
}

func mac(secret, method, path string, ts int64, nonce string, body []byte) string {
	bh := sha256.Sum256(body)
	m := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(m, "%s\n%s\n%d\n%s\n%x", strings.ToUpper(method), path, ts, nonce, bh)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Make формирует значение заголовка. Случайный nonce делает подписи двух
// одинаковых запросов в одну секунду разными (иначе второй сочли бы повтором).
func Make(secret, method, path string, body []byte, now time.Time) string {
	ts := now.Unix()
	var nb [12]byte
	_, _ = rand.Read(nb[:])
	nonce := base64.RawURLEncoding.EncodeToString(nb[:])
	return fmt.Sprintf("kid=%s,ts=%d,n=%s,sig=%s", KeyID(secret), ts, nonce, mac(secret, method, path, ts, nonce, body))
}

// Parsed — разобранный заголовок.
type Parsed struct {
	KID   string
	TS    int64
	Nonce string
	Sig   string
}

func Parse(h string) (Parsed, bool) {
	var p Parsed
	for _, kv := range strings.Split(h, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			return p, false
		}
		switch k {
		case "kid":
			p.KID = v
		case "ts":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return p, false
			}
			p.TS = n
		case "n":
			p.Nonce = v
		case "sig":
			p.Sig = v
		}
	}
	return p, p.KID != "" && p.TS != 0 && p.Nonce != "" && p.Sig != ""
}

// Verifier проверяет подписи и отсекает повторы.
type Verifier struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewVerifier() *Verifier { return &Verifier{seen: map[string]time.Time{}} }

func (v *Verifier) Verify(p Parsed, secret, method, path string, body []byte, now time.Time) error {
	if d := now.Sub(time.Unix(p.TS, 0)); d > Window || d < -Window {
		return fmt.Errorf("часы расходятся на %s", d.Round(time.Second))
	}
	if !hmac.Equal([]byte(mac(secret, method, path, p.TS, p.Nonce, body)), []byte(p.Sig)) {
		return fmt.Errorf("неверная подпись")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, dup := v.seen[p.Sig]; dup {
		return fmt.Errorf("повтор запроса")
	}
	v.seen[p.Sig] = now
	if len(v.seen) > 10000 {
		for k, t := range v.seen {
			if now.Sub(t) > 2*Window {
				delete(v.seen, k)
			}
		}
	}
	return nil
}
