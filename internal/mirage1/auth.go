// Package mirage1 — эталонная реализация ядра транспорта mirage/1 (docs/PROTOCOL.md §3).
//
// Здесь только то, что не зависит от TLS-стека: аутентификация клиента внутри
// ClientHello (поле session_id), защита от повторов, недельные ключи эпох и
// кадрирование с паддингом. Интеграция с uTLS/sing-box — следующий этап;
// этот пакет фиксирует формат и даёт тестовые векторы.
package mirage1

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"
)

const (
	Version     = 1
	SessionLen  = 32 // длина TLS session_id
	SkewWindow  = 90 * time.Second
	EpochPeriod = 7 * 24 * time.Hour
)

var (
	ErrAuth   = errors.New("mirage1: подпись не сходится")
	ErrSkew   = errors.New("mirage1: время клиента вне окна")
	ErrReplay = errors.New("mirage1: повтор")
)

// Epoch — номер недельной эпохи.
func Epoch(t time.Time) int64 { return t.Unix() / int64(EpochPeriod/time.Second) }

// EpochKey выводит X25519-ключ эпохи из мастер-ключа ноды.
// Публичная часть уходит в подписку; утёкшая подписка «протухает» сама через неделю.
func EpochKey(master []byte, epoch int64) (*ecdh.PrivateKey, error) {
	info := make([]byte, 0, 24)
	info = append(info, "mirage/1 epoch"...)
	info = binary.BigEndian.AppendUint64(info, uint64(epoch))
	seed, err := hkdf.Key(sha256.New, master, nil, string(info), 32)
	if err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(seed)
}

func authAEAD(shared, ephPub []byte) (cipher.AEAD, []byte, error) {
	km, err := hkdf.Key(sha256.New, shared, ephPub, "mirage/1 auth", 16+12)
	if err != nil {
		return nil, nil, err
	}
	blk, err := aes.NewCipher(km[:16])
	if err != nil {
		return nil, nil, err
	}
	a, err := cipher.NewGCM(blk)
	return a, km[16:], err
}

// Seal формирует session_id. ephemeral — эфемерный ключ клиента, тот же, что
// уходит в key_share ClientHello: так аутентификация не добавляет новых полей.
//
// Открытый текст (16 байт): ver(1) | reserved(3) | unix-time(4) | nonce(8).
// session_id = AES-128-GCM(key, iv, plaintext) → 16 байт шифртекста + 16 байт тега.
func Seal(ephemeral *ecdh.PrivateKey, serverPub *ecdh.PublicKey, now time.Time, rnd io.Reader) ([SessionLen]byte, error) {
	var out [SessionLen]byte
	shared, err := ephemeral.ECDH(serverPub)
	if err != nil {
		return out, err
	}
	aead, iv, err := authAEAD(shared, ephemeral.PublicKey().Bytes())
	if err != nil {
		return out, err
	}
	var pt [16]byte
	pt[0] = Version
	binary.BigEndian.PutUint32(pt[4:8], uint32(now.Unix()))
	if rnd == nil {
		rnd = rand.Reader
	}
	if _, err := io.ReadFull(rnd, pt[8:]); err != nil {
		return out, err
	}
	copy(out[:], aead.Seal(nil, iv, pt[:], nil))
	return out, nil
}

// Replay — кеш nonce за окно времени.
type Replay struct {
	mu   sync.Mutex
	seen map[[8]byte]time.Time
}

func NewReplay() *Replay { return &Replay{seen: map[[8]byte]time.Time{}} }

func (r *Replay) check(n [8]byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[n]; ok {
		return false
	}
	r.seen[n] = now
	if len(r.seen) > 1<<16 {
		for k, t := range r.seen {
			if now.Sub(t) > 2*SkewWindow {
				delete(r.seen, k)
			}
		}
	}
	return true
}

// Open проверяет session_id на стороне сервера. При любой ошибке сервер
// должен молча проксировать соединение на сайт-маску (как REALITY).
func Open(serverPriv *ecdh.PrivateKey, ephPub []byte, sid [SessionLen]byte, now time.Time, rp *Replay) error {
	pub, err := ecdh.X25519().NewPublicKey(ephPub)
	if err != nil {
		return ErrAuth
	}
	shared, err := serverPriv.ECDH(pub)
	if err != nil {
		return ErrAuth
	}
	aead, iv, err := authAEAD(shared, ephPub)
	if err != nil {
		return ErrAuth
	}
	pt, err := aead.Open(nil, iv, sid[:], nil)
	if err != nil || len(pt) != 16 || pt[0] != Version {
		return ErrAuth
	}
	ts := time.Unix(int64(binary.BigEndian.Uint32(pt[4:8])), 0)
	if d := now.Sub(ts); d > SkewWindow || d < -SkewWindow {
		return ErrSkew
	}
	var n [8]byte
	copy(n[:], pt[8:])
	if rp != nil && !rp.check(n, now) {
		return ErrReplay
	}
	return nil
}

// OpenAnyEpoch пробует текущую и предыдущую эпоху (клиент мог обновить подписку до смены недели).
func OpenAnyEpoch(master []byte, ephPub []byte, sid [SessionLen]byte, now time.Time, rp *Replay) error {
	var last error = ErrAuth
	for _, e := range []int64{Epoch(now), Epoch(now) - 1} {
		k, err := EpochKey(master, e)
		if err != nil {
			return err
		}
		if last = Open(k, ephPub, sid, now, rp); last != ErrAuth {
			return last
		}
	}
	return last
}
