package mirage1

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
)

// Кадр внутри TLS:  payloadLen u16 | padLen u16 | type u8 | stream u16 | payload | pad
const HeaderLen = 7

const (
	TypeData   byte = 0
	TypeOpen   byte = 1 // открыть поток: payload = адрес назначения
	TypeClose  byte = 2
	TypePing   byte = 3 // ложный трафик в простое
	MaxPayload      = 16 * 1024
)

var ErrFrame = errors.New("mirage1: битый кадр")

type Frame struct {
	Type    byte
	Stream  uint16
	Payload []byte
	Pad     int
}

func WriteFrame(w io.Writer, f Frame) error {
	if len(f.Payload) > MaxPayload || f.Pad < 0 || f.Pad > 0xffff {
		return ErrFrame
	}
	buf := make([]byte, HeaderLen+len(f.Payload)+f.Pad)
	binary.BigEndian.PutUint16(buf[0:], uint16(len(f.Payload)))
	binary.BigEndian.PutUint16(buf[2:], uint16(f.Pad))
	buf[4] = f.Type
	binary.BigEndian.PutUint16(buf[5:], f.Stream)
	copy(buf[HeaderLen:], f.Payload)
	// паддинг — случайные байты: внутри TLS он всё равно зашифрован, но так нет
	// вырожденных нулевых блоков, если кто-то когда-то вынесет кадры наружу
	_, _ = rand.Read(buf[HeaderLen+len(f.Payload):])
	_, err := w.Write(buf)
	return err
}

func ReadFrame(r io.Reader) (Frame, error) {
	var h [HeaderLen]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	n, pad := int(binary.BigEndian.Uint16(h[0:])), int(binary.BigEndian.Uint16(h[2:]))
	if n > MaxPayload || h[4] > TypePing {
		return Frame{}, ErrFrame
	}
	body := make([]byte, n+pad)
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, err
	}
	return Frame{Type: h[4], Stream: binary.BigEndian.Uint16(h[5:]), Payload: body[:n], Pad: pad}, nil
}

// Padder подбирает размер паддинга так, чтобы размеры TLS-записей повторяли
// профиль браузерной загрузки страницы, а не профиль прокси.
type Padder struct {
	Profile []int // целевые размеры первых записей
	Jitter  int   // ±% модуляции для остальных
	n       int
}

// ChromePageLoad — грубый профиль первых записей при загрузке «HTML + CSS + JS».
var ChromePageLoad = []int{517, 1420, 1420, 3800, 1250, 9200, 16384, 16384, 7400, 16384}

func NewPadder() *Padder { return &Padder{Profile: ChromePageLoad, Jitter: 12} }

func randInt(n int) int {
	if n <= 0 {
		return 0
	}
	v, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return int(v.Int64())
}

// Pad возвращает длину паддинга для кадра с данными длины payload.
func (p *Padder) Pad(payload int) int {
	defer func() { p.n++ }()
	full := HeaderLen + payload
	if p.n < len(p.Profile) {
		if t := p.Profile[p.n]; t > full {
			return min(t-full, 0xffff)
		}
		return 0
	}
	if p.Jitter <= 0 {
		return 0
	}
	return randInt(full*p.Jitter/100 + 1)
}
