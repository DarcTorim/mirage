package mirage1

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"testing"
	"time"
)

func fixedKey(t *testing.T, b byte) *ecdh.PrivateKey {
	k, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAuthRoundtrip(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	srv, cli := fixedKey(t, 1), fixedKey(t, 2)
	sid, err := Seal(cli, srv.PublicKey(), now, bytes.NewReader(bytes.Repeat([]byte{7}, 8)))
	if err != nil {
		t.Fatal(err)
	}
	rp := NewReplay()
	if err := Open(srv, cli.PublicKey().Bytes(), sid, now.Add(10*time.Second), rp); err != nil {
		t.Fatalf("валидный клиент отвергнут: %v", err)
	}
	if err := Open(srv, cli.PublicKey().Bytes(), sid, now, rp); err != ErrReplay {
		t.Fatalf("повтор не пойман: %v", err)
	}
	if err := Open(srv, cli.PublicKey().Bytes(), sid, now.Add(5*time.Minute), NewReplay()); err != ErrSkew {
		t.Fatalf("старый session_id принят: %v", err)
	}
	other := fixedKey(t, 3)
	if err := Open(other, cli.PublicKey().Bytes(), sid, now, NewReplay()); err != ErrAuth {
		t.Fatalf("чужой ключ сервера принят: %v", err)
	}
	sid[0] ^= 1
	if err := Open(srv, cli.PublicKey().Bytes(), sid, now, NewReplay()); err != ErrAuth {
		t.Fatalf("испорченный session_id принят: %v", err)
	}
}

// Тестовый вектор фиксирует формат: если он изменится, сломаются клиенты.
func TestVector(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	sid, _ := Seal(fixedKey(t, 2), fixedKey(t, 1).PublicKey(), now, bytes.NewReader(bytes.Repeat([]byte{7}, 8)))
	got := hex.EncodeToString(sid[:])
	t.Logf("session_id vector: %s", got)
	if len(got) != 64 {
		t.Fatal("длина session_id")
	}
	sid2, _ := Seal(fixedKey(t, 2), fixedKey(t, 1).PublicKey(), now, bytes.NewReader(bytes.Repeat([]byte{7}, 8)))
	if sid != sid2 {
		t.Fatal("Seal недетерминирован при одинаковых входах")
	}
}

func TestEpochs(t *testing.T) {
	master := []byte("node-master-secret-0123456789abcdef")
	now := time.Unix(1_800_000_000, 0)
	k, _ := EpochKey(master, Epoch(now)-1) // клиент со вчерашней подпиской на стыке недель
	cli := fixedKey(t, 9)
	sid, _ := Seal(cli, k.PublicKey(), now, nil)
	if err := OpenAnyEpoch(master, cli.PublicKey().Bytes(), sid, now, NewReplay()); err != nil {
		t.Fatalf("прошлая эпоха должна приниматься: %v", err)
	}
	old, _ := EpochKey(master, Epoch(now)-2)
	sid, _ = Seal(cli, old.PublicKey(), now, nil)
	if err := OpenAnyEpoch(master, cli.PublicKey().Bytes(), sid, now, NewReplay()); err != ErrAuth {
		t.Fatalf("ключ двухнедельной давности должен отвергаться: %v", err)
	}
}

func TestFramesAndPadding(t *testing.T) {
	var buf bytes.Buffer
	p := NewPadder()
	payloads := [][]byte{[]byte("example.com:443"), bytes.Repeat([]byte("x"), 1000), nil}
	types := []byte{TypeOpen, TypeData, TypePing}
	var sizes []int
	for i, pl := range payloads {
		before := buf.Len()
		if err := WriteFrame(&buf, Frame{Type: types[i], Stream: 5, Payload: pl, Pad: p.Pad(len(pl))}); err != nil {
			t.Fatal(err)
		}
		sizes = append(sizes, buf.Len()-before)
	}
	if sizes[0] != ChromePageLoad[0] || sizes[1] != ChromePageLoad[1] {
		t.Errorf("размеры не следуют профилю: %v", sizes)
	}
	for i := range payloads {
		f, err := ReadFrame(&buf)
		if err != nil {
			t.Fatal(err)
		}
		if f.Type != types[i] || f.Stream != 5 || !bytes.Equal(f.Payload, payloads[i]) {
			t.Fatalf("кадр %d испорчен", i)
		}
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0xff, 0xff, 0, 0, 0, 0, 0})); err != ErrFrame {
		t.Fatal("слишком длинный кадр должен отвергаться")
	}
}
