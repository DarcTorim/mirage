package sign

import (
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	now := time.Now()
	h := Make("secret", "POST", "/api/x", []byte("body"), now)
	p, ok := Parse(h)
	if !ok || p.KID != KeyID("secret") {
		t.Fatal("parse")
	}
	v := NewVerifier()
	if err := v.Verify(p, "secret", "POST", "/api/x", []byte("body"), now); err != nil {
		t.Fatal(err)
	}
	if v.Verify(p, "secret", "POST", "/api/x", []byte("body"), now) == nil {
		t.Fatal("повтор принят")
	}
	p2, _ := Parse(Make("secret", "POST", "/api/x", []byte("body"), now))
	if NewVerifier().Verify(p2, "secret", "POST", "/api/x", []byte("tampered"), now) == nil {
		t.Fatal("подмена тела принята")
	}
	if NewVerifier().Verify(p2, "other", "POST", "/api/x", []byte("body"), now) == nil {
		t.Fatal("чужой секрет принят")
	}
	if NewVerifier().Verify(p2, "secret", "POST", "/api/x", []byte("body"), now.Add(5*time.Minute)) == nil {
		t.Fatal("просроченная подпись принята")
	}
}
