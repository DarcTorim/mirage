package keys

import (
	"testing"
	"time"
)

// RFC 6238, приложение B (SHA-1, секрет "12345678901234567890").
func TestTOTPVectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		if got := TOTPCode(secret, time.Unix(ts, 0)); got != want {
			t.Errorf("t=%d: %s, ожидалось %s", ts, got, want)
		}
	}
	now := time.Unix(1234567890, 0)
	if !TOTPVerify(secret, "005924", now.Add(25*time.Second)) || TOTPVerify(secret, "005924", now.Add(5*time.Minute)) {
		t.Fatal("окно проверки")
	}
}
