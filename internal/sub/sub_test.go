package sub

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"mirage/internal/keys"
	"mirage/internal/singbox"
	"mirage/internal/store"
)

func fixture(t *testing.T) (*store.User, []*store.Node) {
	n, err := singbox.DefaultNode("Test", "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	n.Country = "NL"
	n.TUIC.Enabled = true
	n.CDN.Enabled, n.CDN.Domain = true, "cdn.example.org"
	u := &store.User{ID: "u", Name: "alice", UUID: keys.UUID(), Password: keys.Password(24), Enabled: true}
	return u, []*store.Node{n}
}

func TestLinksParse(t *testing.T) {
	u, nodes := fixture(t)
	eps := Endpoints(u, nodes, store.Settings{})
	if len(eps) != 5 {
		t.Fatalf("ожидалось 5 точек входа, получено %d", len(eps))
	}
	for _, l := range Links(u, eps) {
		p, err := url.Parse(l)
		if err != nil {
			t.Fatalf("ссылка не парсится: %s: %v", l, err)
		}
		if p.Hostname() == "" || p.Port() == "" || p.Fragment == "" {
			t.Errorf("неполная ссылка: %s", l)
		}
	}
	raw, _ := base64.StdEncoding.DecodeString(Base64(u, eps))
	if !strings.Contains(string(raw), "security=reality") {
		t.Error("нет reality в подписке")
	}
}

func TestSingBoxProfile(t *testing.T) {
	u, nodes := fixture(t)
	var cfg map[string]any
	if err := json.Unmarshal(SingBox(u, Endpoints(u, nodes, store.Settings{}), store.Settings{SplitRU: true, BlockAds: true}), &cfg); err != nil {
		t.Fatal(err)
	}
	outs := cfg["outbounds"].([]any)
	if len(outs) != 5+3 {
		t.Fatalf("outbounds: %d", len(outs))
	}
	tags := map[string]bool{}
	for _, o := range outs {
		tags[o.(map[string]any)["tag"].(string)] = true
	}
	for _, o := range outs[:2] { // selector и urltest ссылаются только на существующие теги
		for _, ref := range o.(map[string]any)["outbounds"].([]any) {
			if !tags[ref.(string)] {
				t.Errorf("ссылка на несуществующий outbound %q", ref)
			}
		}
	}
}

func TestDisabledUserGetsNothing(t *testing.T) {
	u, nodes := fixture(t)
	u.Enabled = false
	cfg := singbox.ServerConfig(nodes[0], []*store.User{u}, store.Settings{})
	for _, in := range cfg["inbounds"].([]singbox.M) {
		if users := in["users"].([]singbox.M); len(users) != 0 {
			t.Errorf("%s: выключенный пользователь попал в конфиг", in["tag"])
		}
	}
}

func TestDetectFormat(t *testing.T) {
	cases := map[string]string{
		"SFA/1.12.0 (sing-box 1.12.12)":     "singbox",
		"ClashMetaForAndroid/2.11.0":        "clash",
		"FlClash/v0.8 clash-verge":          "clash",
		"v2rayNG/1.9.30":                    "links",
		"HiddifyNext/2.5.7":                 "links",
		"Mozilla/5.0 (iPhone) Safari/604.1": "html",
		"":                                  "links",
	}
	for ua, want := range cases {
		if got := DetectFormat(ua, ""); got != want {
			t.Errorf("%q: %s, ожидалось %s", ua, got, want)
		}
	}
}

func TestRealityKeyRoundtrip(t *testing.T) {
	priv, pub, _ := keys.X25519()
	got, err := keys.PublicFromPrivate(priv)
	if err != nil || got != pub {
		t.Fatal("публичный ключ не восстанавливается из приватного")
	}
	if !keys.CheckPassword(keys.HashPassword("секрет-123"), "секрет-123") || keys.CheckPassword(keys.HashPassword("a"), "b") {
		t.Fatal("pbkdf2")
	}
}
