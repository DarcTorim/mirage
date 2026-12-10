// Package singbox собирает серверные конфиги sing-box (формат 1.12+).
package singbox

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"mirage/internal/keys"
	"mirage/internal/store"
)

const (
	CertPath = "/etc/mirage/cert.pem"
	KeyPath  = "/etc/mirage/key.pem"
	ClashAPI = "127.0.0.1:9090"
)

// DefaultSNIPool — сайты-маски для REALITY: TLS 1.3, X25519, HTTP/2, без редиректа на другой домен.
// Лучше всего подбирать маску, которая хостится в той же сети (ASN), что и нода, — панель умеет это проверять.
var DefaultSNIPool = []string{
	"www.samsung.com",
	"dl.google.com",
	"www.microsoft.com",
	"www.apple.com",
	"cdn.jsdelivr.net",
	"www.nvidia.com",
}

// DefaultNode создаёт ноду со всеми транспортами и свежими ключами.
func DefaultNode(name, addr string) (*store.Node, error) {
	priv, pub, err := keys.X25519()
	if err != nil {
		return nil, err
	}
	return &store.Node{
		ID:          keys.Hex(6),
		Name:        name,
		Address:     addr,
		Token:       keys.Token(24),
		Enabled:     true,
		ClashSecret: keys.Token(16),
		Reality: store.Reality{
			Enabled: true, Port: 443, SNI: DefaultSNIPool[0],
			SNIPool: append([]string(nil), DefaultSNIPool...), AutoRotate: true,
			PrivateKey: priv, PublicKey: pub,
			ShortIDs: []string{keys.Hex(4), keys.Hex(8)},
		},
		Hysteria2: store.Hysteria2{
			Enabled: true, Port: 8443, ObfsPass: keys.Password(20),
			Masquerade: "https://www.bing.com", UpMbps: 0, DownMbps: 0,
		},
		TUIC:      store.TUIC{Enabled: false, Port: 8444},
		AnyTLS:    store.AnyTLS{Enabled: true, Port: 8445, SNI: "www.cloudflare.com"},
		CDN:       store.CDN{Enabled: false, Port: 2053, Path: "/" + keys.Hex(8)},
		CreatedAt: time.Now().UTC(),
	}, nil
}

type M = map[string]any

const ACMEDir = "/etc/mirage/acme"

// UsesACME — у ноды настоящий сертификат, клиентам не нужен insecure.
func UsesACME(n *store.Node, st store.Settings) bool {
	return n.TLSDomain != "" && st.CFToken != ""
}

// UserOutbound — тег персонального outbound: по нему агент считает трафик пользователя.
func UserOutbound(name string) string { return "u:" + name }

func certTLS(n *store.Node, st store.Settings, alpn ...string) M {
	t := M{"enabled": true}
	if UsesACME(n, st) {
		t["server_name"] = n.TLSDomain
		acme := M{
			"domain":          []string{n.TLSDomain},
			"data_directory":  ACMEDir,
			"dns01_challenge": M{"provider": "cloudflare", "api_token": st.CFToken},
		}
		if st.ACMEEmail != "" {
			acme["email"] = st.ACMEEmail
		}
		t["acme"] = acme
	} else {
		t["certificate_path"], t["key_path"] = CertPath, KeyPath
	}
	if len(alpn) > 0 {
		t["alpn"] = alpn
	}
	return t
}

// ServerConfig собирает конфиг ноды с учётом активных пользователей.
func ServerConfig(n *store.Node, users []*store.User, st store.Settings) M {
	now := time.Now()
	var active []*store.User
	for _, u := range users {
		if u.Active(now) && u.Allowed(n.ID) {
			active = append(active, u)
		}
	}
	userList := func(f func(u *store.User) M) []M {
		out := make([]M, 0, len(active))
		for _, u := range active {
			out = append(out, f(u))
		}
		return out
	}

	var inbounds []M
	if r := n.Reality; r.Enabled {
		inbounds = append(inbounds, M{
			"type": "vless", "tag": "reality", "listen": "::", "listen_port": r.Port,
			"users": userList(func(u *store.User) M {
				return M{"name": u.Name, "uuid": u.UUID, "flow": "xtls-rprx-vision"}
			}),
			"tls": M{
				"enabled": true, "server_name": r.SNI,
				"reality": M{
					"enabled":     true,
					"handshake":   M{"server": r.SNI, "server_port": 443},
					"private_key": r.PrivateKey,
					"short_id":    r.ShortIDs,
				},
			},
		})
	}
	if h := n.Hysteria2; h.Enabled {
		in := M{
			"type": "hysteria2", "tag": "hysteria2", "listen": "::", "listen_port": h.Port,
			"users": userList(func(u *store.User) M { return M{"name": u.Name, "password": u.Password} }),
			"tls":   certTLS(n, st, "h3"),
		}
		if h.Obfs {
			in["obfs"] = M{"type": "salamander", "password": h.ObfsPass}
		} else if h.Masquerade != "" {
			in["masquerade"] = h.Masquerade
		}
		if h.UpMbps > 0 {
			in["up_mbps"] = h.UpMbps
		}
		if h.DownMbps > 0 {
			in["down_mbps"] = h.DownMbps
		}
		inbounds = append(inbounds, in)
	}
	if t := n.TUIC; t.Enabled {
		inbounds = append(inbounds, M{
			"type": "tuic", "tag": "tuic", "listen": "::", "listen_port": t.Port,
			"users": userList(func(u *store.User) M {
				return M{"name": u.Name, "uuid": u.UUID, "password": u.Password}
			}),
			"congestion_control": "bbr",
			"tls":                certTLS(n, st, "h3"),
		})
	}
	if a := n.AnyTLS; a.Enabled {
		inbounds = append(inbounds, M{
			"type": "anytls", "tag": "anytls", "listen": "::", "listen_port": a.Port,
			"users": userList(func(u *store.User) M { return M{"name": u.Name, "password": u.Password} }),
			"tls":   certTLS(n, st, "h2", "http/1.1"),
		})
	}
	if c := n.CDN; c.Enabled && c.Domain != "" {
		inbounds = append(inbounds, M{
			"type": "vless", "tag": "cdn", "listen": "::", "listen_port": c.Port,
			"users": userList(func(u *store.User) M { return M{"name": u.Name, "uuid": u.UUID} }),
			"transport": M{
				"type": "ws", "path": c.Path,
				"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol",
			},
			"tls": certTLS(n, st, "http/1.1"),
		})
	}

	// персональный direct-outbound на каждого пользователя: в clash API у соединения
	// виден тег цепочки, и агент суммирует по нему трафик
	outbounds := []M{{"type": "direct", "tag": "direct"}}
	rules := []M{
		{"action": "sniff"},
		// не пускаем клиентов в локальную сеть сервера
		{"ip_is_private": true, "action": "reject"},
		// торренты через VPS быстро приводят к abuse-жалобам хостеру
		{"protocol": "bittorrent", "action": "reject"},
	}
	for _, u := range active {
		tag := UserOutbound(u.Name)
		outbounds = append(outbounds, M{"type": "direct", "tag": tag})
		rules = append(rules, M{"auth_user": []string{u.Name}, "outbound": tag})
	}

	return M{
		"log": M{"level": "warn", "timestamp": true},
		"dns": M{
			"servers":  []M{{"type": "local", "tag": "local"}},
			"strategy": "prefer_ipv4",
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"route": M{
			"rules":                   rules,
			"final":                   "direct",
			"default_domain_resolver": "local",
		},
		"experimental": M{
			"clash_api": M{"external_controller": ClashAPI, "secret": n.ClashSecret},
		},
	}
}

// Marshal возвращает JSON конфига и его хеш (агент сравнивает хеши, чтобы не перезапускаться зря).
func Marshal(cfg M) ([]byte, string) {
	b, _ := json.MarshalIndent(cfg, "", "  ")
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:8])
}
