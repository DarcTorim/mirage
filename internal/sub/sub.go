// Package sub — подписки в форматах, которые понимают клиенты на всех платформах:
//   - ссылки (base64): v2rayN, v2rayNG, Hiddify, Streisand, Shadowrocket, Happ, NekoBox
//   - sing-box JSON:   sing-box (SFA/SFI/SFM/SFT), Hiddify, Karing
//   - mihomo (Clash Meta): Clash Verge Rev, FlClash, Clash Meta for Android, Stash, OpenWrt OpenClash
package sub

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"mirage/internal/singbox"
	"mirage/internal/store"
)

// Endpoint — одна точка входа: нода × транспорт.
type Endpoint struct {
	Node      *store.Node
	Transport string // reality | anytls | hysteria2 | tuic | cdn
	Name      string
	Server    string
	Port      int
	ACME      bool // у ноды настоящий сертификат на TLSDomain
}

// sni — имя для TLS: домен ноды при ACME, иначе маска.
func (ep Endpoint) sni(mask string) string {
	if ep.ACME {
		return ep.Node.TLSDomain
	}
	return mask
}

var transportOrder = []string{"reality", "anytls", "hysteria2", "tuic", "cdn"}

var transportLabel = map[string]string{
	"reality": "Reality", "anytls": "AnyTLS", "hysteria2": "Hysteria2", "tuic": "TUIC", "cdn": "CDN",
}

func Flag(cc string) string {
	cc = strings.ToUpper(cc)
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return "🌐"
	}
	return string(rune(0x1F1E6+int(cc[0]-'A'))) + string(rune(0x1F1E6+int(cc[1]-'A')))
}

// Endpoints возвращает все точки входа, доступные пользователю.
func Endpoints(u *store.User, nodes []*store.Node, st store.Settings) []Endpoint {
	var out []Endpoint
	for _, t := range transportOrder {
		for _, n := range nodes {
			if !n.Enabled || !u.Allowed(n.ID) {
				continue
			}
			ep := Endpoint{Node: n, Transport: t, Server: n.Address, ACME: singbox.UsesACME(n, st)}
			switch t {
			case "reality":
				if !n.Reality.Enabled {
					continue
				}
				ep.Port = n.Reality.Port
			case "anytls":
				if !n.AnyTLS.Enabled {
					continue
				}
				ep.Port = n.AnyTLS.Port
			case "hysteria2":
				if !n.Hysteria2.Enabled {
					continue
				}
				ep.Port = n.Hysteria2.Port
			case "tuic":
				if !n.TUIC.Enabled {
					continue
				}
				ep.Port = n.TUIC.Port
			case "cdn":
				if !n.CDN.Enabled || n.CDN.Domain == "" {
					continue
				}
				ep.Server, ep.Port = n.CDN.Domain, 443
			}
			ep.Name = fmt.Sprintf("%s %s · %s", Flag(n.Country), n.Name, transportLabel[t])
			out = append(out, ep)
		}
	}
	return out
}

func hostPort(h string, p int) string { return net.JoinHostPort(h, strconv.Itoa(p)) }

// ---------- ссылки ----------

func Link(ep Endpoint, u *store.User) string {
	n := ep.Node
	q := url.Values{}
	frag := "#" + url.PathEscape(ep.Name)
	switch ep.Transport {
	case "reality":
		q.Set("encryption", "none")
		q.Set("flow", "xtls-rprx-vision")
		q.Set("security", "reality")
		q.Set("sni", n.Reality.SNI)
		q.Set("fp", "chrome")
		q.Set("pbk", n.Reality.PublicKey)
		q.Set("sid", firstOr(n.Reality.ShortIDs, ""))
		q.Set("type", "tcp")
		return "vless://" + u.UUID + "@" + hostPort(ep.Server, ep.Port) + "?" + q.Encode() + frag
	case "hysteria2":
		q.Set("sni", ep.sni(hostOnly(n.Hysteria2.Masquerade, "www.bing.com")))
		if !ep.ACME {
			q.Set("insecure", "1")
		}
		if !ep.ACME && n.CertSHA256 != "" {
			q.Set("pinSHA256", n.CertSHA256)
		}
		if n.Hysteria2.Obfs {
			q.Set("obfs", "salamander")
			q.Set("obfs-password", n.Hysteria2.ObfsPass)
		}
		return "hysteria2://" + url.PathEscape(u.Password) + "@" + hostPort(ep.Server, ep.Port) + "/?" + q.Encode() + frag
	case "tuic":
		q.Set("congestion_control", "bbr")
		q.Set("alpn", "h3")
		q.Set("udp_relay_mode", "native")
		if ep.ACME {
			q.Set("sni", n.TLSDomain)
		} else {
			q.Set("allow_insecure", "1")
		}
		return "tuic://" + u.UUID + ":" + url.PathEscape(u.Password) + "@" + hostPort(ep.Server, ep.Port) + "?" + q.Encode() + frag
	case "anytls":
		q.Set("sni", ep.sni(n.AnyTLS.SNI))
		if !ep.ACME {
			q.Set("insecure", "1")
		}
		q.Set("fp", "chrome")
		return "anytls://" + url.PathEscape(u.Password) + "@" + hostPort(ep.Server, ep.Port) + "?" + q.Encode() + frag
	case "cdn":
		q.Set("encryption", "none")
		q.Set("security", "tls")
		q.Set("sni", n.CDN.Domain)
		q.Set("fp", "chrome")
		q.Set("type", "ws")
		q.Set("host", n.CDN.Domain)
		q.Set("path", n.CDN.Path+"?ed=2048")
		return "vless://" + u.UUID + "@" + hostPort(ep.Server, ep.Port) + "?" + q.Encode() + frag
	}
	return ""
}

func Links(u *store.User, eps []Endpoint) []string {
	out := make([]string, 0, len(eps))
	for _, ep := range eps {
		out = append(out, Link(ep, u))
	}
	return out
}

func Base64(u *store.User, eps []Endpoint) string {
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(Links(u, eps), "\n")))
}

// ---------- sing-box ----------

type M = map[string]any

func utls() M { return M{"enabled": true, "fingerprint": "chrome"} }

func singboxOutbound(ep Endpoint, u *store.User) M {
	n := ep.Node
	base := M{"tag": ep.Name, "server": ep.Server, "server_port": ep.Port}
	switch ep.Transport {
	case "reality":
		base["type"] = "vless"
		base["uuid"] = u.UUID
		base["flow"] = "xtls-rprx-vision"
		base["tls"] = M{"enabled": true, "server_name": n.Reality.SNI, "utls": utls(),
			"reality": M{"enabled": true, "public_key": n.Reality.PublicKey, "short_id": firstOr(n.Reality.ShortIDs, "")}}
	case "hysteria2":
		base["type"] = "hysteria2"
		base["password"] = u.Password
		if n.Hysteria2.Obfs {
			base["obfs"] = M{"type": "salamander", "password": n.Hysteria2.ObfsPass}
		}
		base["tls"] = M{"enabled": true, "server_name": ep.sni(hostOnly(n.Hysteria2.Masquerade, "www.bing.com")),
			"insecure": !ep.ACME, "alpn": []string{"h3"}}
	case "tuic":
		base["type"] = "tuic"
		base["uuid"] = u.UUID
		base["password"] = u.Password
		base["congestion_control"] = "bbr"
		base["tls"] = M{"enabled": true, "insecure": !ep.ACME, "alpn": []string{"h3"}}
		if ep.ACME {
			base["tls"].(M)["server_name"] = n.TLSDomain
		}
	case "anytls":
		base["type"] = "anytls"
		base["password"] = u.Password
		base["tls"] = M{"enabled": true, "server_name": ep.sni(n.AnyTLS.SNI), "insecure": !ep.ACME, "utls": utls()}
	case "cdn":
		base["type"] = "vless"
		base["uuid"] = u.UUID
		base["tls"] = M{"enabled": true, "server_name": n.CDN.Domain, "utls": utls()}
		base["transport"] = M{"type": "ws", "path": n.CDN.Path, "headers": M{"Host": n.CDN.Domain},
			"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"}
	}
	return base
}

const ruleSetBase = "https://raw.githubusercontent.com/SagerNet/"

func ruleSet(tag, repo, file string) M {
	return M{"type": "remote", "tag": tag, "format": "binary",
		"url": ruleSetBase + repo + "/rule-set/" + file, "download_detour": "proxy", "update_interval": "3d"}
}

// SingBox — полный клиентский профиль: TUN, автовыбор лучшего канала, раздельная маршрутизация.
func SingBox(u *store.User, eps []Endpoint, st store.Settings) []byte {
	tags := make([]string, 0, len(eps))
	outs := []M{}
	for _, ep := range eps {
		tags = append(tags, ep.Name)
		outs = append(outs, singboxOutbound(ep, u))
	}
	if len(tags) == 0 {
		tags = []string{"direct"}
	}
	outbounds := append([]M{
		{"type": "selector", "tag": "proxy", "outbounds": append([]string{"auto"}, tags...), "default": "auto"},
		{"type": "urltest", "tag": "auto", "outbounds": tags,
			"url": "https://www.gstatic.com/generate_204", "interval": "3m", "tolerance": 80, "idle_timeout": "30m"},
	}, outs...)
	outbounds = append(outbounds, M{"type": "direct", "tag": "direct"})

	rules := []M{
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
		{"ip_is_private": true, "outbound": "direct"},
	}
	dnsRules := []M{}
	var sets []M
	if st.BlockAds {
		sets = append(sets, ruleSet("ads", "sing-geosite", "geosite-category-ads-all.srs"))
		rules = append(rules, M{"rule_set": "ads", "action": "reject"})
		dnsRules = append(dnsRules, M{"rule_set": "ads", "action": "reject"})
	}
	if st.SplitRU {
		sets = append(sets,
			ruleSet("geosite-ru", "sing-geosite", "geosite-category-ru.srs"),
			ruleSet("geoip-ru", "sing-geoip", "geoip-ru.srs"))
		rules = append(rules,
			M{"domain_suffix": []string{".ru", ".su", ".xn--p1ai"}, "outbound": "direct"},
			M{"rule_set": []string{"geosite-ru", "geoip-ru"}, "outbound": "direct"})
		dnsRules = append(dnsRules,
			M{"domain_suffix": []string{".ru", ".su", ".xn--p1ai"}, "server": "local"},
			M{"rule_set": "geosite-ru", "server": "local"})
	}

	cfg := M{
		"log": M{"level": "warn", "timestamp": true},
		"dns": M{
			"servers": []M{
				{"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "proxy"},
				{"type": "local", "tag": "local"},
			},
			"rules":    dnsRules,
			"final":    "remote",
			"strategy": "prefer_ipv4",
		},
		"inbounds": []M{
			{"type": "tun", "tag": "tun-in", "address": []string{"172.19.0.1/30", "fdfe:dcba:9876::1/126"},
				"auto_route": true, "strict_route": true, "stack": "mixed"},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		"outbounds": outbounds,
		"route": M{
			"rules": rules, "rule_set": sets, "final": "proxy",
			"auto_detect_interface": true, "default_domain_resolver": "local",
		},
		"experimental": M{"cache_file": M{"enabled": true}},
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return b
}

// ---------- mihomo / Clash Meta ----------
// YAML — надмножество JSON, поэтому профиль отдаётся JSON-ом: mihomo читает его как YAML без потерь.

func Mihomo(u *store.User, eps []Endpoint, st store.Settings) []byte {
	var proxies []M
	var names []string
	for _, ep := range eps {
		n := ep.Node
		p := M{"name": ep.Name, "server": ep.Server, "port": ep.Port, "udp": true}
		switch ep.Transport {
		case "reality":
			p["type"] = "vless"
			p["uuid"] = u.UUID
			p["network"] = "tcp"
			p["tls"] = true
			p["flow"] = "xtls-rprx-vision"
			p["servername"] = n.Reality.SNI
			p["client-fingerprint"] = "chrome"
			p["reality-opts"] = M{"public-key": n.Reality.PublicKey, "short-id": firstOr(n.Reality.ShortIDs, "")}
		case "hysteria2":
			p["type"] = "hysteria2"
			p["password"] = u.Password
			p["sni"] = ep.sni(hostOnly(n.Hysteria2.Masquerade, "www.bing.com"))
			p["alpn"] = []string{"h3"}
			p["skip-cert-verify"] = !ep.ACME
			if !ep.ACME && n.CertSHA256 != "" {
				p["fingerprint"] = n.CertSHA256
			}
			if n.Hysteria2.Obfs {
				p["obfs"] = "salamander"
				p["obfs-password"] = n.Hysteria2.ObfsPass
			}
		case "tuic":
			p["type"] = "tuic"
			p["uuid"] = u.UUID
			p["password"] = u.Password
			p["alpn"] = []string{"h3"}
			p["congestion-controller"] = "bbr"
			p["udp-relay-mode"] = "native"
			p["skip-cert-verify"] = !ep.ACME
			if ep.ACME {
				p["sni"] = n.TLSDomain
			}
		case "anytls":
			p["type"] = "anytls"
			p["password"] = u.Password
			p["sni"] = ep.sni(n.AnyTLS.SNI)
			p["client-fingerprint"] = "chrome"
			p["skip-cert-verify"] = !ep.ACME
		case "cdn":
			p["type"] = "vless"
			p["uuid"] = u.UUID
			p["tls"] = true
			p["servername"] = n.CDN.Domain
			p["client-fingerprint"] = "chrome"
			p["network"] = "ws"
			p["ws-opts"] = M{"path": n.CDN.Path + "?ed=2048", "headers": M{"Host": n.CDN.Domain}}
		}
		proxies = append(proxies, p)
		names = append(names, ep.Name)
	}
	if len(names) == 0 {
		names = []string{"DIRECT"}
	}
	const auto, sel = "⚡ Авто", "🌐 Прокси"
	rules := []string{"GEOIP,private,DIRECT,no-resolve"}
	if st.BlockAds {
		rules = append(rules, "GEOSITE,category-ads-all,REJECT")
	}
	if st.SplitRU {
		rules = append(rules, "DOMAIN-SUFFIX,ru,DIRECT", "DOMAIN-SUFFIX,su,DIRECT", "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
			"GEOSITE,category-ru,DIRECT", "GEOIP,RU,DIRECT")
	}
	rules = append(rules, "MATCH,"+sel)
	cfg := M{
		"mixed-port": 7890, "allow-lan": false, "mode": "rule", "log-level": "warning",
		"unified-delay": true, "tcp-concurrent": true, "global-client-fingerprint": "chrome",
		"geodata-mode": true,
		"dns": M{
			"enable": true, "ipv6": false, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
			"nameserver":              []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"},
			"proxy-server-nameserver": []string{"https://77.88.8.8/dns-query", "https://1.1.1.1/dns-query"},
			"nameserver-policy":       M{"geosite:category-ru": []string{"https://77.88.8.8/dns-query"}},
		},
		"proxies": proxies,
		"proxy-groups": []M{
			{"name": sel, "type": "select", "proxies": append([]string{auto}, names...)},
			{"name": auto, "type": "url-test", "proxies": names,
				"url": "https://www.gstatic.com/generate_204", "interval": 180, "tolerance": 80, "lazy": true},
		},
		"rules": rules,
	}
	if !st.SplitRU {
		delete(cfg["dns"].(M), "nameserver-policy")
	}
	b, _ := json.MarshalIndent(cfg, "", "  ")
	return b
}

// UserInfoHeader — заголовок subscription-userinfo (клиенты показывают срок действия).
func UserInfoHeader(u *store.User) string {
	exp := int64(0)
	if u.ExpiresAt != nil {
		exp = u.ExpiresAt.Unix()
	}
	return fmt.Sprintf("upload=%d; download=%d; total=%d; expire=%d", u.UsedUp, u.UsedDown, u.TrafficLimit, exp)
}

// DetectFormat выбирает формат по User-Agent клиента.
func DetectFormat(ua, explicit string) string {
	switch explicit {
	case "singbox", "sing-box", "json":
		return "singbox"
	case "clash", "mihomo", "yaml":
		return "clash"
	case "links", "base64", "v2ray":
		return "links"
	case "html", "page":
		return "html"
	}
	l := strings.ToLower(ua)
	switch {
	case strings.Contains(l, "hiddify"), strings.Contains(l, "v2ray"), strings.Contains(l, "streisand"),
		strings.Contains(l, "shadowrocket"), strings.Contains(l, "happ"), strings.Contains(l, "nekobox"),
		strings.Contains(l, "nekoray"), strings.Contains(l, "karing"):
		return "links"
	case strings.Contains(l, "sing-box"), strings.Contains(l, "sfa"), strings.Contains(l, "sfi"),
		strings.Contains(l, "sfm"), strings.Contains(l, "sft"):
		return "singbox"
	case strings.Contains(l, "clash"), strings.Contains(l, "mihomo"), strings.Contains(l, "stash"),
		strings.Contains(l, "flclash"), strings.Contains(l, "meta"):
		return "clash"
	case strings.Contains(l, "mozilla"), strings.Contains(l, "chrome"), strings.Contains(l, "safari"):
		return "html"
	}
	return "links"
}

func firstOr(s []string, d string) string {
	if len(s) > 0 {
		return s[0]
	}
	return d
}

func hostOnly(raw, def string) string {
	if raw == "" {
		return def
	}
	if p, err := url.Parse(raw); err == nil && p.Hostname() != "" {
		return p.Hostname()
	}
	return def
}

// Expiry — человекочитаемая дата окончания.
func Expiry(u *store.User) string {
	if u.ExpiresAt == nil {
		return "бессрочно"
	}
	return u.ExpiresAt.In(time.FixedZone("MSK", 3*3600)).Format("02.01.2006")
}
