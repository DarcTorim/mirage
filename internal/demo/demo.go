// Package demo наполняет панель вымышленными нодами, пользователями и пробами
// и «оживляет» их метрики — чтобы панель можно было посмотреть без серверов.
package demo

import (
	"math/rand/v2"
	"time"

	"mirage/internal/keys"
	"mirage/internal/singbox"
	"mirage/internal/store"
)

const Password = "demo-mirage-2026"

// Seed создаёт демо-данные (если база пуста) и демо-админа admin / Password.
func Seed(st *store.Store) error {
	return st.Update(func(db *store.DB) error {
		db.Settings.Admins = []*store.Admin{{Name: "admin", PassHash: keys.HashPassword(Password), Role: "admin", CreatedAt: time.Now().UTC()}}
		if len(db.Nodes) > 0 {
			return nil
		}
		db.Settings.BasePath = "/demo/"
		db.Settings.PanelURL = ""
		db.Settings.MirrorURLs = []string{"https://mirror.example.net"}
		db.Settings.Telegram = store.Telegram{UserBot: true, BotName: "mirage_demo_bot"}
		nodes := []struct{ name, addr, cc string }{
			{"Франкфурт", "203.0.113.10", "DE"}, {"Хельсинки", "203.0.113.24", "FI"},
			{"Амстердам", "198.51.100.7", "NL"}, {"Стамбул", "198.51.100.40", "TR"},
		}
		for i, x := range nodes {
			n, err := singbox.DefaultNode(x.name, x.addr)
			if err != nil {
				return err
			}
			n.Country = x.cc
			if i == 0 {
				n.TUIC.Enabled = true
				n.CDN.Enabled, n.CDN.Domain = true, "cdn.example.org"
				n.TLSDomain = "fra.example.org"
			}
			db.Nodes = append(db.Nodes, n)
		}
		users := []struct {
			name, note string
			days, gb   int
		}{
			{"ivan", "основной", 30, 200}, {"мама", "телефон", 365, 0}, {"olga", "ноутбук", 12, 100},
			{"dev-team", "офис, 6 устройств", 90, 1000}, {"guest", "на неделю", 2, 20}, {"papa", "", 60, 50},
		}
		for _, x := range users {
			exp := time.Now().Add(time.Duration(x.days) * 24 * time.Hour).UTC()
			u := &store.User{ID: keys.Hex(6), Name: x.name, UUID: keys.UUID(), Password: keys.Password(24),
				SubToken: keys.Token(18), Enabled: true, Note: x.note, ExpiresAt: &exp, LinkCode: keys.Hex(6),
				TrafficLimit: uint64(x.gb) << 30, ResetDay: 1, CreatedAt: time.Now().UTC()}
			u.UsedDown = uint64(rand.Float64() * float64(max(u.TrafficLimit, 40<<30)) * 0.6)
			u.UsedUp = u.UsedDown / 9
			db.Users = append(db.Users, u)
		}
		db.Probes = []*store.Probe{
			{ID: keys.Hex(6), Name: "Дом", Location: "Москва, МТС", Token: keys.Token(24)},
			{ID: keys.Hex(6), Name: "Офис", Location: "Санкт-Петербург, Ростелеком", Token: keys.Token(24)},
		}
		// история трафика за 3 суток
		now := time.Now().UTC().Truncate(time.Hour)
		for h := 72; h > 0; h-- {
			t := now.Add(-time.Duration(h) * time.Hour)
			day := 0.4 + 0.6*float64((t.Hour()+3+24)%24)/23
			db.Hist = append(db.Hist, store.TrafficPoint{At: t,
				Down: uint64((2 + rand.Float64()*3) * day * (1 << 30)), Up: uint64((0.2 + rand.Float64()*0.4) * day * (1 << 30))})
		}
		db.AddEvent("info", "Демо-режим: данные вымышленные")
		return nil
	})
}

// Run имитирует heartbeat нод и результаты проб.
func Run(st *store.Store) {
	type acc struct{ rx, tx uint64 }
	totals := map[string]*acc{}
	verdicts := []string{"ok", "ok", "ok", "ok", "ok", "ok", "throttled"}
	for i := 0; ; i++ {
		st.UpdateNoSave(func(db *store.DB) {
			now := time.Now().UTC()
			for j, n := range db.Nodes {
				if j == 3 { // одна нода «упала»
					continue
				}
				a := totals[n.ID]
				if a == nil {
					a = &acc{rx: uint64(rand.IntN(1 << 34)), tx: uint64(rand.IntN(1 << 32))}
					totals[n.ID] = a
				}
				rx, tx := uint64(rand.IntN(40<<20)+5<<20), uint64(rand.IntN(6<<20)+1<<20)
				a.rx += rx
				a.tx += tx
				n.Status = store.NodeStatus{LastSeen: now, Version: "0.2.0", SingBox: "1.12.12", SingBoxUp: true,
					Load1: 0.2 + rand.Float64()*0.8, MemUsedPct: 25 + rand.Float64()*30, UptimeSec: 86400*12 + int64(i*5),
					RxBytes: a.rx, TxBytes: a.tx, RxRate: float64(rx) / 5, TxRate: float64(tx) / 5,
					Connections: 20 + rand.IntN(60)}
				if len(db.Hist) > 0 {
					db.Hist[len(db.Hist)-1].Down += rx
					db.Hist[len(db.Hist)-1].Up += tx
				}
			}
			for _, u := range db.Users {
				if u.Active(now) {
					u.UsedDown += uint64(rand.IntN(3 << 20))
					u.UsedUp += uint64(rand.IntN(300 << 10))
				}
			}
			if i%6 == 0 {
				for _, p := range db.Probes {
					p.LastSeen = now
					for j, n := range db.Nodes {
						for _, tr := range []string{"reality", "anytls", "hysteria2", "cdn"} {
							if tr == "cdn" && !n.CDN.Enabled {
								continue
							}
							v := verdicts[rand.IntN(len(verdicts))]
							if tr == "hysteria2" && v != "ok" {
								v = "timeout"
							}
							if j == 3 {
								v = "timeout"
							}
							if tr == "hysteria2" && p.Location != "" && j == 1 {
								v = "timeout" // «UDP режется» у одного провайдера
							}
							db.Results[p.ID+"|"+n.ID+"|"+tr] = &store.ProbeResult{ProbeID: p.ID, NodeID: n.ID, Transport: tr,
								OK: v == "ok", Verdict: v, LatencyMs: int64(30 + rand.IntN(70)), At: now}
						}
					}
				}
			}
		})
		time.Sleep(5 * time.Second)
	}
}
