// mirage — один бинарь для всех ролей: panel | agent | probe.
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"mirage/internal/agent"
	"mirage/internal/api"
	"mirage/internal/demo"
	"mirage/internal/keys"
	"mirage/internal/probe"
	"mirage/internal/store"
)

func usage() {
	fmt.Fprintf(os.Stderr, `mirage %s — панель и агенты обхода DPI

  mirage panel   [-listen :8080] [-data /var/lib/mirage] [-cert f -key f]
  mirage agent   [-config /etc/mirage/agent.json]
  mirage probe   [-config /etc/mirage/probe.json] [-interval 5m] [-once]
  mirage reset-admin [-data /var/lib/mirage] [-user admin]   сброс пароля и 2FA
  mirage restore -data /var/lib/mirage backup.json            восстановление (панель остановлена)
  mirage demo    [-listen :8080]                              демо с вымышленными данными
  mirage version
`, api.Version)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "panel":
		fs := flag.NewFlagSet("panel", flag.ExitOnError)
		listen := fs.String("listen", ":8080", "адрес панели")
		data := fs.String("data", "/var/lib/mirage", "каталог данных")
		cert := fs.String("cert", "", "TLS-сертификат (если панель без обратного прокси)")
		key := fs.String("key", "", "TLS-ключ")
		_ = fs.Parse(args)
		runPanel(*listen, *data, *cert, *key)
	case "agent":
		fs := flag.NewFlagSet("agent", flag.ExitOnError)
		cfg := fs.String("config", "/etc/mirage/agent.json", "конфиг агента")
		_ = fs.Parse(args)
		log.Fatal(agent.Run(*cfg, api.Version))
	case "probe":
		fs := flag.NewFlagSet("probe", flag.ExitOnError)
		cfg := fs.String("config", "/etc/mirage/probe.json", "конфиг пробы")
		every := fs.Duration("interval", 5*time.Minute, "период проверок")
		once := fs.Bool("once", false, "один проход и выход")
		_ = fs.Parse(args)
		if err := probe.Run(*cfg, *every, *once); err != nil {
			log.Fatal(err)
		}
	case "reset-admin":
		fs := flag.NewFlagSet("reset-admin", flag.ExitOnError)
		data := fs.String("data", "/var/lib/mirage", "каталог данных")
		user := fs.String("user", "", "имя админа (по умолчанию — первый)")
		_ = fs.Parse(args)
		st, err := store.Open(filepath.Join(*data, "db.json"))
		if err != nil {
			log.Fatal(err)
		}
		if _, _, _, err := api.Bootstrap(st); err != nil {
			log.Fatal(err)
		}
		pw := keys.Password(16)
		var name, bp string
		err = st.Update(func(db *store.DB) error {
			a := db.Admin(*user)
			if *user == "" && len(db.Settings.Admins) > 0 {
				a = db.Settings.Admins[0]
			}
			if a == nil {
				return fmt.Errorf("админ %q не найден", *user)
			}
			a.PassHash, a.Role, a.TOTPEnabled, a.TOTPSecret = keys.HashPassword(pw), "admin", false, ""
			name, bp = a.Name, db.Settings.BasePath
			db.AddAudit("warn", "cli", "Пароль и 2FA админа «"+a.Name+"» сброшены из консоли")
			return nil
		})
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("логин: %s\nпароль: %s\nпуть панели: %s\n(2FA отключена)\n", name, pw, bp)
	case "restore":
		fs := flag.NewFlagSet("restore", flag.ExitOnError)
		data := fs.String("data", "/var/lib/mirage", "каталог данных")
		_ = fs.Parse(args)
		if fs.NArg() != 1 {
			log.Fatal("укажите файл бэкапа")
		}
		b, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			log.Fatal(err)
		}
		st, err := store.Open(filepath.Join(*data, "db.json"))
		if err != nil {
			log.Fatal(err)
		}
		if err := st.Replace(b); err != nil {
			log.Fatal(err)
		}
		if _, _, _, err := api.Bootstrap(st); err != nil {
			log.Fatal(err)
		}
		fmt.Println("база восстановлена; перезапустите панель: systemctl restart mirage-panel")
	case "demo":
		fs := flag.NewFlagSet("demo", flag.ExitOnError)
		listen := fs.String("listen", ":8080", "адрес")
		data := fs.String("data", "", "каталог данных (по умолчанию временный)")
		_ = fs.Parse(args)
		dir := *data
		if dir == "" {
			dir, _ = os.MkdirTemp("", "mirage-demo-*")
		}
		st, err := store.Open(filepath.Join(dir, "db.json"))
		if err != nil {
			log.Fatal(err)
		}
		if err := demo.Seed(st); err != nil {
			log.Fatal(err)
		}
		if _, _, _, err := api.Bootstrap(st); err != nil {
			log.Fatal(err)
		}
		go demo.Run(st)
		log.Printf("Mirage demo: http://%s/demo/  логин admin, пароль %s", map[bool]string{true: "localhost" + *listen, false: *listen}[strings.HasPrefix(*listen, ":")], demo.Password)
		srv := &http.Server{Addr: *listen, Handler: api.New(st, dir).Handler(), ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	case "version":
		fmt.Println(api.Version)
	default:
		usage()
	}
}

func runPanel(listen, data, cert, key string) {
	st, err := store.Open(filepath.Join(data, "db.json"))
	if err != nil {
		log.Fatal(err)
	}
	user, pass, base, err := api.Bootstrap(st)
	if err != nil {
		log.Fatal(err)
	}
	if pass != "" {
		msg := fmt.Sprintf("Mirage: первый запуск\n  слушает: %s\n  путь:    %s   (откройте http(s)://<адрес-панели>%s)\n  логин:   %s\n  пароль:  %s\n", listen, base, base, user, pass)
		log.Print("\n" + msg)
		_ = os.WriteFile(filepath.Join(data, "initial-credentials.txt"), []byte(msg), 0o600)
	} else {
		log.Printf("панель: %s (путь %s)", listen, base)
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           api.New(st, data).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if cert != "" {
		log.Fatal(srv.ListenAndServeTLS(cert, key))
	}
	log.Fatal(srv.ListenAndServe())
}
