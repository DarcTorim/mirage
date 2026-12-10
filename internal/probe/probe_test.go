package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// сайт-маска: отдаёт 200 КБ; «троттлинг» — отдаёт 16 КБ и замирает.
func maskServer(t *testing.T, throttle bool) (*httptest.Server, int) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("x", 1024))
		for i := 0; i < 200; i++ {
			if throttle && i == 16 {
				w.(http.Flusher).Flush()
				time.Sleep(20 * time.Second)
				return
			}
			_, _ = w.Write(chunk)
		}
	}))
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	RootCAs = pool
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	p, _ := strconv.Atoi(port)
	return srv, p
}

func TestRealityOK(t *testing.T) {
	_, port := maskServer(t, false)
	r := Check(context.Background(), Target{NodeID: "n", Transport: "reality", Host: "127.0.0.1", Port: port, SNI: "example.com"})
	if !r.OK || r.Bytes < 100<<10 {
		t.Fatalf("%+v", r)
	}
}

func TestRealityThrottled(t *testing.T) {
	if testing.Short() {
		t.Skip("долгий тест")
	}
	_, port := maskServer(t, true)
	r := Check(context.Background(), Target{NodeID: "n", Transport: "reality", Host: "127.0.0.1", Port: port, SNI: "example.com"})
	if r.Verdict != "throttled" {
		t.Fatalf("ожидался троттлинг: %+v", r)
	}
}

func TestTLSBlocked(t *testing.T) {
	// сервер, рвущий соединение сразу после ClientHello — как DPI с RST
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 512)
			_, _ = c.Read(buf)
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	r := Check(context.Background(), Target{Transport: "anytls", Host: "127.0.0.1", Port: port, SNI: "x"})
	if r.OK || r.Verdict != "blocked" {
		t.Fatalf("%+v", r)
	}
	_ = tls.VersionTLS13
}

func TestQUICVersionNegotiation(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer pc.Close()
	go func() {
		buf := make([]byte, 2000)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n >= 1200 && buf[0]&0x80 != 0 {
				// минимальный Version Negotiation: form=1, version=0, DCID/SCID, список версий
				resp := []byte{0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
				_, _ = pc.WriteTo(resp, addr)
			}
		}
	}()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	r := Check(context.Background(), Target{Transport: "hysteria2", Host: "127.0.0.1", Port: port})
	if !r.OK {
		t.Fatalf("%+v", r)
	}
	// закрытый порт → таймаут
	pc2, _ := net.ListenPacket("udp", "127.0.0.1:0")
	port2 := pc2.LocalAddr().(*net.UDPAddr).Port
	pc2.Close()
	r = Check(context.Background(), Target{Transport: "tuic", Host: "127.0.0.1", Port: port2})
	if r.OK {
		t.Fatalf("закрытый порт прошёл: %+v", r)
	}
	if p := QUICProbePacket(); len(p) != 1200 || p[0]&0xc0 != 0xc0 || IsVersionNegotiation(p) {
		t.Fatal(fmt.Sprint("пакет пробы: ", p[:6]))
	}
}
