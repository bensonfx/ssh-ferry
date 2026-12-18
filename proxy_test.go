package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const testBanner = "SSH-2.0-test\r\n"
const testAuth = "dummy:unit test"

type localProxy struct {
	addr        string
	requests    atomic.Int64
	lastVersion atomic.Int32
}

// Bind TCP and UDP on the same loopback port. The test proxy does not
// resolve or connect to the supplied CONNECT authority.
func startProxy(t testing.TB, target string, h3 bool, status int) *localProxy {
	t.Helper()
	p := new(localProxy)
	token := base64.StdEncoding.EncodeToString([]byte(testAuth))
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		p.lastVersion.Store(int32(r.ProtoMajor))
		if r.Method != "CONNECT" || r.Host != target || r.Header.Get("Proxy-Authorization") != "Basic "+token || r.Header.Get("X-Forwarded-Network") != "" || r.Header.Get("Content-Type") != "" {
			t.Errorf("unexpected CONNECT method, host or headers, received %q %q", r.Method, r.Host)
			w.WriteHeader(400)
			return
		}
		if status == 0 {
			<-r.Context().Done()
			return
		}
		if status == 201 {
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(status)
			w.(http.Flusher).Flush()
			return
		}
		if status != 200 {
			http.Error(w, "sensitive response body", status)
			return
		}
		if r.ProtoMajor == 1 {
			conn, rw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"+testBanner)
			io.Copy(conn, rw.Reader)
			io.WriteString(conn, "<EOF>")
			return
		}
		w.WriteHeader(200)
		io.WriteString(w, testBanner)
		w.(http.Flusher).Flush()
		io.Copy(w, r.Body)
		io.WriteString(w, "<EOF>")
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.addr = srv.Listener.Addr().String()
	saveTestCredential(t, "https", p.addr, testAuth)
	cert := srv.TLS.Certificates[0]
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	t.Setenv("SSL_CERT_FILE", writeFile(t, "ca.pem", ca))
	udp, err := net.ListenPacket("udp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	if h3 {
		s := &http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, Handler: handler}
		go s.Serve(udp)
		t.Cleanup(func() { s.Close() })
	}
	// When h3 is off the open socket silently drops QUIC packets.
	return p
}

// Legacy profile files remain readable. Tests that use explicit proxy URLs
// seed this store; node-scoped credentials are covered by auth tests.
func saveTestCredential(t testing.TB, protocol, addr, plain string) {
	t.Helper()
	p := endpoint{protocol: protocol, addr: addr}
	scope := p.scope()
	token, err := sealLocal(scope, []byte(plain))
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(credential{Proxy: scope, Token: token})
	if err != nil {
		t.Fatal(err)
	}
	path, err := profilePath(scope)
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(path, data, true); err != nil {
		t.Fatal(err)
	}
}

func clearTestCredential(t testing.TB, protocol, addr string) {
	t.Helper()
	path, err := profilePath((endpoint{protocol: protocol, addr: addr}).scope())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestCONNECT(t *testing.T) {
	isolated(t)
	p := startProxy(t, "private.invalid:2222", true, 200)
	for _, test := range []struct {
		protocol string
		major    int32
	}{{"https", 1}, {"h2", 2}, {"http3", 3}, {"ferry", 3}} {
		t.Run(test.protocol, func(t *testing.T) {
			var out, stderr bytes.Buffer
			body := bytes.Repeat([]byte{1, 0, 3, 128, 9, 255}, 256<<10)
			n := p.requests.Load()
			err := run([]string{"--mode", "proxy", "-vv", "--fallback-delay", "1s", "private.invalid", "2222", test.protocol + "://" + p.addr}, bytes.NewReader(body), &out, &stderr)
			if err != nil {
				t.Fatalf("%v, %s", err, stderr.String())
			}
			if p.requests.Load() != n+1 || p.lastVersion.Load() != test.major {
				t.Fatalf("request count=%d, version=%d", p.requests.Load()-n, p.lastVersion.Load())
			}
			if strings.Contains(stderr.String(), testAuth) || strings.Contains(stderr.String(), base64.StdEncoding.EncodeToString([]byte(testAuth))) {
				t.Fatal("leaked proxy auth")
			}
			want := append([]byte(testBanner), body...)
			want = append(want, "<EOF>"...)
			if !bytes.Equal(out.Bytes(), want) {
				t.Fatalf("bad duplex payload: %d, expected %d", out.Len(), len(want))
			}
		})
	}
}

func TestFerryTLSFallback(t *testing.T) {
	isolated(t)
	p := startProxy(t, "[2001:db8::5]:22", false, 200)
	var out, stderr bytes.Buffer
	err := run([]string{"--check", "--fallback-delay", "15ms", "--connect-timeout", "2s", "2001:db8::5", "22", "ferry://" + p.addr}, nil, &out, &stderr)
	if err != nil || p.lastVersion.Load() != 2 || p.requests.Load() != 1 || out.Len() != 0 || !strings.Contains(stderr.String(), "via=h2") {
		t.Fatal(err, stderr.String())
	}
}

func TestFerryRaceOnlyOneCONNECT(t *testing.T) {
	isolated(t)
	p := startProxy(t, "192.0.2.33:22", true, 200)
	for i := 0; i < 6; i++ {
		err := run([]string{"--check", "--fallback-delay", "0", "192.0.2.33", "22", "ferry://" + p.addr}, nil, io.Discard, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
	}
	if p.requests.Load() != 6 {
		t.Errorf("CONNECTs = %d", p.requests.Load())
	}
}

func TestDirectBudget(t *testing.T) {
	isolated(t)
	p := startProxy(t, "10.1.2.3:22", false, 200)
	// The already-expired setup budget prevents a real private network dial.
	c, err := loadConfig(options{}, p.addr)
	if err != nil {
		t.Fatal(err)
	}
	c.directTimeout = -time.Second
	conn, via, err := c.connect(t.Context(), "10.1.2.3:22", traceLogger{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if via != "https" || p.requests.Load() != 1 {
		t.Fatal("budget failure did not use proxy")
	}
}

func TestStatusAndAuth(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", true, 407)
	for _, proto := range []string{"https", "h2", "http3", "ferry"} {
		n := p.requests.Load()
		err := run([]string{"--mode", "proxy", "--check", "remote.test", "22", proto + "://" + p.addr}, nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "407") || strings.Contains(err.Error(), "sensitive") || p.requests.Load() != n+1 {
			t.Fatal(proto, err)
		}
	}
	bad := endpoint{proxySpec: proxySpec{ProxyAuth: "broken-credential", RequireAuth: true}}
	if _, err := bad.proxyRequest("localhost:22"); err == nil || strings.Contains(err.Error(), "broken-credential") {
		t.Fatal("invalid auth not handled safely")
	}
}

func TestCertificateRejection(t *testing.T) {
	isolated(t)
	p := startProxy(t, "private.invalid:22", true, 200)
	for _, proto := range []string{"https", "h2", "http3", "ferry"} {
		c, err := loadConfig(options{mode: "proxy", delay: "1s"}, proto+"://"+p.addr)
		if err != nil {
			t.Fatal(err)
		}
		c.proxy.ServerName = "wrong.invalid"
		_, _, err = c.connect(t.Context(), "private.invalid:22", traceLogger{})
		if !certificateError(err) || p.requests.Load() != 0 {
			t.Fatalf("%s certificate check: %v", proto, err)
		}
	}
}

func TestConnectTimeout(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", true, 0)
	for _, proto := range []string{"https", "h2", "http3"} {
		start := time.Now()
		c, err := loadConfig(options{mode: "proxy", connectTimeout: "150ms"}, proto+"://"+p.addr)
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = c.connect(context.Background(), "remote.test:22", traceLogger{})
		if err == nil || time.Since(start) > 2*time.Second {
			t.Fatal(proto, err)
		}
	}
}

func BenchmarkCONNECT(b *testing.B) {
	isolated(b)
	p := startProxy(b, "private.invalid:22", true, 200)
	logger := traceLogger{}
	for _, proto := range []string{"https", "h2", "http3"} {
		b.Run(proto, func(b *testing.B) {
			c, err := loadConfig(options{mode: "proxy"}, proto+"://"+p.addr)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				conn, _, err := c.connect(b.Context(), "private.invalid:22", logger)
				if err != nil {
					b.Fatal(err)
				}
				conn.Close()
			}
		})
	}
}

func TestCheckUsesProxyEvenForLocalTargets(t *testing.T) {
	isolated(t)
	p := startProxy(t, "127.0.0.1:22", true, 200)
	t.Setenv("SSH_PROXY_MODE", "direct")
	t.Setenv("SSH_PROXY_SERVER", "ferry://"+p.addr)
	var out, log bytes.Buffer
	if err := run([]string{"check", "--fallback-delay", "1s", "127.0.0.1"}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "via=h3") || !strings.Contains(log.String(), p.addr) || p.requests.Load() != 1 || out.Len() != 0 {
		t.Fatal(log.String())
	}
}

func TestNegotiatingHTTPDoesNotGuaranteeCONNECT(t *testing.T) {
	isolated(t)
	p := startProxy(t, "target.invalid:22", true, 405)
	var log bytes.Buffer
	err := run([]string{"check", "--fallback-delay", "1s", "target.invalid", "22", "ferry://" + p.addr}, nil, io.Discard, &log)
	if err == nil || !strings.Contains(err.Error(), "h3 CONNECT: HTTP 405") || strings.Contains(log.String(), "ready") || p.requests.Load() != 1 {
		t.Fatal(err, log.String())
	}
}

func TestFerryHTTP1Only(t *testing.T) {
	isolated(t)
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.Method != "CONNECT" || r.Host != "target.invalid:22" {
			t.Error("expected a standard HTTP/1.1 CONNECT")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer s.Close()
	t.Setenv("SSL_CERT_FILE", writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})))
	addr := s.Listener.Addr().String()
	udp, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	var log bytes.Buffer
	if err := run([]string{"check", "--fallback-delay", "5ms", "target.invalid", "22", "ferry://" + addr}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "via=https") {
		t.Fatal(log.String())
	}
}

func TestPreconnect(t *testing.T) {
	isolated(t)
	p := startProxy(t, "test.invalid:22", true, 200)
	for _, proto := range []string{"https", "h2", "http3"} {
		c, err := loadConfig(options{}, proto+"://"+p.addr)
		if err != nil || !c.preconnect {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		before := p.requests.Load()
		_, warm := c.preconnectAfter(ctx, 0, traceLogger{})
		ready := make(chan handshakeResult, 1)
		select {
		case r := <-warm:
			if r.err != nil {
				t.Fatal(r.err)
			}
			ready <- r
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if p.requests.Load() != before {
			t.Fatal("speculative CONNECT")
		}
		conn, via, err := c.connectHTTP(ctx, "test.invalid:22", traceLogger{}, ready)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if via != c.proxy.protocol || p.requests.Load() != before+1 {
			t.Fatal(via, p.requests.Load())
		}
	}
}

// The first endpoint accepts TCP but never speaks TLS, and drops QUIC.
// Both transports must advance without waiting for half the setup budget.
func TestStalledProxyHandshake(t *testing.T) {
	isolated(t)
	p := startProxy(t, "test.invalid:22", true, 200)
	stalled := startProxy(t, "test.invalid:22", false, 200)
	for _, proto := range []string{"https", "h3"} {
		t.Run(proto, func(t *testing.T) {
			first := stalled.addr
			if proto == "https" {
				l, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer l.Close()
				first = l.Addr().String()
			}
			cfg, err := (endpoint{addr: p.addr}).tlsConfig()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			start := time.Now()
			tr, err := handshake(ctx, cfg, proto, []string{first, p.addr}, traceLogger{})
			if err != nil {
				t.Fatal(err)
			}
			defer tr.close()
			elapsed := time.Since(start)
			t.Logf("second address handshake in %s", elapsed)
			if elapsed >= 2*time.Second || tr.protocol != proto || p.requests.Load() != 0 {
				t.Fatal(elapsed, tr.protocol)
			}
		})
	}
}

func TestVerboseLevelsAndSanitization(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", false, 200)
	encoded := base64.StdEncoding.EncodeToString([]byte(testAuth))
	assertClean := func(t *testing.T, s string) {
		t.Helper()
		for _, secret := range []string{testAuth, "dummy", "unit test", encoded, tokenPrefix, localPrefix} {
			if strings.Contains(s, secret) {
				t.Fatalf("verbose log leaked %q:\n%s", secret, s)
			}
		}
	}

	// Level 1 (-v) and --v: route summary, no level 2/3 details.
	for _, flag := range []string{"-v", "--v"} {
		var out, stderr bytes.Buffer
		err := run([]string{flag, "--mode", "proxy", "--fallback-delay", "5ms", "remote.test", "22", "ferry://" + p.addr}, strings.NewReader(""), &out, &stderr)
		if err != nil {
			t.Fatalf("%s: %v\n%s", flag, err, stderr.String())
		}
		logs := stderr.String()
		assertClean(t, logs)
		for _, want := range []string{"target=remote.test:22", "mode=proxy", "protocol=h2", "ready target=remote.test:22 via=h2"} {
			if !strings.Contains(logs, want) {
				t.Fatalf("%s missing %q:\n%s", flag, want, logs)
			}
		}
		if strings.Contains(logs, "ferry race") || strings.Contains(logs, "relay started") {
			t.Fatalf("%s emitted higher-level trace:\n%s", flag, logs)
		}
	}

	// Level 2 (-vv and stacked -v -v): config, dns, ferry fallback, tls/alpn, http CONNECT.
	for _, flags := range [][]string{{"-vv"}, {"--vv"}, {"-v", "-v"}} {
		var out, stderr bytes.Buffer
		args := append(append([]string{}, flags...), "--check", "--fallback-delay", "5ms", "remote.test", "22", "ferry://"+p.addr)
		if err := run(args, nil, &out, &stderr); err != nil {
			t.Fatalf("%v: %v\n%s", flags, err, stderr.String())
		}
		logs := stderr.String()
		assertClean(t, logs)
		for _, want := range []string{"config=", "ferry race start=h3", "ferry fallback start=tls", "tls addr=", "alpn=\"h2\"", "http CONNECT target=remote.test:22", "status=200"} {
			if !strings.Contains(logs, want) {
				t.Fatalf("%v missing %q:\n%s", flags, want, logs)
			}
		}
		if strings.Contains(logs, "dial[") || strings.Contains(logs, "relay started") {
			t.Fatalf("%v emitted level-3 trace:\n%s", flags, logs)
		}
	}

	// Level 3 (-vvv): per-address dial and relay byte counters.
	addr, _ := localEcho(t, "127.0.0.1")
	host, port, _ := net.SplitHostPort(addr)
	var out, stderr bytes.Buffer
	if err := run([]string{"-vvv", host, port}, strings.NewReader("hello"), &out, &stderr); err != nil {
		t.Fatalf("-vvv direct: %v\n%s", err, stderr.String())
	}
	logs := stderr.String()
	assertClean(t, logs)
	for _, want := range []string{"config=", "dns host=", "relay started", "relay finished upload_bytes=5"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("-vvv missing %q:\n%s", want, logs)
		}
	}
}

func TestInterimCONNECTResponse(t *testing.T) {
	for _, proto := range []string{"https", "http2", "http3"} {
		t.Run(proto, func(t *testing.T) {
			isolated(t)
			p := startProxy(t, "remote.test:22", true, 201)
			var log bytes.Buffer
			if err := run([]string{"check", "-vv", "remote.test", "22", proto + "://" + p.addr}, nil, io.Discard, &log); err != nil || !strings.Contains(log.String(), "status=201") || p.requests.Load() != 1 {
				t.Fatal(err, log.String())
			}
		})
	}
}
