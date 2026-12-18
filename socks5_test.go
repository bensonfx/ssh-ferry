package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type socksRequest struct {
	atyp byte
	host string
	port uint16
	auth bool
}

type socksTestServerConfig struct {
	authUser, authPass string
	method             byte
	replyCode          byte
	stall              bool
}

type socksTestServer struct {
	addr     string
	requests chan socksRequest
}

func startSocksServer(t testing.TB, cfg socksTestServerConfig) *socksTestServer {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	s := &socksTestServer{addr: listener.Addr().String(), requests: make(chan socksRequest, 32)}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.handle(conn, cfg)
		}
	}()
	return s
}

func (s *socksTestServer) handle(conn net.Conn, cfg socksTestServerConfig) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if cfg.stall {
		io.Copy(io.Discard, conn)
		return
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil || greeting[0] != 5 {
		return
	}
	methods := make([]byte, greeting[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	offered := func(method byte) bool { return bytes.IndexByte(methods, method) >= 0 }
	selected := cfg.method
	if selected == 0 {
		if cfg.authUser != "" {
			if offered(0x02) {
				selected = 0x02
			} else {
				selected = 0xff
			}
		} else if offered(0x00) {
			selected = 0x00
		} else {
			selected = 0xff
		}
	}
	if _, err := conn.Write([]byte{5, selected}); err != nil {
		return
	}
	if selected == 0xff {
		return
	}
	authenticated := false
	switch selected {
	case 0x00:
	case 0x02:
		var auth [2]byte
		if _, err := io.ReadFull(conn, auth[:]); err != nil || auth[0] != 1 {
			return
		}
		user := make([]byte, auth[1])
		if _, err := io.ReadFull(conn, user); err != nil {
			return
		}
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		pass := make([]byte, length[0])
		if _, err := io.ReadFull(conn, pass); err != nil {
			return
		}
		if cfg.authUser != "" && (string(user) != cfg.authUser || string(pass) != cfg.authPass) {
			conn.Write([]byte{1, 1})
			return
		}
		if _, err := conn.Write([]byte{1, 0}); err != nil {
			return
		}
		authenticated = true
	default:
		return
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil || head[0] != 5 || head[1] != 1 || head[2] != 0 {
		return
	}
	request := socksRequest{atyp: head[3], auth: authenticated}
	switch head[3] {
	case 1:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		request.host = net.IP(ip).String()
	case 4:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(conn, ip); err != nil {
			return
		}
		request.host = net.IP(ip).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return
		}
		name := make([]byte, length[0])
		if _, err := io.ReadFull(conn, name); err != nil {
			return
		}
		request.host = string(name)
	default:
		return
	}
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return
	}
	request.port = uint16(port[0])<<8 | uint16(port[1])
	select {
	case s.requests <- request:
	default:
	}
	if cfg.replyCode != 0 {
		conn.Write([]byte{5, cfg.replyCode, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if _, err := io.WriteString(conn, testBanner); err != nil {
		return
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := conn.Read(buf)
		if n > 0 {
			if _, writeErr := conn.Write(buf[:n]); writeErr != nil {
				return
			}
		}
		if err != nil {
			break
		}
	}
	io.WriteString(conn, "<EOF>")
}

func TestSOCKS5EndpointParsing(t *testing.T) {
	isolated(t)
	for _, tc := range []struct{ url, protocol, addr, display string }{
		{"socks5://proxy.example.com", "socks5", "proxy.example.com:1080", "socks5://proxy.example.com:1080"},
		{"socks5h://proxy.example.com:1081", "socks5h", "proxy.example.com:1081", "socks5h://proxy.example.com:1081"},
	} {
		p, err := parseEndpoint(proxySpec{URL: tc.url}, "")
		if err != nil || p.protocol != tc.protocol || p.addr != tc.addr || p.displayURL() != tc.display {
			t.Fatalf("%s: %+v %v", tc.url, p, err)
		}
	}
	p, err := parseEndpoint(proxySpec{URL: "socks5://proxy.example.com"}, "socks5h")
	if err != nil || p.protocol != "socks5h" || p.displayURL() != "socks5h://proxy.example.com:1080" {
		t.Fatal("SOCKS override", p, err)
	}
	for _, bad := range []string{"socks://proxy.example.com", "socks4://proxy.example.com", "socks5://u:pass@proxy.example.com"} {
		if _, err := parseEndpoint(proxySpec{URL: bad}, ""); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	for _, tc := range []struct{ url, override string }{
		{"socks5://proxy.example.com", "https"},
		{"https://proxy.example.com", "socks5"},
		{"socks5://proxy.example.com", "ssh"},
	} {
		if _, err := parseEndpoint(proxySpec{URL: tc.url}, tc.override); err == nil {
			t.Fatalf("accepted %s override on %s", tc.override, tc.url)
		}
	}
	if (&endpoint{protocol: "https", addr: "proxy.example.com:443"}).scope() == (&endpoint{protocol: "socks5", addr: "proxy.example.com:443"}).scope() {
		t.Fatal("SOCKS and HTTP credentials share a scope")
	}
	if (&endpoint{protocol: "socks5", addr: "proxy.example.com:443"}).scope() != (&endpoint{protocol: "socks5h", addr: "proxy.example.com:443"}).scope() {
		t.Fatal("SOCKS5 and SOCKS5h should share credentials")
	}
}

func TestSOCKS5CredentialsAreSeparateFromHTTP(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"proxies":{"web":{"url":"https://proxy.example.com:443"},"sock":{"url":"socks5://proxy.example.com:443"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	var out, stderr bytes.Buffer
	if err := run([]string{"key", "web", "--user", "dummy", "--password-stdin"}, strings.NewReader("unit test"), &out, &stderr); err != nil {
		t.Fatal(err)
	}
	web, err := loadConfig(options{mode: "proxy"}, "web")
	if err != nil {
		t.Fatal(err)
	}
	if body, err := web.proxy.credentialBytes(true); err != nil || string(body) != testAuth {
		t.Fatal("HTTP credential missing", err)
	}
	sock, err := loadConfig(options{mode: "proxy"}, "sock")
	if err != nil {
		t.Fatal(err)
	}
	if body, err := sock.proxy.credentialBytes(true); err != nil || body != nil {
		t.Fatal("HTTP credential reused for SOCKS", err)
	}
	if sock.preconnect {
		t.Fatal("SOCKS should not preconnect")
	}
}

func TestSOCKS5Relay(t *testing.T) {
	isolated(t)
	server := startSocksServer(t, socksTestServerConfig{})
	for _, tc := range []struct {
		protocol, host string
		atyp           byte
	}{
		{"socks5h", "private.invalid", 3},
		{"socks5", "127.0.0.1", 1},
		{"socks5h", "2001:db8::5", 4},
	} {
		t.Run(tc.protocol+"/"+tc.host, func(t *testing.T) {
			var out, stderr bytes.Buffer
			body := bytes.Repeat([]byte{1, 0, 3, 128, 9, 255}, 64<<10)
			err := run([]string{"--mode", "proxy", tc.host, "2222", tc.protocol + "://" + server.addr}, bytes.NewReader(body), &out, &stderr)
			if err != nil {
				t.Fatalf("%v, %s", err, stderr.String())
			}
			request := <-server.requests
			if request.atyp != tc.atyp || request.host != tc.host || request.port != 2222 {
				t.Fatalf("request %+v", request)
			}
			want := append([]byte(testBanner), body...)
			want = append(want, "<EOF>"...)
			if !bytes.Equal(out.Bytes(), want) {
				t.Fatalf("payload %d, expected %d", out.Len(), len(want))
			}
		})
	}
}

func TestSOCKS5LocalAndRemoteDNS(t *testing.T) {
	isolated(t)
	server := startSocksServer(t, socksTestServerConfig{})
	for _, tc := range []struct {
		protocol string
		domain   bool
	}{
		{"socks5", false},
		{"socks5h", true},
	} {
		if err := run([]string{"check", "localhost", "22", tc.protocol + "://" + server.addr}, nil, io.Discard, io.Discard); err != nil {
			t.Fatal(tc.protocol, err)
		}
		request := <-server.requests
		if tc.domain {
			if request.atyp != 3 || request.host != "localhost" {
				t.Fatal("socks5h did not send the domain", request)
			}
		} else {
			ip := net.ParseIP(request.host)
			if request.atyp == 3 || ip == nil || !ip.IsLoopback() {
				t.Fatal("socks5 did not resolve locally", request)
			}
		}
	}
}

func TestSOCKS5Authentication(t *testing.T) {
	isolated(t)
	server := startSocksServer(t, socksTestServerConfig{authUser: "dummy", authPass: "unit test"})
	saveTestCredential(t, "socks5h", server.addr, testAuth)
	var stderr bytes.Buffer
	if err := run([]string{"check", "private.invalid", "22", "socks5h://" + server.addr}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	if request := <-server.requests; !request.auth {
		t.Fatal("authentication was not used")
	}
	if strings.Contains(stderr.String(), testAuth) {
		t.Fatal("leaked proxy auth")
	}

	saveTestCredential(t, "socks5h", server.addr, "dummy:wrong")
	err := run([]string{"check", "private.invalid", "22", "socks5h://" + server.addr}, nil, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "authentication failed") || strings.Contains(err.Error(), "wrong") {
		t.Fatal(err)
	}
	select {
	case request := <-server.requests:
		t.Fatal("request sent after authentication failure", request)
	default:
	}

	clearTestCredential(t, "socks5h", server.addr)
	err = run([]string{"check", "private.invalid", "22", "socks5h://" + server.addr}, nil, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "requires a username and password") {
		t.Fatal(err)
	}
}

func TestSOCKS5Errors(t *testing.T) {
	isolated(t)
	rejected := startSocksServer(t, socksTestServerConfig{method: 0xff})
	saveTestCredential(t, "socks5h", rejected.addr, testAuth)
	err := run([]string{"check", "private.invalid", "22", "socks5h://" + rejected.addr}, nil, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "rejected all offered") {
		t.Fatal(err)
	}
	refused := startSocksServer(t, socksTestServerConfig{replyCode: 5})
	err = run([]string{"check", "private.invalid", "22", "socks5h://" + refused.addr}, nil, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "connection refused") {
		t.Fatal(err)
	}
	if request := <-refused.requests; request.host != "private.invalid" {
		t.Fatal(request)
	}
}

func TestSOCKS5TimeoutAndCancel(t *testing.T) {
	isolated(t)
	server := startSocksServer(t, socksTestServerConfig{stall: true})
	c, err := loadConfig(options{mode: "proxy", connectTimeout: "150ms"}, "socks5h://"+server.addr)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, _, err = c.connect(t.Context(), "private.invalid:22", traceLogger{}); err == nil || time.Since(start) > 2*time.Second {
		t.Fatal(err, time.Since(start))
	}
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	if _, _, err = c.connect(ctx, "private.invalid:22", traceLogger{}); err == nil {
		t.Fatal("cancelled SOCKS5 connection succeeded")
	}
}

func TestSOCKS5ViaOutputAndProtocolOverride(t *testing.T) {
	isolated(t)
	server := startSocksServer(t, socksTestServerConfig{})
	var stderr bytes.Buffer
	err := run([]string{"check", "private.invalid", "22", "socks5h://" + server.addr}, nil, io.Discard, &stderr)
	if err != nil || !strings.Contains(stderr.String(), "via=socks5h") {
		t.Fatal(err, stderr.String())
	}
	<-server.requests
	stderr.Reset()
	err = run([]string{"--mode", "proxy", "--check", "--protocol", "socks5", "localhost", "22", "socks5h://" + server.addr}, nil, io.Discard, &stderr)
	if err != nil || !strings.Contains(stderr.String(), "via=socks5") {
		t.Fatal(err, stderr.String())
	}
	request := <-server.requests
	if request.atyp == 3 {
		t.Fatal("protocol override did not switch to local DNS", request)
	}
}

func TestSOCKSRequiredAuthentication(t *testing.T) {
	isolated(t)
	p := endpoint{protocol: "socks5h", addr: "proxy.example.com:1080", proxySpec: proxySpec{RequireAuth: true}}
	saveTestCredential(t, p.protocol, p.addr, testAuth)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	client.SetDeadline(time.Now().Add(time.Second))
	go func() {
		var greeting [3]byte
		if _, err := io.ReadFull(server, greeting[:]); err != nil || greeting != [3]byte{5, 1, 2} {
			server.Close()
			return
		}
		server.Write([]byte{5, 0})
	}()
	if _, _, err := p.socksHandshake(client, socksTarget{}, ""); err == nil || !strings.Contains(err.Error(), "anonymous") {
		t.Fatal("authentication downgrade", err)
	}
	if err := run([]string{"add", "sock", "socks5h://proxy.example.com", "--stdin"}, strings.NewReader("u:"+strings.Repeat("p", 256)), io.Discard, io.Discard); err == nil {
		t.Fatal("invalid SOCKS password length")
	}
}
