package main

import (
	"bytes"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestFirstByteTimeoutWhenTargetHangs(t *testing.T) {
	isolated(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		<-release
	}))
	defer srv.Close()
	t.Setenv("SSL_CERT_FILE", writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))

	pr, pw := io.Pipe()
	defer pw.Close()
	var out, stderr bytes.Buffer
	start := time.Now()
	err := run([]string{"-v", "--mode", "proxy", "--connect-timeout", "100ms", "internal.invalid", "22", "https://" + srv.Listener.Addr().String()}, pr, &out, &stderr)
	if err == nil || time.Since(start) > 2*time.Second || !strings.Contains(err.Error(), "did not respond within 100ms") {
		t.Fatalf("expected first-byte hang disconnect, got err=%v elapsed=%s stderr=%s", err, time.Since(start), stderr.String())
	}
	if !strings.Contains(stderr.String(), "[ssh-ferry] disconnected") || !strings.Contains(stderr.String(), "via=https") {
		t.Fatalf("missing disconnect log: %s", stderr.String())
	}
}

func TestHalfCloseDrainTimeoutWhenPeerHangs(t *testing.T) {
	isolated(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, testBanner)
				<-release
			}()
		}
	}()

	host, port, _ := net.SplitHostPort(l.Addr().String())
	var out, stderr bytes.Buffer
	start := time.Now()
	err = run([]string{"-v", "--mode", "direct", "--connect-timeout", "100ms", host, port}, strings.NewReader("bye"), &out, &stderr)
	if err == nil || time.Since(start) > 2*time.Second || !strings.Contains(err.Error(), "did not close after local EOF") {
		t.Fatalf("expected half-close drain timeout, got err=%v elapsed=%s stderr=%s", err, time.Since(start), stderr.String())
	}
	if !strings.Contains(stderr.String(), "[ssh-ferry] disconnected") || !strings.Contains(stderr.String(), "download_bytes=14") {
		t.Fatalf("missing disconnect byte stats: %s", stderr.String())
	}
}

func TestIdleTimeoutDisconnectsStalledSession(t *testing.T) {
	isolated(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, testBanner)
				<-release
			}()
		}
	}()

	host, port, _ := net.SplitHostPort(l.Addr().String())
	pr, pw := io.Pipe()
	defer pw.Close()
	var out, stderr bytes.Buffer
	start := time.Now()
	err = run([]string{"-v", "--mode", "direct", "--connect-timeout", "2s", "--idle-timeout", "100ms", host, port}, pr, &out, &stderr)
	if err == nil || time.Since(start) > 2*time.Second || !strings.Contains(err.Error(), "idle for 100ms") {
		t.Fatalf("expected idle timeout disconnect, got err=%v elapsed=%s stderr=%s", err, time.Since(start), stderr.String())
	}
	if !strings.Contains(stderr.String(), "[ssh-ferry] disconnected") || !strings.Contains(stderr.String(), "download_bytes=14") {
		t.Fatalf("missing idle disconnect log: %s", stderr.String())
	}
}

func TestConnectFailureStagesAndLogs(t *testing.T) {
	isolated(t)
	// 1. Proxy accepts TLS handshake, then stalls on CONNECT waiting for target.
	p := startProxy(t, "remote.test:22", false, 0)
	var stderr bytes.Buffer
	err := run([]string{"-v", "--mode", "proxy", "--connect-timeout", "100ms", "remote.test", "22", "https://" + p.addr}, nil, io.Discard, &stderr)
	if err == nil || !strings.Contains(err.Error(), "timed out waiting for proxy") || !strings.Contains(stderr.String(), "connect failed") {
		t.Fatalf("unexpected HTTP CONNECT hang error/log: err=%v stderr=%s", err, stderr.String())
	}

	// 2. SOCKS5 proxy accepts TCP, then stalls during handshake.
	socks := startSocksServer(t, socksTestServerConfig{stall: true})
	stderr.Reset()
	err = run([]string{"-v", "--mode", "proxy", "--connect-timeout", "100ms", "remote.test", "22", "socks5h://" + socks.addr}, nil, io.Discard, &stderr)
	if err == nil || !strings.Contains(err.Error(), "SOCKS5 proxy handshake") || !strings.Contains(stderr.String(), "connect failed") {
		t.Fatalf("unexpected SOCKS5 stall error/log: err=%v stderr=%s", err, stderr.String())
	}
}

func TestSSHJumpKeepAliveDisconnectsHungJump(t *testing.T) {
	isolated(t)
	origInterval, origTimeout := sshKeepAliveInterval, sshKeepAliveTimeout
	sshKeepAliveInterval = 40 * time.Millisecond
	sshKeepAliveTimeout = 40 * time.Millisecond
	t.Cleanup(func() {
		sshKeepAliveInterval = origInterval
		sshKeepAliveTimeout = origTimeout
	})

	userKey, user := testKey(t)
	_, host := testKey(t)
	block, err := ssh.MarshalPrivateKey(userKey, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeFile(t, "identity", pem.EncodeToMemory(block))

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	hosts := writeFile(t, "known_hosts", []byte(knownhosts.Line([]string{addr}, host.PublicKey())+"\n"))

	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() == "ferry" && bytes.Equal(k.Marshal(), user.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(host)

	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				cc, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer cc.Close()
				go func() {
					// Intentionally stall global keepalive@openssh.com requests without replying.
					for range reqs {
						<-release
						return
					}
				}()
				ch := <-chans
				if ch == nil {
					return
				}
				channel, _, err := ch.Accept()
				if err != nil {
					return
				}
				defer channel.Close()
				io.WriteString(channel, testBanner)
				<-release
			}()
		}
	}()

	p, err := parseEndpoint(proxySpec{URL: "ssh://ferry@" + addr, IdentityFile: keyPath, KnownHosts: hosts}, "")
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	logger := newTraceLogger(1, &stderr)
	c := config{mode: "proxy", proxy: p, connectTimeout: 2 * time.Second}
	conn, via, err := c.connect(t.Context(), "internal.invalid:22", logger)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	start := time.Now()
	err = relaySession(conn, pr, io.Discard, relayOptions{
		target:         "internal.invalid:22",
		via:            via,
		firstByteLimit: 2 * time.Second,
		drainTimeout:   2 * time.Second,
		logger:         logger,
	})
	if err == nil || time.Since(start) > 2*time.Second || !strings.Contains(err.Error(), "did not respond to keepalive") {
		t.Fatalf("expected SSH jump keepalive timeout, got err=%v elapsed=%s stderr=%s", err, time.Since(start), stderr.String())
	}
	if !strings.Contains(stderr.String(), "[ssh-ferry] disconnected") {
		t.Fatalf("missing keepalive disconnect log: %s", stderr.String())
	}
}

func TestRelayIdentificationTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, client, server, want string
	}{
		{"partial", testBanner, "SSH-2.0-unfinished", "SSH identification"},
		{"notice", testBanner, "maintenance\r\n", "SSH identification"},
		{"complete", testBanner, "notice\r\n" + testBanner, ""},
		{"other-protocol", "hello", "world", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, peer := net.Pipe()
				defer peer.Close()
				defer local.Close()
				in, input := io.Pipe()
				defer input.Close()
				defer in.Close()
				var out bytes.Buffer
				done := make(chan error, 1)
				go func() {
					done <- relaySession(&stream{Reader: local, Writer: local, close: local.Close, fin: local.Close}, in, &out, relayOptions{
						target: "host.test:22", via: "direct", firstByteLimit: 100 * time.Millisecond,
					})
				}()
				peer.SetDeadline(time.Now().Add(time.Second))
				for _, c := range []byte(tc.client) {
					if _, err := input.Write([]byte{c}); err != nil {
						t.Fatal(err)
					}
					var b [1]byte
					if _, err := io.ReadFull(peer, b[:]); err != nil || b[0] != c {
						t.Fatal("client stream changed", err)
					}
				}
				for _, c := range []byte(tc.server) {
					if _, err := peer.Write([]byte{c}); err != nil {
						t.Fatal(err)
					}
				}
				select {
				case err := <-done:
					if tc.want == "" || err == nil || !strings.Contains(err.Error(), tc.want) {
						t.Fatalf("unexpected early exit: %v", err)
					}
				case <-time.After(250 * time.Millisecond):
					peer.Close()
					err := <-done
					if tc.want != "" || err != nil {
						t.Fatalf("missing timeout or unexpected error: %v", err)
					}
				}
				if out.String() != tc.server {
					t.Fatal("server stream changed")
				}
			})
		})
	}
}

func TestSSHStartupResponse(t *testing.T) {
	for _, tc := range []string{"stalled", "reply", "later-upload", "non-ssh", "continued-upload", "delayed-reply"} {
		t.Run(tc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, peer := net.Pipe()
				defer peer.Close()
				defer local.Close()
				in, input := io.Pipe()
				defer input.Close()
				defer in.Close()
				done := make(chan error, 1)
				const limit = 160 * time.Millisecond
				go func() {
					done <- relaySession(&stream{Reader: local, Writer: local, close: local.Close, fin: local.Close}, in, io.Discard, relayOptions{
						target: "host.test:22", via: "direct", firstByteLimit: limit,
					})
				}()
				peer.SetDeadline(time.Now().Add(2 * time.Second))
				send := func(data string) {
					t.Helper()
					if _, err := io.WriteString(input, data); err != nil {
						t.Fatal(err)
					}
					if _, err := io.CopyN(io.Discard, peer, int64(len(data))); err != nil {
						t.Fatal(err)
					}
				}
				if tc == "non-ssh" {
					send("other\r\n")
				} else {
					send(testBanner)
				}
				if _, err := io.WriteString(peer, testBanner); err != nil {
					t.Fatal(err)
				}
				time.Sleep(limit / 3)
				send("request")
				if tc == "continued-upload" || tc == "delayed-reply" {
					time.Sleep(limit * 5 / 6)
					if tc == "continued-upload" {
						send("more")
					} else if _, err := io.WriteString(peer, "late reply"); err != nil {
						t.Fatal(err)
					}
				}
				if tc == "reply" || tc == "later-upload" {
					time.Sleep(limit / 4)
					if _, err := io.WriteString(peer, "reply"); err != nil {
						t.Fatal(err)
					}
				}
				if tc == "later-upload" {
					time.Sleep(limit)
					send("later")
				}
				select {
				case err := <-done:
					if tc != "stalled" || err == nil || !strings.Contains(err.Error(), "no response") {
						t.Fatalf("unexpected exit: %v", err)
					}
				case <-time.After(2 * limit):
					peer.Close()
					if err := <-done; err != nil || tc == "stalled" {
						t.Fatalf("unexpected result: %v", err)
					}
				}
			})
		})
	}
}
