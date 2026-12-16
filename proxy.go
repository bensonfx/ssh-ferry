package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

var defaultUserAgent = "ssh-ferry/" + version + " (" + runtime.GOOS + "; " + runtime.GOARCH + ")"

func (p endpoint) proxyRequest(target string) (*http.Request, error) {
	req := &http.Request{
		Method: http.MethodConnect, URL: &url.URL{Host: target, Scheme: "https"}, Host: target,
		Header: make(http.Header),
	}
	req.Header.Set("User-Agent", cmp.Or(p.userAgent, defaultUserAgent))
	auth, err := p.authorization()
	if err != nil {
		return nil, err
	}
	if auth != "" {
		req.Header.Set("Proxy-Authorization", auth)
	}
	return req, nil
}

func (p endpoint) tlsConfig() (*tls.Config, error) {
	host, _, _ := net.SplitHostPort(p.addr)
	cfg := &tls.Config{ServerName: cmp.Or(p.ServerName, host), MinVersion: tls.VersionTLS12}
	if path := os.Getenv("SSL_CERT_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = x509.NewCertPool()
		if !cfg.RootCAs.AppendCertsFromPEM(b) {
			return nil, errors.New("no CA certificate in SSL_CERT_FILE")
		}
	}
	return cfg, nil
}

type transport struct {
	protocol string
	tls      *tls.Conn
	quic     *quic.Conn
}

func (t *transport) close() error {
	if t.quic != nil {
		return t.quic.CloseWithError(0, "")
	}
	return t.tls.NetConn().Close()
}

func handshake(ctx context.Context, cfg *tls.Config, proto string, addresses []string) (*transport, error) {
	cfg = cfg.Clone()
	if proto == "h3" {
		cfg.NextProtos = []string{http3.NextProtoH3}
		return raceAddresses(ctx, addresses, func(ctx context.Context, addr string) (*transport, error) {
			conn, err := quic.DialAddr(ctx, addr, cfg, &quic.Config{KeepAlivePeriod: 15 * time.Second, MaxIdleTimeout: 90 * time.Second})
			if err != nil {
				return nil, err
			}
			return &transport{protocol: "h3", quic: conn}, nil
		}, func(t *transport) { t.close() })
	}
	switch proto {
	case "h2":
		cfg.NextProtos = []string{"h2"}
	case "https":
		cfg.NextProtos = []string{"http/1.1"}
	case "ferry":
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	return raceAddresses(ctx, addresses, func(ctx context.Context, addr string) (*transport, error) {
		raw, err := tcp(ctx, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, cfg)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		negotiated := conn.ConnectionState().NegotiatedProtocol
		if negotiated == "h2" {
			return &transport{protocol: "h2", tls: conn}, nil
		}
		if proto == "h2" {
			raw.Close()
			return nil, errors.New("proxy did not negotiate h2")
		}
		return &transport{protocol: "https", tls: conn}, nil
	}, func(t *transport) { t.close() })
}

func certificateError(err error) bool {
	var verify *tls.CertificateVerificationError
	return errors.As(err, &verify)
}

// Only handshakes race. Neither the proxy credentials nor a CONNECT are
// sent until the winning transport is known. Never replay a CONNECT.
func (c config) choose(ctx context.Context, cfg *tls.Config) (*transport, error) {
	p := c.proxy
	addresses, err := resolveProxyAddresses(ctx, p.addr)
	if err != nil {
		return nil, err
	}
	if p.protocol != "ferry" {
		return handshake(ctx, cfg, p.protocol, addresses)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		t   *transport
		err error
	}
	done := make(chan result)
	start := func(protocol string) {
		go func() {
			t, err := handshake(ctx, cfg, protocol, addresses)
			select {
			case done <- result{t, err}:
			case <-ctx.Done():
				if t != nil {
					t.close()
				}
			}
		}()
	}
	start("h3")
	delay := time.NewTimer(c.delay)
	defer delay.Stop()
	timer := delay.C
	var first error
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer:
			timer = nil
			start("ferry")
		case r := <-done:
			if r.err == nil || certificateError(r.err) {
				return r.t, r.err
			}
			if first != nil {
				return nil, errors.Join(first, r.err)
			}
			first = r.err
			if timer != nil {
				timer = nil
				start("ferry")
			}
		}
	}
}

func resolveProxyAddresses(ctx context.Context, addr string) ([]string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return interleave(ips, port), nil
}

type handshakeResult struct {
	t       *transport
	err     error
	elapsed time.Duration
}

func (c config) prepare(ctx context.Context) handshakeResult {
	start := time.Now()
	cfg, err := c.proxy.tlsConfig()
	if err != nil {
		return handshakeResult{err: err}
	}
	t, err := c.choose(ctx, cfg)
	return handshakeResult{t, err, time.Since(start)}
}

// The unbuffered handoff keeps ownership here if direct wins. No target
// name, CONNECT or proxy credential is needed to prepare the transport.
func (c config) preconnectAfter(ctx context.Context, delay time.Duration) (*time.Timer, <-chan handshakeResult) {
	ready := make(chan handshakeResult)
	timer := time.AfterFunc(delay, func() {
		r := c.prepare(ctx)
		select {
		case ready <- r:
		case <-ctx.Done():
			if r.t != nil {
				r.t.close()
			}
		}
	})
	return timer, ready
}

func (c config) connectHTTP(ctx context.Context, target string, logger *log.Logger, warm <-chan handshakeResult) (tunnel, string, error) {
	req, err := c.proxy.proxyRequest(target)
	if err != nil {
		return nil, "", err
	}
	var r handshakeResult
	if warm == nil {
		r = c.prepare(ctx)
	} else {
		select {
		case r = <-warm:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
	}
	if r.err != nil {
		return nil, "", fmt.Errorf("proxy handshake: %w", r.err)
	}
	t := r.t
	logger.Printf("protocol=%s handshake=%s preconnect=%t", t.protocol, r.elapsed.Round(time.Microsecond), warm != nil)
	// Interrupt blocked writes and reads during setup, then detach the
	// timeout so it can never terminate an established SSH session.
	stop := context.AfterFunc(ctx, func() { t.close() })
	var conn tunnel
	switch t.protocol {
	case "https":
		conn, err = t.connectHTTP1(req)
	case "h2":
		conn, err = t.connectHTTP2(req)
	case "h3":
		conn, err = t.connectHTTP3(ctx, req)
	}
	if !stop() {
		err = ctx.Err()
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		} else {
			t.close()
		}
		return nil, "", fmt.Errorf("%s CONNECT: %w", t.protocol, err)
	}
	return conn, t.protocol, nil
}

func checkStatus(resp *http.Response) error {
	if resp.StatusCode/100 == 2 {
		return nil
	}
	// Do not print untrusted reason phrases, headers or response bodies.
	switch resp.StatusCode {
	case 403:
		return errors.New("HTTP 403, proxy denied CONNECT to this target")
	case 405, 501:
		return fmt.Errorf("HTTP %d, CONNECT refused or unsupported on this transport", resp.StatusCode)
	case 407:
		return errors.New("HTTP 407, check proxy credentials")
	case 502:
		return errors.New("HTTP 502, proxy failed to reach the target")
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode)
}
