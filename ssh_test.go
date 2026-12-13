package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func testKey(t *testing.T) (ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, signer
}

func jumpServer(t *testing.T, user, host ssh.Signer) string {
	t.Helper()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() == "ferry" && bytes.Equal(key.Marshal(), user.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unexpected identity")
	}}
	cfg.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			raw, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(5 * time.Second))
				conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
				if err != nil {
					return
				}
				defer conn.Close()
				go ssh.DiscardRequests(reqs)
				ch, ok := <-chans
				if !ok {
					return
				}
				var dest struct {
					Host       string
					Port       uint32
					Origin     string
					OriginPort uint32
				}
				if ch.ChannelType() != "direct-tcpip" || ssh.Unmarshal(ch.ExtraData(), &dest) != nil || dest.Host != "internal.invalid" || dest.Port != 2222 {
					ch.Reject(ssh.Prohibited, "unexpected destination")
					return
				}
				stream, req, err := ch.Accept()
				if err != nil {
					return
				}

				go ssh.DiscardRequests(req)
				io.Copy(stream, stream)
				io.WriteString(stream, "<EOF>")
				stream.CloseWrite()
				stream.Close()
				// The client may still be sending channel window updates.
				conn.Wait()
			}()
		}
	}()
	return l.Addr().String()
}

func testAgent(t *testing.T, key ed25519.PrivateKey) {
	t.Helper()
	a := agent.NewKeyring()
	if err := a.Add(agent.AddedKey{PrivateKey: key}); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(t.TempDir(), "a")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	t.Setenv("SSH_AUTH_SOCK", socket)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		agent.ServeAgent(a, c)
	}()
}

func TestJump(t *testing.T) {
	isolated(t)
	userKey, user := testKey(t)
	_, host := testKey(t)
	addr := jumpServer(t, user, host)
	block, err := ssh.MarshalPrivateKey(userKey, "test")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := writeFile(t, "identity", pem.EncodeToMemory(block))
	writeKnownHosts := func(signer ssh.Signer) string {
		return writeFile(t, "known_hosts", []byte(knownhosts.Line([]string{addr}, signer.PublicKey())+"\n"))
	}
	p, err := parseEndpoint(proxySpec{URL: "ssh://ferry@" + addr, IdentityFile: keyPath, KnownHosts: writeKnownHosts(host)}, "")
	if err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	c := config{mode: "proxy", proxy: p, connectTimeout: 2 * time.Second}
	for _, auth := range []string{"key", "agent", "wrong-host-key"} {
		t.Run(auth, func(t *testing.T) {
			cfg := c
			if auth == "agent" {
				cfg.proxy.IdentityFile = ""
				testAgent(t, userKey)
			}
			if auth == "wrong-host-key" {
				cfg.proxy.KnownHosts = writeKnownHosts(user)
			}
			conn, via, err := cfg.connect(t.Context(), "internal.invalid:2222", logger)
			if auth == "wrong-host-key" {
				if err == nil || !strings.Contains(err.Error(), "key mismatch") {
					t.Fatal(err)
				}
				return
			}
			if err != nil || via != "ssh" {
				t.Fatal(via, err)
			}
			defer conn.Close()
			payload := bytes.Repeat([]byte("ssh\x00"), 1<<15)
			var out bytes.Buffer
			if err = relay(conn, bytes.NewReader(payload), &out); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), append(payload, "<EOF>"...)) {
				t.Fatal(out.Len())
			}
		})
	}
}
