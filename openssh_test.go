package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Optional smoke test of an installed OpenSSH client driving the actual
// executable. The loopback server acknowledges an exec request with a fixed
// message and never executes anything.
func TestOpenSSH(t *testing.T) {
	if os.Getenv("SSH_FERRY_OPENSSH_TEST") != "1" {
		t.Skip("make openssh-test enables this test")
	}
	for _, tc := range []struct{ name, command string }{
		{"default", `ProxyCommand="$SSH_FERRY_TEST_BIN" %h %p`},
		{"explicit-proxy", `ProxyCommand="$SSH_FERRY_TEST_BIN" %h %p test.example.com:443`},
	} {
		t.Run(tc.name, func(t *testing.T) { testOpenSSHCommand(t, tc.command) })
	}
}

func testOpenSSHCommand(t *testing.T, command string) {
	isolated(t)
	bin, err := filepath.Abs("./ssh-ferry")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_FERRY_TEST_BIN", bin)
	t.Setenv("SHELL", "/bin/sh")
	key, client := testKey(t)
	_, server := testKey(t)
	block, err := ssh.MarshalPrivateKey(key, "ephemeral")
	if err != nil {
		t.Fatal(err)
	}
	id := writeFile(t, "test_key", pem.EncodeToMemory(block))
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()
	hosts := writeFile(t, "known_hosts", []byte(knownhosts.Line([]string{addr}, server.PublicKey())+"\n"))
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() == "localtest" && bytes.Equal(k.Marshal(), client.PublicKey().Marshal()) {
			return nil, nil
		}
		return nil, errors.New("unexpected test key")
	}}
	cfg.AddHostKey(server)
	go func() {
		raw, err := l.Accept()
		if err != nil {
			return
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(8 * time.Second))
		conn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(reqs)
		ch, ok := <-chans
		if !ok || ch.ChannelType() != "session" {
			return
		}
		session, req, err := ch.Accept()
		if err != nil {
			return
		}

		for r := range req {
			if r.Type != "exec" {
				r.Reply(false, nil)
				continue
			}
			r.Reply(true, nil)
			io.WriteString(session, "proxycommand verified\n")
			session.CloseWrite()
			session.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
			// Let OpenSSH send SSH_MSG_DISCONNECT after the channel closes.
			session.Close()
			conn.Wait()
			return
		}
	}()
	_, port, _ := net.SplitHostPort(addr)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "IdentityAgent=none",
		"-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", fmt.Sprintf("UserKnownHostsFile=%q", hosts), "-o", command,
		"-i", id, "-p", port, "localtest@127.0.0.1", "test")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	result, err := cmd.Output()
	if err != nil || string(result) != "proxycommand verified\n" {
		t.Fatalf("OpenSSH: %v, %q, %s", err, result, stderr.String())
	}
}
