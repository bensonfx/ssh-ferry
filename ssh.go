package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

var (
	sshKeepAliveInterval = 15 * time.Second
	sshKeepAliveTimeout  = 10 * time.Second
)

type sshTunnel struct {
	ch        ssh.Channel
	client    *ssh.Client
	kaErr     atomic.Pointer[error]
	done      chan struct{}
	closeOnce sync.Once
}

func (s *sshTunnel) Read(b []byte) (int, error) {
	n, err := s.ch.Read(b)
	if err != nil {
		if ke := s.kaErr.Load(); ke != nil {
			return n, *ke
		}
	}
	return n, err
}

func (s *sshTunnel) Write(b []byte) (int, error) {
	n, err := s.ch.Write(b)
	if err != nil {
		if ke := s.kaErr.Load(); ke != nil {
			return n, *ke
		}
	}
	return n, err
}

func (s *sshTunnel) CloseWrite() error { return s.ch.CloseWrite() }

func (s *sshTunnel) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		err = s.client.Close()
	})
	return err
}

func (s *sshTunnel) watchKeepAlive(addr string, interval, timeout time.Duration, logger traceLogger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			res := make(chan error, 1)
			go func() {
				_, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil)
				res <- err
			}()
			timer := time.NewTimer(timeout)
			var err error
			select {
			case <-s.done:
				timer.Stop()
				return
			case err = <-res:
				timer.Stop()
			case <-timer.C:
				err = fmt.Errorf("SSH jump %s did not respond to keepalive within %s", addr, timeout)
			}
			if err != nil {
				msg := fmt.Errorf("SSH jump %s keepalive failed: %w", addr, err)
				if err.Error() == fmt.Sprintf("SSH jump %s did not respond to keepalive within %s", addr, timeout) {
					msg = err
				}
				s.kaErr.CompareAndSwap(nil, &msg)
				logger.logf(1, "ssh jump=%s keepalive timeout err=%v", addr, msg)
				_ = s.client.Close()
				return
			}
		}
	}
}

func (p endpoint) jump(ctx context.Context, target string, logger traceLogger) (tunnel, error) {
	hosts := p.KnownHosts
	if hosts == "" {
		hosts = "~/.ssh/known_hosts"
	}
	path, err := expand(hosts)
	if err != nil {
		return nil, err
	}
	verify, err := knownhosts.New(path)
	if err != nil {
		return nil, fmt.Errorf("SSH known_hosts: %w", err)
	}

	cfg := &ssh.ClientConfig{User: p.user, HostKeyCallback: verify}
	authMode := "agent"
	if p.IdentityFile != "" {
		authMode = "identity_file"
		idPath, err := expand(p.IdentityFile)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(idPath)
		if err != nil {
			return nil, err
		}
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("SSH identity (use an agent for encrypted keys): %w", err)
		}
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
	} else {
		socket := os.Getenv("SSH_AUTH_SOCK")
		if socket == "" {
			return nil, errors.New("SSH jump requires identity_file or SSH_AUTH_SOCK")
		}
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, fmt.Errorf("SSH agent: %w", err)
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		cfg.Auth = []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(conn).Signers)}
	}

	logger.logf(2, "ssh jump addr=%s user=%s auth=%s known_hosts=%s", p.addr, p.user, authMode, path)
	raw, err := tcp(ctx, p.addr)
	if err != nil {
		return nil, fmt.Errorf("SSH jump dial (%s): %w", p.addr, err)
	}
	hsStop := context.AfterFunc(ctx, func() { raw.Close() })
	hsStart := time.Now()
	cc, chans, reqs, err := ssh.NewClientConn(raw, p.addr, cfg)
	if !hsStop() {
		raw.Close()
		return nil, fmt.Errorf("SSH jump handshake (%s) timed out: %w", p.addr, ctx.Err())
	}
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("SSH jump handshake (%s): %w", p.addr, err)
	}
	logger.logf(2, "ssh handshake elapsed=%s", time.Since(hsStart).Round(time.Microsecond))
	client := ssh.NewClient(cc, chans, reqs)
	dialStop := context.AfterFunc(ctx, func() { client.Close() })
	dialStart := time.Now()
	channel, err := client.DialContext(ctx, "tcp", target)
	if err != nil || !dialStop() {
		client.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("SSH jump %s timed out reaching target %s: %w", p.addr, target, ctx.Err())
		}
		return nil, fmt.Errorf("SSH jump %s direct-tcpip to %s: %w", p.addr, target, err)
	}
	logger.logf(2, "ssh direct-tcpip target=%s elapsed=%s", target, time.Since(dialStart).Round(time.Microsecond))
	// crypto/ssh's TCP conn embeds ssh.Channel, including its EOF method.
	t := &sshTunnel{ch: channel.(ssh.Channel), client: client, done: make(chan struct{})}
	if sshKeepAliveInterval > 0 && sshKeepAliveTimeout > 0 {
		go t.watchKeepAlive(p.addr, sshKeepAliveInterval, sshKeepAliveTimeout, logger)
	}
	return t, nil
}
