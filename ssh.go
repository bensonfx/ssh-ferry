package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

func (p endpoint) jump(ctx context.Context, target string) (tunnel, error) {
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
	if p.IdentityFile != "" {
		path, err := expand(p.IdentityFile)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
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

	raw, err := tcp(ctx, p.addr)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	cc, chans, reqs, err := ssh.NewClientConn(raw, p.addr, cfg)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("SSH jump handshake: %w", err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	channel, err := client.DialContext(ctx, "tcp", target)
	if err != nil || !stop() {
		client.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, fmt.Errorf("SSH direct-tcpip: %w", err)
	}
	// crypto/ssh's TCP conn embeds ssh.Channel, including its EOF method.
	return &stream{Reader: channel, Writer: channel, fin: channel.(ssh.Channel).CloseWrite, close: client.Close}, nil
}
