package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestHelp(t *testing.T) {
	isolated(t)
	t.Setenv("SSH_PROXY_CONFIG", writeFile(t, "invalid", []byte("invalid")))
	t.Setenv("PROXY_AUTH", "private-placeholder")
	for _, tc := range []struct{ command, want string }{
		{"help", "ProxyCommand ssh-ferry %h %p work"}, {"help", "ProxyCommand ssh-ferry --mode proxy %h %p work"}, {"-h", "ssh-ferry setup"}, {"--help", "ssh-ferry check"},
		{"help setup", "--from-env"}, {"setup --help", "--token-stdin"}, {"help auth", "auth set"},
		{"auth --help", "token alice"}, {"token --help", "--from-env"}, {"help check", "--mode direct"},
		{"check --help", "--check"}, {"help cache", "cache clear HOST"}, {"cache --help", "adaptive"},
		{"help options", "--direct-timeout"}, {"proxy --help", "ssh://"}, {"help proxy", "ferry://"},
		{"help proxy", "socks5://"}, {"help rm", "rm NAME"}, {"help export", "--password-stdin"},
		{"help import", "--replace"}, {"help rename", "rename OLD NEW"},
	} {
		var out, log bytes.Buffer
		if err := run(strings.Fields(tc.command), nil, &out, &log); err != nil || log.Len() != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "private-placeholder") {
			t.Fatal(tc.command, err, log.String())
		}
	}
	for _, args := range [][]string{{"check"}, {"help", "invalid"}} {
		var out, log bytes.Buffer
		if err := run(args, nil, &out, &log); err == nil {
			t.Fatal(args)
		}
	}
}
