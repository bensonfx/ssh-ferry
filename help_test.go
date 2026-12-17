package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestHelp(t *testing.T) {
	isolated(t)
	t.Setenv("SSH_PROXY_CONFIG", writeFile(t, "invalid", []byte("invalid")))
	t.Setenv("PROXY_AUTH", "private-placeholder")
	for _, tc := range []struct{ command, want string }{
		{"help", "ProxyCommand ssh-ferry %h %p work"}, {"help", "ProxyCommand ssh-ferry --mode proxy %h %p work"}, {"-h", "ssh-ferry setup"}, {"--help", "ssh-ferry check"},
		{"help setup", "-f work.key"}, {"setup --help", "setup"}, {"help key", "key --gen"},
		{"key --help", "--clear"}, {"help config", "config mode"},
		{"config --help", "direct-timeout"}, {"help check", "-vv"},
		{"check --help", "--check"}, {"help cache", "cache clear HOST"}, {"cache --help", "adaptive"},
		{"help options", "--direct-timeout"}, {"help nodes", "ferry://"}, {"help nodes", "socks5://"},
		{"help set", "--protocol"}, {"set --help", "--server-name"}, {"use --help", "ssh-ferry use"},
		{"help rm", "rm NAME"}, {"help export", "--no-credentials"}, {"help import", "端点身份"},
		{"help rename", "rename OLD NEW"},
	} {
		var out, log bytes.Buffer
		if err := run(strings.Fields(tc.command), nil, &out, &log); err != nil || log.Len() != 0 || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "private-placeholder") {
			t.Fatal(tc.command, err, log.String())
		}
	}
	for _, args := range [][]string{{"help", "proxy"}, {"help", "auth"}, {"help", "token"}, {"help", "invalid"}} {
		if err := run(args, nil, io.Discard, io.Discard); err == nil {
			t.Fatal("legacy or invalid help topic accepted", args)
		}
	}
	for _, args := range [][]string{{"check"}} {
		var out, log bytes.Buffer
		if err := run(args, nil, &out, &log); err == nil {
			t.Fatal(args)
		}
	}
}
