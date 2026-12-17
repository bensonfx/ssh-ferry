package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

func TestFerryProtocol(t *testing.T) {
	exampleNodes(t)
	c, err := loadConfig(options{}, "ferry://proxy.example.org")
	if err != nil || c.mode != "auto" || c.proxy.protocol != "ferry" || c.proxy.addr != "proxy.example.org:443" {
		t.Fatal(c.proxy, err)
	}
	c, err = loadConfig(options{protocol: "ferry"}, "beta")
	if err != nil || c.proxy.protocol != "ferry" {
		t.Fatal(c.proxy, err)
	}
}

func TestRejectAutoProtocol(t *testing.T) {
	isolated(t)
	const oldURL = "auto://proxy.example.org"
	for _, args := range [][]string{
		{"add", "office", oldURL},
		{"setup", "office", oldURL},
	} {
		if err := run(args, strings.NewReader(""), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "unsupported proxy protocol") {
			t.Fatalf("expected rejection for %v, got %v", args, err)
		}
	}
	path, err := configPath("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("rejected proxy must not write config")
	}
	if _, err := loadConfig(options{protocol: "ferry"}, oldURL); err == nil {
		t.Fatal("override accepted the old URL scheme")
	}
	if _, err := loadConfig(options{protocol: "auto"}, "beta"); err == nil {
		t.Fatal("accepted --protocol auto")
	}
	t.Setenv("SSH_PROXY_PROTOCOL", "auto")
	if _, err := loadConfig(options{}, "beta"); err == nil {
		t.Fatal("accepted old environment variable value")
	}
}

func TestProxyShortcuts(t *testing.T) {
	exampleNodes(t)
	runCLI := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, strings.NewReader(""), &out, io.Discard); err != nil {
			t.Fatal(args, err)
		}
		return out.String()
	}
	if runCLI() != runCLI("list") {
		t.Fatal("default listing")
	}
	if err := run([]string{"-"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("unexpected previous proxy")
	}
	runCLI("add", "office", "ferry://proxy.example.org:8443")
	runCLI("office")
	runCLI("office")
	var rows []proxyRow
	if err := json.Unmarshal([]byte(runCLI("list", "--json")), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || !rows[0].Previous || rows[0].Number != 1 || !rows[3].Default || rows[3].URL != "ferry://proxy.example.org:8443" {
		t.Fatal(rows)
	}
	runCLI("-")
	if !strings.Contains(runCLI("status"), "alpha") {
		t.Fatal("previous")
	}
	runCLI("-")
	if !strings.Contains(runCLI("status"), "office") {
		t.Fatal("toggle")
	}
	runCLI("2")
	if !strings.Contains(runCLI("status"), "beta") {
		t.Fatal("number")
	}
	path, _ := configPath("")
	before, _ := os.ReadFile(path)
	for _, unknown := range []string{"0", "999", "be", "new.example.org:443"} {
		if err := run([]string{unknown}, nil, io.Discard, io.Discard); err == nil {
			t.Fatal(unknown)
		}
	}
	t.Setenv("SSH_PROXY_SERVER", "delta")
	t.Setenv("SSH_PROXY_PROTOCOL", "ferry")
	var status map[string]string
	if err := json.Unmarshal([]byte(runCLI("status", "--json")), &status); err != nil || status["proxy"] != "delta" || status["url"] != "ferry://delta.example.com:443" {
		t.Fatal(status, err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("unexpected config write")
	}
}

func TestShortTokenSetup(t *testing.T) {
	isolated(t)
	code := writeFile(t, "code", []byte("sample secure setup code"))
	var token, log bytes.Buffer
	if err := run([]string{"key", "--gen", "ferry://proxy.example.org", "--user", "test-user", "--password-stdin", "--code-file", code}, strings.NewReader("only-a-test\n"), &token, &log); err != nil {
		t.Fatal(err)
	}
	raw := strings.TrimSpace(token.String())
	if !strings.HasPrefix(raw, tokenPrefix) {
		t.Fatal("missing token")
	}
	if err := run([]string{"add", "office", "ferry://proxy.example.org"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"key", "office", "--stdin", "--code-file", code}, strings.NewReader(raw+"\n"), io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(options{}, "office")
	if err != nil || c.proxy.protocol != "ferry" || c.proxy.addr != "proxy.example.org:443" {
		t.Fatal(err)
	}
	if _, err := c.proxy.authorization(); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"list"}, {"status"}, {"status", "--json"}, {"list", "--json"}} {
		if err := run(args, nil, &log, &log); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []string{raw, "test-user", "only-a-test"} {
		if strings.Contains(log.String(), s) {
			t.Fatal("secret in management output")
		}
	}
}

func TestLegacyHostNames(t *testing.T) {
	exampleNodes(t)
	t.Setenv("SSH_PROXY_MODE", "proxy")
	t.Setenv("PROXY_AUTH", "broken-value")
	for _, host := range []string{"check", "token", "list", "help", "status", "version", "setup", "proxy", "auth", "key", "add", "set", "use", "rm", "rename", "export", "import", "config", "cache"} {
		err := run([]string{host, "22"}, nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "ssh-ferry key") || strings.Contains(err.Error(), "broken-value") {
			t.Fatalf("unexpected dispatch for %s: %v", host, err)
		}
	}
}

func TestSelectionSources(t *testing.T) {
	exampleNodes(t)
	cli := func(args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := run(args, nil, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	cli("add", "aaa", "https://example.org")
	if !strings.Contains(cli("status"), `"alpha" (config)`) {
		t.Fatal("sort changed default")
	}
	cli("beta")
	if !strings.Contains(cli("status"), `"beta" (config)`) {
		t.Fatal("exact name did not select beta")
	}
	before := cli("status", "--json")
	for _, name := range []string{"be", "bet", "del", "BETA", "be*", "^beta$"} {
		if err := run([]string{name}, nil, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted non-exact selection %q", name)
		}
		if cli("status", "--json") != before {
			t.Fatalf("selection or history changed after %q", name)
		}
	}
	t.Setenv("SSH_PROXY_SERVER", "delta")
	var rows []proxyRow
	if json.Unmarshal([]byte(cli("list", "--json")), &rows) != nil || !rows[2].Default || !rows[3].Active || !rows[1].Previous {
		t.Fatal(rows)
	}
	c, err := loadConfig(options{}, "aaa")
	if err != nil || c.proxy.addr != "example.org:443" {
		t.Fatal("argument precedence")
	}
	cli("-")
	if !strings.Contains(cli("status"), `"delta"`) {
		t.Fatal("override")
	}
	t.Setenv("SSH_PROXY_SERVER", "")
	if !strings.Contains(cli("status"), `"alpha" (config)`) {
		t.Fatal("history")
	}
}
