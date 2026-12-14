package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSetup(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", true, 200)
	code := writeFile(t, "code", []byte("temporary-code-for-testing"))
	var out, log bytes.Buffer
	if err := run([]string{"auth", "token", "--from-env", "--code-file", code, p.addr}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	token := out.String()
	out.Reset()
	// Keep the local test server's CA when moving to the recipient.
	t.Setenv("PROXY_AUTH", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	args := []string{"setup", "--name", "office", "--token-stdin", "--code-file", code, "http3://" + p.addr}
	if err := run(args, strings.NewReader(token), &out, &log); err != nil {
		t.Fatal(err)
	}
	path, _ := configPath("")
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, err)
	}
	before, _ := os.ReadFile(path)
	if !bytes.Contains(before, []byte(strings.TrimSpace(token))) {
		t.Fatal("credential missing")
	}
	if err := run([]string{"--check", "--mode", "proxy", "remote.test", "22"}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	args[5] = writeFile(t, "wrong", []byte("a wrong unlock code"))
	if err := run(args, strings.NewReader(token), &out, &log); err == nil {
		t.Fatal("invalid code accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("bad input overwrote config")
	}
	for _, op := range [][]string{
		{"proxy", "set", "jump", "ssh://user@jump.example.org"},
		{"proxy", "use", "jump"},
		{"proxy", "list"},
		{"proxy", "use", "office"},
		{"proxy", "set", "office", "https://" + p.addr},
		{"--check", "--mode", "proxy", "remote.test", "22"},
	} {
		if err := run(op, nil, &out, &log); err != nil {
			t.Fatal(op, err)
		}
	}
	if !strings.Contains(out.String(), `* "jump"`) || !strings.Contains(out.String(), `"office"`) {
		t.Fatal("proxy list did not show aliases")
	}
	for _, secret := range []string{tokenPrefix, testAuth, base64.StdEncoding.EncodeToString([]byte(testAuth)), "temporary-code-for-testing"} {
		if strings.Contains(log.String()+out.String(), secret) {
			t.Fatal("secret in output")
		}
	}
	if err := run([]string{"proxy", "set", "office", "https://unrelated.example.org"}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	newCfg, err := loadConfig(options{}, "")
	if err != nil || newCfg.proxy.ProxyAuth != "" {
		t.Fatal("carried credentials to new address")
	}
}

func TestSetupLegacy(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"direct_timeout":"350ms","proxies":{"another":{"url":"h2://example.org"},"beta":{"url":"https://beta.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	original := base64.StdEncoding.EncodeToString([]byte(testAuth))
	if err := run([]string{"setup", "--token-stdin", "beta"}, strings.NewReader(original), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte(original)) || bytes.Contains(data, []byte(testAuth)) || !bytes.Contains(data, []byte("350ms")) || !bytes.Contains(data, []byte("another")) {
		t.Fatal("legacy migration or config preservation failed")
	}
	c, err := loadConfig(options{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if h, err := c.proxy.authorization(); err != nil || h != "Basic "+original {
		t.Fatal(err)
	}
}

func TestUpgradeOnlyOnRequest(t *testing.T) {
	isolated(t)
	raw := base64.StdEncoding.EncodeToString([]byte(testAuth + "\n"))
	path := writeFile(t, "config.json", []byte(`{"proxy_auth":"`+raw+`","proxies":{"beta":{"url":"https://beta.example.com","proxy_auth":"`+raw+`"},"alpha":{"url":"https://alpha.example.com"},"delta":{"url":"https://delta.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if err := run([]string{"beta"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if bytes.Count(data, []byte(raw)) != 2 {
		t.Fatal("switch migrated credentials")
	}
	if err := run([]string{"auth", "upgrade"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if bytes.Contains(data, []byte(raw)) || bytes.Count(data, []byte(localPrefix)) != 2 {
		t.Fatal("legacy value persisted")
	}
	for _, node := range []string{"beta", "alpha"} {
		c, err := loadConfig(options{}, node)
		if err != nil {
			t.Fatal(err)
		}
		a, err := c.proxy.authorization()
		if err != nil || a != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
			t.Fatal("upgrade failed", err)
		}
	}
	t.Setenv("PROXY_AUTH", raw)
	if err := run([]string{"setup", "--from-env", "delta"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(path)
	if bytes.Contains(data, []byte(raw)) || bytes.Count(data, []byte(localPrefix)) != 3 {
		t.Fatal("env migration")
	}
	t.Setenv("PROXY_AUTH", "bad")
	if err := run([]string{"setup", "--from-env", "delta"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted malformed value")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(data, after) {
		t.Fatal("overwrote config")
	}
}

func TestUpgradeKeepsSelection(t *testing.T) {
	exampleNodes(t)
	var log bytes.Buffer
	cli := func(args ...string) {
		t.Helper()
		if err := run(args, nil, &log, &log); err != nil {
			t.Fatal(err)
		}
	}
	cli("beta")
	t.Setenv("SSH_PROXY_SERVER", "delta")
	raw := base64.StdEncoding.EncodeToString([]byte(testAuth + "\n"))
	t.Setenv("PROXY_AUTH", raw)
	cli("status")
	if !strings.Contains(log.String(), "auth upgrade") {
		t.Fatal("no upgrade guidance")
	}
	log.Reset()
	cli("auth", "upgrade")
	if !strings.HasSuffix(strings.TrimSpace(log.String()), "unset PROXY_AUTH") {
		t.Fatal("unexpected cleanup instruction")
	}
	path, _ := configPath("")
	data, _ := os.ReadFile(path)
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "beta" || f.PreviousProxy != "alpha" || !strings.HasPrefix(f.Proxies["delta"].ProxyAuth, localPrefix) {
		t.Fatal("wrong selection", err)
	}
	cli("auth", "upgrade")
	t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte("different:secret")))
	if err := run([]string{"auth", "upgrade"}, nil, &log, &log); err == nil {
		t.Fatal("replaced secret")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(data, after) || bytes.Contains(after, []byte(raw)) || strings.Contains(log.String(), raw) || strings.Contains(log.String(), testAuth) {
		t.Fatal("unexpected writes or leak")
	}
	t.Setenv("PROXY_AUTH", "")
	c, err := loadConfig(options{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if header, err := c.proxy.authorization(); err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("invalid migrated credential")
	}
}

func TestUpgradeConfigOnly(t *testing.T) {
	isolated(t)
	raw := base64.StdEncoding.EncodeToString([]byte(testAuth))
	path := writeFile(t, "old.json", []byte(`{"proxy_auth":"`+raw+`"}`))
	if err := run([]string{"auth", "upgrade", "--config", path}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte(raw)) || !bytes.Contains(data, []byte(globalPrefix)) {
		t.Fatal("legacy global")
	}
}
