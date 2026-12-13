package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

func TestAliasRules(t *testing.T) {
	isolated(t)
	for _, name := range []string{"2", "000", "-", "--help", "status", "proxy", "setup", "auth", "cache", "check", "token", "list", "help", "version", "add", "a/b", "x:y", "a b", "gs*", "^gsjp$"} {
		for _, args := range [][]string{{"proxy", "set", "--", name, "example.org:443"}, {"setup", "--token-stdin", "--", name, "example.org:443"}, {"setup", "--token-stdin", "--name", name, "example.org:443"}} {
			if err := run(args, strings.NewReader("\n"), io.Discard, io.Discard); err == nil {
				t.Errorf("accepted %v", args)
			}
		}
	}
	path, _ := configPath("")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("invalid name touched config")
	}
}

func TestSetupUsesSavedDefault(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"default_proxy":"gsjp","previous_proxy":"gssg"}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	t.Setenv("SSH_PROXY_SERVER", "ecsbj")
	for _, args := range [][]string{{"setup", "--token-stdin"}, {"setup", "--from-env"}} {
		t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte(testAuth)))
		if err := run(args, strings.NewReader("\n"), io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		var f fileConfig
		if err := readConfig(path, &f); err != nil || f.DefaultProxy != "gsjp" || f.PreviousProxy != "gssg" || f.Proxies["ecsbj"].URL != "" {
			t.Fatal("override persisted", err)
		}
	}
}

func TestMissingDefaultRecovery(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"default_proxy":"deleted","previous_proxy":"gsjp"}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if _, err := loadConfig(options{}, ""); err == nil {
		t.Fatal("silently selected a different node")
	}
	if err := run([]string{"list"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal("list must allow recovery", err)
	}
	if err := run([]string{"gssg"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "gssg" || f.PreviousProxy != "gsjp" {
		t.Fatal("invalid history", err)
	}
}

func TestLegacyNumberDoesNotShadowIndex(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"proxies":{"2":{"url":"example.org:443"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if err := run([]string{"2"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "ecsbj" {
		t.Fatal("alias shadowed index", err)
	}
}

func TestStatusSources(t *testing.T) {
	isolated(t)
	t.Setenv("SSH_PROXY_SERVER", "gsjp")
	t.Setenv("SSH_PROXY_PROTOCOL", "ferry")
	t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte(testAuth)))
	var out bytes.Buffer
	if err := run([]string{"status", "--json"}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var status map[string]string
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status["default"] != "ecsbj" || status["effective"] != "gsjp" || status["source"] != "SSH_PROXY_SERVER" || status["credential"] != "legacy" || status["cache"] != "safe" {
		t.Fatal(status, err)
	}
	out.Reset()
	if err := run([]string{"list", "--json"}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var rows []proxyRow
	if err := json.Unmarshal(out.Bytes(), &rows); err != nil || !rows[1].Active || rows[1].URL != status["url"] {
		t.Fatal(rows, err)
	}
}

func TestEndpointIdentityChanges(t *testing.T) {
	f := fileConfig{Proxies: map[string]proxySpec{
		"work": {URL: "https://proxy.example", ServerName: "gateway.example", ProxyAuth: "old"},
		"jump": {URL: "ssh://old@jump.example", IdentityFile: "private-key", KnownHosts: "custom-hosts"},
	}}
	for _, tc := range []struct {
		url, server string
		keep        bool
	}{
		{"h3://proxy.example", "", true},
		{"ferry://proxy.example", "other.example", false},
		{"https://proxy.example:8443", "", false},
		{"https://elsewhere.example", "", false},
	} {
		spec, _, err := f.editProxy("work", tc.url, tc.server, "", "")
		if err != nil || (spec.ProxyAuth != "") != tc.keep {
			t.Fatal(tc, err)
		}
	}
	jump, _, err := f.editProxy("jump", "ssh://new@jump.example", "", "", "")
	if err != nil || jump.IdentityFile != "" || jump.KnownHosts != "" {
		t.Fatal("SSH account change kept old key paths")
	}
}

func TestSetupOnlyMigratesSelectedCredential(t *testing.T) {
	isolated(t)
	raw := base64.StdEncoding.EncodeToString([]byte(testAuth))
	path := writeFile(t, "config.json", []byte(`{"proxies":{"gsjp":{"proxy_auth":"`+raw+`"},"gssg":{"proxy_auth":"bad"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if err := run([]string{"setup", "--token-stdin", "gsjp"}, strings.NewReader("\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || !strings.HasPrefix(f.Proxies["gsjp"].ProxyAuth, localPrefix) || f.Proxies["gssg"].ProxyAuth != "bad" {
		t.Fatal("setup scope", err)
	}
	before, _ := os.ReadFile(path)
	if err := run([]string{"auth", "upgrade"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("invalid legacy value accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed upgrade modified configuration")
	}
}
