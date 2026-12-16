package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestAliasRules(t *testing.T) {
	isolated(t)
	for _, name := range []string{"2", "000", "-", "--help", "status", "proxy", "setup", "auth", "cache", "check", "token", "list", "help", "version", "add", "rm", "rename", "export", "import", "a/b", "x:y", "a b", "be*", "^beta$"} {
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
	path := writeFile(t, "config.json", []byte(`{"default_proxy":"beta","previous_proxy":"delta","proxies":{"beta":{"url":"https://beta.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	t.Setenv("SSH_PROXY_SERVER", "alpha")
	for _, args := range [][]string{{"setup", "--token-stdin"}, {"setup", "--from-env"}} {
		t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte(testAuth)))
		if err := run(args, strings.NewReader("\n"), io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		var f fileConfig
		if err := readConfig(path, &f); err != nil || f.DefaultProxy != "beta" || f.PreviousProxy != "delta" || f.Proxies["alpha"].URL != "" {
			t.Fatal("override persisted", err)
		}
	}
}

func TestMissingDefaultRecovery(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"default_proxy":"deleted","previous_proxy":"beta","proxies":{"beta":{"url":"https://beta.example.com"},"delta":{"url":"https://delta.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if _, err := loadConfig(options{}, ""); err == nil {
		t.Fatal("silently selected a different node")
	}
	if err := run([]string{"list"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal("list must allow recovery", err)
	}
	if err := run([]string{"delta"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "delta" || f.PreviousProxy != "beta" {
		t.Fatal("invalid history", err)
	}
}

func TestLegacyNumberDoesNotShadowIndex(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"proxies":{"2":{"url":"example.org:443"},"alpha":{"url":"https://alpha.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if err := run([]string{"2"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "alpha" {
		t.Fatal("alias shadowed index", err)
	}
}

func TestStatusSources(t *testing.T) {
	exampleNodes(t)
	t.Setenv("SSH_PROXY_SERVER", "beta")
	t.Setenv("SSH_PROXY_PROTOCOL", "ferry")
	t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte(testAuth)))
	var out bytes.Buffer
	if err := run([]string{"status", "--json"}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var status map[string]string
	if err := json.Unmarshal(out.Bytes(), &status); err != nil || status["default"] != "alpha" || status["effective"] != "beta" || status["source"] != "SSH_PROXY_SERVER" || status["credential"] != "legacy" || status["cache"] != "safe" {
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
		{"http3://proxy.example", "", true},
		{"ferry://proxy.example", "other.example", false},
		{"socks5://proxy.example", "", false},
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
	socks := fileConfig{Proxies: map[string]proxySpec{"sock": {URL: "socks5://proxy.example", ProxyAuth: "old"}}}
	for _, tc := range []struct {
		url  string
		keep bool
	}{
		{"socks5h://proxy.example", true},
		{"socks5://proxy.example:1081", false},
		{"https://proxy.example", false},
	} {
		spec, _, err := socks.editProxy("sock", tc.url, "", "", "")
		if err != nil || (spec.ProxyAuth != "") != tc.keep {
			t.Fatal(tc, err)
		}
	}
}

func TestSetupOnlyMigratesSelectedCredential(t *testing.T) {
	isolated(t)
	raw := base64.StdEncoding.EncodeToString([]byte(testAuth))
	path := writeFile(t, "config.json", []byte(`{"proxies":{"beta":{"url":"https://beta.example.com","proxy_auth":"`+raw+`"},"delta":{"url":"https://delta.example.com","proxy_auth":"bad"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if err := run([]string{"setup", "--token-stdin", "beta"}, strings.NewReader("\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || !strings.HasPrefix(f.Proxies["beta"].ProxyAuth, localPrefix) || f.Proxies["delta"].ProxyAuth != "bad" {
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

func TestNoBundledProxies(t *testing.T) {
	isolated(t)
	t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte(testAuth)))
	var out bytes.Buffer
	if err := run([]string{"list", "--json"}, nil, &out, io.Discard); err != nil || strings.TrimSpace(out.String()) != "[]" {
		t.Fatal("expected empty proxy registry", err)
	}
	c, err := loadConfig(options{}, "")
	if err != nil || c.proxy.addr != "" || c.preconnect || c.proxyName != "" {
		t.Fatal("unexpected implicit endpoint", err)
	}
	if err := run([]string{"--check", "192.0.2.10", "22"}, nil, io.Discard, io.Discard); !errors.Is(err, errNoProxy) {
		t.Fatal("unexpected fallback", err)
	}
	for _, args := range [][]string{{"check", "example.invalid"}, {"auth", "upgrade"}, {"token", "--from-env"}, {"setup", "--from-env"}} {
		if err := run(args, nil, io.Discard, io.Discard); !errors.Is(err, errNoProxy) {
			t.Fatal(args, err)
		}
	}
	if err := run([]string{"setup", "--from-env", "work", "https://proxy.example.com"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, err = loadConfig(options{}, "")
	if err != nil || c.proxyName != "work" || c.proxy.addr != "proxy.example.com:443" {
		t.Fatal("first setup", err)
	}
}

func TestSavedNodesRequireExplicitSelection(t *testing.T) {
	isolated(t)
	for _, name := range []string{"beta", "alpha"} {
		if err := run([]string{"add", name, "https://" + name + ".example.com"}, nil, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		c, err := loadConfig(options{}, "")
		if err != nil || c.proxyName != "" || c.proxy.addr != "" || c.preconnect || c.cache.mode != "off" {
			t.Fatal("add implicitly activated a proxy", err)
		}
	}
	if _, err := loadConfig(options{mode: "proxy"}, ""); !errors.Is(err, errNoProxy) {
		t.Fatal("proxy mode must require a selection", err)
	}
	var out bytes.Buffer
	if err := run([]string{"status"}, nil, &out, io.Discard); err != nil || !strings.Contains(out.String(), "ssh-ferry list") {
		t.Fatal("status should explain how to select an existing node", err)
	}
	path, err := configPath("")
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_PROXY_SERVER", "beta")
	for explicit, want := range map[string]string{"": "beta", "alpha": "alpha"} {
		c, err := loadConfig(options{}, explicit)
		if err != nil || c.proxyName != want {
			t.Fatal("unexpected temporary selection", err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("temporary selection modified saved configuration", err)
	}
}

func TestPublishedExamples(t *testing.T) {
	var f fileConfig
	if err := readConfig("config.example.json", &f); err != nil {
		t.Fatal(err)
	}
	if f.ProxyAuth != "" {
		t.Fatal("unexpected credentials")
	}
	for _, spec := range f.Proxies {
		p, err := parseEndpoint(spec, "")
		if err != nil || spec.ProxyAuth != "" || spec.IdentityFile != "" || spec.ServerName != "" {
			t.Fatal("unexpected example configuration")
		}
		host, _, _ := net.SplitHostPort(p.addr)
		if !strings.HasSuffix(host, ".example.com") {
			t.Fatal("only documentation domains are allowed")
		}
	}
}

// Public examples must use reserved documentation hosts. Keep the policy
// independent of the operator's own network, even in the test fixtures.
func TestPublicGuideEndpoints(t *testing.T) {
	pattern := regexp.MustCompile(`(?:https|http2|http3|h2|h3|ferry|socks5|socks5h|ssh)://(?:[a-zA-Z0-9_-]+@)?([a-zA-Z0-9_.-]+)`)
	for _, file := range []string{"README.md", "AGENTS.md", "help.go", ".github/workflows/ci.yml"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range pattern.FindAllSubmatch(data, -1) {
			host := string(m[1])
			if host == "github.com" || host == "192.0.2.10" || strings.HasSuffix(host, ".example.com") {
				continue
			}
			t.Errorf("%s contains an unexpected endpoint, use a documentation domain", file)
		}
	}
}

func TestHTTP3PublicURL(t *testing.T) {
	isolated(t)
	const url = "http3://proxy.example.com:443"
	for _, args := range [][]string{{"add", "edge", url}, {"edge"}, {"list", "--json"}, {"status", "--json"}} {
		var out bytes.Buffer
		if err := run(args, nil, &out, io.Discard); err != nil {
			t.Fatal(err)
		}
		if args[len(args)-1] == "--json" && !strings.Contains(out.String(), `"url":"`+url+`"`) {
			t.Fatal("non-reusable URL", out.String())
		}
	}
	for _, override := range []string{"http3", "h3"} {
		p, err := parseEndpoint(proxySpec{URL: "https://proxy.example.com"}, override)
		if err != nil || p.protocol != "h3" || p.displayURL() != url {
			t.Fatal("HTTP/3 override", err)
		}
	}
}

func TestLegacySchemeURLsStayReadableAndNewOnesUseStandardScheme(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"proxies":{"edge":{"url":"h3://proxy.example.com"},"data":{"url":"h2://proxy.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	var out bytes.Buffer
	if err := run([]string{"list", "--json"}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"url":"http3://proxy.example.com:443"`) || !strings.Contains(out.String(), `"url":"http2://proxy.example.com:443"`) {
		t.Fatal("legacy URL display was not normalized", out.String())
	}
	if err := run([]string{"add", "old2", "h2://second.example.com"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"add", "old3", "h3://third.example.com"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.Proxies["old2"].URL != "http2://second.example.com" || f.Proxies["old3"].URL != "http3://third.example.com" {
		t.Fatal("new nodes were not saved with standard schemes", f.Proxies)
	}
	if f.Proxies["edge"].URL != "h3://proxy.example.com" || f.Proxies["data"].URL != "h2://proxy.example.com" {
		t.Fatal("normal add rewrote unrelated legacy nodes", f.Proxies)
	}
}
