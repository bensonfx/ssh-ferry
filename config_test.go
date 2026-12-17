package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func isolated(t testing.TB) {
	t.Helper()
	for _, key := range []string{"SSH_PROXY_CONFIG", "SSH_PROXY_MODE", "SSH_FERRY_VERBOSE", "SSH_FERRY_IDLE_TIMEOUT", "SSH_PROXY_PROTOCOL", "SSH_PROXY_SERVER", "SSH_PROXY_TIMEOUT", "SSH_PROXY_DIRECT_CIDRS", "SSH_PROXY_FALLBACK_DELAY", "SSH_PROXY_CONNECT_TIMEOUT", "SSL_CERT_FILE", "PROXY_AUTH", "SSH_AUTH_SOCK"} {
		t.Setenv(key, "")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("SSH_FERRY_CACHE", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("SSH_FERRY_KEY_FILE", "")
}

func exampleNodes(t testing.TB) {
	t.Helper()
	isolated(t)
	path, _ := configPath("")
	if err := writePrivate(path, []byte(`{"default_proxy":"alpha","proxies":{"alpha":{"url":"https://alpha.example.com","require_auth":true},"beta":{"url":"https://beta.example.com","require_auth":true},"delta":{"url":"https://delta.example.com","require_auth":true}}}`), true); err != nil {
		t.Fatal(err)
	}
}

func writeFile(t testing.TB, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLegacy(t *testing.T) {
	exampleNodes(t)
	for alias, addr := range map[string]string{"": "alpha.example.com:443", "alpha": "alpha.example.com:443", "beta": "beta.example.com:443", "delta": "delta.example.com:443", "test.local:81": "test.local:81"} {
		c, err := loadConfig(options{}, alias)
		if err != nil || c.proxy.addr != addr || c.mode != "auto" || c.proxy.protocol != "https" || c.directTimeout != 150*time.Millisecond || c.delay != 200*time.Millisecond {
			t.Errorf("alias %q: %+v %v", alias, c, err)
		}
	}
}

func TestConfig(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{
		"mode":"proxy","default_proxy":"example","direct_timeout":"1s",
		"proxies":{"example":{"url":"http3://[::1]","server_name":"proxy.test"}}
	}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	t.Setenv("SSH_PROXY_TIMEOUT", "0.25")
	t.Setenv("SSH_PROXY_DIRECT_CIDRS", "100.64.0.0/10, 2001:db8::/32")
	t.Setenv("SSH_FERRY_VERBOSE", "2")
	t.Setenv("SSH_PROXY_PROTOCOL", "h2")
	v := 0
	c, err := loadConfig(options{mode: "auto", protocol: "https", verbose: &v}, "")
	if err != nil || c.mode != "auto" || c.proxy.addr != "[::1]:443" || c.proxy.protocol != "https" || c.proxy.ServerName != "proxy.test" || c.directTimeout != 250*time.Millisecond || c.verbose != 0 || len(c.cidrs) != 2 {
		t.Fatalf("merge %+v %v", c, err)
	}
	c, err = loadConfig(options{}, "beta.example.com:443")
	if err != nil || c.mode != "proxy" || c.proxy.protocol != "h2" || c.verbose != 2 {
		t.Fatalf("overrides %+v %v", c, err)
	}
	t.Setenv("SSH_FERRY_VERBOSE", "")
	legacyDebug := writeFile(t, "legacy-debug.json", []byte(`{"debug":true}`))
	if c, err := loadConfig(options{config: legacyDebug}, ""); err != nil || c.verbose != 1 {
		t.Fatalf("legacy debug config compatibility failed: %+v %v", c, err)
	}
	for _, bad := range []string{`{"unknown":1}`, `{} {}`, `{"connect_timeout":"0s"}`, `{"mode":"bad"}`, `{"verbose":4}`, `{"verbose":-1}`} {
		if _, err := loadConfig(options{config: writeFile(t, "bad", []byte(bad))}, ""); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	if err := run([]string{"--debug", "127.0.0.1", "22"}, nil, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "-v") {
		t.Fatalf("expected --debug migration error, got %v", err)
	}
}

func TestValidation(t *testing.T) {
	isolated(t)
	for _, tc := range []struct{ url, protocol, display string }{
		{"http3://proxy.example.com", "h3", "http3://proxy.example.com:443"},
		{"h3://proxy.example.com", "h3", "http3://proxy.example.com:443"},
		{"http2://proxy.example.com", "h2", "http2://proxy.example.com:443"},
		{"h2://proxy.example.com", "h2", "http2://proxy.example.com:443"},
	} {
		p, err := parseEndpoint(proxySpec{URL: tc.url}, "")
		if err != nil || p.protocol != tc.protocol || p.addr != "proxy.example.com:443" || p.displayURL() != tc.display {
			t.Fatalf("%s URL was not normalized: %+v %v", tc.url, p, err)
		}
	}
	for _, override := range []string{"h2", "http2"} {
		p, err := parseEndpoint(proxySpec{URL: "https://proxy.example.com"}, override)
		if err != nil || p.protocol != "h2" || p.displayURL() != "http2://proxy.example.com:443" {
			t.Fatal("HTTP/2 override", override, err)
		}
	}
	for _, bad := range []string{"ftp://example.org", "host", "host:0", "host:65536", "ssh://example.org", "https://u:secret@host", "http://h", "h2://h/path", "http3://host:", "ssh://u:pwd@host", "http://bad\nrequest", "https://host?attr=a"} {
		_, err := parseEndpoint(proxySpec{URL: bad}, "")
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("unsafe proxy %q: %v", bad, err)
		}
	}
	for _, bad := range []string{"host\r\nheader", "test:22", "example.org/path", "foo@bar", ""} {
		if _, err := address(bad, "22"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []string{"0", "65536", "-1", "test", "22\n"} {
		if _, err := address("localhost", bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if addr, err := address("[2001:db8::1]", "22"); err != nil || addr != "[2001:db8::1]:22" {
		t.Fatal(addr, err)
	}
	var out, stderr bytes.Buffer
	if err := run([]string{"--version"}, nil, &out, &stderr); err != nil || !strings.HasPrefix(out.String(), "ssh-ferry ") {
		t.Fatal(out.String(), err)
	}
}

func TestConfiguredAuthRequiredOnlyForProxy(t *testing.T) {
	exampleNodes(t)
	for _, name := range []string{"alpha", "beta", "delta"} {
		c, err := loadConfig(options{}, name)
		if err != nil || !c.proxy.RequireAuth {
			t.Fatal(name, err)
		}
		if err := run([]string{"--check", "--mode", "proxy", "example.invalid", "22", name}, nil, nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "ssh-ferry key") {
			t.Fatal(err)
		}
	}
}

func TestExampleConfig(t *testing.T) {
	isolated(t)
	c, err := loadConfig(options{config: "config.example.json"}, "")
	if err != nil || c.proxy.protocol != "https" || !c.proxy.RequireAuth {
		t.Fatal(c, err)
	}
}
