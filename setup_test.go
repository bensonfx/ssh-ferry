package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"
)

func TestAddDoesNotChangeDefaultAndPreservesCredentialByIdentity(t *testing.T) {
	isolated(t)
	var out, stderr bytes.Buffer
	if err := run([]string{"add", "alpha", "https://alpha.example.com"}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	path, _ := configPath("")
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "" || f.Proxies["alpha"].URL != "https://alpha.example.com" {
		t.Fatal("add result", f, err)
	}
	if err := run([]string{"key", "alpha", "--user", "dummy", "--password-stdin"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"add", "alpha", "https://alpha.example.com:443"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || !strings.HasPrefix(f.Proxies["alpha"].ProxyAuth, localPrefix) {
		t.Fatal("same identity lost credential", f, err)
	}
	if err := run([]string{"add", "alpha", "https://other.example.com"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.Proxies["alpha"].ProxyAuth != "" || f.DefaultProxy != "" {
		t.Fatal("changed identity kept credential or changed default", f, err)
	}
	// add --use and -f import key atomically.
	code := writeFile(t, "code", []byte("setup passphrase 123"))
	keyFile := writeFile(t, "work.key", nil)
	os.Remove(keyFile)
	if err := run([]string{"key", "--gen", "https://work.example.com:443", "--user", "dummy", "--password-stdin", "--code-file", code, "-o", keyFile}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	badCode := writeFile(t, "bad-code", []byte("wrong passphrase 123"))
	if err := run([]string{"add", "--use", "-f", keyFile, "--code-file", badCode, "work", "https://work.example.com:443"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted wrong passphrase on add -f")
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "" {
		t.Fatal("failed add -f changed config", f)
	}
	if _, exists := f.Proxies["work"]; exists {
		t.Fatal("failed add -f created node")
	}
	if err := run([]string{"add", "--use", "-f", keyFile, "--code-file", code, "work", "https://work.example.com:443"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "work" || !strings.HasPrefix(f.Proxies["work"].ProxyAuth, localPrefix) {
		t.Fatal("add --use -f failed", f)
	}
}

func TestSetupWithKeyFileAndEnv(t *testing.T) {
	isolated(t)
	code := writeFile(t, "code", []byte("setup key passphrase"))
	keyFile := writeFile(t, "office.key", nil)
	os.Remove(keyFile)
	if err := run([]string{"key", "--gen", "https://office.example.com:443", "--user", "dummy", "--password-stdin", "--code-file", code, "-o", keyFile}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"setup", "office", "ferry://office.example.com:443", "-f", keyFile, "--code-file", code}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(options{mode: "proxy"}, "")
	if err != nil || c.proxyName != "office" || c.proxy.protocol != "ferry" {
		t.Fatal(err)
	}
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("setup -f credential mismatch", err)
	}
}

func TestSetupSSHSelectsDefault(t *testing.T) {
	isolated(t)
	var stderr bytes.Buffer
	if err := run([]string{"setup", "jump", "ssh://user@jump.example.com"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	path, _ := configPath("")
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "jump" || f.Proxies["jump"].URL != "ssh://user@jump.example.com" {
		t.Fatal("setup ssh", f, err)
	}
	if err := run([]string{"setup", "jump"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "jump" {
		t.Fatal("setup existing ssh", f, err)
	}
}

func TestSetupNonInteractiveFailsWithoutWriting(t *testing.T) {
	isolated(t)
	err := run([]string{"setup", "work", "https://proxy.example.com"}, strings.NewReader("not a terminal\n"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "use a terminal") {
		t.Fatal(err)
	}
	path, _ := configPath("")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("failed setup wrote config")
	}
}

func TestLegacyEnvImportOnlyNamedNode(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"default_proxy":"beta","previous_proxy":"delta","proxies":{"beta":{"url":"https://beta.example.com"},"delta":{"url":"https://delta.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	legacy := base64.StdEncoding.EncodeToString([]byte(testAuth))
	t.Setenv("PROXY_AUTH", legacy)
	var out, stderr bytes.Buffer
	if err := run([]string{"key", "beta", "--env"}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "beta" || f.PreviousProxy != "delta" || !strings.HasPrefix(f.Proxies["beta"].ProxyAuth, localPrefix) || f.Proxies["delta"].ProxyAuth != "" {
		t.Fatal("env import result", f)
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte(legacy)) || bytes.Contains(data, []byte(testAuth)) {
		t.Fatal("legacy credential stored")
	}
	before, _ := os.ReadFile(path)
	t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte("missing-colon")))
	if err := run([]string{"key", "beta", "--env"}, nil, &out, &stderr); err == nil {
		t.Fatal("invalid env credential accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed env import modified config")
	}
}

func TestConfigGlobalSettings(t *testing.T) {
	isolated(t)
	var out bytes.Buffer
	if err := run([]string{"config"}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"mode = auto", "direct-timeout = 150ms", "preconnect = true", "cache-mode = safe", "verbose = 0"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in config summary:\n%s", want, out.String())
		}
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"config", "mode", "proxy"}, "proxy"},
		{[]string{"config", "direct-timeout", "300ms"}, "300ms"},
		{[]string{"config", "connect-timeout", "5s"}, "5s"},
		{[]string{"config", "fallback-delay", "100ms"}, "100ms"},
		{[]string{"config", "idle-timeout", "2m"}, "2m"},
		{[]string{"config", "preconnect", "false"}, "false"},
		{[]string{"config", "cache-mode", "adaptive"}, "adaptive"},
		{[]string{"config", "direct-cidrs", "100.64.0.0/10, 10.0.0.0/8"}, "100.64.0.0/10,10.0.0.0/8"},
		{[]string{"config", "verbose", "vv"}, "2"},
		{[]string{"config", "mode", "--reset"}, "auto"},
		{[]string{"config", "idle-timeout", "--reset"}, "0s"},
		{[]string{"config", "verbose", "--reset"}, "0"},
		{[]string{"config", "direct-cidrs", "--reset"}, ""},
	} {
		out.Reset()
		if err := run(tc.args, nil, &out, io.Discard); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if strings.TrimSpace(out.String()) != tc.want {
			t.Fatalf("%v = %q, want %q", tc.args, out.String(), tc.want)
		}
	}
	for _, bad := range [][]string{
		{"config", "mode", "bad"},
		{"config", "direct-timeout", "0s"},
		{"config", "verbose", "5"},
		{"config", "unknown", "val"},
		{"config", "direct-cidrs", "not-a-cidr"},
	} {
		if err := run(bad, nil, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted invalid config %v", bad)
		}
	}
}
