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
	if err := run([]string{"auth", "set", "--user", "dummy", "--password-stdin", "alpha"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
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
	if err := run([]string{"auth", "import", "beta", "--from-env"}, nil, &out, &stderr); err != nil {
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
	if err := run([]string{"auth", "import", "beta", "--from-env"}, nil, &out, &stderr); err == nil {
		t.Fatal("invalid env credential accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed env import modified config")
	}
}
