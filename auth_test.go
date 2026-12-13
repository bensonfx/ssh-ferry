package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptedProfiles(t *testing.T) {
	isolated(t)
	c, err := loadConfig(options{}, "gsjp")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := keyPath()
	path, _ := profilePath(c.proxy.scope())
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("missing credentials accepted")
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created a key")
	}
	const password = "user test:複合 密码!"
	plain := "alice:" + password
	legacy := base64.StdEncoding.EncodeToString([]byte(plain))
	var out, stderr bytes.Buffer
	if err := run([]string{"auth", "set", "--user", "alice", "--password-stdin", "gsjp"}, strings.NewReader(password+"\n"), &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || strings.Contains(stderr.String(), password) {
		t.Fatal("password printed")
	}
	for _, file := range []string{key, path} {
		st, err := os.Stat(file)
		if err != nil || st.Mode().Perm() != 0600 {
			t.Fatalf("private file: %v %v", st, err)
		}
		data, _ := os.ReadFile(file)
		for _, s := range []string{"alice", password, legacy} {
			if bytes.Contains(data, []byte(s)) {
				t.Fatal("unprotected credentials on disk")
			}
		}
	}
	if err := run([]string{"auth", "list"}, nil, &out, &stderr); err != nil || !strings.Contains(out.String(), c.proxy.addr) || strings.Contains(out.String(), "alice") {
		t.Fatal(err)
	}
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+legacy {
		t.Fatal("stored credential not used", err)
	}
	other, _ := loadConfig(options{}, "gssg")
	if _, err := other.proxy.authorization(); err == nil {
		t.Fatal("credentials sent to another endpoint")
	}
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("insecure key permissions accepted")
	}
	if err := os.Chmod(key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"auth", "remove", "gsjp"}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("deleted profile still usable")
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatal("profile deletion removed master key")
	}
}

func TestImportAndConnect(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", true, 200)
	raw := os.Getenv("PROXY_AUTH")
	for _, name := range []string{"PROXY_AUTH", "PRXOY_AUTH"} {
		t.Setenv("PROXY_AUTH", "")
		t.Setenv(name, raw)
		c, _ := loadConfig(options{}, p.addr)
		if h, err := c.proxy.authorization(); err != nil || h != "Basic "+raw {
			t.Fatal("legacy authentication", err)
		}
		if err := run([]string{"auth", "import", p.addr}, nil, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		t.Setenv(name, "")
		for _, proto := range []string{"https", "h2", "h3"} {
			var log bytes.Buffer
			if err := run([]string{"--mode", "proxy", "--check", "--debug", "remote.test", "22", proto + "://" + p.addr}, nil, io.Discard, &log); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(log.String(), testAuth) || strings.Contains(log.String(), raw) || strings.Contains(log.String(), tokenPrefix) {
				t.Fatal("leaked auth")
			}
		}
	}
}

func TestAuthRejectsInvalidInput(t *testing.T) {
	isolated(t)
	for _, args := range [][]string{
		{"auth", "set", "--user", "alice"},
		{"auth", "token", "--user", "u:v", "--password-stdin"},
		{"auth", "set", "--user", "alice", "--password-stdin"},
		{"auth", "set", "--user", "alice", "--password-stdin", "ssh://u@localhost"},
		{"auth", "import"},
	} {
		err := run(args, strings.NewReader("pw\nextra\n"), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("accepted", args)
		}
	}
}

// Give issuer and recipients disjoint data/config roots. No keys or local
// profiles are copied. The simulated transfer contains a token and a code.
func TestPortableTokens(t *testing.T) {
	isolated(t)
	const passphrase = "dummy transfer passphrase"
	issuerCode := writeFile(t, "issuer-code", []byte(passphrase))
	gen := func() string {
		var out, stderr bytes.Buffer
		err := run([]string{"auth", "token", "--user", "dummy", "--password-stdin", "--code-file", issuerCode, "gssg"}, strings.NewReader("unit test"), &out, &stderr)
		if err != nil || stderr.Len() != 0 {
			t.Fatal(err)
		}
		return strings.TrimSpace(out.String())
	}
	first, second := gen(), gen()
	if first == second || !strings.HasPrefix(first, tokenPrefix) || strings.Contains(first, passphrase) {
		t.Fatal("expected randomized encryption")
	}
	isolated(t)
	code := writeFile(t, "recipient-code", []byte(passphrase+"\n"))
	wrong := writeFile(t, "wrong", []byte("a different passphrase"))
	t.Setenv("PRXOY_AUTH", first)
	c, _ := loadConfig(options{protocol: "h3"}, "gssg")
	unlock := func(code string) error {
		return run([]string{"auth", "unlock", "--code-file", code, "gssg"}, nil, io.Discard, io.Discard)
	}
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("missing key accepted")
	}
	if err := unlock(wrong); err == nil {
		t.Fatal("wrong code accepted")
	}
	if err := unlock(code); err != nil {
		t.Fatal(err)
	}
	if h, err := c.proxy.authorization(); err != nil || h != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("cannot use token", err)
	}
	p := c.proxy
	p.ServerName = "different.invalid"
	if _, err := p.authorization(); err == nil {
		t.Fatal("server_name not bound")
	}
	for _, other := range []string{"gsjp", "sg.globalstaros.com:9443"} {
		proxy, _ := loadConfig(options{}, other)
		if _, err := proxy.proxy.authorization(); err == nil {
			t.Fatal("proxy binding missing")
		}
	}
	data, _ := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(first, tokenPrefix))
	data[len(data)-1] ^= 0x10
	t.Setenv("PROXY_AUTH", tokenPrefix+base64.RawURLEncoding.EncodeToString(data))
	if err := unlock(code); err == nil {
		t.Fatal("tampering not detected")
	}
	t.Setenv("PROXY_AUTH", first)
	if err := run([]string{"auth", "lock", "gssg"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("token not locked")
	}
}

func TestConfigOnlyToken(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", true, 200)
	code := writeFile(t, "pass", []byte("one time setup passphrase"))
	var out bytes.Buffer
	if err := run([]string{"auth", "token", "--from-env", "--code-file", code, p.addr}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	t.Setenv("PROXY_AUTH", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir := filepath.Join(os.Getenv("XDG_CONFIG_HOME"), "ssh-ferry")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	writeConfig := func(data string) {
		if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	writeConfig(fmt.Sprintf(`{"default_proxy":"local","proxies":{"local":{"url":"h3://%s","proxy_auth":%q}}}`, p.addr, token))
	if err := run([]string{"auth", "unlock", "--code-file", code}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"--check", "--mode", "proxy", "remote.test", "22"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	writeConfig(fmt.Sprintf(`{"default_proxy":"%s","proxy_auth":%q}`, p.addr, token))
	if err := run([]string{"--check", "--mode", "proxy", "remote.test", "22"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	writeConfig(`{"proxies":{"gsjp":{"proxy_auth":"test"}}}`)
	c, err := loadConfig(options{}, "gsjp")
	if err != nil || c.proxy.ProxyAuth != "test" || c.proxy.addr != "jp.globalstaros.com:443" {
		t.Fatal("builtin override failed")
	}
}

func TestLegacyBase64LineEnding(t *testing.T) {
	const value = "user:  one:two  "
	for _, ending := range []string{"", "\n", "\r\n"} {
		raw := base64.StdEncoding.EncodeToString([]byte(value + ending))
		plain, err := decodeCredential("proxy.example:443", raw)
		if err != nil || string(plain) != value {
			t.Errorf("legacy suffix %q was not handled correctly", ending)
		}
	}
	for _, bad := range []string{"user:pw\r", "user:pw\n\n", "user:pw\r\nextra\n", "user:\npw", "user\r:pw", "missing-colon\n"} {
		if _, err := decodeCredential("proxy.example:443", base64.StdEncoding.EncodeToString([]byte(bad))); err == nil {
			t.Error("accepted a malformed legacy credential")
		}
	}
}
