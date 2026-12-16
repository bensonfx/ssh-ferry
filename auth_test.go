package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeCredentialEncryptionAndRemoval(t *testing.T) {
	exampleNodes(t)
	path, _ := configPath("")
	c, err := loadConfig(options{}, "beta")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := keyPath()
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("missing credentials accepted")
	}
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created a key")
	}
	const password = "user test:複合 密码!"
	legacy := base64.StdEncoding.EncodeToString([]byte("alice:" + password))
	var out, stderr bytes.Buffer
	if err := run([]string{"auth", "set", "--user", "alice", "--password-stdin", "beta"}, strings.NewReader(password+"\n"), &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || strings.Contains(stderr.String(), password) {
		t.Fatal("password printed")
	}
	for _, file := range []string{key, path} {
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("private file: %v %v", info, err)
		}
		data, _ := os.ReadFile(file)
		for _, secret := range []string{"alice", password, legacy} {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatal("unprotected credentials on disk")
			}
		}
	}
	if dir, err := authDir(); err == nil {
		if entries, err := os.ReadDir(dir); err == nil && len(entries) != 0 {
			t.Fatal("new credentials must not create legacy profile files")
		}
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "alpha" {
		t.Fatal("credential update changed default", err)
	}
	c, err = loadConfig(options{}, "beta")
	if err != nil {
		t.Fatal(err)
	}
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+legacy {
		t.Fatal("stored credential not used", err)
	}
	other, _ := loadConfig(options{}, "delta")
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
	if err := run([]string{"auth", "remove", "beta"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	c, _ = loadConfig(options{}, "beta")
	if _, err := c.proxy.authorization(); err == nil {
		t.Fatal("removed credential still usable")
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatal("credential removal removed master key")
	}
}

func TestLegacyEnvImportAndConnect(t *testing.T) {
	isolated(t)
	p := startProxy(t, "remote.test:22", true, 200)
	clearTestCredential(t, "https", p.addr)
	var out, log bytes.Buffer
	if err := run([]string{"add", "local", "https://" + p.addr}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	legacy := base64.StdEncoding.EncodeToString([]byte(testAuth))
	t.Setenv("PROXY_AUTH", legacy)
	out.Reset()
	log.Reset()
	if err := run([]string{"auth", "import", "local", "--from-env"}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PROXY_AUTH", "")
	var f fileConfig
	path, _ := configPath("")
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "" || !strings.HasPrefix(f.Proxies["local"].ProxyAuth, localPrefix) {
		t.Fatal("env import changed selection or stored plaintext", f)
	}
	data, _ := os.ReadFile(path)
	if bytes.Contains(data, []byte(legacy)) || bytes.Contains(data, []byte(testAuth)) {
		t.Fatal("legacy credential stored in config")
	}
	for _, proto := range []string{"https", "h2", "http3", "ferry"} {
		var log bytes.Buffer
		if err := run([]string{"--mode", "proxy", "--check", "--debug", "--protocol", proto, "remote.test", "22", "local"}, nil, io.Discard, &log); err != nil {
			t.Fatal(proto, err)
		}
		if strings.Contains(log.String(), testAuth) || strings.Contains(log.String(), legacy) || strings.Contains(log.String(), tokenPrefix) {
			t.Fatal("leaked auth")
		}
	}
}

func TestLegacyFileImport(t *testing.T) {
	isolated(t)
	if err := run([]string{"add", "work", "https://proxy.example.com"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	legacy := writeFile(t, "legacy.txt", []byte(base64.StdEncoding.EncodeToString([]byte(testAuth))+"\n"))
	if err := run([]string{"auth", "import", "work", legacy}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	path, _ := configPath("")
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.Proxies["work"].ProxyAuth, localPrefix) {
		t.Fatal("legacy file was not converted")
	}
	c, err := loadConfig(options{mode: "proxy"}, "work")
	if err != nil {
		t.Fatal(err)
	}
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("legacy file credential unusable", err)
	}
}

func TestTokenReusesSavedNodeCredential(t *testing.T) {
	exampleNodes(t)
	if err := run([]string{"auth", "set", "--user", "dummy", "--password-stdin", "delta"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	code := writeFile(t, "code", []byte("reuse passphrase"))
	var out, stderr bytes.Buffer
	if err := run([]string{"token", "--proxy", "delta", "--code-file", code}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	if !strings.HasPrefix(token, tokenPrefix) {
		t.Fatal("token missing")
	}
	if err := run([]string{"auth", "remove", "delta"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"auth", "import", "delta", "--token-stdin", "--code-file", code}, strings.NewReader(token+"\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ := loadConfig(options{mode: "proxy"}, "delta")
	if _, err := c.proxy.authorization(); err != nil {
		t.Fatal("token did not reuse the saved credential", err)
	}
}

func TestAuthRejectsInvalidInput(t *testing.T) {
	isolated(t)
	for _, args := range [][]string{
		{"auth", "set", "--user", "alice"},
		{"auth", "set", "--user", "alice", "--password-stdin"},
		{"auth", "set", "--user", "alice", "--password-stdin", "ssh://u@localhost"},
		{"auth", "import"},
		{"auth", "import", "beta"},
		{"auth", "import", "beta", "--from-env", "--token-stdin"},
		{"auth", "token"},
		{"auth", "unlock", "beta"},
		{"auth", "lock", "beta"},
		{"auth", "list"},
		{"auth", "upgrade", "beta"},
	} {
		err := run(args, strings.NewReader("pw\nextra\n"), io.Discard, io.Discard)
		if err == nil {
			t.Fatal("accepted", args)
		}
	}
}

func TestPortableTokens(t *testing.T) {
	exampleNodes(t)
	const passphrase = "dummy transfer passphrase"
	issuerCode := writeFile(t, "issuer-code", []byte(passphrase))
	gen := func() string {
		var out, stderr bytes.Buffer
		err := run([]string{"token", "--proxy", "delta", "--user", "dummy", "--password-stdin", "--code-file", issuerCode}, strings.NewReader("unit test"), &out, &stderr)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(out.String(), tokenPrefix) || bytes.Count(out.Bytes(), []byte("\n")) != 1 {
			t.Fatal("missing token")
		}
		return strings.TrimSpace(out.String())
	}
	first := gen()
	second := gen()
	if first == second {
		t.Fatal("token reused randomness")
	}
	// Issuer only reads the config; explicit username/password does not
	// create the receiver's credential key or unlock state.
	for _, root := range []string{"XDG_DATA_HOME", "XDG_CACHE_HOME"} {
		files, err := os.ReadDir(os.Getenv(root))
		if err != nil || len(files) != 0 {
			t.Fatal("issuer wrote files", root, err)
		}
	}

	exampleNodes(t)
	path, _ := configPath("")
	before, _ := os.ReadFile(path)
	wrongCode := writeFile(t, "recipient-code", []byte("wrong passphrase 123"))
	err := run([]string{"auth", "import", "delta", "--token-stdin", "--code-file", wrongCode}, strings.NewReader(first+"\n"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatal("wrong passphrase accepted", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("failed token import modified config")
	}
	err = run([]string{"auth", "import", "beta", "--token-stdin", "--code-file", issuerCode}, strings.NewReader(first+"\n"), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("token accepted for another proxy identity")
	}
	tampered := first[:len(first)-1] + "A"
	if tampered == first {
		tampered = first[:len(first)-1] + "B"
	}
	if err := run([]string{"auth", "import", "delta", "--token-stdin", "--code-file", issuerCode}, strings.NewReader(tampered+"\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("tampered token accepted")
	}
	recipientCode := writeFile(t, "recipient-code", []byte(passphrase))
	t.Setenv("PROXY_AUTH", first)
	if err := run([]string{"auth", "import", "delta", "--from-env", "--code-file", recipientCode}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "alpha" || !strings.HasPrefix(f.Proxies["delta"].ProxyAuth, localPrefix) || strings.Contains(f.Proxies["delta"].ProxyAuth, tokenPrefix) {
		t.Fatal("token was not converted to a local credential", f)
	}
	c, err := loadConfig(options{mode: "proxy"}, "delta")
	if err != nil {
		t.Fatal(err)
	}
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("imported token unusable", err)
	}
}

func TestTokenOutputFileAndPassphraseLength(t *testing.T) {
	exampleNodes(t)
	shortCode := writeFile(t, "short-code", []byte("1234567"))
	var out, stderr bytes.Buffer
	err := run([]string{"token", "--proxy", "delta", "--user", "dummy", "--password-stdin", "--code-file", shortCode, "--output", filepath.Join(t.TempDir(), "token")}, strings.NewReader("unit test\n"), &out, &stderr)
	if err == nil || !strings.Contains(err.Error(), "at least 8") {
		t.Fatal("short passphrase accepted", err)
	}
	code := writeFile(t, "code", []byte("12345678"))
	path := filepath.Join(t.TempDir(), "work.token")
	out.Reset()
	stderr.Reset()
	if err := run([]string{"token", "--proxy", "delta", "--user", "dummy", "--password-stdin", "--code-file", code, "--output", path}, strings.NewReader("unit test\n"), &out, &stderr); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatal("token printed to stdout when writing a file")
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("token file permissions", info, err)
	}
	data, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(data), tokenPrefix) || bytes.Count(data, []byte("\n")) != 1 {
		t.Fatal("token file content")
	}
	original := append([]byte(nil), data...)
	err = run([]string{"token", "--proxy", "delta", "--user", "dummy", "--password-stdin", "--code-file", code, "--output", path}, strings.NewReader("unit test\n"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("token file overwritten", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(original, after) {
		t.Fatal("existing token file changed")
	}
	if err := run([]string{"token", "--proxy", "delta", "--user", "dummy", "--password-stdin", "--code-file", code, "--output", path, "--force"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"auth", "import", "delta", path, "--code-file", code}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(options{mode: "proxy"}, "delta")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.proxy.authorization(); err != nil {
		t.Fatal("token file was not imported", err)
	}
}

func TestLegacyTokenInConfigRequiresImport(t *testing.T) {
	exampleNodes(t)
	code := writeFile(t, "code", []byte("legacy token passphrase"))
	var out, stderr bytes.Buffer
	if err := run([]string{"token", "--proxy", "delta", "--user", "dummy", "--password-stdin", "--code-file", code}, strings.NewReader("unit test\n"), &out, &stderr); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	path, _ := configPath("")
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	spec := f.Proxies["delta"]
	spec.ProxyAuth = token
	f.Proxies["delta"] = spec
	if err := saveConfig(path, f); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(options{mode: "proxy"}, "delta")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.proxy.authorization(); err == nil || !strings.Contains(err.Error(), "not in the current local format") {
		t.Fatal("legacy token in config was not rejected safely", err)
	}
	if err := run([]string{"auth", "import", "delta", "--token-stdin", "--code-file", code}, strings.NewReader(token+"\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ = loadConfig(options{mode: "proxy"}, "delta")
	if _, err := c.proxy.authorization(); err != nil {
		t.Fatal("converted token unusable", err)
	}
}

func TestLegacyBase64LineEnding(t *testing.T) {
	const value = "user:  one:two  "
	for _, ending := range []string{"", "\n", "\r\n"} {
		raw := base64.StdEncoding.EncodeToString([]byte(value + ending))
		plain, err := decodeLegacyCredential([]byte(raw))
		if err != nil || string(plain) != value {
			t.Errorf("legacy suffix %q was not handled correctly", ending)
		}
	}
	for _, bad := range []string{"user:pw\r", "user:pw\n\n", "user:pw\r\nextra\n", "user:\npw", "user\r:pw", "missing-colon\n"} {
		if _, err := decodeLegacyCredential([]byte(base64.StdEncoding.EncodeToString([]byte(bad)))); err == nil {
			t.Error("accepted a malformed legacy credential")
		}
	}
	if _, err := decodeLegacyCredential([]byte("not base64!")); err == nil {
		t.Fatal("accepted invalid base64")
	}
}
