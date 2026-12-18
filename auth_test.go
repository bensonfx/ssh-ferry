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
	if err := run([]string{"key", "beta", "--user", "alice", "--password-stdin"}, strings.NewReader(password+"\n"), &out, &stderr); err != nil {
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
	if err := run([]string{"key", "beta", "--clear"}, nil, io.Discard, &stderr); err != nil {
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
	if err := run([]string{"key", "local", "--env"}, nil, &out, &log); err != nil {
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
		if err := run([]string{"--mode", "proxy", "--check", "-v", "--protocol", proto, "remote.test", "22", "local"}, nil, io.Discard, &log); err != nil {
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
	if err := run([]string{"key", "work", legacy}, nil, io.Discard, io.Discard); err != nil {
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

func TestKeyGenerateRequiresSavedFlagToReuseAndWorksFromSources(t *testing.T) {
	exampleNodes(t)
	if err := run([]string{"key", "delta", "--user", "dummy", "--password-stdin"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	code := writeFile(t, "code", []byte("reuse passphrase"))
	// Without --saved, --gen does not silently reuse the admin's saved credential.
	if err := run([]string{"key", "--gen", "delta", "--code-file", code}, strings.NewReader("not a terminal\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("gen silently reused saved credential without --saved")
	}
	var out, stderr bytes.Buffer
	if err := run([]string{"key", "--gen", "delta", "--saved", "--code-file", code}, nil, &out, &stderr); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	if !strings.HasPrefix(token, tokenPrefix) {
		t.Fatal("token missing")
	}
	if err := run([]string{"key", "delta", "--clear"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"key", "delta", "--stdin", "--code-file", code}, strings.NewReader(token+"\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, _ := loadConfig(options{mode: "proxy"}, "delta")
	if _, err := c.proxy.authorization(); err != nil {
		t.Fatal("token did not reuse the saved credential", err)
	}

	// Generate from plain user:pass file and custom env variable.
	acct := writeFile(t, "account.txt", []byte(testAuth+"\n"))
	out.Reset()
	if err := run([]string{"key", "--gen", "delta", "-f", acct, "--code-file", code}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	fromFile := strings.TrimSpace(out.String())
	t.Setenv("CUSTOM_PROXY_CRED", base64.StdEncoding.EncodeToString([]byte(testAuth)))
	out.Reset()
	if err := run([]string{"key", "--gen", "delta", "--env=CUSTOM_PROXY_CRED", "--code-file", code}, nil, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	fromEnv := strings.TrimSpace(out.String())
	for _, tok := range []string{fromFile, fromEnv} {
		if err := run([]string{"key", "delta", "--clear"}, nil, io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		if err := run([]string{"key", "delta", "--stdin", "--code-file", code}, strings.NewReader(tok+"\n"), io.Discard, io.Discard); err != nil {
			t.Fatal(err)
		}
		c, _ = loadConfig(options{mode: "proxy"}, "delta")
		header, err := c.proxy.authorization()
		if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
			t.Fatal("generated key from source unusable", err)
		}
	}
}

func TestKeyInteractivePasteAndTTYFallback(t *testing.T) {
	exampleNodes(t)
	code := writeFile(t, "code", []byte("tty passphrase 123"))
	var out bytes.Buffer
	if err := run([]string{"key", "--gen", "delta", "--user", "dummy", "--password-stdin", "--code-file", code}, strings.NewReader("unit test\n"), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())

	origCheck := isTTYFallbackReader
	origRead := readTTYSecret
	t.Cleanup(func() {
		isTTYFallbackReader = origCheck
		readTTYSecret = origRead
	})

	// 1. Interactive paste of sf1: token directly in `ssh-ferry key delta`
	prompts := [][]byte{[]byte(token), []byte("tty passphrase 123")}
	isTTYFallbackReader = func(io.Reader) bool { return true }
	readTTYSecret = func(_ io.Writer, _ string) ([]byte, error) {
		v := append([]byte(nil), prompts[0]...)
		prompts = prompts[1:]
		return v, nil
	}
	if err := run([]string{"key", "delta"}, strings.NewReader(""), io.Discard, io.Discard); err != nil {
		t.Fatal("interactive sf1 paste failed:", err)
	}
	c, _ := loadConfig(options{mode: "proxy"}, "delta")
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("interactive sf1 paste credential unusable", err)
	}

	// 2. Piped --stdin without --code-file falls back to TTY for passphrase.
	if err := run([]string{"key", "delta", "--clear"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	readTTYSecret = func(_ io.Writer, _ string) ([]byte, error) {
		return []byte("tty passphrase 123"), nil
	}
	if err := run([]string{"key", "delta", "--stdin"}, strings.NewReader(token+"\n"), io.Discard, io.Discard); err != nil {
		t.Fatal("--stdin tty fallback failed:", err)
	}
	c, _ = loadConfig(options{mode: "proxy"}, "delta")
	if _, err := c.proxy.authorization(); err != nil {
		t.Fatal("tty fallback credential unusable", err)
	}
}

func TestKeyRejectsInvalidInputAndRemovedCommands(t *testing.T) {
	isolated(t)
	for _, args := range [][]string{
		{"key"},
		{"key", "beta", "--user", "alice", "--password-stdin"},
		{"key", "beta", "--user", "alice", "--password-stdin", "extra"},
		{"key", "beta", "--env", "--stdin"},
		{"key", "beta", "--saved"},
		{"key", "beta", "-o", "out.key"},
		{"key", "beta", "--clear", "--env"},
		{"key", "--gen", "--clear"},
		{"key", "--gen", "--force"},
		{"auth", "set", "beta"},
		{"token", "--proxy", "beta"},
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
		err := run([]string{"key", "--gen", "delta", "--user", "dummy", "--password-stdin", "--code-file", issuerCode}, strings.NewReader("unit test"), &out, &stderr)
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
	err := run([]string{"key", "delta", "--stdin", "--code-file", wrongCode}, strings.NewReader(first+"\n"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "verification failed") {
		t.Fatal("wrong passphrase accepted", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("failed token import modified config")
	}
	err = run([]string{"key", "beta", "--stdin", "--code-file", issuerCode}, strings.NewReader(first+"\n"), io.Discard, io.Discard)
	if err == nil {
		t.Fatal("token accepted for another proxy identity")
	}
	tampered := first[:len(first)-1] + "A"
	if tampered == first {
		tampered = first[:len(first)-1] + "B"
	}
	if err := run([]string{"key", "delta", "--stdin", "--code-file", issuerCode}, strings.NewReader(tampered+"\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("tampered token accepted")
	}
	recipientCode := writeFile(t, "recipient-code", []byte(passphrase))
	t.Setenv("PROXY_AUTH", first)
	if err := run([]string{"key", "delta", "--env", "--code-file", recipientCode}, nil, io.Discard, io.Discard); err != nil {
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
	err := run([]string{"key", "--gen", "delta", "--user", "dummy", "--password-stdin", "--code-file", shortCode, "-o", filepath.Join(t.TempDir(), "token")}, strings.NewReader("unit test\n"), &out, &stderr)
	if err == nil || !strings.Contains(err.Error(), "at least 8") {
		t.Fatal("short passphrase accepted", err)
	}
	code := writeFile(t, "code", []byte("12345678"))
	path := filepath.Join(t.TempDir(), "work.key")
	out.Reset()
	stderr.Reset()
	if err := run([]string{"key", "--gen", "delta", "--user", "dummy", "--password-stdin", "--code-file", code, "-o", path}, strings.NewReader("unit test\n"), &out, &stderr); err != nil {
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
	err = run([]string{"key", "-g", "delta", "--user", "dummy", "--password-stdin", "--code-file", code, "--output", path}, strings.NewReader("unit test\n"), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("token file overwritten", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(original, after) {
		t.Fatal("existing token file changed")
	}
	if err := run([]string{"key", "-g", "delta", "--user", "dummy", "--password-stdin", "--code-file", code, "-o", path, "--force"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"key", "delta", "-f", path, "--code-file", code}, nil, io.Discard, io.Discard); err != nil {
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
	if err := run([]string{"key", "--gen", "delta", "--user", "dummy", "--password-stdin", "--code-file", code}, strings.NewReader("unit test\n"), &out, &stderr); err != nil {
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
	if err := run([]string{"key", "delta", "--stdin", "--code-file", code}, strings.NewReader(token+"\n"), io.Discard, io.Discard); err != nil {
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

func TestExplicitCredentialCopy(t *testing.T) {
	exampleNodes(t)
	if err := run([]string{"key", "alpha", "--stdin"}, strings.NewReader(testAuth), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	path, f, err := managementConfig("")
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce a user copying a config entry and changing only its URL.
	beta := f.Proxies["beta"]
	beta.ProxyAuth = f.Proxies["alpha"].ProxyAuth
	f.Proxies["beta"] = beta
	f.Proxies["sock"] = proxySpec{URL: "socks5://proxy.example.com"}
	if err := saveConfig(path, f); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	var out bytes.Buffer
	if err := run([]string{"list", "--json"}, nil, &out, io.Discard); err != nil || !strings.Contains(out.String(), `"credential":"invalid"`) {
		t.Fatal("copied credential reported as usable", err)
	}
	for _, args := range [][]string{
		{"key", "alpha", "--from", "beta"}, {"key", "sock", "--from", "alpha"},
		{"key", "beta", "--from", "alpha", "--stdin"}, {"key", "beta", "--from", "alpha", "--gen"},
		{"key", "beta", "--from", "alpha", "--from", "delta"}, {"key", "beta", "--from="},
		{"key", "beta", "--from", "delta"}, {"key", "beta", "--from", "missing"},
	} {
		if err := run(args, nil, &out, &out); err == nil {
			t.Fatal("accepted invalid copy", args)
		}
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("inspection or failed copy changed config")
	}
	if err := run([]string{"key", "beta", "--from", "alpha"}, nil, &out, &out); err != nil {
		t.Fatal(err)
	}
	_, updated, err := managementConfig("")
	if err != nil || updated.DefaultProxy != "alpha" || updated.Proxies["alpha"] != f.Proxies["alpha"] ||
		updated.Proxies["beta"].ProxyAuth == beta.ProxyAuth || strings.Contains(out.String(), testAuth) {
		t.Fatal("credential was not safely re-bound", err)
	}
	plain, err := updated.savedCredential("beta")
	if err != nil || string(plain) != testAuth {
		t.Fatal("re-bound credential unavailable", err)
	}
}
