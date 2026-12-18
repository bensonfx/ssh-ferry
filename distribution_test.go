package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMultiProxyBundle(t *testing.T) {
	exampleNodes(t)
	code := writeFile(t, "pass", []byte("test unlock phrase"))
	bad := writeFile(t, "wrong", []byte("not the same phrase"))
	const account = "demo:  two:parts  "
	var out, log bytes.Buffer
	cfg, _ := configPath("")
	before, _ := os.ReadFile(cfg)
	args := []string{"key", "gen", "alpha", "beta", "delta", "--stdin", "--code-file", code}
	if err := run(args, strings.NewReader(account+"\n"), &out, &log); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	if !strings.HasPrefix(token, bundlePrefix) || strings.Count(token, ".") != 2 || strings.Count(out.String(), "\n") != 1 || strings.Contains(token, "example.com") || strings.Contains(log.String()+token, account) {
		t.Fatal("unexpected output")
	}
	if now, _ := os.ReadFile(cfg); !bytes.Equal(before, now) {
		t.Fatal("issuer changed")
	}
	key, _ := keyPath()
	if _, err := os.Stat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("generated a local master key")
	}
	isolated(t)
	cfg, _ = configPath("")
	key, _ = keyPath()
	importKey := func(data, unlock string, opts ...string) error {
		return run(append([]string{"import", "--stdin", "--code-file", unlock}, opts...), strings.NewReader(data), io.Discard, &log)
	}
	tampered := []byte(token)
	if tampered[32] == 'A' {
		tampered[32] = 'B'
	} else {
		tampered[32] = 'A'
	}
	if importKey(token, bad) == nil || importKey(string(tampered), code) == nil || importKey(token, code, "--use") == nil || importKey("sf2.bad.key", code) == nil {
		t.Fatal("invalid import accepted")
	}
	if err := importKey(token, code, "--dry-run"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{key, cfg} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("preview or failure wrote state")
		}
	}
	if err := importKey(token+"\n", code); err != nil {
		t.Fatal(err)
	}
	_, f, err := managementConfig("")
	if err != nil || len(f.Proxies) != 3 || f.DefaultProxy != "" {
		t.Fatal("unexpected nodes", err)
	}
	seen := map[string]bool{}
	for name, spec := range f.Proxies {
		plain, err := f.savedCredential(name)
		if err != nil || string(plain) != account || seen[spec.ProxyAuth] || !spec.RequireAuth {
			t.Fatal("incorrect recipient credential", name, err)
		}
		seen[spec.ProxyAuth] = true
	}
	if strings.Contains(log.String(), account) || strings.Contains(log.String(), token) {
		t.Fatal("credential in log")
	}
}

func TestBundleFileAndSavedAccounts(t *testing.T) {
	exampleNodes(t)
	code := writeFile(t, "code", []byte("unlock sample"))
	file := filepath.Join(t.TempDir(), "work.key")
	exec := func(input string, args ...string) {
		t.Helper()
		if err := run(args, strings.NewReader(input), io.Discard, io.Discard); err != nil {
			t.Fatal(args, err)
		}
	}
	exec(testAuth, "key", "set", "alpha", "--stdin")
	exec("", "key", "copy", "alpha", "beta", "delta")
	exec("", "set", "beta", "--server-name", "gateway.example.com")
	exec("second:account", "key", "set", "beta", "--stdin")
	exec("", "key", "gen", "alpha", "beta", "--saved", "-o", file, "--code-file", code)
	single := filepath.Join(t.TempDir(), "single.key")
	exec("", "key", "gen", "delta", "--saved", "-o", single, "--code-file", code)
	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("private file", err)
	}
	cfg, _ := configPath("")
	master, _ := keyPath()
	for _, path := range []string{cfg, master, code} {
		before, _ := os.ReadFile(path)
		if err := run([]string{"key", "gen", "alpha", "--saved", "-o", path, "--force", "--code-file", code}, nil, io.Discard, io.Discard); err == nil {
			t.Fatal("protected file overwritten")
		}
		if data, _ := os.ReadFile(path); !bytes.Equal(data, before) {
			t.Fatal("changed protected file")
		}
	}
	isolated(t)
	exec("", "import", single, "--use", "--code-file", code)
	exec("", "import", file, "--code-file", code)
	_, f, err := managementConfig("")
	if err != nil || f.DefaultProxy != "delta" || f.Proxies["beta"].ServerName != "gateway.example.com" {
		t.Fatal("identity or selection", err)
	}
	for name, want := range map[string]string{"alpha": testAuth, "beta": "second:account", "delta": testAuth} {
		plain, err := f.savedCredential(name)
		if err != nil || string(plain) != want {
			t.Fatal(name, err)
		}
	}
	var detail bytes.Buffer
	if err := run([]string{"list", "beta", "--json"}, nil, &detail, io.Discard); err != nil || !strings.Contains(detail.String(), "gateway.example.com") || strings.Contains(detail.String(), "second:account") || strings.Contains(detail.String(), localPrefix) {
		t.Fatal("single node detail", err)
	}
	exec("", "key", "clear", "beta")
	_, f, _ = managementConfig("")
	if f.Proxies["beta"].ProxyAuth != "" {
		t.Fatal("clear failed")
	}
}

func TestStaleConfigAndAtomicCopy(t *testing.T) {
	exampleNodes(t)
	path, old, err := managementConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"key", "set", "alpha", "--stdin"}, strings.NewReader(testAuth), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := saveConfig(path, old); err == nil {
		t.Fatal("stale write")
	}
	if err := run([]string{"key", "copy", "alpha", "beta", "missing"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("partial copy")
	}
	conflict := writePlainBackup(t, []backupNode{{Name: "beta", URL: "https://other.example.com"}})
	if err := run([]string{"import", conflict}, nil, io.Discard, io.Discard); err == nil || errors.Is(err, errPartialImport) {
		t.Fatal("all skipped", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("state changed after failure")
	}
}
