package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportImportRoundTrip(t *testing.T) {
	isolated(t)
	oldPath := writeFile(t, "config.json", []byte(`{
		"default_proxy":"alpha","previous_proxy":"beta",
		"proxies":{
			"alpha":{"url":"h2://alpha.example.com","require_auth":true},
			"beta":{"url":"socks5h://socks.example.com:1080","require_auth":true},
			"jump":{"url":"ssh://user@jump.example.com:22","identity_file":"~/keys/jump","known_hosts":"~/keys/hosts"},
			"legacy":{"url":"h3://legacy.example.com"}
		}
	}`))
	t.Setenv("SSH_PROXY_CONFIG", oldPath)
	var out, log bytes.Buffer
	if err := run([]string{"auth", "set", "--user", "dummy", "--password-stdin", "alpha"}, strings.NewReader("unit test"), &out, &log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"auth", "set", "--user", "beta-user", "--password-stdin", "beta"}, strings.NewReader("beta pass"), &out, &log); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(oldPath)
	if err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(t.TempDir(), "proxies.json")
	const password = "export password 123"
	out.Reset()
	log.Reset()
	if err := run([]string{"export", "--password-stdin", exportPath}, strings.NewReader(password), &out, &log); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testAuth, "unit test", "beta-user", "beta pass", password} {
		if strings.Contains(log.String()+out.String(), secret) {
			t.Fatal("secret leaked in export output")
		}
	}
	after, err := os.ReadFile(oldPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("export modified config")
	}
	info, err := os.Stat(exportPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("export permissions", info, err)
	}
	exported, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testAuth, "unit test", "beta-user", "beta pass"} {
		if bytes.Contains(exported, []byte(secret)) {
			t.Fatal("plaintext credential in encrypted export")
		}
	}
	if !bytes.Contains(exported, []byte(`"encrypted": true`)) {
		t.Fatal("export was not encrypted")
	}

	t.Setenv("SSH_PROXY_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("SSH_FERRY_KEY_FILE", "")
	newPath, err := configPath("")
	if err != nil {
		t.Fatal(err)
	}
	if err := writePrivate(newPath, []byte(`{"default_proxy":"keep","previous_proxy":"old","proxies":{"keep":{"url":"https://keep.example.com"},"old":{"url":"https://old.example.com","proxy_auth":"opaque"}}}`), true); err != nil {
		t.Fatal(err)
	}
	newBefore, _ := os.ReadFile(newPath)
	out.Reset()
	log.Reset()
	err = run([]string{"import", "--password-stdin", exportPath}, strings.NewReader("wrong password 123"), &out, &log)
	if err == nil || !strings.Contains(err.Error(), "cannot decrypt") {
		t.Fatal("wrong password accepted", err)
	}
	if data, _ := os.ReadFile(newPath); !bytes.Equal(newBefore, data) {
		t.Fatal("failed decrypt modified config")
	}
	out.Reset()
	log.Reset()
	if err := run([]string{"import", "--password-stdin", exportPath}, strings.NewReader(password), &out, &log); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testAuth, "unit test", "beta-user", "beta pass", password} {
		if strings.Contains(log.String()+out.String(), secret) {
			t.Fatal("secret leaked in import output")
		}
	}
	var f fileConfig
	if err := readConfig(newPath, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "keep" || f.PreviousProxy != "old" {
		t.Fatal("import changed selection", f)
	}
	if f.Proxies["old"].ProxyAuth != "opaque" || f.Proxies["keep"].URL != "https://keep.example.com" {
		t.Fatal("import changed unrelated nodes", f.Proxies)
	}
	if f.Proxies["alpha"].URL != "http2://alpha.example.com:443" || f.Proxies["beta"].URL != "socks5h://socks.example.com:1080" || f.Proxies["legacy"].URL != "http3://legacy.example.com:443" {
		t.Fatal("imported URLs were not canonical", f.Proxies)
	}
	if f.Proxies["jump"].URL != "ssh://user@jump.example.com:22" || f.Proxies["jump"].IdentityFile != "~/keys/jump" || f.Proxies["jump"].KnownHosts != "~/keys/hosts" {
		t.Fatal("jump fields lost", f.Proxies["jump"])
	}
	for _, name := range []string{"alpha", "beta"} {
		if !strings.HasPrefix(f.Proxies[name].ProxyAuth, localPrefix) {
			t.Fatal("imported credential not encrypted", name)
		}
	}
	configData, _ := os.ReadFile(newPath)
	for _, secret := range []string{testAuth, "unit test", "beta-user", "beta pass"} {
		if bytes.Contains(configData, []byte(secret)) {
			t.Fatal("plaintext credential stored")
		}
	}
	c, err := loadConfig(options{mode: "proxy"}, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := c.proxy.credentialBytes(true, true); err != nil || string(plain) != testAuth {
		t.Fatal("imported alpha credential unusable", err)
	}
	c, err = loadConfig(options{mode: "proxy"}, "beta")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := c.proxy.credentialBytes(true, true); err != nil || string(plain) != "beta-user:beta pass" {
		t.Fatal("imported beta credential unusable", err)
	}
}

func TestPlainExportAndImport(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"proxies":{"alpha":{"url":"https://alpha.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	var out, log bytes.Buffer
	if err := run([]string{"auth", "set", "--user", "dummy", "--password-stdin", "alpha"}, strings.NewReader("unit test"), &out, &log); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(t.TempDir(), "plain.json")
	log.Reset()
	if err := run([]string{"export", "--plain", exportPath}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "not encrypted") {
		t.Fatal("plaintext export did not warn")
	}
	data, err := os.ReadFile(exportPath)
	if err != nil || !bytes.Contains(data, []byte(`"credential": "dummy:unit test"`)) {
		t.Fatal("plaintext export format", err)
	}
	if info, err := os.Stat(exportPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("plaintext export permissions", info, err)
	}

	t.Setenv("SSH_PROXY_CONFIG", "")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	t.Setenv("SSH_FERRY_KEY_FILE", "")
	newPath, _ := configPath("")
	if err := writePrivate(newPath, []byte(`{"default_proxy":"keep","proxies":{"keep":{"url":"https://keep.example.com"}}}`), true); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(newPath)
	err = run([]string{"import", "--password-stdin", exportPath}, strings.NewReader("export password 123"), &out, &log)
	if err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatal("password accepted for plaintext file", err)
	}
	if after, _ := os.ReadFile(newPath); !bytes.Equal(before, after) {
		t.Fatal("failed import modified config")
	}
	if err := run([]string{"import", exportPath}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(newPath, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "keep" || !strings.HasPrefix(f.Proxies["alpha"].ProxyAuth, localPrefix) {
		t.Fatal("plaintext import result", f)
	}
	configData, _ := os.ReadFile(newPath)
	if bytes.Contains(configData, []byte("dummy:unit test")) || bytes.Contains(configData, []byte("unit test")) {
		t.Fatal("plaintext credential stored in config")
	}
}

func TestImportConflictsAndValidation(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"default_proxy":"keep","previous_proxy":"old","proxies":{"keep":{"url":"https://keep.example.com"},"old":{"url":"https://old.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	write := func(name, content string) string {
		return writeFile(t, name, []byte(content))
	}
	for _, tc := range []struct{ name, content string }{
		{"malformed", `{`},
		{"bad-scheme", `{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"proxies":[{"name":"good","url":"https://good.example.com"},{"name":"bad","url":"ftp://bad.example.com"}]}`},
		{"duplicate", `{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"proxies":[{"name":"good","url":"https://good.example.com"},{"name":"good","url":"https://other.example.com"}]}`},
		{"bad-credential", `{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"proxies":[{"name":"good","url":"https://good.example.com","credential":"missing-colon"}]}`},
		{"bad-name", `{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"proxies":[{"name":"2","url":"https://good.example.com"}]}`},
		{"conflict", `{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"proxies":[{"name":"keep","url":"https://replacement.example.com"},{"name":"good","url":"https://good.example.com"}]}`},
	} {
		before, _ := os.ReadFile(path)
		file := write(tc.name, tc.content)
		if err := run([]string{"import", file}, nil, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted %s", tc.name)
		}
		if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
			t.Fatalf("%s modified config on failure", tc.name)
		}
	}
	replacement := write("replace", `{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"proxies":[{"name":"keep","url":"https://replacement.example.com"},{"name":"good","url":"https://good.example.com"}]}`)
	if err := run([]string{"import", "--replace", replacement}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "keep" || f.PreviousProxy != "old" || f.Proxies["keep"].URL != "https://replacement.example.com" || f.Proxies["good"].URL != "https://good.example.com" {
		t.Fatal("replace import result", f)
	}
}

func TestExportFileGuards(t *testing.T) {
	isolated(t)
	exampleNodes(t)
	path, _ := configPath("")
	exportPath := writeFile(t, "existing.json", []byte("original"))
	const password = "export password 123"
	err := run([]string{"export", "--password-stdin", exportPath}, strings.NewReader(password), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("overwrote existing export", err)
	}
	if data, _ := os.ReadFile(exportPath); string(data) != "original" {
		t.Fatal("existing file changed")
	}
	if err := run([]string{"export", "--password-stdin", "--force", exportPath}, strings.NewReader(password), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"export", "--password-stdin", path}, strings.NewReader(password), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "configuration file") {
		t.Fatal("export could overwrite config", err)
	}
	if err := run([]string{"export", "--plain", "--password-stdin", filepath.Join(t.TempDir(), "x")}, strings.NewReader(password), io.Discard, io.Discard); err == nil {
		t.Fatal("accepted conflicting export flags")
	}
}

func TestExportLockedSF1Token(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{"proxies":{"alpha":{"url":"https://alpha.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	codeFile := writeFile(t, "code", []byte("temporary-code-for-testing"))
	t.Setenv("PROXY_AUTH", base64.StdEncoding.EncodeToString([]byte(testAuth)))
	var out, log bytes.Buffer
	if err := run([]string{"token", "--from-env", "--code-file", codeFile, "alpha"}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	token := strings.TrimSpace(out.String())
	t.Setenv("PROXY_AUTH", "")
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	spec := f.Proxies["alpha"]
	spec.ProxyAuth = token
	f.Proxies["alpha"] = spec
	if err := saveConfig(path, f); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(t.TempDir(), "backup.json")
	err := run([]string{"export", "--password-stdin", exportPath}, strings.NewReader("export password 123"), &out, &log)
	if err == nil || !strings.Contains(err.Error(), "credential is locked") {
		t.Fatal("locked credential exported", err)
	}
	if _, statErr := os.Stat(exportPath); !os.IsNotExist(statErr) {
		t.Fatal("failed export created a file")
	}
	if err := run([]string{"auth", "unlock", "--code-file", codeFile, "alpha"}, nil, &out, &log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"export", "--password-stdin", exportPath}, strings.NewReader("export password 123"), &out, &log); err != nil {
		t.Fatal(err)
	}
}
