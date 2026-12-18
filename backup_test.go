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

func writePlainBackup(t *testing.T, nodes []backupNode) string {
	t.Helper()
	envelope := backupFile{Format: backupFormat, Version: backupVersion, Encrypted: false, Proxies: nodes}
	data, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, "plain-export.json", append(data, '\n'))
}

func TestExportImportRoundTrip(t *testing.T) {
	exampleNodes(t)
	var log bytes.Buffer
	for _, args := range [][]string{
		{"add", "jump", "ssh://user@jump.example.com"},
		{"add", "sock", "socks5h://socks.example.com:1080"},
		{"key", "alpha", "--user", "dummy", "--password-stdin"},
		{"key", "beta", "--user", "dummy", "--password-stdin"},
		{"key", "sock", "--user", "dummy", "--password-stdin"},
	} {
		in := io.Reader(nil)
		if args[0] == "key" {
			in = strings.NewReader("unit test\n")
		}
		if err := run(args, in, io.Discard, &log); err != nil {
			t.Fatal(args, err)
		}
	}
	if err := run([]string{"beta"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"alpha"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	path, _ := configPath("")
	before, _ := os.ReadFile(path)
	exportPath := writeFile(t, "export.json", nil)
	os.Remove(exportPath)
	const password = "export password 123"
	log.Reset()
	if err := run([]string{"export", "--password-stdin", exportPath}, strings.NewReader(password+"\n"), io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("export changed config")
	}
	data, err := os.ReadFile(exportPath)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(exportPath)
	if info.Mode().Perm() != 0600 || !bytes.Contains(data, []byte(`"encrypted": true`)) {
		t.Fatal("export file is not private encrypted JSON")
	}
	for _, secret := range []string{testAuth, "dummy", "unit test", password, localPrefix} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("export leaked plaintext", secret)
		}
	}

	isolated(t)
	target := writeFile(t, "target.json", []byte(`{"default_proxy":"keep","previous_proxy":"old","proxies":{"keep":{"url":"https://keep.example.com"},"old":{"url":"https://old.example.com"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", target)
	beforeImport, _ := os.ReadFile(target)
	if err := run([]string{"import", "--password-stdin", exportPath}, strings.NewReader("wrong password 123\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("wrong password accepted")
	}
	if after, _ := os.ReadFile(target); !bytes.Equal(beforeImport, after) {
		t.Fatal("failed import modified config")
	}
	if err := run([]string{"import", "--password-stdin", exportPath}, strings.NewReader(password+"\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(target, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "keep" || f.PreviousProxy != "old" {
		t.Fatal("import changed selection", f)
	}
	for _, name := range []string{"alpha", "beta", "delta", "jump", "sock"} {
		if _, ok := f.Proxies[name]; !ok {
			t.Fatal("missing imported node", name)
		}
	}
	if f.Proxies["alpha"].URL != "https://alpha.example.com:443" || f.Proxies["sock"].URL != "socks5h://socks.example.com:1080" {
		t.Fatal("imported URLs were not canonical", f.Proxies)
	}
	for _, name := range []string{"alpha", "beta", "sock"} {
		if !strings.HasPrefix(f.Proxies[name].ProxyAuth, localPrefix) {
			t.Fatal("imported credential not stored locally encrypted", name)
		}
	}
	imported, _ := os.ReadFile(target)
	for _, secret := range []string{testAuth, "dummy", "unit test", password, tokenPrefix} {
		if bytes.Contains(imported, []byte(secret)) {
			t.Fatal("import stored plaintext or token", secret)
		}
	}
	c, err := loadConfig(options{mode: "proxy"}, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("imported credential unusable", err)
	}
}

func TestPlainExportAndImport(t *testing.T) {
	exampleNodes(t)
	var log bytes.Buffer
	if err := run([]string{"key", "alpha", "--user", "dummy", "--password-stdin"}, strings.NewReader("unit test\n"), io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	exportPath := writeFile(t, "plain.json", nil)
	os.Remove(exportPath)
	if err := run([]string{"export", "--plain", exportPath}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "not encrypted") {
		t.Fatal("plain export warning missing")
	}
	data, _ := os.ReadFile(exportPath)
	if !bytes.Contains(data, []byte(testAuth)) {
		t.Fatal("plain export missing credential")
	}
	isolated(t)
	path := writeFile(t, "config.json", []byte("{}"))
	t.Setenv("SSH_PROXY_CONFIG", path)
	if err := run([]string{"import", "--password-stdin", exportPath}, strings.NewReader("unused password\n"), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatal("plain import accepted a password", err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err == nil && len(f.Proxies) != 0 {
		t.Fatal("failed plain import wrote config")
	}
	if err := run([]string{"import", exportPath}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(f.Proxies["alpha"].ProxyAuth, localPrefix) {
		t.Fatal("plain imported credential not locally encrypted")
	}
	after, _ := os.ReadFile(path)
	if bytes.Contains(after, []byte(testAuth)) || bytes.Contains(after, []byte("dummy")) {
		t.Fatal("plaintext credential saved in config")
	}
}

func TestImportMergeUpdateAndDedupe(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte(`{
		"default_proxy":"same",
		"previous_proxy":"other",
		"proxies":{
			"same":{"url":"https://proxy.example.com:443"},
			"other":{"url":"https://other.example.com:443"},
			"occupied":{"url":"https://occupied.example.com:443"},
			"multi1":{"url":"https://multi.example.com:443"},
			"multi2":{"url":"https://multi.example.com:443"}
		}
	}`))
	t.Setenv("SSH_PROXY_CONFIG", path)
	var log bytes.Buffer
	if err := run([]string{"key", "same", "--user", "dummy", "--password-stdin"}, strings.NewReader("old secret\n"), io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	first := writePlainBackup(t, []backupNode{
		{Name: "renamed", URL: "https://proxy.example.com"},
		{Name: "occupied", URL: "https://different.example.com", Credential: testAuth},
		{Name: "new", URL: "https://new.example.com", Credential: testAuth},
		{Name: "multi-alias", URL: "https://multi.example.com", Credential: testAuth},
	})
	log.Reset()
	if err := run([]string{"import", first}, nil, io.Discard, &log); err != errPartialImport {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "same" || f.PreviousProxy != "other" {
		t.Fatal("import changed selection")
	}
	if _, exists := f.Proxies["renamed"]; exists {
		t.Fatal("duplicate endpoint alias was added")
	}
	if _, exists := f.Proxies["multi-alias"]; exists {
		t.Fatal("ambiguous endpoint alias was added")
	}
	if f.Proxies["occupied"].URL != "https://occupied.example.com:443" || f.Proxies["occupied"].ProxyAuth != "" {
		t.Fatal("name conflict overwrote existing node", f.Proxies["occupied"])
	}
	if f.Proxies["multi1"].ProxyAuth != "" || f.Proxies["multi2"].ProxyAuth != "" || f.Proxies["multi1"].URL != "https://multi.example.com:443" {
		t.Fatal("ambiguous endpoint changed existing nodes")
	}
	if !strings.HasPrefix(f.Proxies["new"].ProxyAuth, localPrefix) {
		t.Fatal("new node credential not imported")
	}
	if !strings.HasPrefix(f.Proxies["same"].ProxyAuth, localPrefix) {
		t.Fatal("existing credential was not preserved")
	}
	if !strings.Contains(log.String(), "2 skipped") || !strings.Contains(log.String(), "Kept existing names for 1 duplicate endpoint") {
		t.Fatal("import summary missing skip/alias details", log.String())
	}
	c, _ := loadConfig(options{mode: "proxy"}, "same")
	header, err := c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte("dummy:old secret")) {
		t.Fatal("existing credential did not survive import", err)
	}

	second := writePlainBackup(t, []backupNode{
		{Name: "same", URL: "https://proxy.example.com", Credential: "dummy:imported"},
	})
	if err := run([]string{"import", second}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	c, _ = loadConfig(options{mode: "proxy"}, "same")
	header, err = c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte("dummy:imported")) {
		t.Fatal("same-name import did not update credential", err)
	}
	if _, exists := f.Proxies["renamed"]; exists {
		t.Fatal("unexpected duplicate")
	}

	third := writePlainBackup(t, []backupNode{
		{Name: "first", URL: "https://dup.example.com", Credential: "dummy:one"},
		{Name: "second", URL: "https://dup.example.com", Credential: "dummy:two"},
	})
	if err := run([]string{"import", third}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if _, exists := f.Proxies["second"]; exists {
		t.Fatal("duplicate endpoint in one file was not deduplicated")
	}
	c, _ = loadConfig(options{mode: "proxy"}, "first")
	header, err = c.proxy.authorization()
	if err != nil || header != "Basic "+base64.StdEncoding.EncodeToString([]byte("dummy:two")) {
		t.Fatal("duplicate endpoint merge lost credential", err)
	}
}

func TestImportSkipsInvalidEntriesAndRejectsOldFlag(t *testing.T) {
	isolated(t)
	path := writeFile(t, "config.json", []byte("{}"))
	t.Setenv("SSH_PROXY_CONFIG", path)
	file := writePlainBackup(t, []backupNode{
		{Name: "good", URL: "https://good.example.com", Credential: testAuth},
		{Name: "bad", URL: "ftp://bad.example.com"},
		{Name: "sshbad", URL: "ssh://user@jump.example.com", Credential: testAuth},
	})
	var log bytes.Buffer
	if err := run([]string{"import", file}, nil, io.Discard, &log); err != errPartialImport {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Proxies["good"]; !ok || len(f.Proxies) != 1 || !strings.Contains(log.String(), "2 skipped") {
		t.Fatal("partial import result", f, log.String())
	}
	before, _ := os.ReadFile(path)
	if err := run([]string{"import", "--replace", file}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("removed --replace flag accepted")
	}
	if err := run([]string{"import", writeFile(t, "bad-file", []byte(`{"format":"ssh-ferry-proxies","version":1,"encrypted":false,"unknown":true}`))}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("unknown export field accepted")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed import modified config")
	}
}

func TestExportFileGuardsAndPasswordLength(t *testing.T) {
	exampleNodes(t)
	path, _ := configPath("")
	before, _ := os.ReadFile(path)
	target := writeFile(t, "target.json", []byte("existing"))
	if err := run([]string{"export", "--password-stdin", target}, strings.NewReader("1234567\n"), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "at least 8") {
		t.Fatal("short export password accepted", err)
	}
	if err := run([]string{"export", "--password-stdin", target}, strings.NewReader("12345678\n"), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatal("existing export overwritten", err)
	}
	if after, _ := os.ReadFile(target); string(after) != "existing" {
		t.Fatal("existing export file changed")
	}
	if err := run([]string{"export", "--password-stdin", path}, strings.NewReader("12345678\n"), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "refusing to overwrite the configuration") {
		t.Fatal("config overwritten by export", err)
	}
	if err := run([]string{"export", "--plain", "--password-stdin", writeFile(t, "unused", nil)}, strings.NewReader("12345678\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("plain export with password flag accepted")
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("failed export changed config")
	}
	if err := run([]string{"export", "--password-stdin", "--force", target}, strings.NewReader("12345678\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(target); info.Mode().Perm() != 0600 {
		t.Fatal("forced export file is not private")
	}
}

func TestExportNoCredentialsAndSingleKeyImportHint(t *testing.T) {
	exampleNodes(t)
	if err := run([]string{"key", "alpha", "--user", "dummy", "--password-stdin"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	exportPath := writeFile(t, "nodes.json", nil)
	os.Remove(exportPath)
	var stderr bytes.Buffer
	if err := run([]string{"export", "--no-credentials", "--plain", exportPath}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stderr.String(), "contains proxy credentials") {
		t.Fatal("unexpected credential warning on --no-credentials export", stderr.String())
	}
	data, _ := os.ReadFile(exportPath)
	if bytes.Contains(data, []byte(testAuth)) || bytes.Contains(data, []byte("credential")) {
		t.Fatal("exported credential despite --no-credentials")
	}

	singleKey := writeFile(t, "single.key", []byte("sf1:placeholder\n"))
	err := run([]string{"import", singleKey}, nil, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "ssh-ferry key NAME -f FILE") {
		t.Fatal("missing single-key guidance on import", err)
	}
}
