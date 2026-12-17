package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
)

func TestRemoveProxy(t *testing.T) {
	exampleNodes(t)
	path, _ := configPath("")
	var log bytes.Buffer
	if err := run([]string{"beta"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"rm", "beta"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if _, exists := f.Proxies["beta"]; exists || f.DefaultProxy != "" || f.PreviousProxy != "alpha" {
		t.Fatal("removed default node did not clear only its selection", f)
	}
	before, _ := os.ReadFile(path)
	if err := run([]string{"rm", "missing"}, nil, io.Discard, &log); err == nil || !strings.Contains(err.Error(), "unknown proxy") {
		t.Fatal(err)
	}
	if err := run([]string{"rm", "--", "2"}, nil, io.Discard, &log); err == nil || !strings.Contains(err.Error(), "not a list number") {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed remove modified config")
	}
	if err := run([]string{"rm", "alpha"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.PreviousProxy != "" || len(f.Proxies) != 1 {
		t.Fatal("removed previous node left a selection", f)
	}
	if err := run([]string{"rm", "alpha"}, nil, io.Discard, &log); err == nil {
		t.Fatal("removed a missing proxy")
	}
}

func TestRenameProxy(t *testing.T) {
	exampleNodes(t)
	path, _ := configPath("")
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	spec := f.Proxies["beta"]
	spec.ProxyAuth = "opaque-credential"
	f.Proxies["beta"] = spec
	if err := saveConfig(path, f); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	if err := run([]string{"beta"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"rename", "beta", "omega"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if _, exists := f.Proxies["beta"]; exists || f.DefaultProxy != "omega" || f.PreviousProxy != "alpha" {
		t.Fatal("rename lost endpoint or selection", f)
	}
	if f.Proxies["omega"].ProxyAuth != "opaque-credential" {
		t.Fatal("rename lost credentials")
	}
	if err := run([]string{"rename", "alpha", "zeta"}, nil, io.Discard, &log); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.DefaultProxy != "omega" || f.PreviousProxy != "zeta" {
		t.Fatal("rename did not update history", f)
	}
	before, _ := os.ReadFile(path)
	for _, args := range [][]string{
		{"rename", "missing", "new"},
		{"rename", "omega", "omega"},
		{"rename", "omega", "zeta"},
		{"rename", "omega", "rm"},
		{"rename", "omega", "2"},
	} {
		if err := run(args, nil, io.Discard, &log); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed rename modified config")
	}
}

func TestSetAndUseCommands(t *testing.T) {
	exampleNodes(t)
	path, _ := configPath("")
	if err := run([]string{"key", "beta", "--user", "dummy", "--password-stdin"}, strings.NewReader("unit test\n"), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	// Switching protocol within the HTTP family preserves credentials.
	if err := run([]string{"set", "beta", "--protocol", "ferry", "--server-name", "beta.example.com"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil {
		t.Fatal(err)
	}
	if f.Proxies["beta"].URL != "ferry://beta.example.com" || f.Proxies["beta"].ServerName != "beta.example.com" || !strings.HasPrefix(f.Proxies["beta"].ProxyAuth, localPrefix) {
		t.Fatal("set within family failed or lost key", f.Proxies["beta"])
	}
	// Clearing SNI via empty string works.
	if err := run([]string{"set", "--server-name", "", "beta"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.Proxies["beta"].ServerName != "" {
		t.Fatal("failed to clear server_name", f.Proxies["beta"])
	}
	// Changing protocol family clears saved key and informs user.
	stderr.Reset()
	if err := run([]string{"set", "beta", "--protocol", "socks5h"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.Proxies["beta"].ProxyAuth != "" || !strings.Contains(stderr.String(), "ssh-ferry key beta") {
		t.Fatal("protocol family change did not clear key", f.Proxies["beta"], stderr.String())
	}
	// Use command and --name update DefaultProxy/PreviousProxy.
	if err := run([]string{"use", "beta"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"set", "beta", "--name", "beta2", "--require-auth=false"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "beta2" || f.PreviousProxy != "alpha" || f.Proxies["beta2"].RequireAuth {
		t.Fatal("set --name failed", f)
	}
	if err := run([]string{"use", "-"}, nil, io.Discard, &stderr); err != nil {
		t.Fatal(err)
	}
	f = fileConfig{}
	if err := readConfig(path, &f); err != nil || f.DefaultProxy != "alpha" || f.PreviousProxy != "beta2" {
		t.Fatal("use - failed", f)
	}
	for _, bad := range [][]string{
		{"set", "alpha"},
		{"set", "missing", "--protocol", "ferry"},
		{"set", "alpha", "--url", "https://a.example", "--protocol", "ferry"},
		{"set", "alpha", "--name", "beta2"},
	} {
		if err := run(bad, nil, io.Discard, io.Discard); err == nil {
			t.Fatalf("accepted invalid set %v", bad)
		}
	}
}
