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
	if err := run([]string{"proxy", "rm", "2"}, nil, io.Discard, &log); err == nil || !strings.Contains(err.Error(), "not a list number") {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed remove modified config")
	}
	if err := run([]string{"proxy", "rm", "alpha"}, nil, io.Discard, &log); err != nil {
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
