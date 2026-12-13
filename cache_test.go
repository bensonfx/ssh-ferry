package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *cacheStore {
	t.Helper()
	var st *cacheStore
	if err := withStore(func(s *cacheStore) error { st = s; return s.load() }); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestCacheLifecycle(t *testing.T) {
	exampleNodes(t)
	c, err := loadConfig(options{}, "beta")
	if err != nil || c.cache.mode != "safe" {
		t.Fatal(err)
	}
	const target = "server.test:22"
	s := testStore(t)
	now := time.Now().Add(-time.Minute).UnixNano()
	for i := range 4 {
		h := s.lookup(c, target, "wifi", "dns", now)
		if h.hit != (i == 3) {
			t.Fatal("preference", i)
		}
		if err := h.apply(s, "https", time.Second, now); err != nil {
			t.Fatal(err)
		}
		if len(s.data.Rows) != 1 {
			t.Fatal("duplicate")
		}
		now += int64(time.Second)
	}
	s = testStore(t)
	if !s.lookup(c, target, "wifi", "dns", now).hit || s.lookup(c, target, "wifi", "changed", now).hit || s.lookup(c, target, "vpn", "dns", now).hit || s.lookup(c, "server.test:23", "wifi", "dns", now).hit {
		t.Fatal("wrong scope")
	}
	other := c
	other.proxy.addr = "new.test:443"
	if s.lookup(other, target, "wifi", "dns", now).hit {
		t.Fatal("changed proxy")
	}
	r := s.data.Rows[0]
	if r.Used == r.Verified || r.valid(c.cache, r.Verified+int64(c.cache.proxy)) || r.valid(c.cache, r.Used-1) {
		t.Fatal("sliding TTL or clock reversal")
	}
	for i := range 5 {
		h := s.lookup(c, target, fmt.Sprint(i), "dns", now)
		if err := h.apply(s, "direct", time.Millisecond, now); err != nil {
			t.Fatal(err)
		}
		now++
	}
	if len(s.data.Rows) != 3 || s.lookup(c, target, "0", "dns", now).hit {
		t.Fatal("network limit")
	}
	for _, target := range []string{"server.test:23", "other.test:22"} {
		h := s.lookup(c, target, "local", "dns", now)
		if err := h.apply(s, "direct", time.Millisecond, now); err != nil {
			t.Fatal(err)
		}
		now++
	}
	pending := s.lookup(c, target, "wifi", "dns", now)
	for i, args := range [][]string{{"clear", "SERVER.test", "22"}, {"clear", "server.test"}, {"clear"}, {"reset"}} {
		if err := cacheCommand(args, io.Discard); err != nil {
			t.Fatal(err)
		}
		pending.record("direct", time.Millisecond)
		if n := len(testStore(t).data.Rows); n != max(0, 2-i) {
			t.Fatal(args, n)
		}
	}
}

func TestCacheStorage(t *testing.T) {
	exampleNodes(t)
	c, _ := loadConfig(options{}, "beta")
	s := testStore(t)
	now := time.Now().UnixNano()
	for i := range 300 {
		r := s.lookup(c, fmt.Sprintf("private-server-%d:22", i), "wifi", "dns", now).row
		r.Used, r.Verified, r.Window = now, now, now
		r.Latency = int64(time.Second)
		s.data.Rows = append(s.data.Rows, r)
		now++
	}
	s.data.prune(c.cache, now)
	if len(s.data.Rows) != 256 {
		t.Fatal(len(s.data.Rows))
	}
	if err := s.save(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.path())
	if err != nil || len(raw) > cacheLimit || bytes.Contains(raw, []byte("private-server")) || bytes.Contains(raw, []byte(s.data.Rows[0].ID)) {
		t.Fatal("storage")
	}
	if len(testStore(t).data.Rows) != 256 {
		t.Fatal("lost rows")
	}
	raw[33] ^= 1
	if err := os.WriteFile(s.path(), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if !testStore(t).invalid {
		t.Fatal("tampering accepted")
	}
	if err := cacheCommand([]string{"prune"}, io.Discard); err != nil || testStore(t).invalid {
		t.Fatal("prune", err)
	}
	if err := os.Chmod(s.key, 0644); err != nil {
		t.Fatal(err)
	}
	if err := s.load(); err == nil {
		t.Fatal("unsafe key")
	}
	if err := os.Remove(s.key); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.path(), s.key); err != nil {
		t.Fatal(err)
	}
	if err := s.load(); err == nil {
		t.Fatal("followed symlink")
	}
	if err := withStore(func(*cacheStore) error {
		if withStore(func(*cacheStore) error { return nil }) == nil {
			t.Error("second lock")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCacheBanner(t *testing.T) {
	for _, input := range []string{"notice\r\nSSH-2.0-test\r\n\x00more", "SSH-1.99-test\n", "SSH-2.0-\n", "HTTP/1.1 200 OK\r\n", "SSH-2.0-test\x00\n", "SSH-2.0-" + strings.Repeat("a", 300) + "\n", ""} {
		ok := false
		calls := 0
		b := &bannerTunnel{tunnel: &stream{Reader: strings.NewReader(input)}, report: func(v bool) { calls++; ok = v }}
		var out bytes.Buffer
		if _, err := io.CopyBuffer(struct{ io.Writer }{&out}, b, make([]byte, 2)); err != nil || out.String() != input || calls != 1 || ok != (strings.HasPrefix(input, "notice") || strings.HasPrefix(input, "SSH-1.99")) {
			t.Fatal(input, err, ok, calls)
		}
	}
}

func TestCacheNetwork(t *testing.T) {
	isolated(t)
	start := time.Now()
	id := networkID()
	t.Logf("fingerprint available=%t duration=%s", id != "", time.Since(start))
	c, err := loadConfig(options{cache: "off"}, "")
	if err != nil || c.hint("test:22", "dns") != nil {
		t.Fatal("off")
	}
	s, _ := cachePaths()
	if _, err := os.Stat(s.dir); !os.IsNotExist(err) {
		t.Fatal("off touched disk")
	}
}

func TestCacheRevalidation(t *testing.T) {
	exampleNodes(t)
	c, err := loadConfig(options{cache: "adaptive"}, "beta")
	if err != nil {
		t.Fatal(err)
	}
	s := testStore(t)
	now := time.Now().UnixNano()
	lookup := func() *routeHint { return s.lookup(c, "test:22", "lan", "dns", now) }
	for i := range 11 {
		h := lookup()
		if h.hit != (i > 0 && i < 10) {
			t.Fatal("unexpected hit", i)
		}
		if err := h.apply(s, "direct", time.Second, now); err != nil {
			t.Fatal(err)
		}
		now += int64(time.Second)
	}
	if err := lookup().apply(s, "", 0, now); err != nil || len(s.data.Rows) != 0 {
		t.Fatal("failure did not revoke preference", err)
	}
	for range 3 {
		if err := lookup().apply(s, "https", time.Second, now); err != nil {
			t.Fatal(err)
		}
		now += int64(70 * time.Second)
	}
	if lookup().hit {
		t.Fatal("proxy sample window ignored")
	}
}
