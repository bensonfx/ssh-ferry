package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestCandidates(t *testing.T) {
	c := config{cidrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}}
	ips := []netip.Addr{}
	for _, s := range []string{"192.0.2.1", "10.0.0.1", "fd00::2", "172.31.0.1", "172.32.1.1", "::ffff:192.168.0.1", "100.65.5.4", "2001:db8::1"} {
		ips = append(ips, netip.MustParseAddr(s))
	}
	got, only := c.candidates(ips, "22", false)
	if only || !slices.Equal(got, []string{"10.0.0.1:22", "[fd00::2]:22", "172.31.0.1:22", "192.168.0.1:22", "100.65.5.4:22"}) {
		t.Fatal(got, only)
	}
	ips = append(ips, netip.MustParseAddr("::1"))
	got, only = c.candidates(ips, "22", false)
	if !only || !slices.Equal(got, []string{"[::1]:22"}) {
		t.Fatal(got, only)
	}
}

func localEcho(t testing.TB, host string) (string, *atomic.Int64) {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	count := new(atomic.Int64)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				io.Copy(c, c)
				io.WriteString(c, "<EOF>")
			}()
		}
	}()
	return l.Addr().String(), count
}

func TestDirect(t *testing.T) {
	isolated(t)
	for _, ip := range []string{"127.0.0.1", "::1"} {
		t.Run(ip, func(t *testing.T) {
			addr, n := localEcho(t, ip)
			host, port, _ := net.SplitHostPort(addr)
			var out, stderr bytes.Buffer
			input := bytes.Repeat([]byte{0, 1, 2, 253, 254, 255}, 65536)
			if err := run([]string{host, port}, bytes.NewReader(input), &out, &stderr); err != nil {
				t.Fatal(err)
			}
			if n.Load() != 1 || !bytes.Equal(out.Bytes(), append(input, []byte("<EOF>")...)) || stderr.Len() != 0 {
				t.Fatal("direct relay", n.Load(), out.Len(), stderr.String())
			}
			out.Reset()
			if err := run([]string{"--mode", "direct", "--check", host, port}, nil, &out, &stderr); err != nil || out.Len() != 0 || !strings.Contains(stderr.String(), "via=direct") {
				t.Fatal(err, out.Len(), stderr.String())
			}
		})
	}
}

func TestLoopbackNoFallback(t *testing.T) {
	isolated(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()
	for _, ip := range []string{host, "localhost"} {
		err := run([]string{"--check", ip, port, "127.0.0.1:1"}, nil, io.Discard, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Fatal(ip, err)
		}
	}
}

func TestMultipleCandidates(t *testing.T) {
	addr, _ := localEcho(t, "127.0.0.1")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, err := dialCandidates(ctx, []string{"127.0.0.1:0", addr})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func BenchmarkDirectSetup(b *testing.B) {
	addr, _ := localEcho(b, "127.0.0.1")
	c := config{mode: "auto", directTimeout: defaultDirectTimeout, preconnect: true}
	logger := log.New(io.Discard, "", 0)
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		conn, _, err := c.connect(b.Context(), addr, logger)
		if err != nil {
			b.Fatal(err)
		}
		conn.Close()
	}
}

func TestCandidateDelay(t *testing.T) {
	for _, tc := range []struct {
		budget time.Duration
		count  int
		want   time.Duration
	}{
		{150 * time.Millisecond, 2, 50 * time.Millisecond},
		{90 * time.Millisecond, 2, 30 * time.Millisecond},
		{150 * time.Millisecond, 4, 30 * time.Millisecond},
		{time.Second, 2, 100 * time.Millisecond},
		{-time.Millisecond, 2, 0},
	} {
		if got := candidateDelay(tc.budget, tc.count); got != tc.want {
			t.Errorf("candidateDelay(%s, %d) = %s, want %s", tc.budget, tc.count, got, tc.want)
		}
	}
}

func TestFamilyOrder(t *testing.T) {
	var ips []netip.Addr
	for _, s := range []string{"fd00::1", "fd00::2", "fd00::3", "10.0.0.1", "::ffff:10.0.0.1", "10.0.0.2"} {
		ips = append(ips, netip.MustParseAddr(s))
	}
	got, _ := (config{}).candidates(ips, "22", false)
	if !slices.Equal(got, []string{"[fd00::1]:22", "10.0.0.1:22", "[fd00::2]:22", "10.0.0.2:22", "[fd00::3]:22"}) {
		t.Fatal(got)
	}
}

func TestStalledCandidates(t *testing.T) {
	for _, n := range []int{2, 5, 9} {
		synctest.Test(t, func(t *testing.T) {
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			defer cancel()
			addresses := make([]string, n)
			addresses[n-1] = "reachable"
			var active atomic.Int32
			got, err := raceAddresses(ctx, addresses, func(ctx context.Context, addr string) (string, error) {
				if active.Add(1) > 4 {
					t.Error("too many attempts")
				}
				defer active.Add(-1)
				if addr == "reachable" {
					return addr, nil
				}
				<-ctx.Done()
				return "", ctx.Err()
			}, func(string) {})
			if err != nil || got != "reachable" {
				t.Fatal(n, got, err)
			}
			if n == 2 && time.Since(start) != 50*time.Millisecond {
				t.Fatal(time.Since(start))
			}
			synctest.Wait()
			if active.Load() != 0 {
				t.Fatal("pending dials")
			}
		})
	}
}
