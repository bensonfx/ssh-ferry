package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"time"
)

func (c config) connect(ctx context.Context, target string, logger *log.Logger) (tunnel, string, error) {
	logger.Printf("target=%s mode=%s", target, c.mode)
	if c.mode == "direct" {
		ctx, cancel := context.WithTimeout(ctx, c.connectTimeout)
		defer cancel()
		conn, err := tcp(ctx, target)
		return conn, "direct", err
	}
	if c.mode == "auto" {
		start := time.Now()
		local, cancel := context.WithTimeout(ctx, c.directTimeout)
		conn, localOnly, err := c.tryLocal(local, target)
		cancel()
		if conn != nil {
			return conn, "direct", nil
		}
		if localOnly {
			return nil, "", fmt.Errorf("loopback: %w", err)
		}
		logger.Printf("direct skipped or failed after %s (%v)", time.Since(start).Round(time.Microsecond), err)
	}
	setup, cancel := context.WithTimeout(ctx, c.connectTimeout)
	defer cancel()
	logger.Printf("proxy=%s protocol=%s", c.proxy.addr, c.proxy.protocol)
	if c.proxy.protocol == "ssh" {
		conn, err := c.proxy.jump(setup, target)
		return conn, "ssh", err
	}
	return c.connectHTTP(setup, target, logger)
}

// Only use the exact IPs selected here. A second lookup could return an
// address outside the policy, especially with split DNS or a dual-stack host.
func (c config) tryLocal(ctx context.Context, target string) (*net.TCPConn, bool, error) {
	host, port, _ := net.SplitHostPort(target)
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	localOnly := name == "localhost" || strings.HasSuffix(name, ".localhost")
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, localOnly, err
	}
	dst, localOnly := c.candidates(ips, port, localOnly)
	if len(dst) == 0 {
		return nil, localOnly, errors.New("no eligible local address")
	}
	conn, err := dialCandidates(ctx, dst)
	return conn, localOnly, err
}

func (c config) candidates(ips []netip.Addr, port string, localOnly bool) ([]string, bool) {
	for _, ip := range ips {
		if ip.Unmap().IsLoopback() {
			localOnly = true
		}
	}
	var dst []string
	for _, ip := range ips {
		ip = ip.Unmap()
		if localOnly && !ip.IsLoopback() {
			continue
		}
		ok := ip.IsLoopback() || ip.IsPrivate()
		for _, cidr := range c.cidrs {
			ok = ok || cidr.Contains(ip)
		}
		if ok {
			dst = append(dst, net.JoinHostPort(ip.String(), port))
		}
	}
	return dst, localOnly
}

func tcp(ctx context.Context, addr string) (*net.TCPConn, error) {
	d := net.Dialer{KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

// Reserve time for the later addresses, including the last dial. Cap
// parallelism separately so large DNS answers cannot fan out unchecked.
func candidateDelay(remaining time.Duration, count int) time.Duration {
	return min(100*time.Millisecond, max(0, remaining/time.Duration(count+1)))
}

// Stagger candidates to avoid a slow first IP consuming the entire budget.
// An unbuffered handoff leaves ownership of late connections with the dialer.
func dialCandidates(ctx context.Context, addresses []string) (*net.TCPConn, error) {
	if len(addresses) == 1 {
		return tcp(ctx, addresses[0])
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn *net.TCPConn
		err  error
	}
	done := make(chan result)
	timer := time.NewTimer(0)
	defer timer.Stop()
	active := 0
	var last error
	for active > 0 || len(addresses) > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
			addr := addresses[0]
			addresses = addresses[1:]
			active++
			go func() {
				conn, err := tcp(ctx, addr)
				select {
				case done <- result{conn, err}:
				case <-ctx.Done():
					if conn != nil {
						conn.Close()
					}
				}
			}()
			if len(addresses) > 0 && active < 4 {
				delay := 100 * time.Millisecond
				if deadline, ok := ctx.Deadline(); ok {
					delay = candidateDelay(time.Until(deadline), len(addresses)+1)
				}
				timer.Reset(delay)
			}
		case r := <-done:
			active--
			if r.err == nil {
				return r.conn, nil
			}
			last = r.err
			if len(addresses) > 0 {
				timer.Reset(0)
			}
		}
	}
	return nil, last
}
