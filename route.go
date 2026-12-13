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
	var warm <-chan handshakeResult
	if c.mode == "auto" {
		start := time.Now()
		local, cancel := context.WithTimeout(ctx, c.directTimeout)
		addresses, localOnly, err := c.localAddresses(local, target)
		var conn *net.TCPConn
		if err == nil {
			var timer *time.Timer
			deadline, _ := local.Deadline()
			// Limit speculative work to the last 75ms, even on slow VPNs.
			const overlap = 75 * time.Millisecond
			delay := time.Until(deadline) - overlap
			if !localOnly && c.proxy.protocol != "ssh" && c.preconnect && delay > 0 {
				prep, stop := context.WithDeadline(ctx, deadline.Add(c.connectTimeout))
				defer stop()
				timer, warm = c.preconnectAfter(prep, delay)
			}
			conn, err = dialCandidates(local, addresses)
			if timer != nil && timer.Stop() {
				warm = nil
			}
		}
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
	return c.connectHTTP(setup, target, logger, warm)
}

// Only use the exact IPs selected here. A second lookup could return an
// address outside the policy, especially with split DNS or a dual-stack host.
func (c config) localAddresses(ctx context.Context, target string) ([]string, bool, error) {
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
	return dst, localOnly, nil
}

func (c config) candidates(ips []netip.Addr, port string, localOnly bool) ([]string, bool) {
	for _, ip := range ips {
		if ip.Unmap().IsLoopback() {
			localOnly = true
		}
	}
	var dst []netip.Addr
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
			dst = append(dst, ip)
		}
	}
	return interleave(dst, port), localOnly
}

// Preserve resolver preference within each family, alternating from the
// first eligible family. Normalize mapped IPv4 before deduplication.
func interleave(ips []netip.Addr, port string) []string {
	if len(ips) == 0 {
		return nil
	}
	if len(ips) == 1 {
		return []string{net.JoinHostPort(ips[0].Unmap().String(), port)}
	}
	var first, second []netip.Addr
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		if ip.Is4() == ips[0].Unmap().Is4() {
			first = append(first, ip)
		} else {
			second = append(second, ip)
		}
	}
	out := make([]string, 0, len(seen))
	for i := range max(len(first), len(second)) {
		if i < len(first) {
			out = append(out, net.JoinHostPort(first[i].String(), port))
		}
		if i < len(second) {
			out = append(out, net.JoinHostPort(second[i].String(), port))
		}
	}
	return out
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
	return raceAddresses(ctx, addresses, tcp, func(conn *net.TCPConn) { conn.Close() })
}

func raceAddresses[T any](ctx context.Context, addresses []string, dial func(context.Context, string) (T, error), closeConn func(T)) (T, error) {
	var zero T
	if len(addresses) == 0 {
		return zero, errors.New("no addresses")
	}
	if len(addresses) == 1 {
		return dial(ctx, addresses[0])
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn T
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
			return zero, ctx.Err()
		case <-timer.C:
			addr := addresses[0]
			addresses = addresses[1:]
			active++
			remaining := len(addresses) + 1
			go func() {
				attempt := ctx
				// Leave room for another wave when four stalled dials fill every slot.
				if deadline, ok := ctx.Deadline(); ok && remaining > 4 {
					var stop context.CancelFunc
					attempt, stop = context.WithTimeout(ctx, time.Until(deadline)/time.Duration((remaining+3)/4))
					defer stop()
				}
				conn, err := dial(attempt, addr)
				select {
				case done <- result{conn, err}:
				case <-ctx.Done():
					if err == nil {
						closeConn(conn)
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
			if certificateError(r.err) {
				return zero, r.err
			}
			last = r.err
			if len(addresses) > 0 {
				timer.Reset(0)
			}
		}
	}
	return zero, last
}
