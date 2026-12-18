package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

func (c config) connect(ctx context.Context, target string, logger traceLogger) (tunnel, string, error) {
	if c.mode == "direct" || c.proxy.addr == "" {
		logger.logf(1, "target=%s mode=%s proxy=none", target, c.mode)
	} else if logger.enabled(1) {
		cred, _ := c.proxy.credentialStatus()
		logger.logf(1, "target=%s mode=%s proxy=%q (%s, source=%s, credential=%s)", target, c.mode, cmp.Or(c.proxyName, c.proxy.addr), c.proxy.displayURL(), cmp.Or(c.proxySource, "none"), cred)
	}
	logger.logf(2, "config=%s direct_timeout=%s connect_timeout=%s fallback_delay=%s idle_timeout=%s preconnect=%t cache=%s cidrs=%v", cmp.Or(c.configFile, "default"), c.directTimeout, c.connectTimeout, c.delay, c.idleTimeout, c.preconnect, c.cache.mode, c.cidrs)
	if c.mode == "direct" {
		ctx, cancel := context.WithTimeout(ctx, c.connectTimeout)
		defer cancel()
		conn, err := tcp(ctx, target)
		if err != nil {
			return nil, "direct", fmt.Errorf("direct connect %s: %w", target, err)
		}
		return conn, "direct", nil
	}
	var warm <-chan handshakeResult
	var hint *routeHint
	start := time.Now()
	if c.mode == "auto" {
		local, cancel := context.WithTimeout(ctx, c.directTimeout)
		addresses, localOnly, dns, err := c.localAddresses(local, target, logger)
		var conn *net.TCPConn
		if err == nil {
			if !localOnly {
				remaining, _ := local.Deadline()
				budget := time.Until(remaining)
				hint = c.hint(target, dns)
				if hint != nil && hint.hit {
					prefer := "direct"
					if hint.row.Proxy {
						prefer = "proxy"
					}
					logger.logf(1, "cache=%s hit=true prefer=%s", c.cache.mode, prefer)
					if hint.row.Proxy && c.cache.mode == "adaptive" {
						budget = min(budget, 50*time.Millisecond)
						logger.logf(2, "cache adaptive budget=%s", budget.Round(time.Microsecond))
					}
				} else if c.cache.mode != "" && c.cache.mode != "off" {
					logger.logf(2, "cache=%s hit=false", c.cache.mode)
				}
				// Do not charge local cache I/O against the direct dialing budget.
				cancel()
				local, cancel = context.WithTimeout(ctx, budget)
			}
			var timer *time.Timer
			deadline, _ := local.Deadline()
			// Limit speculative work to the last 75ms, even on slow VPNs.
			const overlap = 75 * time.Millisecond
			delay := time.Until(deadline) - overlap
			enable := delay > 0
			if hint != nil && hint.hit {
				enable = hint.row.Proxy
				delay = 0
			}
			if !localOnly && protocolFamily(c.proxy.protocol) == "http" && c.preconnect && enable {
				prep, stop := context.WithDeadline(ctx, deadline.Add(c.connectTimeout))
				defer stop()
				logger.logf(2, "preconnect scheduled delay=%s proxy=%s", max(0, delay).Round(time.Microsecond), c.proxy.addr)
				timer, warm = c.preconnectAfter(prep, delay, logger)
			}
			conn, err = dialCandidatesTrace(local, addresses, logger)
			if timer != nil && timer.Stop() {
				logger.logf(2, "preconnect canceled before start")
				warm = nil
			}
		}
		cancel()
		if conn != nil {
			logger.logf(1, "direct connected addr=%s elapsed=%s", conn.RemoteAddr(), time.Since(start).Round(time.Microsecond))
			return hint.watch(conn, "direct", start, logger), "direct", nil
		}
		if localOnly {
			return nil, "", fmt.Errorf("loopback: %w", err)
		}
		logger.logf(1, "direct skipped or failed after %s (%v)", time.Since(start).Round(time.Microsecond), err)
	}
	if c.proxy.addr == "" {
		return nil, "", errNoProxy
	}
	setup, cancel := context.WithTimeout(ctx, c.connectTimeout)
	defer cancel()
	logger.logf(1, "proxy=%s protocol=%s", c.proxy.addr, c.proxy.protocol)
	var conn tunnel
	var err error
	via := c.proxy.protocol
	switch protocolFamily(c.proxy.protocol) {
	case "ssh":
		conn, err = c.proxy.jump(setup, target, logger)
	case "socks":
		conn, err = c.proxy.socksConnect(setup, target, logger)
	default:
		conn, via, err = c.connectHTTP(setup, target, logger, warm)
	}
	if err != nil {
		if hint != nil {
			done := make(chan struct{})
			go func() { hint.record("", 0); close(done) }()
			select {
			case <-done:
			case <-time.After(8 * time.Millisecond):
			}
		}
		return nil, via, err
	}
	return hint.watch(conn, via, start, logger), via, nil
}

// Only use the exact IPs selected here. A second lookup could return an
// address outside the policy, especially with split DNS or a dual-stack host.
func (c config) localAddresses(ctx context.Context, target string, logger traceLogger) ([]string, bool, string, error) {
	host, port, _ := net.SplitHostPort(target)
	name := strings.TrimSuffix(strings.ToLower(host), ".")
	localOnly := name == "localhost" || strings.HasSuffix(name, ".localhost")
	dnsStart := time.Now()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	dnsElapsed := time.Since(dnsStart).Round(time.Microsecond)
	if err != nil {
		logger.logf(2, "dns host=%s err=%v elapsed=%s", host, err, dnsElapsed)
		return nil, localOnly, "", err
	}
	dst, localOnly := c.candidates(ips, port, localOnly)
	logger.logf(2, "dns host=%s resolved=%v eligible=%v local_only=%t elapsed=%s", host, ips, dst, localOnly, dnsElapsed)
	if len(dst) == 0 {
		return nil, localOnly, "", errors.New("no eligible local address")
	}
	slices.SortFunc(ips, func(a, b netip.Addr) int { return a.Compare(b) })
	return dst, localOnly, fmt.Sprint(slices.Compact(ips)), nil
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
	d := net.Dialer{
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 5 * time.Second,
			Count:    3,
		},
	}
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

func dialCandidatesTrace(ctx context.Context, addresses []string, logger traceLogger) (*net.TCPConn, error) {
	return raceAddressesTrace(ctx, "direct", logger, addresses, tcp, func(conn *net.TCPConn) { conn.Close() })
}

func raceAddressesTrace[T any](ctx context.Context, label string, logger traceLogger, addresses []string, dial func(context.Context, string) (T, error), closeConn func(T)) (T, error) {
	if !logger.enabled(3) {
		return raceAddresses(ctx, addresses, dial, closeConn)
	}
	return raceAddresses(ctx, addresses, func(ctx context.Context, addr string) (T, error) {
		start := time.Now()
		logger.logf(3, "dial[%s] addr=%s start", label, addr)
		conn, err := dial(ctx, addr)
		elapsed := time.Since(start).Round(time.Microsecond)
		if err != nil {
			logger.logf(3, "dial[%s] addr=%s err=%v elapsed=%s", label, addr, err, elapsed)
		} else {
			logger.logf(3, "dial[%s] addr=%s ok elapsed=%s", label, addr, elapsed)
		}
		return conn, err
	}, closeConn)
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
