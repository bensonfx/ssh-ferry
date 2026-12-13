package main

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"time"
)

type cacheConfig struct {
	Mode       string `json:"mode,omitempty"`
	DirectTTL  string `json:"direct_ttl,omitempty"`
	ProxyTTL   string `json:"proxy_ttl,omitempty"`
	MaxEntries int    `json:"max_entries,omitempty"`
}

type cachePolicy struct {
	mode          string
	direct, proxy time.Duration
	limit         int
}

func (f cacheConfig) policy(mode string) (cachePolicy, error) {
	p := cachePolicy{mode: cmp.Or(mode, os.Getenv("SSH_FERRY_CACHE"), f.Mode, "safe"), limit: cmp.Or(f.MaxEntries, 256)}
	if p.mode != "off" && p.mode != "safe" && p.mode != "adaptive" {
		return p, errors.New("cache mode must be safe, adaptive or off")
	}
	var err error
	p.direct, err = duration(cmp.Or(f.DirectTTL, "15m"), false)
	if err != nil {
		return p, err
	}
	p.proxy, err = duration(cmp.Or(f.ProxyTTL, "5m"), false)
	if err != nil {
		return p, err
	}
	if p.limit < 1 || p.limit > 256 {
		return p, errors.New("cache max_entries must be 1..256")
	}
	return p, nil
}

// Only keyed digests and bounded statistics are serialized.
type routeRow struct {
	Host, Target, ID, Policy string
	Proxy                    bool
	Verified, Used, Window   int64
	Count, Uses              int
	Latency                  int64
}

type routeData struct {
	Cleared int64
	Rows    []routeRow
}

func (r routeRow) valid(p cachePolicy, now int64) bool {
	ttl := p.direct
	if r.Proxy {
		ttl = p.proxy
	}
	return r.Verified > 0 && now >= r.Used && r.Used >= r.Verified && now-r.Verified < int64(ttl)
}

func (d *routeData) prune(p cachePolicy, now int64) {
	slices.SortFunc(d.Rows, func(a, b routeRow) int { return cmp.Compare(b.Used, a.Used) })
	counts := map[string]int{}
	n := 0
	for _, r := range d.Rows {
		if r.valid(p, now) && counts[r.Target] < 3 && n < p.limit {
			counts[r.Target]++
			d.Rows[n] = r
			n++
		}
	}
	d.Rows = d.Rows[:n]
}

func networkID() string {
	parts := gateways()
	if len(parts) == 0 {
		return ""
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return ""
		}
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.IsGlobalUnicast() {
				parts = append(parts, i.Name+":"+i.HardwareAddr.String()+":"+ip.String())
			}
		}
	}
	slices.Sort(parts)
	return strings.Join(parts, "|")
}

func cacheHost(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

type routeHint struct {
	row     routeRow
	policy  cachePolicy
	started int64
	epoch   string
	hit     bool
}

func (s *cacheStore) lookup(c config, target, network, dns string, now int64) *routeHint {
	host, port, _ := net.SplitHostPort(target)
	h := s.id("host", cacheHost(host))
	t := s.id("target", h, port)
	id := s.id("route", t, network)
	policy := s.id("policy", dns, c.proxy.scope(), c.proxy.protocol, c.proxy.user, fmt.Sprint(c.cidrs), c.directTimeout.String())
	hint := &routeHint{row: routeRow{Host: h, Target: t, ID: id, Policy: policy}, policy: c.cache, started: now, epoch: s.id("epoch")}
	for _, r := range s.data.Rows {
		if r.ID == id && r.Policy == policy && r.valid(c.cache, now) {
			hint.row = r
			hint.hit = r.Uses < 9 && (!r.Proxy || r.Count >= 3)
			break
		}
	}
	return hint
}

func (c config) hint(target, dns string) *routeHint {
	if c.cache.mode == "" || c.cache.mode == "off" {
		return nil
	}
	done := make(chan *routeHint, 1)
	go func() {
		var hint *routeHint
		if network := networkID(); network != "" {
			_ = withStore(func(s *cacheStore) error {
				if err := s.load(); err != nil {
					return err
				}
				hint = s.lookup(c, target, network, dns, time.Now().UnixNano())
				return nil
			})
		}
		done <- hint
	}()
	select {
	case hint := <-done:
		return hint
	case <-time.After(8 * time.Millisecond):
		return nil
	}
}

func (h *routeHint) apply(s *cacheStore, via string, elapsed time.Duration, now int64) error {
	if s.id("epoch") != h.epoch || (s.data.Cleared >= h.started && s.data.Cleared <= now) {
		return nil
	}
	d := &s.data
	d.prune(h.policy, now)
	r := h.row
	var prev routeRow
	for i, old := range d.Rows {
		if old.ID != r.ID {
			continue
		}
		if old.Used > h.started {
			return nil
		}
		if old.Policy == r.Policy {
			prev = old
		}
		d.Rows = slices.Delete(d.Rows, i, i+1)
		break
	}
	if via != "" {
		proxy := via != "direct"
		r.Proxy = proxy
		r.Verified, r.Used, r.Window = now, now, now
		r.Latency, r.Count, r.Uses = int64(elapsed), 1, 0
		if prev.ID != "" && prev.Proxy == proxy {
			r.Latency = (prev.Latency*3 + r.Latency) / 4
			if now-prev.Window < int64(2*time.Minute) || prev.Count >= 3 {
				r.Window = prev.Window
				r.Count = min(3, prev.Count+1)
			}
			// Count training connections too. Every tenth successful use
			// after the initial sample runs with the full direct budget.
			if prev.Uses < 9 {
				r.Uses = prev.Uses + 1
			}
			if h.hit {
				r.Verified = prev.Verified
			}
		}
		d.Rows = append(d.Rows, r)
	}
	d.prune(h.policy, now)
	return s.save()
}

func (h *routeHint) record(via string, elapsed time.Duration) {
	if h == nil || via == "" && h.row.Verified == 0 {
		return
	}
	_ = withStore(func(s *cacheStore) error {
		if err := s.load(); err != nil {
			return err
		}
		return h.apply(s, via, elapsed, time.Now().UnixNano())
	})
}

func cacheCommand(args []string, out io.Writer) error {
	const usage = "Usage: ssh-ferry cache [prune | clear [HOST [PORT]] | reset]"
	action := "status"
	if len(args) > 0 {
		action = args[0]
		args = args[1:]
	}
	if action == "--help" || action == "-h" {
		fmt.Fprintln(out, usage)
		return nil
	}
	if len(args) > 2 || len(args) > 0 && action != "clear" {
		return errors.New(usage)
	}
	var f fileConfig
	if action != "reset" && action != "clear" {
		if err := readConfig(os.Getenv("SSH_PROXY_CONFIG"), &f); err != nil {
			return err
		}
	}
	p, err := f.Cache.policy("")
	if err != nil {
		return err
	}
	return withStore(func(s *cacheStore) error {
		if action == "reset" {
			if err := s.rotate(true); err != nil {
				return err
			}
			if err := os.Remove(s.path()); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			fmt.Fprintln(out, "Cache reset and key rotated")
			return nil
		}
		if err := s.load(); err != nil {
			return err
		}
		now := time.Now().UnixNano()
		rows := s.data.Rows
		switch action {
		case "status":
			direct, proxy, expired := 0, 0, 0
			for _, r := range rows {
				if !r.valid(p, now) {
					expired++
				} else if r.Proxy {
					proxy++
				} else {
					direct++
				}
			}
			fmt.Fprintf(out, "Mode %s  AES-256-GCM  Entries %d/%d  Direct %d  Proxy %d  Expired %d  Bytes %d  Invalid %t\n", p.mode, len(rows), p.limit, direct, proxy, expired, s.size, s.invalid)
			return nil
		case "prune":
			s.data.prune(p, now)
		case "clear":
			s.data.Cleared = now
			if len(args) == 0 {
				s.data.Rows = nil
			} else {
				port := "22"
				if len(args) == 2 {
					port = args[1]
				}
				addr, err := address(args[0], port)
				if err != nil {
					return err
				}
				host, port, _ := net.SplitHostPort(addr)
				h := s.id("host", cacheHost(host))
				t := s.id("target", h, port)
				s.data.Rows = slices.DeleteFunc(rows, func(r routeRow) bool { return r.Host == h && (len(args) == 1 || r.Target == t) })
			}
		default:
			return errors.New(usage)
		}
		if err := s.save(); err != nil {
			return err
		}
		fmt.Fprintf(out, "Removed %d entries\n", len(rows)-len(s.data.Rows))
		return nil
	})
}
