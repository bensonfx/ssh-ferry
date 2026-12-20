package main

import (
	"fmt"
	"sync/atomic"
	"time"
)

// A ProxyCommand cannot see encrypted authentication results. Only track
// direction during startup, never interpret ciphertext or replay a request.
type startupWatch struct {
	clientSSH, serverSSH, done atomic.Bool
	matched                    int // upload goroutine only
	pending                    atomic.Int64
	start                      time.Time
	limit                      time.Duration
}

func (w *startupWatch) observe(conn tunnel) tunnel {
	// The cache may already observe the same server identification.
	b, ok := conn.(*bannerTunnel)
	if !ok {
		b = &bannerTunnel{tunnel: conn}
	}
	report := b.report
	b.report = func(valid bool) {
		w.serverSSH.Store(valid)
		if report != nil {
			report(valid)
		}
	}

	return b
}

// OpenSSH sends its identification first. Match across fragmented writes
// without retaining arbitrary stdin. The version line itself needs no reply
// when the server has already sent its own identification.
func (w *startupWatch) sending(p []byte) {
	if w.done.Load() || w.matched < 0 {
		return
	}
	const prefix = "SSH-2.0-"
	for !w.clientSSH.Load() && len(p) > 0 {
		b := p[0]
		p = p[1:]
		if w.matched >= 255 || (w.matched < len(prefix) && b != prefix[w.matched]) {
			w.matched = -1
			return
		}
		w.matched++
		if b == '\n' {
			w.clientSSH.Store(true)
		}
	}
	if len(p) > 0 && w.serverSSH.Load() {
		// Record before Write: a fast reply may arrive before Write returns.
		w.pending.Store(time.Since(w.start).Nanoseconds())
	}
}

// At the end of the initial window, grant the last unanswered write its
// full timeout. Any subsequent traffic retires the check permanently.
func (w *startupWatch) check(opt relayOptions, received int64) (time.Duration, error) {
	if received == 0 {
		return 0, fmt.Errorf("target %s (via %s) did not respond within %s (remote host or tunnel may be hung)", opt.target, opt.via, w.limit)
	}
	if w.clientSSH.Load() && !w.serverSSH.Load() {
		return 0, fmt.Errorf("target %s (via %s) did not complete SSH identification within %s", opt.target, opt.via, w.limit)
	}
	sent := time.Duration(w.pending.Load())
	if sent <= 0 || sent > w.limit {
		return 0, nil
	}
	if left := w.limit - (time.Since(w.start) - sent); left > 0 {
		return left, nil
	}
	return 0, fmt.Errorf("target %s (via %s) sent no response for %s during SSH startup", opt.target, opt.via, w.limit)
}
