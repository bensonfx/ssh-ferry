package main

import (
	"bytes"
	"time"
)

// Observe server identification in the download path. Never consume bytes,
// initiate SSH, or switch a stream after handing it to OpenSSH.
type bannerTunnel struct {
	tunnel
	line   []byte
	seen   int
	done   bool
	report func(bool)
}

func (t *bannerTunnel) Read(b []byte) (int, error) {
	n, err := t.tunnel.Read(b)
	if !t.done {
		for _, c := range b[:n] {
			t.seen++
			if t.seen > 8192 {
				t.finish(false)
				break
			}
			if c != '\n' {
				if len(t.line) < 256 {
					t.line = append(t.line, c)
				}
				continue
			}
			if bytes.HasPrefix(t.line, []byte("SSH-")) {
				t.finish(validIdentification(t.line))
				break
			}
			t.line = t.line[:0]
		}
		if err != nil && !t.done {
			t.finish(false)
		}
	}
	return n, err
}

func (t *bannerTunnel) finish(ok bool) {
	t.done = true
	t.line = nil
	t.report(ok)
}

func validIdentification(line []byte) bool {
	if len(line) > 254 {
		return false
	}
	line = bytes.TrimSuffix(line, []byte("\r"))
	version, ok := bytes.CutPrefix(line, []byte("SSH-2.0-"))
	if !ok {
		version, ok = bytes.CutPrefix(line, []byte("SSH-1.99-"))
	}
	if !ok || len(version) == 0 || version[0] == ' ' {
		return false
	}
	for _, c := range version {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func (h *routeHint) watch(conn tunnel, via string, start time.Time, logger traceLogger) tunnel {
	if h == nil {
		return conn
	}
	elapsed := time.Since(start)
	return &bannerTunnel{tunnel: conn, report: func(ok bool) {
		logger.logf(3, "cache banner verified=%t via=%s", ok, via)
		route := ""
		if ok {
			route = via
		}
		go h.record(route, elapsed)
	}}
}
