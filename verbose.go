package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
)

type traceLogger struct {
	level int
	out   io.Writer
	mu    *sync.Mutex
}

func newTraceLogger(level int, out io.Writer) traceLogger {
	if level <= 0 || out == nil {
		return traceLogger{}
	}
	return traceLogger{level: level, out: out, mu: new(sync.Mutex)}
}

func (l traceLogger) enabled(level int) bool {
	return l.level >= level && l.out != nil
}

func (l traceLogger) logf(level int, format string, args ...any) {
	if !l.enabled(level) {
		return
	}
	line := "[ssh-ferry] " + fmt.Sprintf(format, args...) + "\n"
	if l.mu != nil {
		l.mu.Lock()
		defer l.mu.Unlock()
	}
	_, _ = io.WriteString(l.out, line)
}

type verboseFlag struct {
	count *int
	delta int
	set   *bool
}

func (v verboseFlag) IsBoolFlag() bool { return true }

func (v verboseFlag) String() string {
	if v.count == nil {
		return "false"
	}
	return strconv.Itoa(*v.count)
}

func (v verboseFlag) Set(s string) error {
	on, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	*v.set = true
	if on {
		*v.count += v.delta
	} else {
		*v.count = 0
	}
	return nil
}

func parseVerboseEnv(raw string) (int, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "0":
		return 0, nil
	case "1", "v":
		return 1, nil
	case "2", "vv":
		return 2, nil
	case "3", "vvv":
		return 3, nil
	}
	return 0, errors.New("SSH_FERRY_VERBOSE must be 0..3 or v/vv/vvv")
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
