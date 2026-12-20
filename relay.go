package main

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type tunnel interface {
	io.ReadWriteCloser
	CloseWrite() error
}

type stream struct {
	io.Reader
	io.Writer
	fin   func() error
	close func() error
}

func (s *stream) CloseWrite() error { return s.fin() }
func (s *stream) Close() error      { return s.close() }

type relayOptions struct {
	target         string
	via            string
	firstByteLimit time.Duration
	idleTimeout    time.Duration
	drainTimeout   time.Duration
	logger         traceLogger
}

type countingWriter struct {
	w     io.Writer
	n     *atomic.Int64
	last  *atomic.Int64
	watch *startupWatch
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.watch != nil && len(p) > 0 {
		c.watch.sending(p)
	}
	n, err := c.w.Write(p)
	if n > 0 {
		c.n.Add(int64(n))
		c.last.Store(time.Now().UnixNano())
	}
	return n, err
}

type countingReader struct {
	r     io.Reader
	watch *startupWatch
	n     *atomic.Int64
	last  *atomic.Int64
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		if c.watch != nil && !c.watch.done.Load() {
			c.watch.pending.Store(0)
		}
		c.n.Add(int64(n))
		c.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// A ProxyCommand exits when its peer closes. stdin may still be blocked in
// OpenSSH. Conversely, a local EOF must allow the last response to drain
// within a bounded window so a hung remote peer cannot strand the process.
func relay(conn tunnel, in io.Reader, out io.Writer) error {
	return relaySession(conn, in, out, relayOptions{})
}

func relaySession(conn tunnel, in io.Reader, out io.Writer, opt relayOptions) error {
	start := time.Now()
	opt.logger.logf(3, "relay started")

	var upBytes, downBytes, lastActivity atomic.Int64
	lastActivity.Store(start.UnixNano())
	var watch *startupWatch
	var startup <-chan time.Time
	var timer *time.Timer
	var abortOnce sync.Once
	var abortReason atomic.Pointer[error]
	abort := func(reason error) {
		abortOnce.Do(func() {
			abortReason.Store(&reason)
			_ = conn.Close()
		})
	}

	if opt.firstByteLimit > 0 {
		watch = &startupWatch{start: start, limit: opt.firstByteLimit}
		timer = time.NewTimer(opt.firstByteLimit)
		defer timer.Stop()
		startup = timer.C
		conn = watch.observe(conn)
	}

	if opt.idleTimeout > 0 {
		stopIdle := make(chan struct{})
		defer close(stopIdle)
		go func() {
			for {
				last := time.Unix(0, lastActivity.Load())
				remaining := opt.idleTimeout - time.Since(last)
				if remaining <= 0 {
					abort(fmt.Errorf("session to %s (via %s) idle for %s, disconnecting", opt.target, opt.via, opt.idleTimeout))
					return
				}
				timer := time.NewTimer(remaining)
				select {
				case <-stopIdle:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}()
	}

	upload := make(chan error, 1)
	download := make(chan error, 1)
	go func() {
		_, err := io.Copy(&countingWriter{w: conn, watch: watch, n: &upBytes, last: &lastActivity}, in)
		if err == nil {
			err = conn.CloseWrite()
		}
		upload <- err
	}()
	go func() {
		cr := countingReader{r: conn, watch: watch, n: &downBytes, last: &lastActivity}
		_, err := io.Copy(out, cr)
		download <- err
	}()

	var uErr, dErr error
	uploaded := false
wait:
	for {
		select {
		case <-startup:
			startup = nil
			delay, err := watch.check(opt, downBytes.Load())
			if delay > 0 {
				timer.Reset(delay)
				startup = timer.C
			} else {
				watch.done.Store(true)
				if err != nil {
					abort(err)
				}
			}
		case dErr = <-download:
			break wait
		case uErr = <-upload:
			uploaded = true
			break wait
		}
	}
	if uploaded && uErr == nil {
		if opt.drainTimeout > 0 {
			prevDown := downBytes.Load()
			drainTimer := time.NewTimer(opt.drainTimeout)
		drainLoop:
			for {
				select {
				case dErr = <-download:
					drainTimer.Stop()
					break drainLoop
				case <-drainTimer.C:
					curDown := downBytes.Load()
					if curDown > prevDown {
						prevDown = curDown
						drainTimer.Reset(opt.drainTimeout)
						continue
					}
					abort(fmt.Errorf("remote peer %s (via %s) did not close after local EOF within %s", opt.target, opt.via, opt.drainTimeout))
					dErr = <-download
					break drainLoop
				}
			}
		} else {
			dErr = <-download
		}
	}

	var finalErr error
	if r := abortReason.Load(); r != nil {
		finalErr = *r
	} else if uErr != nil {
		if opt.target != "" {
			finalErr = fmt.Errorf("upload to %s (via %s): %w", opt.target, opt.via, uErr)
		} else {
			finalErr = fmt.Errorf("upload: %w", uErr)
		}
	} else if dErr != nil {
		if opt.target != "" {
			finalErr = fmt.Errorf("connection to %s (via %s) lost: %w", opt.target, opt.via, dErr)
		} else {
			finalErr = dErr
		}
	}

	elapsed := time.Since(start).Round(time.Microsecond)
	up, down := upBytes.Load(), downBytes.Load()
	if finalErr != nil {
		opt.logger.logf(1, "disconnected target=%s via=%s duration=%s upload_bytes=%d download_bytes=%d err=%v", opt.target, opt.via, elapsed, up, down, finalErr)
		return finalErr
	}
	opt.logger.logf(2, "session closed target=%s via=%s duration=%s upload_bytes=%d download_bytes=%d", opt.target, opt.via, elapsed, up, down)
	opt.logger.logf(3, "relay finished upload_bytes=%d download_bytes=%d", up, down)
	return nil
}
