package main

import (
	"fmt"
	"io"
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

// A ProxyCommand exits when its peer closes. stdin may still be blocked in
// OpenSSH. Conversely, a local EOF must allow the last response to drain.
func relay(conn tunnel, in io.Reader, out io.Writer) error {
	upload := make(chan error, 1)
	download := make(chan error, 1)
	go func() {
		_, err := io.Copy(conn, in)
		if err == nil {
			err = conn.CloseWrite()
		}
		upload <- err
	}()
	go func() {
		_, err := io.Copy(out, conn)
		download <- err
	}()
	select {
	case err := <-upload:
		if err != nil {
			return fmt.Errorf("upload: %w", err)
		}
		return <-download
	case err := <-download:
		return err
	}
}
