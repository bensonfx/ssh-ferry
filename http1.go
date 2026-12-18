package main

import (
	"bufio"
	"errors"
	"io"
	"math"
	"net/http"
)

func (t *transport) connectHTTP1(req *http.Request) (tunnel, error) {
	if err := req.Write(t.tls); err != nil {
		return nil, err
	}
	limit := &io.LimitedReader{R: t.tls, N: 64 << 10}
	buf := bufio.NewReader(limit)
	for interim := 0; ; interim++ {
		resp, err := http.ReadResponse(buf, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			if err := t.checkStatus(resp); err != nil {
				return nil, err
			}
			break
		}
		if interim >= 5 {
			return nil, errors.New("too many interim CONNECT responses")
		}
	}
	// ReadResponse may have already buffered the first SSH banner bytes.
	limit.N = math.MaxInt64
	return &stream{Reader: buf, Writer: t.tls, fin: t.tls.CloseWrite, close: t.tls.Close}, nil
}
