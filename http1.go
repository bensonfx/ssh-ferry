package main

import (
	"bufio"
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
	resp, err := http.ReadResponse(buf, req)
	if err != nil {
		return nil, err
	}
	if err = checkStatus(resp); err != nil {
		return nil, err
	}
	// ReadResponse may have already buffered the first SSH banner bytes.
	limit.N = math.MaxInt64
	return &stream{Reader: buf, Writer: t.tls, fin: t.tls.CloseWrite, close: t.tls.Close}, nil
}
