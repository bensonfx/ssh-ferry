package main

import (
	"io"
	"net/http"
	"time"

	"golang.org/x/net/http2"
)

func (t *transport) connectHTTP2(req *http.Request) (tunnel, error) {
	tr := http2.Transport{DisableCompression: true, ReadIdleTimeout: 15 * time.Second, PingTimeout: 10 * time.Second, MaxHeaderListSize: 64 << 10}
	cc, err := tr.NewClientConn(t.tls)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	req.Body = pr
	req.ContentLength = -1
	resp, err := cc.RoundTrip(req)
	if err == nil {
		err = checkStatus(resp)
	}
	if err != nil {
		pw.Close()
		cc.Close()
		return nil, err
	}
	return &stream{Reader: resp.Body, Writer: pw, fin: pw.Close, close: func() error {
		pw.Close()
		resp.Body.Close()
		return cc.Close()
	}}, nil
}
