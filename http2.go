package main

import (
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
	return t.connectStream(req, cc, cc.Close)
}
