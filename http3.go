package main

import (
	"net/http"

	"github.com/quic-go/quic-go/http3"
)

func (t *transport) connectHTTP3(req *http.Request) (tunnel, error) {
	tr := http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
	cc := tr.NewClientConn(t.quic)
	return t.connectStream(req, cc, t.close)
}
