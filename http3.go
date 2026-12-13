package main

import (
	"context"
	"net/http"

	"github.com/quic-go/quic-go/http3"
)

func (t *transport) connectHTTP3(ctx context.Context, req *http.Request) (tunnel, error) {
	tr := http3.Transport{DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
	cc := tr.NewClientConn(t.quic)
	s, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	if err = s.SendRequestHeader(req); err != nil {
		return nil, err
	}
	resp, err := s.ReadResponse()
	if err != nil {
		return nil, err
	}
	if err = checkStatus(resp); err != nil {
		return nil, err
	}
	return &stream{Reader: resp.Body, Writer: s, fin: s.Close, close: func() error {
		resp.Body.Close()
		return t.close()
	}}, nil
}
