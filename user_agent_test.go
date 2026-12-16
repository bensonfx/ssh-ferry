package main

import (
	"bytes"
	"io"
	"testing"
)

func TestUserAgent(t *testing.T) {
	isolated(t)
	manage := func(want string, args ...string) {
		t.Helper()
		var out bytes.Buffer
		if err := run(append([]string{"config", "user-agent"}, args...), nil, &out, io.Discard); err != nil || out.String() != want+"\n" {
			t.Fatal("unexpected user-agent result", err)
		}
	}
	manage(defaultUserAgent)
	manage("Example/1", "Example/1")
	if err := run([]string{"config", "user-agent", "bad\r\nX-Test: bad"}, nil, io.Discard, io.Discard); err == nil {
		t.Fatal("accepted header injection")
	}
	manage("Example/1")
	for override, want := range map[string]string{"": "Example/1", "Example/2": "Example/2"} {
		c, err := loadConfig(options{userAgent: override}, "proxy.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		req, err := c.proxy.proxyRequest("host.example.com:22")
		if err != nil || req.UserAgent() != want {
			t.Fatal("unexpected CONNECT header", err)
		}
	}
	manage("Example/1")
	manage(defaultUserAgent, "--reset")
	manage(defaultUserAgent)
}
