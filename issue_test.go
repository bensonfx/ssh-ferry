package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"
)

func TestIssuerIsStateless(t *testing.T) {
	isolated(t)
	const pass = "test-only-unlock-phrase"
	code := writeFile(t, "code", []byte(pass))
	issuer := writeFile(t, "issuer.json", []byte(`{"default_proxy":"beta","previous_proxy":"alpha","proxies":{"office":{"url":"https://office.example","server_name":"gateway.example"}}}`))
	t.Setenv("SSH_PROXY_CONFIG", issuer)
	before, _ := os.ReadFile(issuer)
	t.Setenv("SSH_PROXY_SERVER", "delta")
	t.Setenv("PROXY_AUTH", "unrelated")
	t.Setenv("SSH_PROXY_TIMEOUT", "invalid-on-purpose")
	var output, log bytes.Buffer
	if err := run([]string{"token", "--proxy", "office", "--user", "dummy", "--password-stdin", "--code-file", code}, strings.NewReader("unit test\n"), &output, &log); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(issuer)
	if !bytes.Equal(before, after) || log.Len() != 0 || !strings.HasPrefix(output.String(), tokenPrefix) || bytes.Count(output.Bytes(), []byte("\n")) != 1 {
		t.Fatal("unexpected issuer side effects")
	}
	for _, root := range []string{"XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_CONFIG_HOME"} {
		files, err := os.ReadDir(os.Getenv(root))
		if err != nil || len(files) != 0 {
			t.Fatal("issuer wrote files", root, err)
		}
	}
	token := output.String()
	isolated(t)
	otherCode := writeFile(t, "recipient-code", []byte(pass))
	if err := run([]string{"add", "--server-name", "gateway.example", "custom", "ferry://office.example"}, nil, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"auth", "import", "custom", "--token-stdin", "--code-file", otherCode}, strings.NewReader(token), io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(options{}, "custom")
	if err != nil || c.proxyName != "custom" {
		t.Fatal("recipient setup", err)
	}
	auth, err := c.proxy.authorization()
	if err != nil || auth != "Basic "+base64.StdEncoding.EncodeToString([]byte(testAuth)) {
		t.Fatal("recipient credential", err)
	}
}
