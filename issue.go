package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// Issuance is independent of local profile management. Only the recipient
// needs to write an unlock record. Never connect to a proxy to issue a token.
func issueToken(args []string, in io.Reader, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, tokenHelp) }
	proxy := fs.String("proxy", "", "proxy name or URL")
	user := fs.String("user", "", "proxy username")
	pipe := fs.Bool("password-stdin", false, "read password from stdin")
	codeFile := fs.String("code-file", "", "private passphrase file")
	fromEnv := fs.Bool("from-env", false, "use existing PROXY_AUTH")
	cfg := fs.String("config", "", "config file for proxy lookup")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	pos := fs.Args()
	if !*fromEnv && *user == "" && len(pos) > 0 {
		*user, pos = pos[0], pos[1:]
	}
	if len(pos) > 1 || len(pos) > 0 && *proxy != "" || *fromEnv && (*user != "" || *pipe) {
		return errors.New("invalid token arguments, see ssh-ferry help token")
	}
	if len(pos) == 1 {
		*proxy = pos[0]
	}
	var f fileConfig
	if err := readConfig(cmp.Or(*cfg, os.Getenv("SSH_PROXY_CONFIG")), &f); err != nil {
		return err
	}
	key, _ := f.proxyChoice(*proxy)
	p, err := parseEndpoint(f.proxySpec(key), "")
	if err != nil {
		return err
	}
	if p.protocol == "ssh" {
		return errors.New("SSH jumps do not use proxy passwords")
	}
	var plain []byte
	if *fromEnv {
		raw := environmentAuth()
		if raw == "" {
			return errors.New("set PROXY_AUTH to issue from the environment")
		}
		plain, err = decodeCredential(p.scope(), raw)
	} else {
		username := []byte(*user)
		if len(username) == 0 && !*pipe {
			fmt.Fprintf(stderr, "Proxy %s\n", p.scope())
			username, err = readSecret(in, stderr, false, "Proxy username (hidden): ")
			if err != nil {
				return err
			}
		}
		defer clear(username)
		plain, err = readAccount(username, in, stderr, *pipe)
	}
	if err != nil {
		return err
	}
	defer clear(plain)
	code, err := unlockCode(*codeFile, in, stderr, true)
	if err != nil {
		return err
	}
	defer clear(code)
	token, err := makeToken(p.scope(), plain, code)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, token)
	return err
}
