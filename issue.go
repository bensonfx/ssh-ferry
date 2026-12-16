package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

// Issue a portable credential for one proxy. The source is the node's saved
// credential when present, otherwise hidden username/password input.
func issueToken(args []string, in io.Reader, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, tokenHelp) }
	proxy := fs.String("proxy", "", "proxy name or URL")
	user := fs.String("user", "", "proxy username")
	pipe := fs.Bool("password-stdin", false, "read proxy password from stdin")
	codeFile := fs.String("code-file", "", "private passphrase file")
	cfg := fs.String("config", "", "config file for proxy lookup")
	output := fs.String("output", "", "write the token to a private file instead of stdout")
	force := fs.Bool("force", false, "overwrite an existing token file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || *force && *output == "" {
		return errors.New("invalid token arguments, see ssh-ferry help token")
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
	if *user != "" || *pipe {
		username := []byte(*user)
		if len(username) == 0 {
			fmt.Fprintf(stderr, "Proxy %s\n", p.scope())
			username, err = readSecret(in, stderr, false, "Proxy username (hidden): ")
			if err != nil {
				return err
			}
		}
		defer clear(username)
		plain, err = readAccount(username, in, stderr, *pipe)
	} else {
		plain, err = p.credentialBytes(false)
		if err == nil && plain == nil {
			fmt.Fprintf(stderr, "Proxy %s\n", p.scope())
			var username []byte
			username, err = readSecret(in, stderr, false, "Proxy username (hidden): ")
			if err == nil {
				defer clear(username)
				plain, err = readAccount(username, in, stderr, false)
			}
		}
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
	if *output == "" {
		_, err = fmt.Fprintln(out, token)
		return err
	}
	path, err := expand(*output)
	if err != nil {
		return err
	}
	if !*force {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("token file already exists: %s (use --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writePrivate(path, []byte(token+"\n"), *force); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Saved token to %s\n", path)
	return nil
}
