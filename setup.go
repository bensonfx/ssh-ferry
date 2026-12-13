package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
)

func (f fileConfig) names() []string {
	names := maps.Clone(builtins)
	for name := range f.Proxies {
		names[name] = ""
	}
	for _, name := range []string{f.DefaultProxy, f.PreviousProxy} {
		if name != "" {
			names[name] = ""
		}
	}
	return slices.Sorted(maps.Keys(names))
}

func (f fileConfig) selectName(arg string, allowURL bool) (string, error) {
	if arg == "-" {
		if f.PreviousProxy == "" {
			return "", errors.New("no previous proxy")
		}
		return f.PreviousProxy, nil
	}
	names := f.names()
	if slices.Contains(names, arg) {
		return arg, nil
	}
	if n, err := strconv.Atoi(arg); err == nil && n > 0 && n <= len(names) {
		return names[n-1], nil
	}
	if allowURL && strings.Contains(arg, ":") {
		return arg, nil
	}
	return "", errors.New("unknown proxy, run ssh-ferry list")
}

func (f *fileConfig) selectProxy(key string) {
	old := cmp.Or(f.DefaultProxy, "ecsbj")
	if old != key {
		f.PreviousProxy = old
	}
	f.DefaultProxy = key
}

type proxyRow struct {
	Number   int    `json:"number"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Default  bool   `json:"default"`
	Previous bool   `json:"previous"`
}

// Only expose public endpoint data. Credential fields never enter the
// text or JSON representation.
func (f fileConfig) listProxies(out io.Writer, asJSON bool) error {
	var rows []proxyRow
	for i, name := range f.names() {
		p, err := parseEndpoint(f.proxySpec(name), "")
		if err != nil {
			return err
		}
		rows = append(rows, proxyRow{i + 1, name, p.protocol + "://" + p.addr, name == cmp.Or(f.DefaultProxy, "ecsbj"), name == f.PreviousProxy})
	}
	if asJSON {
		return json.NewEncoder(out).Encode(rows)
	}
	for _, row := range rows {
		mark := " "
		if row.Default {
			mark = "*"
		} else if row.Previous {
			mark = "-"
		}
		fmt.Fprintf(out, "%2d %s %-16q %s\n", row.Number, mark, row.Name, row.URL)
	}
	fmt.Fprintln(out, "Switch with ssh-ferry NAME or NUMBER. Use ssh-ferry - to go back.")
	return nil
}

func showStatus(out io.Writer, path string, f fileConfig, asJSON bool) error {
	c, err := f.resolve(options{}, "")
	if err != nil {
		return err
	}
	status := map[string]string{"mode": c.mode, "config": path}
	if c.mode != "direct" {
		status["proxy"] = cmp.Or(os.Getenv("SSH_PROXY_SERVER"), f.DefaultProxy, "ecsbj")
		status["url"] = c.proxy.protocol + "://" + c.proxy.addr
	}
	if asJSON {
		return json.NewEncoder(out).Encode(status)
	}
	fmt.Fprintf(out, "Mode     %s\n", c.mode)
	if c.mode != "direct" {
		fmt.Fprintf(out, "Proxy    %q  %s\n", status["proxy"], status["url"])
	}
	fmt.Fprintf(out, "Config   %s\n", path)
	return nil
}

func saveConfig(path string, f fileConfig) error {
	if err := f.upgradeLegacy(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(path, append(b, '\n'), true)
}

// Keep interactive setup separate from ProxyCommand. A connection must
// never consume bytes from OpenSSH as answers to a prompt.
func configure(args []string, in io.Reader, out, stderr io.Writer) error {
	const usage = "Usage: ssh-ferry setup [options] [NAME] [PROXY]\n       ssh-ferry proxy list [--json] | set [options] NAME URL | use NAME"
	action := args[0]
	args = args[1:]
	if action == "proxy" {
		if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
			fmt.Fprintln(stderr, usage)
			return nil
		}
		action, args = args[0], args[1:]
		if action == "add" {
			action = "set"
		}
		if action != "list" && action != "status" && action != "switch" && action != "set" && action != "use" {
			return errors.New(usage)
		}
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	asJSON := fs.Bool("json", false, "machine readable list or status")
	cfg := fs.String("config", "", "config.json path")
	name := fs.String("name", "", "save an endpoint under this name during setup")
	server := fs.String("server-name", "", "TLS certificate name / SNI")
	identity := fs.String("identity-file", "", "SSH jump private key file")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file")
	fromEnv := fs.Bool("from-env", false, "save PROXY_AUTH or PRXOY_AUTH for this proxy during setup")
	pipe := fs.Bool("token-stdin", false, "read a proxy credential from stdin during setup")
	code := fs.String("code-file", "", "read unlock passphrase from a private file during setup")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *fromEnv && *pipe || action != "setup" && (*fromEnv || *name != "" || *pipe || *code != "") {
		return errors.New(usage)
	}
	path, err := configPath(cmp.Or(*cfg, os.Getenv("SSH_PROXY_CONFIG")))
	if err != nil {
		return err
	}
	var f fileConfig
	if err := readConfig(path, &f); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if action == "list" || action == "status" {
		if fs.NArg() != 0 {
			return errors.New(usage)
		}
		if action == "status" {
			return showStatus(out, path, f, *asJSON)
		}
		return f.listProxies(out, *asJSON)
	}
	if *asJSON {
		return errors.New(usage)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("config must be a regular file")
	}
	if f.Proxies == nil {
		f.Proxies = make(map[string]proxySpec)
	}
	key := fs.Arg(0)
	switch action {
	case "use", "switch":
		if fs.NArg() != 1 || key == "" {
			return errors.New(usage)
		}
		key, err = f.selectName(key, action == "use")
		if err != nil {
			return err
		}
		if _, err := parseEndpoint(f.proxySpec(key), ""); err != nil {
			return err
		}
		f.selectProxy(key)
	case "set", "setup":
		if action == "set" && fs.NArg() != 2 || action == "setup" && (fs.NArg() > 2 || (fs.NArg() == 2 && *name != "")) {
			return errors.New(usage)
		}
		if action == "setup" && fs.NArg() == 2 {
			*name, key = key, fs.Arg(1)
		}
		if action == "setup" && key == "" {
			key = cmp.Or(f.DefaultProxy, "ecsbj")
			if !*pipe && !*fromEnv {
				if err := f.listProxies(stderr, false); err != nil {
					return err
				}
				fmt.Fprintf(stderr, "Proxy number, alias, HOST:PORT or URL [%s]: ", key)
				line, err := bufio.NewReader(in).ReadString('\n')
				if err != nil {
					return err
				}
				key = cmp.Or(strings.TrimSpace(line), key)
			}
		}
		if action == "setup" {
			key, err = f.selectName(key, true)
			if err != nil {
				return err
			}
		}
		spec := f.proxySpec(key)
		if action == "set" {
			if key == "" || strings.ContainsAny(key, " \t\n\r/@:") {
				return errors.New("expected a short proxy alias")
			}
			spec.URL = fs.Arg(1)
		} else if *name != "" {
			key = *name
			if existing, ok := f.Proxies[key]; ok {
				existing.URL = spec.URL
				spec = existing
			}
			if strings.ContainsAny(key, " \t\n\r/@:") {
				return errors.New("invalid proxy alias")
			}
		}
		// Do not reuse a TLS name override when the proxy address changes.
		old, oldErr := parseEndpoint(f.proxySpec(key), "")
		spec.ServerName = cmp.Or(*server, spec.ServerName)
		spec.IdentityFile = cmp.Or(*identity, spec.IdentityFile)
		spec.KnownHosts = cmp.Or(*hosts, spec.KnownHosts)
		p, err := parseEndpoint(spec, "")
		if err != nil {
			return err
		}
		if oldErr == nil && old.addr != p.addr {
			spec.ServerName = *server
			p.ServerName = *server
		}
		if oldErr == nil && (old.scope() != p.scope() || (old.protocol == "ssh") != (p.protocol == "ssh")) {
			// Never carry an existing credential to a different proxy.
			spec.ProxyAuth = ""
			spec.IdentityFile = *identity
			spec.KnownHosts = *hosts
		}
		if action == "setup" {
			if *fromEnv && p.protocol == "ssh" {
				return errors.New("SSH jumps do not use PROXY_AUTH")
			}
			if p.protocol != "ssh" {
				var value []byte
				if *fromEnv {
					value = []byte(environmentAuth())
					if len(value) == 0 {
						return errors.New("set PROXY_AUTH or PRXOY_AUTH to import")
					}
				} else {
					value, err = readSecret(in, stderr, *pipe, "Proxy credential (hidden, Enter to keep current): ")
				}
				if err != nil {
					return err
				}
				defer clear(value)
				if len(value) > 0 {
					raw := string(value)
					if strings.HasPrefix(raw, tokenPrefix) {
						if err = manageToken(p.scope(), raw, "unlock", *code, in, stderr); err != nil {
							return err
						}
					} else {
						// Upgrade legacy Base64 before persisting anything.
						raw, err = upgradeAuth(p.scope(), raw)
						if err != nil {
							return err
						}
					}
					spec.ProxyAuth = raw
				}
			}
			f.selectProxy(key)
		}
		f.Proxies[key] = spec
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	if action == "use" || action == "switch" {
		fmt.Fprintf(stderr, "Default proxy  %q\n", key)
	} else {
		fmt.Fprintf(stderr, "Saved %q to %s (default %q)\n", key, path, cmp.Or(f.DefaultProxy, "ecsbj"))
	}
	if os.Getenv("SSH_PROXY_SERVER") != "" {
		fmt.Fprintln(stderr, "SSH_PROXY_SERVER overrides the saved default.")
	}
	if environmentAuth() != "" {
		fmt.Fprintln(stderr, "To use saved credentials, run unset PROXY_AUTH PRXOY_AUTH")
	}
	return nil
}
