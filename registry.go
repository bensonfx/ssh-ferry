package main

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

var errNoProxy = errors.New("no proxy selected, run ssh-ferry setup NAME URL or select a saved proxy")

// Reserve the command vocabulary and the number and option syntax. Old config
// keys remain readable, including raw endpoints saved by previous versions.
func validateAlias(name string) error {
	switch name {
	case "help", "version", "proxy", "list", "status", "check", "auth", "token", "key", "setup", "add", "set", "use", "rm", "rename", "export", "import", "config", "cache":
		return fmt.Errorf("%q is a command, choose another proxy name", name)
	}
	return validateAliasSyntax(name)
}

func replaceProxyScheme(rawURL, proto string) (string, error) {
	scheme, ok := normalizeProtocol(proto)
	if !ok {
		return "", errors.New("unsupported proxy protocol")
	}
	canonical := canonicalProxyScheme(scheme)
	if i := strings.Index(rawURL, "://"); i >= 0 {
		return canonical + rawURL[i:], nil
	}
	return canonical + "://" + rawURL, nil
}

func validateAliasSyntax(name string) error {
	if name == "" || strings.HasPrefix(name, "-") || strings.Trim(name, "0123456789") == "" {
		return errors.New("proxy names cannot be empty, numeric or start with '-'")
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-", r) {
			return errors.New("use letters, digits, '.', '_' or '-' in proxy names")
		}
	}
	return nil
}

func (f fileConfig) proxySpec(key string) proxySpec {
	s := f.Proxies[key]
	if s.URL == "" {
		s.URL = key
	}
	return s
}

func (f fileConfig) names() []string {
	names := make(map[string]bool)
	for name := range f.Proxies {
		names[name] = true
	}
	for _, name := range []string{f.DefaultProxy, f.PreviousProxy} {
		if strings.Contains(name, ":") {
			if _, err := parseEndpoint(f.proxySpec(name), ""); err == nil {
				names[name] = true
			}
		}
	}
	return slices.Sorted(maps.Keys(names))
}

// Resolve a menu selection once. A persisted key is never reinterpreted
// as a list index on subsequent reads.
func (f fileConfig) selectName(arg string, allowURL bool) (string, error) {
	if arg == "-" {
		if f.PreviousProxy == "" {
			return "", errors.New("no previous proxy")
		}
		return f.PreviousProxy, nil
	}
	names := f.names()
	if arg != "" && strings.Trim(arg, "0123456789") == "" {
		n, err := strconv.Atoi(arg)
		if err != nil || n < 1 || n > len(names) {
			return "", errors.New("invalid proxy number, run ssh-ferry list")
		}
		return names[n-1], nil
	}
	if slices.Contains(names, arg) || allowURL && strings.Contains(arg, ":") {
		return arg, nil
	}
	return "", errors.New("unknown proxy, run ssh-ferry list")
}

func (f fileConfig) defaultSource() string {
	if f.DefaultProxy == "" {
		return "none"
	}
	return "config"
}

func (f *fileConfig) selectProxy(key string) {
	old := f.DefaultProxy
	if old != key {
		if _, err := parseEndpoint(f.proxySpec(old), ""); err == nil {
			f.PreviousProxy = old
		} else if f.PreviousProxy == key {
			f.PreviousProxy = ""
		}
	}
	f.DefaultProxy = key
}

// Only connection resolution considers SSH_PROXY_SERVER. Editing a proxy
// or choosing a default must not promote a temporary override.
func (f fileConfig) proxyChoice(explicit string) (string, string) {
	if explicit != "" {
		return explicit, "argument"
	}
	if env := os.Getenv("SSH_PROXY_SERVER"); env != "" {
		return env, "SSH_PROXY_SERVER"
	}
	return f.DefaultProxy, f.defaultSource()
}

func (f fileConfig) resolveProxy(explicit, protocol string) (key, source string, p endpoint, err error) {
	key, source = f.proxyChoice(explicit)
	if key == "" {
		return key, source, endpoint{}, errNoProxy
	}
	spec := f.proxySpec(key)
	p, err = parseEndpoint(spec, cmp.Or(protocol, os.Getenv("SSH_PROXY_PROTOCOL")))
	if err != nil {
		if source == "config" {
			err = fmt.Errorf("invalid default proxy, run ssh-ferry list and select a node: %w", err)
		}
		return "", "", endpoint{}, err
	}
	return
}

func (p endpoint) sameIdentity(other endpoint) bool {
	return p.scope() == other.scope() && p.user == other.user && protocolFamily(p.protocol) == protocolFamily(other.protocol)
}

// Change an endpoint without transferring credentials or SSH key paths to
// a different address, TLS identity or SSH account.
func (f fileConfig) editProxy(key, url, server, identity, hosts string) (proxySpec, endpoint, error) {
	spec := f.proxySpec(key)
	old, oldErr := parseEndpoint(spec, "")
	spec.URL = canonicalProxyURL(url)
	spec.ServerName = cmp.Or(server, spec.ServerName)
	p, err := parseEndpoint(spec, "")
	if err != nil {
		return proxySpec{}, endpoint{}, err
	}
	if oldErr != nil || old.addr != p.addr {
		spec.ServerName = server
		p.ServerName = server
	}
	if oldErr != nil || !old.sameIdentity(p) {
		spec.ProxyAuth = ""
		spec.IdentityFile = ""
		spec.KnownHosts = ""
	}
	spec.IdentityFile = cmp.Or(identity, spec.IdentityFile)
	spec.KnownHosts = cmp.Or(hosts, spec.KnownHosts)
	p.proxySpec = spec
	return spec, p, nil
}
