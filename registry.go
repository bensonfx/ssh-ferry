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

const builtinDefault = "ecsbj"

var builtins = map[string]string{
	"ecsbj": "https://101.200.13.198:443",
	"gssg":  "https://sg.globalstaros.com:443",
	"gsjp":  "https://jp.globalstaros.com:443",
}

// Reserve the command vocabulary and the number and option syntax. Old config
// keys remain readable, including raw endpoints saved by previous versions.
func validateAlias(name string) error {
	switch name {
	case "help", "version", "proxy", "list", "status", "check", "auth", "token", "setup", "add", "cache":
		return fmt.Errorf("%q is a command, choose another proxy name", name)
	}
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
		if url, ok := builtins[key]; ok {
			s.URL, s.RequireAuth = url, true
		} else {
			s.URL = key
		}
	}
	return s
}

func (f fileConfig) names() []string {
	names := maps.Clone(builtins)
	for name := range f.Proxies {
		names[name] = ""
	}
	for _, name := range []string{f.DefaultProxy, f.PreviousProxy} {
		if strings.Contains(name, ":") {
			if _, err := parseEndpoint(f.proxySpec(name), ""); err == nil {
				names[name] = ""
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

func (f fileConfig) defaultName() string { return cmp.Or(f.DefaultProxy, builtinDefault) }
func (f fileConfig) defaultSource() string {
	if f.DefaultProxy == "" {
		return "builtin"
	}
	return "config"
}

func (f *fileConfig) selectProxy(key string) {
	old := f.defaultName()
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
	return f.defaultName(), f.defaultSource()
}

func (f fileConfig) resolveProxy(explicit, protocol string) (key, source string, p endpoint, err error) {
	key, source = f.proxyChoice(explicit)
	spec := f.proxySpec(key)
	global := spec.ProxyAuth == "" && f.ProxyAuth != ""
	spec.ProxyAuth = cmp.Or(spec.ProxyAuth, f.ProxyAuth)
	p, err = parseEndpoint(spec, cmp.Or(protocol, os.Getenv("SSH_PROXY_PROTOCOL")))
	if err != nil {
		if source == "config" {
			err = fmt.Errorf("invalid default proxy, run ssh-ferry list and select a node: %w", err)
		}
		return "", "", endpoint{}, err
	}
	p.globalAuth = global
	return
}

// Change an endpoint without transferring credentials or SSH key paths to
// a different address, TLS identity or SSH account.
func (f fileConfig) editProxy(key, url, server, identity, hosts string) (proxySpec, endpoint, error) {
	spec := f.proxySpec(key)
	old, oldErr := parseEndpoint(spec, "")
	spec.URL = url
	spec.ServerName = cmp.Or(server, spec.ServerName)
	p, err := parseEndpoint(spec, "")
	if err != nil {
		return proxySpec{}, endpoint{}, err
	}
	if oldErr != nil || old.addr != p.addr {
		spec.ServerName = server
		p.ServerName = server
	}
	if oldErr != nil || old.scope() != p.scope() || old.user != p.user || (old.protocol == "ssh") != (p.protocol == "ssh") {
		spec.ProxyAuth = ""
		spec.IdentityFile = ""
		spec.KnownHosts = ""
	}
	spec.IdentityFile = cmp.Or(identity, spec.IdentityFile)
	spec.KnownHosts = cmp.Or(hosts, spec.KnownHosts)
	p.proxySpec = spec
	return spec, p, nil
}
