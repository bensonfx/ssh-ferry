package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

const defaultDirectTimeout = 150 * time.Millisecond

type options struct {
	cache                                string
	config, mode, protocol, userAgent    string
	directTimeout, connectTimeout, delay string
	debug, preconnect                    *bool
}

type fileConfig struct {
	UserAgent      string               `json:"user_agent,omitempty"`
	Cache          cacheConfig          `json:"cache,omitzero"`
	ProxyAuth      string               `json:"proxy_auth,omitempty"`
	Mode           string               `json:"mode,omitempty"`
	PreviousProxy  string               `json:"previous_proxy,omitempty"`
	DefaultProxy   string               `json:"default_proxy,omitempty"`
	DirectTimeout  string               `json:"direct_timeout,omitempty"`
	ConnectTimeout string               `json:"connect_timeout,omitempty"`
	FallbackDelay  string               `json:"fallback_delay,omitempty"`
	DirectCIDRs    []string             `json:"direct_cidrs,omitempty"`
	Preconnect     *bool                `json:"preconnect,omitempty"`
	Debug          bool                 `json:"debug,omitempty"`
	Proxies        map[string]proxySpec `json:"proxies,omitempty"`
}

type proxySpec struct {
	ProxyAuth    string `json:"proxy_auth,omitempty"`
	URL          string `json:"url,omitempty"`
	RequireAuth  bool   `json:"require_auth,omitempty"`
	ServerName   string `json:"server_name,omitempty"`
	IdentityFile string `json:"identity_file,omitempty"`
	KnownHosts   string `json:"known_hosts,omitempty"`
}

type endpoint struct {
	proxySpec
	protocol, addr, user, userAgent string
	globalAuth                      bool
}

type config struct {
	proxyName, proxySource               string
	cache                                cachePolicy
	mode                                 string
	proxy                                endpoint
	directTimeout, connectTimeout, delay time.Duration
	cidrs                                []netip.Prefix
	debug, preconnect                    bool
}

func expand(path string) (string, error) {
	if !strings.HasPrefix(path, "~/") {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, path[2:]), nil
}

func configPath(path string) (string, error) {
	if path != "" {
		return expand(path)
	}
	base, err := expand(cmp.Or(os.Getenv("XDG_CONFIG_HOME"), "~/.config"))
	if err != nil {
		return "", err
	}
	current := filepath.Join(base, "ssh-ferry", "config.json")
	if _, err := os.Stat(current); errors.Is(err, os.ErrNotExist) {
		legacy := filepath.Join(base, "ssh-proxy-wrapper", "config.json")
		if _, err := os.Stat(legacy); err == nil {
			return legacy, nil
		}
	}
	return current, nil
}

func readConfig(path string, f *fileConfig) error {
	optional := path == ""
	path, err := configPath(path)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(path)
	if optional && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(f); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("extra data after config")
	}
	return nil
}

// For compatibility SSH_PROXY_TIMEOUT accepts a decimal number of seconds.
func duration(s string, allowZero bool) (time.Duration, error) {
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		s += "s"
	}
	v, err := time.ParseDuration(s)
	if err != nil || v < 0 || (!allowZero && v == 0) {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return v, nil
}

func validateUserAgent(s string) error {
	if !utf8.ValidString(s) || !httpguts.ValidHeaderFieldValue(s) || strings.TrimSpace(s) != s {
		return errors.New("invalid User-Agent header value")
	}
	return nil
}

func loadConfig(o options, proxy string) (c config, err error) {
	var f fileConfig
	if err = readConfig(cmp.Or(o.config, os.Getenv("SSH_PROXY_CONFIG")), &f); err != nil {
		return
	}
	return f.resolve(o, proxy)
}

func (f fileConfig) resolve(o options, proxy string) (c config, err error) {
	c.cache, err = f.Cache.policy(o.cache)
	if err != nil {
		return c, err
	}
	c.mode = cmp.Or(o.mode, os.Getenv("SSH_PROXY_MODE"), f.Mode, "auto")
	if c.mode != "auto" && c.mode != "proxy" && c.mode != "direct" {
		return c, fmt.Errorf("invalid mode %q", c.mode)
	}
	c.preconnect = true
	if f.Preconnect != nil {
		c.preconnect = *f.Preconnect
	}
	if o.preconnect != nil {
		c.preconnect = *o.preconnect
	}
	c.debug = f.Debug
	if o.debug != nil {
		c.debug = *o.debug
	} else if v := os.Getenv("SSH_PROXY_DEBUG"); v != "" {
		if c.debug, err = strconv.ParseBool(v); err != nil {
			return
		}
	}
	c.directTimeout, err = duration(cmp.Or(o.directTimeout, os.Getenv("SSH_PROXY_TIMEOUT"), f.DirectTimeout, defaultDirectTimeout.String()), false)
	if err != nil {
		return
	}
	c.connectTimeout, err = duration(cmp.Or(o.connectTimeout, os.Getenv("SSH_PROXY_CONNECT_TIMEOUT"), f.ConnectTimeout, "10s"), false)
	if err != nil {
		return
	}
	c.delay, err = duration(cmp.Or(o.delay, os.Getenv("SSH_PROXY_FALLBACK_DELAY"), f.FallbackDelay, "200ms"), true)
	if err != nil {
		return
	}
	if v := os.Getenv("SSH_PROXY_DIRECT_CIDRS"); v != "" {
		f.DirectCIDRs = strings.Split(v, ",")
	}
	for _, s := range f.DirectCIDRs {
		p, e := netip.ParsePrefix(strings.TrimSpace(s))
		if e != nil {
			return c, e
		}
		c.cidrs = append(c.cidrs, p.Masked())
	}
	if c.mode == "direct" {
		return
	}
	c.proxyName, c.proxySource, c.proxy, err = f.resolveProxy(proxy, o.protocol)
	if err == nil && c.proxy.protocol != "ssh" {
		c.proxy.userAgent = cmp.Or(o.userAgent, f.UserAgent)
		if err = validateUserAgent(c.proxy.userAgent); err != nil {
			return c, err
		}
	}
	if c.mode == "auto" && errors.Is(err, errNoProxy) {
		// A fresh install may still reach eligible LAN targets without a proxy.
		c.preconnect = false
		c.cache.mode = "off"
		err = nil
	}
	return
}

func address(host, port string) (string, error) {
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 {
		return "", errors.New("expected a port from 1 to 65535")
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if ip, e := netip.ParseAddr(host); e == nil && ip.Zone() == "" {
		host = ip.Unmap().String()
	} else {
		if host == "" || len(host) > 254 {
			return "", errors.New("invalid hostname")
		}
		for _, r := range host {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || strings.ContainsRune("-._", r)) {
				return "", errors.New("invalid hostname, expected DNS name or IP literal")
			}
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(int(p))), nil
}

func parseEndpoint(s proxySpec, override string) (endpoint, error) {
	if s.URL == "" {
		return endpoint{}, errNoProxy
	}
	raw := s.URL
	bare := !strings.Contains(raw, "://")
	if bare {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.HasSuffix(u.Host, ":") {
		return endpoint{}, errors.New("invalid proxy URL")
	}
	if u.Scheme == "h3" {
		return endpoint{}, errors.New("replace h3:// with http3:// in the proxy URL")
	}
	// Preserve the existing --protocol h3 and SSH_PROXY_PROTOCOL=h3 overrides.
	if override == "h3" {
		override = "http3"
	}
	proto := cmp.Or(override, u.Scheme)
	if (proto == "ssh") != (u.Scheme == "ssh") {
		return endpoint{}, errors.New("SSH requires an ssh://user@host endpoint")
	}
	for _, name := range []string{u.Scheme, proto} {
		switch name {
		case "https", "ferry", "h2", "http3", "ssh":
		default:
			return endpoint{}, errors.New("unsupported proxy protocol")
		}
	}
	if proto == "http3" {
		proto = "h3"
	}
	port := u.Port()
	if bare && port == "" {
		return endpoint{}, errors.New("unknown proxy alias, expected HOST:PORT or a URL")
	}
	if port == "" {
		port = "443"
		if proto == "ssh" {
			port = "22"
		}
	}
	if _, hasPassword := u.User.Password(); hasPassword || (u.User != nil && proto != "ssh") {
		return endpoint{}, errors.New("proxy credentials in URLs are not allowed")
	}
	if proto == "ssh" && u.User.Username() == "" {
		return endpoint{}, errors.New("SSH proxy username required")
	}
	addr, err := address(u.Hostname(), port)
	if err != nil {
		return endpoint{}, err
	}
	return endpoint{proxySpec: s, protocol: proto, addr: addr, user: u.User.Username()}, nil
}

func managementConfig(explicit string) (string, fileConfig, error) {
	var f fileConfig
	path, err := configPath(cmp.Or(explicit, os.Getenv("SSH_PROXY_CONFIG")))
	if err != nil {
		return "", f, err
	}
	if err = readConfig(path, &f); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", f, err
	}
	if f.Proxies == nil {
		f.Proxies = make(map[string]proxySpec)
	}
	return path, f, nil
}

func saveConfig(path string, f fileConfig) error {
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("config must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(path, append(b, '\n'), true)
}
