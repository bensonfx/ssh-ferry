package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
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
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/net/http/httpguts"
)

const defaultDirectTimeout = 150 * time.Millisecond

type options struct {
	cache                                             string
	config, mode, protocol, userAgent                 string
	directTimeout, connectTimeout, delay, idleTimeout string
	verbose                                           *int
	preconnect                                        *bool
}

type fileConfig struct {
	revision  [sha256.Size]byte // in-memory snapshot only, zero for a new file
	UserAgent string            `json:"user_agent,omitempty"`
	Cache     cacheConfig       `json:"cache,omitzero"`
	// Legacy top-level credential, kept only so older config files still parse.
	ProxyAuth      string               `json:"proxy_auth,omitempty"`
	Mode           string               `json:"mode,omitempty"`
	PreviousProxy  string               `json:"previous_proxy,omitempty"`
	DefaultProxy   string               `json:"default_proxy,omitempty"`
	DirectTimeout  string               `json:"direct_timeout,omitempty"`
	ConnectTimeout string               `json:"connect_timeout,omitempty"`
	FallbackDelay  string               `json:"fallback_delay,omitempty"`
	IdleTimeout    string               `json:"idle_timeout,omitempty"`
	DirectCIDRs    []string             `json:"direct_cidrs,omitempty"`
	Preconnect     *bool                `json:"preconnect,omitempty"`
	Verbose        int                  `json:"verbose,omitempty"`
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
}

type config struct {
	configFile                                        string
	proxyName, proxySource                            string
	cache                                             cachePolicy
	mode                                              string
	proxy                                             endpoint
	directTimeout, connectTimeout, delay, idleTimeout time.Duration
	cidrs                                             []netip.Prefix
	verbose                                           int
	preconnect                                        bool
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
	f.revision = sha256.Sum256(b)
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
	rawPath := cmp.Or(o.config, os.Getenv("SSH_PROXY_CONFIG"))
	path, err := configPath(rawPath)
	if err != nil {
		return
	}
	if err = readConfig(rawPath, &f); err != nil {
		return
	}
	c, err = f.resolve(o, proxy)
	c.configFile = path
	return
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
	if f.Verbose < 0 || f.Verbose > 3 {
		return c, errors.New("verbose level must be 0..3")
	}
	c.verbose = f.Verbose
	if c.verbose == 0 && f.Debug {
		c.verbose = 1
	}
	if o.verbose != nil {
		c.verbose = min(3, max(0, *o.verbose))
	} else if v := os.Getenv("SSH_FERRY_VERBOSE"); v != "" {
		if c.verbose, err = parseVerboseEnv(v); err != nil {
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
	if rawIdle := cmp.Or(o.idleTimeout, os.Getenv("SSH_FERRY_IDLE_TIMEOUT"), f.IdleTimeout); rawIdle != "" && rawIdle != "0" {
		if c.idleTimeout, err = duration(rawIdle, true); err != nil {
			return
		}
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
	if err == nil {
		if protocolFamily(c.proxy.protocol) == "http" {
			c.proxy.userAgent = cmp.Or(o.userAgent, f.UserAgent)
			if err = validateUserAgent(c.proxy.userAgent); err != nil {
				return c, err
			}
		} else {
			c.preconnect = false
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
	scheme, ok := normalizeProtocol(u.Scheme)
	if !ok {
		if u.Scheme == "socks" || u.Scheme == "socks4" || u.Scheme == "socks4a" {
			return endpoint{}, errors.New("SOCKS proxies require socks5:// or socks5h://")
		}
		return endpoint{}, errors.New("unsupported proxy protocol")
	}
	proto := scheme
	if override != "" {
		proto, ok = normalizeProtocol(override)
		if !ok {
			return endpoint{}, errors.New("unsupported proxy protocol")
		}
		if protocolFamily(proto) != protocolFamily(scheme) {
			if scheme == "ssh" || proto == "ssh" {
				return endpoint{}, errors.New("SSH requires an ssh://user@host endpoint")
			}
			return endpoint{}, errors.New("protocol override does not match proxy URL scheme")
		}
	}
	port := u.Port()
	if bare && port == "" {
		return endpoint{}, errors.New("unknown proxy alias, expected HOST:PORT or a URL")
	}
	if port == "" {
		switch protocolFamily(proto) {
		case "ssh":
			port = "22"
		case "socks":
			port = "1080"
		default:
			port = "443"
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

// Accept standard scheme names and the short historical spellings. The
// transport name stays h2/h3 so ALPN diagnostics remain stable.
func normalizeProtocol(name string) (string, bool) {
	switch name {
	case "https", "ferry", "ssh", "socks5", "socks5h":
		return name, true
	case "http2", "h2":
		return "h2", true
	case "http3", "h3":
		return "h3", true
	default:
		return "", false
	}
}

func protocolFamily(protocol string) string {
	switch protocol {
	case "ssh":
		return "ssh"
	case "socks5", "socks5h":
		return "socks"
	default:
		return "http"
	}
}

func canonicalProxyScheme(scheme string) string {
	switch scheme {
	case "h2":
		return "http2"
	case "h3":
		return "http3"
	default:
		return scheme
	}
}

// Keep user-provided URLs intact except for the scheme spelling, which is
// normalized when a node is explicitly added or updated.
func canonicalProxyURL(raw string) string {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return raw
	}
	scheme := canonicalProxyScheme(raw[:i])
	if scheme == raw[:i] {
		return raw
	}
	return scheme + raw[i:]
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
	if f.Debug {
		if f.Verbose == 0 {
			f.Verbose = 1
		}
		f.Debug = false
	}
	// Only serialize the read/compare/rename section. Never hold a lock
	// across a terminal prompt, credential derivation or network operation.
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	lock, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return fmt.Errorf("cannot lock configuration, retry the command: %w", err)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("config must be a regular file")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var revision [sha256.Size]byte
	current, err := os.ReadFile(path)
	if err == nil {
		revision = sha256.Sum256(current)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if f.revision != revision {
		return errors.New("configuration changed during this operation, retry the command")
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(path, append(b, '\n'), true)
}
