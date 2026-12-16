package main

import (
	"bytes"
	"cmp"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"
)

const localPrefix = "sfl1:"

type credential struct {
	Proxy string `json:"proxy"`
	Token string `json:"token"`
}

// Share credentials across CONNECT versions, never across different
// destination proxies or different TLS identities at the same address.
func (p endpoint) scope() string {
	host, _, _ := net.SplitHostPort(p.addr)
	id := strings.ToLower(p.addr)
	if p.ServerName != "" && !strings.EqualFold(p.ServerName, host) {
		id += "@" + strings.ToLower(p.ServerName)
	}
	// HTTP CONNECT transports share an identity; SOCKS credentials are kept
	// separate even at the same host:port.
	if protocolFamily(p.protocol) == "socks" {
		id = "socks@" + id
	}
	return id
}

func authDir() (string, error) {
	return expand(filepath.Join(cmp.Or(os.Getenv("XDG_CONFIG_HOME"), "~/.config"), "ssh-ferry", "credentials"))
}

func keyPath() (string, error) {
	base := cmp.Or(os.Getenv("XDG_DATA_HOME"), "~/.local/share")
	return expand(cmp.Or(os.Getenv("SSH_FERRY_KEY_FILE"), filepath.Join(base, "ssh-ferry", "master.key")))
}

func profilePath(scope string) (string, error) {
	dir, err := authDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fmt.Sprintf("%x.enc", sha256.Sum256([]byte(scope)))), nil
}

// Write a fully populated private file before publishing its name. A hard
// link is create-only, so concurrent initializations cannot replace a key.
func writePrivate(path string, data []byte, replace bool) error {
	return atomicPrivate(path, data, replace, true)
}

func atomicPrivate(path string, data []byte, replace, syncDisk bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".ssh-ferry-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil && syncDisk {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if !replace {
		return os.Link(f.Name(), path)
	}
	return os.Rename(f.Name(), path)
}

func localCipher(create bool) (cipher.AEAD, error) {
	path, err := keyPath()
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if create && errors.Is(err, os.ErrNotExist) {
		key := make([]byte, 32)
		rand.Read(key)
		err = writePrivate(path, key, false)
		clear(key)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		info, err = os.Lstat(path)
	}
	if err != nil {
		return nil, fmt.Errorf("credential key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != 32 {
		return nil, errors.New("credential key must be a private 32-byte file (chmod 600)")
	}
	key, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return newCipher(key)
}

func newCipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func sealLocal(scope string, plain []byte) (string, error) {
	aead, err := localCipher(true)
	if err != nil {
		return "", err
	}
	data := aead.Seal(nil, nil, plain, []byte(localPrefix+scope))
	return localPrefix + base64.RawURLEncoding.EncodeToString(data), nil
}

func decodeCredential(scope, raw string) ([]byte, error) {
	var plain []byte
	var err error
	if strings.HasPrefix(raw, tokenPrefix) {
		plain, err = openToken(scope, raw)
		if err != nil {
			return nil, err
		}
	} else if encoded, ok := strings.CutPrefix(raw, localPrefix); ok {
		aead, e := localCipher(false)
		if e != nil {
			return nil, e
		}
		var data []byte
		data, err = base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err == nil {
			plain, err = aead.Open(nil, nil, data, []byte(localPrefix+scope))
		}
		if err != nil {
			return nil, errors.New("credential verification failed, check proxy and key")
		}
	} else {
		plain, err = base64.StdEncoding.DecodeString(raw)
		// Legacy credentials were often created with echo | base64.
		// Remove one line ending, never spaces or embedded line breaks.
		if bytes.HasSuffix(plain, []byte("\n")) {
			plain = bytes.TrimSuffix(plain[:len(plain)-1], []byte("\r"))
		}
	}
	if err != nil || !bytes.Contains(plain, []byte(":")) || bytes.ContainsAny(plain, "\r\n") {
		clear(plain)
		return nil, errors.New("invalid PROXY_AUTH, expected an sf1 token or base64(username:password)")
	}
	return plain, nil
}

func environmentAuth() string {
	return os.Getenv("PROXY_AUTH")
}

func loadProfile(path string) (credential, error) {
	var profile credential
	data, err := os.ReadFile(path)
	if err != nil {
		return profile, err
	}
	if json.Unmarshal(data, &profile) != nil || profile.Proxy == "" || !strings.HasPrefix(profile.Token, localPrefix) {
		return credential{}, errors.New("invalid encrypted credential file")
	}
	return profile, nil
}

func (p endpoint) credentialBytes(useEnv, require bool) ([]byte, error) {
	scope := p.scope()
	raw := ""
	if useEnv {
		raw = environmentAuth()
	}
	if raw == "" {
		raw = p.ProxyAuth
		if p.globalAuth && strings.HasPrefix(raw, globalPrefix) {
			raw = localPrefix + strings.TrimPrefix(raw, globalPrefix)
			scope = globalConfigScope
		}
	}
	if raw == "" {
		path, err := profilePath(scope)
		if err != nil {
			return nil, err
		}
		entry, err := loadProfile(path)
		if errors.Is(err, os.ErrNotExist) {
			if require && p.RequireAuth {
				return nil, errors.New("run ssh-ferry auth set or set PROXY_AUTH for this proxy")
			}
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if entry.Proxy != scope {
			return nil, errors.New("unexpected credential profile")
		}
		raw = entry.Token
	}
	return decodeCredential(scope, raw)
}

func (p endpoint) authorization() (string, error) {
	plain, err := p.credentialBytes(true, true)
	if err != nil {
		return "", err
	}
	if plain == nil {
		return "", nil
	}
	defer clear(plain)
	return "Basic " + base64.StdEncoding.EncodeToString(plain), nil
}

func readSecret(in io.Reader, stderr io.Writer, fromPipe bool, prompt string) ([]byte, error) {
	const maxSize = 64 << 10
	if fromPipe {
		buf, err := io.ReadAll(io.LimitReader(in, maxSize+1))
		if err != nil {
			return nil, err
		}
		if len(buf) > maxSize {
			clear(buf)
			return nil, errors.New("password exceeds 64 KiB")
		}
		return bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r")), nil
	}
	f, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		return nil, errors.New("use a terminal or --password-stdin")
	}
	fmt.Fprint(stderr, prompt)
	password, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(stderr)
	return password, err
}

func runAuth(args []string, in io.Reader, out, stderr io.Writer) error {
	const usage = "Usage: ssh-ferry auth {token|unlock|lock|set|upgrade|import|list|remove} [--code-file FILE] [--config FILE] [--user USER] [--password-stdin] [PROXY]\n       ssh-ferry token USER [PROXY]"
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stderr, usage)
		return nil
	}
	action := args[0]
	if action == "token" {
		return issueToken(args[1:], in, out, stderr)
	}
	fs := flag.NewFlagSet("auth "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	codeFile := fs.String("code-file", "", "read unlock passphrase from a private file")
	user := fs.String("user", "", "proxy username")
	pipe := fs.Bool("password-stdin", false, "read one password from stdin instead of a terminal")
	configFile := fs.String("config", "", "path to config.json")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	pos := fs.Args()
	if len(pos) > 1 {
		return errors.New(usage)
	}
	proxy := ""
	if len(pos) == 1 {
		proxy = pos[0]
	}
	if *codeFile != "" && action != "unlock" || (*pipe || *user != "") && action != "set" {
		return errors.New(usage)
	}
	if action == "upgrade" {
		path, f, err := managementConfig(*configFile)
		if err != nil {
			return err
		}
		return upgradeConfig(path, f, proxy, stderr)
	}
	if action == "list" {
		if len(pos) != 0 {
			return errors.New(usage)
		}
		dir, err := authDir()
		if err != nil {
			return err
		}
		files, err := os.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, entry := range files {
			if !strings.HasSuffix(entry.Name(), ".enc") {
				continue
			}
			profile, err := loadProfile(filepath.Join(dir, entry.Name()))
			if err != nil {
				return err
			}
			fmt.Fprintf(out, "%q\n", profile.Proxy)
		}
		return nil
	}
	c, err := loadConfig(options{mode: "proxy", config: *configFile}, proxy)
	if err != nil {
		return err
	}
	if c.proxy.protocol == "ssh" {
		return errors.New("SSH jump uses a private key or SSH agent")
	}
	scope := c.proxy.scope()
	if action == "unlock" || action == "lock" {
		raw := cmp.Or(environmentAuth(), c.proxy.ProxyAuth)
		return manageToken(scope, raw, action, *codeFile, in, stderr)
	}
	path, err := profilePath(scope)
	if err != nil {
		return err
	}
	var plain []byte
	switch {
	case action == "remove":
		return os.Remove(path)
	case action == "import":
		raw := environmentAuth()
		if raw == "" {
			return errors.New("set PROXY_AUTH to import")
		}
		plain, err = decodeCredential(scope, raw)
		if err != nil {
			return err
		}
	case action == "set":
		plain, err = readAccount([]byte(*user), in, stderr, *pipe)
		if err != nil {
			return err
		}
	default:
		return errors.New(usage)
	}
	defer clear(plain)
	token, err := sealLocal(scope, plain)
	if err != nil {
		return err
	}
	data, err := json.Marshal(credential{Proxy: scope, Token: token})
	if err != nil {
		return err
	}
	if err = writePrivate(path, data, true); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Stored encrypted credential for %q\n", scope)
	if environmentAuth() != "" || c.proxy.ProxyAuth != "" {
		fmt.Fprintln(stderr, "Environment and config.json override saved profiles. Remove those overrides to use this profile.")
	}
	return nil
}

// Preserve the legacy global fallback without making a node-bound ciphertext
// usable at other endpoints. A real proxy scope always includes a port.
const globalConfigScope = "global-proxy-auth"
const globalPrefix = localPrefix + "global:"

func legacyAuth(raw string) bool {
	return raw != "" && !strings.HasPrefix(raw, tokenPrefix) && !strings.HasPrefix(raw, localPrefix)
}

func upgradeAuth(scope, raw string) (string, error) {
	plain, err := decodeCredential(scope, raw)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return sealLocal(scope, plain)
}

func (f *fileConfig) upgradeLegacy() error {
	if legacyAuth(f.ProxyAuth) {
		token, err := upgradeAuth(globalConfigScope, f.ProxyAuth)
		if err != nil {
			return err
		}
		f.ProxyAuth = globalPrefix + strings.TrimPrefix(token, localPrefix)
	}
	for name, spec := range f.Proxies {
		if !legacyAuth(spec.ProxyAuth) {
			continue
		}
		p, err := parseEndpoint(f.proxySpec(name), "")
		if err != nil {
			return err
		}
		spec.ProxyAuth, err = upgradeAuth(p.scope(), spec.ProxyAuth)
		if err != nil {
			return err
		}
		f.Proxies[name] = spec
	}
	return nil
}

// Upgrade an existing config in place, or bind the environment credential to
// one endpoint. Do not select a different default or replace a different secret.
func upgradeConfig(path string, f fileConfig, key string, out io.Writer) error {
	needsSave := legacyAuth(f.ProxyAuth)
	for _, node := range f.Proxies {
		needsSave = needsSave || legacyAuth(node.ProxyAuth)
	}
	raw := environmentAuth()
	if !legacyAuth(raw) {
		if !needsSave {
			fmt.Fprintln(out, "没有需要升级的 Base64 凭据。")
			return nil
		}
		if err := saveUpgradedConfig(path, f); err != nil {
			return err
		}
		fmt.Fprintln(out, "已升级配置中的旧凭据。")
		return nil
	}
	var err error
	if key != "" {
		key, err = f.selectName(key, true)
		if err != nil {
			return err
		}
	} else {
		key, _ = f.proxyChoice("")
	}
	spec := f.proxySpec(key)
	p, err := parseEndpoint(spec, "")
	if err != nil {
		return err
	}
	if p.protocol == "ssh" {
		return errors.New("SSH jumps do not use PROXY_AUTH")
	}
	plain, err := decodeCredential(p.scope(), raw)
	if err != nil {
		return err
	}
	defer clear(plain)
	if spec.ProxyAuth != "" {
		saved, e := decodeCredential(p.scope(), spec.ProxyAuth)
		defer clear(saved)
		if e != nil || !bytes.Equal(saved, plain) {
			return errors.New("different credential already saved, use setup --from-env to replace it explicitly")
		}
	} else {
		spec.ProxyAuth = raw
		f.Proxies[key] = spec
		needsSave = true
	}
	if needsSave {
		if err := saveUpgradedConfig(path, f); err != nil {
			return err
		}
	}
	fmt.Fprintf(out, "已为 %q 加密保存环境凭据。可执行 unset PROXY_AUTH\n", key)
	return nil
}

func saveUpgradedConfig(path string, f fileConfig) error {
	if err := f.upgradeLegacy(); err != nil {
		return err
	}
	return saveConfig(path, f)
}

func (p endpoint) credentialStatus() (string, string) {
	if p.protocol == "ssh" {
		return "ssh", "jump"
	}
	raw, source := environmentAuth(), "environment"
	if raw == "" {
		raw, source = p.ProxyAuth, "config"
	}
	if raw != "" {
		if legacyAuth(raw) {
			return "legacy", source
		}
		return "encrypted", source
	}
	path, err := profilePath(p.scope())
	if err == nil {
		if _, err = os.Stat(path); err == nil {
			return "encrypted", "profile"
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "unknown", "profile"
	}
	return "none", "none"
}

func readAccount(user []byte, in io.Reader, stderr io.Writer, pipe bool) ([]byte, error) {
	if len(user) == 0 || bytes.ContainsAny(user, ":\r\n") {
		return nil, errors.New("expected a valid proxy username")
	}
	pw, err := readSecret(in, stderr, pipe, "Proxy password: ")
	defer clear(pw)
	if err != nil {
		return nil, err
	}
	if len(pw) == 0 || bytes.ContainsAny(pw, "\r\n") {
		return nil, errors.New("expected one non-empty password")
	}
	plain := make([]byte, 0, len(user)+1+len(pw))
	plain = append(plain, user...)
	plain = append(plain, ':')
	return append(plain, pw...), nil
}
