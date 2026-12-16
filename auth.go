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

func decodeLocalCredential(scope, raw string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(raw, localPrefix)
	if !ok {
		return nil, errors.New("credential is not in the current local format; run ssh-ferry auth set NAME or ssh-ferry auth import NAME to replace it")
	}
	aead, err := localCipher(false)
	if err != nil {
		return nil, err
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, errors.New("credential verification failed, check proxy and key")
	}
	plain, err := aead.Open(nil, nil, data, []byte(localPrefix+scope))
	if err != nil {
		return nil, errors.New("credential verification failed, check proxy and key")
	}
	return plain, nil
}

// Import only: legacy PROXY_AUTH used base64(username:password).
func decodeLegacyCredential(raw []byte) ([]byte, error) {
	plain, err := base64.StdEncoding.DecodeString(string(raw))
	if err != nil {
		return nil, errors.New("invalid legacy credential, expected base64(username:password)")
	}
	// Legacy credentials were often created with echo | base64.
	// Remove one line ending, never spaces or embedded line breaks.
	if bytes.HasSuffix(plain, []byte("\n")) {
		plain = bytes.TrimSuffix(plain[:len(plain)-1], []byte("\r"))
	}
	if !bytes.Contains(plain, []byte(":")) || bytes.ContainsAny(plain, "\r\n") {
		clear(plain)
		return nil, errors.New("invalid credential, expected username:password")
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

// Resolve only the node's locally encrypted credential. Legacy profile files
// written by older versions remain readable but are never created again.
func (p endpoint) credentialBytes(require bool) ([]byte, error) {
	scope := p.scope()
	raw := p.ProxyAuth
	if raw == "" {
		path, err := profilePath(scope)
		if err != nil {
			return nil, err
		}
		entry, err := loadProfile(path)
		if errors.Is(err, os.ErrNotExist) {
			if require && p.RequireAuth {
				return nil, errors.New("run ssh-ferry auth set NAME or ssh-ferry auth import NAME for this proxy")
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
	return decodeLocalCredential(scope, raw)
}

func (p endpoint) authorization() (string, error) {
	plain, err := p.credentialBytes(true)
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

func readNode(f fileConfig, name string) (proxySpec, endpoint, error) {
	spec, ok := f.Proxies[name]
	if !ok {
		return proxySpec{}, endpoint{}, fmt.Errorf("unknown proxy %q", name)
	}
	p, err := parseEndpoint(f.proxySpec(name), "")
	if err != nil {
		return proxySpec{}, endpoint{}, err
	}
	return spec, p, nil
}

func importCredential(p endpoint, raw string, codeFile string, in io.Reader, stderr io.Writer) ([]byte, error) {
	if strings.HasPrefix(raw, tokenPrefix) {
		data, err := parseToken(raw)
		if err != nil {
			return nil, err
		}
		code, err := unlockCode(codeFile, in, stderr, false)
		if err != nil {
			return nil, err
		}
		defer clear(code)
		key := tokenKey(code, data[:saltSize])
		defer clear(key)
		return decryptToken(p.scope(), data, key)
	}
	return decodeLegacyCredential([]byte(raw))
}

// The standard flag package stops at the first positional argument. Auth
// commands read more naturally with flags both before and after NAME, so
// collect flags first while preserving user order for diagnostics.
func splitInterspersedFlags(args []string, valueFlags map[string]bool) (flags, positional []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if len(arg) > 1 && arg[0] == '-' {
			flags = append(flags, arg)
			name := strings.TrimLeft(arg, "-")
			name, _, hasValue := strings.Cut(name, "=")
			if valueFlags[name] && !hasValue && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		positional = append(positional, arg)
	}
	return flags, positional
}

func runAuth(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "Usage: ssh-ferry auth set [--user USER] [--password-stdin] NAME\n       ssh-ferry auth import NAME FILE | --from-env | --token-stdin\n       ssh-ferry auth remove NAME"
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stderr, usage)
		return nil
	}
	action := args[0]
	if action != "set" && action != "import" && action != "remove" {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet("auth "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	user := fs.String("user", "", "proxy username")
	pipe := fs.Bool("password-stdin", false, "read the proxy password from stdin")
	fromEnv := fs.Bool("from-env", false, "import the legacy PROXY_AUTH environment credential")
	tokenStdin := fs.Bool("token-stdin", false, "read a token or legacy credential from stdin")
	codeFile := fs.String("code-file", "", "read the token passphrase from a private file")
	flagArgs, pos := splitInterspersedFlags(args[1:], map[string]bool{"config": true, "user": true, "code-file": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	switch action {
	case "set":
		if len(pos) != 1 || *fromEnv || *tokenStdin || *codeFile != "" {
			return errors.New(usage)
		}
	case "remove":
		if len(pos) != 1 || *user != "" || *pipe || *fromEnv || *tokenStdin || *codeFile != "" {
			return errors.New(usage)
		}
	case "import":
		if len(pos) < 1 || len(pos) > 2 || *user != "" || *pipe {
			return errors.New(usage)
		}
		sources := 0
		if *fromEnv {
			sources++
		}
		if *tokenStdin {
			sources++
		}
		if len(pos) == 2 {
			sources++
		}
		if sources != 1 {
			return errors.New(usage)
		}
	}
	name := pos[0]
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	spec, p, err := readNode(f, name)
	if err != nil {
		return err
	}
	if p.protocol == "ssh" {
		return errors.New("SSH jumps use a private key or SSH agent")
	}
	var plain []byte
	switch action {
	case "set":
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
	case "import":
		var raw string
		switch {
		case *fromEnv:
			raw = strings.TrimSpace(environmentAuth())
			if raw == "" {
				return errors.New("set PROXY_AUTH to import")
			}
		case *tokenStdin:
			b, readErr := readSecret(in, stderr, true, "")
			if readErr != nil {
				return readErr
			}
			raw = string(b)
			clear(b)
		default:
			file, expandErr := expand(pos[1])
			if expandErr != nil {
				return expandErr
			}
			data, readErr := os.ReadFile(file)
			if readErr != nil {
				return readErr
			}
			raw = strings.TrimSpace(string(data))
		}
		if raw == "" {
			return errors.New("credential is empty")
		}
		plain, err = importCredential(p, raw, *codeFile, in, stderr)
	case "remove":
		spec.ProxyAuth = ""
		f.Proxies[name] = spec
		if profile, profileErr := profilePath(p.scope()); profileErr == nil {
			if removeErr := os.Remove(profile); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return removeErr
			}
		}
		if err := saveConfig(path, f); err != nil {
			return err
		}
		fmt.Fprintf(stderr, "Cleared credential for %q\n", name)
		return nil
	}
	if err != nil {
		return err
	}
	if err := validatePlainCredential(plain); err != nil {
		clear(plain)
		return err
	}
	defer clear(plain)
	token, err := sealLocal(p.scope(), plain)
	if err != nil {
		return err
	}
	spec.ProxyAuth = token
	f.Proxies[name] = spec
	if err := saveConfig(path, f); err != nil {
		return err
	}
	if action == "import" {
		fmt.Fprintf(stderr, "Updated credential for %q\n", name)
		if *fromEnv {
			fmt.Fprintln(stderr, "Imported PROXY_AUTH; you can now unset PROXY_AUTH.")
		}
	} else {
		fmt.Fprintf(stderr, "Updated credential for %q\n", name)
	}
	return nil
}

func (p endpoint) credentialStatus() (string, string) {
	if p.protocol == "ssh" {
		return "ssh", "jump"
	}
	if p.ProxyAuth != "" {
		if strings.HasPrefix(p.ProxyAuth, localPrefix) {
			return "saved", "config"
		}
		return "legacy", "config"
	}
	if path, err := profilePath(p.scope()); err == nil {
		if entry, err := loadProfile(path); err == nil && entry.Proxy == p.scope() {
			return "saved", "profile"
		}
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
