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
	"strconv"
	"strings"

	"golang.org/x/term"
)

const localPrefix = "sfl1:"

var errLocalCredential = errors.New("local credential verification failed before proxy authentication; check address, TLS name and master.key, or re-import with ssh-ferry key NAME")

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
		return nil, errors.New("credential is not in the current local format; run ssh-ferry key NAME to replace it")
	}
	aead, err := localCipher(false)
	if err != nil {
		return nil, err
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, errLocalCredential
	}
	plain, err := aead.Open(nil, nil, data, []byte(localPrefix+scope))
	if err != nil {
		return nil, errLocalCredential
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
				return nil, errors.New("run ssh-ferry key NAME for this proxy")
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

var isTTYFallbackReader = func(in io.Reader) bool { return in == os.Stdin }

var readTTYSecret = func(stderr io.Writer, prompt string) ([]byte, error) {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return nil, err
	}
	defer tty.Close()
	if !term.IsTerminal(int(tty.Fd())) {
		return nil, errors.New("not a terminal")
	}
	fmt.Fprint(stderr, prompt)
	password, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(stderr)
	return password, err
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
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(stderr, prompt)
		password, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(stderr)
		return password, err
	}
	if isTTYFallbackReader(in) {
		if secret, err := readTTYSecret(stderr, prompt); err == nil {
			return secret, nil
		}
	}
	return nil, errors.New("use a terminal or --password-stdin / --code-file")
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

type envSourceFlag struct {
	enabled bool
	varName string
}

func (e *envSourceFlag) IsBoolFlag() bool { return true }

func (e *envSourceFlag) String() string { return e.varName }

func (e *envSourceFlag) Set(s string) error {
	if s == "" {
		return errors.New("environment variable name cannot be empty")
	}
	if b, err := strconv.ParseBool(s); err == nil {
		e.enabled = b
		if b && e.varName == "" {
			e.varName = "PROXY_AUTH"
		}
		return nil
	}
	e.enabled = true
	e.varName = s
	return nil
}

type credentialInputOptions struct {
	file          string
	env           envSourceFlag
	stdin         bool
	user          string
	passwordStdin bool
	codeFile      string
	saved         bool
}

func (o credentialInputOptions) hasSource() bool {
	return o.file != "" || o.env.enabled || o.stdin || o.user != "" || o.passwordStdin || o.saved
}

func (o credentialInputOptions) sourceCount() int {
	n := 0
	if o.file != "" {
		n++
	}
	if o.env.enabled {
		n++
	}
	if o.stdin {
		n++
	}
	if o.user != "" || o.passwordStdin {
		n++
	}
	if o.saved {
		n++
	}
	return n
}

func importTokenString(scope, raw, codeFile, prompt string, in io.Reader, stderr io.Writer) ([]byte, error) {
	data, err := parseToken(raw)
	if err != nil {
		return nil, err
	}
	code, err := unlockCodePrompt(codeFile, prompt, in, stderr, false)
	if err != nil {
		return nil, err
	}
	defer clear(code)
	key := tokenKey(code, data[:saltSize])
	defer clear(key)
	plain, err := decryptToken(scope, data, key)
	if err != nil {
		return nil, err
	}
	if err := validatePlainCredential(plain); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

func decodeSourceText(scope, raw string, allowRawColon bool, codeFile, prompt string, in io.Reader, stderr io.Writer) ([]byte, error) {
	trimmed := strings.TrimSuffix(strings.TrimSuffix(raw, "\n"), "\r")
	if strings.TrimSpace(trimmed) == "" {
		return nil, errors.New("credential is empty")
	}
	if strings.HasPrefix(strings.TrimSpace(trimmed), "{") || strings.HasPrefix(strings.TrimSpace(trimmed), bundlePrefix) {
		return nil, errors.New("use ssh-ferry import for a proxy bundle")
	}
	if strings.HasPrefix(strings.TrimSpace(trimmed), tokenPrefix) {
		return importTokenString(scope, strings.TrimSpace(trimmed), codeFile, prompt, in, stderr)
	}
	if strings.HasPrefix(strings.TrimSpace(trimmed), localPrefix) {
		return nil, errors.New("local config credentials cannot be imported directly; use an sf1: key or export/import")
	}
	if allowRawColon && strings.Contains(trimmed, ":") {
		plain := []byte(trimmed)
		if err := validatePlainCredential(plain); err != nil {
			clear(plain)
			return nil, err
		}
		return plain, nil
	}
	plain, err := decodeLegacyCredential([]byte(strings.TrimSpace(trimmed)))
	if err != nil {
		return nil, err
	}
	if err := validatePlainCredential(plain); err != nil {
		clear(plain)
		return nil, err
	}
	return plain, nil
}

func resolveInputCredential(p endpoint, src credentialInputOptions, forGen bool, in io.Reader, stderr io.Writer) ([]byte, error) {
	if src.sourceCount() > 1 {
		return nil, errors.New("specify only one credential source (--file, --env, --stdin, --user/--password-stdin, or --saved)")
	}
	if !forGen && src.codeFile != "" && (src.user != "" || src.passwordStdin || src.saved) {
		return nil, errors.New("--code-file cannot be combined with --user or --password-stdin")
	}
	scope := p.scope()
	srcPrompt := "Passphrase (at least 8 characters): "
	srcCodeFile := src.codeFile
	if forGen {
		// In --gen mode, --code-file supplies the passphrase for the newly generated key.
		srcCodeFile = ""
		srcPrompt = "Source key passphrase: "
	}
	switch {
	case src.saved:
		plain, err := p.credentialBytes(false)
		if err != nil {
			return nil, err
		}
		if plain == nil {
			return nil, errors.New("proxy has no saved key; omit --saved or run ssh-ferry key NAME first")
		}
		return plain, nil
	case src.file != "":
		path, err := expand(src.file)
		if err != nil {
			return nil, err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw := string(data)
		clear(data)
		return decodeSourceText(scope, raw, true, srcCodeFile, srcPrompt, in, stderr)
	case src.env.enabled:
		varName := cmp.Or(src.env.varName, "PROXY_AUTH")
		raw := os.Getenv(varName)
		if strings.TrimSpace(raw) == "" {
			return nil, fmt.Errorf("set %s to import", varName)
		}
		return decodeSourceText(scope, raw, true, srcCodeFile, srcPrompt, in, stderr)
	case src.stdin:
		b, err := readSecret(in, stderr, true, "")
		if err != nil {
			return nil, err
		}
		raw := string(b)
		clear(b)
		return decodeSourceText(scope, raw, true, srcCodeFile, srcPrompt, in, stderr)
	case src.user != "" || src.passwordStdin:
		username := []byte(src.user)
		if len(username) == 0 {
			fmt.Fprintf(stderr, "Proxy %s\n", scope)
			var err error
			username, err = readSecret(in, stderr, false, "Proxy username (hidden): ")
			if err != nil {
				return nil, err
			}
		}
		defer clear(username)
		return readAccount(username, in, stderr, src.passwordStdin)
	default:
		fmt.Fprintf(stderr, "Proxy %s\n", scope)
		first, err := readSecret(in, stderr, false, "Proxy username, user:password or sf1: key (hidden): ")
		if err != nil {
			return nil, err
		}
		defer clear(first)
		if bytes.ContainsRune(first, ':') || bytes.HasPrefix(bytes.TrimSpace(first), []byte("{")) || bytes.HasPrefix(bytes.TrimSpace(first), []byte(bundlePrefix)) {
			return decodeSourceText(scope, string(first), true, srcCodeFile, srcPrompt, in, stderr)
		}
		return readAccount(first, in, stderr, false)
	}
}

// The standard flag package stops at the first positional argument. Management
// commands read more naturally with flags both before and after NAME, so
// collect flags first while preserving positional arguments in order.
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

func keyCommand(args []string, in io.Reader, out, stderr io.Writer) error {
	const usage = "usage: ssh-ferry key set|gen|copy|clear NAME [options]; see ssh-ferry help key"
	fs := flag.NewFlagSet("key", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, keyHelp) }
	cfg := fs.String("config", "", "config.json path")
	var src credentialInputOptions
	fs.StringVar(&src.file, "f", "", "read key or credential from FILE")
	fs.StringVar(&src.file, "file", "", "read key or credential from FILE")
	fs.Var(&src.env, "env", "read credential from environment variable (default PROXY_AUTH)")
	fs.Var(&src.env, "from-env", "read credential from environment variable (default PROXY_AUTH)")
	fs.BoolVar(&src.stdin, "stdin", false, "read key or credential from stdin")
	fs.StringVar(&src.user, "user", "", "proxy username")
	fs.BoolVar(&src.passwordStdin, "password-stdin", false, "read proxy password from stdin")
	fs.StringVar(&src.codeFile, "code-file", "", "read passphrase from a private 0600 file")
	fs.BoolVar(&src.saved, "saved", false, "reuse the node's saved credential when generating")
	clearKey := fs.Bool("clear", false, "remove the saved key for NAME")
	gen := fs.Bool("gen", false, "generate a portable sf1 key for someone else")
	genShort := fs.Bool("g", false, "alias for --gen")
	output := fs.String("o", "", "write generated key to a private 0600 file")
	outputLong := fs.String("output", "", "write generated key to a private 0600 file")
	force := fs.Bool("force", false, "overwrite an existing key file")
	serverName := fs.String("server-name", "", "TLS certificate name / SNI when generating for a URL")

	valueFlags := map[string]bool{
		"config": true, "f": true, "file": true, "user": true,
		"code-file": true, "o": true, "output": true, "server-name": true,
	}
	flagArgs, pos := splitInterspersedFlags(args, valueFlags)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	generate := *gen || *genShort
	outFile := cmp.Or(*output, *outputLong)
	if *output != "" && *outputLong != "" && *output != *outputLong {
		return errors.New("specify only one of -o or --output")
	}
	if !generate && !*clearKey && len(pos) > 0 {
		switch pos[0] {
		case "gen":
			if len(pos) < 2 || *serverName != "" || *force && outFile == "" {
				return errors.New("usage: ssh-ferry key gen NAME [NAME ...] [--saved] [-o FILE]")
			}
			return generateBundle(pos[1:], *cfg, outFile, *force, src, in, out, stderr)
		case "copy":
			if len(pos) < 3 || src.hasSource() || src.codeFile != "" || outFile != "" || *force || *serverName != "" {
				return errors.New("usage: ssh-ferry key copy SOURCE TARGET [TARGET ...]")
			}
			return copyCredentials(*cfg, pos[1], pos[2:], stderr)
		case "clear":
			*clearKey = true
			pos = pos[1:]
		case "set":
			pos = pos[1:]
		}
	}
	if generate {
		if *clearKey || len(pos) > 1 || (*force && outFile == "") {
			return errors.New(usage)
		}
		var target string
		if len(pos) == 1 {
			target = pos[0]
		}
		return generateKey(target, *cfg, *serverName, outFile, *force, src, in, out, stderr)
	}
	if src.saved || outFile != "" || *force || *serverName != "" {
		return errors.New("--saved, -o/--output, --force and --server-name require --gen")
	}
	if *clearKey {
		if len(pos) != 1 || src.hasSource() || src.codeFile != "" {
			return errors.New(usage)
		}
	} else {
		if len(pos) < 1 || len(pos) > 2 {
			return errors.New(usage)
		}
		if len(pos) == 2 {
			if src.hasSource() {
				return errors.New(usage)
			}
			src.file = pos[1]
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
	if *clearKey {
		spec.ProxyAuth = ""
		f.Proxies[name] = spec
		if err := saveConfig(path, f); err != nil {
			return err
		}
		if profile, profileErr := profilePath(p.scope()); profileErr == nil {
			if removeErr := os.Remove(profile); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return removeErr
			}
		}
		fmt.Fprintf(stderr, "Cleared key for %q\n", name)
		return nil
	}
	plain, err := resolveInputCredential(p, src, false, in, stderr)
	if err != nil {
		return err
	}
	defer clear(plain)
	if err := p.validateCredential(plain); err != nil {
		return err
	}
	token, err := sealLocal(p.scope(), plain)
	if err != nil {
		return err
	}
	spec.ProxyAuth = token
	f.Proxies[name] = spec
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Updated key for %q\n", name)
	if src.env.enabled {
		fmt.Fprintf(stderr, "Imported from %s; you can now unset %s.\n", cmp.Or(src.env.varName, "PROXY_AUTH"), cmp.Or(src.env.varName, "PROXY_AUTH"))
	}
	return nil
}

func generateKey(target, cfgPath, serverName, outFile string, force bool, src credentialInputOptions, in io.Reader, out, stderr io.Writer) error {
	var f fileConfig
	if err := readConfig(cmp.Or(cfgPath, os.Getenv("SSH_PROXY_CONFIG")), &f); err != nil {
		return err
	}
	key, _ := f.proxyChoice(target)
	spec := f.proxySpec(key)
	if serverName != "" {
		spec.ServerName = serverName
	}
	p, err := parseEndpoint(spec, "")
	if err != nil {
		return err
	}
	if p.protocol == "ssh" {
		return errors.New("SSH jumps do not use proxy passwords")
	}
	plain, err := resolveInputCredential(p, src, true, in, stderr)
	if err != nil {
		return err
	}
	defer clear(plain)
	if err := p.validateCredential(plain); err != nil {
		return err
	}
	code, err := unlockCode(src.codeFile, in, stderr, true)
	if err != nil {
		return err
	}
	defer clear(code)
	token, err := makeToken(p.scope(), plain, code)
	if err != nil {
		return err
	}
	return writeIssuedKey(token, cfgPath, outFile, force, src, out, stderr)
}

func writeIssuedKey(token, cfgPath, outFile string, force bool, src credentialInputOptions, out, stderr io.Writer) error {
	if outFile == "" {
		_, err := fmt.Fprintln(out, token)
		return err
	}
	path, err := expand(outFile)
	if err != nil {
		return err
	}
	configFile, err := configPath(cmp.Or(cfgPath, os.Getenv("SSH_PROXY_CONFIG")))
	if err != nil {
		return err
	}
	if err := checkOutputPath(path, configFile, src.file, src.codeFile); err != nil {
		return err
	}
	if !force {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("key file already exists: %s (use --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writePrivate(path, []byte(token+"\n"), force); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Saved key to %s\n", path)
	return nil
}

func (p endpoint) credentialStatus() (string, string) {
	if p.protocol == "ssh" {
		return "ssh", "jump"
	}
	source := "config"
	if p.ProxyAuth == "" {
		source = "profile"
	} else if !strings.HasPrefix(p.ProxyAuth, localPrefix) {
		return "legacy", source
	}
	plain, err := p.credentialBytes(false)
	defer clear(plain)
	if err != nil || plain != nil && p.validateCredential(plain) != nil {
		return "invalid", source
	}
	if plain != nil {
		return "saved", source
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
