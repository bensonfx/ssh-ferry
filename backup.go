package main

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/term"
)

const (
	backupFormat  = "ssh-ferry-proxies"
	backupVersion = 1
	backupKDF     = "argon2id"
	backupAAD     = backupFormat + "\x00v1"
)

type backupNode struct {
	Name         string `json:"name"`
	URL          string `json:"url"`
	ServerName   string `json:"server_name,omitempty"`
	RequireAuth  bool   `json:"require_auth,omitempty"`
	IdentityFile string `json:"identity_file,omitempty"`
	KnownHosts   string `json:"known_hosts,omitempty"`
	Credential   string `json:"credential,omitempty"`
}

type backupPayload struct {
	Format  string       `json:"format"`
	Version int          `json:"version"`
	Proxies []backupNode `json:"proxies"`
}

type backupFile struct {
	Format    string       `json:"format"`
	Version   int          `json:"version"`
	Encrypted bool         `json:"encrypted"`
	KDF       string       `json:"kdf,omitempty"`
	Salt      string       `json:"salt,omitempty"`
	Data      string       `json:"data,omitempty"`
	Proxies   []backupNode `json:"proxies,omitempty"`
}

func (p endpoint) exportURL() string {
	scheme := canonicalProxyScheme(p.protocol)
	if p.protocol == "ssh" && p.user != "" {
		return scheme + "://" + url.User(p.user).String() + "@" + p.addr
	}
	return scheme + "://" + p.addr
}

// Stable proxy identity used to merge imports. Transport variants of the same
// HTTP/SOCKS proxy share an identity; the node name is a local alias.
func (p endpoint) identity() string {
	if protocolFamily(p.protocol) == "ssh" {
		return "ssh@" + p.user + "@" + strings.ToLower(p.addr)
	}
	return p.scope()
}

func decodeStrict(data []byte, v any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errors.New("extra data after document")
	}
	return nil
}

func validatePlainCredential(plain []byte) error {
	user, pass, ok := bytes.Cut(plain, []byte(":"))
	if !ok || len(user) == 0 || len(pass) == 0 || bytes.ContainsAny(plain, "\r\n") {
		return errors.New("invalid proxy credential")
	}
	return nil
}

func samePath(a, b string) bool {
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	if errA == nil && errB == nil && filepath.Clean(aa) == filepath.Clean(bb) {
		return true
	}
	ai, errA := os.Stat(a)
	bi, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(ai, bi)
}

// Never let --force destroy local state or the inputs needed to unlock a key.
func checkOutputPath(out, config string, inputs ...string) error {
	if samePath(out, config) {
		return errors.New("refusing to overwrite the configuration file")
	}
	master, err := keyPath()
	if err != nil {
		return err
	}
	for _, raw := range append(inputs, master) {
		if raw == "" {
			continue
		}
		path, err := expand(raw)
		if err != nil {
			return err
		}
		if samePath(out, path) {
			return errors.New("refusing to overwrite a credential input or master key")
		}
	}
	return nil
}

func validateBackupPassword(password []byte) error {
	if len([]rune(string(password))) < minPassphrase || bytes.ContainsAny(password, "\r\n") {
		return errors.New("use an export password of at least 8 characters")
	}
	return nil
}

func readBackupPassword(in io.Reader, stderr io.Writer, pipe, confirm bool) ([]byte, error) {
	prompt := "Export password (at least 8 characters): "
	if !confirm {
		prompt = "Export password: "
	}
	if pipe {
		password, err := readSecret(in, stderr, true, "")
		if err != nil {
			return nil, err
		}
		if err := validateBackupPassword(password); err != nil {
			clear(password)
			return nil, err
		}
		return password, nil
	}
	password, err := readSecret(in, stderr, false, prompt)
	if err != nil {
		return nil, err
	}
	if err := validateBackupPassword(password); err != nil {
		clear(password)
		return nil, err
	}
	if confirm {
		again, err := readSecret(in, stderr, false, "Confirm export password: ")
		if err != nil {
			clear(password)
			clear(again)
			return nil, err
		}
		defer clear(again)
		if subtle.ConstantTimeCompare(password, again) != 1 {
			clear(password)
			return nil, errors.New("export passwords do not match")
		}
	}
	return password, nil
}

func (f fileConfig) savedCredential(name string) ([]byte, error) {
	spec := f.proxySpec(name)
	p, err := parseEndpoint(spec, "")
	if err != nil {
		return nil, err
	}
	if p.protocol == "ssh" {
		return nil, nil
	}
	return p.credentialBytes(false)
}

func sealBackup(payload backupPayload, password []byte) ([]byte, error) {
	inner, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	defer clear(inner)
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := tokenKey(password, salt)
	defer clear(key)
	aead, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	data := aead.Seal(nil, nil, inner, []byte(backupAAD))
	envelope := backupFile{
		Format:    backupFormat,
		Version:   backupVersion,
		Encrypted: true,
		KDF:       backupKDF,
		Salt:      base64.RawURLEncoding.EncodeToString(salt),
		Data:      base64.RawURLEncoding.EncodeToString(data),
	}
	out, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

func exportProxies(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "usage: ssh-ferry export [--config PATH] [--no-credentials] [--plain] [--password-stdin] [--force] FILE"
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	noCredentials := fs.Bool("no-credentials", false, "export node definitions without saved credentials")
	plain := fs.Bool("plain", false, "write credentials without encryption")
	force := fs.Bool("force", false, "overwrite an existing export file")
	pipe := fs.Bool("password-stdin", false, "read the export password from stdin")
	flagArgs, pos := splitInterspersedFlags(args, map[string]bool{"config": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) != 1 || *plain && *pipe {
		return errors.New(usage)
	}
	outPath, err := expand(pos[0])
	if err != nil {
		return err
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	if err := checkOutputPath(outPath, path); err != nil {
		return err
	}
	payload := backupPayload{Format: backupFormat, Version: backupVersion, Proxies: []backupNode{}}
	for _, name := range slices.Sorted(maps.Keys(f.Proxies)) {
		if err := validateAliasSyntax(name); err != nil {
			return fmt.Errorf("export %q: %w", name, err)
		}
		spec := f.proxySpec(name)
		p, err := parseEndpoint(spec, "")
		if err != nil {
			return fmt.Errorf("export %q: %w", name, err)
		}
		node := backupNode{
			Name: name, URL: p.exportURL(), ServerName: spec.ServerName,
			RequireAuth: spec.RequireAuth, IdentityFile: spec.IdentityFile, KnownHosts: spec.KnownHosts,
		}
		if p.protocol == "ssh" {
			if spec.ProxyAuth != "" {
				return fmt.Errorf("export %q: SSH jumps do not use proxy credentials", name)
			}
		} else if !*noCredentials {
			credential, err := f.savedCredential(name)
			if err != nil {
				return fmt.Errorf("export %q: %w", name, err)
			}
			if len(credential) > 0 {
				if err := validatePlainCredential(credential); err != nil {
					clear(credential)
					return fmt.Errorf("export %q: %w", name, err)
				}
				node.Credential = string(credential)
				clear(credential)
			}
		}
		payload.Proxies = append(payload.Proxies, node)
	}
	var data []byte
	warning := ""
	if *plain {
		envelope := backupFile{Format: backupFormat, Version: backupVersion, Encrypted: false, Proxies: payload.Proxies}
		data, err = json.MarshalIndent(envelope, "", "  ")
		if err == nil {
			data = append(data, '\n')
		}
		if !*noCredentials {
			warning = "Warning: this export is not encrypted and contains proxy credentials. Keep it private."
		}
	} else {
		var password []byte
		password, err = readBackupPassword(in, stderr, *pipe, true)
		if err == nil {
			data, err = sealBackup(payload, password)
			clear(password)
		}
	}
	if err != nil {
		return err
	}
	if !*force {
		if _, err := os.Lstat(outPath); err == nil {
			return fmt.Errorf("export file already exists: %s (use --force to overwrite)", outPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := writePrivate(outPath, data, *force); err != nil {
		return err
	}
	if warning != "" {
		fmt.Fprintln(stderr, warning)
	}
	fmt.Fprintf(stderr, "Exported %d proxies to %s\n", len(payload.Proxies), outPath)
	return nil
}

func importedNodeSpec(node backupNode) (proxySpec, endpoint, error) {
	spec := proxySpec{
		URL: node.URL, ServerName: node.ServerName, RequireAuth: node.RequireAuth,
		IdentityFile: node.IdentityFile, KnownHosts: node.KnownHosts,
	}
	p, err := parseEndpoint(spec, "")
	if err != nil {
		return proxySpec{}, endpoint{}, err
	}
	spec.URL = canonicalProxyURL(spec.URL)
	return spec, p, nil
}

var errPartialImport = errors.New("some proxies were skipped")

func importProxies(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "usage: ssh-ferry import [--config PATH] [--dry-run] [--use] [--password-stdin | --code-file PATH] [FILE | --stdin]"
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	pipe := fs.Bool("password-stdin", false, "read the export password from stdin")
	stdin := fs.Bool("stdin", false, "read the proxy bundle from stdin")
	codeFile := fs.String("code-file", "", "read passphrase from a private file")
	preview := fs.Bool("dry-run", false, "preview changes without saving")
	use := fs.Bool("use", false, "select the imported proxy (single node only)")
	flagArgs, pos := splitInterspersedFlags(args, map[string]bool{"config": true, "code-file": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) > 1 || *stdin && len(pos) != 0 || *pipe && (len(pos) == 0 || *codeFile != "") {
		return errors.New(usage)
	}
	var data []byte
	var err error
	if len(pos) == 1 {
		if strings.HasPrefix(pos[0], bundlePrefix) || strings.HasPrefix(pos[0], tokenPrefix) {
			return errors.New("paste a key at the hidden prompt, never on the command line")
		}
		inPath, e := expand(pos[0])
		if e != nil {
			return e
		}
		data, err = os.ReadFile(inPath)
	} else {
		data, err = readSecret(in, stderr, *stdin, "请粘贴 sf2 代理密钥（隐藏输入）: ")
	}
	if err != nil {
		return err
	}
	defer clear(data)
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte(tokenPrefix)) {
		return errors.New("this is a single-proxy key file (sf1:); run 'ssh-ferry key NAME -f FILE' or 'ssh-ferry setup NAME URL -f FILE'")
	}
	readCode := func() ([]byte, error) {
		if *pipe {
			return readBackupPassword(in, stderr, true, false)
		}
		return unlockCodePrompt(*codeFile, "请输入解锁口令: ", in, stderr, false)
	}
	var payload backupPayload
	encrypted := true
	isBundle := bytes.HasPrefix(bytes.TrimSpace(data), []byte(bundlePrefix))
	if isBundle {
		payload.Proxies, err = openBundle(string(bytes.TrimSpace(data)), readCode)
		if err != nil {
			return err
		}
	} else {
		var envelope backupFile
		if err := decodeStrict(data, &envelope); err != nil {
			return errors.New("invalid export file, expected a proxy bundle from export or key gen")
		}
		if envelope.Format != backupFormat {
			return errors.New("unsupported export file")
		}
		if envelope.Version != backupVersion {
			return fmt.Errorf("unsupported export file version %d", envelope.Version)
		}

		encrypted = envelope.Encrypted
		if encrypted {
			if envelope.KDF != backupKDF || envelope.Salt == "" || envelope.Data == "" || envelope.Proxies != nil {
				return errors.New("invalid encrypted export file")
			}
			password, err := readCode()
			if err != nil {
				return err
			}
			salt, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Salt)
			if err != nil || len(salt) != saltSize {
				clear(password)
				return errors.New("invalid encrypted export file")
			}
			encrypted, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Data)
			if err != nil {
				clear(password)
				return errors.New("invalid encrypted export file")
			}
			key := tokenKey(password, salt)
			clear(password)
			defer clear(key)
			aead, err := newCipher(key)
			if err != nil {
				return err
			}
			plain, err := aead.Open(nil, nil, encrypted, []byte(backupAAD))
			if err != nil {
				return errors.New("cannot decrypt export file, check the password and file")
			}
			defer clear(plain)
			if err := decodeStrict(plain, &payload); err != nil {
				return fmt.Errorf("invalid export payload: %w", err)
			}
			if payload.Format != backupFormat || payload.Version != backupVersion {
				return errors.New("unsupported export payload")
			}
		} else {
			if envelope.KDF != "" || envelope.Salt != "" || envelope.Data != "" {
				return errors.New("invalid export file")
			}
			if *pipe || *codeFile != "" || len(pos) == 0 {
				return errors.New("this export file is not encrypted; import it by filename without passphrase options")
			}
			payload = backupPayload{Format: envelope.Format, Version: envelope.Version, Proxies: envelope.Proxies}
		}

	}
	if len(payload.Proxies) == 0 {
		return errors.New("no proxies to import")
	}
	if *use && len(payload.Proxies) != 1 {
		return errors.New("--use requires exactly one proxy in the import")
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	identityNames := make(map[string][]string)
	for _, name := range slices.Sorted(maps.Keys(f.Proxies)) {
		p, err := parseEndpoint(f.proxySpec(name), "")
		if err != nil {
			return fmt.Errorf("existing proxy %q: %w", name, err)
		}
		id := p.identity()
		identityNames[id] = append(identityNames[id], name)
	}
	added, updated, skipped, aliasesIgnored := 0, 0, 0, 0
	var skippedReasons []string
	var selected string
	for _, node := range payload.Proxies {
		if err := validateAliasSyntax(node.Name); err != nil {
			skipped++
			skippedReasons = append(skippedReasons, fmt.Sprintf("%q: %v", node.Name, err))
			continue
		}
		spec, p, err := importedNodeSpec(node)
		if err != nil {
			skipped++
			skippedReasons = append(skippedReasons, fmt.Sprintf("%q: %v", node.Name, err))
			continue
		}
		var plain []byte
		if p.protocol == "ssh" {
			if node.Credential != "" {
				skipped++
				skippedReasons = append(skippedReasons, fmt.Sprintf("%q: SSH jumps do not use proxy credentials", node.Name))
				continue
			}
		} else if node.Credential != "" {
			plain = []byte(node.Credential)
			if err := p.validateCredential(plain); err != nil {
				clear(plain)
				skipped++
				skippedReasons = append(skippedReasons, fmt.Sprintf("%q: %v", node.Name, err))
				continue
			}
		}
		id := p.identity()
		matches := identityNames[id]
		target := ""
		aliasIgnored := false
		switch {
		case len(matches) > 0 && slices.Contains(matches, node.Name):
			target = node.Name
		case f.Proxies[node.Name].URL != "":
			clear(plain)
			skipped++
			skippedReasons = append(skippedReasons, fmt.Sprintf("%q: name is already used by another endpoint", node.Name))
			continue
		case len(matches) == 1:
			target = matches[0]
			aliasIgnored = true
		case len(matches) > 1:
			clear(plain)
			skipped++
			skippedReasons = append(skippedReasons, fmt.Sprintf("%q: endpoint matches multiple saved nodes", node.Name))
			continue
		default:
			if _, exists := f.Proxies[node.Name]; exists {
				clear(plain)
				skipped++
				skippedReasons = append(skippedReasons, fmt.Sprintf("%q: name is already used by another endpoint", node.Name))
				continue
			}
			target = node.Name
		}
		old, exists := f.Proxies[target]
		if exists && len(plain) == 0 {
			spec.ProxyAuth = old.ProxyAuth
		}
		if *preview || isBundle {
			action := "add"
			if exists {
				action = "update"
			}
			fmt.Fprintf(stderr, "%s %q  %s  credential=%t\n", action, target, p.displayURL(), len(plain) > 0)
		}
		if *preview {
			clear(plain)
		} else if len(plain) > 0 {
			token, err := sealLocal(p.scope(), plain)
			clear(plain)
			if err != nil {
				return err
			}
			spec.ProxyAuth = token
		}
		f.Proxies[target] = spec
		selected = target
		if !exists {
			added++
			identityNames[id] = append(identityNames[id], target)
		} else {
			updated++
			if aliasIgnored {
				aliasesIgnored++
			}
		}
	}
	if *use && skipped != 0 {
		return fmt.Errorf("cannot select imported proxy: %s", skippedReasons[0])
	}
	if !*preview && isBundle && len(pos) == 0 && !*stdin && !*use && len(payload.Proxies) == 1 && skipped == 0 {
		if tty, ok := in.(*os.File); ok && term.IsTerminal(int(tty.Fd())) {
			fmt.Fprintf(stderr, "将 %q 设为默认代理？[y/N] ", selected)
			var reply string
			fmt.Fscanln(tty, &reply)
			*use = strings.EqualFold(reply, "y") || strings.EqualFold(reply, "yes")
		}
	}
	if *use {
		f.selectProxy(selected)
	}
	if *preview {
		fmt.Fprintln(stderr, "Dry run: no files written")
	} else if added > 0 || updated > 0 {
		if err := saveConfig(path, f); err != nil {
			return err
		}
	}
	if !encrypted && !*preview {
		fmt.Fprintln(stderr, "Warning: this export file was not encrypted; delete it after import.")
	}
	label := "Imported proxies"
	if *preview {
		label = "Planned changes"
	}
	fmt.Fprintf(stderr, "%s: %d added, %d updated, %d skipped\n", label, added, updated, skipped)
	if *use {
		fmt.Fprintf(stderr, "Default proxy  %q\n", f.DefaultProxy)
	}
	if aliasesIgnored > 0 {
		fmt.Fprintf(stderr, "Kept existing names for %d duplicate endpoint(s).\n", aliasesIgnored)
	}
	for _, reason := range skippedReasons {
		fmt.Fprintf(stderr, "Skipped %s\n", reason)
	}
	if added+updated == 0 {
		return errors.New("no proxies could be imported")
	}
	if skipped != 0 {
		return errPartialImport
	}
	return nil
}
