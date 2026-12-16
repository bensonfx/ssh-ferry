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

func validateBackupPassword(password []byte) error {
	if len([]rune(string(password))) < 12 || bytes.ContainsAny(password, "\r\n") {
		return errors.New("use an export password of at least 12 characters")
	}
	return nil
}

func readBackupPassword(in io.Reader, stderr io.Writer, pipe, confirm bool) ([]byte, error) {
	prompt := "Export password (at least 12 characters): "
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
	p.ProxyAuth = spec.ProxyAuth
	p.globalAuth = false
	if p.ProxyAuth == "" && f.ProxyAuth != "" {
		p.ProxyAuth = f.ProxyAuth
		p.globalAuth = true
	}
	return p.credentialBytes(false, false)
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
	const usage = "usage: ssh-ferry export [--config PATH] [--plain] [--password-stdin] [--force] FILE"
	fs := flag.NewFlagSet("proxy export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	plain := fs.Bool("plain", false, "write credentials without encryption")
	force := fs.Bool("force", false, "overwrite an existing export file")
	pipe := fs.Bool("password-stdin", false, "read the export password from stdin")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 || *plain && *pipe {
		return errors.New(usage)
	}
	outPath, err := expand(fs.Arg(0))
	if err != nil {
		return err
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	if samePath(outPath, path) {
		return errors.New("refusing to overwrite the configuration file with an export")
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
		} else {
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
		data, err = json.MarshalIndent(backupFile{
			Format: backupFormat, Version: backupVersion, Encrypted: false, Proxies: payload.Proxies,
		}, "", "  ")
		if err == nil {
			data = append(data, '\n')
		}
		warning = "Warning: this export is not encrypted and contains proxy credentials. Keep it private."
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

type pendingImport struct {
	name     string
	spec     proxySpec
	endpoint endpoint
	cred     []byte
}

func importProxies(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "usage: ssh-ferry import [--config PATH] [--replace] [--password-stdin] FILE"
	fs := flag.NewFlagSet("proxy import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	replace := fs.Bool("replace", false, "overwrite proxies with the same name")
	pipe := fs.Bool("password-stdin", false, "read the export password from stdin")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	inPath, err := expand(fs.Arg(0))
	if err != nil {
		return err
	}
	data, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	var envelope backupFile
	if err := decodeStrict(data, &envelope); err != nil {
		return fmt.Errorf("invalid export file: %w", err)
	}
	if envelope.Format != backupFormat {
		return errors.New("unsupported export file")
	}
	if envelope.Version != backupVersion {
		return fmt.Errorf("unsupported export file version %d", envelope.Version)
	}
	var payload backupPayload
	if envelope.Encrypted {
		if envelope.KDF != backupKDF || envelope.Salt == "" || envelope.Data == "" || envelope.Proxies != nil {
			return errors.New("invalid encrypted export file")
		}
		password, err := readBackupPassword(in, stderr, *pipe, false)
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
		if *pipe {
			return errors.New("this export file is not encrypted; --password-stdin is not needed")
		}
		payload = backupPayload{Format: envelope.Format, Version: envelope.Version, Proxies: envelope.Proxies}
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	var pending []pendingImport
	defer func() {
		for i := range pending {
			clear(pending[i].cred)
		}
	}()
	seen := make(map[string]bool, len(payload.Proxies))
	for _, node := range payload.Proxies {
		if err := validateAliasSyntax(node.Name); err != nil {
			return fmt.Errorf("invalid proxy name %q in export file: %w", node.Name, err)
		}
		if seen[node.Name] {
			return fmt.Errorf("duplicate proxy %q in export file", node.Name)
		}
		seen[node.Name] = true
		spec := proxySpec{
			URL: node.URL, ServerName: node.ServerName, RequireAuth: node.RequireAuth,
			IdentityFile: node.IdentityFile, KnownHosts: node.KnownHosts,
		}
		p, err := parseEndpoint(spec, "")
		if err != nil {
			return fmt.Errorf("invalid proxy %q in export file: %w", node.Name, err)
		}
		spec.URL = canonicalProxyURL(spec.URL)
		item := pendingImport{name: node.Name, spec: spec, endpoint: p}
		if p.protocol == "ssh" {
			if node.Credential != "" {
				return fmt.Errorf("proxy %q: SSH jumps do not use proxy credentials", node.Name)
			}
		} else if node.Credential != "" {
			plain := []byte(node.Credential)
			if err := validatePlainCredential(plain); err != nil {
				clear(plain)
				return fmt.Errorf("proxy %q: %w", node.Name, err)
			}
			item.cred = plain
		}
		pending = append(pending, item)
	}
	replaced := 0
	for _, item := range pending {
		if _, exists := f.Proxies[item.name]; exists {
			if !*replace {
				return fmt.Errorf("proxy %q already exists, use --replace to overwrite", item.name)
			}
			replaced++
		}
	}
	if len(pending) == 0 {
		fmt.Fprintf(stderr, "No proxies to import from %s\n", inPath)
		return nil
	}
	for i := range pending {
		item := &pending[i]
		if len(item.cred) == 0 {
			continue
		}
		token, err := sealLocal(item.endpoint.scope(), item.cred)
		if err != nil {
			return err
		}
		item.spec.ProxyAuth = token
	}
	for _, item := range pending {
		f.Proxies[item.name] = item.spec
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Imported %d proxies (%d replaced) from %s\n", len(pending), replaced, inPath)
	return nil
}
