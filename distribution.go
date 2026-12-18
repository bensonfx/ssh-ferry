package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

const bundlePrefix = "sf2."
const bundleLimit = 64 << 10

// sf2 carries only portable fields. The account index lets multiple nodes
// share one account without duplicating passwords in the encrypted payload.
type sharedNode struct {
	Name        string `json:"n"`
	URL         string `json:"u"`
	ServerName  string `json:"s,omitempty"`
	RequireAuth bool   `json:"r,omitempty"`
	Account     int    `json:"a,omitempty"`
}

type sharedBundle struct {
	Nodes    []sharedNode `json:"p"`
	Accounts []string     `json:"c"`
}

func (p endpoint) validateCredential(plain []byte) error {
	if err := validatePlainCredential(plain); err != nil {
		return err
	}
	if protocolFamily(p.protocol) == "socks" {
		u, pw, _ := bytes.Cut(plain, []byte(":"))
		if len(u) > 255 || len(pw) > 255 {
			return errors.New("SOCKS5 username and password must each be 1-255 bytes")
		}
	}
	return nil
}

func copyCredentials(cfg, source string, targets []string, log io.Writer) error {
	path, f, err := managementConfig(cfg)
	if err != nil {
		return err
	}
	_, origin, err := readNode(f, source)
	if err != nil {
		return err
	}
	if origin.protocol == "ssh" {
		return errors.New("SSH jumps use a private key or SSH agent")
	}
	plain, err := origin.credentialBytes(false)
	if err != nil {
		return err
	}
	defer clear(plain)
	if plain == nil {
		return errors.New("source proxy has no saved credential")
	}
	seen := map[string]bool{source: true}
	for _, name := range targets {
		if seen[name] {
			return errors.New("source and targets must be distinct")
		}
		seen[name] = true
		spec, p, err := readNode(f, name)
		if err != nil {
			return err
		}
		if protocolFamily(p.protocol) != protocolFamily(origin.protocol) {
			return errors.New("source and targets must use the same proxy protocol family")
		}
		if err := p.validateCredential(plain); err != nil {
			return err
		}
		spec.ProxyAuth, err = sealLocal(p.scope(), plain)
		if err != nil {
			return err
		}
		f.Proxies[name] = spec
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(log, "Copied credentials from %q to %q\n", source, targets)
	return nil
}

func generateBundle(names []string, cfg, outFile string, force bool, src credentialInputOptions, in io.Reader, out, log io.Writer) error {
	_, f, err := managementConfig(cfg)
	if err != nil {
		return err
	}
	var b sharedBundle
	seen := make(map[string]bool)
	var first endpoint
	for _, name := range names {
		if err := validateAlias(name); err != nil {
			return err
		}
		_, p, err := readNode(f, name)
		if err != nil {
			return err
		}
		if p.protocol == "ssh" {
			return errors.New("use export for SSH jump definitions")
		}
		if seen[p.identity()] {
			return errors.New("duplicate proxy identity in key gen")
		}
		seen[p.identity()] = true
		if len(b.Nodes) == 0 {
			first = p
		}
		if !src.saved && protocolFamily(first.protocol) != protocolFamily(p.protocol) {
			return errors.New("generate separate HTTP and SOCKS keys when sharing one account")
		}
		if len(names) > 1 && !src.saved {
			fmt.Fprintf(log, "Proxy %q %s\n", name, p.displayURL())
		}
		b.Nodes = append(b.Nodes, sharedNode{Name: name, URL: p.exportURL(), ServerName: p.ServerName, RequireAuth: p.RequireAuth})
	}
	var shared []byte
	for i, node := range b.Nodes {
		_, p, err := readNode(f, node.Name)
		if err != nil {
			return err
		}
		if i == 0 || src.saved {
			shared, err = resolveInputCredential(p, src, true, in, log)
			if err != nil {
				return fmt.Errorf("proxy %q: %w", node.Name, err)
			}
			defer clear(shared)
			if !utf8.Valid(shared) {
				return errors.New("sf2 requires UTF-8 proxy credentials")
			}
			b.Accounts = append(b.Accounts, string(shared))
		}
		if err := p.validateCredential(shared); err != nil {
			return err
		}
		b.Nodes[i].Account = len(b.Accounts) - 1
	}
	code, err := unlockCode(src.codeFile, in, log, true)
	if err != nil {
		return err
	}
	defer clear(code)
	for _, account := range b.Accounts {
		if err := validateIssueCode([]byte(account), code); err != nil {
			return err
		}
	}
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	defer clear(data)
	salt := make([]byte, saltSize)
	rand.Read(salt)
	key := tokenKey(code, salt)
	defer clear(key)
	box, err := newCipher(key)
	if err != nil {
		return err
	}
	enc := base64.RawURLEncoding
	header := bundlePrefix + enc.EncodeToString(salt) + "."
	token := header + enc.EncodeToString(box.Seal(nil, nil, data, []byte(header)))
	if len(token) >= bundleLimit {
		return errors.New("sf2 key exceeds 64 KiB; split the nodes into smaller groups")
	}
	return writeIssuedKey(token, cfg, outFile, force, src, out, log)
}

func openBundle(raw string, password func() ([]byte, error)) ([]backupNode, error) {
	invalid := errors.New("invalid sf2 proxy key")
	if len(raw) >= bundleLimit || strings.ContainsAny(raw, "\r\n") {
		return nil, invalid
	}
	saltText, body, ok := strings.Cut(strings.TrimPrefix(raw, bundlePrefix), ".")
	if !ok {
		return nil, invalid
	}
	enc := base64.RawURLEncoding.Strict()
	salt, err := enc.DecodeString(saltText)
	if err != nil || len(salt) != saltSize {
		return nil, invalid
	}
	data, err := enc.DecodeString(body)
	if err != nil || len(data) < 29 {
		return nil, invalid
	}
	code, err := password()
	if err != nil {
		return nil, err
	}
	key := tokenKey(code, salt)
	clear(code)
	defer clear(key)
	box, err := newCipher(key)
	if err != nil {
		return nil, err
	}
	plain, err := box.Open(nil, nil, data, []byte(bundlePrefix+saltText+"."))
	if err != nil {
		return nil, errors.New("cannot decrypt sf2 key, check the passphrase and key")
	}
	defer clear(plain)
	var b sharedBundle
	if decodeStrict(plain, &b) != nil || len(b.Nodes) == 0 {
		return nil, invalid
	}
	nodes := make([]backupNode, 0, len(b.Nodes))
	names, ids := map[string]bool{}, map[string]bool{}
	for _, v := range b.Nodes {
		if validateAlias(v.Name) != nil || names[v.Name] || v.Account < 0 || v.Account >= len(b.Accounts) {
			return nil, invalid
		}
		node := backupNode{Name: v.Name, URL: v.URL, ServerName: v.ServerName, RequireAuth: v.RequireAuth, Credential: b.Accounts[v.Account]}
		_, p, err := importedNodeSpec(node)
		if err != nil || p.protocol == "ssh" || ids[p.identity()] || p.validateCredential([]byte(node.Credential)) != nil {
			return nil, invalid
		}
		names[v.Name], ids[p.identity()] = true, true
		nodes = append(nodes, node)
	}
	return nodes, nil
}
