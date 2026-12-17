package main

import (
	"cmp"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func selectProxyByConfig(cfgPath, choice string, stderr io.Writer) error {
	path, f, err := managementConfig(cfgPath)
	if err != nil {
		return err
	}
	key, err := f.selectName(choice, false)
	if err != nil {
		return err
	}
	if _, err := parseEndpoint(f.proxySpec(key), ""); err != nil {
		return err
	}
	f.selectProxy(key)
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Default proxy  %q\n", key)
	return nil
}

func useCommand(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry use [--config PATH] <NAME | NUMBER | ->"
	fs := flag.NewFlagSet("use", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	flagArgs, pos := splitInterspersedFlags(args, map[string]bool{"config": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) != 1 || pos[0] == "" {
		return errors.New(usage)
	}
	return selectProxyByConfig(*cfg, pos[0], stderr)
}

func setCommand(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry set [--config PATH] [--url URL | --protocol PROTO] [--server-name NAME] [--identity-file PATH] [--known-hosts PATH] [--require-auth=true|false] [--name NEW] NAME"
	fs := flag.NewFlagSet("set", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	rawURL := fs.String("url", "", "new proxy URL")
	proto := fs.String("protocol", "", "new proxy protocol (https, http2, http3, ferry, socks5, socks5h, ssh)")
	serverName := fs.String("server-name", "", "TLS certificate name / SNI (pass \"\" to clear)")
	identity := fs.String("identity-file", "", "SSH jump private key file (pass \"\" to clear)")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file (pass \"\" to clear)")
	requireAuth := fs.Bool("require-auth", false, "require proxy authentication")
	newName := fs.String("name", "", "rename node")

	valueFlags := map[string]bool{
		"config": true, "url": true, "protocol": true, "server-name": true,
		"identity-file": true, "known-hosts": true, "name": true,
	}
	flagArgs, pos := splitInterspersedFlags(args, valueFlags)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) != 1 {
		return errors.New(usage)
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	if visited["url"] && visited["protocol"] {
		return errors.New("cannot specify both --url and --protocol")
	}
	hasChange := false
	for _, k := range []string{"url", "protocol", "server-name", "identity-file", "known-hosts", "require-auth", "name"} {
		if visited[k] {
			hasChange = true
			break
		}
	}
	if !hasChange {
		return errors.New("specify at least one option to update; run ssh-ferry help set")
	}

	name := pos[0]
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	spec, old, err := readNode(f, name)
	if err != nil {
		return err
	}
	if visited["url"] {
		spec.URL = canonicalProxyURL(*rawURL)
	}
	if visited["protocol"] {
		spec.URL, err = replaceProxyScheme(cmp.Or(spec.URL, name), *proto)
		if err != nil {
			return err
		}
	}
	if visited["server-name"] {
		spec.ServerName = *serverName
	}
	if visited["identity-file"] {
		spec.IdentityFile = *identity
	}
	if visited["known-hosts"] {
		spec.KnownHosts = *hosts
	}
	if visited["require-auth"] {
		spec.RequireAuth = *requireAuth
	}

	next, err := parseEndpoint(spec, "")
	if err != nil {
		return err
	}
	if old.addr != next.addr && !visited["server-name"] {
		spec.ServerName = ""
		next.ServerName = ""
	}
	clearedCred := false
	if old.scope() != next.scope() || old.user != next.user || (old.protocol == "ssh") != (next.protocol == "ssh") {
		if spec.ProxyAuth != "" {
			clearedCred = true
		}
		spec.ProxyAuth = ""
		if !visited["identity-file"] {
			spec.IdentityFile = ""
		}
		if !visited["known-hosts"] {
			spec.KnownHosts = ""
		}
	}

	targetName := name
	if visited["name"] {
		if *newName == name {
			return errors.New("new name must differ from the current name")
		}
		if err := validateAlias(*newName); err != nil {
			return err
		}
		if _, exists := f.Proxies[*newName]; exists {
			return fmt.Errorf("proxy %q already exists", *newName)
		}
		delete(f.Proxies, name)
		targetName = *newName
		if f.DefaultProxy == name {
			f.DefaultProxy = targetName
		}
		if f.PreviousProxy == name {
			f.PreviousProxy = targetName
		}
	}
	f.Proxies[targetName] = spec
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Updated %q in %s\n", targetName, path)
	if clearedCred {
		fmt.Fprintf(stderr, "Cleared saved key because proxy identity changed; run ssh-ferry key %s\n", targetName)
	}
	return nil
}

func removeProxy(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry rm [--config PATH] NAME"
	fs := flag.NewFlagSet("rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	flagArgs, pos := splitInterspersedFlags(args, map[string]bool{"config": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) != 1 {
		return errors.New(usage)
	}
	name := pos[0]
	if strings.Trim(name, "0123456789") == "" {
		return errors.New("use the exact proxy name, not a list number")
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	if _, ok := f.Proxies[name]; !ok {
		return fmt.Errorf("unknown proxy %q", name)
	}
	delete(f.Proxies, name)
	cleared := false
	if f.DefaultProxy == name {
		f.DefaultProxy = ""
		cleared = true
	}
	if f.PreviousProxy == name {
		f.PreviousProxy = ""
		cleared = true
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Removed %q from %s\n", name, path)
	if cleared {
		fmt.Fprintln(stderr, "The default or previous selection was cleared. Run ssh-ferry list and select an existing proxy.")
	}
	return nil
}

func renameProxy(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry rename [--config PATH] OLD NEW"
	fs := flag.NewFlagSet("rename", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	flagArgs, pos := splitInterspersedFlags(args, map[string]bool{"config": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) != 2 {
		return errors.New(usage)
	}
	old, replacement := pos[0], pos[1]
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	spec, ok := f.Proxies[old]
	if !ok {
		return fmt.Errorf("unknown proxy %q", old)
	}
	if old == replacement {
		return errors.New("new name must differ from the current name")
	}
	if err := validateAlias(replacement); err != nil {
		return err
	}
	if _, exists := f.Proxies[replacement]; exists {
		return fmt.Errorf("proxy %q already exists", replacement)
	}
	delete(f.Proxies, old)
	f.Proxies[replacement] = spec
	if f.DefaultProxy == old {
		f.DefaultProxy = replacement
	}
	if f.PreviousProxy == old {
		f.PreviousProxy = replacement
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Renamed %q to %q\n", old, replacement)
	return nil
}
