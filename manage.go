package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func removeProxy(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry rm [--config PATH] NAME"
	fs := flag.NewFlagSet("proxy rm", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 1 {
		return errors.New(usage)
	}
	name := fs.Arg(0)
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
	fs := flag.NewFlagSet("proxy rename", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 2 {
		return errors.New(usage)
	}
	old, replacement := fs.Arg(0), fs.Arg(1)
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
