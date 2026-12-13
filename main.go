// ssh-ferry is a single-connection OpenSSH ProxyCommand.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "ssh-ferry:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out, stderr io.Writer) error {
	// HOST PORT always stays a ProxyCommand invocation, even when the
	// target is named "list", "add" or another management command.
	if len(args) == 0 {
		return configure([]string{"proxy", "list"}, in, out, stderr)
	}
	proxyCheck := false
	port := false
	if len(args) > 1 {
		_, err := strconv.Atoi(args[1])
		port = err == nil
	}
	if !port {
		switch args[0] {
		case "cache":
			return cacheCommand(args[1:], out)
		case "check":
			proxyCheck = true
			args = args[1:]
		case "auth":
			return runAuth(args[1:], in, out, stderr)
		case "token":
			return runAuth(args, in, out, stderr)
		case "setup", "proxy":
			return configure(args, in, out, stderr)
		case "list", "status", "add":
			return configure(append([]string{"proxy"}, args...), in, out, stderr)
		case "help":
			args = []string{"--help"}
		case "version":
			args = []string{"--version"}
		default:
			if len(args) == 1 && (args[0] == "-" || !strings.HasPrefix(args[0], "-")) {
				return configure([]string{"proxy", "switch", args[0]}, in, out, stderr)
			}
		}
	}
	var o options
	fs := flag.NewFlagSet("ssh-ferry", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintln(stderr, `ssh-ferry  HOST PORT [PROXY]              OpenSSH ProxyCommand

  ssh-ferry list [--json]                List numbered proxies (* default)
  ssh-ferry status [--json]              Show effective routing settings
  ssh-ferry cache [prune|clear|reset]    Manage encrypted route hints
  ssh-ferry check HOST [PORT [PROXY]]    Test a proxy tunnel (default port 22)
  ssh-ferry NAME | NUMBER | -            Select a saved proxy or go back
  ssh-ferry setup [NAME] [PROXY]         Save credentials and select a proxy
  ssh-ferry add NAME URL                 Save a proxy without selecting it
  ssh-ferry token USER [PROXY]           Create an encrypted credential
  ssh-ferry auth --help                  Other credential commands
  ssh-ferry proxy --help                 Other proxy commands
  ssh-ferry version                      Show build and platform

Use ferry://HOST[:PORT] to race HTTP/3 and TLS handshakes.
Connection options (put before HOST):`)
		fs.PrintDefaults()
	}
	fs.StringVar(&o.config, "config", "", "path to config.json")
	fs.StringVar(&o.mode, "mode", "", "auto, direct or proxy")
	fs.StringVar(&o.protocol, "protocol", "", "ferry, https, h2, h3 or ssh")
	fs.StringVar(&o.directTimeout, "direct-timeout", "", "auto direct budget (default "+defaultDirectTimeout.String()+")")
	fs.StringVar(&o.connectTimeout, "connect-timeout", "", "proxy or forced direct budget (default 10s)")
	fs.StringVar(&o.delay, "fallback-delay", "", "delay before TLS races QUIC (default 200ms)")
	fs.StringVar(&o.cache, "cache", "", "route cache: safe (default), adaptive or off")
	noCache := fs.Bool("no-cache", false, "bypass route cache for this connection")
	check := fs.Bool("check", false, "connect and close without relaying data")
	preconnect := fs.Bool("preconnect", true, "overlap proxy handshake with slow auto direct attempts")
	debug := fs.Bool("debug", false, "log connection decisions to stderr")
	showVersion := fs.Bool("version", false, "show version")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *showVersion {
		fmt.Fprintf(out, "ssh-ferry %s %s %s/%s\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return nil
	}
	portArg := fs.Arg(1)
	if proxyCheck {
		if o.mode != "" && o.mode != "proxy" {
			return errors.New("check always uses a proxy, use --check for other modes")
		}
		*check = true
		o.mode = "proxy"
		if fs.NArg() == 1 {
			portArg = "22"
		}
	}
	if fs.NArg() == 0 || (fs.NArg() == 1 && !proxyCheck) || fs.NArg() > 3 {
		fs.Usage()
		return errors.New("expected host, port and optional proxy")
	}
	target, err := address(fs.Arg(0), portArg)
	if err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "preconnect" {
			o.preconnect = preconnect
		}
		if f.Name == "debug" {
			o.debug = debug
		}
	})
	if *noCache || *check {
		o.cache = "off"
	}
	cfg, err := loadConfig(o, fs.Arg(2))
	if err != nil {
		return err
	}
	logger := log.New(io.Discard, "[ssh-ferry] ", 0)
	if cfg.debug {
		logger.SetOutput(stderr)
	}
	start := time.Now()
	conn, via, err := cfg.connect(context.Background(), target, logger)
	if err != nil {
		return err
	}
	defer conn.Close()
	if proxyCheck {
		fmt.Fprintf(stderr, "[ssh-ferry] tunnel ready proxy=%s target=%s via=%s elapsed=%s\n", cfg.proxy.addr, target, via, time.Since(start).Round(time.Microsecond))
	} else if *check || cfg.debug {
		fmt.Fprintf(stderr, "[ssh-ferry] ready target=%s via=%s elapsed=%s\n", target, via, time.Since(start).Round(time.Microsecond))
	}
	if *check {
		return nil
	}
	return relay(conn, in, out)
}
