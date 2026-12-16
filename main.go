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
		return listCommand(nil, out, stderr)
	}
	proxyCheck := false
	port := false
	if len(args) > 1 {
		_, err := strconv.Atoi(args[1])
		port = err == nil
	}
	if !port {
		switch {
		case args[0] == "help" && len(args) == 2 && args[1] == "options":
			args = []string{"--help"}
		case args[0] == "help" && len(args) == 2:
			return showHelp(out, args[1])
		case len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h"):
			return showHelp(out, "")
		case len(args) == 2 && (args[1] == "--help" || args[1] == "-h"):
			return showHelp(out, args[0])
		}
		switch args[0] {
		case "cache":
			return cacheCommand(args[1:], out)
		case "check":
			proxyCheck = true
			args = args[1:]
		case "auth":
			return runAuth(args[1:], in, stderr)
		case "token":
			return issueToken(args[1:], in, out, stderr)
		case "setup":
			return setupCommand(args[1:], in, stderr)
		case "list":
			return listCommand(args[1:], out, stderr)
		case "status":
			return statusCommand(args[1:], out, stderr)
		case "add":
			return addCommand(args[1:], stderr)
		case "rm":
			return removeProxy(args[1:], stderr)
		case "rename":
			return renameProxy(args[1:], stderr)
		case "export":
			return exportProxies(args[1:], in, stderr)
		case "import":
			return importProxies(args[1:], in, stderr)
		case "config":
			return configCommand(args[1:], out, stderr)
		case "help":
			return errors.New("usage: ssh-ferry help [topic]")
		case "version":
			args = []string{"--version"}
		default:
			if len(args) == 1 && (args[0] == "-" || !strings.HasPrefix(args[0], "-")) {
				return switchCommand(args, stderr)
			}
		}
	}
	var o options
	fs := flag.NewFlagSet("ssh-ferry", flag.ContinueOnError)
	if len(args) == 1 && args[0] == "--help" {
		fs.SetOutput(out)
	} else {
		fs.SetOutput(stderr)
	}
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "ssh-ferry [选项] HOST PORT [代理]    查看示例请运行 ssh-ferry help")
		fs.VisitAll(func(f *flag.Flag) {
			name := "--" + f.Name
			if _, ok := f.Value.(interface{ IsBoolFlag() bool }); !ok {
				name += " VALUE"
			}
			fmt.Fprintf(fs.Output(), "  %-26s %s\n", name, f.Usage)
		})
	}
	fs.StringVar(&o.config, "config", "", "指定 config.json 的路径")
	fs.StringVar(&o.mode, "mode", "", "auto（默认）、direct 或 proxy")
	fs.StringVar(&o.userAgent, "user-agent", "", "仅本次 HTTP CONNECT 使用的 User-Agent")
	fs.StringVar(&o.protocol, "protocol", "", "https、http2、http3、ferry、socks5、socks5h 或 ssh")
	fs.StringVar(&o.directTimeout, "direct-timeout", "", "自动直连预算（默认 "+defaultDirectTimeout.String()+"）")
	fs.StringVar(&o.connectTimeout, "connect-timeout", "", "强制直连或代理建连超时（默认 10s）")
	fs.StringVar(&o.delay, "fallback-delay", "", "ferry 模式下 TLS 加入竞速的延迟（默认 200ms）")
	fs.StringVar(&o.cache, "cache", "", "safe（默认）、adaptive 或 off")
	noCache := fs.Bool("no-cache", false, "本次连接绕过缓存")
	check := fs.Bool("check", false, "按当前策略测试连接后关闭")
	preconnect := fs.Bool("preconnect", true, "允许提前代理握手，用 --preconnect=false 关闭")
	debug := fs.Bool("debug", false, "在 stderr 显示选路与耗时")
	showVersion := fs.Bool("version", false, "显示版本和平台")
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
