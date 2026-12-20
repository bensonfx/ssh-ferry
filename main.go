// ssh-ferry is a single-connection OpenSSH ProxyCommand.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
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
		if errors.Is(err, errPartialImport) {
			os.Exit(2)
		}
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
			return errors.New("auth has been replaced by 'ssh-ferry key'; run 'ssh-ferry help key'")
		case "token":
			return errors.New("token has been replaced by 'ssh-ferry key --gen'; run 'ssh-ferry help key'")
		case "key":
			return keyCommand(args[1:], in, out, stderr)
		case "setup":
			return setupCommand(args[1:], in, stderr)
		case "list":
			return listCommand(args[1:], out, stderr)
		case "status":
			return statusCommand(args[1:], out, stderr)
		case "add":
			return addCommand(args[1:], in, stderr)
		case "set":
			return setCommand(args[1:], stderr)
		case "use":
			return useCommand(args[1:], stderr)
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
		printedVerbose := false
		fs.VisitAll(func(f *flag.Flag) {
			if f.Name == "v" || f.Name == "vv" || f.Name == "vvv" {
				if !printedVerbose {
					printedVerbose = true
					fmt.Fprintf(fs.Output(), "  %-26s %s\n", "-v, -vv, -vvv", f.Usage)
				}
				return
			}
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
	fs.StringVar(&o.connectTimeout, "connect-timeout", "", "建连、首包和 SSH 启动响应超时（默认 10s）")
	fs.StringVar(&o.delay, "fallback-delay", "", "ferry 模式下 TLS 加入竞速的延迟（默认 200ms）")
	fs.StringVar(&o.idleTimeout, "idle-timeout", "", "会话无数据超时自动断开（默认 0 关闭，如 2m）")
	fs.StringVar(&o.cache, "cache", "", "safe（默认）、adaptive 或 off")
	noCache := fs.Bool("no-cache", false, "本次连接绕过缓存")
	check := fs.Bool("check", false, "按当前策略测试连接后关闭")
	preconnect := fs.Bool("preconnect", true, "允许提前代理握手，用 --preconnect=false 关闭")
	var verboseCount int
	var verboseSet bool
	fs.Var(verboseFlag{count: &verboseCount, delta: 1, set: &verboseSet}, "v", "在 stderr 输出分级选路与调试信息（-v/-vv/-vvv）")
	fs.Var(verboseFlag{count: &verboseCount, delta: 2, set: &verboseSet}, "vv", "在 stderr 输出二级调试信息")
	fs.Var(verboseFlag{count: &verboseCount, delta: 3, set: &verboseSet}, "vvv", "在 stderr 输出三级调试信息")
	showVersion := fs.Bool("version", false, "显示版本和平台")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		for _, a := range args {
			if a == "--" {
				break
			}
			if a == "--debug" || a == "-debug" || strings.HasPrefix(a, "--debug=") || strings.HasPrefix(a, "-debug=") {
				return errors.New("--debug has been removed; use -v, -vv or -vvv")
			}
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
	})
	if verboseSet {
		o.verbose = &verboseCount
	}
	if *noCache || *check {
		o.cache = "off"
	}
	cfg, err := loadConfig(o, fs.Arg(2))
	if err != nil {
		return err
	}
	logger := newTraceLogger(cfg.verbose, stderr)
	start := time.Now()
	conn, via, err := cfg.connect(context.Background(), target, logger)
	if err != nil {
		logger.logf(1, "connect failed target=%s mode=%s via=%s elapsed=%s err=%v", target, cfg.mode, cmp.Or(via, cfg.mode), time.Since(start).Round(time.Microsecond), err)
		return err
	}
	defer conn.Close()
	if proxyCheck {
		fmt.Fprintf(stderr, "[ssh-ferry] tunnel ready proxy=%s target=%s via=%s elapsed=%s\n", cfg.proxy.addr, target, via, time.Since(start).Round(time.Microsecond))
	} else if *check || cfg.verbose >= 1 {
		fmt.Fprintf(stderr, "[ssh-ferry] ready target=%s via=%s elapsed=%s\n", target, via, time.Since(start).Round(time.Microsecond))
	}
	if *check {
		return nil
	}
	return relaySession(conn, in, out, relayOptions{
		target:         target,
		via:            via,
		firstByteLimit: cfg.connectTimeout,
		idleTimeout:    cfg.idleTimeout,
		drainTimeout:   min(cfg.connectTimeout, 5*time.Second),
		logger:         logger,
	})
}
