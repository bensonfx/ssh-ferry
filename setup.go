package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

type proxyRow struct {
	Number     int    `json:"number"`
	Name       string `json:"name"`
	URL        string `json:"url"`
	Credential string `json:"credential"`
	Default    bool   `json:"default"`
	Previous   bool   `json:"previous"`
	Active     bool   `json:"active"`
}

func (p endpoint) displayURL() string {
	return canonicalProxyScheme(p.protocol) + "://" + p.addr
}

// Only expose public endpoint data. Credential fields never enter the
// text or JSON representation.
func (f fileConfig) listProxies(out io.Writer, asJSON bool) error {
	rows := []proxyRow{}
	var current, source string
	var effective endpoint
	var selectErr error
	if cmp.Or(os.Getenv("SSH_PROXY_MODE"), f.Mode, "auto") == "direct" {
		source = "direct"
	} else {
		current, source, effective, selectErr = f.resolveProxy("", "")
	}
	for i, name := range f.names() {
		p, err := parseEndpoint(f.proxySpec(name), "")
		if err != nil {
			return err
		}
		if name == current {
			p = effective
		}
		credential, _ := p.credentialStatus()
		rows = append(rows, proxyRow{
			Number: i + 1, Name: name, URL: p.displayURL(), Credential: credential,
			Default: name == f.DefaultProxy, Previous: name == f.PreviousProxy, Active: name == current,
		})
	}
	if asJSON {
		return json.NewEncoder(out).Encode(rows)
	}
	for _, row := range rows {
		mark := " "
		if row.Default {
			mark = "*"
		} else if row.Previous {
			mark = "-"
		}
		label := ""
		if row.Active {
			label = "  ← 当前生效"
		}
		fmt.Fprintf(out, "%2d %s %-16q %s  credential=%s%s\n", row.Number, mark, row.Name, row.URL, row.Credential, label)
	}
	if errors.Is(selectErr, errNoProxy) {
		fmt.Fprintln(out, "尚未设置默认代理。运行 ssh-ferry setup NAME URL 或选择已保存的节点。")
	} else if selectErr != nil {
		fmt.Fprintf(out, "当前代理不可用（%v），请重新选择。\n", selectErr)
	} else if current == "" {
		fmt.Fprintln(out, "当前为 direct 模式，不使用代理。")
	} else {
		fmt.Fprintf(out, "当前代理 %q（%s）\n", current, source)
	}
	fmt.Fprintln(out, "* 默认  - 上一次    ssh-ferry 名称或编号 切换，ssh-ferry - 切回")
	return nil
}

func showStatus(out io.Writer, path string, f fileConfig, asJSON bool) error {
	c, err := f.resolve(options{}, "")
	if err != nil {
		return err
	}
	status := map[string]string{"mode": c.mode, "config": path, "default": f.DefaultProxy, "previous": f.PreviousProxy, "default_source": f.defaultSource(), "cache": c.cache.mode}
	if c.mode != "direct" && c.proxyName != "" {
		status["effective"], status["proxy"], status["source"] = c.proxyName, c.proxyName, c.proxySource
		status["url"] = c.proxy.displayURL()
		status["credential"], status["credential_source"] = c.proxy.credentialStatus()
	}
	if asJSON {
		return json.NewEncoder(out).Encode(status)
	}
	fmt.Fprintf(out, "Mode     %s\nDefault  %q (%s)\n", c.mode, status["default"], status["default_source"])
	if f.PreviousProxy != "" {
		fmt.Fprintf(out, "Previous %q\n", f.PreviousProxy)
	}
	if c.mode != "direct" && c.proxyName != "" {
		fmt.Fprintf(out, "Effective %q  %s (%s)\n", c.proxyName, status["url"], c.proxySource)
		fmt.Fprintf(out, "Credential %s (%s)\n", status["credential"], status["credential_source"])
		if status["credential"] == "invalid" {
			fmt.Fprintln(out, "本地凭据校验失败。请检查代理地址、TLS 名称和 master.key，或运行 ssh-ferry help key 重新导入。")
		}
		if status["credential"] == "legacy" {
			fmt.Fprintf(out, "检测到旧格式凭据，运行 ssh-ferry key %s 更新。\n", c.proxyName)
		}
	}
	if c.mode != "direct" && c.proxyName == "" {
		if len(f.Proxies) > 0 {
			fmt.Fprintln(out, "尚未选择代理。运行 ssh-ferry list 查看节点，再用 ssh-ferry NAME 选择默认节点。")
		} else {
			fmt.Fprintln(out, "尚未选择代理。运行 ssh-ferry setup NAME URL。")
		}
	}
	fmt.Fprintf(out, "Cache    %s\nConfig   %s\n", c.cache.mode, path)
	return nil
}

func listCommand(args []string, out, stderr io.Writer) error {
	const usage = "usage: ssh-ferry list [NAME] [--json] [--config PATH]"
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	asJSON := fs.Bool("json", false, "machine readable list")
	cfg := fs.String("config", "", "config.json path")
	flags, pos := splitInterspersedFlags(args, map[string]bool{"config": true})
	if err := fs.Parse(flags); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) > 1 {
		return errors.New(usage)
	}
	_, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		name := pos[0]
		_, p, err := readNode(f, name)
		if err != nil {
			return err
		}
		credential, source := p.credentialStatus()
		detail := struct {
			Name        string `json:"name"`
			URL         string `json:"url"`
			Protocol    string `json:"protocol"`
			ServerName  string `json:"server_name,omitempty"`
			RequireAuth bool   `json:"require_auth"`
			Credential  string `json:"credential"`
			Source      string `json:"credential_source"`
			Default     bool   `json:"default"`
			Previous    bool   `json:"previous"`
		}{name, p.displayURL(), canonicalProxyScheme(p.protocol), p.ServerName, p.RequireAuth, credential, source, name == f.DefaultProxy, name == f.PreviousProxy}
		if *asJSON {
			return json.NewEncoder(out).Encode(detail)
		}
		_, err = fmt.Fprintf(out, "Name       %q\nURL        %s\nProtocol   %s\nTLS name   %q\nAuth required  %t\nCredential %s (%s)\nDefault    %t\nPrevious   %t\n", detail.Name, detail.URL, detail.Protocol, detail.ServerName, detail.RequireAuth, detail.Credential, detail.Source, detail.Default, detail.Previous)
		return err
	}
	return f.listProxies(out, *asJSON)
}

func statusCommand(args []string, out, stderr io.Writer) error {
	const usage = "usage: ssh-ferry status [--json] [--config PATH]"
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	asJSON := fs.Bool("json", false, "machine readable status")
	cfg := fs.String("config", "", "config.json path")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New(usage)
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	return showStatus(out, path, f, *asJSON)
}

func addCommand(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "usage: ssh-ferry add [--config PATH] [--server-name NAME] [--identity-file PATH] [--known-hosts PATH] [--require-auth] [--use] [-f FILE | --env | --stdin | --user USER] NAME URL"
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	server := fs.String("server-name", "", "TLS certificate name / SNI")
	identity := fs.String("identity-file", "", "SSH jump private key file")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file")
	requireAuth := fs.Bool("require-auth", false, "require proxy authentication")
	use := fs.Bool("use", false, "set the added proxy as default")
	var src credentialInputOptions
	fs.StringVar(&src.file, "f", "", "import key or credential from FILE")
	fs.StringVar(&src.file, "file", "", "import key or credential from FILE")
	fs.Var(&src.env, "env", "import credential from environment variable (default PROXY_AUTH)")
	fs.Var(&src.env, "from-env", "import credential from environment variable (default PROXY_AUTH)")
	fs.BoolVar(&src.stdin, "stdin", false, "read key or credential from stdin")
	fs.StringVar(&src.user, "user", "", "proxy username")
	fs.BoolVar(&src.passwordStdin, "password-stdin", false, "read proxy password from stdin")
	fs.StringVar(&src.codeFile, "code-file", "", "read key passphrase from a private 0600 file")

	valueFlags := map[string]bool{
		"config": true, "server-name": true, "identity-file": true, "known-hosts": true,
		"f": true, "file": true, "user": true, "code-file": true,
	}
	flagArgs, pos := splitInterspersedFlags(args, valueFlags)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) != 2 {
		return errors.New(usage)
	}
	if src.codeFile != "" && !src.hasSource() {
		return errors.New("--code-file requires a key source (-f, --env, or --stdin)")
	}
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	name, rawURL := pos[0], pos[1]
	if err := validateAlias(name); err != nil {
		return err
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	spec, p, err := f.editProxy(name, rawURL, *server, *identity, *hosts)
	if err != nil {
		return err
	}
	if visited["require-auth"] {
		spec.RequireAuth = *requireAuth
	}
	if src.hasSource() {
		if p.protocol == "ssh" {
			return errors.New("SSH jumps use a private key or SSH agent")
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
	}
	cleared := f.Proxies[name].ProxyAuth != "" && spec.ProxyAuth == ""
	f.Proxies[name] = spec
	if *use {
		f.selectProxy(name)
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	if cleared {
		fmt.Fprintf(stderr, "Cleared saved key because proxy identity changed for %q\n", name)
	}
	if *use {
		fmt.Fprintf(stderr, "Saved %q to %s (default %q)\n", name, path, f.DefaultProxy)
	} else {
		fmt.Fprintf(stderr, "Saved %q to %s\n", name, path)
	}
	return nil
}

func switchCommand(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry NAME | NUMBER | -"
	if len(args) != 1 || args[0] == "" {
		return errors.New(usage)
	}
	return selectProxyByConfig("", args[0], stderr)
}

// Keep interactive setup separate from ProxyCommand. A connection must
// never consume bytes from OpenSSH as answers to a prompt.
func setupCommand(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "usage: ssh-ferry setup [--config PATH] [--server-name NAME] [--identity-file PATH] [--known-hosts PATH] [-f FILE | --env | --stdin | --user USER] NAME [URL]"
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	server := fs.String("server-name", "", "TLS certificate name / SNI")
	identity := fs.String("identity-file", "", "SSH jump private key file")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file")
	var src credentialInputOptions
	fs.StringVar(&src.file, "f", "", "import key or credential from FILE")
	fs.StringVar(&src.file, "file", "", "import key or credential from FILE")
	fs.Var(&src.env, "env", "import credential from environment variable (default PROXY_AUTH)")
	fs.Var(&src.env, "from-env", "import credential from environment variable (default PROXY_AUTH)")
	fs.BoolVar(&src.stdin, "stdin", false, "read key or credential from stdin")
	fs.StringVar(&src.user, "user", "", "proxy username")
	fs.BoolVar(&src.passwordStdin, "password-stdin", false, "read proxy password from stdin")
	fs.StringVar(&src.codeFile, "code-file", "", "read key passphrase from a private 0600 file")

	valueFlags := map[string]bool{
		"config": true, "server-name": true, "identity-file": true, "known-hosts": true,
		"f": true, "file": true, "user": true, "code-file": true,
	}
	flagArgs, pos := splitInterspersedFlags(args, valueFlags)
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return errors.New(usage)
	}
	name := pos[0]
	if err := validateAlias(name); err != nil {
		return err
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	rawURL := ""
	if len(pos) == 2 {
		rawURL = pos[1]
	} else {
		spec, ok := f.Proxies[name]
		if !ok {
			return fmt.Errorf("unknown proxy %q, run ssh-ferry add %s URL first", name, name)
		}
		rawURL = f.proxySpec(name).URL
		if rawURL == "" {
			rawURL = spec.URL
		}
	}
	spec, p, err := f.editProxy(name, rawURL, *server, *identity, *hosts)
	if err != nil {
		return err
	}
	if p.protocol != "ssh" {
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
	} else {
		if src.hasSource() || src.codeFile != "" {
			return errors.New("SSH jumps use a private key or SSH agent")
		}
		fmt.Fprintln(stderr, "SSH jump uses a private key or SSH agent.")
	}
	f.Proxies[name] = spec
	f.selectProxy(name)
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Saved %q to %s (default %q)\n", name, path, f.DefaultProxy)
	if os.Getenv("SSH_PROXY_SERVER") != "" {
		fmt.Fprintln(stderr, "SSH_PROXY_SERVER overrides the saved default.")
	}
	return nil
}

func effectivePreconnect(f fileConfig) bool {
	if f.Preconnect != nil {
		return *f.Preconnect
	}
	return true
}

func effectiveVerbose(f fileConfig) int {
	if f.Verbose > 0 {
		return f.Verbose
	}
	if f.Debug {
		return 1
	}
	return 0
}

func printConfigSummary(out io.Writer, f fileConfig) error {
	cidrs := strings.Join(f.DirectCIDRs, ",")
	if cidrs == "" {
		cidrs = "none"
	}
	_, err := fmt.Fprintf(out,
		"mode = %s\nuser-agent = %s\ndirect-timeout = %s\nconnect-timeout = %s\nfallback-delay = %s\nidle-timeout = %s\npreconnect = %t\ncache-mode = %s\ndirect-cidrs = %s\nverbose = %d\n",
		cmp.Or(f.Mode, "auto"),
		cmp.Or(f.UserAgent, defaultUserAgent),
		cmp.Or(f.DirectTimeout, defaultDirectTimeout.String()),
		cmp.Or(f.ConnectTimeout, "10s"),
		cmp.Or(f.FallbackDelay, "200ms"),
		cmp.Or(f.IdleTimeout, "0s"),
		effectivePreconnect(f),
		cmp.Or(f.Cache.Mode, "safe"),
		cidrs,
		effectiveVerbose(f),
	)
	return err
}

func configCommand(args []string, out, stderr io.Writer) error {
	const usage = "usage: ssh-ferry config [--config PATH] [KEY [VALUE | --reset]]"
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, configHelp) }
	cfg := fs.String("config", "", "config.json path")
	reset := fs.Bool("reset", false, "reset key to default")
	flagArgs, pos := splitInterspersedFlags(args, map[string]bool{"config": true})
	if err := fs.Parse(flagArgs); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if len(pos) > 2 || (*reset && len(pos) != 1) {
		return errors.New(usage)
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return printConfigSummary(out, f)
	}
	key := pos[0]
	hasVal := len(pos) == 2
	val := ""
	if hasVal {
		val = pos[1]
	}
	changed := false
	var display string

	switch key {
	case "user-agent":
		if hasVal && val == "" {
			return errors.New("usage: ssh-ferry config user-agent [--config PATH] [VALUE | --reset]")
		}
		ua := f.UserAgent
		if *reset {
			ua = ""
		} else if hasVal {
			ua = val
		}
		if err := validateUserAgent(ua); err != nil {
			return err
		}
		if ua != f.UserAgent {
			f.UserAgent = ua
			changed = true
		}
		display = cmp.Or(ua, defaultUserAgent)
	case "mode":
		if *reset {
			if f.Mode != "" {
				f.Mode = ""
				changed = true
			}
		} else if hasVal {
			if val != "auto" && val != "direct" && val != "proxy" {
				return fmt.Errorf("invalid mode %q", val)
			}
			if f.Mode != val {
				f.Mode = val
				changed = true
			}
		}
		display = cmp.Or(f.Mode, "auto")
	case "direct-timeout":
		if *reset {
			if f.DirectTimeout != "" {
				f.DirectTimeout = ""
				changed = true
			}
		} else if hasVal {
			if _, err := duration(val, false); err != nil {
				return err
			}
			if f.DirectTimeout != val {
				f.DirectTimeout = val
				changed = true
			}
		}
		display = cmp.Or(f.DirectTimeout, defaultDirectTimeout.String())
	case "connect-timeout":
		if *reset {
			if f.ConnectTimeout != "" {
				f.ConnectTimeout = ""
				changed = true
			}
		} else if hasVal {
			if _, err := duration(val, false); err != nil {
				return err
			}
			if f.ConnectTimeout != val {
				f.ConnectTimeout = val
				changed = true
			}
		}
		display = cmp.Or(f.ConnectTimeout, "10s")
	case "fallback-delay":
		if *reset {
			if f.FallbackDelay != "" {
				f.FallbackDelay = ""
				changed = true
			}
		} else if hasVal {
			if _, err := duration(val, true); err != nil {
				return err
			}
			if f.FallbackDelay != val {
				f.FallbackDelay = val
				changed = true
			}
		}
		display = cmp.Or(f.FallbackDelay, "200ms")
	case "idle-timeout":
		if *reset || (hasVal && (val == "0" || val == "0s")) {
			if f.IdleTimeout != "" {
				f.IdleTimeout = ""
				changed = true
			}
		} else if hasVal {
			if _, err := duration(val, true); err != nil {
				return err
			}
			if f.IdleTimeout != val {
				f.IdleTimeout = val
				changed = true
			}
		}
		display = cmp.Or(f.IdleTimeout, "0s")
	case "preconnect":
		if *reset {
			if f.Preconnect != nil {
				f.Preconnect = nil
				changed = true
			}
		} else if hasVal {
			b, err := strconv.ParseBool(val)
			if err != nil {
				return fmt.Errorf("invalid preconnect %q", val)
			}
			if f.Preconnect == nil || *f.Preconnect != b {
				f.Preconnect = &b
				changed = true
			}
		}
		display = strconv.FormatBool(effectivePreconnect(f))
	case "cache-mode", "cache":
		if *reset {
			if f.Cache.Mode != "" {
				f.Cache.Mode = ""
				changed = true
			}
		} else if hasVal {
			if val != "safe" && val != "adaptive" && val != "off" {
				return errors.New("cache mode must be safe, adaptive or off")
			}
			if f.Cache.Mode != val {
				f.Cache.Mode = val
				changed = true
			}
		}
		display = cmp.Or(f.Cache.Mode, "safe")
	case "direct-cidrs":
		if *reset || (hasVal && strings.TrimSpace(val) == "") {
			if len(f.DirectCIDRs) != 0 {
				f.DirectCIDRs = nil
				changed = true
			}
		} else if hasVal {
			parts := strings.Split(val, ",")
			cidrs := make([]string, 0, len(parts))
			for _, s := range parts {
				p, err := netip.ParsePrefix(strings.TrimSpace(s))
				if err != nil {
					return err
				}
				cidrs = append(cidrs, p.Masked().String())
			}
			f.DirectCIDRs = cidrs
			changed = true
		}
		display = strings.Join(f.DirectCIDRs, ",")
	case "verbose":
		if *reset {
			if f.Verbose != 0 || f.Debug {
				f.Verbose = 0
				f.Debug = false
				changed = true
			}
		} else if hasVal {
			lvl, err := parseVerboseEnv(val)
			if err != nil {
				return errors.New("verbose level must be 0..3 or v/vv/vvv")
			}
			if f.Verbose != lvl || f.Debug {
				f.Verbose = lvl
				f.Debug = false
				changed = true
			}
		}
		display = strconv.Itoa(effectiveVerbose(f))
	default:
		return fmt.Errorf("unknown config key %q, run ssh-ferry help config", key)
	}
	if changed {
		if err := saveConfig(path, f); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(out, display)
	return err
}
