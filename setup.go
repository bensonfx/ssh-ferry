package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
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
		if status["credential"] == "legacy" {
			fmt.Fprintf(out, "检测到旧格式凭据，运行 ssh-ferry auth set %s 或 ssh-ferry auth import %s 更新。\n", c.proxyName, c.proxyName)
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
	const usage = "usage: ssh-ferry list [--json] [--config PATH]"
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	asJSON := fs.Bool("json", false, "machine readable list")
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
	_, f, err := managementConfig(*cfg)
	if err != nil {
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

func addCommand(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry add [--config PATH] [--server-name NAME] [--identity-file PATH] [--known-hosts PATH] NAME URL"
	fs := flag.NewFlagSet("add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	server := fs.String("server-name", "", "TLS certificate name / SNI")
	identity := fs.String("identity-file", "", "SSH jump private key file")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 2 {
		return errors.New(usage)
	}
	name, rawURL := fs.Arg(0), fs.Arg(1)
	if err := validateAlias(name); err != nil {
		return err
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	spec, _, err := f.editProxy(name, rawURL, *server, *identity, *hosts)
	if err != nil {
		return err
	}
	f.Proxies[name] = spec
	if err := saveConfig(path, f); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "Saved %q to %s\n", name, path)
	return nil
}

func switchCommand(args []string, stderr io.Writer) error {
	const usage = "usage: ssh-ferry NAME | NUMBER | -"
	if len(args) != 1 || args[0] == "" {
		return errors.New(usage)
	}
	path, f, err := managementConfig("")
	if err != nil {
		return err
	}
	key, err := f.selectName(args[0], false)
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

// Keep interactive setup separate from ProxyCommand. A connection must
// never consume bytes from OpenSSH as answers to a prompt.
func setupCommand(args []string, in io.Reader, stderr io.Writer) error {
	const usage = "usage: ssh-ferry setup [--config PATH] [--server-name NAME] [--identity-file PATH] [--known-hosts PATH] NAME [URL]"
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	cfg := fs.String("config", "", "config.json path")
	server := fs.String("server-name", "", "TLS certificate name / SNI")
	identity := fs.String("identity-file", "", "SSH jump private key file")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() < 1 || fs.NArg() > 2 {
		return errors.New(usage)
	}
	name := fs.Arg(0)
	if err := validateAlias(name); err != nil {
		return err
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	rawURL := ""
	if fs.NArg() == 2 {
		rawURL = fs.Arg(1)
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
		fmt.Fprintf(stderr, "Proxy %s\n", p.displayURL())
		username, err := readSecret(in, stderr, false, "Proxy username (hidden): ")
		if err != nil {
			return err
		}
		defer clear(username)
		plain, err := readAccount(username, in, stderr, false)
		if err != nil {
			return err
		}
		defer clear(plain)
		token, err := sealLocal(p.scope(), plain)
		if err != nil {
			return err
		}
		spec.ProxyAuth = token
	} else {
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

func configureUserAgent(args []string, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("config user-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", "", "config.json path")
	reset := fs.Bool("reset", false, "删除已保存的 User-Agent，恢复版本和平台默认值")
	const usage = "usage: ssh-ferry config user-agent [--config PATH] [VALUE | --reset]"
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && (*reset || fs.Arg(0) == "") {
		return errors.New(usage)
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	ua := f.UserAgent
	if *reset || fs.NArg() == 1 {
		ua = fs.Arg(0)
	}
	if err := validateUserAgent(ua); err != nil {
		return err
	}
	if ua != f.UserAgent {
		f.UserAgent = ua
		if err := saveConfig(path, f); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintln(out, cmp.Or(ua, defaultUserAgent))
	return err
}

func configCommand(args []string, out, stderr io.Writer) error {
	const usage = "usage: ssh-ferry config user-agent [--config PATH] [VALUE | --reset]"
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stderr, usage)
		return nil
	}
	if args[0] != "user-agent" {
		return errors.New(usage)
	}
	return configureUserAgent(args[1:], out, stderr)
}
