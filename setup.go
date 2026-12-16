package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

type proxyRow struct {
	Number   int    `json:"number"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Default  bool   `json:"default"`
	Previous bool   `json:"previous"`
	Active   bool   `json:"active"`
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
		rows = append(rows, proxyRow{Number: i + 1, Name: name, URL: p.displayURL(), Default: name == f.DefaultProxy, Previous: name == f.PreviousProxy, Active: name == current})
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
		fmt.Fprintf(out, "%2d %s %-16q %s%s\n", row.Number, mark, row.Name, row.URL, label)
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
		if status["credential"] == "legacy" {
			status["upgrade"] = status["credential_source"]
		}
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
		if status["upgrade"] != "" {
			fmt.Fprintf(out, "检测到旧格式凭据（%s），运行 ssh-ferry auth upgrade 可加密保存。\n", status["upgrade"])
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

func configureUserAgent(args []string, out, stderr io.Writer) error {
	fs := flag.NewFlagSet("proxy user-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", "", "config.json path")
	reset := fs.Bool("reset", false, "删除已保存的 User-Agent，恢复版本和平台默认值")
	const usage = "usage: ssh-ferry proxy user-agent [--config PATH] [VALUE | --reset]"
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

// Keep interactive setup separate from ProxyCommand. A connection must
// never consume bytes from OpenSSH as answers to a prompt.
func configure(args []string, in io.Reader, out, stderr io.Writer) error {
	const usage = "Usage: ssh-ferry setup [options] [NAME] [PROXY]\n       ssh-ferry proxy list [--json] | status [--json] | set [options] NAME URL | use NAME\n       ssh-ferry proxy rm NAME | rename OLD NEW\n       ssh-ferry proxy export [options] FILE | import [options] FILE\n       ssh-ferry proxy user-agent [--config PATH] [VALUE | --reset]"
	action := args[0]
	args = args[1:]
	if action == "proxy" {
		if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
			fmt.Fprintln(stderr, usage)
			return nil
		}
		action, args = args[0], args[1:]
		if action == "user-agent" {
			return configureUserAgent(args, out, stderr)
		}
		if action == "add" {
			action = "set"
		}
		switch action {
		case "rm":
			return removeProxy(args, stderr)
		case "rename":
			return renameProxy(args, stderr)
		case "export":
			return exportProxies(args, in, stderr)
		case "import":
			return importProxies(args, in, stderr)
		}
		if action != "list" && action != "status" && action != "switch" && action != "set" && action != "use" {
			return errors.New(usage)
		}
	}
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, usage); fs.PrintDefaults() }
	asJSON := fs.Bool("json", false, "machine readable list or status")
	cfg := fs.String("config", "", "config.json path")
	name := fs.String("name", "", "save an endpoint under this name during setup")
	server := fs.String("server-name", "", "TLS certificate name / SNI")
	identity := fs.String("identity-file", "", "SSH jump private key file")
	hosts := fs.String("known-hosts", "", "SSH jump known_hosts file")
	fromEnv := fs.Bool("from-env", false, "save PROXY_AUTH for this proxy during setup")
	pipe := fs.Bool("token-stdin", false, "read a proxy credential from stdin during setup")
	code := fs.String("code-file", "", "read unlock passphrase from a private file during setup")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if *fromEnv && *pipe || action != "setup" && (*fromEnv || *name != "" || *pipe || *code != "") {
		return errors.New(usage)
	}
	path, f, err := managementConfig(*cfg)
	if err != nil {
		return err
	}
	if action == "list" || action == "status" {
		if fs.NArg() != 0 {
			return errors.New(usage)
		}
		if action == "status" {
			return showStatus(out, path, f, *asJSON)
		}
		return f.listProxies(out, *asJSON)
	}
	if *asJSON {
		return errors.New(usage)
	}
	key := fs.Arg(0)
	switch action {
	case "use", "switch":
		if fs.NArg() != 1 || key == "" {
			return errors.New(usage)
		}
		key, err = f.selectName(key, action == "use")
		if err != nil {
			return err
		}
		if _, err := parseEndpoint(f.proxySpec(key), ""); err != nil {
			return err
		}
		f.selectProxy(key)
	case "set", "setup":
		if action == "set" && fs.NArg() != 2 || action == "setup" && (fs.NArg() > 2 || (fs.NArg() == 2 && *name != "")) {
			return errors.New(usage)
		}
		if action == "setup" && fs.NArg() == 2 {
			*name, key = key, fs.Arg(1)
		}
		choose := action == "setup" && key != ""
		if action == "setup" && key == "" {
			key = f.DefaultProxy
			if key != "" {
				if _, err := parseEndpoint(f.proxySpec(key), ""); err != nil {
					return err
				}
			}
			if !*pipe && !*fromEnv {
				if err := f.listProxies(stderr, false); err != nil {
					return err
				}
				fmt.Fprintf(stderr, "Proxy number, alias, HOST:PORT or URL [%s]: ", key)
				line, err := bufio.NewReader(in).ReadString('\n')
				if err != nil {
					return err
				}
				if input := strings.TrimSpace(line); input != "" {
					key = input
					choose = true
				}
			}
		}
		if key == "" {
			return errNoProxy
		}
		if choose {
			key, err = f.selectName(key, true)
			if err != nil {
				return err
			}
		}
		url := f.proxySpec(key).URL
		if action == "set" {
			url = fs.Arg(1)
		} else if *name != "" {
			key = *name
		}
		if action == "set" || *name != "" {
			if err := validateAlias(key); err != nil {
				return err
			}
		}
		spec, p, err := f.editProxy(key, url, *server, *identity, *hosts)
		if err != nil {
			return err
		}
		if action == "setup" {
			if (*fromEnv || *pipe || *code != "") && p.protocol == "ssh" {
				return errors.New("SSH jumps do not use PROXY_AUTH")
			}
			if p.protocol != "ssh" {
				var value []byte
				if *fromEnv {
					value = []byte(environmentAuth())
					if len(value) == 0 {
						return errors.New("set PROXY_AUTH to import")
					}
				} else {
					value, err = readSecret(in, stderr, *pipe, "Proxy credential (hidden, Enter to keep current): ")
				}
				if err != nil {
					return err
				}
				defer clear(value)
				if len(value) == 0 && legacyAuth(spec.ProxyAuth) {
					value = []byte(spec.ProxyAuth)
					defer clear(value)
				}
				if len(value) > 0 {
					raw := string(value)
					if strings.HasPrefix(raw, tokenPrefix) {
						if err = manageToken(p.scope(), raw, "unlock", *code, in, stderr); err != nil {
							return err
						}
					} else {
						// Upgrade legacy Base64 before persisting anything.
						raw, err = upgradeAuth(p.scope(), raw)
						if err != nil {
							return err
						}
					}
					spec.ProxyAuth = raw
				}
			}
			f.selectProxy(key)
		}
		f.Proxies[key] = spec
	}
	if err := saveConfig(path, f); err != nil {
		return err
	}
	if action == "use" || action == "switch" {
		fmt.Fprintf(stderr, "Default proxy  %q\n", key)
	} else {
		fmt.Fprintf(stderr, "Saved %q to %s (default %q)\n", key, path, f.DefaultProxy)
	}
	if os.Getenv("SSH_PROXY_SERVER") != "" {
		fmt.Fprintln(stderr, "SSH_PROXY_SERVER overrides the saved default.")
	}
	if environmentAuth() != "" {
		fmt.Fprintln(stderr, "To use saved credentials, run unset PROXY_AUTH")
	}
	return nil
}
