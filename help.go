package main

import (
	"fmt"
	"io"
)

const overview = `ssh-ferry · OpenSSH 自动直连与中转
用法  ssh-ferry [选项] HOST PORT [代理别名或 URL]

首次连接（无内置节点，先将示例地址和账号换成自己的）
  1. ssh-ferry setup work https://proxy.example.com:443
  2. ssh-ferry --check 10.20.0.8 22    检查自动选路，查看 via=direct 或代理协议
  3. ssh -o 'ProxyCommand=ssh-ferry %h %p' alice@10.20.0.8

长期使用，把下面几行写入 ~/.ssh/config，然后运行 ssh office
  Host office
      HostName 10.20.0.8
      User alice
      ProxyCommand ssh-ferry %h %p

按主机指定节点（下面每种写法单独使用）
  ProxyCommand ssh-ferry %h %p work               默认优先直连，需要中转时用 work
  ProxyCommand ssh-ferry --mode proxy %h %p work  始终通过 work
  ProxyCommand ssh-ferry --mode direct %h %p      只直连
第三个参数也可以是 HOST:PORT 或代理 URL。省略时先看 SSH_PROXY_SERVER，再看保存的默认节点。
未选择代理时，自动模式仍可直连允许的内网目标。add 只保存节点，运行 ssh-ferry work 选为默认。

常用命令
  ssh-ferry list                    列出节点、凭据状态和编号，不带参数也可查看
  ssh-ferry status                  查看当前模式、代理和配置文件路径
  ssh-ferry work                    切换节点，也可用编号或 - 切回上一个
  ssh-ferry add NAME URL            只新增或更新节点，不修改凭据和默认选择
  ssh-ferry setup NAME [URL]        交互输入凭据并选为默认节点
  ssh-ferry auth set NAME           更新节点的本机加密凭据
  ssh-ferry auth import NAME FILE   导入 token 或旧 Base64 凭据
  ssh-ferry auth import NAME --from-env   转换并导入旧 PROXY_AUTH
  ssh-ferry token --proxy work      用节点已保存凭据生成可分发密文
  ssh-ferry token --proxy work --output work.token   写入私有 token 文件
  ssh-ferry rm NAME                 删除节点，必要时清空默认选择
  ssh-ferry rename OLD NEW          修改节点名称，保留凭据和选择
  ssh-ferry export FILE             导出节点和凭据（默认加密）
  ssh-ferry import FILE             合并导入节点和凭据，不改变默认选择
  ssh-ferry check 10.20.0.8         强制测试代理隧道，默认端口 22
  ssh-ferry cache                   查看加密选路缓存统计
  ssh-ferry config user-agent [VALUE | --reset]  查看、保存或恢复默认 User-Agent
  ssh-ferry version                 显示版本和平台

连接选项放在 HOST 前，如 ProxyCommand ssh-ferry --mode proxy %h %p
  --mode auto|direct|proxy          自动选路（默认）、仅直连、仅中转
  --protocol https|http2|http3|ferry|socks5|socks5h|ssh  中转传输，兼容 h2/h3
  --user-agent VALUE               仅本次 HTTP CONNECT 覆盖 User-Agent
  --cache safe|adaptive|off         默认 safe，可用 --no-cache 临时绕过
  --debug                           在 stderr 显示路径和耗时，不影响 SSH 数据

更多用法  ssh-ferry help setup
其他主题  token、auth、list、export、import、config、check、cache、options`

const setupHelp = `ssh-ferry setup [选项] NAME [URL]
  ssh-ferry setup work https://proxy.example.com:443   新建或更新节点并配置凭据
  ssh-ferry setup work                                 已有节点，更新凭据并选为默认
  ssh-ferry setup jump ssh://user@jump.example.com     添加 SSH 跳板并选为默认

setup 是交互式便利命令：保存节点定义，提示隐藏输入代理用户名和密码，
用本机主密钥加密保存，然后选为默认节点。SSH 跳板使用私钥或 SSH agent。
创建或更新节点本身请用 add；只更新凭据、不改默认节点请用 auth set 或 auth import。
接收管理员 token 时，先 add NAME URL，再 auth import NAME token 文件并选择节点。

setup 不接受旧的导入参数；旧 PROXY_AUTH 用 ssh-ferry auth import NAME --from-env。
自动化请使用 add + auth set/import + ssh-ferry NAME，避免在终端输入密码。
用 --config FILE 指定配置文件，--server-name NAME 指定 TLS 验证名。
用 ssh-ferry status 确认当前代理和配置路径。`

const nodeHelp = `ssh-ferry list [--json]       列出节点、凭据状态和编号，* 为默认，- 为上一次选择
ssh-ferry status [--json]     查看生效配置、当前代理和凭据状态
ssh-ferry add NAME URL        添加或更新节点，保留原默认选择和同身份凭据
ssh-ferry setup NAME [URL]    交互设置凭据并选为默认节点
ssh-ferry rm NAME             删除节点；若为默认项则清空选择，不自动改选
ssh-ferry rename OLD NEW      修改名称，保留节点配置、凭据和选择
ssh-ferry NAME | NUMBER | -   按完整名称或编号切换或返回上一节点

别名须精确匹配，不能使用纯数字、命令名或以 - 开头。
首次使用没有默认代理，请先添加并选择自己的节点。切换只修改保存的默认节点。
生效顺序为第三个参数、SSH_PROXY_SERVER、已保存的默认节点。
add 可用 --server-name、--identity-file 和 --known-hosts 保存节点参数。

  ssh-ferry add work ferry://proxy.example.com:443
  ssh-ferry work
  ssh-ferry add --identity-file ~/.ssh/id_ed25519 jump ssh://user@jump.example.com
  ssh-ferry rm backup
  ssh-ferry rename office work

删除和改名按完整名称匹配，不接受编号。
凭据按节点保存在 config.json 中并用本机密钥加密；list/status 只显示状态。
已有本地加密凭据继续可读，旧的独立凭据文件只读兼容，不再新建。
支持 https://、http2://（兼容 h2://）、http3://（兼容 h3://）、ferry://、
socks5://、socks5h:// 和 ssh://。裸 HOST:PORT 使用 HTTPS。
SOCKS5 的 socks5 在本地解析目标，socks5h 交给代理解析，默认端口 1080。
用 --server-name 指定 TLS 验证名；SSH 跳板可用 Agent、--identity-file 和 --known-hosts。`

const authHelp = `ssh-ferry auth 节点凭据管理
  ssh-ferry auth set [--user USER] [--password-stdin] NAME   输入密码并本机加密保存
  ssh-ferry auth import NAME FILE                           从 token 或旧 Base64 文件导入
  ssh-ferry auth import NAME --from-env                     从旧 PROXY_AUTH 导入
  ssh-ferry auth import NAME --token-stdin                  从标准输入导入 token
  ssh-ferry auth remove NAME                               清除节点保存的凭据，保留节点

节点必须已存在；这些命令只更新凭据，不修改节点 URL 和默认选择。
导入 token 时会提示输入口令，成功后在本机加密保存，不再保留解锁记录。
auth import --from-env 是唯一保留的旧凭据入口，兼容 Base64 和旧 sf1 密文；
成功后可直接 unset PROXY_AUTH。token 导入需要 --code-file FILE 或交互输入口令。
自动化可使用 --password-stdin 和 --code-file FILE（0600 私有文件）。
list 和 status 显示凭据是否已保存；不再提供 auth list、unlock、lock、upgrade。`

const transferHelp = `ssh-ferry export [选项] FILE   导出节点定义和已保存凭据
ssh-ferry import [选项] FILE   合并导入节点定义和凭据

export
  默认用隐藏输入的口令加密（至少 8 个字符），非交互可加 --password-stdin。
  --plain 才会写出明文并警告。已有文件默认不覆盖，使用 --force 才覆盖。
  导出不包含默认选择、模式、缓存、本机主密钥；SSH 跳板只导出路径，不导出私钥。
  导出文件不会覆盖 config.json。

import
  先完整解密并校验，再用本机密钥重新加密凭据；不会保存明文。
  按代理端点身份合并更新，节点名作为本地别名：
  已有同端点更新节点定义和凭据，保留已有名称；名称已被其他端点占用时跳过并报告。
  导入无凭据时保留已有节点的凭据；新节点没有凭据则保存为无凭据状态。
  同一文件内重复端点会合并；冲突或非法条目跳过并报告，其余条目原子写入。
  不会改变当前默认选择和上一次选择，不再提供 --replace。
  明文导入成功后会提醒删除文件。

  ssh-ferry export proxies.json
  ssh-ferry import proxies.json
  ssh-ferry export --plain --force proxies.json
  ssh-ferry import --password-stdin proxies.json

导出/导入文件口令至少 8 个字符。口令与文件请通过分开的可信渠道传递。`

const configHelp = `ssh-ferry config user-agent [--config PATH] [VALUE | --reset]

  ssh-ferry config user-agent                   查看当前值
  ssh-ferry config user-agent "Example/1.0"     保存到 config.json 的 user_agent
  ssh-ferry config user-agent --reset           删除覆盖，恢复动态默认值

HTTP CONNECT 的 User-Agent 默认包含程序版本和平台，所有 HTTP 代理共用。
连接时可用 --user-agent "Example/2.0" 仅覆盖当次连接。`

const checkHelp = `ssh-ferry check [选项] HOST [PORT [代理]]   强制测试代理，默认端口 22
ssh-ferry --check [选项] HOST PORT [代理]  遵循当前选路策略

  ssh-ferry --check --debug 10.20.0.8 22
  ssh-ferry --check --mode direct 10.20.0.8 22
  ssh-ferry check --protocol ferry 10.20.0.8 22 work
  ssh -o 'ProxyCommand=ssh-ferry --debug %h %p' alice@10.20.0.8

via=direct 表示直连，via=https、h2、h3、socks5、socks5h 或 ssh 表示中转。
两种检查均绕过缓存，不登录目标。验证真实登录和缓存命中请用最后一条命令。
407 请检查代理凭据，502 请检查代理到目标的连通性。`

const cacheHelp = `ssh-ferry cache                     查看统计，不显示目标地址
ssh-ferry cache prune               删除过期或超限记录
ssh-ferry cache clear HOST [PORT]   删除实际目标在所有网络下的记录
ssh-ferry cache clear               清空全部路由记录
ssh-ferry cache reset               清空并轮换缓存密钥，保留代理凭据

  ssh-ferry cache clear 10.20.0.8 22
  ssh -o 'ProxyCommand=ssh-ferry --cache adaptive %h %p' office
  ssh -o 'ProxyCommand=ssh-ferry --no-cache %h %p' office

默认 safe 保留直连预算。adaptive 命中中转偏好后最多等待 50 ms 直连，
慢速内网可能提前走代理。off 完全关闭。可用 SSH_FERRY_CACHE 设置模式。
清除时使用实际主机名或 IP（%h）和端口（%p），不要填 SSH 别名。`

const tokenHelp = `ssh-ferry token  为单个代理生成可交付的 sf1 密文
  ssh-ferry token --proxy work                         复用节点已保存凭据
  ssh-ferry token --proxy work --output work.token     写入私有文件
  ssh-ferry token --proxy https://proxy.example.com:443  直接指定代理地址
  ssh-ferry token --proxy work --user alice --password-stdin --code-file FILE

--proxy work 优先复用节点已保存的凭据；没有保存凭据时提示隐藏输入用户名、密码。
口令至少 8 个字符，需要确认；--code-file FILE 必须为 0600 私有文件。
默认向标准输出打印一行密文；--output FILE 写入同内容的 0600 文件，
已有文件默认拒绝覆盖，使用 --force 才覆盖。密文不记录 URL 或节点名。
仅生成密文，不连接代理、不保存账号密码或解锁记录、不切换默认节点。

接收方已有节点：ssh-ferry auth import NAME FILE，按提示输入口令。
接收方没有节点：先 ssh-ferry add NAME URL，再 auth import，最后用 NAME 选择节点。
把代理地址、节点名、token 文件和口令通过分开的可信渠道交给接收者。
接收者可以还原原密码，请给每位使用者分配独立账号。`

// Resolve help before loading config or touching the credential and cache stores.
func showHelp(out io.Writer, topic string) error {
	var text string
	switch topic {
	case "":
		text = overview
	case "setup":
		text = setupHelp
	case "list", "status", "add", "rm", "rename", "nodes":
		text = nodeHelp
	case "export", "import", "backup":
		text = transferHelp
	case "token":
		text = tokenHelp
	case "auth":
		text = authHelp
	case "config":
		text = configHelp
	case "check":
		text = checkHelp
	case "cache":
		text = cacheHelp
	default:
		return fmt.Errorf("unknown help topic %q, run ssh-ferry help", topic)
	}
	_, err := fmt.Fprintln(out, text)
	return err
}
