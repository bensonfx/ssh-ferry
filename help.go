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
  ssh-ferry list                    列出节点和编号，不带参数也可查看
  ssh-ferry status                  查看当前模式、代理和配置文件路径
  ssh-ferry work                    切换节点，也可用编号或 - 切回上一个
  ssh-ferry rm NAME                 删除节点，必要时清空默认选择
  ssh-ferry rename OLD NEW          修改节点名称，保留凭据和选择
  ssh-ferry export FILE             导出节点和已保存凭据（默认加密）
  ssh-ferry import FILE             导入节点，不改变当前默认选择
  ssh-ferry auth upgrade            升级旧 Base64，保留默认节点
  ssh-ferry setup --from-env work   导入旧 PROXY_AUTH 并选中 work
  ssh-ferry add work ferry://proxy.example.com:443   添加自建节点
  ssh-ferry token --proxy work      隐藏输入账号密码，仅生成可分发密文
  ssh-ferry check 10.20.0.8         强制测试代理隧道，默认端口 22
  ssh-ferry cache                   查看加密选路缓存统计
  ssh-ferry proxy user-agent [VALUE | --reset]  查看、保存或恢复默认 User-Agent
  ssh-ferry version                 显示版本和平台

连接选项放在 HOST 前，如 ProxyCommand ssh-ferry --mode proxy %h %p
  --mode auto|direct|proxy          自动选路（默认）、仅直连、仅中转
  --protocol https|http2|http3|ferry|socks5|socks5h|ssh  中转传输，兼容 h2/h3
  --user-agent VALUE               仅本次 HTTP CONNECT 覆盖 User-Agent
  --cache safe|adaptive|off         默认 safe，可用 --no-cache 临时绕过
  --debug                           在 stderr 显示路径和耗时，不影响 SSH 数据

更多用法  ssh-ferry help setup    其他主题有 token、auth、proxy、check、cache、options`

const setupHelp = `ssh-ferry setup [选项] [节点名] [代理地址]
  ssh-ferry setup                           交互选择节点
  ssh-ferry setup work                      已保存该节点时粘贴 sf1 密文并输入解锁口令
  ssh-ferry setup work ferry://proxy.example.com:443
  ssh-ferry setup --from-env work           从 PROXY_AUTH 导入

不指定节点时默认编辑保存的节点，SSH_PROXY_SERVER 仅临时覆盖连接。
输入隐藏，直接回车保留已有凭据。保存后选为默认节点。旧 Base64 自动加密。
环境变量优先于配置，导入成功后执行 unset PROXY_AUTH。
自动化可用 --token-stdin 和 --code-file FILE（0600），不要把密码放在命令行。
用 --config FILE 指定配置文件，--server-name NAME 指定 TLS 验证名。
用 ssh-ferry status 确认当前代理和配置路径。`

const proxyHelp = `ssh-ferry list [--json]       列出节点，* 为默认，- 为上一次选择
ssh-ferry status [--json]     查看生效配置
ssh-ferry add NAME URL        添加或更新节点，保留原默认选择
ssh-ferry rm NAME             删除节点；若为默认项则清空选择，不自动改选
ssh-ferry rename OLD NEW      修改名称，保留节点配置、凭据和选择
ssh-ferry export FILE         导出节点和已保存凭据（默认加密）
ssh-ferry import FILE         导入节点和凭据，不改变当前默认选择
ssh-ferry NAME | NUMBER | -   按完整名称或编号切换或返回上一节点

别名须精确匹配，不能使用纯数字、命令名或以 - 开头。
首次使用没有默认代理，请先添加并选择自己的节点。切换只修改保存的默认节点。
生效顺序为第三个参数、SSH_PROXY_SERVER、已保存的默认节点。
ssh-ferry status 显示当前代理和选择来源。

  ssh-ferry add work ferry://proxy.example.com:443
  ssh-ferry work
  ssh-ferry add --identity-file ~/.ssh/id_ed25519 jump ssh://user@jump.example.com
  ssh-ferry proxy use jump
  ssh-ferry rm backup
  ssh-ferry rename office work

删除和改名按完整名称匹配，不接受编号。导入默认拒绝同名冲突，
使用 --replace 才覆盖同名节点；导出默认拒绝覆盖已有文件，使用 --force 才覆盖。
导出/导入默认用隐藏输入的密码加密，非交互可加 --password-stdin。
--plain 导出不加密并会警告。导出不包含默认选择、缓存、本机主密钥和解锁记录，
SSH 跳板只导出路径，不导出私钥。导入会先完整校验，再用本机密钥重新加密凭据。

HTTP CONNECT 的 User-Agent 默认包含程序版本和平台，所有 HTTP 代理共用。
  ssh-ferry proxy user-agent                   查看当前值
  ssh-ferry proxy user-agent "Example/1.0"     保存到 config.json 的 user_agent
  ssh-ferry proxy user-agent --reset           删除覆盖，恢复动态默认值
  ssh-ferry check --user-agent "Example/2.0" host.example.com 22  仅本次覆盖

支持 https://、http2://（兼容 h2://）、http3://（兼容 h3://）、ferry://、
socks5://、socks5h:// 和 ssh://。裸 HOST:PORT 使用 HTTPS。
socks5:// 在本地解析目标，socks5h:// 把域名交给代理解析，默认端口 1080。
SOCKS5 使用 RFC 1929 用户名/密码，复用加密保存的代理凭据；凭据身份与 HTTP 代理分开。
ferry:// 在 HTTP/3 与 TLS（HTTP/2 或 HTTP/1.1）之间协商，只发送一次 CONNECT。
用 --server-name 指定 TLS 验证名。SSH 跳板可用 Agent 和 --known-hosts。
需要同时保存凭据并切换时请用 ssh-ferry setup NAME URL。`

const authHelp = `ssh-ferry auth 代理凭据管理
  ssh-ferry auth set --user alice work   隐藏输入密码，本机加密保存
  ssh-ferry auth upgrade [节点]          升级配置和旧环境凭据，不改变默认节点
  ssh-ferry auth import work             将环境变量导入独立的本机凭据文件
  ssh-ferry auth list                    查看独立凭据对应的节点
  ssh-ferry auth remove work             删除该节点的独立凭据
  ssh-ferry auth lock work               删除本机解锁记录
  ssh-ferry auth unlock work             解锁当前 sf1 密文

给其他人分发已有代理账号
  ssh-ferry token alice work             依次输入代理密码和独立解锁口令
  ssh-ferry token --from-env work        改用已设置的 PROXY_AUTH
  ssh-ferry setup work                   接收方粘贴密文，再输入口令

自动化可使用 --password-stdin 和 --code-file FILE（0600）。
请分开传递密文和口令。程序不会在服务端创建账号。
环境变量优先于配置，配置优先于独立凭据。导入成功后可执行
unset PROXY_AUTH。要把旧值写进配置，用 ssh-ferry setup --from-env work。`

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

// Resolve help before loading config or touching the credential and cache stores.
func showHelp(out io.Writer, topic string) error {
	var text string
	switch topic {
	case "":
		text = overview
	case "setup":
		text = setupHelp
	case "proxy", "list", "status", "add", "rm", "rename", "export", "import":
		text = proxyHelp
	case "token":
		text = tokenHelp
	case "auth":
		text = authHelp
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

const tokenHelp = `ssh-ferry token  为已有代理账号生成可交付的 sf1 密文
  ssh-ferry token                  使用生效节点，隐藏输入用户名、密码和解锁口令
  ssh-ferry token --proxy https://proxy.example.com:443   直接指定代理地址
  ssh-ferry token --proxy work     使用本机已配置的节点
  ssh-ferry token alice work       在命令行指定用户名
  ssh-ferry token --from-env work  从已有 PROXY_AUTH 生成

仅输出密文，不连接代理、不保存账号密码或本机密钥、不切换默认节点。
自动化可用 --password-stdin 和 --code-file FILE（0600）。
把代理地址和密文交给接收者，另行传递解锁口令。
接收者首次执行 ssh-ferry setup work https://proxy.example.com:443（替换为实际地址）。
接收者可以还原原密码，请给每位使用者分配独立账号。`
