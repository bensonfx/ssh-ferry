package main

import (
	"fmt"
	"io"
)

const overview = `ssh-ferry · OpenSSH 自动直连与中转
用法  ssh-ferry [选项] HOST PORT [代理别名或 URL]

收到 sf2 密钥时，运行 ssh-ferry import 粘贴，或运行 ssh-ferry import work.key 导入文件。
首次连接（无内置节点，先将示例地址和账号换成自己的）
  1. ssh-ferry setup work https://proxy.example.com:443
     （可输入用户名密码，也可直接粘贴管理员分发的 sf1: 密文或加 -f work.key）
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
  ssh-ferry list [NAME]             列出节点、密钥状态和编号，不带参数也可查看
  ssh-ferry status                  查看当前模式、代理和配置文件路径
  ssh-ferry use work                切换默认节点（也可直接 ssh-ferry work、编号或 -）
  ssh-ferry add NAME URL            新增节点（可选 --use 设为默认、-f FILE/--env 导入密钥）
  ssh-ferry setup NAME [URL]        交互配置节点和密钥（支持密码、sf1 密文或文件）并设为默认
  ssh-ferry set NAME [选项]         修改节点 URL、协议、SNI、跳板参数或别名
  ssh-ferry rename OLD NEW          修改节点名称，保留密钥和选择
  ssh-ferry rm NAME                 删除节点，必要时清空默认选择
  ssh-ferry key set NAME            隐藏输入账号和密码，支持文件、环境变量或 sf1 密钥
  ssh-ferry key copy SOURCE TARGET   复制凭据给一个或多个已保存节点
  ssh-ferry key gen NAME [NAME ...]  生成包含所选节点的单行 sf2 密文（加 -o work.key 写文件）
  ssh-ferry key clear NAME          清除本机凭据
  ssh-ferry import [FILE]           粘贴或导入代理密钥，也支持备份文件
  ssh-ferry export FILE             批量备份节点和凭据（默认加密）
  ssh-ferry check 10.20.0.8         强制测试代理隧道，默认端口 22
  ssh-ferry cache                   查看加密选路缓存统计
  ssh-ferry config [KEY [VALUE]]    查看或修改全局配置（mode、user-agent、超时、verbose 等）
  ssh-ferry version                 显示版本和平台

连接选项放在 HOST 前，如 ProxyCommand ssh-ferry --mode proxy %h %p
  --mode auto|direct|proxy          自动选路（默认）、仅直连、仅中转
  --protocol https|http2|http3|ferry|socks5|socks5h|ssh  中转传输，兼容 h2/h3
  --user-agent VALUE               仅本次 HTTP CONNECT 覆盖 User-Agent
  --cache safe|adaptive|off         默认 safe，可用 --no-cache 临时绕过
  -v, -vv, -vvv                    在 stderr 输出 1–3 级排障信息（兼容 --v/--vv/--vvv），不影响 SSH 数据

更多用法  ssh-ferry help key
其他主题  setup、nodes、set、export、import、config、check、cache、options`

const setupHelp = `ssh-ferry setup [选项] NAME [URL]
  ssh-ferry setup work https://proxy.example.com:443            交互输入用户名密码或直接粘贴 sf1 密文
  ssh-ferry setup work https://proxy.example.com:443 -f work.key 从管理员分发的密文文件导入并设为默认
  ssh-ferry setup work                                           已有节点，更新密钥并选为默认
  ssh-ferry setup jump ssh://user@jump.example.com               添加 SSH 跳板并选为默认

setup 是交互式便利命令：保存节点定义，引导导入 sf1: 密文或隐藏输入代理用户名和密码，
用本机主密钥加密保存，然后选为默认节点。SSH 跳板使用私钥或 SSH agent。
支持 -f/--file FILE、--env[=VAR]、--stdin、--user/--password-stdin、--code-file FILE。
只管理密钥而不切换默认节点请用 key；只维护节点属性请用 add 或 set。
用 --config FILE 指定配置文件，--server-name NAME 指定 TLS 验证名。
用 ssh-ferry status 确认当前代理和配置路径。`

const nodeHelp = `ssh-ferry list NAME [--json]  查看单个节点、TLS 名称与凭据状态
ssh-ferry list [--json]       列出节点、密钥状态和编号，* 为默认，- 为上一次选择
ssh-ferry status [--json]     查看生效配置、当前代理和密钥状态
ssh-ferry add [选项] NAME URL 添加或更新节点（可用 --use 设为默认，-f/--env 同时导入密钥）
ssh-ferry set [选项] NAME     单独修改已有节点的 URL、协议、SNI、跳板参数或名称
ssh-ferry setup NAME [URL]    交互配置密钥（支持密文、文件或密码）并选为默认节点
ssh-ferry rm NAME             删除节点；若为默认项则清空选择，不自动改选
ssh-ferry rename OLD NEW      修改名称，保留节点配置、密钥和选择
ssh-ferry use NAME | NUM | -  切换默认节点（也可直接运行 ssh-ferry NAME | NUMBER | -）

别名须精确匹配，不能使用纯数字、命令名或以 - 开头。
首次使用没有默认代理，请先添加并选择自己的节点。切换只修改保存的默认节点。
生效顺序为第三个参数、SSH_PROXY_SERVER、已保存的默认节点。

  ssh-ferry add work ferry://proxy.example.com:443
  ssh-ferry set work --protocol http3
  ssh-ferry set work --server-name gateway.example.com
  ssh-ferry use work
  ssh-ferry add --identity-file ~/.ssh/id_ed25519 jump ssh://user@jump.example.com
  ssh-ferry rm backup
  ssh-ferry rename office work

set 修改示例
  --url URL                    修改完整代理地址
  --protocol PROTO             只切换协议（同协议族内切换自动保留已有密钥）
  --server-name NAME           修改 TLS SNI（传 "" 可清除）
  --identity-file PATH         修改 SSH 跳板私钥（传 "" 可清除）
  --known-hosts PATH           修改 SSH known_hosts（传 "" 可清除）
  --require-auth=true|false    设置是否要求认证
  --name NEW                   同步修改节点名称

删除和改名按完整名称匹配，不接受编号。更改代理地址、TLS 身份或协议族会自动清除旧密钥。
支持 https://、http2://（兼容 h2://）、http3://（兼容 h3://）、ferry://、
socks5://、socks5h:// 和 ssh://。裸 HOST:PORT 使用 HTTPS。
SOCKS5 的 socks5 在本地解析目标，socks5h 交给代理解析，默认端口 1080。`

const keyHelp = `ssh-ferry key  管理代理凭据

本机管理
  ssh-ferry key set work                 隐藏粘贴 用户名:密码、sf1 密文或分别输入账号密码
  ssh-ferry key set work -f work.key     从 sf1 密钥、Base64 或账号文件导入
  ssh-ferry key set work --env           从 PROXY_AUTH 导入（--env=VAR 指定变量名）
  ssh-ferry key set work --stdin         从标准输入读取凭据
  ssh-ferry key copy work office home    用 work 的凭据覆盖两个目标节点，按各自身份重新加密
  ssh-ferry key clear work               清除保存的凭据，保留节点

为其他人生成包含代理节点的密钥
  ssh-ferry key gen work                 为接收方输入账号密码和独立口令，输出一行 sf2 密文
  ssh-ferry key gen work office home     多个同协议族的可信节点共用一次输入的账号
  ssh-ferry key gen work -o work.key     写入 0600 私有文件，已有文件需加 --force
  ssh-ferry key gen work office --saved  显式分发各节点已保存的账号
  ssh-ferry import                       接收方隐藏粘贴密文并输入口令
  ssh-ferry import work.key --use        导入单个节点并设为默认

签发不修改本机配置。请把至少 8 个字符的解锁口令与密文分开发送。
支持 -f FILE、--env、--stdin 或 --user USER 配合 --password-stdin。--code-file 读取私有口令文件。
list/status 显示 invalid 表示本地凭据校验失败。不要复制 config.json 中的密文。
兼容旧命令 key NAME、key NAME --clear、key --gen [NAME | URL]（生成仅含账号的 sf1 密钥）。`

const transferHelp = `ssh-ferry import [FILE] [--stdin] [--dry-run] [--use] [--code-file FILE | --password-stdin]
  ssh-ferry import                        隐藏粘贴一行 sf2 密文
  ssh-ferry import work.key --dry-run     预览将新增、更新或跳过的节点，不写文件
  ssh-ferry import work.key --use         导入单个节点并设为默认
  ssh-ferry import --stdin                用标准输入读取密文，另从终端读取口令
  ssh-ferry import proxies.json           导入批量备份

按端点身份合并，唯一匹配时保留本机别名。同名异址或匹配多个节点时报告冲突。
多节点不会自动切换默认项，导入后用 ssh-ferry use NAME 选择。
退出码 0 表示全部成功，1 表示未导入，2 表示有节点被跳过。
旧 sf1 文件用 ssh-ferry key set NAME -f FILE 或 ssh-ferry setup NAME URL -f FILE。

ssh-ferry export [选项] FILE   备份全部节点和凭据，分发指定节点请用 key gen
  默认加密，--password-stdin 从标准输入读取备份口令。已有文件需加 --force。
  --no-credentials 仅备份节点，--plain 写出未加密文件，含账号时务必妥善保管。
  不包含默认选择、缓存和主密钥。SSH 跳板仅备份路径，不含私钥。`

const configHelp = `ssh-ferry config [--config PATH] [KEY [VALUE | --reset]]

  ssh-ferry config                              查看当前全部全局配置
  ssh-ferry config user-agent "Example/1.0"     设置 HTTP CONNECT 的 User-Agent
  ssh-ferry config mode proxy                   设置默认模式（auto|direct|proxy）
  ssh-ferry config direct-timeout 300ms         设置自动直连预算
  ssh-ferry config connect-timeout 10s          设置建连、首包和 SSH 启动响应超时
  ssh-ferry config fallback-delay 200ms         设置 ferry 模式下 TLS 延迟
  ssh-ferry config idle-timeout 2m              设置会话无数据断开超时（默认 0s 关闭）
  ssh-ferry config preconnect false             关闭预连接
  ssh-ferry config cache-mode adaptive          设置路由缓存模式（safe|adaptive|off）
  ssh-ferry config direct-cidrs 100.64.0.0/10   设置额外允许直连的网段
  ssh-ferry config verbose 1                    设置默认调试级别（0..3 或 v/vv/vvv）
  ssh-ferry config KEY --reset                  恢复某项的默认配置

连接时传入 --user-agent / --mode / -v 等参数只覆盖当次连接，不会修改 config.json。`

const checkHelp = `ssh-ferry check [选项] HOST [PORT [代理]]   强制测试代理，默认端口 22
ssh-ferry --check [选项] HOST PORT [代理]  遵循当前选路策略

  ssh-ferry --check -v 10.20.0.8 22
  ssh-ferry --check -vv 10.20.0.8 22
  ssh-ferry check -vvv --protocol ferry 10.20.0.8 22 work
  ssh -o 'ProxyCommand=ssh-ferry -vv %h %p' alice@10.20.0.8

-v   输出选路决策、直连/代理结果、耗时及断连原因
-vv  增加配置摘要、DNS 解析过滤、预连接、TLS/ALPN 与 CONNECT/SOCKS5/SSH 阶段耗时
-vvv 增加逐候选地址拨号详情、缓存 banner 验证与转发流统计

--connect-timeout（默认 10s）分别限制建连和首包响应。OpenSSH 等待完整 SSH 版本行。
首个超时周期结束时，若版本交换后客户端最后发出的数据尚无回包，从发送时起等待一个完整周期。
期间任一方向有新流量即结束检查。耗时认证或启动时长时间静默可增大 --connect-timeout。
TCP/HTTP2/HTTP3/SSH 跳板约 25–30s 自动检测死连接；可选 --idle-timeout 限制无数据空闲超时；
建议同时在 ~/.ssh/config 中配置 ServerAliveInterval 15 与 ServerAliveCountMax 3。

via=direct 表示直连，via=https、h2、h3、socks5、socks5h 或 ssh 表示中转。
两种检查均绕过缓存，不登录目标。407 请检查代理密钥，502 请检查代理到目标的连通性。`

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
	case "key":
		text = keyHelp
	case "list", "status", "add", "set", "use", "rm", "rename", "nodes":
		text = nodeHelp
	case "export", "import", "backup":
		text = transferHelp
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
