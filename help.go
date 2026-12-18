package main

import (
	"fmt"
	"io"
)

const overview = `ssh-ferry · OpenSSH 自动直连与中转
用法  ssh-ferry [选项] HOST PORT [代理别名或 URL]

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
  ssh-ferry list                    列出节点、密钥状态和编号，不带参数也可查看
  ssh-ferry status                  查看当前模式、代理和配置文件路径
  ssh-ferry use work                切换默认节点（也可直接 ssh-ferry work、编号或 -）
  ssh-ferry add NAME URL            新增节点（可选 --use 设为默认、-f FILE/--env 导入密钥）
  ssh-ferry setup NAME [URL]        交互配置节点和密钥（支持密码、sf1 密文或文件）并设为默认
  ssh-ferry set NAME [选项]         修改节点 URL、协议、SNI、跳板参数或别名
  ssh-ferry rename OLD NEW          修改节点名称，保留密钥和选择
  ssh-ferry rm NAME                 删除节点，必要时清空默认选择
  ssh-ferry key NAME                本机配置/导入/更新节点密钥（支持粘贴 sf1 密文、-f、--env、--clear）
  ssh-ferry key --gen [NAME | URL]  为他人生成可分发 sf1 密文（加 -o work.key 导出文件）
  ssh-ferry export FILE             导出节点和密钥（默认加密，--no-credentials 可不含密钥）
  ssh-ferry import FILE             合并导入节点和密钥，不改变默认选择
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

const nodeHelp = `ssh-ferry list [--json]       列出节点、密钥状态和编号，* 为默认，- 为上一次选择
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

const keyHelp = `ssh-ferry key  统一管理本机密钥与为他人生成密钥

1. 为本机节点配置 / 导入 / 更新 / 清除密钥（不改默认节点）
  ssh-ferry key work                       隐藏输入：粘贴 sf1:... 密文或输入用户名+新密码
  ssh-ferry key work -f work.key           从密文文件（sf1:）、Base64 或 user:pass 文件导入
  ssh-ferry key work work.key              位置参数快捷导入文件
  ssh-ferry key work --env                 从 PROXY_AUTH 环境变量导入（--env=VAR 指定变量名）
  ssh-ferry key work --stdin               从标准输入读取密文（口令自动通过终端读取）
  ssh-ferry key work --user alice          指定用户名更新密码（自动化可加 --password-stdin）
  ssh-ferry key backup --from work         用 work 的账号密码为 backup 重新加密，覆盖 backup 的凭据
  ssh-ferry key work --clear               清除该节点保存的密钥，保留节点

2. 使用同一个命令为其他人生成可分发密钥（--gen / -g，纯本地无状态计算）
  ssh-ferry key --gen work                 输入被分发账号密码与口令，输出单行 sf1:... 密文供复制
  ssh-ferry key --gen work -o work.key     生成 0600 密文文件供分发（已有文件需加 --force）
  ssh-ferry key --gen work -f account.txt  从账号文件（user:pass / sf1: / Base64）生成
  ssh-ferry key --gen work --env           从环境变量生成
  ssh-ferry key --gen work --saved         显式复用本机该节点已保存的凭据生成
  ssh-ferry key --gen https://proxy.example.com:443 [--server-name NAME]  直接按地址生成

说明
  list/status 中 invalid 表示本地校验失败。不要复制 config.json 中的密文。
  --from 仅用于确认共用账号的可信节点，要求同一协议族。后续修改各自独立。
  --gen 默认要求输入要分发的原始用户名和密码，避免误发管理员本机凭据；需复用本机凭据请显式加 --saved。
  解锁/加密口令至少 8 个字符；自动化可配合 --code-file FILE（0600 私有文件）与 --password-stdin。
  接收者导入密文时无需知道原始用户名和密码，导入后转存为本机主密钥加密的凭据。
  旧的 auth 和 token 子命令已合并为 ssh-ferry key。`

const transferHelp = `ssh-ferry export [选项] FILE   导出节点定义和已保存凭据
ssh-ferry import [选项] FILE   合并导入节点定义和凭据

export
  默认用隐藏输入的口令加密（至少 8 个字符），非交互可加 --password-stdin。
  --no-credentials 只导出节点列表（不含凭据）；--plain 才会写出明文并警告。
  已有文件默认不覆盖，使用 --force 才覆盖。
  导出不包含默认选择、模式、缓存、本机主密钥；SSH 跳板只导出路径，不导出私钥。

import
  先完整解密并校验，再用本机密钥重新加密凭据；不会保存明文。
  按代理端点身份合并更新，节点名作为本地别名：
  已有同端点更新节点定义和凭据，保留已有名称；名称已被其他端点占用时跳过并报告。
  单节点 sf1: 密文文件请使用 ssh-ferry key NAME -f FILE 或 ssh-ferry setup NAME URL -f FILE。
  不会改变当前默认选择和上一次选择；明文导入成功后请删除原文件。

  ssh-ferry export proxies.json
  ssh-ferry export --no-credentials --plain nodes.json
  ssh-ferry import proxies.json
  ssh-ferry import --password-stdin proxies.json`

const configHelp = `ssh-ferry config [--config PATH] [KEY [VALUE | --reset]]

  ssh-ferry config                              查看当前全部全局配置
  ssh-ferry config user-agent "Example/1.0"     设置 HTTP CONNECT 的 User-Agent
  ssh-ferry config mode proxy                   设置默认模式（auto|direct|proxy）
  ssh-ferry config direct-timeout 300ms         设置自动直连预算
  ssh-ferry config connect-timeout 10s          设置建连及首包响应超时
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

连接防卡死保护：建连及隧道建立后首包响应受 --connect-timeout（默认 10s）保护；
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
