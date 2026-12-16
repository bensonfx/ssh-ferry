# ssh-ferry

给 OpenSSH 用的单文件 `ProxyCommand`。自动模式优先直连可达的内网目标，必要时经 HTTPS、HTTP/2、HTTP/3、SOCKS5 或 SSH 跳板转发。OpenSSH 继续负责目标服务器的主机密钥校验、登录和会话管理。

## 快速开始

### 1. 下载安装包

打开 [最新 Release](https://github.com/bensonfx/ssh-ferry/releases/latest)，下载对应的 `.tar.gz` 和同页的 `SHA256SUMS`。每个压缩包都有可执行文件 `ssh-ferry`、本指南和 `config.example.json`。已安装的用户也可以只下载同名的无后缀二进制。GitHub 自动生成的 Source code 是源码。

| 系统 | `uname -m` | 压缩包 |
| --- | --- | --- |
| macOS（Apple Silicon） | arm64 | `ssh-ferry-darwin-arm64.tar.gz` |
| macOS（Intel） | x86_64 | `ssh-ferry-darwin-amd64.tar.gz` |
| Debian / Ubuntu | x86_64 | `ssh-ferry-linux-amd64.tar.gz` |
| Debian / Ubuntu | aarch64 | `ssh-ferry-linux-arm64.tar.gz` |

在下载目录中执行。将第一行改成表中对应的文件名。Linux 上没有 `shasum` 时可将 `shasum -a 256` 换成 `sha256sum`。

```sh
pkg=ssh-ferry-darwin-arm64.tar.gz
awk -v file="$pkg" '$2 == file' SHA256SUMS | shasum -a 256 -c - &&
  tar -xzf "$pkg" &&
  cd "${pkg%.tar.gz}"
```

看到 `OK` 后，在解压出来的目录中安装。已经解压的用户也可以从这里开始。

```sh
mkdir -p "$HOME/.local/bin"
install -m 700 ./ssh-ferry "$HOME/.local/bin/ssh-ferry"
export PATH="$HOME/.local/bin:$PATH"
ssh-ferry help
```

要让后续终端也能找到命令，将上面的 `export` 加入 `~/.zshrc` 或 `~/.bashrc`。图形客户端可在 ProxyCommand 中使用可执行文件的绝对路径。程序使用系统信任库，运行时无需安装 Go、Python 或额外代理工具。

### 2. 选择代理并保存凭据

**从旧版本升级**　程序不再内置任何代理节点或默认地址。若之前依赖内置别名，请先向管理员核对地址。用 `ssh-ferry add NAME URL` 为原别名补齐地址，再用 `ssh-ferry NAME` 选择默认节点。保存的凭据只适用于原来的代理身份。旧 `PROXY_AUTH` 通过 `ssh-ferry auth import NAME --from-env` 转换后使用新凭据，连接时不再读取该环境变量。

首次使用时，把示例中的 `proxy.example.com:443` 换成管理员提供的实际地址。`work` 是本地自定义别名。

```sh
ssh-ferry setup work https://proxy.example.com:443
ssh-ferry status
```

按提示输入代理用户名和密码，输入隐藏，保存后无需手改 JSON。`setup` 成功后把该节点选为默认。自建代理可用 `ssh-ferry setup work ferry://proxy.example.com:443`。已有节点更新密码请用 `ssh-ferry auth set work`。管理员分发 token 时，先添加节点，再用 `ssh-ferry auth import work work.token` 导入令牌并选择节点。若已有旧 `PROXY_AUTH`，先确保节点存在，再执行 `ssh-ferry auth import work --from-env`，成功后执行 `unset PROXY_AUTH`。管理员参见[给其他人生成凭据](#给其他人生成凭据)。

### 3. 验证连接并配置 SSH

将 `10.20.0.8`、端口和用户名换成自己的。第一条测试自动选路，第二条强制测试代理，第三条实际登录。检查显示 `via=direct` 代表直连，`via=https`、`h2`、`h3`、`socks5`、`socks5h` 或 `ssh` 代表中转。

```sh
ssh-ferry --check 10.20.0.8 22
ssh-ferry check 10.20.0.8
ssh -o 'ProxyCommand=ssh-ferry %h %p' alice@10.20.0.8
```

将以下内容加入 `~/.ssh/config`，之后使用 `ssh office`。已有 Host 配置只需添加或替换对应的 ProxyCommand 行。保留 `%h` 和 `%p`，OpenSSH 会自动传入实际主机和端口。

```sshconfig
Host office
    HostName 10.20.0.8
    Port 22
    User alice
    ProxyCommand ssh-ferry %h %p
```

### 为不同主机指定代理

兼容旧的三参数写法。请先在本机配置同名节点，再将原来的 `ssh-proxy-wrapper` 换成 `ssh-ferry`。安装不会覆盖旧脚本。每个 Host 选择下面一行，选项都放在 `%h` 之前。

| 需求 | 写入 ~/.ssh/config 的一行 |
| --- | --- |
| 使用默认节点，跟随 `ssh-ferry work` 等切换操作 | `ProxyCommand ssh-ferry %h %p` |
| 保留自动选路，需要中转时固定用 work | `ProxyCommand ssh-ferry %h %p work` |
| 无论全局模式如何都优先直连，失败后用 work | `ProxyCommand ssh-ferry --mode auto %h %p work` |
| 强制经 work 中转 | `ProxyCommand ssh-ferry --mode proxy %h %p work` |
| 始终经当前默认节点中转 | `ProxyCommand ssh-ferry --mode proxy %h %p` |
| 仅直连，失败即停止 | `ProxyCommand ssh-ferry --mode direct %h %p` |
| 直接指定自建代理 | `ProxyCommand ssh-ferry %h %p ferry://proxy.example.com:443` |

第三个参数只指定代理节点，覆盖 `SSH_PROXY_SERVER` 和默认节点。是否允许直连由 `--mode`、`SSH_PROXY_MODE` 或配置文件决定，默认 `auto`。临时指定节点无需改配置，可用 `ssh -o 'ProxyCommand=ssh-ferry %h %p work' office`。

### 随时查看内置说明

```sh
ssh-ferry help             # 快速开始和可复制的 SSH 配置
ssh-ferry help setup       # 交互设置节点和凭据
ssh-ferry help token       # 为其他人或设备生成可分发凭据
ssh-ferry help auth        # 导入、更新或删除节点凭据
ssh-ferry help list        # 管理节点、切换默认和选择协议
ssh-ferry help export      # 加密导出和合并导入节点
ssh-ferry help config      # 设置 User-Agent
ssh-ferry help check       # 连通性和故障排查
ssh-ferry help cache       # 缓存策略、清理和密钥轮换
ssh-ferry help options     # 连接选项和默认值
```

## 常用命令

```sh
ssh-ferry                          # 列出节点和编号
ssh-ferry work                     # 按别名切换默认节点
ssh-ferry 2                        # 选择当前列表中的第 2 项
ssh-ferry -                        # 切回上一个节点
ssh-ferry status                   # 查看当前模式、有效代理和配置路径
ssh-ferry add work https://proxy.example.com:443   # 只新增或更新节点
ssh-ferry auth set work            # 隐藏输入并更新节点凭据
ssh-ferry auth import work --from-env   # 导入旧 PROXY_AUTH，成功后执行 unset PROXY_AUTH
ssh-ferry token --proxy work --output work.token    # 为其他人生成 token 文件
ssh-ferry check 10.20.0.8          # 强制通过当前代理建立到目标 22 端口的隧道
ssh-ferry rm backup                # 删除节点；必要时清空默认选择
ssh-ferry rename backup bak        # 修改节点名称，保留凭据和选择
ssh-ferry export proxies.json      # 导出节点和已保存凭据（默认加密）
ssh-ferry import proxies.json      # 合并导入节点和凭据，不改变当前默认
ssh-ferry config user-agent        # 查看 HTTP CONNECT 的 User-Agent
```

不带参数等同于 `ssh-ferry list`。首次使用列表为空。没有配置代理时，自动模式仍可直连允许的内网目标。需要中转时会提示先配置代理，不会向任何预设地址发送请求。`*` 标记默认节点，`-` 标记上一次选择，箭头标记当前生效节点。强制直连时无生效代理。节点名称按完整名称精确匹配。列表按名称排序，增删节点后编号可能变化，脚本中建议使用完整别名。`list` 只显示每个节点是否已保存凭据；`list --json` 和 `status --json` 适合脚本读取，不会输出密码、密文或发起网络连接。

`add` 只保存节点，不改变凭据和默认选择；`setup` 成功后选中该节点；`auth` 命令只更新凭据、不切换默认。`status` 中的 Default 显示保存的选择，Effective 显示未指定第三个参数时的实际代理和来源。Credential 仅显示凭据状态，不验证密码。配置中的默认节点不存在时，连接会报错，可用 `ssh-ferry list` 重新选择。切换会影响后续未指定第三个参数的连接。已建立的 SSH 会话保持原路径。`SSH_PROXY_SERVER` 会覆盖已保存的默认值，`ssh-ferry status` 可以检查实际生效的设置。

## 选择连接方式

```text
ssh-ferry [选项] HOST PORT [中转别名 | HOST:PORT | URL]
```

| 模式 | 行为 |
| --- | --- |
| `--mode auto` | 默认。解析目标，只直连 RFC 1918、IPv6 ULA、回环或额外允许的网段。公网、解析失败或内网建连失败时使用中转。 |
| `--mode direct` | 强制直连，不使用中转。 |
| `--mode proxy` | 强制中转。HTTP 代理和 `socks5h` 传递目标主机名，`socks5` 在本地解析目标。 |

自动模式将目标解析和多个地址的 TCP 尝试限制在同一个 150 ms 预算内。首个成功的套接字直接承载 SSH 数据。自动模式下，localhost 和已解析到回环的目标只会尝试回环连接。明确指定 `proxy` 时，HTTP 代理和 `socks5h` 由中转端解释目标地址；`socks5` 仍在本机解析目标，需要远端 DNS 时请使用 `socks5h` 或 HTTP 代理。

自动直连和 HTTP 代理握手采用 Happy Eyeballs 式调度。解析结果去重后，从首选地址族开始交替尝试 IPv6 和 IPv4，保留同族内的原顺序。下一次尝试最多等 100 ms，失败则立即补位，每种传输最多并发 4 个地址。`ferry://` 的 QUIC 和 TCP/TLS 共用一次代理地址解析。

默认开启代理预连接。未命中选路缓存时，非回环目标解析完成且剩余直连预算超过 75 ms 时，如果进入最后 75 ms 仍未连上，就提前与 HTTP 代理握手。直连成功会关闭预连接。代理可能看到客户端 IP 和握手时间，只有直连失败才会发送目标和认证。使用 `--preconnect=false` 或在 JSON 设置 `"preconnect": false` 可关闭。强制直连、SSH 跳板和 SOCKS5 不做预连接。

确定始终需要中转的主机可以设置 `ProxyCommand ssh-ferry --mode proxy %h %p`，省去本地解析和直连尝试。慢速 VPN 或 DNS 需要更多时间时，使用 `--direct-timeout 800ms` 增加预算。

TCP 成功只能说明端口可达。不同网络可能复用相同的内网地址，请保留 OpenSSH 主机密钥校验。已开始转发的会话不会自动重连或换路。

| 中转参数 | 传输 |
| --- | --- |
| 省略或本地别名 | 省略时读取环境变量或已选节点。别名须先在本机设置。 |
| `proxy.example.com:443` 或 `https://proxy.example.com` | TLS 上的 HTTP/1.1 CONNECT |
| `http2://proxy.example.com`（兼容 `h2://`） | 要求 ALPN 协商 HTTP/2 |
| `http3://proxy.example.com`（兼容 `h3://`） | QUIC 上的 HTTP/3 CONNECT，要求中转支持 UDP 和 CONNECT |
| `ferry://proxy.example.com` | 先尝试 QUIC 握手，200 ms 后加入 TCP/TLS 竞速。TLS 可协商 h2 或 HTTP/1.1。 |
| `socks5://proxy.example.com` | SOCKS5，本地解析目标域名，默认端口 1080 |
| `socks5h://proxy.example.com` | SOCKS5，把目标域名交给代理解析，默认端口 1080 |
| `ssh://user@jump.example.com:22` | SSH 跳板的 `direct-tcpip` 通道 |

推荐使用 `http2://`、`http3://` 作为标准写法；旧的 `h2://`、`h3://` 继续兼容读取和执行。通过 `add`、`setup` 保存节点时会统一写成标准写法，普通连接和查询不会改写已有配置。`--protocol` 和 `SSH_PROXY_PROTOCOL` 同时接受 `http2`/`http3` 与旧短名 `h2`/`h3`，诊断仍显示 `via=h2`、`via=h3`。HTTP/2、HTTP/3 和 HTTP/1.1 使用相同的代理凭据；SOCKS5 使用独立的凭据身份。

`--mode auto` 选择是否直连，`--protocol ferry` 选择中转传输，二者独立。传输竞速仅在握手阶段发生。只有获胜者发送认证和 CONNECT，证书验证失败、407 或其他 CONNECT 错误不会触发第二次 CONNECT。SSH 跳板必须使用 `ssh://` 地址，SOCKS5 必须明确写成 `socks5://` 或 `socks5h://`。SOCKS5 使用 RFC 1929 用户名/密码认证，认证失败或目标拒绝不会重试到其他协议。

```sh
ssh-ferry --check --debug 10.20.0.8 22 work
ssh-ferry --check --mode proxy --protocol http3 10.20.0.8 22 work
ssh-ferry --check --mode direct 10.20.0.8 22
```

### 设置 HTTP CONNECT 的 User-Agent

HTTP/1.1、HTTP/2 和 HTTP/3 默认发送 `ssh-ferry/<版本> (<系统>; <架构>)`。版本和平台取自当前二进制。直连和 SSH 跳板不发送这个请求头。

```sh
ssh-ferry config user-agent                         # 查看当前值
ssh-ferry config user-agent 'Example/1.0 (Desktop)' # 保存到 config.json
ssh-ferry check --user-agent 'Example/2.0' host.example.com 22  # 仅本次覆盖
ssh-ferry config user-agent --reset                 # 删除 user_agent，恢复动态默认值
```

`--user-agent` 放在目标地址前，优先于配置文件顶层的 `user_agent`。填写完整的请求头值，不含 `User-Agent:` 前缀。配置项为空或缺省时使用动态默认值。管理命令支持 `--config PATH` 指定配置文件。

### 如何确认代理支持哪种协议

`ferry://` 适用于提供 HTTP CONNECT 的 TLS 代理。客户端先尝试 QUIC 和 HTTP/3，必要时通过 TCP 上的 TLS 和 ALPN 协商 HTTP/2 或 HTTP/1.1。协议取决于服务端监听、网络可达性和握手协商。请求头无法开启服务端没有提供的协议。SSH 跳板要明确写成 `ssh://`，不会自动试探 SSH 或 SOCKS。

```sh
ssh-ferry setup office ferry://proxy.example.com:443
ssh-ferry check 10.20.0.8
ssh-ferry check --debug 10.20.0.8 2222 office
```

`check` 总是经过代理，默认目标端口为 22。显示 `tunnel ready` 说明已为该目标成功建立隧道。`via=h3`、`via=h2`、`via=https` 分别表示本次使用了 HTTP/3、HTTP/2、TLS 上的 HTTP/1.1。这个结果只说明本次成功的路径。要验证某一种传输可单独运行 `ssh-ferry check --protocol http3 10.20.0.8 22 office`。指定 `--protocol ferry` 也能临时让已有 HTTPS 节点自动协商。

`via=socks5`、`via=socks5h` 表示经 SOCKS5 中转，两种写法只影响目标域名在哪里解析。`socks5` 会向本地解析器查询目标，再由代理连接该 IP；`socks5h` 把域名发给代理。自动模式为了判断能否直连会先解析目标；需要避免本地 DNS 查询时使用 `--mode proxy` 和 `socks5h`。SOCKS5 不发送 HTTP CONNECT，也不使用 User-Agent。

HTTP 握手成功后，中转还需允许 CONNECT、通过代理认证并能访问目标。若已协商 h3 但代理返回 405，程序会指出 h3 上的 CONNECT 被拒绝。此时可单独检查 `--protocol https`。407 表示需要核对代理认证，502 通常表示代理无法连接目标。代理端记录日志时请隐藏 `Proxy-Authorization`，其中的 Basic 认证值可还原出密码。

`--check` 则遵循当前路由策略，实际建立并关闭 TCP 连接或隧道。使用 SSH 跳板时会认证跳板，不登录最终目标。诊断信息写入 stderr。正常转发时 stdout 只包含隧道数据。

## 中转认证

HTTPS、HTTP/2、HTTP/3 继续使用 TLS 保护下的 Basic 代理认证。SOCKS5 使用 RFC 1929 用户名/密码认证，复用同一套加密保存的 `username:password` 凭据。加密包在客户端解密。代理必须能验证原有账号密码。不要在 URL、命令行参数、JSON 配置或仓库中存放密码。SOCKS5 的用户名和密码需为 1–255 字节，且不能通过 URL 传递。

### 给其他人生成凭据

以 `work` 为例。将示例代理地址换成实际地址。请为每位使用者准备独立的代理账号，便于日后单独停用。下列命令只在本地处理已有账号，不会在代理端创建账号。

1. 管理员先为节点保存凭据（例如 `ssh-ferry auth set --user alice work`），再运行 `ssh-ferry token --proxy work`；需要文件时加上 `--output work.token`。`token` 优先复用节点已保存的凭据，没有保存凭据时会隐藏输入代理用户名和密码。随后输入并确认一条独立口令，至少 8 个字符。输入均不回显。
2. 将节点名、代理地址、token 文件和口令通过分开的可信渠道交给使用者。`work.token` 权限为 `0600`，内容只有一行 `sf1:…` 密文；口令不要和文件放在同一消息或目录。已有文件默认拒绝覆盖，使用 `--force` 才覆盖。自动化可用 `--code-file FILE`，口令文件同样应为 `0600`。
3. 使用者已有节点时执行 `ssh-ferry auth import work work.token`，按提示输入一次口令；成功后凭据会转存为本机加密凭据，不保留解锁记录。没有节点时先执行 `ssh-ferry add work https://proxy.example.com:443`，再导入 token，最后用 `ssh-ferry work` 选为默认。
4. 使用者在 OpenSSH 中配置 `ProxyCommand ssh-ferry %h %p`。如果已有第三个代理参数，它会覆盖本地默认节点。

生成命令只在本地计算，不连接代理、不保存用户名、密码或口令，也不改变管理员的默认节点。默认输出到标准输出；`--output FILE` 写出同内容的一行密文。旧环境中的凭据请先用 `ssh-ferry auth import work --from-env` 转换，再生成 token。别忘了每位接收者分别分配代理账号。

使用自建代理时，双方应输入相同的代理地址、端口和 TLS 验证名称。协议可以在同一节点的 HTTPS、HTTP/2 和 HTTP/3 之间切换；SOCKS5 使用独立的凭据身份，不在 HTTP 与 SOCKS5 之间自动沿用，`socks5` 与 `socks5h` 之间可共享。

`sf1:` 使用 Argon2id（64 MiB、3 轮、并行度 4、随机 16 字节盐）从口令派生密钥，使用 AES-256-GCM 和随机 nonce 加密用户名及密码，并绑定代理地址、端口和 TLS 验证名称。导入时只需要输入一次口令，不交换公私钥。更换凭据后重新执行 `auth set`、`auth import` 或 `setup` 即可；旧 token 文件需要重新生成并导入。

**保护范围**　仅泄露密文时仍需口令；同时泄露 token 文件和口令的人可以还原原始代理密码，已授权的使用者也有能力提取原密码。token 没有服务端到期或撤销能力。如需撤销，须在代理端停用账号或修改密码。不要给其他人分发自己的管理员凭据。

### 管理代理

```sh
ssh-ferry setup office ferry://proxy.example.com:443
ssh-ferry setup office
ssh-ferry add backup https://backup.example.com:443
ssh-ferry list
ssh-ferry backup
ssh-ferry auth set --user alice backup
ssh-ferry add --identity-file ~/.ssh/id_ed25519 jump ssh://user@jump.example.com
```

- `setup NAME [URL]` 交互创建或更新节点，隐藏输入代理用户名和密码，用本机密钥加密保存，然后选为默认节点。已有节点可以省略 URL，只更新凭据并选中。SSH 跳板使用私钥或 SSH agent。token 接收者请先 `add` 再 `auth import`；自动化请使用 `add` + `auth set/import` + `ssh-ferry NAME`。
- `add NAME URL` 只新增或更新节点，不修改凭据和默认选择。新别名只允许字母、数字、点、下划线和短横线，不能用纯数字、命令名或以短横线开头。相同代理身份更新时保留已有凭据；地址、协议族或 TLS 身份变化会清除旧凭据。`setup` 选为默认，`auth set/import` 只改凭据。旧的 `proxy set`、`proxy use`、`proxy list`、`setup --name`、`setup --token-stdin`、`auth token` 等入口已移除。
- `rm NAME` 按完整名称删除节点及其配置中的凭据。若它正是默认或上一次选择，会清空对应引用，不会自动选择其他节点。旧版独立凭据文件不再新建，删除节点时不会自动删除这些只读兼容文件。
- `rename OLD NEW` 修改节点名称，保留节点配置、凭据和默认/上一次选择引用。新名称不能已存在、为纯数字或命令名。
- `export FILE` 导出节点定义和已保存凭据。默认用隐藏输入的口令加密（至少 8 个字符），可用 `--password-stdin` 供自动化使用；`--plain` 才会写出明文并给出警告。已有文件默认不覆盖，使用 `--force` 才覆盖。导出不会写入默认选择、模式、缓存或本机主密钥；SSH 跳板只导出路径，不导出私钥。导出文件不会覆盖 `config.json`。
- `import FILE` 先完整解密并校验，再按代理端点身份合并更新节点，并用本机密钥重新加密凭据。已有同端点时更新节点定义和凭据并保留已有名称；新节点使用导出中的名称；名称已被其他端点占用时跳过并报告。导入无凭据时保留已有凭据；新节点没有凭据则保存为无凭据状态。同一文件内的重复端点会合并；冲突或非法条目跳过并报告，其余条目一次原子写入。不会保存明文，也不会改变默认或上一次选择；不再需要 `--replace`。明文导入文件成功后请立即删除。
- TLS 使用系统信任库。显式设置 `SSL_CERT_FILE` 时会使用该 PEM 文件中的 CA。通过 IP 访问使用域名证书的代理时，双方可先执行 `ssh-ferry add --server-name proxy.example.com office https://192.0.2.10:443` 或 `ssh-ferry setup --server-name proxy.example.com office https://192.0.2.10:443`，再用 `office` 生成或导入凭据。证书必须匹配，程序没有关闭校验的选项。
- SSH 跳板使用 `SSH_AUTH_SOCK`，或通过 `--identity-file` 指定未加密私钥。加密私钥请先加入 SSH Agent。跳板主机密钥默认从 `~/.ssh/known_hosts` 验证，可通过 `--known-hosts` 覆盖。目标主机继续由 OpenSSH 验证。

### 其他认证方式

| 用途 | 命令 |
| --- | --- |
| 给节点保存或更新用户名密码 | `ssh-ferry auth set [--user USER] [--password-stdin] work` |
| 从旧 `PROXY_AUTH` 转换 | `ssh-ferry auth import work --from-env`，成功后 `unset PROXY_AUTH` |
| 从 token 文件导入 | `ssh-ferry auth import work work.token` |
| 从标准输入导入 token | `ssh-ferry auth import work --token-stdin` |
| 从旧 Base64 文件导入 | `ssh-ferry auth import work legacy.txt`（文件内容为 Base64） |
| 删除节点保存的凭据 | `ssh-ferry auth remove work` |
| 给其他人分发单个节点凭据 | `ssh-ferry token --proxy work --output work.token` |

**凭据模型**　每个节点最多保存一份本机加密凭据，写入 `config.json` 的节点字段，由本机主密钥加密。普通连接只读取节点保存的凭据；不再读取运行时 `PROXY_AUTH`，不再使用全局配置凭据。`auth set`、`auth import` 和 `setup` 只更新指定节点；需要新建节点时先 `add`，或直接用 `setup`。

**旧入口与迁移**　`PROXY_AUTH` 只通过 `ssh-ferry auth import NAME --from-env` 导入，兼容旧的 Base64 和 `sf1:` 密文；导入成功后连接不再读取该环境变量。旧的 `auth upgrade`、`auth unlock`、`auth lock`、`auth list` 和 `setup --from-env/--token-stdin` 已移除。已有本机加密凭据（`sfl1:`）和旧独立凭据文件继续只读兼容，不再生成新的独立凭据文件。节点配置中直接保存的旧 Base64 或 `sf1:` 不再用于连接，需先用 `auth import NAME --from-env` 或对应的 token 文件转换；`list`/`status` 会显示凭据状态。

**存储**　节点和执行配置在 `~/.config/ssh-ferry/config.json`，本机主密钥在 `~/.local/share/ssh-ferry/master.key`，两者的私有文件权限为 `0600`。token 导入后只保存本机加密凭据，不再保留解锁记录。`XDG_CONFIG_HOME`、`XDG_DATA_HOME` 可更改对应根目录；`SSH_FERRY_KEY_FILE` 可指定主密钥文件。避免将主密钥和配置文件一起同步。已有旧版配置目录时会兼容读取其中的 `ssh-proxy-wrapper/config.json`。

**自动化**　生成 token 可用 `ssh-ferry token --proxy work --output work.token --code-file FILE`；已有节点凭据会被复用，否则配合 `--user` 和 `--password-stdin`。接收方使用 `ssh-ferry add` + `ssh-ferry auth import NAME FILE --code-file FILE`（或 `auth import --token-stdin`），再用 `ssh-ferry NAME` 选择节点。口令文件应为 `0600` 的单行文件，口令与密文分开交付。普通 ProxyCommand 连接不会从 SSH 数据流读取任何输入。

## 自动选路缓存

默认使用 `safe`。仅在自动模式下，对解析出允许直连的非回环地址的目标生效。强制模式、`check` 和 `--check` 都不读写路由记录。缓存不会跳过 DNS、地址策略、TLS 验证或 OpenSSH 主机密钥校验。

| 模式 | 直连与中转 |
| --- | --- |
| `safe` | 保留完整直连预算。上次直连成功时推迟代理握手至直连失败。两分钟内连续三次直连失败且中转收到 SSH 版本行后，允许立即预连接代理。 |
| `adaptive` | 命中上述中转偏好时，把解析后的剩余直连时间限制在 50 ms 内。慢速内网可能提前走中转，代理届时会收到目标地址。 |
| `off` | 完全绕过缓存，按原有时序连接。 |

`--preconnect=false` 始终禁止预连接。预连接只握手，不发送凭据或目标。缓存仅观察服务端 SSH 版本行，不读取登录结果。版本行证明服务端有响应，身份仍由 OpenSSH 验证。转发开始后不会自动重连。

```sh
ssh-ferry --cache adaptive HOST PORT
ssh-ferry --no-cache HOST PORT
ssh-ferry cache                         # 仅显示统计
ssh-ferry cache prune                   # 清理过期和超限记录
ssh-ferry cache clear HOST PORT         # 所有网络下的该目标
ssh-ferry cache clear HOST              # 该主机所有端口
ssh-ferry cache clear                   # 清空记录
ssh-ferry cache reset                   # 清空并轮换缓存密钥，不影响代理凭据
```

清除时使用 OpenSSH 传入的实际主机名或 IP（`%h`），端口为 `%p`。命令行 `--cache` 优先于 `SSH_FERRY_CACHE` 和 JSON 的 `cache.mode`。另可配置 `cache.direct_ttl`（默认 15m）、`cache.proxy_ttl`（5m）和 `cache.max_entries`（1–256，默认 256）。

- 同一主机、端口、网络只保留一条。网络指纹取自本机活动接口、地址和 IPv4 网关。无法识别时跳过缓存。不同网络可能有相同特征，指纹不作为安全边界。DNS 地址集、代理端点、协议或直连网段变化后旧偏好不再命中。
- 普通命中不延长验证时间，初次采样后每十次重新完整探测。每次记录连接时清理过期项，每个目标最多保留三个网络，再按最近使用时间淘汰。文件上限 128 KiB。锁冲突、读超时或权限异常时跳过缓存，损坏的密文在下次成功记录时重建。
- 使用独立随机密钥和 HKDF-SHA256 派生 HMAC 索引与 AES-256-GCM 加密密钥。缓存只保存摘要、路径和统计，不存主机明文、DNS 原始结果或凭据。能同时读取密钥及文件的本机用户仍能解密。
- 密钥位于 `~/.config/ssh-ferry/cache.key`，支持 `XDG_CONFIG_HOME`。数据位于系统缓存目录的 `ssh-ferry/routes.enc`（macOS 通常是 `~/Library/Caches`，Linux 通常是 `~/.cache`），可用 `XDG_CACHE_HOME` 覆盖。文件权限为 0600。

## 高级配置

[config.example.json](config.example.json) 列出了可选设置。参数优先级为命令行、环境变量、JSON、内置默认值。没有配置文件时可以直接运行。所有选项放在位置参数之前。

| CLI | 环境变量 | 默认值或用途 |
| --- | --- | --- |
| `--config` | `SSH_PROXY_CONFIG` | 指定配置文件路径 |
| `--mode` | `SSH_PROXY_MODE` | `auto`、`direct`、`proxy` |
| 第三个位置参数 | `SSH_PROXY_SERVER` | 已设置的默认节点，无内置地址 |
| `--protocol` | `SSH_PROXY_PROTOCOL` | 覆盖节点的传输协议 |
| `--direct-timeout` | `SSH_PROXY_TIMEOUT` | `150ms`，也接受 `0.15` 秒 |
| `--connect-timeout` | `SSH_PROXY_CONNECT_TIMEOUT` | `10s`，限制强制直连或中转建连，不限制已建立的会话 |
| `--preconnect` | JSON 的 `preconnect` | `true`，自动模式允许提前握手 |
| `--fallback-delay` | `SSH_PROXY_FALLBACK_DELAY` | `200ms` |
| `--cache` | `SSH_FERRY_CACHE` | `safe`、`adaptive`、`off`，单次绕过用 `--no-cache` |
| `--debug` | `SSH_PROXY_DEBUG` | 默认关闭，设为 `1` 打开 |
| JSON 的 `direct_cidrs` | `SSH_PROXY_DIRECT_CIDRS` | 额外允许直连的网段，以逗号分隔，例如 `100.64.0.0/10` |

## 从源码编译、测试与发布

在[源码仓库](https://github.com/bensonfx/ssh-ferry)中使用 Go 1.26 或更新版本、Bash 和 Make。运行 `./make.bash` 生成本机可执行文件 `ssh-ferry` 和兼容链接 `ssh-proxy-wrapper`。

```sh
./make.bash test
./make.bash race
./make.bash openssh-test
./make.bash bench
./make.bash release
(cd dist && shasum -a 256 -c SHA256SUMS)
```

脚本和 CI 共用 Makefile 中的构建参数。默认版本为 `dev`，可通过 `VERSION=v0.2.0 ./make.bash release` 指定版本。发布构建启用 `CGO_ENABLED=0`、`-trimpath`、`-buildvcs=false` 和链接选项 `-s -w`。四个平台的二进制、压缩包、指南、示例配置和校验清单都写入 `dist/`。脚本不会创建标签或上传文件。

常规测试使用本地回环服务、临时证书和临时密钥。`make openssh-test` 额外调用系统 OpenSSH 客户端和本地测试服务。`make bench` 比较回环建连耗时，实际线路的协议选择应结合端到端测试。

[GitHub Actions](https://github.com/bensonfx/ssh-ferry/blob/main/.github/workflows/ci.yml) 在推送分支、PR 和手动触发时执行 macOS、Ubuntu 测试及四平台构建。推送 `v1.2.3` 形式的版本标签，验证通过后会自动创建 GitHub Release，附上四个二进制、四个使用指南压缩包、README、示例配置和 `SHA256SUMS`。带后缀的标签如 `v1.2.3-rc.1` 发布为预发行版。工作流只发布到 GitHub，不登录或更新任何服务器。
