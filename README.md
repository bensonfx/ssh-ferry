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

**从旧版本升级**　程序不再内置任何代理节点或默认地址。若之前依赖内置别名，请先向管理员核对地址。用 `ssh-ferry add NAME URL` 为原别名补齐地址，再用 `ssh-ferry NAME` 选择默认节点。保存的凭据只适用于原来的代理身份。

首次使用时，把示例中的 `proxy.example.com:443` 换成管理员提供的实际地址。`work` 是本地自定义别名。

```sh
ssh-ferry setup work https://proxy.example.com:443
ssh-ferry status
```

按提示选择管理员提供的节点，粘贴凭据并输入解锁口令。输入隐藏，保存后无需手改 JSON。自建代理可用 `ssh-ferry setup work ferry://proxy.example.com:443`。已有旧环境变量可用 `ssh-ferry setup --from-env work https://proxy.example.com:443`，把 `work` 换成对应节点，成功后执行 `unset PROXY_AUTH`。管理员参见[给其他人生成凭据](#给其他人生成凭据)。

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
ssh-ferry help setup       # 设置节点、导入旧凭据
ssh-ferry help token       # 为其他人生成凭据，不保存账号密码
ssh-ferry help auth        # 管理本机凭据和迁移旧格式
ssh-ferry help proxy       # 管理节点、选择协议
ssh-ferry help check       # 连通性和故障排查
ssh-ferry help cache       # 缓存策略、清理和密钥轮换
ssh-ferry help options     # 连接选项和默认值
```

## 常用命令

```sh
ssh-ferry                          # 列出节点和编号
ssh-ferry work                     # 按别名切换默认节点
ssh-ferry proxy switch work        # 完整写法
ssh-ferry 2                        # 选择当前列表中的第 2 项
ssh-ferry -                        # 切回上一个节点
ssh-ferry status                   # 查看当前模式、有效代理和配置路径
ssh-ferry check 10.20.0.8          # 强制通过当前代理建立到目标 22 端口的隧道
ssh-ferry rm backup                # 删除节点；必要时清空默认选择
ssh-ferry rename backup bak        # 修改节点名称，保留凭据和选择
ssh-ferry export proxies.json      # 导出节点和已保存凭据（默认加密）
ssh-ferry import proxies.json      # 导入节点和凭据，不改变当前默认
```

不带参数等同于 `ssh-ferry list`。首次使用列表为空。没有配置代理时，自动模式仍可直连允许的内网目标。需要中转时会提示先配置代理，不会向任何预设地址发送请求。`*` 标记默认节点，`-` 标记上一次选择，箭头标记当前生效节点。强制直连时无生效代理。节点名称按完整名称精确匹配。列表按名称排序，增删节点后编号可能变化，脚本中建议使用完整别名。`list --json` 和 `status --json` 适合脚本读取，不会输出代理凭据或发起网络连接。

`status` 中的 Default 显示保存的选择，Effective 显示未指定第三个参数时的实际代理和来源。Credential 仅显示凭据类型和来源，不验证密码。配置中的默认节点不存在时，连接会报错，可用 `ssh-ferry list` 重新选择。切换会影响后续未指定第三个参数的连接。已建立的 SSH 会话保持原路径。`SSH_PROXY_SERVER` 会覆盖已保存的默认值，`ssh-ferry status` 可以检查实际生效的设置。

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
ssh-ferry proxy user-agent                         # 查看当前值
ssh-ferry proxy user-agent 'Example/1.0 (Desktop)' # 保存到 config.json
ssh-ferry check --user-agent 'Example/2.0' host.example.com 22  # 仅本次覆盖
ssh-ferry proxy user-agent --reset                 # 删除 user_agent，恢复动态默认值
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

1. 管理员运行 `ssh-ferry token --proxy https://proxy.example.com:443`。按提示输入代理用户名、密码，再输入并确认一条独立的解锁口令。输入均不回显。若已有旧的 `PROXY_AUTH`，也可以使用 `ssh-ferry token --from-env https://proxy.example.com:443`。
2. 将输出的 `sf1:…` 密文和代理地址交给使用者。通过另一条可信渠道告知解锁口令。请使用密码管理器生成独立的随机口令，至少 12 个字符。
3. 使用者执行 `ssh-ferry setup work https://proxy.example.com:443`，粘贴密文，再输入解锁口令。两次输入都隐藏。验证成功后自动保存默认节点、密文和本机解锁记录。无需导出环境变量或手工修改 JSON。
4. 使用者在 OpenSSH 中配置 `ProxyCommand ssh-ferry %h %p`。如果已有第三个代理参数，它会覆盖本地默认节点。

生成命令只在本地计算并将一行密文写入标准输出，不连接代理、不保存用户名、密码或解锁密钥，也不改变管理员的默认节点。直接运行 `ssh-ferry token` 会使用当前生效的代理。兼容 `ssh-ferry token alice work`，这种写法会在命令历史中留下用户名。为自己保存账号请用 `auth set`。接收方用 `setup` 配置后，由接收方机器保存密文和解锁记录。

使用自建代理时，双方应输入相同的代理地址、端口和 TLS 验证名称。比如管理员运行 `ssh-ferry token alice proxy.example.com:443`，接收方运行 `ssh-ferry setup office ferry://proxy.example.com:443`。协议可以在同一节点的 HTTPS、HTTP/2 和 HTTP/3 之间切换；SOCKS5 使用独立的凭据身份，不在 HTTP 与 SOCKS5 之间自动沿用，`socks5` 与 `socks5h` 之间可共享。

`sf1:` 使用 Argon2id（64 MiB、3 轮、并行度 4、随机 16 字节盐）从解锁口令派生密钥，使用 AES-256-GCM 和随机 nonce 加密用户名及密码，并绑定代理地址、端口和 TLS 验证名称。新安装只需要解锁一次，不交换公私钥。更换凭据后重新执行 `setup` 即可。

**保护范围**　仅泄露密文时仍需解锁口令。能读取密文和本机解锁记录的人可以还原 Basic 凭据，已授权的使用者也有能力提取原密码。密文没有服务端到期或撤销能力。如需撤销，须在代理端停用账号或修改密码。不要给其他人分发自己的管理员凭据。

### 管理代理

```sh
ssh-ferry setup
ssh-ferry setup office ferry://proxy.example.com:443
ssh-ferry add backup https://backup.example.com:443
ssh-ferry list
ssh-ferry backup
ssh-ferry add --identity-file ~/.ssh/id_ed25519 jump ssh://user@jump.example.com
```

- `setup` 会列出可用节点，直接回车选择保存的默认项（未配置时请输入代理地址）。临时的 `SSH_PROXY_SERVER` 不会替换这个保存目标。也可以输入编号、别名、`HOST:PORT` 或 URL。已有凭据时回车可保留。粘贴旧 Base64 凭据会先在本机加密再保存。
- `add NAME URL` 新增或更新节点，保留当前默认选择。新别名只允许字母、数字、点、下划线和短横线，不能用纯数字、命令名或以短横线开头。`setup NAME URL` 同时设置凭据并选为默认。旧写法 `proxy set`、`proxy use`、`proxy list`、`setup --name` 和 `auth token --user` 仍然可用。
- `rm NAME` 按完整名称删除节点及节点内嵌凭据。若它正是默认或上一次选择，会清空对应引用，不会自动选择其他节点；独立保存的 `auth` 凭据文件不自动删除。
- `rename OLD NEW` 修改节点名称，保留节点配置、凭据和默认/上一次选择引用。新名称不能已存在、为纯数字或命令名。
- `export FILE` 导出节点定义和已保存凭据。默认用隐藏输入的密码加密（至少 12 个字符），可用 `--password-stdin` 供自动化使用；`--plain` 才会写出明文并给出警告。已有文件默认不覆盖，使用 `--force` 才覆盖。导出不会写入默认选择、模式、缓存、本机主密钥、解锁记录或环境变量中的 `PROXY_AUTH`，SSH 跳板只导出路径而不导出私钥。导出文件不会覆盖 `config.json`。
- `import FILE` 先完整解密并校验所有节点和凭据，再原子写入配置，并用本机密钥重新加密凭据；不会保存明文，也不会改变当前默认选择。默认遇到同名节点会整份拒绝，使用 `--replace` 才覆盖同名节点。已锁定的 `sf1` 凭据需要先执行 `auth unlock` 才能导出。
- TLS 使用系统信任库。显式设置 `SSL_CERT_FILE` 时会使用该 PEM 文件中的 CA。通过 IP 访问使用域名证书的代理时，双方可先执行 `ssh-ferry proxy set --server-name proxy.example.com office https://192.0.2.10:443`，再用 `office` 生成或导入凭据。证书必须匹配，程序没有关闭校验的选项。
- SSH 跳板使用 `SSH_AUTH_SOCK`，或通过 `--identity-file` 指定未加密私钥。加密私钥请先加入 SSH Agent。跳板主机密钥默认从 `~/.ssh/known_hosts` 验证，可通过 `--known-hosts` 覆盖。目标主机继续由 OpenSSH 验证。

### 其他认证方式

| 用途 | 命令 |
| --- | --- |
| 只给自己保存账号密码 | `ssh-ferry auth set --user alice work` |
| 迁移当前环境中的旧值 | `ssh-ferry auth import work`，成功后 `unset PROXY_AUTH` |
| 查看或删除本机独立保存的账号 | `ssh-ferry auth list`，`ssh-ferry auth remove work` |
| 清除当前密文的本机解锁记录 | `ssh-ferry auth lock work` |
| 重新解锁或首次使用环境中的 `sf1:` 密文 | `ssh-ferry auth unlock work` |

**升级旧凭据并保留当前默认节点**　先用 `ssh-ferry status` 检查来源，再运行 `ssh-ferry auth upgrade`。没有环境凭据时只升级配置里的旧 Base64。存在旧环境凭据时会同时绑定到当前生效的代理，可用 `ssh-ferry auth upgrade work` 明确指定目标。不同的已有节点凭据不会被覆盖。成功后再执行 `unset PROXY_AUTH`，并移除 shell 启动文件里对应的旧设置。若之前多个节点共用环境凭据，需要分别为可信节点导入。此操作不会修改父 shell 或改变默认节点。

使用 `ssh-ferry setup --from-env work` 可将当前环境中的旧 Base64 直接转成本机密文并保存到指定节点，同时选为默认节点，成功后在当前 shell 执行 `unset PROXY_AUTH`。普通连接不会修改配置或环境变量。切换或添加节点不会迁移无关凭据。`setup` 仅加密当前节点的旧值。要批量升级请使用 `auth upgrade`，失败时保留原配置。全局值保持原来的全局作用范围，推荐按节点保存。本机密文依赖本机主密钥，分发给他人请使用 `token`。

认证优先级从高到低为 `PROXY_AUTH`、节点 `proxy_auth`、全局 `proxy_auth`、独立保存的本地凭据。旧的 `base64(username:password)` 仍然可用。Base64 本身可直接解码，且全局旧值会发往所选代理。使用 `setup` 时建议清除旧环境变量，按节点保存。环境变量中的 `sf1:` 可以通过 `auth unlock` 首次解锁，后续命令不再询问。

`setup` 将密文保存在 `~/.config/ssh-ferry/config.json`。`auth set/import` 单独写入同一配置目录中的 `credentials/*.enc`。本地密钥与解锁记录位于 `~/.local/share/ssh-ferry/`，密钥文件和新配置均为 `0600`。`XDG_CONFIG_HOME` 和 `XDG_DATA_HOME` 可更改对应根目录。`SSH_FERRY_KEY_FILE` 可指定本机密钥文件，解锁记录随其目录存放。避免将密钥和密文一起同步。已有旧版配置目录时会兼容读取其中的 `ssh-proxy-wrapper/config.json`。

自动化可以使用 `auth token --password-stdin --code-file FILE --user alice work` 和 `setup --token-stdin --code-file FILE work`。口令文件应为 `0600` 的单行文件，口令与密文分开交付。普通登录不会从 SSH 数据流读取任何口令。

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
