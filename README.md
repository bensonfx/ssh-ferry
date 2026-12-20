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
(
  set -e
  tmp=$(mktemp "$HOME/.local/bin/.ssh-ferry.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  install -m 700 ./ssh-ferry "$tmp"
  "$tmp" --version
  mv -f "$tmp" "$HOME/.local/bin/ssh-ferry"
)
export PATH="$HOME/.local/bin:$PATH"
ssh-ferry help
```

要让后续终端也能找到命令，将上面的 `export` 加入 `~/.zshrc` 或 `~/.bashrc`。图形客户端可在 ProxyCommand 中使用可执行文件的绝对路径。程序使用系统信任库，运行时无需安装 Go、Python 或额外代理工具。

### 2. 配置代理节点与密钥

**收到一行以 `sf2.` 开头的密文**　运行 `ssh-ferry import`，在隐藏提示中粘贴密文，再输入解锁口令。收到文件可运行 `ssh-ferry import work.key`。一次可以导入多个节点，使用 `ssh-ferry list` 查看，再用 `ssh-ferry use work` 选择。包内只有一个节点时可直接用 `ssh-ferry import work.key --use`。

**从旧版本升级**　程序不再内置任何代理节点或默认地址。旧的 `auth` 与 `token` 命令已统一为 `ssh-ferry key`，旧的 `--debug` 改为 `-v` / `-vv` / `-vvv`。本机已有的 `config.json`、`master.key` 和 `sfl1:` 凭据无需重配即可继续使用。旧 `PROXY_AUTH` 可通过 `ssh-ferry key NAME --env` 导入，导入后连接不再读取该环境变量。

没有收到整节点密钥时，把示例中的 `proxy.example.com:443` 换成管理员提供的实际地址。`work` 是本地自定义别名：

```sh
# 方式 A：交互设置（隐藏输入：可直接粘贴管理员给的 sf1: 密文，或输入用户名+密码）
ssh-ferry setup work https://proxy.example.com:443

# 方式 B：从管理员分发的密文文件导入并设为默认
ssh-ferry setup work https://proxy.example.com:443 -f work.key

# 查看状态
ssh-ferry status
```

`setup` 成功后会把该节点选为默认。自建代理可用 `ssh-ferry setup work ferry://proxy.example.com:443`。已有节点后续更新密码、导入新密文或从环境变量导入，统一用 `ssh-ferry key`：

```sh
ssh-ferry key work                 # 粘贴新 sf1: 密文或输入用户名与新密码
ssh-ferry key work -f work.key     # 从密文/凭据文件导入
ssh-ferry key work --env           # 从 PROXY_AUTH 导入，成功后可执行 unset PROXY_AUTH
```

管理员为其他人生成可分发密钥见[为其他人生成密钥](#为其他人生成密钥)。

### 3. 验证连接并配置 SSH

将 `10.20.0.8`、端口和用户名换成自己的。第一条测试自动选路，第二条强制测试代理，第三条实际登录。检查显示 `via=direct` 代表直连，`via=https`、`h2`、`h3`、`socks5`、`socks5h` 或 `ssh` 代表中转。排查问题可加 `-v`、`-vv` 或 `-vvv`。

```sh
ssh-ferry --check -v 10.20.0.8 22
ssh-ferry check -vv 10.20.0.8
ssh -o 'ProxyCommand=ssh-ferry %h %p' alice@10.20.0.8
```

将以下内容加入 `~/.ssh/config`，之后使用 `ssh office`。已有 Host 配置只需添加或替换对应的 ProxyCommand 行。保留 `%h` 和 `%p`，OpenSSH 会自动传入实际主机和端口。

```sshconfig
Host office
    HostName 10.20.0.8
    Port 22
    User alice
    ServerAliveInterval 15
    ServerAliveCountMax 3
    ProxyCommand ssh-ferry %h %p
```

建议保留 `ServerAliveInterval 15` 与 `ServerAliveCountMax 3`：当代理本身在线而隧道另一侧内网机中途假死时，OpenSSH 心跳可及时发现并触发本地退出，配合 `ssh-ferry` 的半关闭超时保护自动断开并释放进程。

### 为不同主机指定代理

兼容旧的三参数写法。请先在本机配置同名节点，再将原来的 `ssh-proxy-wrapper` 换成 `ssh-ferry`。安装不会覆盖旧脚本。每个 Host 选择下面一行，选项都放在 `%h` 之前。

| 需求 | 写入 ~/.ssh/config 的一行 |
| --- | --- |
| 使用默认节点，跟随 `ssh-ferry use work` 等切换操作 | `ProxyCommand ssh-ferry %h %p` |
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
ssh-ferry help key         # 配置本机密钥与为他人生成密钥
ssh-ferry help setup       # 交互设置节点和密钥
ssh-ferry help nodes       # 增删改查、set、use、重命名与协议选择
ssh-ferry help export      # 加密导出和合并导入节点
ssh-ferry help config      # 查看与修改全局配置
ssh-ferry help check       # 连通性和 -v/-vv/-vvv 故障排查
ssh-ferry help cache       # 缓存策略、清理和密钥轮换
ssh-ferry help options     # 连接选项和默认值
```

## 常用命令

```sh
ssh-ferry                                         # 列出节点、密钥状态和编号
ssh-ferry work                                    # 按别名切换默认节点（也可 ssh-ferry use work）
ssh-ferry 2                                       # 选择当前列表中的第 2 项
ssh-ferry -                                       # 切回上一个节点
ssh-ferry status                                  # 查看当前模式、有效代理和配置路径
ssh-ferry add work https://proxy.example.com:443  # 只新增节点（加 --use 设为默认）
ssh-ferry set work --protocol ferry               # 修改节点协议/SNI/URL/名称等属性
ssh-ferry rename backup bak                       # 修改节点名称，保留密钥和选择
ssh-ferry rm backup                               # 删除节点；必要时清空默认选择
ssh-ferry key work                                # 本机配置/粘贴 sf1 密文/修改密码
ssh-ferry key work -f work.key                    # 从密文或凭据文件导入
ssh-ferry key work --env                          # 从环境变量导入（默认 PROXY_AUTH）
ssh-ferry key clear work                          # 清除节点保存的密钥
ssh-ferry key gen work office                     # 一条 sf2 密文分发两个节点
ssh-ferry key copy work office                    # 用 work 的凭据覆盖 office
ssh-ferry list work --json                        # 查看节点详情，隐藏账号和密码
ssh-ferry key gen work -o work.key                # 为他人生成 0600 密文文件
ssh-ferry export proxies.json                     # 导出节点和已保存凭据（默认加密）
ssh-ferry import proxies.json                     # 合并导入节点和凭据，不改变当前默认
ssh-ferry config                                  # 查看全部全局配置项
ssh-ferry check -vv 10.20.0.8                     # 强制通过当前代理测试并输出二级调试信息
```

不带参数等同于 `ssh-ferry list`。首次使用列表为空。没有配置代理时，自动模式仍可直连允许的内网目标。需要中转时会提示先配置代理，不会向任何预设地址发送请求。`*` 标记默认节点，`-` 标记上一次选择，箭头标记当前生效节点。强制直连时无生效代理。节点名称按完整名称精确匹配。列表按名称排序，增删节点后编号可能变化，脚本中建议使用完整别名。`list` 在本地验证每个节点的密钥；`list --json` 和 `status --json` 适合脚本读取，不会输出密码、密文或发起网络连接。

`add` 默认只保存节点，不切换默认选择（除非加 `--use`）；`setup` 成功后选中该节点；`key` 只更新密钥、不切换默认；`set` 只修改指定属性，若更改了代理地址、TLS 身份或跨协议族（如 HTTP 改为 SOCKS5），会自动清除旧密钥并提示重新运行 `ssh-ferry key`。`status` 中的 Default 显示保存的选择，Effective 显示未指定第三个参数时的实际代理和来源。配置中的默认节点不存在时，连接会报错，可用 `ssh-ferry list` 重新选择。`SSH_PROXY_SERVER` 会覆盖已保存的默认值，`ssh-ferry status` 可以检查实际生效的设置。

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

默认开启代理预连接。未命中选路缓存时，非回环目标解析完成且剩余直连预算超过 75 ms 时，如果进入最后 75 ms 仍未连上，就提前与 HTTP 代理握手。直连成功会关闭预连接。代理可能看到客户端 IP 和握手时间，只有直连失败才会发送目标和认证。使用 `--preconnect=false` 或 `ssh-ferry config preconnect false` 可关闭。强制直连、SSH 跳板和 SOCKS5 不做预连接。

确定始终需要中转的主机可以设置 `ProxyCommand ssh-ferry --mode proxy %h %p`，省去本地解析和直连尝试。慢速 VPN 或 DNS 需要更多时间时，使用 `--direct-timeout 800ms` 增加预算（或 `ssh-ferry config direct-timeout 800ms` 持久化）。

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

推荐使用 `http2://`、`http3://` 作为标准写法；旧的 `h2://`、`h3://` 继续兼容读取和执行。通过 `add`、`set`、`setup` 保存节点时会统一写成标准写法，普通连接和查询不会改写已有配置。`--protocol` 和 `SSH_PROXY_PROTOCOL` 同时接受 `http2`/`http3` 与旧短名 `h2`/`h3`，诊断仍显示 `via=h2`、`via=h3`。HTTP/2、HTTP/3 和 HTTP/1.1 使用相同的代理凭据；SOCKS5 使用独立的凭据身份。

`--mode auto` 选择是否直连，`--protocol ferry` 选择中转传输，二者独立。传输竞速仅在握手阶段发生。只有获胜者发送认证和 CONNECT，证书验证失败、407 或其他 CONNECT 错误不会触发第二次 CONNECT。SSH 跳板必须使用 `ssh://` 地址，SOCKS5 必须明确写成 `socks5://` 或 `socks5h://`。SOCKS5 的 RFC 1929 账号密码在链路上为明文，请仅用于可信链路。启用 `require_auth` 后拒绝匿名协商。要避免自动直连阶段在本地解析目标域名，请同时使用 `--mode proxy` 和 `socks5h://`。认证失败或目标拒绝不会重试到其他协议。

### 分级排障（`-v` / `-vv` / `-vvv`）与卡死保护

参考 OpenSSH 客户端习惯，使用 `-v`、`-vv` 或 `-vvv`（兼容 `--v`、`--vv`、`--vvv` 及 `-v -v` 叠加）向 `stderr` 输出脱敏诊断信息，不影响 `stdout` 承载 SSH 数据流；建连失败或会话中途异常断开时也会记录阶段耗时与流量：

- **首包响应保护**。连接建立后，程序重新计时，等待远端首字节。识别到客户端以 `SSH-2.0-` 开头时，服务端必须在同一个 `--connect-timeout` 期限内发完有效的 SSH 版本行（默认 10s）。欢迎文字、半行版本信息均不会延长期限。其他 TCP 流量仍按首字节判断。
- **SSH 启动响应保护**。隧道建立后的第一个 `--connect-timeout` 是观察期。双方交换版本后，如果观察期结束时最后一段数据由客户端发出，程序会从该次发送起给远端一个完整的响应期限。期间任一方向再有流量即解除这次等待。比如默认配置下，第 2 秒发出请求后一直没有流量，约第 12 秒会报 `sent no response` 并断开。观察期后发起的新请求不触发此检查。
- **适用范围**。程序只能观察数据方向，无法从加密流量判断登录是否完成。若正常操作在启动期内发送数据后需要长时间静默（例如远端认证很慢或执行无输出的命令），可增大 `--connect-timeout`。OpenSSH 的 `ConnectTimeout` 可另行限制初始握手和密钥交换。启动保护结束后仍可用 `--idle-timeout` 控制会话空闲时长，默认关闭。
- **死连接检测**：TCP KeepAlive（15s 空闲 + 5s×3 探测）、HTTP/2 PING（15s+10s）、HTTP/3 QUIC（15s 保活 / 30s 超时）与 SSH 跳板 `keepalive@openssh.com`（15s+10s）自动断开僵死链路。
- **半关闭与空闲超时**：本地 `stdin` 关闭后对端若在 `min(connect-timeout, 5s)` 内无响应且不再下发数据，自动强制断开；按需配置 `--idle-timeout` 可限制无数据空闲超时。

| 级别 | 参数 | 输出内容 |
| --- | --- | --- |
| 1 级 | `-v` / `--v` | 目标与路由模式、生效代理及密钥状态、选路缓存命中偏好、自动直连结果、获胜握手协议（`via=...`）与总耗时 |
| 2 级 | `-vv` / `--vv` | 在 1 级基础上增加：配置路径与超时预算、目标 DNS 解析与策略过滤详情、预连接调度/取消、`ferry://` QUIC/TLS 竞速与回退原因、TLS 版本/SNI/ALPN、HTTP CONNECT/SOCKS5/SSH 跳板阶段耗时 |
| 3 级 | `-vvv` / `--vvv` | 在 2 级基础上增加：Happy Eyeballs 逐地址拨号启动与单地址耗时/错误、缓存 SSH banner 验证、转发流上/下行字节统计 |

```sh
ssh-ferry --check -v 10.20.0.8 22 work
ssh-ferry check -vv --protocol ferry 10.20.0.8 22 work
ssh -o 'ProxyCommand=ssh-ferry -vv %h %p' alice@10.20.0.8
```

### 全局配置与 User-Agent

```sh
ssh-ferry config                                    # 查看全部全局配置项
ssh-ferry config user-agent                         # 查看当前 User-Agent
ssh-ferry config user-agent 'Example/1.0 (Desktop)' # 保存到 config.json
ssh-ferry config user-agent --reset                 # 恢复动态默认值
ssh-ferry config mode proxy                         # 修改默认模式（auto|direct|proxy）
ssh-ferry config direct-timeout 300ms               # 修改自动直连预算
ssh-ferry config verbose 1                          # 设置默认调试级别（0..3）
```

HTTP/1.1、HTTP/2 和 HTTP/3 默认发送 `ssh-ferry/<版本> (<系统>; <架构>)`。连接时可用 `--user-agent` 仅覆盖当次请求。管理命令均支持 `--config PATH` 指定配置文件。

### 如何确认代理支持哪种协议

`ferry://` 适用于提供 HTTP CONNECT 的 TLS 代理。客户端先尝试 QUIC 和 HTTP/3，必要时通过 TCP 上的 TLS 和 ALPN 协商 HTTP/2 或 HTTP/1.1。协议取决于服务端监听、网络可达性和握手协商。请求头无法开启服务端没有提供的协议。SSH 跳板要明确写成 `ssh://`，不会自动试探 SSH 或 SOCKS。

```sh
ssh-ferry setup office ferry://proxy.example.com:443
ssh-ferry check 10.20.0.8
ssh-ferry check -vv 10.20.0.8 2222 office
```

`check` 总是经过代理，默认目标端口为 22。显示 `tunnel ready` 说明已为该目标成功建立隧道。`via=h3`、`via=h2`、`via=https` 分别表示本次使用了 HTTP/3、HTTP/2、TLS 上的 HTTP/1.1。要验证某一种传输可单独运行 `ssh-ferry check --protocol http3 10.20.0.8 22 office`。也可以通过 `ssh-ferry set office --protocol ferry` 将已有 HTTPS 节点切换为自动协商。

`via=socks5`、`via=socks5h` 表示经 SOCKS5 中转，`socks5` 在本地解析目标，`socks5h` 把域名交给代理解析。HTTP 握手成功后，405 说明该传输拒绝 CONNECT，407 表示需要核对代理密钥，502 通常表示代理无法连接目标。

## 中转认证与密钥管理

HTTPS、HTTP/2、HTTP/3 使用 TLS 保护下的 Basic 代理认证；SOCKS5 使用 RFC 1929 用户名/密码认证。二者复用同一套加密保存机制，且凭据身份相互隔离。不要在 URL、命令行参数、JSON 配置或仓库中明文存放密码。

### 为其他人生成密钥

先用 `add` 保存代理地址。管理员输入接收者在代理服务端已有的账号密码，设置至少 8 个字符、与代理密码不同的解锁口令。隐藏输入支持直接粘贴 `用户名:密码`，也可以分开输入。签发不会创建服务端账号、更新本机凭据或切换默认项。

```sh
ssh-ferry add work https://proxy.example.com
ssh-ferry add office ferry://office.example.com
ssh-ferry key gen work                        # 单节点，输出一行密文
ssh-ferry key gen work office                 # 共用同一账号，只需输入一次
ssh-ferry key gen work office -o team.key     # 同样的格式，写入 0600 文件
ssh-ferry key gen work office --saved         # 各节点分别使用已保存凭据
```

`sf2.随机盐.密文` 将节点别名、协议、地址、TLS 名称、认证要求和账号一起加密。随机盐为 16 字节，使用 Argon2id（64 MiB、3 轮、并行度 4）和 AES-256-GCM。前两段参与认证。文件和单行文本可以互换，密钥上限为 64 KiB。请通过不同渠道传递密文和口令。接收者可使用解密后的账号，请只分发授权给对方的凭据。

共用账号仅限同协议族、身份各异的可信节点。加 `--saved` 可分别读取 HTTP 和 SOCKS 节点的已保存凭据。SSH 跳板使用 SSH agent 或本机私钥，定义可用 `export` 备份，不包含在 sf2 中。

```sh
ssh-ferry import                             # 在提示中粘贴密文
ssh-ferry import team.key --dry-run          # 预览，不创建主密钥或配置
ssh-ferry import team.key                    # 合并节点并在本机重新加密
ssh-ferry use office                         # 明确选择默认项
ssh-ferry import --stdin --code-file pass.txt < team.key
```

只导入可信来源。相同身份更新节点，唯一匹配时保留本机别名，同名异址或多重匹配时报告冲突。多个节点不会自动选中第一项。仅单节点允许 `--use`，交互粘贴单节点时可按提示选择。退出码 0 表示全部成功，1 表示失败或全部跳过，2 表示部分成功。旧脚本如果原先忽略跳过项，请检查退出码。

签发也支持 `--stdin`、`--env`、`-f FILE` 或 `--user USER --password-stdin`。自动化可用 `--code-file` 指定 0600 口令文件。已有输出文件需要 `--force`，配置、主密钥、输入和口令文件受保护。

**兼容旧版**　`ssh-ferry key --gen work` 仍生成仅包含凭据的 `sf1:` 密钥。收到这类密钥时使用 `ssh-ferry key set work` 粘贴，或用 `ssh-ferry setup work URL -f work.key` 同时指定地址。节点名称与 key 子命令重名时使用 `key set NAME` 明确指定节点。

### 密钥与节点日常维护

`ssh-ferry list` 和 `ssh-ferry status` 会在本地校验凭据。`saved` 表示本机可解密，远端认证可用 `ssh-ferry check HOST 22 NAME` 另行验证。`invalid` 表示本地校验失败，请检查主密钥、节点地址和 TLS 名称。不要在不同节点间复制 `proxy_auth` 密文。

如果两个可信代理确实使用同一套账号密码，运行 `ssh-ferry key copy work backup`。命令读取已有节点 `work` 的凭据，按 `backup` 的身份重新加密并覆盖其凭据。只允许同一协议族的已保存节点，不切换默认项，也不会同步后续的密码变更。连接时不会自动尝试其他节点的凭据。

| 用途 | 命令 |
| --- | --- |
| 交互导入 `sf1:` 密文或更新密码 | `ssh-ferry key NAME` |
| 从密文 / 凭据文件导入 | `ssh-ferry key NAME -f FILE`（或 `ssh-ferry key NAME FILE`） |
| 从环境变量导入（默认 `PROXY_AUTH`） | `ssh-ferry key NAME --env`（或 `--env=VAR`） |
| 从管道导入（自动从终端读口令） | `ssh-ferry key NAME --stdin` |
| 指定用户名更新密码 | `ssh-ferry key NAME --user USER [--password-stdin]` |
| 清除节点保存的密钥 | `ssh-ferry key NAME --clear` |
| 为他人生成整节点密钥 | `ssh-ferry key gen NAME [NAME ...] [-o FILE] [-f FILE \| --env \| --saved]` |
| 单独修改节点协议/SNI/URL/名称 | `ssh-ferry set NAME [--protocol ferry \| --url URL \| --server-name SNI \| --name NEW]` |
| 仅导出节点列表（不含凭据） | `ssh-ferry export --no-credentials [--plain] FILE` |

**存储**　节点和执行配置在 `~/.config/ssh-ferry/config.json`，本机主密钥在 `~/.local/share/ssh-ferry/master.key`，两者的私有文件权限为 `0600`。`sf1:` 或 `sf2.` 导入后只在本机保存主密钥加密后的 `sfl1:` 密文，不保留解锁记录。`XDG_CONFIG_HOME`、`XDG_DATA_HOME` 可更改对应根目录；`SSH_FERRY_KEY_FILE` 可指定主密钥文件。避免将主密钥和配置文件一起同步。

## 自动选路缓存

默认使用 `safe`。仅在自动模式下，对解析出允许直连的非回环地址的目标生效。强制模式、`check` 和 `--check` 都不读写路由记录。缓存不会跳过 DNS、地址策略、TLS 验证或 OpenSSH 主机密钥校验。

| 模式 | 直连与中转 |
| --- | --- |
| `safe` | 保留完整直连预算。上次直连成功时推迟代理握手至直连失败。两分钟内连续三次直连失败且中转收到 SSH 版本行后，允许立即预连接代理。 |
| `adaptive` | 命中上述中转偏好时，把解析后的剩余直连时间限制在 50 ms 内。慢速内网可能提前走中转，代理届时会收到目标地址。 |
| `off` | 完全绕过缓存，按原有时序连接。 |

`--preconnect=false` 始终禁止预连接。预连接只握手，不发送凭据或目标。缓存仅观察服务端 SSH 版本行，不读取登录结果。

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

- 同一主机、端口、网络只保留一条。网络指纹取自本机活动接口、地址和 IPv4 网关。无法识别时跳过缓存。DNS 地址集、代理端点、协议或直连网段变化后旧偏好不再命中。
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
| `--connect-timeout` | `SSH_PROXY_CONNECT_TIMEOUT` | `10s`，分别限制建连、首包或 SSH 版本行等待及 SSH 启动响应等待 |
| `--fallback-delay` | `SSH_PROXY_FALLBACK_DELAY` | `200ms` |
| `--idle-timeout` | `SSH_FERRY_IDLE_TIMEOUT` | `0s`（关闭），设置会话无数据自动断开超时，如 `2m` |
| `--preconnect` | JSON 的 `preconnect` | `true`，自动模式允许提前握手 |
| `--cache` | `SSH_FERRY_CACHE` | `safe`、`adaptive`、`off`，单次绕过用 `--no-cache` |
| `-v`, `-vv`, `-vvv`（兼容 `--v`/`--vv`/`--vvv`） | `SSH_FERRY_VERBOSE` | 1–3 级诊断输出，JSON 支持 `"verbose": 0..3` |
| JSON 的 `direct_cidrs` | `SSH_PROXY_DIRECT_CIDRS` | 额外允许直连的网段，以逗号分隔，例如 `100.64.0.0/10` |

## 从源码编译、测试与发布

在[源码仓库](https://github.com/bensonfx/ssh-ferry)中使用 Go 1.26 或更新版本、Bash 和 Make。运行 `./make.bash` 生成本机可执行文件 `ssh-ferry` 和兼容链接 `ssh-proxy-wrapper`。执行 `./make.bash install` 会先验证新程序能启动，再原子替换 `~/.local/bin/ssh-ferry`。可通过 `BINDIR` 指定安装目录，原有代理脚本保持不变。

```sh
./make.bash test
./make.bash race
./make.bash openssh-test
./make.bash bench
./make.bash release
(cd dist && shasum -a 256 -c SHA256SUMS)
```

脚本和 CI 共用 Makefile 中的构建参数。默认版本为 `dev`，可通过 `VERSION=v0.6.0 ./make.bash release` 指定版本。发布构建启用 `CGO_ENABLED=0`、`-trimpath`、`-buildvcs=false` 和链接选项 `-s -w`。四个平台的二进制、压缩包、指南、示例配置和校验清单都写入 `dist/`。脚本不会创建标签或上传文件。

常规测试使用本地回环服务、临时证书和临时密钥。`make openssh-test` 额外调用系统 OpenSSH 客户端和本地测试服务。`make bench` 比较回环建连耗时，实际线路的协议选择应结合端到端测试。

[GitHub Actions](https://github.com/bensonfx/ssh-ferry/blob/main/.github/workflows/ci.yml) 在推送分支、PR 和手动触发时执行 macOS、Ubuntu 测试及四平台构建。推送 `v1.2.3` 形式的版本标签，验证通过后会自动创建 GitHub Release，附上四个二进制、四个使用指南压缩包、README、示例配置和 `SHA256SUMS`。带后缀的标签如 `v1.2.3-rc.1` 发布为预发行版。工作流只发布到 GitHub，不登录或更新任何服务器。
