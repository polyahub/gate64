# gate64

[English](README.md) | **简体中文**

gate64 是一个运行在 Linux 上的 NAT64 网关，让只有 IPv6 地址的虚拟机通过它访问 IPv4 网络。它自带 Web 管理后台（中英文界面），管理员可以用 IPv6 地址和 MAC 地址白名单控制哪些虚拟机能使用网关。

```
只有 IPv6 的虚拟机                       gate64 网关                              IPv4 网络
2001:db8:1::10 ── 64:ff9b::198.51.100.2 ──▶ 白名单 → NAT64 转换 → 地址伪装 ──▶ 198.51.100.2
```

## 功能

- **NAT64 转换**：按 RFC 7915 转换 IPv6 与 IPv4 的包头和 ICMP 报文，支持 TCP、UDP、ping、ICMP 差错报文、路径 MTU 发现和分片包。地址格式遵循 RFC 6052，默认前缀是 `64:ff9b::/96`，也可以使用自己的 /32～/96 前缀。
- **地址共享**：每个 IPv6 客户端地址从地址池分得一个 IPv4 地址，内核 nftables 再把它伪装成网关的出口地址，所有虚拟机共用网关的 IPv4 地址。
- **地址池保护**：每个 MAC 新增源地址的速度、每个 /64 网段占用的池地址数都有上限，从没收到回包的映射闲置 15 分钟即可回收，管理后台可以手动释放映射。一台不断更换源地址的虚拟机占不满地址池。
- **白名单**：支持 IPv6 地址或前缀、MAC 地址、IPv6+MAC 绑定三种规则。规则在内核防火墙中执行；删除规则后，相应虚拟机已建立的连接会立即中断。
- **管理后台**：概览与统计、白名单管理（添加、批量导入、编辑、启用/停用、搜索）、被拒绝的客户端（一键放行）、地址映射、操作日志、修改密码。界面默认是英文，可以一键切换为中文。
- **DNS64**（可选）：为只有 IPv4 地址的域名合成 AAAA 记录，虚拟机上的程序不需要任何修改。
- **安全默认值**：管理后台默认只监听本机；首次启动时随机生成管理员密码；虚拟机不能通过网关访问回环、链路本地（包括云平台元数据地址 169.254.169.254）和组播地址，默认也不能访问私有 IPv4 地址和网关本身。
- 只使用 Go 标准库，没有第三方依赖，编译结果是一个静态二进制文件。

## 工作原理

1. 虚拟机访问 IPv4 地址 `198.51.100.2` 时，使用「NAT64 前缀 + IPv4 地址」形式的 IPv6 地址 `64:ff9b::198.51.100.2`（即 `64:ff9b::c633:6402`）。使用 DNS64 时，域名直接解析成这种地址。
2. 网关把发往 NAT64 前缀的流量路由到 TUN 设备 `nat64`。进入 TUN 之前，nftables 按白名单检查源 IPv6 地址和源 MAC 地址：不匹配的包被丢弃，并出现在管理后台「客户端」页的被拒绝列表中。
3. gate64 从 TUN 读出 IPv6 包并转换成 IPv4 包：目的地址取嵌入的 IPv4 地址，源地址换成这个客户端在地址池（默认 `198.18.0.0/16`）中的地址。
4. 内核转发转换后的包，在出口处把源地址伪装成网关的 IPv4 地址。回程的包由内核连接跟踪还原后送回 TUN，gate64 再把它转换成 IPv6 包发回虚拟机。

gate64 只管理自己的 nftables 表（`inet gate64`），不会清空或修改其他防火墙规则；停止时会删除这张表和 TUN 设备。如果已经存在一张同名、但不是 gate64 创建的表，gate64 会拒绝启动，不会动它。

## 系统要求

- Linux 5.6 或更高版本（支持 TUN），nftables 0.9.4 或更高版本，iproute2。例如 Debian 11+、Ubuntu 22.04+、Rocky Linux / RHEL 9。已在 Ubuntu 24.04（内核 6.8、nftables 1.0.9）上测试。
- 以 root 运行，或者具有 `CAP_NET_ADMIN` 能力（DNS64 监听 53 端口还需要 `CAP_NET_BIND_SERVICE`）。
- 编译需要 Go 1.27.5 或更高版本。go.mod 指定了这个版本的工具链：用较旧的 Go（1.21 以上）编译时会自动下载它，需要能访问 proxy.golang.org；如果系统的 Go 默认设置了 `GOTOOLCHAIN=local`（部分发行版如此），请用 `GOTOOLCHAIN=auto make build`。

## 安装

```bash
git clone https://github.com/polyahub/gate64.git
```

```bash
cd gate64 && make build
```

```bash
sudo make install
```

`make install` 会安装：

| 文件 | 说明 |
|---|---|
| `/usr/local/bin/gate64` | 程序（用 `PREFIX=` 修改安装位置） |
| `/etc/systemd/system/gate64.service` | systemd 服务，已启用常用的安全加固选项 |
| `/etc/gate64/gate64.conf` | 配置文件，来自 `deploy/gate64.conf.example`；文件已存在时不会覆盖 |

## 快速开始

下面以这样的网络为例：网关的 `eth0` 连接 IPv4 网络（能上网），`eth1` 连接虚拟机网络，IPv6 地址是 `2001:db8:1::1/64`；虚拟机的地址是 `2001:db8:1::10/64`。

### 1. 配置并启动网关

默认配置不修改也能工作。编辑 `/etc/gate64/gate64.conf`，通常只需要按需设置出口网卡和 DNS64：

```ini
wan_interface = eth0
dns64_listen = [2001:db8:1::1]:53
```

检查配置并启动服务：

```bash
sudo gate64 check
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now gate64
```

### 2. 登录管理后台

首次启动时，gate64 创建管理员账号 `admin`，随机生成的初始密码保存在：

```bash
sudo cat /var/lib/gate64/initial-admin-password
```

管理后台默认只监听网关本机的 `127.0.0.1:8064`。在你自己的电脑上建立 SSH 隧道：

```bash
ssh -L 8064:127.0.0.1:8064 用户名@网关地址
```

然后在浏览器中打开 <http://127.0.0.1:8064/>，用 `admin` 和初始密码登录，并按页面提示修改密码（修改后初始密码文件会被自动删除）。管理后台默认显示英文，点右上角的「中文」按钮可以切换为中文，浏览器会记住这个选择。下文提到的页面和按钮名称以中文界面为准。

### 3. 添加白名单

**白名单为空时，网关拒绝所有虚拟机。** 在「白名单」页添加虚拟机的 IPv6 地址（如 `2001:db8:1::10` 或整个网段 `2001:db8:1::/64`）或 MAC 地址（如 `52:54:00:12:34:56`）。也可以先让虚拟机访问一次，再到「客户端」页的被拒绝列表中一键放行。

### 4. 配置虚拟机

虚拟机需要一条到 NAT64 前缀的路由。如果网关就是虚拟机的 IPv6 默认网关，就不需要额外配置；否则：

```bash
sudo ip -6 route add 64:ff9b::/96 via 2001:db8:1::1
```

DNS 服务器设为网关的 DNS64 地址 `2001:db8:1::1`。Ubuntu（netplan）的持久化配置示例：

```yaml
network:
  version: 2
  ethernets:
    eth0:
      addresses: [2001:db8:1::10/64]
      routes:
        - to: 64:ff9b::/96
          via: 2001:db8:1::1
      nameservers:
        addresses: [2001:db8:1::1]
```

在虚拟机上验证：

```bash
ping -c 3 64:ff9b::223.5.5.5
```

```bash
dig +short AAAA ipv4only.arpa
```

第二条命令应返回 `64:ff9b::c000:aa` 和 `64:ff9b::c000:ab`（RFC 7050 规定的 DNS64 检测方法）。

说明：

- DNS64 只为**没有** AAAA 记录的域名合成地址。如果虚拟机本身没有 IPv6 互联网连接（例如只有 ULA 地址），请设置 `dns64_exclude = ::/0`，让同时有 IPv4 和 IPv6 地址的网站也走 NAT64。
- 如果虚拟机有 IPv6 互联网连接、并且网关使用默认前缀 `64:ff9b::/96`，也可以使用公共 DNS64 服务，例如 Google Public DNS64 `2001:4860:4860::6464`。
- DNS64 同时处理的 UDP 查询最多 256 个、TCP 连接最多 64 个，同一个 /64 网段最多占用其中一半；所有虚拟机都在同一个 /64 网段时，它们共用这一半。超出的 UDP 查询不回答（客户端会重试），超出的 TCP 连接会被关闭。

## 白名单规则

| 类型 | 填写内容 | 放行条件 | 适用场景 |
|---|---|---|---|
| IPv6 | IPv6 地址或前缀，如 `2001:db8:1::10`、`2001:db8:1::/64` | 源 IPv6 地址在范围内 | 地址固定的虚拟机；按网段放行一批虚拟机 |
| MAC | MAC 地址，如 `52:54:00:12:34:56` | 源 MAC 地址相同 | 与网关在同一二层网络、IPv6 地址会变化（SLAAC、临时地址）的虚拟机 |
| 绑定 | 同时填写 IPv6 和 MAC | 两者同时匹配 | 防止同一网络中的其他机器冒用 IPv6 地址 |

- 规则之间是「或」的关系：匹配任意一条已启用的规则就放行。
- 白名单为空、或者规则全部停用时，拒绝所有虚拟机，管理后台会显示提醒。
- MAC 和绑定规则只对与网关在同一二层网络中的虚拟机有效：经过路由器转发的包，源 MAC 是路由器的 MAC，这时请使用 IPv6 规则。
- 删除或停用规则后，相应虚拟机已建立的连接会立即中断。它占用的池地址先保留下来（内核里可能还有它的连接），闲置期满后回收，也可以在「客户端」页手动释放。
- MAC 规则和绑定规则放行的虚拟机可以自己选择源 IPv6 地址，而每个源地址都会占用一个池地址：每个 MAC 每小时最多新增 64 个源地址（`new_sources_per_mac`），超出的包被丢弃，并计入「概览」页。
- 同一个 /64 网段的客户端合计最多占用地址池的一半（`max_mappings_per_64`）。在多个网段共用网关时，可以把它调小。
- 白名单同样适用于 DNS64：不在白名单中的虚拟机也不能使用网关的 DNS64。网关本机发出的查询不受限制。
- 「客户端」页列出最近一小时内被拒绝的虚拟机（网关实际看到的源 IPv6 地址和 MAC 地址），可以一键放行 IPv6、MAC 或二者绑定。经过路由器的虚拟机，显示的是路由器的 MAC：请按 IPv6 地址放行它们，「放行 MAC」会放行这台路由器后面的所有主机。
- 白名单开关关闭后，任何能把流量路由到网关的主机都可以使用 NAT64，DNS64 也对能访问到它的任何主机开放，只建议在受信任的网络中临时使用。

批量导入的格式是每行一条规则：一个 IPv6 地址或前缀和/或一个 MAC 地址，`#` 后面是备注。只要有一行出错，就不会导入任何规则。

```
2001:db8:1::10                     # web-01
52:54:00:12:34:56                  # build-02
2001:db8:1::30 52:54:00:ab:cd:ef   # db-01，IPv6 + MAC 绑定
2001:db8:2::/64                    # 测试网段
```

### 用命令行管理白名单

管理后台的 HTTP API 也可以在脚本中使用。修改类请求需要带上登录时返回的 CSRF 令牌：

```bash
API=http://127.0.0.1:8064
TOKEN=$(curl -s -c cookie.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"你的密码"}' "$API/api/login" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["csrf_token"])')
curl -s -b cookie.txt -H "X-CSRF-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ipv6":"2001:db8:1::10","note":"web-01"}' "$API/api/whitelist"
```

| 请求 | 作用 |
|---|---|
| `GET /api/whitelist` | 列出规则和白名单开关状态 |
| `POST /api/whitelist` | 添加规则：`{"ipv6": "...", "mac": "...", "note": "..."}` |
| `POST /api/whitelist/import` | 批量导入：`{"text": "..."}`，格式同上 |
| `PUT /api/whitelist/{id}` | 修改规则：提交完整的 `{"ipv6": "...", "mac": "...", "note": "...", "enabled": true}`，未提交的字段会被清空 |
| `DELETE /api/whitelist/{id}` | 删除规则 |
| `PUT /api/settings` | 白名单开关：`{"acl_enabled": true}` |
| `GET /api/status`、`/api/denied`、`/api/mappings`、`/api/audit` | 运行状态、被拒绝的客户端、地址映射、操作日志 |
| `DELETE /api/mappings/{ipv6}` | 释放一个客户端的地址映射 |
| `POST /api/mappings/release-revoked` | 释放全部已撤销的地址映射 |

接口返回的错误信息默认是英文；请求头带上 `Accept-Language: zh-CN` 时返回中文。

## 配置项

配置文件格式为每行 `键 = 值`，完整的说明见 [deploy/gate64.conf.example](deploy/gate64.conf.example)。

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `prefix` | `64:ff9b::/96` | NAT64 前缀，长度为 /32、/40、/48、/56、/64 或 /96；第 64–71 位必须为 0（RFC 6052），例如 `2001:db8:64::/96` 可以，`2001:db8:0:0:ff00::/96` 不行 |
| `pool4` | `198.18.0.0/16` | 地址池，只在网关内部使用，不与现有网络冲突即可；可容纳「池大小 − 3」个客户端地址 |
| `ipv4_addr`、`ipv6_addr` | 池的第一个地址及其 NAT64 地址 | 转换器自身的地址，用于发送 ICMP 差错报文；`ipv6_addr` 必须是单播地址，在 NAT64 前缀内时只能对应 `ipv4_addr` 或池内的地址 |
| `tun_name`、`tun_mtu` | `nat64`、`1500` | TUN 设备的名称和 MTU |
| `ipv6_frag_mtu` | `1280` | 没有设置 DF 的 IPv4 包，转换后按这个大小分片 |
| `allow_private_ipv4` | `false` | 允许访问私有 IPv4 地址；需要同时把 `prefix` 改成自己的前缀 |
| `deny_ipv4` | 空 | 额外禁止访问的 IPv4 地址或网段 |
| `mapping_reuse_after` | `121h` | 客户端地址不活动多久后，它的池地址可以分配给其他客户端（至少 1h）；从没收到回包的只需 15 分钟 |
| `max_mappings_per_64` | `auto` | 同一个 /64 网段合计最多占用的池地址数；`auto` 为地址池容量的一半，`0` 为不限制 |
| `new_sources_per_mac` | `64` | MAC 规则和绑定规则放行的客户端，每个 MAC 每小时最多新增的源地址数；`0` 为不限制 |
| `icmp_rate` | `100` | 每秒最多生成多少个 ICMP 差错报文 |
| `wan_interface` | 空 | 只对从这个网卡出去的流量做地址伪装；为空时对除 TUN 以外的所有网卡生效 |
| `mss_clamp` | `true` | 把经过 TUN 的 TCP 连接的 MSS 限制在路由 MTU 以内 |
| `nft_table` | `gate64` | gate64 使用的 nftables 表名（inet 族）；不能用 `filter`、`nat` 等其他软件常用的名字 |
| `admin_listen` | `127.0.0.1:8064` | 管理后台监听地址；为空则不启动管理后台 |
| `admin_tls_cert`、`admin_tls_key` | 空 | 管理后台的 HTTPS 证书和私钥 |
| `admin_hostnames` | 空 | 用域名访问管理后台时，在这里列出这些域名；用 IP 地址或 localhost 访问时不需要 |
| `state_dir` | `/var/lib/gate64` | 状态目录 |
| `dns64_listen` | 空 | DNS64 监听地址：网关上具体的 IPv6 地址（不能用 `[::]`），可以写多个，端口必须相同；为空则不启用 |
| `dns64_upstream` | `/etc/resolv.conf` 中的服务器 | DNS64 的上游 DNS 服务器 |
| `dns64_exclude` | 空 | 把这些范围内的 AAAA 记录当作不存在；虚拟机没有 IPv6 互联网连接时设为 `::/0` |

修改配置或升级 gate64 后，先运行 `sudo gate64 check` 检查配置和网关上已有的路由，再运行 `sudo systemctl restart gate64` 生效。

## 运维

- 查看日志：`journalctl -u gate64 -f`。
- 修改管理员密码：`sudo gate64 passwd`（加 `-user 名称` 可同时修改用户名）。修改后所有已登录的会话都会失效。
- `sudo systemctl reload gate64`（向进程发送 SIGHUP）会立即重建 nftables 表，但不会重新读取配置文件。如果 gate64 的表被其他程序删除（例如防火墙服务重载时清空了全部规则），gate64 会立刻察觉并重建；重建之前，所有经过网关的流量都会被丢弃，不会在没有白名单的情况下放行。
- 管理后台或 DNS64 无法启动时（例如开机时监听地址还没配置好），网关照常转发，每 5 秒重试一次，日志里会有相应的错误记录。
- gate64 异常退出（崩溃、被强制杀死、断电）后再次启动时，会接管上次留下的 nftables 表，并清除内核中那些已经没有映射的池地址的连接记录，避免新客户端收到旧连接的回包。
- gate64 启动时会打开 IPv4 和 IPv6 转发（`net.ipv4.ip_forward`、`net.ipv6.conf.all.forwarding`），停止时不会关闭。
- 「客户端」页可以释放单个地址映射，或者一次释放全部已撤销的映射。gate64 先删除内核中该地址的连接记录，然后才把地址放回地址池；被释放的客户端的连接可能中断，它下次访问时会分配到新地址。
- 状态目录 `/var/lib/gate64` 中的文件如下；备份这个目录即可保存全部数据：

| 文件 | 内容 |
|---|---|
| `state.json` | 白名单、白名单开关、操作日志 |
| `admin.json` | 管理员账号和密码哈希 |
| `mappings.json` | IPv6 → IPv4 地址映射。重启后客户端保持原来的池地址；正常停止时还会保存各映射的闲置时间，下次启动接着计算（停机时间不算） |
| `initial-admin-password` | 首次启动生成的初始密码，修改密码后自动删除 |

## 安全说明

- 管理后台默认只监听本机，推荐通过 SSH 隧道访问。如果要在网络上直接访问，请同时配置 `admin_tls_cert`、`admin_tls_key`，并且只监听管理网段的地址。
- 管理后台只接受用 IP 地址、`localhost` 或 `admin_hostnames` 中的域名访问的请求，防止恶意网页通过 DNS 重绑定访问它。
- 密码使用 PBKDF2-HMAC-SHA256（60 万次迭代）加盐保存；同一个 IPv4 地址或同一个 IPv6 /64 网段在 15 分钟内登录失败 5 次后，暂时禁止登录；会话 2 小时无操作或登录 24 小时后过期；修改类请求需要校验 CSRF 令牌；登录和白名单的变更都会记入操作日志。
- 通过 SSH 隧道访问时，所有登录请求都来自 127.0.0.1：网关上的其他本地用户可以故意输错密码，让管理员暂时无法登录。遇到这种情况，等 15 分钟或重启服务即可（重启也会让已登录的会话失效）。
- 虚拟机通过网关只能访问外部 IPv4 地址：回环、链路本地、组播和保留地址始终禁止，私有地址默认禁止，也不能访问网关本身的服务。
- IPv4 一侧不能主动连接虚拟机，只放行回程流量；从 TUN 以外进来、源地址却在地址池里的包会被丢弃，所以也不能靠伪造虚拟机的池地址来绕过。
- 「端口不可达」和「协议不可达」只能由连接的目的主机自己报告：一台虚拟机不能伪造这两种报文来干扰其他虚拟机的连接。「包太大」报文中低于 1280（IPv6 的最小 MTU）的值按 1280 处理，不会把网关公网地址的路径 MTU 压得很低。
- 众所周知前缀 `64:ff9b::/96` 不能用来访问私有 IPv4 地址（RFC 6052 第 3.1 节），所以 `allow_private_ipv4 = true` 必须配合自己的前缀使用。

## 常见问题

**虚拟机访问不通**

1. 管理后台「概览」页的「白名单拦截」计数在增加，或者「客户端」页出现了这台虚拟机：说明被白名单拒绝了，请添加规则。
2. 在虚拟机上运行 `ip -6 route get 64:ff9b::223.5.5.5`，确认下一跳是网关。
3. 在网关上运行 `sudo nft list table inet gate64` 和 `ip -6 route show dev nat64`，确认规则和路由都存在。「概览」页还会列出转换器丢包的原因。

**gate64 拒绝启动，日志说 overlaps existing routes**

地址池（`pool4`）、NAT64 前缀或 NAT64 前缀以外的 `ipv6_addr` 与网关上已有的路由重叠了，例如某块网卡的网段落在地址池里。gate64 不会覆盖这些路由：请换一个不冲突的 `pool4`、`prefix` 或 `ipv6_addr`。比地址池更大的路由（例如默认路由）不算冲突。`sudo gate64 check` 也会报告这些冲突。

**新的虚拟机访问时收到「地址不可达」**

说明它没有分到池地址。看「概览」页的丢包原因：`IPv4 地址池已满` 表示地址池用完了，可以在「客户端」页释放已撤销的映射，或者把 `pool4` 调大；`该 /64 网段占用的池地址已达上限` 表示这个网段达到了 `max_mappings_per_64`。「概览」页的「白名单拦截」下如果提示有包因 MAC 新增源地址过快被丢弃，说明这台虚拟机超过了 `new_sources_per_mac`。

**网关上同时运行着 Docker**

Docker 可能把 iptables 的 `FORWARD` 链默认策略设为 `DROP`（`sudo iptables -S FORWARD` 的第一行是 `-P FORWARD DROP`），转换前后的包都会被丢弃。可以在 `DOCKER-USER` 链中放行 TUN 设备的流量（规则需要自行持久化）：

```bash
sudo iptables -I DOCKER-USER -i nat64 -j ACCEPT
sudo iptables -I DOCKER-USER -o nat64 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo ip6tables -I DOCKER-USER -o nat64 -j ACCEPT
sudo ip6tables -I DOCKER-USER -i nat64 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

后两条只在 Docker 也管理 ip6tables（存在 ip6tables 的 `DOCKER-USER` 链）时需要。白名单在这之前（prerouting 阶段）已经检查过，放行 `nat64` 不会绕过白名单。使用 firewalld 等其他防火墙时也一样：需要放行「虚拟机网卡 → `nat64`」（IPv6）和「`nat64` → 出口网卡」（IPv4）两个方向的转发。

**网关自己的 IPv6 地址或默认路由过一段时间后消失**

开启 IPv6 转发后，内核默认不再处理路由通告（RA）。如果网关的 IPv6 地址或默认路由来自 SLAAC，请对接收 RA 的网卡设置 `accept_ra = 2`（例如写入 `/etc/sysctl.d/` 下的 `net.ipv6.conf.eth0.accept_ra = 2`）；使用 systemd-networkd 时，在对应的 `.network` 文件中设置 `IPv6AcceptRA=yes`。

**大包、HTTPS 或 SSH 卡住**

IPv6 包头比 IPv4 包头长 20 字节。gate64 会转换「需要分片」等 ICMP 报文以支持路径 MTU 发现，并默认钳制 TCP MSS。如果中间网络过滤了 ICMP，可以适当调小虚拟机网卡的 MTU。

## 开发与测试

```bash
make check
```

运行 gofmt、go vet、单元测试和版权声明检查。

```bash
make e2e
```

端到端测试，需要 root 权限、启用了 IPv6 的内核、nftables 和 python3。它在网络命名空间中搭建「IPv6 虚拟机 → gate64 → 路由器 → IPv4 服务器」的拓扑，进行 61 项检查：白名单的 IPv6、MAC、绑定规则、开关和删除后断流，TCP 与 UDP 双向大数据量传输，ICMP 差错报文与路径 MTU，私有地址和网关本身的访问限制，伪造池地址的 IPv4 报文，MAC 客户端从 1500 个不同的 /64 发包，释放映射时清除内核的连接记录，DNS64，防火墙表被删除后的自动重建，被强制杀死后的恢复，同名的非 gate64 表和冲突的路由，重启后的状态保持等。

```bash
go test ./internal/web -run TestDevServer -devserver 127.0.0.1:8099
```

启动一个使用模拟数据的管理后台，便于开发前端页面（用户名 `admin`，密码 `correct horse battery`）。

目录结构：

| 目录 | 内容 |
|---|---|
| `cmd/gate64` | 主程序：`run`、`passwd`、`check`、`version` |
| `internal/nat64` | RFC 7915 转换器、RFC 6052 地址映射、校验和 |
| `internal/pool` | IPv6 → IPv4 动态地址池 |
| `internal/tun`、`internal/netcfg` | TUN 设备；路由和 sysctl |
| `internal/firewall` | nftables 表和白名单 |
| `internal/conntrack` | 通过 netlink 删除内核的连接跟踪记录 |
| `internal/gateway` | 把各部分组装成网关 |
| `internal/store`、`internal/auth` | 白名单与操作日志的存储；管理员账号 |
| `internal/web` | 管理后台的 HTTP API 和内嵌的前端页面 |
| `internal/dns64` | DNS64 转发器 |
| `internal/config` | 配置文件解析 |
| `deploy` | 配置文件示例、systemd 服务 |
| `scripts/copyright.sh` | 版权声明的检查与修改 |
| `test` | 端到端测试 |

## 许可证

Copyright 2026 polyahub

gate64 采用 [Apache License 2.0](LICENSE) 许可证发布，署名信息见 [NOTICE](NOTICE)。每个源文件的开头都有版权声明和 `SPDX-License-Identifier: Apache-2.0` 标识，`gate64 version` 和管理后台页脚也会显示版权信息。

版权声明放在哪里、如何修改版权人和年份、如何处理贡献者和第三方代码，见 [docs/COPYRIGHT.md](docs/COPYRIGHT.md)。

gate64 没有第三方依赖。编译出的二进制文件包含 Go 运行时和标准库，它们采用 BSD-3-Clause 许可证。
