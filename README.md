# gate64

**English** | [简体中文](README.zh-CN.md)

gate64 is a NAT64 gateway for Linux: IPv6-only virtual machines reach IPv4 networks through it. It comes with a web admin backend, in English or Chinese, where administrators control which VMs may use the gateway with a whitelist of IPv6 addresses and MAC addresses.

```
IPv6-only VM                                              gate64 gateway                   IPv4 network
2001:db8:1::10 ── 64:ff9b::198.51.100.2 ──▶ whitelist → NAT64 translation → masquerade ──▶ 198.51.100.2
```

## Features

- **NAT64 translation**: IPv6 and IPv4 headers and ICMP messages are translated as RFC 7915 specifies, with support for TCP, UDP, ping, ICMP error messages, path MTU discovery and fragments. Addresses follow RFC 6052: the default prefix is `64:ff9b::/96`, and your own /32 to /96 prefix can be used instead.
- **Address sharing**: each IPv6 client address gets an IPv4 address from an address pool, which the kernel's nftables then masquerades as the gateway's outgoing address, so all VMs share the gateway's IPv4 address.
- **Pool protection**: the rate at which each MAC address adds new source addresses, and the number of pool addresses each /64 can hold, are limited; a mapping that never received a reply can be reclaimed after 15 idle minutes; mappings can be released by hand in the admin backend. A VM that keeps changing its source address cannot use up the pool.
- **Whitelist**: three kinds of rules: IPv6 address or prefix, MAC address, and IPv6+MAC binding. The rules are enforced in the kernel firewall; when a rule is deleted, the established connections of the VMs it admitted are cut at once.
- **Admin backend**: overview and statistics, whitelist management (add, bulk import, edit, enable/disable, search), refused clients (allowed with one click), address mappings, audit log, password change. It is in English, with a button to switch to Chinese.
- **DNS64** (optional): AAAA records are synthesized for names that only have IPv4 addresses, so the software on the VMs needs no change.
- **Secure defaults**: the admin backend only listens on the gateway itself by default; a random admin password is generated on first start; through the gateway, VMs cannot reach loopback, link-local (including the cloud metadata address 169.254.169.254) and multicast addresses, and by default neither private IPv4 addresses nor the gateway itself.
- Only the Go standard library is used, with no third-party dependencies; the build is a single static binary.

## How it works

1. To reach the IPv4 address `198.51.100.2`, a VM uses the IPv6 address made of the NAT64 prefix and the IPv4 address, `64:ff9b::198.51.100.2` (that is, `64:ff9b::c633:6402`). With DNS64, names resolve to such addresses directly.
2. The gateway routes traffic for the NAT64 prefix to the TUN device `nat64`. Before it enters the TUN device, nftables checks its source IPv6 address and source MAC address against the whitelist: packets that match no rule are dropped and show up in the refused list on the admin backend's Clients page.
3. gate64 reads the IPv6 packet from the TUN device and translates it into an IPv4 packet: the destination is the embedded IPv4 address, and the source becomes the client's address in the pool (`198.18.0.0/16` by default).
4. The kernel forwards the translated packet and masquerades its source as the gateway's IPv4 address on the way out. Replies are mapped back by the kernel's connection tracking and routed to the TUN device, where gate64 translates them into IPv6 packets for the VM.

gate64 only manages its own nftables table (`inet gate64`): it never flushes or changes other firewall rules, and it deletes this table and the TUN device when it stops. If a table of the same name exists that gate64 did not create, gate64 refuses to start and leaves it alone.

## Requirements

- Linux 5.6 or later (with TUN), nftables 0.9.4 or later, and iproute2: for example Debian 11+, Ubuntu 22.04+, Rocky Linux / RHEL 9. Tested on Ubuntu 24.04 (kernel 6.8, nftables 1.0.9).
- Running as root, or with the `CAP_NET_ADMIN` capability (DNS64 on port 53 also needs `CAP_NET_BIND_SERVICE`).
- Building needs Go 1.27.5 or later. go.mod names this toolchain: an older Go (1.21 or later) downloads it automatically, which needs access to proxy.golang.org. If your system's Go sets `GOTOOLCHAIN=local` by default (some distributions do), build with `GOTOOLCHAIN=auto make build`.

## Installation

```bash
git clone https://github.com/polyahub/gate64.git
```

```bash
cd gate64 && make build
```

```bash
sudo make install
```

`make install` installs:

| File | Description |
|---|---|
| `/usr/local/bin/gate64` | the program (set `PREFIX=` to install elsewhere) |
| `/etc/systemd/system/gate64.service` | the systemd service, with common hardening options enabled |
| `/etc/gate64/gate64.conf` | the configuration, from `deploy/gate64.conf.example`; an existing file is not overwritten |

## Quick start

The examples use this network: the gateway's `eth0` is connected to the IPv4 network (with Internet access), and its `eth1` to the VM network, with the IPv6 address `2001:db8:1::1/64`; the VM's address is `2001:db8:1::10/64`.

### 1. Configure and start the gateway

The default configuration works unchanged. In `/etc/gate64/gate64.conf`, you usually only set the outgoing interface and DNS64, as needed:

```ini
wan_interface = eth0
dns64_listen = [2001:db8:1::1]:53
```

Check the configuration and start the service:

```bash
sudo gate64 check
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now gate64
```

### 2. Sign in to the admin backend

On first start, gate64 creates the admin account `admin`, with a randomly generated initial password stored in:

```bash
sudo cat /var/lib/gate64/initial-admin-password
```

By default the admin backend only listens on `127.0.0.1:8064` on the gateway itself. Open an SSH tunnel from your own computer:

```bash
ssh -L 8064:127.0.0.1:8064 user@gateway
```

Then open <http://127.0.0.1:8064/> in a browser, sign in with `admin` and the initial password, and change the password when asked (the initial password file is deleted once the password has been changed). The admin backend is in English; the 中文 button at the top right switches it to Chinese, and the browser remembers the choice.

### 3. Add whitelist rules

**With an empty whitelist, the gateway refuses every VM.** On the Whitelist page, add the VM's IPv6 address (such as `2001:db8:1::10`, or the whole subnet `2001:db8:1::/64`) or its MAC address (such as `52:54:00:12:34:56`). You can also let the VM try once, then allow it with one click in the refused list on the Clients page.

### 4. Configure the VM

The VM needs a route to the NAT64 prefix. If the gateway is the VM's IPv6 default gateway, there is nothing to do; otherwise:

```bash
sudo ip -6 route add 64:ff9b::/96 via 2001:db8:1::1
```

Set its DNS server to the gateway's DNS64 address `2001:db8:1::1`. A persistent configuration for Ubuntu (netplan):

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

Check on the VM:

```bash
ping -c 3 64:ff9b::223.5.5.5
```

```bash
dig +short AAAA ipv4only.arpa
```

The second command should return `64:ff9b::c000:aa` and `64:ff9b::c000:ab` (the DNS64 detection method of RFC 7050).

Notes:

- DNS64 only synthesizes addresses for names **without** AAAA records. If the VMs have no IPv6 Internet access of their own (only ULA addresses, say), set `dns64_exclude = ::/0`, so that sites with both IPv4 and IPv6 addresses go through NAT64 too.
- If the VMs have IPv6 Internet access and the gateway uses the default prefix `64:ff9b::/96`, a public DNS64 service such as Google Public DNS64 `2001:4860:4860::6464` works as well.
- DNS64 handles at most 256 UDP queries and 64 TCP connections at a time, and one /64 can hold at most half of each; when all VMs are in the same /64, they share that half. A UDP query over the limit is not answered (the client asks again), and a TCP connection over it is closed.

## Whitelist rules

| Type | Value | Admitted when | Use it for |
|---|---|---|---|
| IPv6 | IPv6 address or prefix, such as `2001:db8:1::10` or `2001:db8:1::/64` | the source IPv6 address is in range | VMs with fixed addresses; a whole subnet of VMs |
| MAC | MAC address, such as `52:54:00:12:34:56` | the source MAC address is the same | VMs on the gateway's layer-2 network whose IPv6 address changes (SLAAC, temporary addresses) |
| Binding | both an IPv6 and a MAC | both match | keeping other hosts on the same network from using the IPv6 address |

- Rules are combined with OR: whatever matches any enabled rule is admitted.
- When the whitelist is empty, or all its rules are disabled, every VM is refused, and the admin backend shows a warning.
- MAC and binding rules only work for VMs on the same layer-2 network as the gateway: a packet forwarded by a router carries the router's MAC as its source. Use IPv6 rules for those VMs.
- When a rule is deleted or disabled, the established connections of the VMs it admitted are cut at once. Their pool addresses are kept for now (the kernel may still track their connections) and reclaimed once they have been idle long enough; they can also be released by hand on the Clients page.
- A VM admitted by a MAC or binding rule can choose its own source IPv6 addresses, and each source address takes a pool address: each MAC can add at most 64 new source addresses per hour (`new_sources_per_mac`). Packets over the limit are dropped and counted on the Overview page.
- The clients of one /64 can hold at most half of the pool together (`max_mappings_per_64`). When several subnets share the gateway, you can lower it.
- The whitelist applies to DNS64 too: VMs that are not whitelisted cannot use the gateway's DNS64 either. Queries from the gateway itself are not restricted.
- The Clients page lists the VMs refused in the last hour (the source IPv6 address and MAC address the gateway saw), and allows their IPv6 address, their MAC address or both bound together with one click. For VMs behind a router, the router's MAC is shown: allow those VMs by IPv6 address, since allowing the MAC admits every host behind that router.
- With the whitelist switched off, any host that can route traffic to the gateway can use NAT64, and DNS64 is open to any host that can reach it. Do this only temporarily, on a trusted network.

The bulk import format is one rule per line: an IPv6 address or prefix and/or a MAC address, with a note after `#`. If any line has an error, no rule is imported.

```
2001:db8:1::10                     # web-01
52:54:00:12:34:56                  # build-02
2001:db8:1::30 52:54:00:ab:cd:ef   # db-01, IPv6 + MAC binding
2001:db8:2::/64                    # test subnet
```

### Managing the whitelist from the command line

The admin backend's HTTP API can be used in scripts as well. Requests that change something must carry the CSRF token returned at login:

```bash
API=http://127.0.0.1:8064
TOKEN=$(curl -s -c cookie.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"your-password"}' "$API/api/login" |
  python3 -c 'import json, sys; print(json.load(sys.stdin)["csrf_token"])')
curl -s -b cookie.txt -H "X-CSRF-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"ipv6":"2001:db8:1::10","note":"web-01"}' "$API/api/whitelist"
```

| Request | Purpose |
|---|---|
| `GET /api/whitelist` | list the rules and whether the whitelist is switched on |
| `POST /api/whitelist` | add a rule: `{"ipv6": "...", "mac": "...", "note": "..."}` |
| `POST /api/whitelist/import` | bulk import: `{"text": "..."}`, in the format above |
| `PUT /api/whitelist/{id}` | change a rule: send the whole `{"ipv6": "...", "mac": "...", "note": "...", "enabled": true}`; fields left out are cleared |
| `DELETE /api/whitelist/{id}` | delete a rule |
| `PUT /api/settings` | switch the whitelist on or off: `{"acl_enabled": true}` |
| `GET /api/status`, `/api/denied`, `/api/mappings`, `/api/audit` | status, refused clients, address mappings, audit log |
| `DELETE /api/mappings/{ipv6}` | release the address mapping of one client |
| `POST /api/mappings/release-revoked` | release all revoked address mappings |

Error messages are in English; requests with the header `Accept-Language: zh-CN` get them in Chinese.

## Configuration

The configuration file has one `key = value` per line; [deploy/gate64.conf.example](deploy/gate64.conf.example) describes every setting (its comments are in Chinese).

| Setting | Default | Description |
|---|---|---|
| `prefix` | `64:ff9b::/96` | NAT64 prefix, of length /32, /40, /48, /56, /64 or /96; bits 64–71 must be zero (RFC 6052): `2001:db8:64::/96` works, `2001:db8:0:0:ff00::/96` does not |
| `pool4` | `198.18.0.0/16` | address pool, only used inside the gateway: it just must not overlap existing networks. It holds "pool size − 3" client addresses |
| `ipv4_addr`, `ipv6_addr` | the pool's first address and its NAT64 address | the translator's own addresses, the source of the ICMP error messages it sends; `ipv6_addr` must be a unicast address, and inside the NAT64 prefix it may only stand for `ipv4_addr` or an address of the pool |
| `tun_name`, `tun_mtu` | `nat64`, `1500` | name and MTU of the TUN device |
| `ipv6_frag_mtu` | `1280` | IPv4 packets without DF are fragmented to this size after translation |
| `allow_private_ipv4` | `false` | allow private IPv4 destinations; also requires your own `prefix` |
| `deny_ipv4` | empty | more IPv4 addresses or networks that VMs may not reach |
| `mapping_reuse_after` | `121h` | how long a client address must be inactive before its pool address may go to another client (at least 1h); 15 minutes for one that never received a reply |
| `max_mappings_per_64` | `auto` | how many pool addresses the clients of one /64 may hold together; `auto` is half the pool, `0` means no limit |
| `new_sources_per_mac` | `64` | how many new source addresses each MAC may add per hour, for clients admitted by MAC and binding rules; `0` means no limit |
| `icmp_rate` | `100` | how many ICMP error messages may be generated per second |
| `wan_interface` | empty | only masquerade traffic that leaves through this interface; when empty, all interfaces except the TUN device |
| `mss_clamp` | `true` | clamp the MSS of TCP connections through the TUN device to the route MTU |
| `nft_table` | `gate64` | name of the nftables table gate64 uses (inet family); names other software commonly uses, such as `filter` and `nat`, are not allowed |
| `admin_listen` | `127.0.0.1:8064` | address of the admin backend; empty to run without it |
| `admin_tls_cert`, `admin_tls_key` | empty | HTTPS certificate and private key of the admin backend |
| `admin_hostnames` | empty | the host names by which the admin backend is reached; not needed for IP addresses or localhost |
| `state_dir` | `/var/lib/gate64` | state directory |
| `dns64_listen` | empty | addresses of DNS64: specific IPv6 addresses of the gateway (not `[::]`), one or more, all with the same port; empty to disable DNS64 |
| `dns64_upstream` | the servers in `/etc/resolv.conf` | upstream DNS servers of DNS64 |
| `dns64_exclude` | empty | AAAA records in these ranges are treated as absent; set it to `::/0` when the VMs have no IPv6 Internet access |

After changing the configuration or upgrading gate64, first run `sudo gate64 check`, which checks the configuration and the gateway's existing routes, then `sudo systemctl restart gate64` to apply it.

## Operations

- Logs: `journalctl -u gate64 -f`.
- To change the admin password: `sudo gate64 passwd` (add `-user NAME` to change the user name as well). All signed-in sessions end.
- `sudo systemctl reload gate64` (which sends the process SIGHUP) rebuilds the nftables table at once, but does not reread the configuration file. If another program deletes gate64's table (a firewall service that flushes the whole ruleset when it reloads, say), gate64 notices at once and re-creates it; until it is back, all traffic through the gateway is dropped, never passed without the whitelist.
- When the admin backend or DNS64 cannot start (because its address is not configured yet during boot, for example), the gateway forwards as usual and tries again every 5 seconds, logging the error.
- When gate64 starts again after an unclean exit (a crash, a forced kill, a power failure), it takes over the nftables table it left behind, and deletes the kernel's connections of pool addresses that no longer have a mapping, so that new clients do not receive replies meant for old connections.
- gate64 turns on IPv4 and IPv6 forwarding (`net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding`) when it starts, and leaves them on when it stops.
- On the Clients page, you can release one address mapping, or all revoked mappings at once. gate64 first deletes the kernel's connections of the address, and only then returns the address to the pool; the released client's connections may break, and it gets a new address the next time.
- The state directory `/var/lib/gate64` holds these files; back up the directory to keep all data:

| File | Contents |
|---|---|
| `state.json` | whitelist, whitelist switch, audit log |
| `admin.json` | admin account and password hash |
| `mappings.json` | IPv6 → IPv4 address mappings. Clients keep their pool addresses across restarts; a clean stop also saves how long each mapping has been idle, which carries on at the next start (downtime does not count) |
| `initial-admin-password` | the initial password generated on first start; deleted once the password is changed |

## Security

- By default the admin backend only listens on the gateway itself; an SSH tunnel is the recommended way in. To reach it over the network directly, configure `admin_tls_cert` and `admin_tls_key` as well, and listen only on an address of the management network.
- The admin backend only answers requests addressed to an IP address, `localhost` or a name in `admin_hostnames`, so that a malicious web page cannot reach it through DNS rebinding.
- Passwords are stored salted, with PBKDF2-HMAC-SHA256 (600,000 iterations). After 5 failed logins within 15 minutes from the same IPv4 address or IPv6 /64, logins from there are blocked for a while. Sessions expire after 2 hours without activity, or 24 hours after login. Requests that change something need a CSRF token. Logins and whitelist changes are recorded in the audit log.
- Through an SSH tunnel, all logins come from 127.0.0.1: other local users of the gateway could fail logins on purpose and lock the administrator out for a while. If that happens, wait 15 minutes or restart the service (a restart also ends signed-in sessions).
- Through the gateway, VMs can only reach outside IPv4 addresses: loopback, link-local, multicast and reserved addresses are always refused, private addresses by default, and the gateway's own services as well.
- The IPv4 side cannot open connections to VMs; only replies pass. Packets that come from anywhere but the TUN device with a source address in the pool are dropped, so forging a VM's pool address does not get around this either.
- "Port unreachable" and "protocol unreachable" are only accepted from the destination of the connection itself: a VM cannot forge them to disturb the connections of other VMs. "Packet too big" values below 1280 (the IPv6 minimum MTU) are taken as 1280, so they cannot push the path MTU to the gateway's public address very low.
- The well-known prefix `64:ff9b::/96` must not be used to reach private IPv4 addresses (RFC 6052 section 3.1), so `allow_private_ipv4 = true` requires your own prefix.

## Troubleshooting

**A VM cannot get through**

1. If the Whitelist drops counter on the Overview page is growing, or the VM appears on the Clients page, the whitelist refused it: add a rule.
2. On the VM, run `ip -6 route get 64:ff9b::223.5.5.5` and check that the next hop is the gateway.
3. On the gateway, run `sudo nft list table inet gate64` and `ip -6 route show dev nat64` to check that the rules and routes are there. The Overview page also lists why the translator dropped packets.

**gate64 refuses to start, and its log says "overlaps existing routes"**

The address pool (`pool4`), the NAT64 prefix, or an `ipv6_addr` outside the NAT64 prefix overlaps routes that already exist on the gateway: the subnet of a network interface lies inside the pool, for example. gate64 does not take those routes over: choose a `pool4`, `prefix` or `ipv6_addr` that does not overlap them. Routes broader than the pool (such as the default route) are no conflict. `sudo gate64 check` reports these conflicts too.

**A new VM gets "address unreachable"**

It did not get a pool address. Look at the drop reasons on the Overview page: “IPv4 pool exhausted” means that the pool is used up: release revoked mappings on the Clients page, or make `pool4` larger. “The /64 holds its maximum of pool addresses” means that this subnet reached `max_mappings_per_64`. If the Overview page notes, under the whitelist drops, that packets were dropped because a MAC added new source addresses too fast, the VM went over `new_sources_per_mac`.

**Docker runs on the gateway too**

Docker may set the default policy of the iptables `FORWARD` chain to `DROP` (the first line of `sudo iptables -S FORWARD` is then `-P FORWARD DROP`), which drops packets both before and after translation. Allow the TUN device's traffic in the `DOCKER-USER` chain (making these rules persistent is up to you):

```bash
sudo iptables -I DOCKER-USER -i nat64 -j ACCEPT
sudo iptables -I DOCKER-USER -o nat64 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo ip6tables -I DOCKER-USER -o nat64 -j ACCEPT
sudo ip6tables -I DOCKER-USER -i nat64 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

The last two are only needed when Docker manages ip6tables as well (an ip6tables `DOCKER-USER` chain exists). The whitelist is checked before this (in prerouting), so allowing `nat64` does not bypass it. The same goes for other firewalls such as firewalld: allow forwarding in both directions, "VM interface → `nat64`" (IPv6) and "`nat64` → outgoing interface" (IPv4).

**The gateway's own IPv6 address or default route disappears after a while**

Once IPv6 forwarding is on, the kernel stops processing router advertisements (RA) by default. If the gateway's IPv6 address or default route comes from SLAAC, set `accept_ra = 2` on the interface that receives the RAs (for example `net.ipv6.conf.eth0.accept_ra = 2` in a file under `/etc/sysctl.d/`); with systemd-networkd, set `IPv6AcceptRA=yes` in that interface's `.network` file.

**Large packets, HTTPS or SSH hang**

The IPv6 header is 20 bytes longer than the IPv4 header. gate64 translates ICMP messages such as "fragmentation needed" for path MTU discovery, and clamps the TCP MSS by default. If networks along the way filter ICMP, lower the MTU of the VMs' network interfaces a little.

## Development and testing

```bash
make check
```

Runs gofmt, go vet, the unit tests and the copyright notice check.

```bash
make e2e
```

The end-to-end test needs root, a kernel with IPv6 enabled, nftables and python3. In network namespaces, it builds the topology "IPv6 VM → gate64 → router → IPv4 server" and runs 61 checks: the IPv6, MAC and binding rules of the whitelist, its switch, and connections cut when rules are deleted; large TCP and UDP transfers in both directions; ICMP error messages and path MTU; the restrictions on private addresses and the gateway itself; IPv4 packets with forged pool addresses; a MAC client sending from 1,500 different /64s; deleting the kernel's connections when a mapping is released; DNS64; re-creating a deleted firewall table; recovery after a forced kill; a table of the same name that gate64 did not create, and conflicting routes; state kept across restarts; and more.

```bash
go test ./internal/web -run TestDevServer -devserver 127.0.0.1:8099
```

Starts an admin backend with simulated data, for working on its web pages (user `admin`, password `correct horse battery`).

Layout:

| Directory | Contents |
|---|---|
| `cmd/gate64` | the program: `run`, `passwd`, `check`, `version` |
| `internal/nat64` | RFC 7915 translator, RFC 6052 address mapping, checksums |
| `internal/pool` | dynamic IPv6 → IPv4 address pool |
| `internal/tun`, `internal/netcfg` | TUN device; routes and sysctls |
| `internal/firewall` | nftables table and whitelist |
| `internal/conntrack` | deleting the kernel's connection tracking entries over netlink |
| `internal/gateway` | puts the parts together into the gateway |
| `internal/store`, `internal/auth` | storage of the whitelist and audit log; admin account |
| `internal/web` | HTTP API and embedded web pages of the admin backend |
| `internal/dns64` | DNS64 forwarder |
| `internal/config` | configuration file parsing |
| `deploy` | configuration example, systemd service |
| `scripts/copyright.sh` | checking and changing the copyright notices |
| `test` | end-to-end test |

## License

Copyright 2026 polyahub

gate64 is released under the [Apache License 2.0](LICENSE); see [NOTICE](NOTICE) for the attribution. Every source file starts with a copyright notice and the identifier `SPDX-License-Identifier: Apache-2.0`, and `gate64 version` and the footer of the admin backend show the copyright as well.

Where the copyright notices are, how to change the holder and the year, and how to handle contributors and third-party code: see [docs/COPYRIGHT.md](docs/COPYRIGHT.md) (in Chinese).

gate64 has no third-party dependencies. The binary contains the Go runtime and standard library, which are under the BSD-3-Clause license.
