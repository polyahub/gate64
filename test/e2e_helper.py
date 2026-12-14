#!/usr/bin/env python3
# Copyright 2026 polyahub
# SPDX-License-Identifier: Apache-2.0
"""Traffic generators and admin API client for test/e2e.sh.

Every command exits 0 when the check passes and 3 when it fails (any other
code is a bug in this script).

IPv4-only server:
    serve                       TCP 5001, UDP echo 5002, UDP stream 5003
    dns-server                  answers on UDP 53 (see dns_server)
    listen ADDR PORT            accept TCP connections and close them
IPv6-only client (set SRC=address to choose the source address):
    tcp-get HOST SIZE           download SIZE bytes, compare sha256
    tcp-put HOST SIZE           upload SIZE bytes, compare sha256
    udp-echo HOST SIZE          one datagram there and back
    udp-blocked HOST            expect no UDP answer at all
    udp-refused HOST PORT       expect ICMP port unreachable
    pmtu HOST SIZE EXPECT       expect the path MTU to drop to EXPECT
    connect-fails HOST PORT     expect a TCP connection to fail
    stream-cut HOST CMD...      receive a UDP stream, run CMD, expect the
                                stream to stop
    dns SERVER NAME EXPECT      expect the AAAA records EXPECT (comma list)
    dns-blocked SERVER NAME     expect no DNS answer
Admin API (run on the gateway):
    api URL STATE_DIR METHOD PATH [JSON]
    api-unauth URL METHOD PATH  print the status code of an anonymous call
Attacks:
    spoof-udp SRC SPORT DST DPORT
                                IPv4 datagram from an address that is not
                                local (IP_TRANSPARENT)
    spoof-syn SRC SPORT DST DPORT SECONDS
                                IPv4 TCP SYN(s) from an address that is not
                                local, for SECONDS
    udp-silent PORT SECONDS     expect no datagram on [::]:PORT
    connect4-fails SPORT HOST PORT
                                expect an IPv4 TCP connection from local
                                port SPORT to fail
    spray IFACE GWMAC COUNT DST DPORT
                                COUNT UDP datagrams to DST, each from its own
                                source address in its own /64, sent as raw
                                Ethernet frames to GWMAC
Kernel state:
    ct-count SRC                print how many IPv4 connections the kernel
                                tracks with original source SRC
"""
import hashlib
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

TCP_PORT, UDP_PORT, STREAM_PORT = 5001, 5002, 5003


def det_bytes(n, seed=64):
    return random.Random(seed).randbytes(n)


def fail(msg):
    print("FAIL: " + msg, file=sys.stderr)
    sys.exit(3)


# ----------------------------------------------------------------------
# server side
# ----------------------------------------------------------------------

def recv_line(c):
    buf = b""
    while not buf.endswith(b"\n"):
        d = c.recv(1)
        if not d:
            break
        buf += d
    return buf.decode().strip()


def tcp_conn(c):
    with c:
        cmd, size = recv_line(c).split()
        size = int(size)
        if cmd == "GET":
            data = det_bytes(size)
            c.sendall(hashlib.sha256(data).hexdigest().encode() + b"\n" + data)
        elif cmd == "PUT":
            h, got = hashlib.sha256(), 0
            while got < size:
                d = c.recv(65536)
                if not d:
                    break
                h.update(d)
                got += len(d)
            c.sendall(h.hexdigest().encode() + b"\n")


def tcp_server():
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", TCP_PORT))
    ls.listen(16)
    while True:
        c, _ = ls.accept()
        threading.Thread(target=tcp_conn, args=(c,), daemon=True).start()


def udp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", UDP_PORT))
    while True:
        data, peer = s.recvfrom(65535)
        s.sendto(data, peer)


def stream_server():
    """Sends a datagram every 50 ms to the last subscriber."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", STREAM_PORT))
    s.settimeout(0.05)
    peer, seq = None, 0
    while True:
        try:
            _, peer = s.recvfrom(100)
        except socket.timeout:
            pass
        if peer:
            seq += 1
            try:
                s.sendto(struct.pack("!I", seq), peer)
            except OSError:
                pass


def serve():
    for fn in (tcp_server, udp_server, stream_server):
        threading.Thread(target=fn, daemon=True).start()
    print("ready", flush=True)
    while True:
        time.sleep(3600)


def listen(addr, port):
    ls = socket.socket(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((addr, port))
    ls.listen(16)
    print("ready", flush=True)
    while True:
        c, _ = ls.accept()
        c.close()


def parse_question(msg):
    off, labels = 12, []
    while msg[off]:
        labels.append(msg[off + 1:off + 1 + msg[off]].decode().lower())
        off += 1 + msg[off]
    qtype = struct.unpack("!H", msg[off + 1:off + 3])[0]
    return ".".join(labels), qtype, off + 5


def dns_server():
    """A tiny authoritative server: v4only.test and its subdomains have only
    an A record (198.51.100.2), dual.test has A and AAAA records, anything
    else is NXDOMAIN."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 53))
    print("ready", flush=True)
    while True:
        msg, peer = s.recvfrom(4096)
        try:
            name, qtype, qend = parse_question(msg)
        except (IndexError, struct.error, UnicodeDecodeError):
            continue
        answers, rcode = [], 0
        if name == "v4only.test" or name.endswith(".v4only.test") or name == "dual.test":
            if qtype == 1:
                answers.append((1, socket.inet_aton("198.51.100.2")))
            elif qtype == 28 and name == "dual.test":
                answers.append((28, socket.inet_pton(socket.AF_INET6, "2001:db8:99::1")))
        else:
            rcode = 3
        flags = 0x8400 | (msg[2] & 0x01) << 8 | rcode  # QR, AA, copy RD
        out = msg[:2] + struct.pack("!HHHHH", flags, 1, len(answers), 0, 0) + msg[12:qend]
        for typ, rdata in answers:
            out += struct.pack("!HHHIH", 0xC00C, typ, 1, 60, len(rdata)) + rdata
        s.sendto(out, peer)


# ----------------------------------------------------------------------
# client side
# ----------------------------------------------------------------------

def sock6(kind):
    s = socket.socket(socket.AF_INET6, kind)
    if os.environ.get("SRC"):
        s.bind((os.environ["SRC"], 0))
    return s


def connect(host, port, timeout=10):
    s = sock6(socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((host, port))
    return s


def tcp_get(host, size):
    t = time.time()
    s = connect(host, TCP_PORT, 60)
    s.sendall(f"GET {size}\n".encode())
    want = recv_line(s)
    h, got = hashlib.sha256(), 0
    while got < size:
        d = s.recv(65536)
        if not d:
            break
        h.update(d)
        got += len(d)
    if got != size or h.hexdigest() != want:
        fail(f"tcp-get: received {got}/{size} bytes, sha256 match={h.hexdigest() == want}")
    print(f"tcp-get: {size} bytes, sha256 OK ({time.time() - t:.1f}s)")


def tcp_put(host, size):
    t = time.time()
    data = det_bytes(size, seed=6)
    s = connect(host, TCP_PORT, 60)
    s.sendall(f"PUT {size}\n".encode() + data)
    if recv_line(s) != hashlib.sha256(data).hexdigest():
        fail("tcp-put: sha256 mismatch")
    print(f"tcp-put: {size} bytes, sha256 OK ({time.time() - t:.1f}s)")


def udp_echo(host, size):
    s = sock6(socket.SOCK_DGRAM)
    s.settimeout(1)
    s.connect((host, UDP_PORT))
    data = det_bytes(size, seed=size)
    last = None
    for attempt in range(5):
        try:
            s.send(data)
            got = s.recv(65535)
        except OSError as e:  # timeout, or an ICMP error reported on the socket
            last = e
            continue
        if got != data:
            fail(f"udp-echo {size}: payload mismatch")
        print(f"udp-echo: {size} bytes OK (attempt {attempt + 1})")
        return
    fail(f"udp-echo {size}: no answer ({last!r})")


def udp_blocked(host):
    s = sock6(socket.SOCK_DGRAM)
    s.settimeout(0.7)
    s.connect((host, UDP_PORT))
    for _ in range(3):
        try:
            s.send(b"blocked?")
            s.recv(100)
        except socket.timeout:
            continue
        except OSError as e:
            fail(f"udp-blocked: got an error instead of silence: {e!r}")
        fail("udp-blocked: got an answer")
    print("udp-blocked: no answer OK")


def udp_refused(host, port):
    s = sock6(socket.SOCK_DGRAM)
    s.settimeout(1)
    s.connect((host, port))
    for _ in range(3):
        s.send(b"anyone?")
        try:
            s.recv(100)
        except ConnectionRefusedError:
            print("udp-refused: ICMPv6 port unreachable OK")
            return
        except socket.timeout:
            continue
        fail("udp-refused: unexpected answer")
    fail("udp-refused: no ICMPv6 port unreachable received")


IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO, IPV6_MTU = 23, 2, 24


def pmtu(host, size, expect):
    s = sock6(socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, IPV6_MTU_DISCOVER, IPV6_PMTUDISC_DO)
    s.connect((host, UDP_PORT))
    mtu = 0
    for _ in range(10):
        try:
            s.send(b"x" * size)
        except OSError:
            pass  # EMSGSIZE once the smaller path MTU is known
        time.sleep(0.3)
        mtu = s.getsockopt(socket.IPPROTO_IPV6, IPV6_MTU)
        if mtu == expect:
            print(f"pmtu: path MTU {mtu} OK")
            return
    fail(f"pmtu: path MTU is {mtu}, expected {expect}")


def connect_fails(host, port):
    try:
        connect(host, port, timeout=3).close()
    except OSError as e:
        print(f"connect-fails: {e.__class__.__name__} OK")
        return
    fail(f"connect-fails: connection to [{host}]:{port} succeeded")


def stream_cut(host, cmd):
    s = sock6(socket.SOCK_DGRAM)
    s.settimeout(0.2)
    s.connect((host, STREAM_PORT))
    s.send(b"subscribe")
    got, deadline = 0, time.time() + 2
    while time.time() < deadline:
        try:
            s.recv(100)
            got += 1
        except (socket.timeout, OSError):
            pass
    if got < 10:
        fail(f"stream-cut: the stream did not flow before the cut ({got} datagrams)")
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    t = time.time() + 0.5  # datagrams already in flight
    while time.time() < t:
        try:
            s.recv(100)
        except (socket.timeout, OSError):
            pass
    late, deadline = 0, time.time() + 3
    while time.time() < deadline:
        try:
            s.recv(100)
            late += 1
        except (socket.timeout, OSError):
            pass
    if late:
        fail(f"stream-cut: {late} datagrams still arrived after the cut")
    print(f"stream-cut: {got} datagrams before the cut, none after OK")


def dns_query(server, name, timeout=2):
    q = struct.pack("!HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    for label in name.rstrip(".").split("."):
        q += bytes([len(label)]) + label.encode()
    q += b"\x00" + struct.pack("!HH", 28, 1)
    s = sock6(socket.SOCK_DGRAM)
    s.settimeout(timeout)
    s.sendto(q, (server, 53))
    r, _ = s.recvfrom(4096)
    if r[:2] != q[:2]:
        fail("dns: wrong message ID")
    an = struct.unpack("!H", r[6:8])[0]
    off, addrs = len(q), []
    for _ in range(an):
        while r[off] != 0 and r[off] & 0xC0 != 0xC0:
            off += 1 + r[off]
        off += 2 if r[off] & 0xC0 == 0xC0 else 1
        typ, _, _, rdl = struct.unpack("!HHIH", r[off:off + 10])
        off += 10
        if typ == 28:
            addrs.append(str(ipaddress.IPv6Address(r[off:off + rdl])))
        off += rdl
    return sorted(addrs)


def dns(server, name, expect):
    want = sorted(str(ipaddress.IPv6Address(a)) for a in expect.split(",") if a)
    got = dns_query(server, name)
    if got != want:
        fail(f"dns {name}: got {got}, expected {want}")
    print(f"dns {name}: {' '.join(got) or '(no AAAA)'} OK")


def dns_blocked(server, name):
    try:
        dns_query(server, name)
    except socket.timeout:
        print("dns-blocked: no answer OK")
        return
    fail("dns-blocked: got an answer")


# ----------------------------------------------------------------------
# admin API
# ----------------------------------------------------------------------

def http_call(url, method, path, data=None, cookie=None, csrf=None):
    req = urllib.request.Request(url + path, method=method)
    if data is not None:
        req.data = json.dumps(data).encode()
        req.add_header("Content-Type", "application/json")
    if cookie:
        req.add_header("Cookie", cookie)
    if csrf:
        req.add_header("X-CSRF-Token", csrf)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.headers, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, json.loads(e.read() or b"null")


def api(url, state_dir, method, path, body=None):
    """Logs in with the initial admin password. PBKDF2 makes logging in
    slow, so the session is cached next to the state directory."""
    cache = state_dir.rstrip("/") + ".session"
    data = json.loads(body) if body else None
    sess = json.load(open(cache)) if os.path.exists(cache) else None
    for _ in range(2):
        if sess is None:
            password = open(os.path.join(state_dir, "initial-admin-password")).read().strip()
            code, headers, out = http_call(url, "POST", "/api/login",
                                           {"username": "admin", "password": password})
            if code != 200:
                fail(f"login: {code} {out}")
            sess = {"cookie": headers["Set-Cookie"].split(";")[0], "csrf": out["csrf_token"]}
            with open(cache, "w") as f:
                json.dump(sess, f)
        code, _, out = http_call(url, method, path, data, sess["cookie"], sess["csrf"])
        if code == 401:  # the session is gone (restart): log in again
            sess = None
            continue
        if code >= 300:
            fail(f"{method} {path}: {code} {out}")
        print(json.dumps(out, ensure_ascii=False))
        return
    fail(f"{method} {path}: still unauthorized after logging in")


def api_unauth(url, method, path):
    code, _, _ = http_call(url, method, path, {} if method != "GET" else None)
    print(code)


# ----------------------------------------------------------------------
# attacks
# ----------------------------------------------------------------------

# Binding to an address that is not local; unlike IP_FREEBIND, this also
# lets packets from it be routed.
IP_TRANSPARENT = 19


def spoof_udp(src, sport, dst, dport):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
    s.bind((src, sport))
    s.sendto(b"spoofed", (dst, dport))


def spoof_syn(src, sport, dst, dport, seconds):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_IP, IP_TRANSPARENT, 1)
    s.bind((src, sport))
    s.setblocking(False)
    try:
        s.connect((dst, dport))
    except BlockingIOError:
        pass
    time.sleep(seconds)  # the kernel retransmits the SYN meanwhile
    s.close()


def udp_silent(port, seconds):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind(("::", port))
    s.settimeout(seconds)
    print("ready", flush=True)
    try:
        data, peer = s.recvfrom(2048)
    except socket.timeout:
        return
    fail(f"received {data!r} from {peer[0]} port {peer[1]}")


def connect4_fails(sport, host, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", sport))
    s.settimeout(3)
    try:
        s.connect((host, port))
    except OSError as e:
        print(f"refused as expected: {e}")
        return
    fail(f"connected to {host} port {port} from local port {sport}")


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def spray(iface, gwmac, count, dst, dport):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    mac = bytes.fromhex(open(f"/sys/class/net/{iface}/address").read().strip().replace(":", ""))
    eth = bytes.fromhex(gwmac.replace(":", "")) + mac + b"\x86\xdd"
    dst6 = ipaddress.IPv6Address(dst).packed
    payload = b"spray"
    ulen = 8 + len(payload)
    for i in range(count):
        # 2001:db8:<0x1000 + i>::1 - a different /64 for every packet
        src6 = ipaddress.IPv6Address(f"2001:db8:{0x1000 + i:x}::1").packed
        udp = struct.pack("!HHHH", 40000, dport, ulen, 0) + payload
        pseudo = src6 + dst6 + struct.pack("!I3xB", ulen, 17)
        c = csum(pseudo + udp) or 0xFFFF
        udp = udp[:6] + struct.pack("!H", c) + udp[8:]
        ip6 = struct.pack("!IHBB", 6 << 28, ulen, 17, 64) + src6 + dst6
        s.send(eth + ip6 + udp)
        if i % 64 == 63:
            time.sleep(0.01)  # stay below the veth and TUN queue lengths
    print(f"sent {count} datagrams from {count} different /64s")


def ct_count(src):
    """Dumps the kernel's IPv4 connection tracking table over netlink
    (ctnetlink), independently of gate64's own implementation."""
    netlink_netfilter, ctnetlink, ct_get, dump = 12, 1, 1, 0x300
    s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, netlink_netfilter)
    s.bind((0, 0))
    body = struct.pack("BBH", socket.AF_INET, 0, 0)
    s.send(struct.pack("=IHHII", 16 + len(body), ctnetlink << 8 | ct_get, 1 | dump, 1, 0) + body)
    want = socket.inet_aton(src)

    def attrs(b):
        while len(b) >= 4:
            length, typ = struct.unpack_from("=HH", b)
            if length < 4 or length > len(b):
                return
            yield typ & 0x3FFF, b[4:length]
            b = b[(length + 3) & ~3:]

    def orig_src(payload):
        for typ, tup in attrs(payload):
            if typ == 1:  # CTA_TUPLE_ORIG
                for t2, ip in attrs(tup):
                    if t2 == 1:  # CTA_TUPLE_IP
                        for t3, v in attrs(ip):
                            if t3 == 1:  # CTA_IP_V4_SRC
                                return v
        return None

    n = 0
    while True:
        data, off = s.recv(1 << 20), 0
        while off + 16 <= len(data):
            length, typ = struct.unpack_from("=IH", data, off)
            if length < 16:
                fail("ct-count: bad netlink message")
            if typ == 3:  # NLMSG_DONE
                print(n)
                return
            if typ == 2:  # NLMSG_ERROR
                err = struct.unpack_from("=i", data, off + 16)[0]
                if err:
                    fail(f"ct-count: netlink error {err}")
            elif orig_src(data[off + 20:off + length]) == want:
                n += 1
            off += (length + 3) & ~3


COMMANDS = {
    "ct-count": (ct_count, [str]),
    "spoof-udp": (spoof_udp, [str, int, str, int]),
    "spoof-syn": (spoof_syn, [str, int, str, int, float]),
    "udp-silent": (udp_silent, [int, float]),
    "connect4-fails": (connect4_fails, [int, str, int]),
    "spray": (spray, [str, str, int, str, int]),
    "serve": (serve, []),
    "dns-server": (dns_server, []),
    "listen": (listen, [str, int]),
    "tcp-get": (tcp_get, [str, int]),
    "tcp-put": (tcp_put, [str, int]),
    "udp-echo": (udp_echo, [str, int]),
    "udp-blocked": (udp_blocked, [str]),
    "udp-refused": (udp_refused, [str, int]),
    "pmtu": (pmtu, [str, int, int]),
    "connect-fails": (connect_fails, [str, int]),
    "dns": (dns, [str, str, str]),
    "dns-blocked": (dns_blocked, [str, str]),
    "api-unauth": (api_unauth, [str, str, str]),
}


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "stream-cut" and len(args) >= 2:
        stream_cut(args[0], args[1:])
    elif cmd == "api" and len(args) in (4, 5):
        api(*args)
    elif cmd in COMMANDS and len(args) == len(COMMANDS[cmd][1]):
        fn, types = COMMANDS[cmd]
        fn(*(t(a) for t, a in zip(types, args)))
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
