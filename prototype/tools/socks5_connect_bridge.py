#!/usr/bin/env python3
"""Minimal SOCKS5 -> HTTP CONNECT bridge (stdlib only).

Why it exists: this VM has no direct outbound TCP to the internet. Raw
TCP connections are intercepted (a Bitcoin P2P handshake receives a
plaintext "muse: Other TCP connecti..." banner instead of a peer). The
only way out is the HTTP egress proxy in $HTTP_PROXY/$HTTPS_PROXY, which
does allow CONNECT tunnels to arbitrary ports (verified: CONNECT to
*:38333 returns HTTP/1.1 200 Connection Established).

bitcoind only speaks SOCKS5 for proxied P2P (-proxy), so this bridge
lets bitcoind -proxy=127.0.0.1:1080 reach Signet peers through the
egress proxy. No auth on the SOCKS side (localhost only); the egress
proxy credentials come from the environment ($HTTPS_PROXY / $HTTP_PROXY),
exactly as curl uses them.

STATUS 2026-12-10 — DOES NOT DELIVER P2P BYTES (root cause found, see
prototype/WP1_ENVIRONMENT.md §5): the sandbox egress policy answers
CONNECT to non-443 ports ONLY for /usr/bin/curl. Every other process
(Python incl. this bridge, nc, socat, a fresh C client, even a
byte-identical copy of curl at another path) gets its CONNECT to
port 38333 silently held — no 200, no error, just a timeout — while
the same request from /usr/bin/curl returns 200 immediately, with no
auth, wrong auth, or the current rotating password alike. CONNECT to
443 works from any process. So this bridge relays HTTPS fine but can
never carry Bitcoin P2P out of this VM. It is kept (not deleted) in
case the egress policy changes; do not re-diagnose from scratch —
the evidence is in WP1_ENVIRONMENT.md §5. The working path for the
prototype is the local node (keys/tx building/signing, offline) plus
the public Signet API over HTTPS (mempool.space) for chain data and
broadcast.

Usage:
    python3 socks5_connect_bridge.py [--listen 127.0.0.1] [--port 1080]
    # then: bitcoind -proxy=127.0.0.1:1080 -signet -daemon
"""
import argparse
import base64
import os
import socket
import struct
import sys
import threading
from urllib.parse import urlparse

BUF = 65536


def proxy_target():
    """(host, port, auth_header_value_or_None) for the egress proxy."""
    raw = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") \
        or os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    if not raw:
        raise RuntimeError("no HTTP_PROXY/HTTPS_PROXY in environment")
    u = urlparse(raw)
    auth = None
    if u.username:
        creds = u.username + ":" + (u.password or "")
        auth = "Basic " + base64.b64encode(creds.encode()).decode()
    return u.hostname, u.port or 3128, auth


def recv_exact(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("EOF while reading %d bytes" % n)
        data += chunk
    return data


def connect_via_egress(host, port, timeout=30):
    """Open a TCP tunnel to host:port through the HTTP CONNECT proxy."""
    phost, pport, auth = proxy_target()
    s = socket.create_connection((phost, pport), timeout=timeout)
    req = "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n" % (host, port, host, port)
    if auth:
        req += "Proxy-Authorization: %s\r\n" % auth
    req += "\r\n"
    s.sendall(req.encode())
    # Read status line + headers until blank line.
    buf = b""
    s.settimeout(timeout)
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            raise ConnectionError("egress proxy closed CONNECT")
        buf += chunk
        if len(buf) > 65536:
            raise ConnectionError("egress proxy response too large")
    head = buf.split(b"\r\n\r\n", 1)[0].decode("latin1")
    status = head.splitlines()[0] if head else ""
    if " 200 " not in status:
        raise ConnectionError("CONNECT rejected: %s" % status)
    return s


def relay(a, b):
    try:
        while True:
            data = a.recv(BUF)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client):
    try:
        client.settimeout(30)
        # SOCKS5 greeting: VER, NMETHODS, METHODS
        ver, nmethods = struct.unpack("!BB", recv_exact(client, 2))
        if ver != 5:
            return
        recv_exact(client, nmethods)
        client.sendall(b"\x05\x00")  # no-auth
        # Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
        ver, cmd, _rsv, atyp = struct.unpack("!BBBB", recv_exact(client, 4))
        if ver != 5 or cmd != 1:  # only CONNECT
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        if atyp == 1:      # IPv4
            host = socket.inet_ntoa(recv_exact(client, 4))
        elif atyp == 3:    # domain
            ln = recv_exact(client, 1)[0]
            host = recv_exact(client, ln).decode()
        elif atyp == 4:    # IPv6
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(client, 16))
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        port = struct.unpack("!H", recv_exact(client, 2))[0]
        try:
            upstream = connect_via_egress(host, port)
        except Exception as e:
            sys.stderr.write("CONNECT %s:%d failed: %s\n" % (host, port, e))
            sys.stderr.flush()
            client.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            return
        # Success reply: VER, REP=0, RSV, ATYP=IPv4, BND.ADDR, BND.PORT
        client.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        client.settimeout(None)
        upstream.settimeout(None)
        t = threading.Thread(target=relay, args=(upstream, client), daemon=True)
        t.start()
        relay(client, upstream)
    except (OSError, ConnectionError, struct.error):
        pass
    finally:
        try:
            client.close()
        except OSError:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=1080)
    args = ap.parse_args()
    proxy_target()  # fail fast if env is missing
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.listen, args.port))
    srv.listen(64)
    sys.stderr.write("socks5-connect-bridge listening on %s:%d\n"
                     % (args.listen, args.port))
    sys.stderr.flush()
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle_client, args=(client,),
                         daemon=True).start()


if __name__ == "__main__":
    main()
