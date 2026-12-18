#!/usr/bin/env python3
"""Probe a SOCKS5 or HTTP CONNECT proxy handshake, step by step.

Zero dependencies (standard library only). It times each phase of the
handshake separately -- TCP connect, greeting/auth, and the CONNECT
request -- so a slow or broken proxy tells you *where* it stalls,
instead of just failing with a generic timeout.

Examples:
    python3 probe.py 127.0.0.1:1080
    python3 probe.py socks5://user:pass@127.0.0.1:1080 --target example.com:443
    python3 probe.py http://127.0.0.1:8080 --json
    python3 probe.py 127.0.0.1:1080 --repeat 5
"""

import argparse
import base64
import json
import socket
import struct
import sys
import time
from urllib.parse import unquote, urlparse

SOCKS_REPLIES = {
    0: "succeeded",
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


def recv_exact(sock, count):
    chunks = []
    remaining = count
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("proxy closed the connection early")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def parse_proxy(raw):
    """Return (scheme, host, port, username, password)."""
    if "://" not in raw:
        raw = "socks5://" + raw
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in ("socks5", "socks5h", "http"):
        raise ValueError(f"unsupported scheme: {scheme!r} (use socks5 or http)")
    if not parsed.hostname:
        raise ValueError("proxy address is missing a host")
    default_port = 1080 if scheme.startswith("socks") else 8080
    return (
        scheme,
        parsed.hostname,
        parsed.port or default_port,
        unquote(parsed.username) if parsed.username else None,
        unquote(parsed.password) if parsed.password else None,
    )


def parse_target(raw):
    host, sep, port = raw.rpartition(":")
    if not sep or not host:
        raise ValueError(f"target must look like host:port, got {raw!r}")
    return host, int(port)


def encode_address(host):
    """Encode a host as a SOCKS5 address (ATYP + address bytes)."""
    try:
        return b"\x01" + socket.inet_aton(host)
    except OSError:
        pass
    try:
        return b"\x04" + socket.inet_pton(socket.AF_INET6, host)
    except OSError:
        pass
    encoded = host.encode("idna")
    if len(encoded) > 255:
        raise ValueError("target hostname is too long for SOCKS5")
    return b"\x03" + bytes([len(encoded)]) + encoded


def read_bound_address(sock, atyp):
    if atyp == 1:
        return socket.inet_ntoa(recv_exact(sock, 4))
    if atyp == 4:
        return socket.inet_ntop(socket.AF_INET6, recv_exact(sock, 16))
    if atyp == 3:
        length = recv_exact(sock, 1)[0]
        return recv_exact(sock, length).decode("idna", "replace")
    raise ConnectionError(f"proxy replied with unknown address type {atyp}")


def probe_socks5(host, port, username, password, target_host, target_port, timeout):
    phases = {}
    started = time.perf_counter()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        phases["tcp_connect_ms"] = round((time.perf_counter() - started) * 1000, 2)

        # Greeting: offer no-auth, plus username/password when we have them.
        methods = [0x00] + ([0x02] if username else [])
        mark = time.perf_counter()
        sock.sendall(bytes([0x05, len(methods), *methods]))
        version, chosen = recv_exact(sock, 2)
        if version != 0x05:
            raise ConnectionError(f"not a SOCKS5 proxy (version byte {version})")
        if chosen == 0xFF:
            raise ConnectionError("proxy accepted none of the offered auth methods")
        phases["greeting_ms"] = round((time.perf_counter() - mark) * 1000, 2)
        phases["auth_method"] = {0: "none", 2: "username/password"}.get(
            chosen, f"unknown ({chosen})"
        )

        if chosen == 0x02:
            if not username:
                raise ConnectionError("proxy wants username/password but none was given")
            user = username.encode()
            secret = (password or "").encode()
            if len(user) > 255 or len(secret) > 255:
                raise ValueError("username and password must be at most 255 bytes")
            mark = time.perf_counter()
            sock.sendall(b"\x01" + bytes([len(user)]) + user
                         + bytes([len(secret)]) + secret)
            _, status = recv_exact(sock, 2)
            if status != 0:
                raise ConnectionError("username/password authentication failed")
            phases["auth_ms"] = round((time.perf_counter() - mark) * 1000, 2)

        mark = time.perf_counter()
        request = (b"\x05\x01\x00" + encode_address(target_host)
                   + struct.pack("!H", target_port))
        sock.sendall(request)
        version, reply, _, atyp = recv_exact(sock, 4)
        bound_host = read_bound_address(sock, atyp)
        bound_port = struct.unpack("!H", recv_exact(sock, 2))[0]
        phases["connect_ms"] = round((time.perf_counter() - mark) * 1000, 2)
        phases["reply_code"] = reply
        phases["reply"] = SOCKS_REPLIES.get(reply, f"unknown reply {reply}")
        phases["bound_address"] = f"{bound_host}:{bound_port}"
        if reply != 0:
            raise ConnectionError(f"CONNECT failed: {phases['reply']}")
    phases["total_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return phases


def probe_http(host, port, username, password, target_host, target_port, timeout):
    phases = {}
    started = time.perf_counter()
    authority = f"{target_host}:{target_port}"
    lines = [
        f"CONNECT {authority} HTTP/1.1",
        f"Host: {authority}",
        "Proxy-Connection: keep-alive",
    ]
    if username:
        token = base64.b64encode(f"{username}:{password or ''}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode()

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        phases["tcp_connect_ms"] = round((time.perf_counter() - started) * 1000, 2)
        mark = time.perf_counter()
        sock.sendall(request)
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("proxy closed the connection early")
            buffer += chunk
            if len(buffer) > 65536:
                raise ConnectionError("proxy response headers are unreasonably large")
        phases["connect_ms"] = round((time.perf_counter() - mark) * 1000, 2)
        status_line = buffer.split(b"\r\n", 1)[0].decode("latin-1")
        phases["status_line"] = status_line
        parts = status_line.split(" ", 2)
        code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        phases["reply_code"] = code
        if code != 200:
            raise ConnectionError(f"CONNECT failed: {status_line}")
    phases["total_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return phases


def run_once(proxy, target, timeout):
    scheme, host, port, username, password = proxy
    target_host, target_port = target
    probe = probe_http if scheme == "http" else probe_socks5
    return probe(host, port, username, password, target_host, target_port, timeout)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Time each phase of a SOCKS5 / HTTP CONNECT proxy handshake.")
    parser.add_argument("proxy", help="host:port, socks5://[user:pass@]host:port, "
                                      "or http://host:port")
    parser.add_argument("--target", default="example.com:80",
                        help="host:port to CONNECT to (default: example.com:80)")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="per-phase timeout in seconds (default: 10)")
    parser.add_argument("--repeat", type=int, default=1,
                        help="run the probe N times and summarise totals")
    parser.add_argument("--json", action="store_true", help="print JSON")
    args = parser.parse_args(argv)

    try:
        proxy = parse_proxy(args.proxy)
        target = parse_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))

    results, failures = [], []
    for _ in range(max(1, args.repeat)):
        try:
            results.append(run_once(proxy, target, args.timeout))
        except (OSError, ConnectionError, ValueError) as exc:
            failures.append(str(exc))

    if args.json:
        print(json.dumps({"proxy": f"{proxy[0]}://{proxy[1]}:{proxy[2]}",
                          "target": f"{target[0]}:{target[1]}",
                          "runs": results, "failures": failures}, indent=2))
    else:
        for result in results:
            for key, value in result.items():
                print(f"{key:>16}: {value}")
            print()
        for failure in failures:
            print(f"failed: {failure}", file=sys.stderr)
        if len(results) > 1:
            totals = sorted(r["total_ms"] for r in results)
            print(f"total_ms  min={totals[0]}  median={totals[len(totals) // 2]}"
                  f"  max={totals[-1]}  ok={len(results)}/{len(results) + len(failures)}")
    return 0 if results and not failures else 1


if __name__ == "__main__":
    sys.exit(main())
