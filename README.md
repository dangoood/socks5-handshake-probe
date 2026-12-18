# socks5-handshake-probe

A zero-dependency Python CLI that probes a SOCKS5 or HTTP CONNECT proxy
and times **each phase of the handshake separately** — TCP connect,
greeting/auth, and the CONNECT request — so a slow or broken proxy
tells you where it stalls instead of just timing out.

Inspired by the many small proxy diagnostics people bolt onto
sing-box / Xray setups, but written from scratch with only the
standard library.

## Usage

```bash
# Bare host:port is treated as SOCKS5
python3 probe.py 127.0.0.1:1080

# With credentials and a custom target
python3 probe.py socks5://user:pass@127.0.0.1:1080 --target example.com:443

# HTTP CONNECT proxy
python3 probe.py http://127.0.0.1:8080

# Repeat and summarise, or emit JSON for scripts
python3 probe.py 127.0.0.1:1080 --repeat 5
python3 probe.py 127.0.0.1:1080 --json
```

Example output:

```
  tcp_connect_ms: 1.24
     greeting_ms: 0.61
     auth_method: none
      connect_ms: 42.87
      reply_code: 0
           reply: succeeded
   bound_address: 0.0.0.0:0
        total_ms: 44.91
```

## What it checks

- SOCKS5 greeting and the auth method the proxy picks
  (none, or username/password per RFC 1929)
- The CONNECT reply code, decoded into plain language
  (host unreachable, connection refused, …)
- The bound address the proxy reports
- HTTP CONNECT status line for `http://` proxies, with optional
  `Proxy-Authorization: Basic` credentials

Exit code is `0` only when every run succeeds, so it drops into
health-check scripts and CI smoke tests as-is.

## Requirements

Python 3.8+. No third-party packages.

## License

MIT
