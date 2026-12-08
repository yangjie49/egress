# egress

A single-file SOCKS5 + HTTP CONNECT forward proxy whose only job is to hand
every connection to an upstream HTTP CONNECT proxy, verbatim.

Written because a box behind a single outbound chokepoint needed to serve
ordinary SOCKS5 clients without teaching each of them the chokepoint's dialect.

```
client ──SOCKS5──▶ egress ──HTTP CONNECT──▶ upstream ──▶ target
client ──CONNECT─▶
```

The target address is forwarded **as typed by the client** — `egress` never
resolves it. The upstream therefore sees the original hostname and applies its
own routing rules, which is what makes this equivalent to `socks5h` and why
there is no DNS leak.

## Design notes

Three things hand-rolled proxies usually get wrong. All three are explicit here.

| Problem | Handling |
| --- | --- |
| A peer that connects and goes silent pins a connection forever | The entire handshake runs under `asyncio.timeout(first_byte_timeout)` |
| One direction hits EOF and the relay tears down both, truncating the response | On EOF only the write side is shut down (`write_eof`); both directions are gathered before closing |
| Half the address space is untested (IPv6) | All three SOCKS5 `ATYP` forms are supported, and HTTP CONNECT accepts authority form such as `[::1]:443` |

Other deliberate choices:

- **Credentials never touch disk in plaintext.** The password is read from
  `$CREDENTIALS_DIRECTORY` (systemd `LoadCredential=`) with a file path as
  fallback. It is compared with `hmac.compare_digest`.
- **Source filtering.** Only addresses listed in `allow_sources` (plus loopback
  by default) are accepted; anything else is rejected and logged.
- **Bounded concurrency** via an `asyncio.Semaphore` — `max_conns`, default 64.
- **Logs record the error class and source IP only** — never targets, URLs, or
  credentials.

## Requirements

- Python 3.11+ (`asyncio.timeout`, `tuple[str, int]` annotations)
- An upstream that speaks `HTTP CONNECT`

## Run

```bash
sudo install -d /etc/egress
sudo install -m 600 egress.py /opt/egress/egress.py
sudo cp config.example.json /etc/egress/config.json
sudo install -m 600 /dev/stdin /etc/egress/passwd <<< 'choose-a-long-password'
sudo install -m 644 egress.service /etc/systemd/system/egress.service
sudo systemctl daemon-reload && sudo systemctl enable --now egress
```

Or without systemd:

```bash
python3 egress.py config.json
```

## Configuration

See `config.example.json`. Every key has a default; only `upstream` and the
password really matter.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen` | `["127.0.0.1:1080", "127.0.0.1:1081"]` | `[0]` is SOCKS5, `[1]` is HTTP CONNECT |
| `upstream` | `127.0.0.1:7890` | HTTP CONNECT endpoint |
| `allow_sources` | `[]` | Extra client addresses allowed (loopback always allowed) |
| `username` | `egress` | Proxy auth user |
| `passwd_file` | `/etc/egress/passwd` | Fallback password location |
| `max_conns` | `64` | Concurrent connection ceiling |
| `first_byte_timeout` | `10.0` | Seconds allowed for a peer's first byte |
| `upstream_timeout` | `3.0` | Seconds allowed to reach the upstream |

## Test

```bash
curl -x socks5h://user:pass@127.0.0.1:1080 https://example.com -o /dev/null -w '%{http_code}\n'
curl -x http://user:pass@127.0.0.1:1081 https://example.com -o /dev/null -w '%{http_code}\n'
```

## License

MIT — see [LICENSE](LICENSE).
