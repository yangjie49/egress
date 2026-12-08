#!/usr/bin/env python3
"""A small SOCKS5 + HTTP CONNECT forward proxy that relays through an upstream
HTTP CONNECT proxy instead of dialing targets itself.

Why this exists
---------------
Sometimes every outbound connection has to go through one chokepoint (a
corporate proxy, a jump host, a tunnel). Instead of teaching each client how to
speak that chokepoint's dialect, this daemon accepts ordinary SOCKS5 and
HTTP CONNECT from clients on a trusted interface and hands each target address
verbatim to the upstream. The upstream sees the original hostname, so it can
apply its own routing rules -- no local DNS resolution, no DNS leak.

Three things hand-written proxies usually get wrong, handled explicitly here:

  1. First-byte timeout -- the whole handshake runs under
     asyncio.timeout(first_byte_timeout), so a silent peer cannot leave a
     half-open connection behind.
  2. Half-close -- on EOF in one direction only the write side is shut down
     (write_eof); we wait for the other side to finish talking and only then
     close, gathering both directions first.
  3. IPv4/IPv6 -- all three SOCKS5 ATYP forms (domain / IPv4 / IPv6) are
     supported, and HTTP CONNECT accepts authority-form hosts such as
     [::1]:443.

Logs record error class and source IP only -- never targets, URLs, or
credentials.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import logging
import os
import socket
import sys

DEFAULT_CONFIG = "/etc/egress/config.json"

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
log = logging.getLogger("egress")

HANDSHAKE_LIMIT = 16 * 1024
RELAY_BUF = 64 * 1024


# ---------------------------------------------------------------- 配置与凭据


def load_config(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        cfg = json.load(fh)
    cfg.setdefault("listen", ["127.0.0.1:1080", "127.0.0.1:1081"])
    cfg.setdefault("upstream", "127.0.0.1:7890")
    cfg.setdefault("allow_sources", [])
    cfg.setdefault("username", "egress")
    cfg.setdefault("max_conns", 64)
    cfg.setdefault("first_byte_timeout", 10.0)
    cfg.setdefault("upstream_timeout", 3.0)
    cfg.setdefault("allow_self", True)
    return cfg


def load_password(cfg: dict) -> str:
    """密码优先读 systemd 给的凭据目录，其次读 /etc/egress/passwd。"""
    directory = os.environ.get("CREDENTIALS_DIRECTORY")
    candidates = []
    if directory:
        candidates.append(os.path.join(directory, "passwd"))
    candidates.append(cfg.get("passwd_file", "/etc/egress/passwd"))
    for path in candidates:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                value = fh.read().strip()
            if value:
                return value
        except OSError:
            continue
    raise SystemExit("读不到密码文件（/etc/egress/passwd 或 systemd 凭据）")


def split_hostport(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError("bad host:port")
    return host.strip("[]"), int(port)


# ---------------------------------------------------------------- 上游


async def open_upstream(cfg: dict, host: str, port: int):
    """连 mihomo 并发 CONNECT。3 秒内连不上就失败，不让调用方挂到超时。"""
    up_host, up_port = split_hostport(cfg["upstream"])
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    timeout = float(cfg["upstream_timeout"])

    async with asyncio.timeout(timeout):
        reader, writer = await asyncio.open_connection(up_host, up_port)
    try:
        writer.write(
            f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n"
            f"Proxy-Connection: keep-alive\r\n\r\n".encode("latin-1")
        )
        async with asyncio.timeout(timeout):
            await writer.drain()
        head = await asyncio.wait_for(read_head(reader, b"\r\n\r\n"), timeout)
        first = head.split(b"\r\n", 1)[0]
        parts = first.split()
        if len(parts) < 2 or parts[1] != b"200":
            raise OSError("upstream refused")
        return reader, writer
    except BaseException:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        raise


async def read_head(reader: asyncio.StreamReader, sep: bytes) -> bytes:
    buffer = bytearray()
    while sep not in buffer:
        chunk = await reader.read(1024)
        if not chunk:
            raise ConnectionError("eof before header")
        buffer += chunk
        if len(buffer) > HANDSHAKE_LIMIT:
            raise ConnectionError("header too large")
    return bytes(buffer)


# ---------------------------------------------------------------- 转发


async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    """单向搬运；源头 EOF 时只关写端，给对端留出收尾的机会。"""
    try:
        while True:
            data = await src.read(RELAY_BUF)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    except Exception as error:
        log.warning("relay error: %s", type(error).__name__)
    finally:
        try:
            if dst.can_write_eof() and not dst.is_closing():
                dst.write_eof()
        except (OSError, RuntimeError):
            pass


async def relay(client_r, client_w, up_r, up_w) -> None:
    try:
        await asyncio.gather(
            pipe(client_r, up_w),
            pipe(up_r, client_w),
        )
    finally:
        for writer in (client_w, up_w):
            try:
                if not writer.is_closing():
                    writer.close()
            except Exception:
                pass


# ---------------------------------------------------------------- SOCKS5


def socks_reply(code: int) -> bytes:
    return b"\x05" + bytes([code]) + b"\x00\x01" + b"\x00" * 6


async def socks_target(reader) -> tuple[str, int]:
    atyp = (await reader.readexactly(1))[0]
    if atyp == 0x01:
        raw = await reader.readexactly(4)
        host = socket.inet_ntoa(raw)
    elif atyp == 0x03:
        length = (await reader.readexactly(1))[0]
        raw = await reader.readexactly(length)
        # 域名原样交给 mihomo；curl/git 发的已经是 punycode，非 ASCII 只是兜底
        try:
            host = raw.decode("ascii")
        except UnicodeDecodeError:
            host = raw.decode("utf-8", "replace")
    elif atyp == 0x04:
        raw = await reader.readexactly(16)
        host = socket.inet_ntop(socket.AF_INET6, raw)
    else:
        raise ValueError("bad atyp")
    port = int.from_bytes(await reader.readexactly(2), "big")
    return host, port


async def handle_socks(cfg, reader, writer, secret) -> None:
    username = cfg["username"].encode()
    try:
        async with asyncio.timeout(float(cfg["first_byte_timeout"])):
            head = await reader.readexactly(2)
            if head[0] != 0x05:
                return
            methods = await reader.readexactly(head[1])
            if 0x02 not in methods:
                writer.write(b"\x05\xff")
                await writer.drain()
                return
            writer.write(b"\x05\x02")
            await writer.drain()

            version, ulen = await reader.readexactly(2)
            if version != 0x01:
                return
            user = await reader.readexactly(ulen)
            plen = (await reader.readexactly(1))[0]
            password = await reader.readexactly(plen)
            ok = hmac.compare_digest(user, username) and hmac.compare_digest(
                password, secret
            )
            writer.write(b"\x01\x00" if ok else b"\x01\x01")
            await writer.drain()
            if not ok:
                log.warning("socks auth failed from %s", peer_ip(writer))
                return

            version, cmd, _rsv = await reader.readexactly(3)
            if version != 0x05:
                return
            if cmd != 0x01:
                writer.write(socks_reply(0x07))
                await writer.drain()
                return
            host, port = await socks_target(reader)
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        return
    except ValueError:
        try:
            writer.write(socks_reply(0x08))
            await writer.drain()
        except Exception:
            pass
        return

    try:
        up_r, up_w = await open_upstream(cfg, host, port)
    except (asyncio.TimeoutError, OSError, ConnectionError) as error:
        log.warning("socks upstream failed (%s) from %s", type(error).__name__, peer_ip(writer))
        try:
            writer.write(socks_reply(0x05))
            await writer.drain()
        except Exception:
            pass
        return

    writer.write(socks_reply(0x00))
    await writer.drain()
    await relay(reader, writer, up_r, up_w)


# ---------------------------------------------------------------- HTTP CONNECT


def http_reply(status: str, extra: str = "") -> bytes:
    return (
        f"HTTP/1.1 {status}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    ).encode("latin-1")


async def handle_http(cfg, reader, writer, secret) -> None:
    try:
        async with asyncio.timeout(float(cfg["first_byte_timeout"])):
            head = await read_head(reader, b"\r\n\r\n")
    except (asyncio.TimeoutError, ConnectionError, asyncio.IncompleteReadError):
        return

    lines = head.split(b"\r\n")
    request = lines[0].decode("latin-1", "replace").split()
    if len(request) < 3:
        return
    method, target = request[0], request[1]
    if method.upper() != "CONNECT":
        # 只做 CONNECT：https 的 git / npm / pip 都走这条路
        try:
            writer.write(http_reply("405 Method Not Allowed"))
            await writer.drain()
        except Exception:
            pass
        return

    headers = {}
    for line in lines[1:]:
        name, _, value = line.decode("latin-1", "replace").partition(":")
        headers[name.strip().lower()] = value.strip()

    if not authorized(headers.get("proxy-authorization", ""), cfg["username"], secret):
        log.warning("http auth failed from %s", peer_ip(writer))
        try:
            writer.write(
                http_reply(
                    "407 Proxy Authentication Required",
                    'Proxy-Authenticate: Basic realm="egress"\r\n',
                )
            )
            await writer.drain()
        except Exception:
            pass
        return

    try:
        host, port = split_hostport(target)
    except ValueError:
        try:
            writer.write(http_reply("400 Bad Request"))
            await writer.drain()
        except Exception:
            pass
        return

    try:
        up_r, up_w = await open_upstream(cfg, host, port)
    except (asyncio.TimeoutError, OSError, ConnectionError) as error:
        log.warning("http upstream failed (%s) from %s", type(error).__name__, peer_ip(writer))
        try:
            writer.write(http_reply("502 Bad Gateway"))
            await writer.drain()
        except Exception:
            pass
        return

    try:
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
    except Exception:
        up_w.close()
        return
    await relay(reader, writer, up_r, up_w)


def authorized(header: str, username: str, secret: bytes) -> bool:
    if not header.lower().startswith("basic "):
        return False
    try:
        raw = base64.b64decode(header[6:].strip(), validate=True)
    except Exception:
        return False
    user, _, password = raw.partition(b":")
    return hmac.compare_digest(user, username.encode()) and hmac.compare_digest(
        password, secret
    )


# ---------------------------------------------------------------- 服务


def peer_ip(writer) -> str:
    try:
        return str(writer.get_extra_info("peername")[0])
    except Exception:
        return "-"


def allowed(cfg: dict, ip: str) -> bool:
    sources = set(cfg["allow_sources"])
    if cfg.get("allow_self"):
        for entry in cfg["listen"]:
            sources.add(split_hostport(entry)[0])
        sources.add("127.0.0.1")
        sources.add("::1")
    return ip in sources


def make_handler(kind: str, cfg: dict, secret: bytes, semaphore: asyncio.Semaphore):
    async def handler(reader, writer):
        ip = peer_ip(writer)
        if not allowed(cfg, ip):
            log.warning("reject %s from %s", kind, ip)
            writer.close()
            return
        if semaphore.locked():
            log.warning("reject %s: too many connections", kind)
            writer.close()
            return
        async with semaphore:
            try:
                if kind == "socks":
                    await handle_socks(cfg, reader, writer, secret)
                else:
                    await handle_http(cfg, reader, writer, secret)
            except Exception as error:
                log.warning("%s handler error: %s", kind, type(error).__name__)
            finally:
                try:
                    if not writer.is_closing():
                        writer.close()
                except Exception:
                    pass

    return handler


async def serve(cfg: dict, secret: bytes) -> None:
    semaphore = asyncio.Semaphore(int(cfg["max_conns"]))
    servers = []
    for index, entry in enumerate(cfg["listen"][:2]):
        host, port = split_hostport(entry)
        kind = "socks" if index == 0 else "http"
        server = await asyncio.start_server(
            make_handler(kind, cfg, secret, semaphore),
            host=host,
            port=port,
            limit=HANDSHAKE_LIMIT,
            backlog=64,
        )
        servers.append(server)
        addresses = ", ".join(str(sock.getsockname()) for sock in server.sockets)
        log.info("%s listening on %s", kind, addresses)
    await asyncio.gather(*(server.serve_forever() for server in servers))


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CONFIG
    cfg = load_config(path)
    secret = load_password(cfg).encode()
    if len(secret) < 12:
        raise SystemExit("密码太短，拒绝启动")
    try:
        asyncio.run(serve(cfg, secret))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
