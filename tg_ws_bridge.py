"""Built-in local SOCKS5 -> Telegram WebSocket (wss://kws*.web.telegram.org/apiws) bridge.

Allows Telegram Desktop to bypass ISP protocol blocks against raw MTProto DC IPs by
tunneling obfuscated2 traffic through standard TLS/WebSocket endpoints over port 443,
with transparent direct TCP fallback for non-MTProto traffic or unreachable WSS hosts.
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wintypes
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse
from typing import Any, Callable

_MTPROTO_TAGS = frozenset({
    b"\xef\xef\xef\xef",  # abridged
    b"\xee\xee\xee\xee",  # intermediate
    b"\xdd\xdd\xdd\xdd",  # padded intermediate
})

_DC_PLANET_NAMES = {
    1: "pluto",
    2: "venus",
    3: "aurora",
    4: "vesta",
    5: "flora",
}

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_PREFERRED_PORTS = (1445, 1446, 1447, 1448, 1449, 0)

_DC_IPV4_NETS: tuple[tuple[ipaddress.IPv4Network, int], ...] = (
    (ipaddress.ip_network("149.154.175.48/28"), 1),
    (ipaddress.ip_network("149.154.164.0/22"), 2),
    (ipaddress.ip_network("95.161.64.0/20"), 2),
    (ipaddress.ip_network("149.154.175.96/27"), 3),
    (ipaddress.ip_network("149.154.168.0/22"), 4),
    (ipaddress.ip_network("91.108.4.0/22"), 4),
    (ipaddress.ip_network("91.108.56.0/22"), 5),
)

_DC_IPV6_NETS: tuple[tuple[ipaddress.IPv6Network, int], ...] = (
    (ipaddress.ip_network("2001:b28:f23d:f001::/64"), 1),
    (ipaddress.ip_network("2001:67c:4e8:f002::/64"), 2),
    (ipaddress.ip_network("2001:b28:f23d:f003::/64"), 3),
    (ipaddress.ip_network("2001:67c:4e8:f004::/64"), 4),
    (ipaddress.ip_network("2001:b28:f23f:f005::/64"), 5),
)


def _xor_bytes(data: bytes, keystream: bytes) -> bytes:
    """Fast stdlib bytewise XOR of equal-length ``data`` and ``keystream``."""
    n = len(data)
    if n == 0:
        return b""
    return (
        int.from_bytes(data, "little") ^ int.from_bytes(keystream[:n], "little")
    ).to_bytes(n, "little")


def _mask_ws_payload(payload: bytes, mask_key: bytes) -> bytes:
    """Fast RFC-6455 4-byte repeating-key XOR mask using stdlib big-int XOR."""
    n = len(payload)
    if n == 0:
        return b""
    repeated = (mask_key * ((n + 3) // 4))[:n]
    return _xor_bytes(payload, repeated)


_BCRYPT_CONFIGURED = False


def _get_bcrypt() -> Any | None:
    global _BCRYPT_CONFIGURED
    try:
        bcrypt = ctypes.windll.bcrypt
    except Exception:
        return None
    if not _BCRYPT_CONFIGURED:
        bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
            ctypes.POINTER(ctypes.c_void_p),
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.ULONG,
        ]
        bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
        bcrypt.BCryptSetProperty.argtypes = [
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.c_char_p,
            wintypes.ULONG,
            wintypes.ULONG,
        ]
        bcrypt.BCryptSetProperty.restype = ctypes.c_long
        bcrypt.BCryptImportKey.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.LPCWSTR,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_char_p,
            wintypes.ULONG,
            wintypes.ULONG,
        ]
        bcrypt.BCryptImportKey.restype = ctypes.c_long
        bcrypt.BCryptEncrypt.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.c_void_p,
            wintypes.ULONG,
            ctypes.POINTER(wintypes.ULONG),
            wintypes.ULONG,
        ]
        bcrypt.BCryptEncrypt.restype = ctypes.c_long
        bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
        bcrypt.BCryptDestroyKey.restype = ctypes.c_long
        bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
        bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_long
        _BCRYPT_CONFIGURED = True
    return bcrypt


def aes256_ctr_xor_windows(
    key: bytes,
    iv: bytes,
    data: bytes,
    *,
    byte_offset: int = 0,
) -> bytes | None:
    """Decrypt/encrypt ``data`` with AES-256-CTR using native Windows bcrypt.dll."""
    if sys.platform != "win32" or len(key) != 32 or len(iv) != 16:
        return None
    if not data:
        return b""
    bcrypt = _get_bcrypt()
    if bcrypt is None:
        return None

    h_alg = ctypes.c_void_p()
    h_key = ctypes.c_void_p()
    try:
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
            return None
        ecb_mode = "ChainingModeECB".encode("utf-16-le") + b"\x00\x00"
        if (
            bcrypt.BCryptSetProperty(
                h_alg, "ChainingMode", ecb_mode, len(ecb_mode), 0
            )
            != 0
        ):
            return None

        # BCRYPT_KEY_DATA_BLOB_HEADER: magic ('KDBM'), version=1, cbKeyData=32
        blob = b"KDBM\x01\x00\x00\x00" + struct.pack("<I", len(key)) + key
        if (
            bcrypt.BCryptImportKey(
                h_alg, None, "KeyDataBlob", ctypes.byref(h_key), None, 0, blob, len(blob), 0
            )
            != 0
        ):
            return None

        counter = int.from_bytes(iv, "big")
        mask128 = (1 << 128) - 1
        start_block = byte_offset // 16
        in_block = byte_offset % 16
        end_block = (byte_offset + len(data) - 1) // 16
        num_blocks = end_block - start_block + 1
        total_bytes = num_blocks * 16

        blocks = bytearray(total_bytes)
        for i in range(num_blocks):
            blocks[i * 16 : (i + 1) * 16] = ((counter + start_block + i) & mask128).to_bytes(
                16, "big"
            )

        in_buf = (ctypes.c_ubyte * total_bytes).from_buffer(blocks)
        out_buf = (ctypes.c_ubyte * total_bytes)()
        cb_res = wintypes.ULONG()
        rc = bcrypt.BCryptEncrypt(
            h_key,
            in_buf,
            total_bytes,
            None,
            None,
            0,
            out_buf,
            total_bytes,
            ctypes.byref(cb_res),
            0,
        )
        if rc != 0 or int(cb_res.value) < total_bytes:
            return None

        ks = memoryview(out_buf).tobytes()[in_block : in_block + len(data)]
        return _xor_bytes(data, ks)
    finally:
        if h_key.value:
            bcrypt.BCryptDestroyKey(h_key)
        if h_alg.value:
            bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def inspect_obfuscated2_handshake(init_bytes: bytes) -> tuple[int, bool, bytes] | None:
    """Return ``(dc_id, is_media, proto_tag)`` from a 64-byte Telegram obfuscated2 handshake."""
    if len(init_bytes) < 64:
        return None
    header = init_bytes[:64]
    plain = aes256_ctr_xor_windows(header[8:40], header[40:56], header)
    if plain is None:
        return None

    proto_tag = plain[56:60]
    if proto_tag not in _MTPROTO_TAGS:
        return None

    raw_dc = int.from_bytes(plain[60:62], "little", signed=True)
    is_media = raw_dc < 0 or abs(raw_dc) > 10_000
    dc = abs(raw_dc)
    if dc > 10_000:
        dc -= 10_000
    if not (1 <= dc <= 5):
        return None
    return dc, is_media, proto_tag


def extract_obfuscated2_dc(init_bytes: bytes) -> tuple[int, bool] | None:
    """Return ``(dc_id, is_media)`` from a 64-byte Telegram obfuscated2 handshake."""
    info = inspect_obfuscated2_handshake(init_bytes)
    return (info[0], info[1]) if info is not None else None


class MtprotoFrameSplitter:
    """Split obfuscated2 TCP stream on exact MTProto packet boundaries for WSS frames."""

    _MAX_PACKET_BYTES = 16 * 1024 * 1024

    def __init__(self, key: bytes, iv: bytes, proto_tag: bytes) -> None:
        self._key = key
        self._iv = iv
        self._proto_tag = proto_tag
        self._stream_offset = 64
        self._cipher_buf = bytearray()
        self._plain_buf = bytearray()
        self._passthrough = proto_tag not in _MTPROTO_TAGS

    def _next_packet_len(self) -> int | None:
        buf = self._plain_buf
        if not buf:
            return None
        if self._proto_tag == b"\xef\xef\xef\xef":  # abridged
            first = buf[0] & 0x7F
            if first < 0x7F:
                return 1 + first * 4
            if len(buf) < 4:
                return None
            words = int.from_bytes(buf[1:4], "little")
            return 4 + words * 4
        # intermediate (0xeeeeeeee) or padded intermediate (0xdddddddd)
        if len(buf) < 4:
            return None
        raw_len = int.from_bytes(buf[:4], "little") & 0x7FFFFFFF
        return 4 + raw_len

    def feed(self, cipher_chunk: bytes) -> list[bytes]:
        """Consume encrypted client bytes and return complete encrypted MTProto packets."""
        if not cipher_chunk:
            return []
        if self._passthrough:
            return [cipher_chunk]

        plain = aes256_ctr_xor_windows(
            self._key, self._iv, cipher_chunk, byte_offset=self._stream_offset
        )
        if plain is None:
            self._passthrough = True
            pending = bytes(self._cipher_buf) + cipher_chunk
            self._cipher_buf.clear()
            self._plain_buf.clear()
            return [pending] if pending else []

        self._stream_offset += len(cipher_chunk)
        self._cipher_buf.extend(cipher_chunk)
        self._plain_buf.extend(plain)

        frames: list[bytes] = []
        while True:
            pkt_len = self._next_packet_len()
            if pkt_len is None:
                break
            if pkt_len <= 0 or pkt_len > self._MAX_PACKET_BYTES:
                self._passthrough = True
                pending = bytes(self._cipher_buf)
                self._cipher_buf.clear()
                self._plain_buf.clear()
                if pending:
                    frames.append(pending)
                break
            if len(self._cipher_buf) < pkt_len:
                break
            frames.append(bytes(self._cipher_buf[:pkt_len]))
            del self._cipher_buf[:pkt_len]
            del self._plain_buf[:pkt_len]
        return frames


def ip_to_telegram_dc(addr: str) -> int | None:
    """Map a known Telegram DC IP address to its DC index (1..5), or None."""
    try:
        ip = ipaddress.ip_address(addr.strip())
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv4Address):
        for net, dc in _DC_IPV4_NETS:
            if ip in net:
                return dc
    else:
        for net, dc in _DC_IPV6_NETS:
            if ip in net:
                return dc
    return None


def _allowed_telegram_target(host: str, port: int) -> bool:
    # Only literal IPs in the bundled data-center table. No DNS on this path.
    return port in (80, 443, 5222) and ip_to_telegram_dc(host) is not None


def candidate_ws_hosts(dc_id: int, *, is_media: bool = False) -> tuple[str, ...]:
    """Return prioritized Telegram WSS domains for ``dc_id``."""
    planet = _DC_PLANET_NAMES.get(dc_id, f"dc{dc_id}")
    if is_media:
        return (
            f"kws{dc_id}-1.web.telegram.org",
            f"kws{dc_id}.web.telegram.org",
            f"{planet}-1.web.telegram.org",
            f"{planet}.web.telegram.org",
        )
    return (
        f"kws{dc_id}-1.web.telegram.org",
        f"kws{dc_id}.web.telegram.org",
        f"{planet}.web.telegram.org",
        f"{planet}-1.web.telegram.org",
    )


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF on socket")
        buf.extend(chunk)
    return bytes(buf)


def _set_nodelay(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except (OSError, AttributeError):
        pass


_DC_WS_FALLBACK_IPS: dict[int, tuple[str, ...]] = {
    1: ("149.154.175.205",),
    2: ("149.154.167.220",),
    3: ("149.154.175.205",),
    4: ("149.154.167.220",),
    5: ("91.108.56.130",),
}


def probe_telegram_dcs(timeout: float = 2.0) -> list[dict[str, Any]]:
    """Probe direct WSS connectivity to Telegram DC1..DC5 using per-DC hosts and fallback IPs."""
    from concurrent.futures import ThreadPoolExecutor

    def _probe_one(dc_id: int) -> dict[str, Any]:
        hosts = candidate_ws_hosts(dc_id, is_media=False)[:2]
        fb_ips = _DC_WS_FALLBACK_IPS.get(dc_id, ())
        started = time.perf_counter()
        last_err = ""
        for host in hosts:
            try:
                ws = WebSocketClient.connect(
                    host,
                    timeout=timeout,
                    fallback_ip=fb_ips if fb_ips else None,
                )
                ws.close()
                ms = int((time.perf_counter() - started) * 1000)
                return {
                    "dc": dc_id,
                    "host": host,
                    "ok": True,
                    "label": f"WSS {ms} мс",
                    "detail": f"OK ({host})",
                    "latency_ms": ms,
                }
            except Exception as exc:
                last_err = str(exc)
        ms = int((time.perf_counter() - started) * 1000)
        return {
            "dc": dc_id,
            "host": hosts[0],
            "ok": False,
            "label": "недоступен",
            "detail": last_err[:120] or "таймаут",
            "latency_ms": ms,
        }

    with ThreadPoolExecutor(max_workers=5) as pool:
        return list(pool.map(_probe_one, (1, 2, 3, 4, 5)))


def inspect_windows_system_proxy() -> dict[str, Any]:
    """Read Windows WinINET System Proxy settings and probe local loopback proxy if enabled."""
    info: dict[str, Any] = {"enabled": False, "server": "", "local_alive": None}
    if sys.platform != "win32":
        return info
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) as key:
            enabled_val, _ = winreg.QueryValueEx(key, "ProxyEnable")
            info["enabled"] = bool(enabled_val)
            try:
                server_val, _ = winreg.QueryValueEx(key, "ProxyServer")
                info["server"] = str(server_val or "").strip()
            except OSError:
                pass
    except OSError:
        return info

    if not info["enabled"] or not info["server"]:
        return info

    first_entry = info["server"].split(";", 1)[0].strip()
    if "=" in first_entry:
        first_entry = first_entry.split("=", 1)[1].strip()
    if ":" in first_entry:
        host, _, port_str = first_entry.rpartition(":")
        host = host.strip("[]")
        if host.lower() in ("127.0.0.1", "localhost", "::1") and port_str.isdigit():
            try:
                with socket.create_connection((host, int(port_str)), timeout=0.25):
                    info["local_alive"] = True
            except OSError:
                info["local_alive"] = False
    return info


def _normalize_worker_host(raw: str) -> str:
    """Extract hostname from a plain host or https/wss URL for Cloudflare Worker relay."""
    val = (raw or "").replace("\r", "").replace("\n", "").strip()
    if not val:
        return ""
    if "://" in val:
        parsed = urllib.parse.urlparse(val)
        return (parsed.hostname or "").strip().lower()
    return val.split("/", 1)[0].split(":", 1)[0].strip().lower()


def _is_safe_redirect_target(orig_host: str, new_host: str) -> bool:
    """Reject redirects to localhost, private/link-local/reserved IPs, or unrelated domains."""
    cand = (new_host or "").strip().lower()
    if not cand or cand in ("localhost", "localhost.localdomain"):
        return False
    try:
        ip = ipaddress.ip_address(cand)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved:
            return False
    except ValueError:
        pass
    orig = (orig_host or "").strip().lower()
    return cand == orig or cand.endswith(".web.telegram.org") or cand.endswith(".telegram.org")


def _load_worker_host() -> str:
    env_val = _normalize_worker_host(
        os.environ.get("KANSO_TG_WORKER") or os.environ.get("OPENGATE_TG_WORKER") or ""
    )
    if env_val:
        return env_val
    try:
        from paths import get_config_path

        cfg_path = Path(get_config_path())
        if cfg_path.is_file():
            data = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
            return _normalize_worker_host(str(data.get("tg_ws_worker", "")))
    except Exception:
        pass
    return ""


def _connect_ipv4_first(
    host: str,
    port: int,
    timeout: float = 2.0,
    *,
    fallback_ip: str | tuple[str, ...] | None = None,
    skip_ips: set[str] | None = None,
) -> socket.socket:
    errors: list[str] = []
    candidates: list[tuple[int, tuple[Any, ...]]] = []
    seen_ips: set[str] = set()

    # Prefer known working Telegram WebSocket gateway IPs first (matches Flowseal/tg-ws-proxy
    # --dc-ip strategy when ISP DNS or blocked DC IPs drop SYN packets).
    if fallback_ip:
        fb_list = (fallback_ip,) if isinstance(fallback_ip, str) else fallback_ip
        for ip in fb_list:
            if ip and ip not in seen_ips and (skip_ips is None or ip not in skip_ips):
                seen_ips.add(ip)
                candidates.append((socket.AF_INET, (ip, port)))

    try:
        for fam, _, _, _, sa in socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM):
            if sa[0] not in seen_ips and (skip_ips is None or sa[0] not in skip_ips):
                seen_ips.add(sa[0])
                candidates.append((fam, sa))
    except OSError as exc:
        errors.append(f"DNS-A({host})={exc}")

    if not candidates:
        try:
            for fam, _, _, _, sa in socket.getaddrinfo(host, port, socket.AF_INET6, socket.SOCK_STREAM):
                if sa[0] not in seen_ips and (skip_ips is None or sa[0] not in skip_ips):
                    seen_ips.add(sa[0])
                    candidates.append((fam, sa))
        except OSError as exc:
            errors.append(f"DNS-AAAA({host})={exc}")

    for fam, sa in candidates[:6]:
        address = ipaddress.ip_address(sa[0])
        if (not address.is_global or address.is_multicast or
                (address.version == 6 and address.ipv4_mapped is not None)):
            continue
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        _set_nodelay(sock)
        try:
            sock.connect(sa)
            return sock
        except OSError as exc:
            if skip_ips is not None:
                skip_ips.add(str(sa[0]))
            errors.append(f"{sa[0]}:{port}={exc}")
            sock.close()
    if errors:
        raise OSError(" | ".join(errors))
    raise OSError(f"Cannot resolve {host}:{port}")


_MAX_WS_FRAME_BYTES = 16 * 1024 * 1024
_MAX_CONCURRENT_CLIENTS = 128


class WebSocketClient:
    """Minimal RFC-6455 binary WebSocket client over a socket (TLS or plain)."""

    MAX_FRAME_BYTES = _MAX_WS_FRAME_BYTES

    def __init__(self, sock: socket.socket, initial_rx: bytes = b"") -> None:
        self._sock = sock
        self._send_lock = threading.Lock()
        self._rx_buf = bytearray(initial_rx)
        self._closed = False

    def _read_exact(self, length: int) -> bytes:
        while len(self._rx_buf) < length:
            chunk = self._sock.recv(max(4096, length - len(self._rx_buf)))
            if not chunk:
                raise EOFError("Unexpected EOF on WebSocket")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:length])
        del self._rx_buf[:length]
        return out

    @classmethod
    def connect(
        cls,
        host: str,
        *,
        port: int = 443,
        path: str = "/apiws",
        use_tls: bool = True,
        timeout: float = 2.0,
        fallback_ip: str | tuple[str, ...] | None = None,
        skip_ips: set[str] | None = None,
        _redirects_left: int = 1,
    ) -> "WebSocketClient":
        safe_host = host.replace("\r", "").replace("\n", "").strip()
        safe_path = path.replace("\r", "").replace("\n", "").strip() or "/apiws"
        if not safe_path.startswith("/"):
            safe_path = "/" + safe_path
        if not safe_host.isascii() or not safe_path.isascii() or any(
                ord(c) <= 32 or ord(c) >= 127 for c in safe_host + safe_path):
            raise ValueError("Invalid WebSocket request target")
        raw_sock = _connect_ipv4_first(
            safe_host,
            port,
            timeout=timeout,
            fallback_ip=fallback_ip,
            skip_ips=skip_ips,
        )
        try:
            peer_ip = str(raw_sock.getpeername()[0]) if hasattr(raw_sock, "getpeername") else safe_host
        except BaseException:
            raw_sock.close()
            raise
        sock: socket.socket = raw_sock
        if use_tls:
            try:
                ctx = ssl.create_default_context()
                sock = ctx.wrap_socket(raw_sock, server_hostname=safe_host)
            except (OSError, ValueError) as exc:
                if skip_ips is not None and peer_ip:
                    skip_ips.add(peer_ip)
                raw_sock.close()
                raise ConnectionError(f"TLS {safe_host} ({peer_ip}): {exc}") from exc

        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()
        ).decode("ascii")
        req = (
            f"GET {safe_path} HTTP/1.1\r\n"
            f"Host: {safe_host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Sec-WebSocket-Protocol: binary\r\n"
            "Origin: https://web.telegram.org\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            "\r\n"
        ).encode("ascii")
        try:
            sock.sendall(req)

            resp_buf = bytearray()
            while b"\r\n\r\n" not in resp_buf:
                chunk = sock.recv(4096)
                if not chunk:
                    raise ConnectionError(f"EOF during WebSocket handshake ({safe_host}/{peer_ip})")
                resp_buf.extend(chunk)
                if len(resp_buf) > 16384:
                    raise ConnectionError("WebSocket handshake response too large")
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            raise

        head_bytes, extra_bytes = bytes(resp_buf).split(b"\r\n\r\n", 1)
        head_raw = head_bytes.decode("latin-1", errors="replace")
        lines = head_raw.split("\r\n")
        status_line = lines[0] if lines else ""
        status = status_line.split(None, 2)
        if len(status) < 2 or status[:2] != ["HTTP/1.1", "101"]:
            sock.close()
            if _redirects_left > 0 and len(status) >= 2 and status[1] in ("301", "302", "307", "308"):
                for line in lines[1:]:
                    if line.lower().startswith("location:"):
                        loc = line.split(":", 1)[1].strip()
                        parsed_loc = urllib.parse.urlparse(loc)
                        new_host = (parsed_loc.hostname or safe_host).strip()
                        if not _is_safe_redirect_target(safe_host, new_host):
                            raise ConnectionError(f"Refused unsafe WS redirect target: {new_host}")
                        new_path = parsed_loc.path or safe_path
                        return cls.connect(
                            new_host,
                            port=port,
                            path=new_path,
                            use_tls=use_tls,
                            timeout=timeout,
                            fallback_ip=fallback_ip if new_host == safe_host else None,
                            skip_ips=skip_ips,
                            _redirects_left=_redirects_left - 1,
                        )
            raise ConnectionError(f"WS {safe_host} ({peer_ip}) rejected: {status_line or 'empty'}")

        try:
            headers: dict[str, list[str]] = {}
            for line in lines[1:]:
                name, colon, val = line.partition(":")
                if not colon or not name or name.strip() != name:
                    raise ConnectionError("Invalid WebSocket response header")
                headers.setdefault(name.lower(), []).append(val.strip())
            def tokens(name: str) -> set[str]:
                return {v.strip().lower() for h in headers.get(name, ()) for v in h.split(",")}
            if ("websocket" not in tokens("upgrade") or "upgrade" not in tokens("connection")
                    or headers.get("sec-websocket-accept") != [expected_accept]
                    or "sec-websocket-extensions" in headers
                    or headers.get("sec-websocket-protocol", ["binary"]) != ["binary"]):
                raise ConnectionError("Invalid WebSocket upgrade")
            sock.settimeout(None)
            return cls(sock, initial_rx=extra_bytes)
        except BaseException:
            sock.close()
            raise

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask_key = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | (opcode & 0x0F)])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask_key)

        masked = _mask_ws_payload(payload, mask_key)
        with self._send_lock:
            self._sock.sendall(bytes(header) + masked)

    def send_binary(self, payload: bytes) -> None:
        if payload:
            self._send_frame(0x02, payload)

    def recv_binary(self) -> bytes:
        """Read next binary (or text) WebSocket message, handling control frames."""
        chunks = bytearray()
        in_fragment = False

        while True:
            head = self._read_exact(2)
            b1, b2 = head[0], head[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F

            if masked or b1 & 0x70 or opcode not in (0, 1, 2, 8, 9, 10):
                raise ConnectionError("Invalid server frame")
            if opcode >= 8 and (not fin or length > 125 or (opcode == 8 and length == 1)):
                raise ConnectionError("Invalid control frame")
            if opcode < 8 and (opcode == 0) != in_fragment:
                raise ConnectionError("Invalid continuation")
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]

            if length > self.MAX_FRAME_BYTES:
                raise ConnectionError(
                    f"WebSocket frame too large ({length} > {self.MAX_FRAME_BYTES} bytes)"
                )

            if opcode < 8 and length + len(chunks) > self.MAX_FRAME_BYTES:
                raise ConnectionError("Fragmented WebSocket message exceeds size limit")
            payload = self._read_exact(length) if length else b""

            if opcode == 0x08:  # CLOSE
                try:
                    self._send_frame(0x08, b"")
                except OSError:
                    pass
                return b""
            if opcode == 0x09:  # PING
                try:
                    self._send_frame(0x0A, payload)
                except OSError:
                    pass
                continue
            if opcode == 0x0A:  # PONG
                continue

            if opcode in (0x01, 0x02, 0x00):
                chunks.extend(payload)
                in_fragment = not fin
                if fin and chunks:
                    return bytes(chunks)

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass


class TelegramWsBridge:
    """Local SOCKS5 listener tunneling Telegram DC MTProto streams over WSS (/apiws)."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 1445,
        logger: logging.Logger | None = None,
        ws_connector: Callable[[int, bool], WebSocketClient] | None = None,
        worker_getter: Callable[[], str] | None = None,
        allow_tcp_fallback: bool = False,
        tcp_fallback_getter: Callable[[], bool] | None = None,
        max_clients: int = _MAX_CONCURRENT_CLIENTS,
    ) -> None:
        if host != "127.0.0.1":
            raise ValueError("Bridge requires IPv4 loopback")
        self.host = host
        self._lifecycle = threading.RLock()
        self.requested_port = port
        self.port = port
        self._logger = logger or logging.getLogger("kanso_tg_ws")
        self._ws_connector = ws_connector
        self._worker_getter = worker_getter
        self._allow_tcp_fallback = bool(allow_tcp_fallback)
        self._tcp_fallback_getter = tcp_fallback_getter

        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._client_sem = threading.BoundedSemaphore(max(8, int(max_clients)))
        self._active_sockets: set[socket.socket] = set()
        self._ws_clients: set[WebSocketClient] = set()

        self._connections = 0
        self._ws_relayed = 0
        self._tcp_fallback = 0
        self._direct_ws_failed_until: float = 0.0

    def reset_network_state(self) -> None:
        """Clear direct-WSS backoff timer and re-arm system-proxy notice on wake/network switch."""
        self._direct_ws_failed_until = 0.0
        with self._lock:
            self._sys_proxy_checked = False

    def _tcp_fallback_allowed(self) -> bool:
        if self._tcp_fallback_getter is not None:
            try:
                return bool(self._tcp_fallback_getter())
            except Exception:
                return False
        return self._allow_tcp_fallback

    @property
    def running(self) -> bool:
        return self._accept_thread is not None and self._accept_thread.is_alive()

    @property
    def proxy_url(self) -> str:
        return f"tg://socks?server={self.host}&port={self.port}"

    def stats(self) -> dict[str, int | bool | str]:
        with self._lock:
            return {
                "enabled": self.running,
                "host": self.host,
                "port": self.port,
                "requested_port": self.requested_port,
                "url": self.proxy_url,
                "connections": self._connections,
                "ws_relayed": self._ws_relayed,
                "tcp_fallback": self._tcp_fallback,
            }

    def start(self) -> int:
        with self._lifecycle:
            if self.host != "127.0.0.1":
                raise ValueError("Bridge requires IPv4 loopback")
            return self._start()

    def _start(self) -> int:
        if self.running:
            return self.port

        self._stop_event.clear()
        ports = (self.requested_port, *(p for p in _PREFERRED_PORTS if p != self.requested_port))
        srv: socket.socket | None = None
        for candidate_port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                # On Windows, SO_REUSEADDR allows two processes to bind the exact same port;
                # SO_EXCLUSIVEADDRUSE guarantees clean port conflict detection.
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((self.host, candidate_port))
                sock.listen(64)
                srv = sock
                break
            except OSError:
                sock.close()

        if srv is None:
            raise OSError(f"Не удалось открыть локальный SOCKS5-порт на {self.host}")

        srv.settimeout(0.35)
        self.port = int(srv.getsockname()[1])
        self._server_sock = srv
        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="opengate-tg-ws-accept",
            daemon=True,
        )
        try:
            self._accept_thread.start()
        except BaseException:
            self._server_sock = self._accept_thread = None
            srv.close()
            raise
        if self.port != self.requested_port:
            self._logger.warning(
                "Порт %d занят другим процессом — Telegram WS-мост запущен на %s:%d",
                self.requested_port,
                self.host,
                self.port,
            )
        else:
            self._logger.info("Telegram WS-мост запущен: %s:%d", self.host, self.port)
        self._log_system_proxy_notice_once()
        return self.port

    def stop(self) -> None:
        with self._lifecycle:
            self._stop()

    def _stop(self) -> None:
        self._stop_event.set()
        srv = self._server_sock
        self._server_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass

        with self._lock:
            socks = list(self._active_sockets)
            ws_list = list(self._ws_clients)
            self._active_sockets.clear()
            self._ws_clients.clear()

        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                s.close()
            except OSError:
                pass
        for ws in ws_list:
            ws.close()

        th = self._accept_thread
        self._accept_thread = None
        if th is not None and th.is_alive():
            th.join(timeout=1.5)

    def _register_sock(self, sock: socket.socket) -> None:
        with self._lock:
            if self._stop_event.is_set():
                sock.close()
                raise ConnectionAbortedError("Bridge stopped")
            self._active_sockets.add(sock)

    def _unregister_sock(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_sockets.discard(sock)
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def _accept_loop(self) -> None:
        srv = self._server_sock
        if srv is None:
            return
        while not self._stop_event.is_set() and srv is self._server_sock:
            try:
                client_sock, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._client_sem.acquire(blocking=False):
                try:
                    client_sock.close()
                except OSError:
                    pass
                continue
            with self._lock:
                self._connections += 1
            try:
                self._register_sock(client_sock)
                threading.Thread(
                    target=self._handle_client_guarded,
                    args=(client_sock,),
                    name="kanso-tg-ws-conn",
                    daemon=True,
                ).start()
            except (OSError, RuntimeError) as exc:
                self._unregister_sock(client_sock)
                self._client_sem.release()
                if not self._stop_event.is_set():
                    self._logger.warning("Не удалось принять соединение. %s", exc)

    def _handle_client_guarded(self, client: socket.socket) -> None:
        try:
            self._handle_client(client)
        finally:
            self._client_sem.release()

    def _log_system_proxy_notice_once(self) -> None:
        if self.port <= 0:
            return
        with self._lock:
            if getattr(self, "_sys_proxy_checked", False):
                return
            self._sys_proxy_checked = True
        info = inspect_windows_system_proxy()
        if not info["enabled"] or not info["server"]:
            return
        if info["local_alive"] is False:
            self._logger.warning(
                "В Windows включён системный прокси (%s), но порт не отвечает — "
                "в Telegram Desktop выберите «Использовать собственный прокси» -> SOCKS5 127.0.0.1:%s "
                "(или отключите прокси Windows).",
                info["server"],
                self.port,
            )
        elif info["local_alive"] is True:
            self._logger.info(
                "Обнаружен активный системный прокси Windows (%s): режим Telegram "
                "«Использовать системные настройки прокси» направит трафик через него, а не через Kanso (:%s).",
                info["server"],
                self.port,
            )

    def _connect_ws(self, dc_id: int, is_media: bool) -> WebSocketClient:
        if self._ws_connector is not None:
            return self._ws_connector(dc_id, is_media)
        errors: list[str] = []
        failed_tcp_ips: set[str] = set()
        fallback_ips = _DC_WS_FALLBACK_IPS.get(dc_id, ("149.154.167.220",))
        ws_hosts = candidate_ws_hosts(dc_id, is_media=is_media)[:3]

        raw_worker = self._worker_getter() if self._worker_getter is not None else ""
        worker_host = _normalize_worker_host(raw_worker) or _load_worker_host()

        # If direct WSS recently failed on this network (ISP IP-block on 149.154.*), go straight
        # to the configured Cloudflare Worker instead of burning 10-15s on dead IPs each reconnect.
        if worker_host and time.monotonic() < self._direct_ws_failed_until:
            try:
                return WebSocketClient.connect(
                    worker_host,
                    path=f"/{ws_hosts[0]}/apiws",
                    timeout=3.0,
                )
            except Exception as exc:
                errors.append(f"worker({worker_host}): {exc}")

        for host in ws_hosts:
            try:
                ws = WebSocketClient.connect(
                    host,
                    timeout=1.5,
                    fallback_ip=fallback_ips,
                    skip_ips=failed_tcp_ips,
                )
                self._direct_ws_failed_until = 0.0
                return ws
            except Exception as exc:
                errors.append(f"{host}: {exc}")

        if worker_host and time.monotonic() >= self._direct_ws_failed_until:
            try:
                ws = WebSocketClient.connect(
                    worker_host,
                    path=f"/{ws_hosts[0]}/apiws",
                    timeout=3.0,
                )
                self._direct_ws_failed_until = time.monotonic() + 120.0
                return ws
            except Exception as exc:
                errors.append(f"worker({worker_host}): {exc}")

        detail = " ; ".join(dict.fromkeys(errors)) if errors else f"No WSS endpoint reachable for DC {dc_id}"
        raise ConnectionError(detail)

    def _socks5_handshake(self, client: socket.socket) -> tuple[str, int] | None:
        header = _recv_exact(client, 2)
        ver, nmethods = header[0], header[1]
        if ver != 0x05:
            self._logger.info("Telegram мост: клиент подключился не по SOCKS5 (byte0=0x%02x) — выберите SOCKS5 127.0.0.1:%d", ver, self.port)
            return None
        if 0 not in _recv_exact(client, nmethods):
            client.sendall(bytes((5, 255)))
            return None
        client.sendall(b"\x05\x00")  # NO AUTH

        req = _recv_exact(client, 4)
        ver, cmd, _, atyp = req[0], req[1], req[2], req[3]
        if ver != 0x05 or cmd != 0x01 or req[2] != 0:
            self._logger.info("Telegram мост: неподдерживаемая SOCKS5-команда cmd=%d", cmd)
            client.sendall(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            return None

        if atyp == 0x01:  # IPv4
            dst_addr = socket.inet_ntop(socket.AF_INET, _recv_exact(client, 4))
        elif atyp == 0x03:
            # This is a local Telegram-only bridge, never a generic DNS proxy.
            client.sendall(bytes((5, 8, 0, 1)) + bytes(6))
            return None
        elif atyp == 0x04:  # IPv6
            dst_addr = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
        else:
            client.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            return None

        dst_port = struct.unpack("!H", _recv_exact(client, 2))[0]
        if not _allowed_telegram_target(dst_addr, dst_port):
            client.sendall(bytes((5, 2, 0, 1)) + bytes(6))
            return None
        client.sendall(bytes((5, 0, 0, 1)) + bytes(6))
        return dst_addr, dst_port

    def _pump_ws(
        self,
        client: socket.socket,
        ws: WebSocketClient,
        initial: bytes,
        *,
        dc_id: int = 0,
        proto_tag: bytes = b"",
    ) -> None:
        with self._lock:
            if self._stop_event.is_set() or (isinstance(client, socket.SocketType) and client.fileno() < 0):
                ws.close()
                return
            self._ws_clients.add(ws)
        tx_bytes = 0
        rx_bytes = 0
        close_reason = "done"
        splitter = (
            MtprotoFrameSplitter(initial[8:40], initial[40:56], proto_tag)
            if len(initial) >= 64 and proto_tag in _MTPROTO_TAGS
            else None
        )
        try:
            init_part = initial[:64] if splitter is not None else initial
            if init_part:
                ws.send_binary(init_part)
                tx_bytes += len(init_part)
            if splitter is not None and len(initial) > 64:
                for pkt in splitter.feed(initial[64:]):
                    ws.send_binary(pkt)
                    tx_bytes += len(pkt)

            def _c2w() -> None:
                nonlocal tx_bytes
                try:
                    while not self._stop_event.is_set():
                        data = client.recv(16384)
                        if not data:
                            break
                        if splitter is not None:
                            for pkt in splitter.feed(data):
                                ws.send_binary(pkt)
                                tx_bytes += len(pkt)
                        else:
                            ws.send_binary(data)
                            tx_bytes += len(data)
                except OSError:
                    pass
                finally:
                    ws.close()

            up_thread = threading.Thread(target=_c2w, daemon=True)
            up_thread.start()

            while not self._stop_event.is_set():
                try:
                    msg = ws.recv_binary()
                except (EOFError, OSError) as exc:
                    close_reason = f"recv:{exc}"
                    break
                if not msg:
                    close_reason = "ws_close"
                    break
                rx_bytes += len(msg)
                client.sendall(msg)
        finally:
            try:
                client.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            if rx_bytes == 0 and not self._stop_event.is_set():
                self._logger.info(
                    "Telegram WS DC%d закрыт без ответа (tx=%dB, reason=%s)",
                    dc_id,
                    tx_bytes,
                    close_reason,
                )
            with self._lock:
                self._ws_clients.discard(ws)
            ws.close()

    def _pump_tcp(
        self, client: socket.socket, dst_host: str, dst_port: int, initial: bytes
    ) -> None:
        if not _allowed_telegram_target(dst_host, dst_port):
            raise PermissionError("Direct TCP target outside bridge policy")
        if self._stop_event.is_set() or client.fileno() < 0:
            return
        upstream = _connect_ipv4_first(dst_host, dst_port, timeout=3.0)
        self._register_sock(upstream)
        try:
            if client.fileno() < 0:
                return
            upstream.settimeout(None)
            if initial:
                upstream.sendall(initial)

            def _c2u() -> None:
                try:
                    while not self._stop_event.is_set():
                        data = client.recv(16384)
                        if not data:
                            break
                        upstream.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        upstream.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            threading.Thread(target=_c2u, daemon=True).start()
            while not self._stop_event.is_set():
                data = upstream.recv(16384)
                if not data:
                    break
                client.sendall(data)
        finally:
            self._unregister_sock(upstream)

    def _handle_client(self, client: socket.socket) -> None:
        try:
            _set_nodelay(client)
            client.settimeout(5.0)
            target = self._socks5_handshake(client)
            if target is None:
                return
            dst_addr, dst_port = target

            first_chunk = client.recv(16384)
            if not first_chunk:
                return
            # Telegram's 64-byte obfuscated2 handshake may arrive split across TCP reads;
            # top up to 64 bytes for known Telegram DC IPs unless it clearly starts as TLS/HTTP.
            is_tls_or_http = first_chunk.startswith((b"\x16\x03", b"GET ", b"POST ", b"HEAD "))
            if len(first_chunk) < 64 and not is_tls_or_http and ip_to_telegram_dc(dst_addr) is not None:
                buf = bytearray(first_chunk)
                deadline = time.monotonic() + 1.5
                while len(buf) < 64:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        client.settimeout(remaining)
                        more = client.recv(64 - len(buf))
                    except OSError:
                        break
                    if not more:
                        break
                    buf.extend(more)
                first_chunk = bytes(buf)
            client.settimeout(None)

            extracted = inspect_obfuscated2_handshake(first_chunk)
            if extracted is not None:
                dc_id, is_media, proto_tag = extracted
            else:
                dc_guess = ip_to_telegram_dc(dst_addr)
                # Verify first 4 bytes are not plain TLS/HTTP before routing raw TCP via /apiws
                is_tls_or_http = first_chunk.startswith((b"\x16\x03", b"GET ", b"POST ", b"HEAD "))
                dc_id, is_media, proto_tag = (
                    (dc_guess, False, b"")
                    if (dc_guess is not None and len(first_chunk) >= 64 and not is_tls_or_http)
                    else (None, False, b"")
                )

            if dc_id is not None:
                self._log_system_proxy_notice_once()
                try:
                    ws = self._connect_ws(dc_id, is_media)
                except Exception as exc:
                    if not self._tcp_fallback_allowed():
                        self._logger.warning(
                            "WSS DC%d недоступен (%s); прямой TCP-fallback отключён (tg_ws_allow_tcp_fallback=false)",
                            dc_id,
                            exc,
                        )
                        return
                    self._logger.info("WSS DC%d недоступен (%s), прямой TCP -> %s:%s", dc_id, exc, dst_addr, dst_port)
                else:
                    with self._lock:
                        self._ws_relayed += 1
                    self._logger.info("Telegram WS-мост: подключен DC%d (media=%s)", dc_id, is_media)
                    self._pump_ws(client, ws, first_chunk, dc_id=dc_id, proto_tag=proto_tag)
                    return

            if not self._tcp_fallback_allowed():
                self._logger.warning(
                    "Telegram прямой TCP %s:%s отклонён (tg_ws_allow_tcp_fallback=false)",
                    dst_addr,
                    dst_port,
                )
                return

            with self._lock:
                self._tcp_fallback += 1
            try:
                self._pump_tcp(client, dst_addr, dst_port, first_chunk)
            except Exception as exc:
                self._logger.info("Telegram прямой TCP %s:%s ошибка: %s", dst_addr, dst_port, exc)
        except Exception:
            pass
        finally:
            self._unregister_sock(client)
