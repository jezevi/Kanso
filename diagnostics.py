"""Windows system-proxy repair, DPI vs IP-block diagnostics, Worker probe, and sanitized export."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import platform
import re
import socket
import ssl
import sys
import time
from dataclasses import dataclass
from typing import Any, Iterable

from tg_ws_bridge import (
    WebSocketClient,
    _normalize_worker_host,
    inspect_windows_system_proxy,
)

INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37

_PRIVATE_IPV4_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}"
    r"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3})\b"
)
_PRIVATE_IPV6_RE = re.compile(
    r"\b(?:fe80:[0-9a-fA-F:]+|fc[0-9a-fA-F]{2}:[0-9a-fA-F:]+|fd[0-9a-fA-F]{2}:[0-9a-fA-F:]+)\b"
)


@dataclass(frozen=True)
class DiagnosticTarget:
    """Endpoint tested by the one-click Russian network diagnostic suite."""

    key: str
    title: str
    host: str
    ip_override: str | None = None
    port: int = 443
    check_http: bool = True


DIAGNOSTIC_TARGETS: tuple[DiagnosticTarget, ...] = (
    DiagnosticTarget("youtube", "YouTube", "www.youtube.com"),
    DiagnosticTarget("youtube_cdn", "YouTube CDN", "i.ytimg.com"),
    DiagnosticTarget("discord", "Discord", "discord.com"),
    DiagnosticTarget("fortnite", "Fortnite / Epic", "www.epicgames.com"),
    DiagnosticTarget("cloudflare", "Cloudflare", "workers.dev"),
    DiagnosticTarget(
        "telegram_ws",
        "Telegram WS",
        "kws2-1.web.telegram.org",
        ip_override="149.154.167.220",
        check_http=False,
    ),
)


def _notify_wininet_refresh() -> None:
    """Broadcast WinINET setting changes so browsers and Steam reload proxy state at once."""
    if sys.platform != "win32":
        return
    try:
        import ctypes.wintypes as wintypes

        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wininet.InternetSetOptionW.restype = wintypes.BOOL
        wininet.InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)
    except Exception:
        pass


def disable_windows_system_proxy() -> dict[str, Any]:
    """Turn off HKCU Windows WinINET ProxyEnable and notify running apps immediately."""
    if sys.platform != "win32":
        info = inspect_windows_system_proxy()
        info["fixed"] = False
        return info

    import winreg

    changed = False
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        0,
        winreg.KEY_READ | winreg.KEY_SET_VALUE,
    ) as key:
        try:
            cur_val, _ = winreg.QueryValueEx(key, "ProxyEnable")
        except OSError:
            cur_val = 0
        if int(cur_val) != 0:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            changed = True

    if changed:
        _notify_wininet_refresh()

    info = inspect_windows_system_proxy()
    info["fixed"] = changed
    return info


def probe_endpoint(
    target: DiagnosticTarget,
    *,
    tcp_timeout: float = 1.8,
    tls_timeout: float = 2.0,
) -> dict[str, Any]:
    """Probe TCP + TLS reachability to distinguish OK vs DPI block vs IP/SYN block."""
    started = time.perf_counter()
    ip_addr = target.ip_override
    if not ip_addr:
        try:
            infos = socket.getaddrinfo(target.host, target.port, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                ip_addr = str(infos[0][4][0])
            else:
                infos6 = socket.getaddrinfo(target.host, target.port, socket.AF_INET6, socket.SOCK_STREAM)
                if infos6:
                    ip_addr = str(infos6[0][4][0])
        except OSError as exc:
            return {
                "key": target.key,
                "title": target.title,
                "host": target.host,
                "ip": "",
                "status": "dns_error",
                "label": "Ошибка DNS",
                "detail": str(exc),
                "latency_ms": 0,
            }

    if not ip_addr:
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": "",
            "status": "dns_error",
            "label": "DNS не найден",
            "detail": f"Нет IP для {target.host}",
            "latency_ms": 0,
        }

    af = socket.AF_INET6 if ":" in ip_addr else socket.AF_INET
    raw_sock = socket.socket(af, socket.SOCK_STREAM)
    raw_sock.settimeout(tcp_timeout)
    try:
        raw_sock.connect((ip_addr, target.port))
    except OSError as exc:
        raw_sock.close()
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "ip_blocked",
            "label": "Нет TCP-соединения",
            "detail": f"{ip_addr}:{target.port} — {exc}",
            "latency_ms": elapsed,
        }

    tls_sock: socket.socket | None = None
    try:
        ctx = ssl.create_default_context()
        raw_sock.settimeout(tls_timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=target.host)
        http_code: int | None = None
        if target.check_http and hasattr(tls_sock, "sendall") and hasattr(tls_sock, "recv"):
            tls_sock.sendall(
                f"HEAD / HTTP/1.1\r\nHost: {target.host}\r\nConnection: close\r\n\r\n".encode("ascii")
            )
            resp = tls_sock.recv(256)
            if isinstance(resp, (bytes, bytearray)) and resp.startswith(b"HTTP/"):
                parts = resp.split(b" ", 2)
                if len(parts) >= 2 and parts[1].isdigit():
                    http_code = int(parts[1])
        elapsed = int((time.perf_counter() - started) * 1000)
        detail = (
            f"{ip_addr}:{target.port} TLS OK (HTTP {http_code})"
            if http_code is not None
            else f"{ip_addr}:{target.port} TLS OK"
        )
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "ok",
            "label": f"Доступен ({elapsed} мс)",
            "detail": detail,
            "latency_ms": elapsed,
        }
    except ssl.SSLCertVerificationError as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "tls_mitm",
            "label": "Сертификат не прошёл проверку",
            "detail": f"{ip_addr}:{target.port} — сертификат не прошёл проверку ({exc})",
            "latency_ms": elapsed,
        }
    except (ssl.SSLError, OSError) as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "dpi_blocked",
            "label": "Ошибка TLS или HTTP",
            "detail": f"{ip_addr}:{target.port} — {exc}",
            "latency_ms": elapsed,
        }
    finally:
        sock_to_close = tls_sock if tls_sock is not None else raw_sock
        try:
            sock_to_close.close()
        except OSError:
            pass


def check_tg_worker(raw_worker: str, *, timeout: float = 2.8) -> tuple[bool, str]:
    """Verify WebSocket upgrade through a user-supplied Cloudflare Worker relay."""
    host = _normalize_worker_host(raw_worker)
    if not host:
        return False, "Укажите домен Cloudflare Worker (например my-tg.workers.dev)"

    started = time.perf_counter()
    try:
        ws = WebSocketClient.connect(
            host,
            port=443,
            path="/kws2-1.web.telegram.org/apiws",
            use_tls=True,
            timeout=timeout,
        )
        ws.close()
        ms = int((time.perf_counter() - started) * 1000)
        return True, f"Worker {host} отвечает (WSS OK, {ms} мс)"
    except Exception as exc:
        return False, f"Worker {host} недоступен: {exc}"


def run_network_diagnostics(worker_host: str = "") -> dict[str, Any]:
    """Run concurrent TCP/TLS probes across core RF targets and inspect Windows proxy."""
    sys_proxy = inspect_windows_system_proxy()
    with ThreadPoolExecutor(max_workers=len(DIAGNOSTIC_TARGETS)) as pool:
        results = list(pool.map(probe_endpoint, DIAGNOSTIC_TARGETS))

    worker_clean = _normalize_worker_host(worker_host)
    if worker_clean:
        ok, msg = check_tg_worker(worker_clean)
        results.append(
            {
                "key": "tg_worker",
                "title": "TG Worker",
                "host": worker_clean,
                "ip": "",
                "status": "ok" if ok else "ip_blocked",
                "label": "WSS активен" if ok else "Worker ошибка",
                "detail": msg,
                "latency_ms": 0,
            }
        )

    counts = {
        "ok": sum(1 for item in results if item["status"] == "ok"),
        "dpi_blocked": sum(1 for item in results if item["status"] in ("dpi_blocked", "tls_mitm")),
        "ip_blocked": sum(1 for item in results if item["status"] == "ip_blocked"),
    }
    return {
        "checked_at": time.strftime("%H:%M:%S"),
        "system_proxy": sys_proxy,
        "items": results,
        "summary": counts,
    }


def sanitize_log_line(
    line: str,
    *,
    private_domains: Iterable[str] = (),
    worker_host: str = "",
) -> str:
    """Redact RFC1918/CGNAT/link-local IPs, custom domains, and Worker host from log text."""
    out = _PRIVATE_IPV4_RE.sub("<private-ip>", line)
    out = _PRIVATE_IPV6_RE.sub("<private-ipv6>", out)
    if worker_host:
        out = out.replace(worker_host, "<worker-host>")
    for dom in private_domains:
        d = dom.strip().lower()
        if d and len(d) >= 4:
            out = re.sub(re.escape(d), "<custom-domain>", out, flags=re.IGNORECASE)
    return out


def build_diagnostic_export(
    state: dict[str, Any],
    logs: Iterable[str],
    *,
    include_private: bool = False,
    app_version: str = "2.2.0",
) -> str:
    """Assemble a plain-text support/diagnostic bundle (sanitized by default)."""
    if not include_private:
        # Keep only numeric and boolean fields and enumerated strategy names.
        state = dict(state)
        for key in ("stats", "tg_proxy", "system_proxy"):
            state[key] = {k:v for k,v in (state.get(key) or {}).items() if type(v) in (bool,int,float)}
        for key in ("is_admin","running","domain_count","udp_enabled","quic_drop","game_mode","ru_bypass_protect"):
            if type(state.get(key)) not in (int,bool):
                state[key] = None
        if state.get("strategy") not in ("zapret_alt2","split","multisplit","fake","fake_split"):
            state["strategy"] = "<other>"
        state["active_profile_label"] = "details omitted"
    worker = str(state.get("tg_ws_worker", "") or "")
    stats = state.get("stats") or {}
    tg = state.get("tg_proxy") or {}
    sp = state.get("system_proxy") or {}
    sp_srv = str(sp.get("server", "") or "")
    lines = [
        f"=== Kanso v{app_version} Diagnostic Report ===",
        f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"OS: {platform.system()} {platform.release()} ({platform.machine()}) | Python {platform.python_version()}",
        f"Admin: {state.get('is_admin')} | Running: {state.get('running')} | Strategy: {state.get('strategy')} ({state.get('active_profile_label', '')})",
        f"Domains: {state.get('domain_count')} | UDP: {state.get('udp_enabled')} | QUIC Drop: {state.get('quic_drop')} | Game Mode: {state.get('game_mode')} | RU Protect: {state.get('ru_bypass_protect')}",
        f"Sanitized: {not include_private}",
        f"Counters: TLS={stats.get('tls', 0)} UDP={stats.get('udp', 0)} Passthrough={stats.get('passthrough', 0)} Uptime={stats.get('uptime_sec', 0)}s",
        f"Telegram WSS: enabled={tg.get('enabled')} port={tg.get('port')} conn={tg.get('connections', 0)} relay={tg.get('ws_relayed', 0)} fallback={tg.get('tcp_fallback', 0)} worker={'<set>' if (worker and not include_private) else (worker or '<none>')}",
        f"Windows System Proxy: enabled={sp.get('enabled')} server={sp_srv or '<none>'} local_alive={sp.get('local_alive')}",
    ]
    if not include_private:
        # Never pass free-form probe errors, proxy URIs or log messages into public exports.
        summary = (state.get("diagnostics") or {}).get("summary") or {}
        lines += ["", "--- Network probe counts ---"]
        for key in ("ok", "dpi_blocked", "ip_blocked"):
            value = summary.get(key, 0)
            lines.append(f"{key} = {value if type(value) is int else 0}")
        lines.append("Private logs and endpoint details omitted.")
        return "\n".join(lines) + "\n"
    diag = state.get("diagnostics")
    if isinstance(diag, dict) and diag.get("items"):
        lines.extend(["", "--- Network Probes ---"])
        for item in diag["items"]:
            h, d = str(item.get("host", "")), str(item.get("detail", ""))
            lines.append(f"  [{item.get('status')}] {item.get('title')} ({h}): {item.get('label')} | {d}")
    lines.extend(["", "--- Recent Logs ---"])
    lines.extend(logs)
    return "\n".join(lines) + "\n"


def _parse_version_tuple(raw: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", str(raw or ""))
    return tuple(int(x) for x in nums[:4]) if nums else (0,)


def check_for_updates(
    current_version: str,
    *,
    repo: str = "jezevi/Kanso",
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Check GitHub Releases latest tag against ``current_version`` (read-only HTTPS GET)."""
    import json
    import urllib.request

    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"Kanso/{current_version}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read(256 * 1024).decode("utf-8", errors="replace")
        data = json.loads(body)
        tag = str(data.get("tag_name") or "").strip()
        html_url = str(data.get("html_url") or f"https://github.com/{repo}/releases").strip()
        if not html_url.startswith("https://github.com/"):
            html_url = f"https://github.com/{repo}/releases"
        latest_ver = tag.lstrip("vV")
        has_update = _parse_version_tuple(latest_ver) > _parse_version_tuple(current_version)
        asset_name = ""
        asset_size = 0
        asset_digest = ""
        for asset in data.get("assets") or []:
            if isinstance(asset, dict) and str(asset.get("name", "")).endswith(".zip"):
                asset_name = str(asset.get("name", ""))
                asset_size = int(asset.get("size") or 0)
                asset_digest = str(asset.get("digest") or "")
                break
        return {
            "ok": True,
            "current": current_version,
            "latest": latest_ver or tag,
            "tag": tag,
            "has_update": has_update,
            "url": html_url,
            "asset_name": asset_name,
            "asset_size": asset_size,
            "asset_digest": asset_digest,
            "message": (
                f"Доступна новая версия v{latest_ver}" if has_update else f"У вас актуальная версия (v{current_version})"
            ),
        }
    except Exception as exc:
        return {
            "ok": False,
            "current": current_version,
            "latest": "",
            "tag": "",
            "has_update": False,
            "url": f"https://github.com/{repo}/releases",
            "asset_name": "",
            "asset_size": 0,
            "asset_digest": "",
            "message": f"Не удалось проверить обновления: {exc}",
        }
