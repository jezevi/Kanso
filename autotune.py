"""Automatic DPI bypass profile probing, network fingerprint cache, and RKN list sync."""

from __future__ import annotations

import copy
import ctypes
import ctypes.wintypes as wintypes
import json
import logging
import os
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import main as core_main
from autottl import AutoTTLTracker
from paths import get_lists_dir
from sniffer import DomainMatcher, FlowTracker, IpCidrMatcher

REGISTRY_MIRROR_URLS: tuple[str, ...] = (
    "https://antizapret.prostovpn.org/domains-export.txt",
    "https://p.thenewone.lol/domains-export.txt",
)

DEFAULT_PROBE_HOSTS: tuple[str, ...] = (
    "discord.com",
    "www.youtube.com",
)


@dataclass(frozen=True)
class CandidateProfile:
    """One candidate bypass configuration tested during auto-tuning."""

    name: str
    strategy: str
    patch: dict[str, Any]


CANDIDATE_PROFILES: tuple[CandidateProfile, ...] = (
    CandidateProfile(
        name="ALT2 (bad_seq + seqovl=681)",
        strategy="zapret_alt2",
        patch={
            "autottl_delta": 2,
            "zapret_alt2": {"fake_method": "bad_seq", "seqovl": 681, "repeats": 8, "disorder": False},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="ALT11 (bad_ts + seqovl=681)",
        strategy="zapret_alt2",
        patch={
            "zapret_alt2": {"fake_method": "bad_ts", "seqovl": 681, "repeats": 8, "disorder": False},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="MultiSplit Disorder (совместим с любым роутером)",
        strategy="multisplit",
        patch={
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="Fake + Split (Auto-TTL-2 + Disorder)",
        strategy="fake_split",
        patch={
            "autottl_delta": 2,
            "fake": {"fake_sni": "www.google.com", "fake_method": "auto_ttl", "repeats": 4, "ack_offset": -66000},
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="Fake + Split (Auto-TTL-1 + Disorder)",
        strategy="fake_split",
        patch={
            "autottl_delta": 1,
            "fake": {"fake_sni": "www.google.com", "fake_method": "auto_ttl", "repeats": 6, "ack_offset": -66000},
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="ALT2 (Auto-TTL-1 + seqovl=681)",
        strategy="zapret_alt2",
        patch={
            "autottl_delta": 1,
            "zapret_alt2": {"fake_method": "auto_ttl", "seqovl": 681, "repeats": 6, "disorder": False},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="Fake + Split (TTL=6 + Disorder)",
        strategy="fake_split",
        patch={
            "fake": {"fake_sni": "www.google.com", "fake_method": "low_ttl", "fake_ttl": 6, "repeats": 6},
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="Fake + Split (bad_seq мягкий + Disorder)",
        strategy="fake_split",
        patch={
            "fake": {"fake_sni": "www.google.com", "fake_method": "bad_seq", "seq_offset": -10000, "ack_offset": 0, "repeats": 6},
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="ALT2 (bad_seq без seqovl)",
        strategy="zapret_alt2",
        patch={
            "zapret_alt2": {"fake_method": "bad_seq", "seqovl": 0, "repeats": 8, "disorder": False},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="Fake + Split (bad_checksum + Disorder)",
        strategy="fake_split",
        patch={
            "fake": {"fake_sni": "www.google.com", "fake_method": "bad_checksum", "repeats": 4},
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
    CandidateProfile(
        name="Fake + Split (Bad-TS + Disorder)",
        strategy="fake_split",
        patch={
            "fake": {"fake_sni": "www.google.com", "fake_method": "bad_ts", "repeats": 6},
            "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
            "udp": {"quic_mode": "drop"},
        },
    ),
)


@dataclass(frozen=True)
class AutoTuneResult:
    """Summary of the auto-tuning run."""

    success: bool
    selected_name: str
    selected_strategy: str
    passed_hosts: tuple[str, ...]
    failed_hosts: tuple[str, ...]
    latency_ms: int
    details: tuple[str, ...]


class _MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", ctypes.c_uint32),
        ("dwForwardMask", ctypes.c_uint32),
        ("dwForwardPolicy", ctypes.c_uint32),
        ("dwForwardNextHop", ctypes.c_uint32),
        ("dwForwardIfIndex", ctypes.c_uint32),
        ("dwForwardType", ctypes.c_uint32),
        ("dwForwardProto", ctypes.c_uint32),
        ("dwForwardAge", ctypes.c_uint32),
        ("dwForwardNextHopAS", ctypes.c_uint32),
        ("dwForwardMetric1", ctypes.c_uint32),
        ("dwForwardMetric2", ctypes.c_uint32),
        ("dwForwardMetric3", ctypes.c_uint32),
        ("dwForwardMetric4", ctypes.c_uint32),
        ("dwForwardMetric5", ctypes.c_uint32),
    ]


def _write_json_atomic(path: Path, data: dict[str, Any]) -> None:
    """Atomically write JSON to ``path`` so crashes never leave a truncated config."""
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _get_legacy_network_key() -> str:
    """Return gateway#ifindex key for the active Windows IPv4 default route."""
    if sys.platform != "win32":
        return "default"
    try:
        iphlpapi = ctypes.windll.iphlpapi
        iphlpapi.GetBestRoute.argtypes = [
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(_MIB_IPFORWARDROW),
        ]
        iphlpapi.GetBestRoute.restype = wintypes.DWORD
        row = _MIB_IPFORWARDROW()
        dest = struct.unpack("<I", socket.inet_aton("8.8.8.8"))[0]
        rc = iphlpapi.GetBestRoute(dest, 0, ctypes.byref(row))
        if rc == 0:
            gw = socket.inet_ntoa(struct.pack("<I", row.dwForwardNextHop))
            return f"{gw}#{row.dwForwardIfIndex}"
    except Exception:
        pass
    return "default"


def _get_network_dns_ipv6_signature() -> str:
    """Return a short hash of active DNS servers + IPv6 default-route availability (no SSID)."""
    if sys.platform != "win32":
        return ""
    import hashlib
    import winreg

    dns_servers: set[str] = set()
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        ) as root_key:
            idx = 0
            while True:
                try:
                    sub_name = winreg.EnumKey(root_key, idx)
                except OSError:
                    break
                idx += 1
                try:
                    with winreg.OpenKey(root_key, sub_name) as sub:
                        for val_name in ("NameServer", "DhcpNameServer"):
                            try:
                                raw, _ = winreg.QueryValueEx(sub, val_name)
                            except OSError:
                                continue
                            for tok in str(raw or "").replace(";", ",").replace(" ", ",").split(","):
                                t = tok.strip()
                                if t:
                                    dns_servers.add(t)
                except OSError:
                    continue
    except OSError:
        pass

    has_ipv6 = False
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s6:
            s6.connect(("2001:4860:4860::8888", 53))
            has_ipv6 = True
    except OSError:
        pass

    if not dns_servers and not has_ipv6:
        return ""
    payload = f"v6={int(has_ipv6)}|dns={','.join(sorted(dns_servers))}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:8]


def get_network_key() -> str:
    """Return gateway#ifindex (with optional DNS/IPv6 fingerprint hash, never reading SSID)."""
    base = _get_legacy_network_key()
    if base == "default":
        return base
    sig = _get_network_dns_ipv6_signature()
    return f"{base}@{sig}" if sig else base


def default_tls_probe(host: str, port: int = 443, timeout: float = 2.2) -> tuple[bool, float]:
    """Perform a live TLS handshake to ``host:port`` (preferring IPv4) and return ``(ok, ms)``."""
    ctx = ssl.create_default_context()
    start = time.perf_counter()

    # Prefer IPv4 first so half-broken IPv6 tunnels on consumer routers don't skew probing
    addrs: list[tuple[int, str]] = []
    try:
        for fam, _type, _proto, _canon, sockaddr in socket.getaddrinfo(
            host, port, socket.AF_INET, socket.SOCK_STREAM
        ):
            addrs.append((fam, sockaddr[0]))
    except OSError:
        pass
    if not addrs:
        try:
            for fam, _type, _proto, _canon, sockaddr in socket.getaddrinfo(
                host, port, socket.AF_UNSPEC, socket.SOCK_STREAM
            ):
                addrs.append((fam, sockaddr[0]))
        except OSError:
            return False, (time.perf_counter() - start) * 1000.0

    for fam, ip in addrs[:2]:
        sock = socket.socket(fam, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                tls_sock.settimeout(timeout)
                tls_sock.sendall(
                    f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
                )
                resp = tls_sock.recv(128)
                if resp and resp.startswith(b"HTTP/"):
                    return True, (time.perf_counter() - start) * 1000.0
        except OSError:
            try:
                sock.close()
            except OSError:
                pass
            continue

    return False, (time.perf_counter() - start) * 1000.0


def _shutdown_probe_wd(wd: Any) -> None:
    try:
        import pydivert.windivert_dll as wd_dll

        handle = getattr(wd, "_handle", None)
        if handle is not None:
            wd_dll.WinDivertShutdown(handle, 1)
    except Exception:
        pass


def _apply_candidate_to_raw(raw_cfg: dict[str, Any], candidate: CandidateProfile) -> dict[str, Any]:
    updated = copy.deepcopy(raw_cfg)
    updated["strategy"] = candidate.strategy
    for section, vals in candidate.patch.items():
        if isinstance(vals, dict):
            sec = dict(updated.get(section, {}))
            sec.update(vals)
            updated[section] = sec
        else:
            updated[section] = vals
    return updated


def run_autotune(
    config_path: Path,
    *,
    probe_hosts: tuple[str, ...] = DEFAULT_PROBE_HOSTS,
    probe_timeout: float = 1.5,
    probe_fn: Callable[[str, int, float], tuple[bool, float]] | None = None,
    divert_factory: Callable[[str], Any] | None = None,
    logger: logging.Logger | None = None,
    on_progress: Callable[[int, int, str], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
) -> AutoTuneResult:
    """Test candidate profiles against live targets and save the best working one."""
    probe = probe_fn or default_tls_probe
    use_real_wd = divert_factory is None
    raw_base = json.loads(config_path.read_text(encoding="utf-8-sig"))
    probe_domains = list(dict.fromkeys([*raw_base.get("target_domains", []), *probe_hosts]))

    best_candidate: CandidateProfile | None = None
    best_passed: tuple[str, ...] = ()
    best_failed: tuple[str, ...] = probe_hosts
    best_ms = 10**9
    details: list[str] = []
    total_candidates = len(CANDIDATE_PROFILES)

    def should_stop() -> bool:
        if cancelled and cancelled():
            return True
        if use_real_wd and raw_base.get("auto_pause_anticheat", True):
            from anticheat import detect_active_anticheats
            return bool(detect_active_anticheats()[0])
        return False

    def aborted(reason: str) -> AutoTuneResult:
        return AutoTuneResult(False, "Остановлено", str(raw_base.get("strategy", "")),
                              (), probe_hosts, 0, tuple(details + [reason]))

    for cand_idx, candidate in enumerate(CANDIDATE_PROFILES, start=1):
        if should_stop():
            return aborted("Подбор отменён перед проверкой сети.")
        if on_progress is not None:
            try:
                on_progress(cand_idx, total_candidates, candidate.name)
            except Exception:
                pass
        cand_raw = _apply_candidate_to_raw(raw_base, candidate)
        cand_raw["target_domains"] = probe_domains
        tmp_cfg = _build_probe_config(cand_raw)
        patterns = core_main.load_patterns(tmp_cfg.bin_dir)
        autottl = AutoTTLTracker(delta=tmp_cfg.autottl_delta, fallback_ttl=tmp_cfg.fake_ttl)
        target_matcher = DomainMatcher(tmp_cfg.target_domains)
        zero_matcher = DomainMatcher(tmp_cfg.google_zero_ip_id_domains)
        tg_matcher = IpCidrMatcher(tmp_cfg.telegram_cidrs)
        flow_tracker = FlowTracker()
        tracker = core_main.ProcessTracker((), cache_ttl_sec=60.0)

        stop_ev = threading.Event()
        ready_ev = threading.Event()
        worker_err: list[str] = []
        wd_holder: list[Any] = []

        cand_uses_autottl = (
            (tmp_cfg.strategy == "zapret_alt2" and tmp_cfg.alt2_fake_method == "auto_ttl")
            or (tmp_cfg.strategy in ("fake", "fake_split") and tmp_cfg.fake_method == "auto_ttl")
        )
        tls_ch = "tcp.PayloadLength >= 9 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1"
        wd_filter = (
            "!loopback and ("
            f"(outbound and tcp and {tls_ch} and tcp.DstPort == 443) or "
            "(inbound and tcp and tcp.Syn and tcp.Ack and tcp.SrcPort == 443)"
            ")"
            if cand_uses_autottl
            else f"!loopback and outbound and tcp and {tls_ch} and tcp.DstPort == 443"
        )

        def _probe_worker() -> None:
            factory = divert_factory
            if factory is None:
                import pydivert

                factory = pydivert.WinDivert
            log = logger or logging.getLogger("kanso_autotune")
            try:
                with factory(wd_filter) as wd:
                    wd_holder.append(wd)
                    ready_ev.set()
                    while not stop_ev.is_set():
                        try:
                            pkt = wd.recv() if use_real_wd else wd.recv(timeout=0.15)
                        except TimeoutError:
                            continue
                        except OSError:
                            if stop_ev.is_set():
                                break
                            raise
                        if pkt is None:
                            continue
                        core_main.handle_packet(
                            wd,
                            pkt,
                            tmp_cfg,
                            tracker,
                            log,
                            patterns=patterns,
                            autottl=autottl,
                            target_matcher=target_matcher,
                            zero_ip_matcher=zero_matcher,
                            telegram_ip_matcher=tg_matcher,
                            flow_tracker=flow_tracker,
                        )
            except Exception as exc:
                if not stop_ev.is_set():
                    worker_err.append(str(exc))
                ready_ev.set()

        th = threading.Thread(target=_probe_worker, daemon=True)
        th.start()
        if not ready_ev.wait(timeout=2.0):
            worker_err.append("Тайм-аут запуска проверки WinDivert")

        if worker_err:
            stop_ev.set()
            if use_real_wd and wd_holder:
                _shutdown_probe_wd(wd_holder[0])
            th.join(timeout=1.5)
            details.append(f"{candidate.name}: ошибка WinDivert ({worker_err[0]})")
            break

        passed: list[str] = []
        failed: list[str] = []
        total_ms = 0.0
        try:
            for host in probe_hosts:
                if should_stop():
                    return aborted("Проверка отменена.")
                ok, ms = probe(host, 443, probe_timeout)
                total_ms += ms
                if ok:
                    passed.append(host)
                else:
                    failed.append(host)
        finally:
            stop_ev.set()
            if use_real_wd and wd_holder:
                _shutdown_probe_wd(wd_holder[0])
            th.join(timeout=1.5)

        if th.is_alive() or worker_err or should_stop():
            return aborted("Проверка не завершена. Профиль не сохранён.")
        elapsed_int = int(round(total_ms))
        details.append(
            f"{candidate.name}: {len(passed)}/{len(probe_hosts)} ({elapsed_int} мс)"
        )

        # Only switch to a later candidate if it strictly passes more hosts
        # (never replace a working ALT2 profile on equal-count millisecond jitter).
        score_better = len(passed) > len(best_passed)
        if score_better and len(passed) > 0:
            best_candidate = candidate
            best_passed = tuple(passed)
            best_failed = tuple(failed)
            best_ms = elapsed_int

        if len(passed) == len(probe_hosts):
            break

    if should_stop():
        return aborted("Сохранение отменено.")
    if best_candidate is not None:
        final_raw = _apply_candidate_to_raw(raw_base, best_candidate)
        _write_json_atomic(config_path, final_raw)
        save_network_profile(config_path.parent, best_candidate)
        return AutoTuneResult(
            success=True,
            selected_name=best_candidate.name,
            selected_strategy=best_candidate.strategy,
            passed_hosts=best_passed,
            failed_hosts=best_failed,
            latency_ms=best_ms,
            details=tuple(details),
        )

    return AutoTuneResult(
        success=False,
        selected_name="Не найдено",
        selected_strategy=str(raw_base.get("strategy", "zapret_alt2")),
        passed_hosts=(),
        failed_hosts=probe_hosts,
        latency_ms=0,
        details=tuple(details),
    )


def save_network_profile(app_dir: Path, candidate: CandidateProfile) -> None:
    """Remember the winning profile for the current network gateway."""
    prof_path = app_dir / "network_profiles.json"
    try:
        data = json.loads(prof_path.read_text(encoding="utf-8-sig")) if prof_path.is_file() else {}
    except Exception:
        data = {}
    data[get_network_key()] = {
        "name": candidate.name,
        "strategy": candidate.strategy,
        "patch": candidate.patch,
    }
    _write_json_atomic(prof_path, data)


def update_saved_network_profile_patch(app_dir: Path, section: str, values: dict[str, Any]) -> None:
    """Merge user setting overrides (e.g. ``udp.quic_mode``) into the saved network profile."""
    prof_path = app_dir / "network_profiles.json"
    if not prof_path.is_file():
        return
    try:
        data = json.loads(prof_path.read_text(encoding="utf-8-sig"))
        key = get_network_key()
        entry = data.get(key)
        if not isinstance(entry, dict):
            legacy_key = _get_legacy_network_key()
            if legacy_key != key and isinstance(data.get(legacy_key), dict):
                key = legacy_key
                entry = data[legacy_key]
            else:
                return
        patch = dict(entry.get("patch", {}))
        sec = dict(patch.get(section, {})) if isinstance(patch.get(section), dict) else {}
        sec.update(values)
        patch[section] = sec
        entry["patch"] = patch
        data[key] = entry
        _write_json_atomic(prof_path, data)
    except Exception:
        pass


def migrate_legacy_quic_profiles(app_dir: Path) -> bool:
    """Upgrade legacy ``udp.quic_mode: 'fake'`` entries in ``network_profiles.json`` to ``'drop'``."""
    prof_path = app_dir / "network_profiles.json"
    if not prof_path.is_file():
        return False
    try:
        data = json.loads(prof_path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            return False
        changed = False
        for entry in data.values():
            if not isinstance(entry, dict):
                continue
            patch = entry.get("patch")
            if isinstance(patch, dict):
                udp_sec = patch.get("udp")
                if isinstance(udp_sec, dict) and str(udp_sec.get("quic_mode", "")).lower() == "fake":
                    udp_sec["quic_mode"] = "drop"
                    changed = True
        if changed:
            _write_json_atomic(prof_path, data)
        return changed
    except Exception:
        return False


def apply_saved_network_profile(config_path: Path) -> str | None:
    """Apply saved profile for current network if present; return profile name or None."""
    prof_path = config_path.parent / "network_profiles.json"
    if not prof_path.is_file():
        return None
    try:
        data = json.loads(prof_path.read_text(encoding="utf-8-sig"))
        key = get_network_key()
        entry = data.get(key)
        if not isinstance(entry, dict):
            legacy_key = _get_legacy_network_key()
            if legacy_key != key:
                entry = data.get(legacy_key)
        if not isinstance(entry, dict) or "strategy" not in entry:
            return None
        cand = CandidateProfile(
            name=str(entry.get("name", entry["strategy"])),
            strategy=str(entry["strategy"]),
            patch=dict(entry.get("patch", {})),
        )
        raw = json.loads(config_path.read_text(encoding="utf-8-sig"))
        updated = _apply_candidate_to_raw(raw, cand)
        _write_json_atomic(config_path, updated)
        return cand.name
    except Exception:
        return None


def _build_probe_config(raw: dict[str, Any]) -> core_main.AppConfig:
    alt2 = raw.get("zapret_alt2", {})
    split_cfg = raw.get("split", {})
    fake_cfg = raw.get("fake", {})
    return core_main.AppConfig(
        target_processes=(),
        target_domains=tuple(raw.get("target_domains", [])),
        telegram_cidrs=tuple(raw.get("telegram_cidrs", [])),
        google_zero_ip_id_domains=tuple(raw.get("google_zero_ip_id_domains", [])),
        tcp_ports=(443,),
        bin_dir=str(raw.get("bin_dir", "")),
        apply_to_truncated_client_hello=True,
        strategy=str(raw.get("strategy", "zapret_alt2")),
        alt2_split_pos=int(alt2.get("split_pos", 1)),
        alt2_seqovl=int(alt2.get("seqovl", 681)),
        alt2_fake_sni=str(alt2.get("fake_sni", "www.google.com")),
        alt2_fake_http_host=str(alt2.get("fake_http_host", "www.sferum.ru")),
        alt2_fake_method=str(alt2.get("fake_method", "bad_seq")),
        alt2_seq_offset=int(alt2.get("seq_offset", 10_000_000)),
        alt2_ack_offset=int(alt2.get("ack_offset", -66_000)),
        alt2_fake_ttl=int(alt2.get("fake_ttl", 4)),
        alt2_repeats=int(alt2.get("repeats", 8)),
        alt2_dupsid=bool(alt2.get("dupsid", True)),
        alt2_disorder=bool(alt2.get("disorder", False)),
        split_offset_in_sni=int(split_cfg.get("split_offset_in_sni", 1)),
        disorder=bool(split_cfg.get("disorder", True)),
        multisplit=bool(split_cfg.get("multisplit", True)),
        fake_sni=str(fake_cfg.get("fake_sni", "www.google.com")),
        fake_method=str(fake_cfg.get("fake_method", "auto_ttl")),
        seq_offset=int(fake_cfg.get("seq_offset", 10_000_000)),
        fake_ttl=int(fake_cfg.get("fake_ttl", 4)),
        udp_enabled=False,
        quic_mode="drop",
        udp_quic_ports=(443,),
        udp_quic_repeats=11,
        udp_stun_ports=(3478,),
        udp_discord_port_ranges=(),
        udp_discord_repeats=6,
        udp_fake_ttl=None,
        auto_tune_on_new_network=False,
        process_cache_ttl_sec=60.0,
        log_level="INFO",
        log_file="",
        fake_repeats=max(1, int(fake_cfg.get("repeats", 4))),
        fake_ack_offset=int(fake_cfg.get("ack_offset", -66_000)),
        autottl_delta=max(1, min(5, int(raw.get("autottl_delta", fake_cfg.get("autottl_delta", 2))))),
    )


def sync_from_zapret_dir(zapret_root: Path, app_dir: Path) -> list[str]:
    """Copy `.bin` payloads and merge domains from a newer zapret folder into ``app_dir``."""
    copied: list[str] = []
    src_bin = zapret_root / "bin"
    dst_bin = app_dir / "bin"
    if src_bin.is_dir():
        dst_bin.mkdir(parents=True, exist_ok=True)
        for fname in (
            "tls_clienthello_www_google_com.bin",
            "quic_initial_www_google_com.bin",
            "ACTIVE_DISCORD_UDP.bin",
        ):
            src_file = src_bin / fname
            if src_file.is_file():
                shutil.copy2(src_file, dst_bin / fname)
                copied.append(fname)

    src_lists = zapret_root / "lists"
    cfg_path = app_dir / "config.json"
    if src_lists.is_dir() and cfg_path.is_file():
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        existing = set(raw.get("target_domains", []))
        for list_name in ("list-general.txt", "list-general-user.txt", "list-google.txt"):
            list_file = src_lists / list_name
            if list_file.is_file():
                for line in list_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    dom = line.strip()
                    if dom and not dom.startswith("#"):
                        existing.add(dom)
        raw["target_domains"] = sorted(existing)
        cfg_path.write_text(json.dumps(raw, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        copied.append("lists")

    return copied


def download_rkn_registry(
    lists_dir: Path | None = None,
    *,
    urls: tuple[str, ...] = REGISTRY_MIRROR_URLS,
    timeout: float = 8.0,
) -> tuple[bool, int, str]:
    """Download public RKN domain export into ``lists/rkn_domains.txt``, excluding geo-blocked sites."""
    target_dir = lists_dir or get_lists_dir()
    target_dir.mkdir(parents=True, exist_ok=True)
    out_file = target_dir / "rkn_domains.txt"

    last_err = "Нет доступных зеркал"
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Kanso/2.3.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                limit = 8 * 1024 * 1024
                body = resp.read(limit + 1)
                if len(body) > limit:
                    raise ValueError("Список превышает 8 МиБ")
                text = body.decode("utf-8-sig")
            domains: list[str] = []
            seen: set[str] = set()
            for line in text.splitlines():
                dom = line.strip().lower()
                if not dom or dom.startswith("#") or "." not in dom:
                    continue
                if dom in core_main.GEO_BLOCKED_DOMAINS or dom in seen:
                    continue
                seen.add(dom)
                domains.append(dom)
            if len(domains) < 100:
                last_err = f"Слишком короткий список ({len(domains)}) с {url}"
                continue
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target_dir,
                                             delete=False) as tmp:
                name = tmp.name
                try:
                    tmp.write("\n".join(domains) + "\n")
                    tmp.flush()
                    os.fsync(tmp.fileno())
                except BaseException:
                    tmp.close()
                    Path(name).unlink(missing_ok=True)
                    raise
            try:
                if out_file.is_file():
                    import shutil

                    try:
                        shutil.copy2(out_file, out_file.with_name(out_file.name + ".bak"))
                    except OSError:
                        pass
                os.replace(name, out_file)
            finally:
                Path(name).unlink(missing_ok=True)
            return True, len(domains), f"Загружено {len(domains)} доменов реестра РФ"
        except Exception as exc:
            last_err = str(exc)

    return False, 0, f"Не удалось обновить реестр: {last_err}"
