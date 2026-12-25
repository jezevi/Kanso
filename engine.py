"""Kanso — optimized threaded DPI bypass engine, service presets, hot-reload & live telemetry."""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import os
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from pathlib import Path
from typing import Any, Callable

import main as core_main
from anticheat import detect_active_anticheats
from autotune import (
    CandidateProfile,
    _write_json_atomic,
    apply_saved_network_profile,
    download_rkn_registry,
    get_network_key,
    migrate_legacy_quic_profiles,
    run_autotune,
    save_network_profile,
    update_saved_network_profile_patch,
)
from autottl import AutoTTLTracker
from diagnostics import (
    build_diagnostic_export,
    check_for_updates,
    check_tg_worker,
    disable_windows_system_proxy,
    run_network_diagnostics,
)
from paths import get_bundle_dir, get_lists_dir, resolve_safe_log_path
from sniffer import DomainMatcher, FlowTracker, IpCidrMatcher
from tg_ws_bridge import (
    TelegramWsBridge,
    _normalize_worker_host,
    inspect_windows_system_proxy,
    probe_telegram_dcs,
)


def _load_app_version() -> str:
    for candidate in (get_bundle_dir() / "VERSION", Path(__file__).resolve().parent / "VERSION"):
        try:
            if candidate.is_file():
                val = candidate.read_text(encoding="utf-8-sig").strip()
                if val:
                    return val
        except OSError:
            continue
    return "2.3.0"


APP_VERSION = _load_app_version()

GAME_UDP_PROFILES: dict[str, list[list[int]]] = {
    "all": [[7777, 9999], [15000, 15999], [27000, 27200]],
    "fortnite": [[7777, 9999], [15000, 15999]],
    "source": [[27000, 27200]],
}


def _detect_game_udp_profile(udp_cfg: dict[str, Any]) -> str:
    raw_ranges = udp_cfg.get("game_udp_port_ranges")
    if isinstance(raw_ranges, list):
        norm = [[int(r[0]), int(r[1])] for r in raw_ranges if isinstance(r, (list, tuple)) and len(r) == 2]
        for key, preset in GAME_UDP_PROFILES.items():
            if norm == preset:
                return key
    return "all"


def _describe_discord_endpoint(endpoint: str) -> str:
    if not endpoint:
        return ""
    host = endpoint.split(":", 1)[0]
    if host.startswith("104.29."):
        return f"Cloudflare ({endpoint})"
    if host.startswith("35.217."):
        return f"GCP ({endpoint})"
    return endpoint

SERVICE_DOMAINS: dict[str, tuple[str, ...]] = {
    "telegram": (
        "telegram.org",
        "t.me",
        "telegram.me",
        "tdesktop.com",
        "telegra.ph",
        "telesco.pe",
        "tx.me",
        "cdn-telegram.org",
        "fragment.com",
        "ton.org",
        "tg.dev",
        "stel.com",
        "telegram-cdn.org",
    ),
    "discord": (
        "discord.com",
        "discord.gg",
        "discord.media",
        "discord.app",
        "discord.co",
        "discord.gift",
        "discord.gifts",
        "discord.new",
        "discord.store",
        "discord.status",
        "discord-activities.com",
        "discordactivities.com",
        "discordapp.com",
        "discordapp.net",
        "discordcdn.com",
        "discordmerch.com",
        "discordpartygames.com",
        "discordsays.com",
        "discordsez.com",
        "discordstatus.com",
        "dis.gd",
        "discord-attachments-uploads-prd.storage.googleapis.com",
    ),
    "youtube": (
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "yt3.ggpht.com",
        "yt4.ggpht.com",
        "yt3.googleusercontent.com",
        "youtubei.googleapis.com",
        "youtube.googleapis.com",
        "youtubekids.com",
        "youtube-nocookie.com",
        "youtube-ui.l.google.com",
        "wide-youtube.l.google.com",
        "youtubeembeddedplayer.googleapis.com",
        "yt-video-upload.l.google.com",
        "jnn-pa.googleapis.com",
        "play.google.com",
        "fonts.googleapis.com",
        "gstatic.com",
    ),
    "meta_x": (
        "instagram.com",
        "cdninstagram.com",
        "ig.me",
        "facebook.com",
        "fb.com",
        "fbcdn.net",
        "fbsbx.com",
        "messenger.com",
        "threads.net",
        "meta.com",
        "x.com",
        "twitter.com",
        "t.co",
        "twimg.com",
        "abs.twimg.com",
        "pbs.twimg.com",
        "video.twimg.com",
    ),
    "popular": (
        "viber.com",
        "viber.me",
        "signal.org",
        "whispersystems.org",
        "whatsapp.com",
        "whatsapp.net",
        "soundcloud.com",
        "sndcdn.com",
        "speedtest.net",
        "ooklaserver.net",
        "linkedin.com",
        "licdn.com",
        "patreon.com",
        "patreonusercontent.com",
        "proton.me",
        "protonmail.com",
        "torproject.org",
        "chess.com",
        "rutracker.org",
    ),
    "dev_media": (
        "github.com",
        "githubusercontent.com",
        "githubassets.com",
        "ghcr.io",
        "docker.io",
        "docker.com",
        "twitch.tv",
        "ttvnw.net",
        "jtvnw.net",
        "figma.com",
        "notion.so",
        "medium.com",
        "substack.com",
        "archive.org",
        "wikipedia.org",
    ),
    "fortnite": (
        "epicgames.com",
        "epicgames.dev",
        "epicgames.net",
        "ol.epicgames.com",
        "fortnite.com",
        "unrealengine.com",
        "epicgamescdn.com",
        "easy.ac",
        "easyanticheat.net",
        "eac-cdn.com",
        "epicgames-download1.akamaized.net",
        "fastly-download.epicgames.com",
        "tracking.epicgames.com",
    ),
    "rf_registry": (),
}

STRATEGY_META: tuple[dict[str, str], ...] = (
    {
        "id": "zapret_alt2",
        "title": "ALT2 (Zapret)",
        "subtitle": "Fake + SeqOvl + BadSeq",
    },
    {
        "id": "multisplit",
        "title": "MultiSplit",
        "subtitle": "Совместим с любым роутером",
    },
    {
        "id": "fake_split",
        "title": "Fake + Split",
        "subtitle": "Auto-TTL + Disorder",
    },
    {
        "id": "split",
        "title": "Split SNI",
        "subtitle": "Мягкое разбиение",
    },
)


STRATEGY_DEFAULTS: dict[str, dict[str, Any]] = {
    "zapret_alt2": {
        "zapret_alt2": {"fake_method": "bad_seq", "seqovl": 681, "repeats": 8, "disorder": False},
    },
    "multisplit": {
        "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
    },
    "fake_split": {
        "autottl_delta": 2,
        "fake": {"fake_sni": "www.google.com", "fake_method": "auto_ttl", "repeats": 4, "ack_offset": -66000},
        "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
    },
    "split": {
        "split": {"split_offset_in_sni": 1, "disorder": False, "multisplit": False},
    },
}


class RingLogHandler(logging.Handler):
    """Stores recent formatted log lines in memory and flushes ``log_file`` asynchronously."""

    def __init__(self, maxlen: int = 120, log_file: Path | None = None) -> None:
        super().__init__()
        self._lines: deque[str] = deque(maxlen=maxlen)
        self._pending_disk: deque[str] = deque(maxlen=4096)
        self.dropped_log_lines = 0
        self._disk_lock = threading.Lock()
        self._lock = threading.Lock()
        self._log_file = log_file
        self._stop_flush = threading.Event()
        self._has_pending = threading.Event()
        self._flush_thread: threading.Thread | None = None
        if self._log_file is not None:
            self._flush_thread = threading.Thread(
                target=self._flush_loop,
                name="opengate-log-flush",
                daemon=True,
            )
            self._flush_thread.start()

    def _drain_to_disk(self) -> None:
        if self._log_file is None:
            return
        with self._lock:
            if not self._pending_disk:
                return
            batch = list(self._pending_disk)
            self._pending_disk.clear()
        try:
            with self._disk_lock:
                if self._log_file.exists() and self._log_file.stat().st_size >= 8 * 1024 * 1024:
                    self._log_file.replace(self._log_file.with_name(self._log_file.name + ".1"))
                with self._log_file.open("a", encoding="utf-8", errors="replace") as fh:
                    fh.write("\n".join(batch) + "\n")
        except OSError:
            with self._lock:
                self.dropped_log_lines += len(batch)

    def _flush_loop(self) -> None:
        while not self._stop_flush.is_set():
            self._has_pending.wait(timeout=5.0)
            self._has_pending.clear()
            if self._stop_flush.is_set():
                break
            # Small batching window so bursts write in one I/O call
            if self._stop_flush.wait(0.35):
                break
            self._drain_to_disk()
        self._drain_to_disk()

    def emit(self, record: logging.LogRecord) -> None:
        msg = self.format(record)
        with self._lock:
            self._lines.append(msg)
            if self._log_file is not None and not self._stop_flush.is_set():
                if len(self._pending_disk) == self._pending_disk.maxlen:
                    self.dropped_log_lines += 1
                self._pending_disk.append(msg[:4096])
                self._has_pending.set()

    def flush(self) -> None:
        self._drain_to_disk()

    def close(self) -> None:
        self._stop_flush.set()
        self._has_pending.set()
        th = self._flush_thread
        if th is not None and th.is_alive():
            th.join(timeout=1.0)
        self._drain_to_disk()
        super().close()

    def get_lines(self) -> list[str]:
        with self._lock:
            return list(self._lines)

    def clear(self) -> None:
        with self._lock:
            self._lines.clear()
            self._pending_disk.clear()


def compute_domains_for_services(
    services: dict[str, bool],
    custom_domains: list[str] | tuple[str, ...] = (),
) -> list[str]:
    """Build a deduplicated ordered domain list from enabled service toggles (excluding geo-blocked)."""
    seen: set[str] = set()
    result: list[str] = []

    for svc_key, enabled in services.items():
        if not enabled:
            continue
        for dom in SERVICE_DOMAINS.get(svc_key, ()):
            norm = dom.strip().lower()
            if norm and norm not in core_main.GEO_BLOCKED_DOMAINS and norm not in seen:
                seen.add(norm)
                result.append(norm)

    for dom in custom_domains:
        norm = str(dom).strip().lower()
        if norm and norm not in core_main.GEO_BLOCKED_DOMAINS and norm not in seen:
            seen.add(norm)
            result.append(norm)

    return result


_CONFIG_SCHEMA_VERSION = 222
_WINDIVERT_SHUTDOWN_RECV = 1


@dataclass(frozen=True)
class _RuntimeSnapshot:
    """Immutable packet-path snapshot swapped atomically on hot-reload."""

    config: core_main.AppConfig
    patterns: core_main.PatternStore
    target_matcher: DomainMatcher
    zero_ip_matcher: DomainMatcher
    telegram_ip_matcher: IpCidrMatcher
    game_ip_matcher: IpCidrMatcher | None
    game_exclude_matcher: IpCidrMatcher | None
    tracker: core_main.ProcessTracker
    excluded_tracker: core_main.ProcessTracker | None
    win_filter: str


def _describe_active_profile(raw: dict[str, Any]) -> str:
    """Return concise label describing the exact active strategy and fooling method."""
    strategy = str(raw.get("strategy", "zapret_alt2")).strip().lower()
    if strategy == "zapret_alt2":
        z = raw.get("zapret_alt2", {}) or {}
        method = str(z.get("fake_method", "bad_seq")).strip().lower()
        seqovl = int(z.get("seqovl", 681))
        prefix = "ALT11" if method == "bad_ts" else "ALT2"
        disorder = " + Disorder" if z.get("disorder") else ""
        return f"{prefix} · {method} · seqovl={seqovl}{disorder}"
    if strategy == "multisplit":
        s = raw.get("split", {}) or {}
        return "MultiSplit · Disorder" if s.get("disorder", True) else "MultiSplit"
    if strategy == "fake_split":
        f = raw.get("fake", {}) or {}
        method = str(f.get("fake_method", "auto_ttl")).strip().lower()
        return f"Fake + Split · {method}"
    if strategy == "split":
        return "Split SNI"
    return strategy


def _shutdown_windivert_recv(win_divert: Any) -> None:
    """Wake a blocking ``WinDivertRecv`` cleanly without CancelIoEx packet-drop races."""
    if win_divert is None:
        return
    try:
        handle = getattr(win_divert, "_handle", None)
        if handle is not None:
            import pydivert.windivert_dll as wd_dll

            wd_dll.WinDivertShutdown(handle, _WINDIVERT_SHUTDOWN_RECV)
    except Exception:
        pass


class BypassEngine:
    """Manages configuration persistence and background WinDivert packet processing."""

    def __init__(
        self,
        config_path: Path,
        *,
        divert_factory: Callable[[str], Any] | None = None,
    ) -> None:
        self.config_path = config_path.resolve()
        self._divert_factory = divert_factory
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        self._worker_gen = 0
        self._active_divert: Any = None
        self._closed = False
        self._starting = False
        self._stopping = False
        self._cancel_probe = threading.Event()
        self._stop_lock = threading.RLock()
        self._reset_flows = threading.Event()
        self._last_network_key = get_network_key() if divert_factory is None else "test"

        self._raw_cfg_cache: tuple[int, dict[str, Any]] | None = None
        self._ensure_services_in_config()
        raw_log_name = str(self._read_raw_config_ro().get("log_file", "kanso.log") or "kanso.log")
        safe_log = resolve_safe_log_path(self.config_path.parent, raw_log_name)
        self._ring_handler = RingLogHandler(maxlen=160, log_file=safe_log)
        self._ring_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
        )
        self._logger = logging.getLogger(f"kanso_gui_{id(self)}")
        self._logger.setLevel(logging.INFO)
        for h in list(self._logger.handlers):
            h.close()
        self._logger.handlers.clear()
        self._logger.propagate = False
        self._logger.addHandler(self._ring_handler)

        self._running = False
        self._started_at: float | None = None
        self._last_error: str | None = None
        self._last_autotune: str | None = None
        self._last_diagnostics: dict[str, Any] | None = None
        self._diagnostics_running = False
        self._autotuning = False
        self._anticheat_paused = False
        self._tls_bypassed = 0
        self._udp_bypassed = 0
        self._udp_dropped = 0
        self._packet_errors = self._send_errors = 0
        self._passthrough = 0
        self._cached_domain_count: int | None = None
        self._sys_proxy_cache: tuple[float, dict[str, Any]] | None = None
        self._anticheat_cache: tuple[float, tuple[list[str], list[str]]] | None = None
        self._on_state_change: Callable[[bool], None] | None = None
        self._autottl: AutoTTLTracker | None = None
        self._flow_tracker: FlowTracker | None = None
        self._runtime: _RuntimeSnapshot | None = None
        self._tg_bridge = TelegramWsBridge(
            port=1445,
            logger=self._logger,
            worker_getter=self._get_tg_worker_from_config,
            tcp_fallback_getter=self._get_tg_tcp_fallback_from_config,
        )

    @property
    def is_running(self) -> bool:
        """Fast lock-free read of engine running flag (used by tray polling)."""
        return self._running

    def _build_runtime_snapshot(
        self,
        config: core_main.AppConfig,
        *,
        log_patterns: bool = False,
    ) -> _RuntimeSnapshot:
        is_real_divert = self._divert_factory is None
        patterns = core_main.load_patterns(
            config.bin_dir,
            self._logger if log_patterns else None,
            discord_fake_blob=config.udp_discord_fake_blob,
        )
        tracker = core_main.ProcessTracker(
            process_names=config.target_processes,
            cache_ttl_sec=config.process_cache_ttl_sec,
            nonblocking=is_real_divert,
        )
        if tracker.enabled:
            tracker.refresh(force=True)
        excluded_tracker = (
            core_main.ProcessTracker(
                config.excluded_processes or core_main.DEFAULT_EXCLUDED_PROCESSES,
                cache_ttl_sec=2.0,
                min_force_refresh_interval_sec=0.35,
                nonblocking=True,
            )
            if is_real_divert
            else None
        )
        if excluded_tracker is not None:
            excluded_tracker.refresh(force=True)
        game_ip_matcher, game_exclude_matcher = (
            core_main.load_game_ip_matchers(get_lists_dir())
            if (config.game_mode and is_real_divert)
            else (None, None)
        )
        return _RuntimeSnapshot(
            config=config,
            patterns=patterns,
            target_matcher=DomainMatcher(config.target_domains),
            zero_ip_matcher=DomainMatcher(config.google_zero_ip_id_domains),
            telegram_ip_matcher=IpCidrMatcher(config.telegram_cidrs),
            game_ip_matcher=game_ip_matcher,
            game_exclude_matcher=game_exclude_matcher,
            tracker=tracker,
            excluded_tracker=excluded_tracker,
            win_filter=core_main.build_windivert_filter(config),
        )

    def on_network_change(self, reason: str = "смена сети") -> None:
        """Reset cached hop counts, subnet escalations, and WSS backoff after wake/network switch."""
        # Only the packet thread may mutate its OrderedDict caches.
        self._reset_flows.set()
        self._tg_bridge.reset_network_state()
        self._sys_proxy_cache = None
        self._logger.info(
            "Запрошен сброс сетевых кэшей (%s): Auto-TTL, адаптивный обход и WSS-мост.", reason
        )

    def set_on_state_change(self, callback: Callable[[bool], None] | None) -> None:
        """Register a lightweight callback invoked when running state flips."""
        self._on_state_change = callback

    def _notify_state_change(self, running: bool) -> None:
        cb = self._on_state_change
        if cb is not None:
            try:
                cb(running)
            except Exception:
                pass

    def _get_tg_worker_from_config(self) -> str:
        try:
            return str(self._read_raw_config_ro().get("tg_ws_worker", "") or "")
        except Exception:
            return ""

    def _get_tg_tcp_fallback_from_config(self) -> bool:
        try:
            return bool(self._read_raw_config_ro().get("tg_ws_allow_tcp_fallback", False))
        except Exception:
            return False

    def _read_raw_config_ro(self) -> dict[str, Any]:
        """Return cached config dict without deep-copying (read-only callers only)."""
        try:
            mtime_ns = self.config_path.stat().st_mtime_ns
        except OSError:
            mtime_ns = -1
        cached = self._raw_cfg_cache
        if cached is not None and cached[0] == mtime_ns and mtime_ns != -1:
            return cached[1]
        with self.config_path.open("r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        if mtime_ns != -1:
            self._raw_cfg_cache = (mtime_ns, data)
        return data

    def _read_raw_config(self) -> dict[str, Any]:
        return json.loads(json.dumps(self._read_raw_config_ro()))

    def _write_raw_config(self, data: dict[str, Any]) -> None:
        self._raw_cfg_cache = None
        _write_json_atomic(self.config_path, data)
        try:
            mtime_ns = self.config_path.stat().st_mtime_ns
            self._raw_cfg_cache = (mtime_ns, json.loads(json.dumps(data)))
        except OSError:
            pass

    def _ensure_services_in_config(self) -> None:
        raw = self._read_raw_config()
        default_svcs = {
            "telegram": True,
            "discord": True,
            "youtube": True,
            "meta_x": True,
            "popular": True,
            "dev_media": False,
            "fortnite": False,
            "rf_registry": True,
        }
        cur = raw.get("services")
        dirty = False
        if not isinstance(cur, dict):
            cur = dict(default_svcs)
            dirty = True
        else:
            for k, v in default_svcs.items():
                if k not in cur:
                    cur[k] = v
                    dirty = True
        for key, val in (
            ("ru_bypass_protect", True),
            ("custom_domains", []),
            ("excluded_processes", list(core_main.DEFAULT_EXCLUDED_PROCESSES)),
            ("tg_ws_enabled", True),
            ("tg_ws_worker", ""),
            ("tg_ws_allow_tcp_fallback", False),
            ("minimize_to_tray", True),
            ("autottl_delta", 2),
            ("game_mode", False),
        ):
            if key not in raw:
                raw[key] = val
                dirty = True
        fake_sec = raw.get("fake")
        if isinstance(fake_sec, dict):
            if str(fake_sec.get("fake_sni", "")).strip().lower() == "tracker.gg":
                fake_sec["fake_sni"] = "www.google.com"
                dirty = True
            if "repeats" not in fake_sec:
                fake_sec["repeats"] = 4
                dirty = True
            if "ack_offset" not in fake_sec:
                fake_sec["ack_offset"] = -66000
                dirty = True
        if int(raw.get("config_version", 0) or 0) < _CONFIG_SCHEMA_VERSION:
            prev_ver = int(raw.get("config_version", 0) or 0)
            # Migration up to v2.2.2: drop legacy QUIC fakes, match Flowseal Discord UDP
            # (ports 19294-19344, 50000-50100, NO discord_cutoff so STUN/IP Discovery retries work),
            # Flowseal Game Mode (ACTIVE_GAME_UDP.bin x12, cutoff=2, ports 7777-9999/15000-15999/27000-27200),
            # and default Fortnite/Epic TCP bypass OFF (Flowseal list-exclude.txt) so locker/skins API
            # (mcp-gc.live.fngw.ol.epicgames.com) isn't broken by seqovl/disorder retries.
            if prev_ver < 222 and isinstance(cur, dict) and cur.get("fortnite") is True:
                cur["fortnite"] = False
                dirty = True
            udp_sec = raw.get("udp")
            if isinstance(udp_sec, dict):
                if str(udp_sec.get("quic_mode", "")).strip().lower() == "fake":
                    udp_sec["quic_mode"] = "drop"
                    dirty = True
                ranges = udp_sec.get("discord_voice_port_ranges")
                if isinstance(ranges, list):
                    new_ranges = [
                        [50000, 50100] if (isinstance(r, list) and len(r) == 2 and r[0] == 50000 and r[1] == 65535) else r
                        for r in ranges
                    ]
                    if new_ranges != ranges:
                        udp_sec["discord_voice_port_ranges"] = new_ranges
                        dirty = True
                if int(udp_sec.get("discord_cutoff", 0) or 0) != 0:
                    udp_sec["discord_cutoff"] = 0
                    dirty = True
                if int(udp_sec.get("game_repeats", 0) or 0) < 12:
                    udp_sec["game_repeats"] = 12
                    dirty = True
                if "game_cutoff" not in udp_sec:
                    udp_sec["game_cutoff"] = 2
                    dirty = True
                if "game_udp_port_ranges" not in udp_sec or udp_sec.get("game_udp_port_ranges") == [[7777, 9999], [15000, 15999]]:
                    udp_sec["game_udp_port_ranges"] = [[7777, 9999], [15000, 15999], [27000, 27200]]
                    dirty = True
            migrate_legacy_quic_profiles(self.config_path.parent)
            if str(raw.get("log_file", "")).strip().lower() == "opengate.log":
                raw["log_file"] = "kanso.log"
            raw["config_version"] = _CONFIG_SCHEMA_VERSION
            dirty = True
        if dirty:
            raw["services"] = cur
            raw["target_domains"] = compute_domains_for_services(cur, raw.get("custom_domains", []))
            self._write_raw_config(raw)

    def _effective_domain_count(self, *, refresh: bool = False) -> int:
        if self._cached_domain_count is None or refresh:
            try:
                self._cached_domain_count = len(core_main.load_config(self.config_path).target_domains)
            except Exception:
                return 0
        return self._cached_domain_count

    def get_state(self) -> dict[str, Any]:
        """Return complete UI state snapshot."""
        with self._lock:
            raw = self._read_raw_config_ro()
            uptime = (
                int(time.monotonic() - self._started_at)
                if (self._running and self._started_at is not None)
                else 0
            )
            services = dict(
                raw.get(
                    "services",
                    {
                        "telegram": True,
                        "discord": True,
                        "youtube": True,
                        "meta_x": True,
                        "popular": True,
                        "rf_registry": True,
                    },
                )
            )
            udp_cfg = raw.get("udp", {})
            udp_enabled = bool(udp_cfg.get("enabled", True))
            quic_mode = str(udp_cfg.get("quic_mode", "drop")).strip().lower()
            ac_info = self._anticheat_state(raw)
            if self._anticheat_paused and (not ac_info["auto_pause"] or not ac_info["strict"]):
                self._anticheat_paused = False
                if (self._last_error or "").startswith(("Авто-пауза", "Защита игр")):
                    self._last_error = None
            return {
                "version": APP_VERSION,
                "running": self._running,
                "is_admin": core_main.is_admin_windows(),
                "strategy": str(raw.get("strategy", "zapret_alt2")),
                "active_profile_label": _describe_active_profile(raw),
                "strategies": list(STRATEGY_META),
                "services": services,
                "udp_enabled": udp_enabled,
                "quic_drop": quic_mode == "drop",
                "game_mode": bool(raw.get("game_mode", False)),
                "game_udp_profile": _detect_game_udp_profile(udp_cfg),
                "discord_fake_blob": core_main._safe_bin_filename(str(udp_cfg.get("discord_fake_blob", "ACTIVE_DISCORD_UDP.bin"))),
                "discord_fake_blobs": core_main.list_discord_fake_blobs(str(raw.get("bin_dir", "bin"))),
                "discord_endpoint": _describe_discord_endpoint(
                    self._flow_tracker.last_discord_endpoint if self._flow_tracker is not None else ""
                ),
                "tg_dc_probes": getattr(self, "_last_tg_dc_probes", None),
                "update_info": getattr(self, "_last_update_info", None),
                "domain_count": self._effective_domain_count(),
                "stats": {
                    "tls": self._tls_bypassed,
                    "udp": self._udp_bypassed,
                    "udp_dropped": self._udp_dropped,
                    "packet_errors": self._packet_errors,
                    "send_errors": self._send_errors,
                    "total_bypassed": self._tls_bypassed + self._udp_bypassed,
                    "passthrough": self._passthrough,
                    "uptime_sec": uptime,
                },
                "last_error": self._last_error,
                "error": self._last_error,
                "autotuning": self._autotuning,
                "auto_tuning": self._autotuning,
                "last_autotune": self._last_autotune,
                "auto_tune_status": self._last_autotune or "",
                "tg_proxy": self._tg_bridge.stats(),
                "tg_ws_enabled": bool(raw.get("tg_ws_enabled", True)),
                "tg_ws_worker": _normalize_worker_host(str(raw.get("tg_ws_worker", "") or "")),
                "tg_ws_allow_tcp_fallback": bool(raw.get("tg_ws_allow_tcp_fallback", False)),
                "ru_bypass_protect": bool(raw.get("ru_bypass_protect", True)),
                "custom_domains": list(raw.get("custom_domains", [])),
                "excluded_processes": list(
                    raw.get("excluded_processes", core_main.DEFAULT_EXCLUDED_PROCESSES)
                ),
                "minimize_to_tray": bool(raw.get("minimize_to_tray", True)),
                "system_proxy": self._system_proxy_state(),
                "diagnostics": self._last_diagnostics,
                "diagnostics_running": self._diagnostics_running,
                "anticheat": ac_info,
                "auto_pause_anticheat": bool(ac_info["auto_pause"]),
                "anticheat_paused": self._anticheat_paused,
                "anticheat_names": list(ac_info["strict"]),
                "advisory_anticheats": list(ac_info["advisory"]),
                "log_lines_lost": self._ring_handler.dropped_log_lines,
                "starting": self._starting or bool(self._worker and self._worker.is_alive()
                                                    and not self._running and not self._stop_event.is_set()),
                "stopping": self._stopping or bool(self._worker and self._worker.is_alive() and self._stop_event.is_set()),
                "logs": self._ring_handler.get_lines(),
            }

    def _system_proxy_state(self, *, force: bool = False) -> dict[str, Any]:
        if self._divert_factory is not None:
            return {"enabled": False, "server": "", "local_alive": None}
        now = time.monotonic()
        cached = self._sys_proxy_cache
        if not force and cached is not None and (now - cached[0]) < 15.0:
            return dict(cached[1])
        info = inspect_windows_system_proxy()
        self._sys_proxy_cache = (now, dict(info))
        return info

    def _anticheat_state(self, raw: dict[str, Any], *, force: bool = False) -> dict[str, Any]:
        if self._divert_factory is not None:
            strict, advisory = [], []
        else:
            now = time.monotonic()
            cached = self._anticheat_cache
            if not force and cached is not None and (now - cached[0]) < 6.0:
                strict, advisory = list(cached[1][0]), list(cached[1][1])
            else:
                strict, advisory = detect_active_anticheats()
                self._anticheat_cache = (now, (list(strict), list(advisory)))
        return {
            "auto_pause": bool(raw.get("auto_pause_anticheat", True)),
            "strict": strict,
            "advisory": advisory,
        }

    def update_settings(
        self,
        *,
        strategy: str | None = None,
        services: dict[str, bool] | None = None,
        udp_enabled: bool | None = None,
        quic_drop: bool | None = None,
        game_mode: bool | None = None,
        game_udp_profile: str | None = None,
        discord_fake_blob: str | None = None,
        auto_pause_anticheat: bool | None = None,
        ru_bypass_protect: bool | None = None,
        custom_domains: list[str] | tuple[str, ...] | None = None,
        excluded_processes: list[str] | tuple[str, ...] | None = None,
        tg_ws_enabled: bool | None = None,
        tg_ws_worker: str | None = None,
        tg_ws_allow_tcp_fallback: bool | None = None,
        minimize_to_tray: bool | None = None,
    ) -> dict[str, Any]:
        """Persist UI setting changes to config.json and hot-restart if running."""
        with self._lock:
            raw = self._read_raw_config()
            if self._closed or self._starting or self._stopping or self._autotuning:
                raise RuntimeError("Дождитесь окончания операции с движком.")
            if strategy is not None:
                if strategy not in core_main.VALID_STRATEGIES:
                    raise ValueError(f"Invalid strategy: {strategy}")
                raw["strategy"] = strategy
                defaults_patch = STRATEGY_DEFAULTS.get(strategy, {})
                for section, vals in defaults_patch.items():
                    if isinstance(vals, dict):
                        sec = dict(raw.get(section, {}))
                        sec.update(vals)
                        raw[section] = sec
                    else:
                        raw[section] = vals
                save_network_profile(
                    self.config_path.parent,
                    CandidateProfile(name=strategy, strategy=strategy, patch=defaults_patch),
                )

            if custom_domains is not None:
                cleaned_doms: list[str] = []
                for d in custom_domains:
                    dom = str(d).strip().lower().lstrip(".")
                    if dom and dom not in cleaned_doms and dom not in core_main.GEO_BLOCKED_DOMAINS:
                        cleaned_doms.append(dom)
                raw["custom_domains"] = cleaned_doms

            if services is not None or custom_domains is not None:
                merged = dict(raw.get("services", {}))
                if services is not None:
                    for k, v in services.items():
                        if k in SERVICE_DOMAINS:
                            merged[k] = bool(v)
                    raw["services"] = merged
                custom = raw.get("custom_domains", [])
                domains = compute_domains_for_services(merged, custom)
                if not domains and not merged.get("rf_registry", False):
                    raise ValueError("Должен быть выбран хотя бы один сервис.")
                raw["target_domains"] = domains

            if udp_enabled is not None:
                udp_cfg = dict(raw.get("udp", {}))
                udp_cfg["enabled"] = bool(udp_enabled)
                raw["udp"] = udp_cfg
                update_saved_network_profile_patch(
                    self.config_path.parent, "udp", {"enabled": bool(udp_enabled)}
                )

            if quic_drop is not None:
                udp_cfg = dict(raw.get("udp", {}))
                mode = "drop" if quic_drop else "fake"
                udp_cfg["quic_mode"] = mode
                raw["udp"] = udp_cfg
                update_saved_network_profile_patch(
                    self.config_path.parent, "udp", {"quic_mode": mode}
                )

            if auto_pause_anticheat is not None:
                raw["auto_pause_anticheat"] = bool(auto_pause_anticheat)

            if ru_bypass_protect is not None:
                raw["ru_bypass_protect"] = bool(ru_bypass_protect)

            if excluded_processes is not None:
                cleaned_procs: list[str] = []
                for p in excluded_processes:
                    proc_name = str(p).strip().lower()
                    if proc_name and proc_name not in cleaned_procs:
                        cleaned_procs.append(proc_name)
                raw["excluded_processes"] = cleaned_procs

            if tg_ws_enabled is not None:
                raw["tg_ws_enabled"] = bool(tg_ws_enabled)

            if tg_ws_worker is not None:
                raw["tg_ws_worker"] = _normalize_worker_host(tg_ws_worker)
                self._tg_bridge.reset_network_state()
            if tg_ws_allow_tcp_fallback is not None:
                raw["tg_ws_allow_tcp_fallback"] = bool(tg_ws_allow_tcp_fallback)

            if game_mode is not None:
                gm = bool(game_mode)
                raw["game_mode"] = gm
                if gm:
                    udp_cfg = dict(raw.get("udp", {}))
                    udp_cfg["enabled"] = True
                    raw["udp"] = udp_cfg

            if game_udp_profile is not None:
                prof_key = str(game_udp_profile).strip().lower()
                if prof_key not in GAME_UDP_PROFILES:
                    raise ValueError(f"Invalid game_udp_profile: {prof_key}")
                udp_cfg = dict(raw.get("udp", {}))
                udp_cfg["game_udp_port_ranges"] = [list(r) for r in GAME_UDP_PROFILES[prof_key]]
                raw["udp"] = udp_cfg

            if discord_fake_blob is not None:
                safe_blob = core_main._safe_bin_filename(discord_fake_blob)
                udp_cfg = dict(raw.get("udp", {}))
                udp_cfg["discord_fake_blob"] = safe_blob
                raw["udp"] = udp_cfg

            if minimize_to_tray is not None:
                raw["minimize_to_tray"] = bool(minimize_to_tray)

            old_filter = self._runtime.win_filter if self._runtime is not None else None
            self._write_raw_config(raw)
            self._effective_domain_count(refresh=True)
            was_running = self._running
            want_tg_bridge = bool(raw.get("services", {}).get("telegram", True)) and bool(
                raw.get("tg_ws_enabled", True)
            )
            filter_changed = False
            if was_running:
                new_cfg = core_main.load_config(self.config_path)
                new_snap = self._build_runtime_snapshot(new_cfg, log_patterns=False)
                self._runtime = new_snap
                filter_changed = old_filter is None or (new_snap.win_filter != old_filter)
                if want_tg_bridge and not self._tg_bridge.running:
                    try:
                        self._tg_bridge.start()
                    except OSError as exc:
                        self._logger.warning("Не удалось запустить Telegram WS-мост: %s", exc)
                elif not want_tg_bridge and self._tg_bridge.running:
                    self._tg_bridge.stop()

        if was_running and filter_changed:
            self._logger.info("Изменён фильтр ядра WinDivert — перезапуск драйвера...")
            self.stop(keep_tg_bridge=want_tg_bridge)
            self.start(skip_profile_apply=True)
        elif was_running:
            self._logger.info(
                "Горячее обновление применено без разрыва соединений | стратегия=%s | доменов=%d",
                raw.get("strategy", "zapret_alt2"),
                self._effective_domain_count(),
            )

        return self.get_state()

    def _maybe_prepare_network_profile(self) -> None:
        """Apply cached profile for this router, or auto-tune on a brand new network (unlocked)."""
        cfg = core_main.load_config(self.config_path)
        if not cfg.auto_tune_on_new_network or self._divert_factory is not None:
            return
        if not core_main.is_admin_windows():
            return

        net_key = get_network_key()
        self._last_network_key = net_key
        applied = apply_saved_network_profile(self.config_path)
        if applied is not None:
            self._raw_cfg_cache = None
            self._logger.info("Профиль для сети (%s): %s", net_key, applied)
            return

        self._logger.info("Новая сеть (%s): запуск быстрого автоподбора...", net_key)
        with self._lock:
            self._autotuning = True
            self._last_autotune = f"Подбор для сети {net_key}..."
        try:
            res = run_autotune(
                self.config_path,
                cancelled=self._cancel_probe.is_set,
                logger=self._logger,
                on_progress=lambda i, n, title: setattr(
                    self, "_last_autotune", f"Проба {i}/{n}: {title}"
                ),
            )
            self._raw_cfg_cache = None
            if res.success:
                self._last_autotune = f"Авто-профиль: {res.selected_name}"
                self._logger.info("Автоподбор выбрал: %s", res.selected_name)
        finally:
            with self._lock:
                self._autotuning = False

    def _blocked_by_game(self) -> bool:
        if self._divert_factory is not None:
            return False
        state = self._anticheat_state(self._read_raw_config_ro(), force=True)
        if not (state["auto_pause"] and state["strict"]):
            return False
        self._anticheat_paused = True
        self._last_error = "Защита игр. Перехват отключён до закрытия " + ", ".join(state["strict"])
        return True

    def start(self, *, skip_profile_apply: bool = False) -> dict[str, Any]:
        with self._lock:
            if (self._closed or self._starting or self._stopping or self._autotuning
                    or self._running or (self._worker and self._worker.is_alive())):
                return self.get_state()
            if self._blocked_by_game():
                return self.get_state()
            self._starting = True
            self._cancel_probe.clear()
        try:
            self._start_once(skip_profile_apply=skip_profile_apply)
        finally:
            with self._lock:
                self._starting = False
        return self.get_state()

    def _start_once(self, *, skip_profile_apply: bool) -> None:
        """Start the WinDivert background worker thread."""
        with self._lock:
            if self._closed or self._cancel_probe.is_set() or self._running or self._autotuning:
                return

        if not skip_profile_apply:
            self._maybe_prepare_network_profile()

        with self._lock:
            if self._closed or self._cancel_probe.is_set() or self._running or self._autotuning:
                return

            self._sys_proxy_cache = None
            self._anticheat_cache = None
            raw = self._read_raw_config()
            want_tg_bridge = bool(raw.get("services", {}).get("telegram", True)) and bool(
                raw.get("tg_ws_enabled", True)
            )
            config = core_main.load_config(self.config_path)
            if self._divert_factory is None and config.auto_pause_anticheat:
                strict_ac, _ = detect_active_anticheats()
                if strict_ac:
                    ac_names = ", ".join(strict_ac)
                    self._anticheat_paused = True
                    self._last_error = (
                        f"Защита игр. Перехват отключён до закрытия {ac_names}."
                    )
                    self._logger.warning(self._last_error)
                    return

            is_real_divert = self._divert_factory is None
            snap = self._build_runtime_snapshot(config, log_patterns=True)
            self._runtime = snap
            if self._divert_factory is None:
                sp = inspect_windows_system_proxy()
                if sp["enabled"] and sp["local_alive"] is False:
                    self._logger.warning(
                        "В Windows включён нерабочий системный прокси (%s) — "
                        "из-за него могут не открываться Steam и браузеры. "
                        "Нажмите «Отключить» в Kanso.",
                        sp["server"],
                    )
            autottl = AutoTTLTracker(delta=config.autottl_delta, fallback_ttl=config.fake_ttl)
            flow_tracker = FlowTracker()
            self._autottl = autottl
            self._flow_tracker = flow_tracker
            if is_real_divert:
                self._last_network_key = get_network_key()

            self._stop_event.clear()
            self._last_error = None
            self._anticheat_paused = False
            self._tls_bypassed = 0
            self._udp_bypassed = 0
            self._udp_dropped = 0
            self._packet_errors = self._send_errors = 0
            self._passthrough = 0
            self._started_at = time.monotonic()
            self._worker_gen += 1
            worker_gen = self._worker_gen

            ready_event = threading.Event()

            def _worker_loop() -> None:
                try:
                    _run_worker()
                except Exception as exc:
                    with self._lock:
                        self._last_error = f"Не удалось инициализировать движок. {exc}"
                        self._running = False
                        self._started_at = None
                    self._logger.error(self._last_error)
                finally:
                    ready_event.set()

            def _run_worker() -> None:
                divert_factory = self._divert_factory
                if divert_factory is None:
                    import pydivert

                    divert_factory = pydivert.WinDivert
                    wd_err = getattr(pydivert, "WinDivertError", None)
                else:
                    wd_err = None

                wd_errors: tuple[type[BaseException], ...] = (
                    (wd_err, OSError)
                    if wd_err is not None and not issubclass(wd_err, OSError)
                    else (OSError,)
                )

                bg_stop = threading.Event()
                ac_stop_reason: list[str] = []
                bg_thread: threading.Thread | None = None
                try:
                    if is_real_divert and sys.platform == "win32":
                        try:
                            import ctypes
                            import ctypes.wintypes as wintypes

                            k32 = ctypes.windll.kernel32
                            k32.GetCurrentThread.argtypes = []
                            k32.GetCurrentThread.restype = wintypes.HANDLE
                            k32.SetThreadPriority.argtypes = [wintypes.HANDLE, ctypes.c_int]
                            k32.SetThreadPriority.restype = wintypes.BOOL
                            k32.SetThreadPriority(k32.GetCurrentThread(), 1)
                        except Exception:
                            pass

                    if is_real_divert:
                        def _bg_monitor_loop() -> None:
                            tick = 0
                            last_wall = time.time()
                            last_mono = time.monotonic()
                            while not bg_stop.wait(2.5) and not self._stop_event.is_set():
                                tick += 1
                                now_wall = time.time()
                                now_mono = time.monotonic()
                                if (now_wall - last_wall) - (now_mono - last_mono) > 10.0:
                                    self.on_network_change("пробуждение системы")
                                last_wall, last_mono = now_wall, now_mono
                                cur_snap = self._runtime
                                if cur_snap is not None:
                                    if cur_snap.excluded_tracker is not None:
                                        cur_snap.excluded_tracker.refresh(force=True)
                                    if cur_snap.tracker.enabled:
                                        cur_snap.tracker.refresh(force=True)
                                if tick % 2 == 0:
                                    cur_net = get_network_key()
                                    if cur_net != self._last_network_key:
                                        old_net = self._last_network_key
                                        self._last_network_key = cur_net
                                        self.on_network_change(f"смена сети {old_net} -> {cur_net}")
                                    strict_ac, advisory_ac = detect_active_anticheats()
                                    self._anticheat_cache = (
                                        time.monotonic(),
                                        (list(strict_ac), list(advisory_ac)),
                                    )
                                    cur_auto_pause = (
                                        cur_snap.config.auto_pause_anticheat
                                        if cur_snap is not None
                                        else config.auto_pause_anticheat
                                    )
                                    if cur_auto_pause and strict_ac:
                                        ac_names = ", ".join(strict_ac)
                                        if bg_stop.is_set() or worker_gen != self._worker_gen:
                                            return
                                        self._anticheat_paused = True
                                        ac_stop_reason.append(
                                            f"Авто-пауза: обнаружен {ac_names}, запрошена остановка перехвата."
                                        )
                                        _shutdown_windivert_recv(self._active_divert)
                                        break

                        bg_thread = threading.Thread(
                            target=_bg_monitor_loop,
                            name="kanso-bg-monitor",
                            daemon=True,
                        )
                        bg_thread.start()

                    with divert_factory(snap.win_filter) as win_divert:
                        with self._lock:
                            if worker_gen != self._worker_gen or self._stop_event.is_set():
                                ready_event.set()
                                return
                            self._active_divert = win_divert
                        if is_real_divert and hasattr(win_divert, "set_param"):
                            try:
                                import pydivert

                                win_divert.set_param(pydivert.consts.Param.QUEUE_LEN, 16384)
                                win_divert.set_param(pydivert.consts.Param.QUEUE_TIME, 4000)
                                win_divert.set_param(pydivert.consts.Param.QUEUE_SIZE, 33554432)
                            except Exception as exc:
                                self._logger.warning("Настройки очереди WinDivert применены не полностью. %s", exc)
                        with self._lock:
                            if self._stop_event.is_set() or ac_stop_reason:
                                return
                            self._running = True
                        self._notify_state_change(True)
                        if want_tg_bridge and not self._tg_bridge.running:
                            try:
                                self._tg_bridge.start()
                            except OSError as exc:
                                self._last_error = f"Не удалось запустить Telegram WS-мост. {exc}"
                                self._logger.warning(self._last_error)
                        self._logger.info(
                            "Kanso v%s запущен | стратегия=%s | доменов=%d | UDP=%s | GameMode=%s",
                            APP_VERSION,
                            snap.config.strategy,
                            len(snap.config.target_domains),
                            snap.config.udp_enabled,
                            snap.config.game_mode,
                        )
                        ready_event.set()

                        while not self._stop_event.is_set():
                            if ac_stop_reason:
                                self._last_error = ac_stop_reason[0]
                                self._logger.warning(self._last_error)
                                break
                            try:
                                packet = (
                                    win_divert.recv()
                                    if is_real_divert
                                    else win_divert.recv(timeout=0.25)
                                )
                            except TimeoutError:
                                continue
                            except wd_errors:
                                if self._stop_event.is_set() or ac_stop_reason:
                                    if ac_stop_reason:
                                        self._last_error = ac_stop_reason[0]
                                        self._logger.warning(self._last_error)
                                    break
                                raise

                            if self._reset_flows.is_set():
                                self._reset_flows.clear()
                                autottl.clear()
                                flow_tracker.reset_network_state()
                            cur = self._runtime or snap
                            try:
                                action = core_main.handle_packet(
                                    win_divert,
                                    packet,
                                    cur.config,
                                    cur.tracker,
                                    self._logger,
                                    patterns=cur.patterns,
                                    autottl=autottl,
                                    target_matcher=cur.target_matcher,
                                    zero_ip_matcher=cur.zero_ip_matcher,
                                    telegram_ip_matcher=cur.telegram_ip_matcher,
                                    game_ip_matcher=cur.game_ip_matcher,
                                    game_exclude_matcher=cur.game_exclude_matcher,
                                    flow_tracker=flow_tracker,
                                    excluded_tracker=cur.excluded_tracker,
                                )
                            except Exception as pkt_exc:
                                self._packet_errors += 1
                                self._logger.debug("Ошибка обработки пакета: %s", pkt_exc)
                                try:
                                    win_divert.send(packet, recalculate_checksum=False)
                                except Exception as send_error:
                                    self._send_errors += 1
                                    if self._send_errors == 1:
                                        self._logger.warning("Не удалось вернуть пакет. %s", send_error)
                                    continue
                                action = "passthrough"
                            if action == "passthrough":
                                self._passthrough += 1
                            elif action == "udp_quic_dropped":
                                self._udp_dropped += 1
                            elif action.startswith("udp_"):
                                self._udp_bypassed += 1
                            else:
                                self._tls_bypassed += 1
                except wd_errors as exc:
                    code = getattr(exc, "winerror", None)
                    advice = {5: "Проверьте права администратора и политику доступа.",
                              2: "Проверьте комплектность файлов DLL и SYS.",
                              577: "Проверьте цифровую подпись драйвера.",
                              87: "Проверьте фильтр и версию WinDivert.",
                              1275: "Загрузка запрещена политикой Windows. Обратитесь к администратору."}
                    err_msg = f"WinDivert. {exc}. " + advice.get(code, "Проверьте журнал Windows.")
                    with self._lock:
                        if worker_gen == self._worker_gen:
                            self._last_error = err_msg
                    self._logger.error(err_msg)
                except Exception as exc:
                    err_msg = f"Ошибка движка: {exc}"
                    with self._lock:
                        if worker_gen == self._worker_gen:
                            self._last_error = err_msg
                    self._logger.error(err_msg)
                finally:
                    bg_stop.set()
                    if bg_thread is not None and bg_thread.is_alive():
                        bg_thread.join(timeout=1.0)
                    is_current = False
                    with self._lock:
                        if worker_gen == self._worker_gen:
                            is_current = True
                            self._active_divert = None
                            self._running = False
                            self._started_at = None
                    if is_current:
                        if not getattr(self, "_keep_tg_on_stop", False):
                            self._tg_bridge.stop()
                        self._ring_handler.flush()
                        self._notify_state_change(False)
                    ready_event.set()
                    self._logger.info("Обход остановлен.")

            self._worker = threading.Thread(
                target=_worker_loop,
                name=f"kanso-divert-worker-{worker_gen}",
                daemon=True,
            )
            self._worker.start()

        if not ready_event.wait(timeout=3.0):
            with self._lock:
                if not ready_event.is_set() and not self._running:
                    self._last_error = "WinDivert не ответил за 3 секунды. Запуск отменён."
                    self._stop_event.set()

    def stop(self, *, keep_tg_bridge: bool = False) -> dict[str, Any]:
        """Request stop without taking ownership of the machine-wide driver."""
        self._cancel_probe.set()
        self._stop_worker(keep_tg_bridge)
        return self.get_state()

    def _stop_worker(self, keep_bridge: bool) -> None:
        with self._stop_lock:
            with self._lock:
                self._stopping = True
                self._keep_tg_on_stop = keep_bridge
                self._stop_event.set()
                worker = self._worker
                active = self._active_divert
            try:
                if self._divert_factory is None:
                    _shutdown_windivert_recv(active)
                if not keep_bridge:
                    self._tg_bridge.stop()
                if worker and worker is not threading.current_thread() and worker.is_alive():
                    worker.join(timeout=2.5)
                with self._lock:
                    if worker and worker.is_alive():
                        self._last_error = "Остановка ещё не завершена. Повторный запуск заблокирован."
                        self._logger.warning(self._last_error)
                        self._keep_tg_on_stop = False
                        return
                    self._worker = None
                    self._running = False
                    self._active_divert = None
                    self._started_at = None
                    self._keep_tg_on_stop = False
                self._notify_state_change(False)
            finally:
                with self._lock:
                    self._stopping = False

    def shutdown(self) -> None:
        """Close once and prevent late callbacks from starting a new worker."""
        with self._stop_lock:
            if self._closed:
                return
            with self._lock:
                self._closed = True
                self._cancel_probe.set()
            try:
                self._stop_worker(False)
            finally:
                self._ring_handler.close()

    def clear_logs(self) -> dict[str, Any]:
        self._ring_handler.clear()
        return self.get_state()

    def update_registry(self) -> dict[str, Any]:
        """Download fresh RKN registry domain mirror and hot-reload without dropping sockets."""
        with self._lock:
            if self._closed or self._starting or self._autotuning or self._stopping:
                return self.get_state()
            was_running = self._running
            self._autotuning = True
            self._last_autotune = "Обновление реестра доменов РФ..."

        try:
            ok, count, msg = download_rkn_registry(get_lists_dir())
        except Exception as exc:
            ok, count, msg = False, 0, f"Ошибка обновления списка. {exc}"
        with self._lock:
            self._autotuning = False
            self._last_autotune = msg
            self._effective_domain_count(refresh=True)
            if ok:
                if was_running:
                    new_cfg = core_main.load_config(self.config_path)
                    self._runtime = self._build_runtime_snapshot(new_cfg, log_patterns=False)
                self._logger.info("%s (применено на лету)", msg)
            else:
                self._logger.warning(msg)

        state = self.get_state()
        state["registry_message"] = msg
        state["registry_count"] = count
        return state

    def auto_tune(self) -> dict[str, Any]:
        """Probe candidate profiles against the current network and apply the best one."""
        with self._lock:
            if (self._closed or self._starting or self._autotuning or self._stopping or
                    (not self._running and self._worker and self._worker.is_alive()) or
                    self._blocked_by_game()):
                return self.get_state()
            self._cancel_probe.clear()
            was_running = self._running
            self._autotuning = True
            self._last_error = None
            self._last_autotune = "Идёт подбор профиля под текущую сеть..."

        try:
            if was_running:
                self._stop_worker(True)
                if self._worker and self._worker.is_alive():
                    self._cancel_probe.set()
                    raise RuntimeError("Предыдущий перехват ещё активен")
            self._logger.info("Запуск автоподбора профиля под сеть/роутер...")
            result = run_autotune(
                self.config_path,
                divert_factory=self._divert_factory,
                cancelled=self._cancel_probe.is_set,
                logger=self._logger,
                on_progress=lambda i, n, title: setattr(
                    self, "_last_autotune", f"Проба {i}/{n}: {title}"
                ),
            )
            for line in result.details:
                self._logger.info("Тест: %s", line)
            if result.success:
                self._last_autotune = (
                    f"Выбрано: {result.selected_name} ({len(result.passed_hosts)}/"
                    f"{len(result.passed_hosts) + len(result.failed_hosts)}, {result.latency_ms} мс)"
                )
                self._logger.info(self._last_autotune)
            else:
                self._last_autotune = (
                    "Автоподбор не нашёл рабочий профиль (проверьте права Администратора и интернет)."
                )
                self._logger.warning(self._last_autotune)
        finally:
            with self._lock:
                self._autotuning = False
                self._raw_cfg_cache = None

        if was_running and not self._cancel_probe.is_set():
            self.start(skip_profile_apply=True)

        return self.get_state()

    def run_diagnostics(self) -> dict[str, Any]:
        """Run network DPI vs IP-block probes and store latest diagnostic report."""
        self._diagnostics_running = True
        try:
            worker = self._get_tg_worker_from_config()
            report = run_network_diagnostics(worker_host=worker)
            with self._lock:
                self._last_diagnostics = report
                if "system_proxy" in report:
                    self._sys_proxy_cache = (time.monotonic(), dict(report["system_proxy"]))
                s = report["summary"]
                self._logger.info(
                    "Диагностика сети: OK=%d, DPI-блок=%d, IP-блок=%d",
                    s["ok"],
                    s["dpi_blocked"],
                    s["ip_blocked"],
                )
        finally:
            self._diagnostics_running = False
        return self.get_state()

    def export_diagnostics(self, *, include_private: bool = False) -> dict[str, Any]:
        """Generate and save a diagnostic report (sanitized by default)."""
        report = build_diagnostic_export(
            self.get_state(),
            self._ring_handler.get_lines(),
            include_private=include_private,
            app_version=APP_VERSION,
        )
        out_path = self.config_path.parent / "kanso_diagnostic.txt"
        saved = ""
        try:
            out_path.write_text(report, encoding="utf-8")
            saved = str(out_path)
        except OSError:
            pass
        return {"text": report, "path": saved, "sanitized": not include_private}

    def fix_system_proxy(self) -> dict[str, Any]:
        """Disable a stale Windows WinINET system proxy and refresh state."""
        res = disable_windows_system_proxy()
        with self._lock:
            self._sys_proxy_cache = None
            if res.get("fixed"):
                self._last_autotune = (
                    "Системный прокси Windows отключён (если Steam уже был открыт — перезапустите его)"
                )
                self._logger.info(self._last_autotune)
            elif not res.get("enabled"):
                self._last_autotune = "Системный прокси Windows уже отключён"
            else:
                self._last_autotune = "Не удалось изменить настройки прокси Windows"
        return self.get_state()

    def test_tg_worker(self, worker_host: str) -> dict[str, Any]:
        """Verify Cloudflare Worker /apiws reachability before saving; empty string clears."""
        clean = _normalize_worker_host(worker_host)
        if not clean:
            self.update_settings(tg_ws_worker="")
            with self._lock:
                self._last_autotune = "Cloudflare Worker очищен"
            st = self.get_state()
            st["worker_message"] = "Worker очищен"
            st["worker_ok"] = True
            return st

        ok, msg = check_tg_worker(clean)
        if ok:
            self.update_settings(tg_ws_worker=clean)
        with self._lock:
            self._last_autotune = msg
            if ok:
                self._logger.info(msg)
            else:
                self._logger.warning("%s (прежнее значение сохранено)", msg)
        st = self.get_state()
        st["worker_message"] = msg
        st["worker_ok"] = ok
        return st

    def probe_tg_dcs(self) -> dict[str, Any]:
        """Probe direct WSS reachability to Telegram DC1..DC5."""
        results = probe_telegram_dcs(timeout=2.0)
        with self._lock:
            self._last_tg_dc_probes = results
            ok_dcs = [str(r["dc"]) for r in results if r.get("ok")]
            msg = (
                f"TG DC доступны напрямую: DC{', DC'.join(ok_dcs)}"
                if ok_dcs
                else "Прямой WSS к DC1–DC5 недоступен — нужен Worker"
            )
            self._last_autotune = msg
        return self.get_state()

    def check_updates(self) -> dict[str, Any]:
        """Check GitHub Releases for a newer Kanso version (read-only)."""
        info = check_for_updates(APP_VERSION)
        with self._lock:
            self._last_update_info = info
            self._last_autotune = str(info.get("message", ""))
        return self.get_state()

    def open_telegram_proxy(self, *, launch_uri: bool = True) -> dict[str, Any]:
        """Ensure local Telegram WSS bridge is running and trigger tg://socks URI (unprivileged)."""
        with self._lock:
            raw = self._read_raw_config()
            if not raw.get("tg_ws_enabled", True):
                raw["tg_ws_enabled"] = True
                self._write_raw_config(raw)
            is_running = self._running
        if not is_running and (self._divert_factory is not None or core_main.is_admin_windows()):
            self.start()

        with self._lock:
            if self._closed or self._stopping or self._anticheat_paused:
                return self.get_state()
            if not self._tg_bridge.running:
                try:
                    self._tg_bridge.start()
                except OSError as exc:
                    self._last_error = f"Не удалось запустить Telegram WS-мост: {exc}"
                    self._logger.warning(self._last_error)
                    return self.get_state()
            url = self._tg_bridge.proxy_url
            port = self._tg_bridge.port
            self._last_autotune = (
                f"Прокси ТГ активен: 127.0.0.1:{port} (нажмите OK в Telegram Desktop)"
            )
            self._logger.info("Открытие локального прокси Telegram")

        if launch_uri:
            try:
                if sys.platform == "win32":
                    try:
                        # Launch via explorer.exe so Telegram Desktop never inherits Admin elevation.
                        subprocess.Popen(
                            [str(Path(os.environ["SystemRoot"]) / "explorer.exe"), url],
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                        )
                    except OSError:
                        os.startfile(url)  # type: ignore[attr-defined]
                else:
                    webbrowser.open(url)
            except Exception as exc:
                self._logger.warning("Не удалось открыть %s автоматически (%s)", url, exc)

        return self.get_state()
