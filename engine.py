"""Optimized threaded DPI bypass engine, service presets, and live telemetry."""

from __future__ import annotations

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
from anticheat import detect_active_anticheats, unload_windivert_driver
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
    check_tg_worker,
    disable_windows_system_proxy,
    run_network_diagnostics,
)
from paths import get_lists_dir
from sniffer import DomainMatcher, FlowTracker, IpCidrMatcher
from tg_ws_bridge import (
    TelegramWsBridge,
    _normalize_worker_host,
    inspect_windows_system_proxy,
)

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
        self._pending_disk: deque[str] = deque()
        self._lock = threading.Lock()
        self._log_file = log_file
        self._stop_flush = threading.Event()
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
            with self._log_file.open("a", encoding="utf-8") as fh:
                fh.write("\n".join(batch) + "\n")
        except OSError:
            pass

    def _flush_loop(self) -> None:
        while not self._stop_flush.wait(0.4):
            self._drain_to_disk()
        self._drain_to_disk()

    def emit(self, record: logging.LogRecord) -> None:
        msg = self.format(record)
        with self._lock:
            self._lines.append(msg)
            if self._log_file is not None:
                self._pending_disk.append(msg)

    def flush(self) -> None:
        self._drain_to_disk()

    def close(self) -> None:
        self._stop_flush.set()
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


_CONFIG_SCHEMA_VERSION = 207
_WINDIVERT_SHUTDOWN_RECV = 1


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


def _ensure_windows_tcp_timestamps_async() -> None:
    """Ensure Windows RFC 1323 TCP timestamps are enabled (needed by ``bad_ts`` fooling)."""
    if sys.platform != "win32":
        return

    def _run() -> None:
        try:
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.run(
                ["netsh", "interface", "tcp", "set", "global", "timestamps=enabled"],
                capture_output=True,
                creationflags=flags,
                timeout=3,
            )
        except Exception:
            pass

    threading.Thread(target=_run, name="opengate-tcp-ts", daemon=True).start()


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
        self._active_divert: Any = None
        self._tcp_ts_checked = False

        self._ring_handler = RingLogHandler(
            maxlen=120, log_file=self.config_path.parent / "opengate.log"
        )
        self._ring_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%H:%M:%S")
        )
        self._logger = logging.getLogger("opengate_gui")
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
        self._autotuning = False
        self._tls_bypassed = 0
        self._udp_bypassed = 0
        self._passthrough = 0
        self._cached_domain_count: int | None = None
        self._raw_cfg_cache: tuple[int, dict[str, Any]] | None = None
        self._sys_proxy_cache: tuple[float, dict[str, Any]] | None = None
        self._anticheat_cache: tuple[float, tuple[list[str], list[str]]] | None = None
        self._on_state_change: Callable[[bool], None] | None = None
        self._tg_bridge = TelegramWsBridge(
            port=1445,
            logger=self._logger,
            worker_getter=self._get_tg_worker_from_config,
        )

        self._ensure_services_in_config()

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
            return str(self._read_raw_config().get("tg_ws_worker", "") or "")
        except Exception:
            return ""

    def _read_raw_config(self) -> dict[str, Any]:
        try:
            mtime_ns = self.config_path.stat().st_mtime_ns
        except OSError:
            mtime_ns = -1
        cached = self._raw_cfg_cache
        if cached is not None and cached[0] == mtime_ns and mtime_ns != -1:
            return json.loads(json.dumps(cached[1]))
        with self.config_path.open("r", encoding="utf-8-sig") as fh:
            data = json.load(fh)
        if mtime_ns != -1:
            self._raw_cfg_cache = (mtime_ns, data)
        return json.loads(json.dumps(data))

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
            ("minimize_to_tray", True),
            ("autottl_delta", 2),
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
            # One-time v2.0.7 migration: replace legacy quic_mode='fake' (which flooded UDP:443
            # and spiked Discord ping to 5000ms) with 'drop' in config.json and saved profiles.
            udp_sec = raw.get("udp")
            if isinstance(udp_sec, dict) and str(udp_sec.get("quic_mode", "")).strip().lower() == "fake":
                udp_sec["quic_mode"] = "drop"
                dirty = True
            migrate_legacy_quic_profiles(self.config_path.parent)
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
            raw = self._read_raw_config()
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
            return {
                "running": self._running,
                "is_admin": core_main.is_admin_windows(),
                "strategy": str(raw.get("strategy", "zapret_alt2")),
                "strategies": list(STRATEGY_META),
                "services": services,
                "udp_enabled": udp_enabled,
                "quic_drop": quic_mode == "drop",
                "domain_count": self._effective_domain_count(),
                "stats": {
                    "tls": self._tls_bypassed,
                    "udp": self._udp_bypassed,
                    "total_bypassed": self._tls_bypassed + self._udp_bypassed,
                    "passthrough": self._passthrough,
                    "uptime_sec": uptime,
                },
                "last_error": self._last_error,
                "autotuning": self._autotuning,
                "last_autotune": self._last_autotune,
                "tg_proxy": self._tg_bridge.stats(),
                "tg_ws_enabled": bool(raw.get("tg_ws_enabled", True)),
                "tg_ws_worker": _normalize_worker_host(str(raw.get("tg_ws_worker", "") or "")),
                "ru_bypass_protect": bool(raw.get("ru_bypass_protect", True)),
                "custom_domains": list(raw.get("custom_domains", [])),
                "excluded_processes": list(
                    raw.get("excluded_processes", core_main.DEFAULT_EXCLUDED_PROCESSES)
                ),
                "minimize_to_tray": bool(raw.get("minimize_to_tray", True)),
                "system_proxy": self._system_proxy_state(),
                "diagnostics": self._last_diagnostics,
                "anticheat": self._anticheat_state(raw),
                "logs": self._ring_handler.get_lines()[-40:],
            }

    def _system_proxy_state(self, *, force: bool = False) -> dict[str, Any]:
        if self._divert_factory is not None:
            return {"enabled": False, "server": "", "local_alive": None}
        now = time.monotonic()
        cached = self._sys_proxy_cache
        if not force and cached is not None and (now - cached[0]) < 5.0:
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
            if not force and cached is not None and (now - cached[0]) < 4.0:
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
        auto_pause_anticheat: bool | None = None,
        ru_bypass_protect: bool | None = None,
        custom_domains: list[str] | tuple[str, ...] | None = None,
        excluded_processes: list[str] | tuple[str, ...] | None = None,
        tg_ws_enabled: bool | None = None,
        tg_ws_worker: str | None = None,
        minimize_to_tray: bool | None = None,
    ) -> dict[str, Any]:
        """Persist UI setting changes to config.json and hot-restart if running."""
        with self._lock:
            raw = self._read_raw_config()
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

            if minimize_to_tray is not None:
                raw["minimize_to_tray"] = bool(minimize_to_tray)

            self._write_raw_config(raw)
            self._effective_domain_count(refresh=True)
            was_running = self._running

        if was_running:
            self.stop()
            self.start(skip_profile_apply=True)

        return self.get_state()

    def _maybe_prepare_network_profile(self) -> None:
        """Apply cached profile for this router, or auto-tune on a brand new network."""
        cfg = core_main.load_config(self.config_path)
        if not cfg.auto_tune_on_new_network or self._divert_factory is not None:
            return
        if not core_main.is_admin_windows():
            return

        applied = apply_saved_network_profile(self.config_path)
        if applied is not None:
            self._raw_cfg_cache = None
            self._logger.info("Профиль для сети (%s): %s", get_network_key(), applied)
            return

        self._logger.info("Новая сеть (%s): запуск быстрого автоподбора...", get_network_key())
        self._autotuning = True
        self._last_autotune = "Первичный подбор под сеть..."
        try:
            res = run_autotune(self.config_path, logger=self._logger)
            self._raw_cfg_cache = None
            if res.success:
                self._last_autotune = f"Авто-профиль: {res.selected_name}"
                self._logger.info("Автоподбор выбрал: %s", res.selected_name)
        finally:
            self._autotuning = False

    def start(self, *, skip_profile_apply: bool = False) -> dict[str, Any]:
        """Start the WinDivert background worker thread."""
        with self._lock:
            if self._running or self._autotuning:
                return self.get_state()

            if not skip_profile_apply:
                self._maybe_prepare_network_profile()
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
                    self._last_error = (
                        f"Защита игр: активен {ac_names}. Выйдите из игры/античита или отключите авто-паузу."
                    )
                    self._logger.warning(self._last_error)
                    return self.get_state()
            patterns = core_main.load_patterns(config.bin_dir, self._logger)
            is_real_divert = self._divert_factory is None
            tracker = core_main.ProcessTracker(
                process_names=config.target_processes,
                cache_ttl_sec=config.process_cache_ttl_sec,
                nonblocking=is_real_divert,
            )
            tracker.refresh(force=True)

            target_matcher = DomainMatcher(config.target_domains)
            zero_ip_matcher = DomainMatcher(config.google_zero_ip_id_domains)
            telegram_ip_matcher = IpCidrMatcher(config.telegram_cidrs)
            flow_tracker = FlowTracker()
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
            if self._divert_factory is None:
                sp = inspect_windows_system_proxy()
                if sp["enabled"] and sp["local_alive"] is False:
                    self._logger.warning(
                        "В Windows включён нерабочий системный прокси (%s) — "
                        "из-за него могут не открываться Steam и браузеры. "
                        "Нажмите «Отключить битый прокси» в OpenGate.",
                        sp["server"],
                    )
            if is_real_divert and not self._tcp_ts_checked and core_main.is_admin_windows():
                self._tcp_ts_checked = True
                _ensure_windows_tcp_timestamps_async()
            autottl = AutoTTLTracker(delta=config.autottl_delta, fallback_ttl=config.fake_ttl)
            wd_filter = core_main.build_windivert_filter(config)

            self._stop_event.clear()
            self._last_error = None
            self._tls_bypassed = 0
            self._udp_bypassed = 0
            self._passthrough = 0
            self._started_at = time.monotonic()

            ready_event = threading.Event()

            def _worker_loop() -> None:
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

                    bg_stop = threading.Event()
                    ac_stop_reason: list[str] = []
                    bg_thread: threading.Thread | None = None
                    if is_real_divert:
                        def _bg_monitor_loop() -> None:
                            tick = 0
                            while not bg_stop.wait(1.0) and not self._stop_event.is_set():
                                tick += 1
                                if excluded_tracker is not None:
                                    excluded_tracker.refresh(force=True)
                                if tracker.enabled:
                                    tracker.refresh(force=True)
                                if tick % 3 == 0:
                                    strict_ac, advisory_ac = detect_active_anticheats()
                                    self._anticheat_cache = (
                                        time.monotonic(),
                                        (list(strict_ac), list(advisory_ac)),
                                    )
                                    if config.auto_pause_anticheat and strict_ac:
                                        ac_names = ", ".join(strict_ac)
                                        ac_stop_reason.append(
                                            f"Авто-пауза: обнаружен {ac_names}, драйвер WinDivert выгружен."
                                        )
                                        _shutdown_windivert_recv(self._active_divert)
                                        break

                        bg_thread = threading.Thread(
                            target=_bg_monitor_loop,
                            name="opengate-bg-monitor",
                            daemon=True,
                        )
                        bg_thread.start()

                    with divert_factory(wd_filter) as win_divert:
                        self._active_divert = win_divert
                        if is_real_divert and hasattr(win_divert, "set_param"):
                            try:
                                import pydivert

                                win_divert.set_param(pydivert.consts.Param.QUEUE_LEN, 16384)
                                win_divert.set_param(pydivert.consts.Param.QUEUE_TIME, 4000)
                                win_divert.set_param(pydivert.consts.Param.QUEUE_SIZE, 33554432)
                            except Exception:
                                pass
                        self._running = True
                        self._notify_state_change(True)
                        if want_tg_bridge:
                            try:
                                self._tg_bridge.start()
                            except OSError as exc:
                                self._logger.warning("Не удалось запустить Telegram WS-мост: %s", exc)
                        self._logger.info(
                            "Обход запущен | стратегия=%s | доменов=%d | UDP=%s",
                            config.strategy,
                            len(config.target_domains),
                            config.udp_enabled,
                        )
                        ready_event.set()

                        while not self._stop_event.is_set():
                            if ac_stop_reason:
                                self._last_error = ac_stop_reason[0]
                                self._logger.warning(self._last_error)
                                break
                            try:
                                # On real WinDivert use blocking WinDivertRecv (timeout=None) to avoid
                                # pydivert's CancelIoEx race that silently drops packets every 0.25s;
                                # stop()/anti-cheat wakes recv() instantaneously via WinDivertShutdown.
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

                            try:
                                action = core_main.handle_packet(
                                    win_divert,
                                    packet,
                                    config,
                                    tracker,
                                    self._logger,
                                    patterns=patterns,
                                    autottl=autottl,
                                    target_matcher=target_matcher,
                                    zero_ip_matcher=zero_ip_matcher,
                                    telegram_ip_matcher=telegram_ip_matcher,
                                    flow_tracker=flow_tracker,
                                    excluded_tracker=excluded_tracker,
                                )
                            except Exception as pkt_exc:
                                self._logger.debug("Ошибка обработки пакета: %s", pkt_exc)
                                try:
                                    win_divert.send(packet, recalculate_checksum=False)
                                except Exception:
                                    pass
                                action = "passthrough"
                            if action == "passthrough":
                                self._passthrough += 1
                            elif action.startswith("udp_"):
                                self._udp_bypassed += 1
                            else:
                                self._tls_bypassed += 1
                except wd_errors as exc:
                    err_msg = (
                        f"WinDivert: {exc}. Запустите приложение от имени Администратора "
                        "и закройте сторонний zapret."
                    )
                    self._last_error = err_msg
                    self._logger.error(err_msg)
                except Exception as exc:
                    err_msg = f"Ошибка движка: {exc}"
                    self._last_error = err_msg
                    self._logger.error(err_msg)
                finally:
                    self._active_divert = None
                    bg_stop.set()
                    if bg_thread is not None and bg_thread.is_alive():
                        bg_thread.join(timeout=1.0)
                    self._running = False
                    self._started_at = None
                    self._tg_bridge.stop()
                    self._ring_handler.flush()
                    if self._divert_factory is None and core_main.is_admin_windows():
                        unload_windivert_driver()
                    self._notify_state_change(False)
                    ready_event.set()
                    self._logger.info("Обход остановлен.")

            self._worker = threading.Thread(
                target=_worker_loop,
                name="opengate-divert-worker",
                daemon=True,
            )
            self._worker.start()

        ready_event.wait(timeout=3.0)
        return self.get_state()

    def stop(self) -> dict[str, Any]:
        """Signal worker stop and wait cleanly for WinDivert handle release."""
        with self._lock:
            worker = self._worker
            active_divert = self._active_divert
            self._stop_event.set()

        if self._divert_factory is None:
            _shutdown_windivert_recv(active_divert)
        self._tg_bridge.stop()

        worker_cleaned = False
        if worker is not None:
            if worker.is_alive():
                worker.join(timeout=2.5)
            worker_cleaned = not worker.is_alive()

        with self._lock:
            self._running = False
            self._worker = None
            self._started_at = None

        if not worker_cleaned and self._divert_factory is None and core_main.is_admin_windows():
            unload_windivert_driver()

        self._notify_state_change(False)
        return self.get_state()

    def clear_logs(self) -> dict[str, Any]:
        self._ring_handler.clear()
        return self.get_state()

    def update_registry(self) -> dict[str, Any]:
        """Download fresh RKN registry domain mirror into lists/rkn_domains.txt."""
        with self._lock:
            was_running = self._running
            self._autotuning = True
            self._last_autotune = "Обновление реестра доменов РФ..."

        ok, count, msg = download_rkn_registry(get_lists_dir())
        with self._lock:
            self._autotuning = False
            self._last_autotune = msg
            self._effective_domain_count(refresh=True)
            if ok:
                self._logger.info(msg)
            else:
                self._logger.warning(msg)

        if ok and was_running:
            self.stop()
            self.start(skip_profile_apply=True)

        return self.get_state()

    def auto_tune(self) -> dict[str, Any]:
        """Probe candidate profiles against the current network and apply the best one."""
        with self._lock:
            was_running = self._running
            self._autotuning = True
            self._last_error = None
            self._last_autotune = "Идёт подбор профиля под текущую сеть..."

        if was_running:
            self.stop()

        try:
            self._logger.info("Запуск автоподбора профиля под сеть/роутер...")
            result = run_autotune(
                self.config_path,
                divert_factory=self._divert_factory,
                logger=self._logger,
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

        if was_running:
            self.start(skip_profile_apply=True)

        return self.get_state()

    def run_diagnostics(self) -> dict[str, Any]:
        """Run network DPI vs IP-block probes and store latest diagnostic report."""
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
        return self.get_state()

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
        """Save (or clear) Cloudflare Worker host and verify /apiws reachability if non-empty."""
        clean = _normalize_worker_host(worker_host)
        self.update_settings(tg_ws_worker=clean)
        if not clean:
            with self._lock:
                self._last_autotune = "Cloudflare Worker очищен"
            return self.get_state()

        ok, msg = check_tg_worker(clean)
        with self._lock:
            self._last_autotune = msg
            if ok:
                self._logger.info(msg)
            else:
                self._logger.warning(msg)
        return self.get_state()

    def open_telegram_proxy(self, *, launch_uri: bool = True) -> dict[str, Any]:
        """Ensure local Telegram WSS bridge is running and trigger tg://socks URI."""
        with self._lock:
            raw = self._read_raw_config()
            if not raw.get("tg_ws_enabled", True):
                raw["tg_ws_enabled"] = True
                self._write_raw_config(raw)
            is_running = self._running
        if not is_running and (self._divert_factory is not None or core_main.is_admin_windows()):
            self.start()

        with self._lock:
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
            self._logger.info("Открытие Telegram ПК через WS-мост: %s", url)

        if launch_uri:
            try:
                if sys.platform == "win32":
                    os.startfile(url)  # type: ignore[attr-defined]
                else:
                    webbrowser.open(url)
            except Exception as exc:
                self._logger.warning("Не удалось открыть %s автоматически (%s)", url, exc)

        return self.get_state()
