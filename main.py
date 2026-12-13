"""Selective DPI bypass utility for Discord, YouTube, ChatGPT & Gemini (WinDivert)."""

from __future__ import annotations

import argparse
import ctypes
import ipaddress
import json
import logging
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import psutil

from autottl import AutoTTLTracker
from paths import get_bin_dirs, get_lists_dir
from sniffer import (
    DomainMatcher,
    FlowTracker,
    IpCidrMatcher,
    SNIInfo,
    extract_http_host,
    is_discord_voice_or_stun,
    is_quic_initial,
    looks_like_tls_record,
    matches_target_domain,
    parse_client_hello,
)
from strategies.fake import (
    DEFAULT_BAD_ACK_OFFSET,
    apply_fake_strategy,
    apply_udp_fake_strategy,
    build_fake_http_request,
    send_fake_packet,
)
from strategies.split import apply_split_strategy
from strategies.zapret_combo import apply_zapret_combo_strategy

VALID_STRATEGIES = frozenset({"split", "multisplit", "fake", "fake_split", "zapret_alt2"})
VALID_QUIC_MODES = frozenset({"drop", "fake", "passthrough"})
DEFAULT_EXCLUDED_PROCESSES: tuple[str, ...] = (
    "steam.exe",
    "steamwebhelper.exe",
    "gameoverlayui.exe",
)
_PROTECTED_RU_EXACT: frozenset[str] = frozenset(
    {
        "vk.com",
        "vk.me",
        "vkvideo.ru",
        "gosuslugi.ru",
        "sberbank.ru",
        "sberbank.com",
        "tbank.ru",
        "tbank-online.com",
        "tinkoff.ru",
        "vtb.ru",
        "alfabank.ru",
        "raiffeisen.ru",
        "gazprombank.ru",
        "tochka.com",
        "ozon.ru",
        "ozon.com",
        "ozon.by",
        "ozon.kz",
        "wildberries.ru",
        "paywb.com",
        "yandex.ru",
        "ya.ru",
        "yandex.com",
        "yandex.net",
        "yandex.org",
        "yandexcloud.net",
        "yastatic.net",
        "kinopoisk.ru",
        "mail.ru",
        "mos.ru",
        "nalog.ru",
        "cbr.ru",
        "donationalerts.com",
        "steampowered.com",
        "steamcommunity.com",
        "steamusercontent.com",
        "riotgames.com",
        "riotcdn.net",
        "epicgames.com",
        "epicgames.dev",
        "microsoft.com",
        "microsoftonline.com",
        "msftconnecttest.com",
        "msftncsi.com",
        "live.com",
        "xboxlive.com",
        "nvidia.com",
    }
)


def is_protected_ru_domain(hostname: str) -> bool:
    """Return True if ``hostname`` is a Russian TLD (.ru/.su/.рф) or local banking/gov domain."""
    norm = hostname.strip().rstrip(".").lower()
    if not norm:
        return False
    if norm.endswith((".ru", ".su", ".xn--p1ai")):
        return True
    if norm in _PROTECTED_RU_EXACT:
        return True
    idx = norm.find(".")
    while idx != -1:
        if norm[idx + 1 :] in _PROTECTED_RU_EXACT:
            return True
        idx = norm.find(".", idx + 1)
    return False

# Truncated Post-Quantum ClientHellos (without visible SNI) are only desynced for
# known Google/YouTube/Cloudflare/Discord/Telegram ranges or dynamically learned target IPs,
# avoiding collateral latency on Steam/Valve/Akamai/Microsoft CDN connections.
_TRUNCATED_ALLOWED_MATCHER = IpCidrMatcher(
    (
        "142.250.0.0/15",
        "172.217.0.0/16",
        "172.253.0.0/16",
        "173.194.0.0/16",
        "192.178.0.0/15",
        "209.85.128.0/17",
        "216.58.192.0/19",
        "216.239.32.0/19",
        "74.125.0.0/16",
        "64.233.160.0/19",
        "108.177.0.0/17",
        "162.159.0.0/16",
        "136.81.0.0/16",
        "104.16.0.0/12",
        "188.114.96.0/22",
        "172.64.0.0/13",
        "2a00:1450::/32",
        "2607:f8b0::/32",
        "2606:4700::/32",
    )
)


@dataclass(frozen=True)
class PatternStore:
    """Optional binary decoy payloads loaded from zapret's ``bin`` folder."""

    tls_google: bytes | None = None
    quic_google: bytes | None = None
    quic_google2: bytes | None = None
    discord_udp: bytes | None = None


@dataclass(frozen=True)
class AppConfig:
    """Validated runtime configuration loaded from config.json."""

    target_processes: tuple[str, ...]
    target_domains: tuple[str, ...]
    telegram_cidrs: tuple[str, ...]
    google_zero_ip_id_domains: tuple[str, ...]
    tcp_ports: tuple[int, ...]
    bin_dir: str
    apply_to_truncated_client_hello: bool
    strategy: str
    # zapret_alt2
    alt2_split_pos: int
    alt2_seqovl: int
    alt2_fake_sni: str
    alt2_fake_http_host: str
    alt2_fake_method: str
    alt2_seq_offset: int
    alt2_ack_offset: int
    alt2_fake_ttl: int
    alt2_repeats: int
    alt2_dupsid: bool
    alt2_disorder: bool
    # split / multisplit
    split_offset_in_sni: int
    disorder: bool
    multisplit: bool
    # fake / fake_split
    fake_sni: str
    fake_method: str
    seq_offset: int
    fake_ttl: int
    # udp
    udp_enabled: bool
    quic_mode: str
    udp_quic_ports: tuple[int, ...]
    udp_quic_repeats: int
    udp_stun_ports: tuple[int, ...]
    udp_discord_port_ranges: tuple[tuple[int, int], ...]
    udp_discord_repeats: int
    udp_fake_ttl: int | None
    # runtime
    auto_tune_on_new_network: bool
    process_cache_ttl_sec: float
    log_level: str
    log_file: str
    auto_pause_anticheat: bool = True
    ru_bypass_protect: bool = True
    excluded_processes: tuple[str, ...] = DEFAULT_EXCLUDED_PROCESSES
    tg_ws_worker: str = ""
    fake_repeats: int = 4
    fake_ack_offset: int = DEFAULT_BAD_ACK_OFFSET
    autottl_delta: int = 2


GEO_BLOCKED_DOMAINS: frozenset[str] = frozenset(
    {
        "chatgpt.com",
        "openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "gemini.google.com",
        "bard.google.com",
        "aistudio.google.com",
        "makersuite.google.com",
        "generativelanguage.googleapis.com",
        "aisandbox-pa.googleapis.com",
        "claude.ai",
        "anthropic.com",
        "perplexity.ai",
        "copilot.microsoft.com",
        "spotify.com",
        "scdn.co",
        "netflix.com",
        "nflxvideo.net",
    }
)


def _read_domain_file(path: Path) -> list[str]:
    if not path.is_file():
        return []
    domains: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        dom = line.strip().lower()
        if not dom or dom.startswith("#"):
            continue
        if dom not in GEO_BLOCKED_DOMAINS:
            domains.append(dom)
    return domains


def load_config(config_path: Path) -> AppConfig:
    """Load and validate JSON configuration from ``config_path``."""
    with config_path.open("r", encoding="utf-8-sig") as fh:
        raw = json.load(fh)

    strategy = str(raw.get("strategy", "zapret_alt2")).strip().lower()
    if strategy not in VALID_STRATEGIES:
        raise ValueError(
            f"Unsupported strategy {strategy!r}; expected one of {sorted(VALID_STRATEGIES)}."
        )

    raw_procs = raw.get("target_processes")
    if raw_procs is None and raw.get("target_process"):
        raw_procs = [raw["target_process"]]
    target_processes = tuple(str(p).strip() for p in (raw_procs or []) if str(p).strip())

    raw_domains = [str(d).strip().lower() for d in raw.get("target_domains", []) if str(d).strip()]
    services = raw.get("services", {})
    if services.get("rf_registry", False) or services.get("popular", False):
        lists_dir = get_lists_dir()
        raw_domains.extend(_read_domain_file(lists_dir / "rf_official_blocked.txt"))
        if services.get("rf_registry", False):
            raw_domains.extend(_read_domain_file(lists_dir / "rkn_domains.txt"))

    telegram_cidrs = (
        tuple(str(c).strip() for c in raw.get("telegram_cidrs", []) if str(c).strip())
        if services.get("telegram", True)
        else ()
    )

    seen: set[str] = set()
    filtered_domains: list[str] = []
    for dom in raw_domains:
        if dom in GEO_BLOCKED_DOMAINS or dom in seen:
            continue
        seen.add(dom)
        filtered_domains.append(dom)

    domains = tuple(filtered_domains)
    if not domains:
        raise ValueError("config.json 'target_domains' must contain at least one domain.")

    zero_id_domains = tuple(
        str(d).strip() for d in raw.get("google_zero_ip_id_domains", []) if str(d).strip()
    )
    tcp_ports = tuple(int(p) for p in raw.get("tcp_ports", [80, 443]))

    alt2_cfg = raw.get("zapret_alt2", {})
    split_cfg = raw.get("split", {})
    fake_cfg = raw.get("fake", {})
    udp_cfg = raw.get("udp", {})

    raw_ranges = udp_cfg.get("discord_voice_port_ranges", [[19294, 19344], [50000, 50100]])
    discord_ranges = tuple((int(r[0]), int(r[1])) for r in raw_ranges if len(r) == 2)
    raw_udp_ttl = udp_cfg.get("fake_ttl")
    quic_mode = str(udp_cfg.get("quic_mode", "drop")).strip().lower()
    if quic_mode not in VALID_QUIC_MODES:
        quic_mode = "drop"

    raw_excluded = [
        str(p).strip().lower()
        for p in raw.get("excluded_processes", DEFAULT_EXCLUDED_PROCESSES)
        if str(p).strip()
    ]
    seen_excl: set[str] = set()
    merged_excl: list[str] = []
    for pname in (*DEFAULT_EXCLUDED_PROCESSES, *raw_excluded):
        if pname not in seen_excl:
            seen_excl.add(pname)
            merged_excl.append(pname)

    return AppConfig(
        target_processes=target_processes,
        target_domains=domains,
        telegram_cidrs=telegram_cidrs,
        google_zero_ip_id_domains=zero_id_domains,
        tcp_ports=tcp_ports,
        bin_dir=str(raw.get("bin_dir", "")).strip(),
        apply_to_truncated_client_hello=bool(raw.get("apply_to_truncated_client_hello", True)),
        strategy=strategy,
        alt2_split_pos=int(alt2_cfg.get("split_pos", 1)),
        alt2_seqovl=int(alt2_cfg.get("seqovl", 681)),
        alt2_fake_sni=str(alt2_cfg.get("fake_sni", "www.google.com")).strip(),
        alt2_fake_http_host=str(alt2_cfg.get("fake_http_host", "www.sferum.ru")).strip(),
        alt2_fake_method=str(alt2_cfg.get("fake_method", "bad_seq")).strip().lower(),
        alt2_seq_offset=int(alt2_cfg.get("seq_offset", 10_000_000)),
        alt2_ack_offset=int(alt2_cfg.get("ack_offset", DEFAULT_BAD_ACK_OFFSET)),
        alt2_fake_ttl=int(alt2_cfg.get("fake_ttl", 4)),
        alt2_repeats=int(alt2_cfg.get("repeats", 8)),
        alt2_dupsid=bool(alt2_cfg.get("dupsid", True)),
        alt2_disorder=bool(alt2_cfg.get("disorder", False)),
        split_offset_in_sni=int(split_cfg.get("split_offset_in_sni", 1)),
        disorder=bool(split_cfg.get("disorder", True)),
        multisplit=bool(split_cfg.get("multisplit", True)),
        fake_sni=str(fake_cfg.get("fake_sni", "www.google.com")).strip(),
        fake_method=str(fake_cfg.get("fake_method", "auto_ttl")).strip().lower(),
        seq_offset=int(fake_cfg.get("seq_offset", 10_000_000)),
        fake_ttl=int(fake_cfg.get("fake_ttl", 4)),
        udp_enabled=bool(udp_cfg.get("enabled", True)),
        quic_mode=quic_mode,
        udp_quic_ports=tuple(int(p) for p in udp_cfg.get("quic_ports", [443])),
        udp_quic_repeats=int(udp_cfg.get("quic_repeats", 11)),
        udp_stun_ports=tuple(int(p) for p in udp_cfg.get("stun_ports", [3478])),
        udp_discord_port_ranges=discord_ranges,
        udp_discord_repeats=int(udp_cfg.get("discord_repeats", 6)),
        udp_fake_ttl=int(raw_udp_ttl) if raw_udp_ttl is not None else None,
        auto_tune_on_new_network=bool(raw.get("auto_tune_on_new_network", True)),
        process_cache_ttl_sec=float(raw.get("process_cache_ttl_sec", 0.5)),
        log_level=str(raw.get("log_level", "INFO")).strip().upper(),
        log_file=str(raw.get("log_file", "opengate.log")).strip(),
        auto_pause_anticheat=bool(raw.get("auto_pause_anticheat", True)),
        ru_bypass_protect=bool(raw.get("ru_bypass_protect", True)),
        excluded_processes=tuple(merged_excl),
        tg_ws_worker=str(raw.get("tg_ws_worker", "")).strip(),
        fake_repeats=max(1, int(fake_cfg.get("repeats", 4))),
        fake_ack_offset=int(fake_cfg.get("ack_offset", DEFAULT_BAD_ACK_OFFSET)),
        autottl_delta=max(1, min(5, int(raw.get("autottl_delta", fake_cfg.get("autottl_delta", 2))))),
    )


def _read_optional_bin(path: Path) -> bytes | None:
    try:
        if path.is_file():
            return path.read_bytes()
    except OSError:
        return None
    return None


def load_patterns(bin_dir: str, logger: logging.Logger | None = None) -> PatternStore:
    """Load zapret `.bin` decoy payloads from ``app/bin``, bundled ``bin``, then ``bin_dir``."""
    candidates = get_bin_dirs(bin_dir)

    tls_google: bytes | None = None
    quic_google: bytes | None = None
    quic_google2: bytes | None = None
    discord_udp: bytes | None = None

    for base in candidates:
        if not base.is_dir():
            continue
        tls_google = tls_google or _read_optional_bin(base / "tls_clienthello_www_google_com.bin")
        quic_google = quic_google or _read_optional_bin(base / "quic_initial_www_google_com.bin")
        quic_google2 = quic_google2 or _read_optional_bin(base / "quic_initial_www_google_com_2.bin")
        discord_udp = discord_udp or _read_optional_bin(base / "ACTIVE_DISCORD_UDP.bin")

    if logger is not None:
        loaded = [
            f"{name}({len(data)}B)"
            for name, data in (
                ("tls_google", tls_google),
                ("quic_google", quic_google),
                ("quic_google2", quic_google2),
                ("discord_udp", discord_udp),
            )
            if data is not None
        ]
        if loaded:
            logger.info("Loaded zapret .bin patterns: %s", ", ".join(loaded))
        else:
            logger.info("No .bin patterns found; using built-in TLS/QUIC/STUN payloads.")

    return PatternStore(
        tls_google=tls_google,
        quic_google=quic_google,
        quic_google2=quic_google2,
        discord_udp=discord_udp,
    )


def _build_telegram_ipv4_filter_expr(cidrs: tuple[str, ...]) -> str:
    """Build a WinDivert IPv4 destination range expression for raw MTProto Telegram DCs."""
    terms: list[str] = []
    for raw_cidr in cidrs:
        try:
            net = ipaddress.ip_network(raw_cidr, strict=False)
        except ValueError:
            continue
        if net.version == 4:
            terms.append(f"(ip.DstAddr >= {net.network_address} and ip.DstAddr <= {net.broadcast_address})")
    return " or ".join(terms)


def build_windivert_filter(config: AppConfig) -> str:
    """Build a selective kernel WinDivert filter capturing ONLY handshakes (zero bulk data)."""
    outbound_clauses: list[str] = []

    # TLS ClientHello signature in kernel: ContentType=0x16 (22), LegacyMajor=0x03 (3), HandshakeType=0x01 (1).
    # Keeps 99.9%+ of established HTTPS/WebSocket/Discord Media/YouTube data packets in the Windows kernel.
    tls_ch_expr = "tcp.PayloadLength >= 9 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1"
    if config.tcp_ports:
        tcp_clauses: list[str] = []
        http_ports = [p for p in config.tcp_ports if p == 80]
        tls_ports = [p for p in config.tcp_ports if p != 80]
        if http_ports:
            tcp_clauses.append("(tcp.DstPort == 80 and tcp.PayloadLength > 0)")
        if tls_ports:
            tls_port_expr = " or ".join(f"tcp.DstPort == {p}" for p in tls_ports)
            tcp_clauses.append(f"({tls_ch_expr} and ({tls_port_expr}))")
        tg_ip_expr = _build_telegram_ipv4_filter_expr(config.telegram_cidrs)
        if tg_ip_expr:
            all_tcp_expr = " or ".join(f"tcp.DstPort == {p}" for p in config.tcp_ports)
            tcp_clauses.append(f"(tcp.PayloadLength > 0 and ip and ({tg_ip_expr}) and ({all_tcp_expr}))")
        outbound_clauses.append(f"(tcp and ({' or '.join(tcp_clauses)}))")
    else:
        outbound_clauses.append(f"(tcp and {tls_ch_expr})")

    if config.udp_enabled:
        udp_clauses: list[str] = []
        if config.udp_quic_ports:
            quic_ports_expr = " or ".join(f"udp.DstPort == {p}" for p in config.udp_quic_ports)
            udp_clauses.append(
                f"(({quic_ports_expr}) and udp.PayloadLength >= 1200 and udp.Payload[0] >= 192)"
            )
        stun_port_terms = [f"udp.DstPort == {p}" for p in config.udp_stun_ports]
        for start, end in config.udp_discord_port_ranges:
            stun_port_terms.append(f"(udp.DstPort >= {start} and udp.DstPort <= {end})")
        if stun_port_terms:
            stun_expr = " or ".join(stun_port_terms)
            udp_clauses.append(
                f"(({stun_expr}) and udp.PayloadLength >= 20 and udp.Payload[0] == 0 and udp.Payload[1] == 1)"
            )
        if udp_clauses:
            outbound_clauses.append(f"(udp and ({' or '.join(udp_clauses)}))")

    parts = [f"(outbound and ({' or '.join(outbound_clauses)}))"]

    uses_autottl = (
        (config.strategy == "zapret_alt2" and config.alt2_fake_method == "auto_ttl")
        or (config.strategy in ("fake", "fake_split") and config.fake_method == "auto_ttl")
    )
    if uses_autottl:
        if config.tcp_ports:
            src_expr = " or ".join(f"tcp.SrcPort == {p}" for p in config.tcp_ports)
            parts.append(f"(inbound and tcp and tcp.Syn and tcp.Ack and ({src_expr}))")
        else:
            parts.append("(inbound and tcp and tcp.Syn and tcp.Ack)")

    return f"!loopback and ({' or '.join(parts)})"


def setup_logging(log_level: str, log_file: str | None) -> logging.Logger:
    """Configure console and optional file logging."""
    logger = logging.getLogger("opengate")
    logger.setLevel(getattr(logging, log_level, logging.INFO))
    logger.handlers.clear()
    logger.propagate = False

    formatter = logging.Formatter(
        fmt="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    if log_file:
        file_handler = logging.FileHandler(log_file, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def is_admin_windows() -> bool:
    """Return True if the current process runs with Windows Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


class ProcessTracker:
    """Maps target executable names (or all processes when empty) to PIDs and local ports."""

    def __init__(
        self,
        process_names: tuple[str, ...] | str,
        cache_ttl_sec: float = 0.5,
        min_force_refresh_interval_sec: float = 0.005,
        nonblocking: bool = False,
    ) -> None:
        if isinstance(process_names, str):
            names = (process_names,) if process_names.strip() else ()
        else:
            names = process_names
        self.process_names: frozenset[str] = frozenset(n.strip().lower() for n in names if n.strip())
        self.cache_ttl_sec = cache_ttl_sec
        self.min_force_refresh_interval_sec = min_force_refresh_interval_sec
        self.nonblocking = nonblocking
        self._pids: set[int] = set()
        self._local_ports: set[int] = set()
        self._snapshot: tuple[frozenset[int], frozenset[int]] = (frozenset(), frozenset())
        self._last_refresh: float = 0.0

    @property
    def enabled(self) -> bool:
        return bool(self.process_names)

    @property
    def pids(self) -> set[int]:
        return set(self._pids)

    @property
    def local_ports(self) -> set[int]:
        return set(self._local_ports)

    def refresh(self, *, force: bool = False) -> None:
        """Refresh PIDs and active local TCP/UDP ports owned by ``self.process_names``."""
        if not self.enabled:
            return

        now = time.monotonic()
        if not force and (now - self._last_refresh) < self.cache_ttl_sec:
            return
        if force and (now - self._last_refresh) < self.min_force_refresh_interval_sec:
            return

        pids: set[int] = set()
        for proc in psutil.process_iter(["pid", "name"]):
            try:
                name = proc.info.get("name")
                if name and name.lower() in self.process_names:
                    pids.add(int(proc.info["pid"]))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        local_ports: set[int] = set()
        if pids:
            try:
                for conn in psutil.net_connections(kind="inet"):
                    if conn.pid in pids and conn.laddr:
                        local_ports.add(int(conn.laddr.port))
            except (psutil.AccessDenied, OSError):
                pass

        self._pids = pids
        self._local_ports = local_ports
        self._snapshot = (frozenset(pids), frozenset(local_ports))
        self._last_refresh = now

    def is_packet_from_target(self, packet: Any, *, is_handshake: bool = False) -> bool:
        """Return True if ``packet`` belongs to ``self.process_names`` (or filtering is disabled)."""
        if not self.enabled:
            return True

        if not self.nonblocking:
            self.refresh(force=False)
        snap_pids, snap_ports = self._snapshot

        packet_pid = getattr(packet, "process_id", None)
        if packet_pid is not None:
            pid_int = int(packet_pid)
            if pid_int in snap_pids:
                return True
            if is_handshake and not self.nonblocking:
                self.refresh(force=True)
                return pid_int in self._snapshot[0]
            return False

        src_port = getattr(packet, "src_port", None)
        if src_port is None and getattr(packet, "tcp", None) is not None:
            src_port = packet.tcp.src_port
        if src_port is None and getattr(packet, "udp", None) is not None:
            src_port = packet.udp.src_port
        if src_port is None:
            return False

        if src_port in snap_ports:
            return True

        if is_handshake and not self.nonblocking:
            self.refresh(force=True)
            return src_port in self._snapshot[1]

        return False


def _port_in_ranges(port: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(start <= port <= end for start, end in ranges)


def handle_packet(
    win_divert: Any,
    packet: Any,
    config: AppConfig,
    tracker: ProcessTracker,
    logger: logging.Logger,
    *,
    patterns: PatternStore | None = None,
    autottl: AutoTTLTracker | None = None,
    target_matcher: DomainMatcher | None = None,
    zero_ip_matcher: DomainMatcher | None = None,
    telegram_ip_matcher: IpCidrMatcher | None = None,
    flow_tracker: FlowTracker | None = None,
    excluded_tracker: ProcessTracker | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> str:
    """Inspect one captured packet, apply bypass strategy if matched, or pass through."""
    if not getattr(packet, "is_outbound", False):
        if autottl is not None:
            autottl.observe_inbound_syn_ack(packet)
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    payload = bytes(packet.payload or b"")
    if not payload:
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    active_patterns = patterns if patterns is not None else PatternStore()

    if getattr(packet, "udp", None) is not None:
        return _handle_udp_packet(
            win_divert,
            packet,
            payload,
            config,
            tracker,
            logger,
            patterns=active_patterns,
            telegram_ip_matcher=telegram_ip_matcher,
            flow_tracker=flow_tracker,
            excluded_tracker=excluded_tracker,
            packet_factory=packet_factory,
        )

    if getattr(packet, "tcp", None) is not None:
        return _handle_tcp_packet(
            win_divert,
            packet,
            payload,
            config,
            tracker,
            logger,
            patterns=active_patterns,
            autottl=autottl,
            target_matcher=target_matcher,
            zero_ip_matcher=zero_ip_matcher,
            telegram_ip_matcher=telegram_ip_matcher,
            flow_tracker=flow_tracker,
            excluded_tracker=excluded_tracker,
            packet_factory=packet_factory,
        )

    win_divert.send(packet, recalculate_checksum=False)
    return "passthrough"


def _handle_udp_packet(
    win_divert: Any,
    packet: Any,
    payload: bytes,
    config: AppConfig,
    tracker: ProcessTracker,
    logger: logging.Logger,
    *,
    patterns: PatternStore,
    telegram_ip_matcher: IpCidrMatcher | None = None,
    flow_tracker: FlowTracker | None = None,
    excluded_tracker: ProcessTracker | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> str:
    """Handle QUIC Initial (UDP:443), Discord Voice, and Telegram/STUN calls."""
    if not config.udp_enabled:
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    dst_port = int(packet.udp.dst_port)
    dst_addr = str(getattr(packet, "dst_addr", "") or "")
    quic = dst_port in config.udp_quic_ports and is_quic_initial(payload)
    stun_or_voice = (
        _port_in_ranges(dst_port, config.udp_discord_port_ranges)
        or dst_port in config.udp_stun_ports
        or (telegram_ip_matcher is not None and telegram_ip_matcher.matches(dst_addr))
    ) and is_discord_voice_or_stun(payload)

    if not quic and not stun_or_voice:
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    if not tracker.is_packet_from_target(packet, is_handshake=True) or (
        excluded_tracker is not None
        and excluded_tracker.is_packet_from_target(packet, is_handshake=True)
    ):
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    kind = "quic" if quic else "discord_udp"
    if quic and config.quic_mode == "drop":
        # Drop QUIC Initial so browsers fall back to TCP:443 immediately instead of stalling
        # on throttled UDP:443 (fixes YouTube large videos & Telegram Web in Chrome/Edge).
        logger.debug(
            "UDP quic dropped (%s:%s -> %s:%s, payload=%dB) -> browser falls back to TCP",
            packet.src_addr,
            packet.src_port,
            packet.dst_addr,
            packet.dst_port,
            len(payload),
        )
        return "udp_quic_dropped"

    if quic and config.quic_mode == "passthrough":
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    if quic and flow_tracker is not None:
        src_p = int(packet.udp.src_port)
        if not flow_tracker.should_desync_non_tls(src_p, dst_addr, dst_port, max_packets=1):
            win_divert.send(packet, recalculate_checksum=False)
            return "passthrough"

    repeats = config.udp_quic_repeats if quic else config.udp_discord_repeats
    fake_pattern = patterns.quic_google if quic else patterns.discord_udp
    alt_pattern = patterns.quic_google2 if not quic else None

    try:
        res = apply_udp_fake_strategy(
            win_divert,
            packet,
            kind=kind,
            repeats=repeats,
            ttl=config.udp_fake_ttl,
            fake_payload_pattern=fake_pattern,
            alt_fake_payload_pattern=alt_pattern,
            packet_factory=packet_factory,
        )
        logger.info(
            "UDP %s matched (%s:%s -> %s:%s, payload=%dB) | repeats=%d fake_size=%dB",
            res.kind,
            packet.src_addr,
            packet.src_port,
            packet.dst_addr,
            packet.dst_port,
            res.real_payload_size,
            res.repeats,
            res.fake_payload_size,
        )
        return f"udp_{kind}"
    except Exception as exc:
        logger.error("Failed UDP desync (%s); forwarding original packet.", exc)
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"


def _handle_tcp_packet(
    win_divert: Any,
    packet: Any,
    payload: bytes,
    config: AppConfig,
    tracker: ProcessTracker,
    logger: logging.Logger,
    *,
    patterns: PatternStore,
    autottl: AutoTTLTracker | None = None,
    target_matcher: DomainMatcher | None = None,
    zero_ip_matcher: DomainMatcher | None = None,
    telegram_ip_matcher: IpCidrMatcher | None = None,
    flow_tracker: FlowTracker | None = None,
    excluded_tracker: ProcessTracker | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> str:
    """Handle TLS ClientHello, HTTP requests, and Telegram MTProto DC connections."""
    parsed = parse_client_hello(payload)
    http_host = None if parsed.is_client_hello else extract_http_host(payload)
    dst_addr = str(getattr(packet, "dst_addr", "") or "")
    is_telegram_dc = telegram_ip_matcher is not None and telegram_ip_matcher.matches(dst_addr)

    if not parsed.is_client_hello and http_host is None and not is_telegram_dc:
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    if not tracker.is_packet_from_target(packet, is_handshake=True):
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    is_target = (
        target_matcher.matches
        if target_matcher is not None
        else lambda h: matches_target_domain(h, config.target_domains)
    )
    is_zero_id = (
        zero_ip_matcher.matches
        if zero_ip_matcher is not None
        else lambda h: matches_target_domain(h, config.google_zero_ip_id_domains)
    )

    sni_info: SNIInfo | None = parsed.sni_info
    truncated_match = (
        parsed.is_client_hello
        and sni_info is None
        and parsed.truncated
        and config.apply_to_truncated_client_hello
    )
    mtproto_match = False

    if sni_info is not None:
        target_host = sni_info.hostname
        if flow_tracker is not None:
            flow_tracker.mark_tls_flow(int(packet.tcp.src_port), dst_addr, int(packet.tcp.dst_port))
        if (config.ru_bypass_protect and is_protected_ru_domain(target_host)) or (
            not is_target(target_host) and not is_telegram_dc
        ):
            win_divert.send(packet, recalculate_checksum=False)
            return "passthrough"
        if (
            excluded_tracker is not None
            and excluded_tracker.is_packet_from_target(packet, is_handshake=True)
        ):
            win_divert.send(packet, recalculate_checksum=False)
            return "passthrough"
        if flow_tracker is not None:
            flow_tracker.remember_target_ip(dst_addr)
        ip_id_zero = is_zero_id(target_host)
        session_id = sni_info.session_id
    elif truncated_match:
        if flow_tracker is not None:
            flow_tracker.mark_tls_flow(int(packet.tcp.src_port), dst_addr, int(packet.tcp.dst_port))
        allowed_trunc = (
            is_telegram_dc
            or _TRUNCATED_ALLOWED_MATCHER.matches(dst_addr)
            or (flow_tracker is not None and flow_tracker.is_learned_target_ip(dst_addr))
        )
        if not allowed_trunc or (
            excluded_tracker is not None
            and excluded_tracker.is_packet_from_target(packet, is_handshake=True)
        ):
            win_divert.send(packet, recalculate_checksum=False)
            return "passthrough"
        target_host = "<truncated-clienthello>"
        ip_id_zero = True
        session_id = parsed.session_id
    elif http_host is not None and (
        not (config.ru_bypass_protect and is_protected_ru_domain(http_host))
        and (is_target(http_host) or is_telegram_dc)
    ):
        if flow_tracker is not None:
            flow_tracker.mark_tls_flow(int(packet.tcp.src_port), dst_addr, int(packet.tcp.dst_port))
            flow_tracker.remember_target_ip(dst_addr)
        target_host = http_host
        ip_id_zero = is_zero_id(target_host)
        session_id = b""
    elif is_telegram_dc:
        # Never inject decoy ClientHellos into an established TLS stream (e.g. kws*.web.telegram.org).
        src_p = int(packet.tcp.src_port)
        dst_p = int(packet.tcp.dst_port)
        ft = flow_tracker or FlowTracker()
        if looks_like_tls_record(payload) or ft.is_tls_flow(src_p, dst_addr, dst_p):
            ft.mark_tls_flow(src_p, dst_addr, dst_p)
            win_divert.send(packet, recalculate_checksum=False)
            return "passthrough"
        # Obfuscated MTProto without TLS wrapper to a Telegram DC IP:
        # desync only the first 2 payload packets of each non-TLS TCP flow.
        if not ft.should_desync_non_tls(src_p, dst_addr, dst_p, max_packets=2):
            win_divert.send(packet, recalculate_checksum=False)
            return "passthrough"
        mtproto_match = True
        target_host = f"telegram-dc:{dst_addr}"
        ip_id_zero = False
        session_id = b""
    else:
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"

    # Adaptive fallback: when the OS retransmits the same ClientHello/HTTP request, the server never
    # answered (typical for DPI-throttled local Google GGC nodes). Rotate strategies for this
    # retransmit and escalate the whole /24 after repeated failures.
    fallback_name: str | None = None
    if flow_tracker is not None and not mtproto_match:
        chain = _fallback_chain(config)
        levels = len(chain) + 1
        attempt, start_level = flow_tracker.note_client_hello(
            int(packet.tcp.src_port), dst_addr, int(packet.tcp.dst_port), int(packet.tcp.seq_num)
        )
        if attempt >= 2:
            failed_level = (start_level + attempt - 2) % levels
            new_level = flow_tracker.report_fallback_failure(dst_addr, failed_level, levels=levels)
            if new_level is not None:
                logger.info(
                    "Адаптивный обход: %s не отвечает на ClientHello -> переключаю на %s",
                    flow_tracker.subnet_key(dst_addr),
                    chain[new_level - 1] if new_level > 0 else config.strategy,
                )
        level = (start_level + attempt - 1) % levels
        if level > 0:
            fallback_name = chain[level - 1]

    try:
        resolved_alt2_ttl = (
            autottl.get_decoy_ttl(packet.dst_addr)
            if (autottl is not None and config.alt2_fake_method == "auto_ttl")
            else config.alt2_fake_ttl
        )
        resolved_fake_ttl = (
            autottl.get_decoy_ttl(packet.dst_addr)
            if (autottl is not None and config.fake_method == "auto_ttl")
            else config.fake_ttl
        )

        if fallback_name is not None:
            return _apply_fallback_strategy(
                fallback_name,
                win_divert,
                packet,
                payload,
                config,
                logger,
                sni_info=sni_info,
                target_host=target_host,
                http_host=http_host,
                session_id=session_id,
                ip_id_zero=ip_id_zero,
                resolved_alt2_ttl=resolved_alt2_ttl,
                patterns=patterns,
                packet_factory=packet_factory,
            )

        if config.strategy == "zapret_alt2":
            fake_override = (
                build_fake_http_request(config.alt2_fake_http_host)
                if http_host is not None
                else None
            )
            eff_sid = session_id if config.alt2_dupsid else b""
            res = apply_zapret_combo_strategy(
                win_divert,
                packet,
                split_pos=config.alt2_split_pos,
                seqovl=config.alt2_seqovl,
                fake_sni=config.alt2_fake_sni,
                fake_method=config.alt2_fake_method,
                seq_offset=config.alt2_seq_offset,
                ack_offset=config.alt2_ack_offset,
                fake_ttl=resolved_alt2_ttl,
                repeats=config.alt2_repeats,
                session_id=eff_sid,
                ip_id_zero=ip_id_zero,
                disorder=config.alt2_disorder,
                fake_tls_pattern=patterns.tls_google,
                seqovl_pattern=patterns.tls_google,
                fake_payload_override=fake_override,
                packet_factory=packet_factory,
            )
            logger.info(
                "%s=%s matched (%s:%s -> %s:%s, payload=%dB) | strategy=zapret_alt2 | "
                "fake=%s(%s, x%d) ip_id_zero=%s | split_pos=%d seqovl=%d sizes=%s",
                "HTTP" if http_host else "SNI",
                target_host,
                packet.src_addr,
                packet.src_port,
                packet.dst_addr,
                packet.dst_port,
                len(payload),
                res.fake_result.fake_sni if http_host is None else config.alt2_fake_http_host,
                res.fake_result.fake_method,
                res.fake_result.repeats,
                ip_id_zero,
                res.split_pos,
                res.seqovl,
                res.segment_sizes,
            )
            return "zapret_alt2"

        if config.strategy in ("split", "multisplit"):
            use_multi = config.strategy == "multisplit" or config.multisplit
            result = apply_split_strategy(
                win_divert,
                packet,
                sni_info,
                split_offset_in_sni=config.split_offset_in_sni,
                disorder=config.disorder,
                multisplit=use_multi,
                ip_id_zero=ip_id_zero,
                packet_factory=packet_factory,
            )
            logger.info(
                "%s=%s matched (%s:%s -> %s:%s, payload=%dB) | strategy=%s | "
                "split_pos=%d disorder=%s | segments=%d sizes=%s seqs=%s",
                "HTTP" if http_host else "SNI",
                target_host,
                packet.src_addr,
                packet.src_port,
                packet.dst_addr,
                packet.dst_port,
                len(payload),
                config.strategy,
                result.split_pos,
                result.disordered,
                len(result.segment_sizes),
                result.segment_sizes,
                result.segment_seqs,
            )
            return config.strategy

        if config.strategy == "fake_split":
            fake_res = send_fake_packet(
                win_divert,
                packet,
                fake_sni=config.fake_sni,
                fake_method=config.fake_method,
                seq_offset=config.seq_offset,
                ack_offset=config.fake_ack_offset,
                fake_ttl=resolved_fake_ttl,
                repeats=config.fake_repeats,
                session_id=session_id,
                ip_id_zero=ip_id_zero,
                fake_tls_pattern=patterns.tls_google,
                packet_factory=packet_factory,
            )
            split_res = apply_split_strategy(
                win_divert,
                packet,
                sni_info,
                split_offset_in_sni=config.split_offset_in_sni,
                disorder=config.disorder,
                multisplit=config.multisplit,
                ip_id_zero=ip_id_zero,
                packet_factory=packet_factory,
            )
            logger.info(
                "%s=%s matched (%s:%s -> %s:%s, payload=%dB) | strategy=fake_split | "
                "fake_sni=%s method=%s ttl=%s x%d | split_pos=%d disorder=%s segments=%d sizes=%s",
                "HTTP" if http_host else "SNI",
                target_host,
                packet.src_addr,
                packet.src_port,
                packet.dst_addr,
                packet.dst_port,
                len(payload),
                fake_res.fake_sni,
                fake_res.fake_method,
                fake_res.fake_ttl,
                fake_res.repeats,
                split_res.split_pos,
                split_res.disordered,
                len(split_res.segment_sizes),
                split_res.segment_sizes,
            )
            return "fake_split"

        result = apply_fake_strategy(
            win_divert,
            packet,
            fake_sni=config.fake_sni,
            fake_method=config.fake_method,
            seq_offset=config.seq_offset,
            ack_offset=config.fake_ack_offset,
            fake_ttl=resolved_fake_ttl,
            repeats=config.fake_repeats,
            session_id=session_id,
            ip_id_zero=ip_id_zero,
            fake_tls_pattern=patterns.tls_google,
            packet_factory=packet_factory,
        )
        logger.info(
            "%s=%s matched (%s:%s -> %s:%s, payload=%dB) | strategy=fake | "
            "fake_sni=%s method=%s ttl=%s fake_size=%dB fake_seq=%d real_seq=%d",
            "HTTP" if http_host else "SNI",
            target_host,
            packet.src_addr,
            packet.src_port,
            packet.dst_addr,
            packet.dst_port,
            len(payload),
            result.fake_sni,
            result.fake_method,
            result.fake_ttl,
            result.fake_payload_size,
            result.fake_seq,
            result.real_seq,
        )
        return "fake"
    except Exception as exc:
        logger.error(
            "Failed to apply strategy=%s for host=%s (%s); forwarding original packet.",
            config.strategy,
            target_host,
            exc,
        )
        win_divert.send(packet, recalculate_checksum=False)
        return "passthrough"


def _fallback_chain(config: AppConfig) -> tuple[str, ...]:
    """Alternative TCP strategies tried on ClientHello retransmits (primary-equivalent excluded)."""
    if config.strategy == "zapret_alt2":
        primary = "alt2"
    elif config.strategy in ("split", "multisplit") and config.disorder:
        primary = "disorder"
    elif config.strategy == "fake_split" and config.disorder:
        primary = "fake_disorder"
    else:
        primary = ""
    return tuple(name for name in ("disorder", "fake_disorder", "alt2") if name != primary)


def _mid_sld_offset(hostname: str) -> int:
    """Offset (inside the SNI hostname) of the middle of the second-level domain (zapret ``midsld``)."""
    labels = hostname.split(".")
    if len(labels) < 2 or not labels[-2]:
        return max(1, len(hostname) // 2)
    sld = labels[-2]
    start = len(hostname) - len(labels[-1]) - 1 - len(sld)
    return max(1, start + len(sld) // 2)


def _apply_fallback_strategy(
    name: str,
    win_divert: Any,
    packet: Any,
    payload: bytes,
    config: AppConfig,
    logger: logging.Logger,
    *,
    sni_info: SNIInfo | None,
    target_host: str,
    http_host: str | None,
    session_id: bytes,
    ip_id_zero: bool,
    resolved_alt2_ttl: int,
    patterns: PatternStore,
    packet_factory: Callable[..., Any] | None,
) -> str:
    """Send ``packet`` using fallback strategy ``name`` (disorder / fake_disorder / alt2)."""
    split_offset = _mid_sld_offset(sni_info.hostname) if sni_info is not None else 1
    if name == "alt2":
        res = apply_zapret_combo_strategy(
            win_divert,
            packet,
            split_pos=config.alt2_split_pos,
            seqovl=config.alt2_seqovl,
            fake_sni=config.alt2_fake_sni,
            fake_method=config.alt2_fake_method,
            seq_offset=config.alt2_seq_offset,
            ack_offset=config.alt2_ack_offset,
            fake_ttl=resolved_alt2_ttl,
            repeats=config.alt2_repeats,
            session_id=session_id if config.alt2_dupsid else b"",
            ip_id_zero=ip_id_zero,
            disorder=config.alt2_disorder,
            fake_tls_pattern=patterns.tls_google,
            seqovl_pattern=patterns.tls_google,
            fake_payload_override=(
                build_fake_http_request(config.alt2_fake_http_host) if http_host is not None else None
            ),
            packet_factory=packet_factory,
        )
        sizes: tuple[int, ...] = res.segment_sizes
    else:
        if name == "fake_disorder":
            send_fake_packet(
                win_divert,
                packet,
                fake_sni=config.fake_sni,
                fake_method="bad_ts",
                seq_offset=-10_000,
                ack_offset=DEFAULT_BAD_ACK_OFFSET,
                fake_ttl=config.fake_ttl,
                repeats=6,
                session_id=session_id,
                ip_id_zero=ip_id_zero,
                fake_tls_pattern=patterns.tls_google,
                fake_payload_override=(
                    build_fake_http_request(config.alt2_fake_http_host) if http_host is not None else None
                ),
                packet_factory=packet_factory,
            )
        split_res = apply_split_strategy(
            win_divert,
            packet,
            sni_info,
            split_offset_in_sni=split_offset,
            disorder=True,
            multisplit=True,
            ip_id_zero=ip_id_zero,
            packet_factory=packet_factory,
        )
        sizes = split_res.segment_sizes
    logger.info(
        "%s=%s retry (%s:%s -> %s:%s, payload=%dB) | fallback=%s sizes=%s",
        "HTTP" if http_host else "SNI",
        target_host,
        packet.src_addr,
        packet.src_port,
        packet.dst_addr,
        packet.dst_port,
        len(payload),
        name,
        sizes,
    )
    return f"fallback_{name}"


def run_proxy(
    config: AppConfig,
    logger: logging.Logger,
    *,
    divert_factory: Callable[[str], Any] | None = None,
    tracker: ProcessTracker | None = None,
    patterns: PatternStore | None = None,
) -> int:
    """Open WinDivert handle and process outbound packets until interrupted."""
    if divert_factory is None:
        import pydivert

        divert_factory = pydivert.WinDivert
        wd_err = getattr(pydivert, "WinDivertError", None)
    else:
        try:
            import pydivert

            wd_err = getattr(pydivert, "WinDivertError", None)
        except ImportError:
            wd_err = None

    windivert_errors: tuple[type[BaseException], ...] = (
        (wd_err, OSError) if wd_err is not None and not issubclass(wd_err, OSError) else (OSError,)
    )

    if tracker is None:
        tracker = ProcessTracker(
            process_names=config.target_processes,
            cache_ttl_sec=config.process_cache_ttl_sec,
        )

    active_patterns = patterns if patterns is not None else load_patterns(config.bin_dir, logger)
    autottl = AutoTTLTracker(delta=config.autottl_delta, fallback_ttl=config.fake_ttl)
    target_matcher = DomainMatcher(config.target_domains)
    zero_ip_matcher = DomainMatcher(config.google_zero_ip_id_domains)
    telegram_ip_matcher = IpCidrMatcher(config.telegram_cidrs)
    flow_tracker = FlowTracker()
    excluded_tracker = ProcessTracker(
        config.excluded_processes or DEFAULT_EXCLUDED_PROCESSES,
        cache_ttl_sec=2.0,
        min_force_refresh_interval_sec=0.35,
    )

    tracker.refresh(force=True)
    proc_desc = (
        f"{','.join(config.target_processes)} (pids={sorted(tracker.pids) or 'none running'})"
        if tracker.enabled
        else "ALL (domain/port filtered)"
    )
    wd_filter = build_windivert_filter(config)
    logger.info(
        "Starting OpenGate | processes=%s | strategy=%s | udp=%s | domains=%d",
        proc_desc,
        config.strategy,
        config.udp_enabled,
        len(config.target_domains),
    )

    if sys.platform == "win32" and not is_admin_windows():
        logger.warning(
            "Script does not appear to be running as Administrator; WinDivert may fail to open."
        )

    try:
        with divert_factory(wd_filter) as win_divert:
            logger.info("WinDivert handle opened. Press Ctrl+C to stop.")
            logger.debug("WinDivert filter: %s", wd_filter)
            for packet in win_divert:
                handle_packet(
                    win_divert,
                    packet,
                    config,
                    tracker,
                    logger,
                    patterns=active_patterns,
                    autottl=autottl,
                    target_matcher=target_matcher,
                    zero_ip_matcher=zero_ip_matcher,
                    telegram_ip_matcher=telegram_ip_matcher,
                    flow_tracker=flow_tracker,
                    excluded_tracker=excluded_tracker,
                )
    except KeyboardInterrupt:
        logger.info("Ctrl+C received. WinDivert handle closed cleanly.")
        return 0
    except windivert_errors as exc:
        logger.error(
            "WinDivert error: %s. Ensure WinDivert driver is installed/accessible and "
            "run this script from an elevated Administrator terminal.",
            exc,
        )
        return 1

    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    default_config = Path(__file__).resolve().parent / "config.json"
    parser = argparse.ArgumentParser(
        description="Selective TLS/QUIC/Discord DPI bypass utility (WinDivert)."
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=default_config,
        help=f"Path to configuration JSON (default: {default_config}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    config = load_config(args.config)
    log_path = args.config.resolve().parent / config.log_file if config.log_file else None
    logger = setup_logging(config.log_level, str(log_path) if log_path else None)
    return run_proxy(config, logger)


if __name__ == "__main__":
    raise SystemExit(main())
