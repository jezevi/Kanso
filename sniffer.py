"""Packet payload inspection: TLS ClientHello (SNI/SessionID), HTTP Host, QUIC Initial, STUN/Discord UDP."""

from __future__ import annotations

from bisect import bisect_right
import ipaddress
import time
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from typing import Sequence

_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
)
_STUN_MAGIC_COOKIE = b"\x21\x12\xa4\x42"


@dataclass(frozen=True)
class SNIInfo:
    """Extracted Server Name Indication (SNI) and Session ID metadata from TLS ClientHello."""

    hostname: str
    sni_offset: int
    sni_length: int
    session_id: bytes = b""


@dataclass(frozen=True)
class ClientHelloParseResult:
    """Result of inspecting a TLS ClientHello packet (handles MSS-truncated hellos)."""

    is_client_hello: bool
    sni_info: SNIInfo | None
    truncated: bool
    session_id: bytes = b""


def is_tls_client_hello(payload: bytes) -> bool:
    """Return True if the TCP payload starts with a TLS ClientHello record."""
    if len(payload) < 9:
        return False

    content_type = payload[0]
    version_major = payload[1]
    version_minor = payload[2]
    handshake_type = payload[5]

    return (
        content_type == 0x16
        and version_major == 0x03
        and version_minor in (0x00, 0x01, 0x02, 0x03, 0x04)
        and handshake_type == 0x01
    )


def parse_client_hello(payload: bytes) -> ClientHelloParseResult:
    """Parse a TLS ClientHello TCP segment, reporting SNI if found or whether it is truncated."""
    if not is_tls_client_hello(payload):
        return ClientHelloParseResult(is_client_hello=False, sni_info=None, truncated=False)

    record_length = int.from_bytes(payload[3:5], "big")
    is_record_truncated = (5 + record_length) > len(payload)
    end = min(len(payload), 5 + record_length)

    offset = 9 + 2 + 32
    if offset + 1 > end:
        return ClientHelloParseResult(
            is_client_hello=True, sni_info=None, truncated=is_record_truncated
        )

    session_id_len = payload[offset]
    sid_start = offset + 1
    sid_end = sid_start + session_id_len
    if sid_end > end:
        return ClientHelloParseResult(
            is_client_hello=True, sni_info=None, truncated=is_record_truncated
        )
    session_id = payload[sid_start:sid_end]
    offset = sid_end

    if offset + 2 > end:
        return ClientHelloParseResult(
            is_client_hello=True,
            sni_info=None,
            truncated=is_record_truncated,
            session_id=session_id,
        )

    cipher_suites_len = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2 + cipher_suites_len
    if offset + 1 > end:
        return ClientHelloParseResult(
            is_client_hello=True,
            sni_info=None,
            truncated=is_record_truncated,
            session_id=session_id,
        )

    compression_methods_len = payload[offset]
    offset += 1 + compression_methods_len
    if offset + 2 > end:
        return ClientHelloParseResult(
            is_client_hello=True,
            sni_info=None,
            truncated=is_record_truncated,
            session_id=session_id,
        )

    extensions_len = int.from_bytes(payload[offset : offset + 2], "big")
    offset += 2
    truncated = is_record_truncated
    if offset + extensions_len > end and is_record_truncated:
        truncated = True
    extensions_end = min(end, offset + extensions_len)

    while offset + 4 <= extensions_end:
        ext_type = int.from_bytes(payload[offset : offset + 2], "big")
        ext_len = int.from_bytes(payload[offset + 2 : offset + 4], "big")
        offset += 4
        ext_data_end = offset + ext_len

        if ext_data_end > extensions_end:
            if is_record_truncated:
                truncated = True
            break

        if ext_type == 0x0000:
            sni_info = _parse_sni_extension(payload, offset, ext_data_end)
            if sni_info is None:
                return ClientHelloParseResult(
                    is_client_hello=True, sni_info=None, truncated=truncated, session_id=session_id
                )
            return ClientHelloParseResult(
                is_client_hello=True,
                sni_info=SNIInfo(
                    hostname=sni_info.hostname,
                    sni_offset=sni_info.sni_offset,
                    sni_length=sni_info.sni_length,
                    session_id=session_id,
                ),
                truncated=truncated,
                session_id=session_id,
            )

        offset = ext_data_end

    return ClientHelloParseResult(
        is_client_hello=True, sni_info=None, truncated=truncated, session_id=session_id
    )


def extract_sni(payload: bytes) -> SNIInfo | None:
    """Parse a TLS ClientHello payload and extract SNI hostname, offsets, and session_id."""
    return parse_client_hello(payload).sni_info


def _parse_sni_extension(payload: bytes, start: int, end: int) -> SNIInfo | None:
    """Parse the TLS server_name extension body within ``payload[start:end]``."""
    if start + 2 > end:
        return None

    sni_list_len = int.from_bytes(payload[start : start + 2], "big")
    pos = start + 2
    list_end = min(end, pos + sni_list_len)

    while pos + 3 <= list_end:
        name_type = payload[pos]
        name_len = int.from_bytes(payload[pos + 1 : pos + 3], "big")
        name_start = pos + 3
        name_end = name_start + name_len

        if name_end > list_end:
            break

        if name_type == 0x00 and name_len > 0:
            try:
                hostname = payload[name_start:name_end].decode("ascii").lower()
            except UnicodeDecodeError:
                return None
            if any(ord(ch) < 33 or ord(ch) > 126 for ch in hostname):
                return None
            if hostname:
                return SNIInfo(
                    hostname=hostname,
                    sni_offset=name_start,
                    sni_length=name_len,
                )

        pos = name_end

    return None


def extract_http_host(payload: bytes) -> str | None:
    """Extract the ``Host`` header from a plain HTTP/1.x request payload, if present."""
    if not any(payload.startswith(m) for m in _HTTP_METHODS):
        return None

    header_end = payload.find(b"\r\n\r\n")
    head = payload if header_end == -1 else payload[:header_end]
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
            try:
                raw_host = line.split(b":", 1)[1].strip().decode("ascii").lower()
            except UnicodeDecodeError:
                return None
            if any(ord(ch) < 33 or ord(ch) > 126 for ch in raw_host):
                return None
            # Strip optional :port
            if ":" in raw_host and not raw_host.startswith("["):
                raw_host = raw_host.split(":", 1)[0]
            return raw_host or None
    return None


def looks_like_tls_record(payload: bytes) -> bool:
    """Return True if ``payload`` begins with a valid TLS 1.0-1.3 record header."""
    return (
        len(payload) >= 5
        and payload[0] in (0x14, 0x15, 0x16, 0x17)
        and payload[1] == 0x03
        and payload[2] <= 0x04
    )


def is_quic_initial(payload: bytes) -> bool:
    """Return True if UDP payload looks like a QUIC v1/v2 Initial handshake packet."""
    if len(payload) < 1200:
        return False
    first = payload[0]
    # Long header (0x80) + Fixed bit (0x40); packet type Initial = 0 (v1) or 1 (v2)
    if (first & 0xC0) != 0xC0:
        return False
    pkt_type = (first & 0x30) >> 4
    # Do not classify arbitrary long UDP datagrams or v1 0-RTT/v2 Retry as Initial.
    version = payload[1:5]
    return (version == b"\x00\x00\x00\x01" and pkt_type == 0) or (
        version == b"\x6b\x33\x43\xcf" and pkt_type == 1
    )


def is_discord_voice_or_stun(payload: bytes) -> bool:
    """Return True if UDP payload is a STUN Binding Request or Discord IP Discovery packet."""
    # STUN Binding Request (RFC 5389)
    if len(payload) >= 20 and payload[0:2] == b"\x00\x01" and payload[4:8] == _STUN_MAGIC_COOKIE:
        return True
    # Discord UDP IP Discovery request (74 bytes: type=1, len=70)
    if len(payload) == 74 and payload[0:4] == b"\x00\x01\x00\x46":
        return True
    return False


class DomainMatcher:
    """Fast O(labels) domain matcher supporting exact (^domain) and subdomain matching."""

    def __init__(self, patterns: Sequence[str]) -> None:
        exact: set[str] = set()
        suffixes: set[str] = set()

        for raw_pattern in patterns:
            pattern = raw_pattern.strip().rstrip(".").lower()
            if not pattern:
                continue
            if pattern.startswith("^"):
                dom = pattern[1:].strip(".")
                if dom:
                    exact.add(dom)
            elif pattern.startswith("*."):
                dom = pattern[2:].strip(".")
                if dom:
                    suffixes.add(dom)
            else:
                suffixes.add(pattern)

        self._exact: frozenset[str] = frozenset(exact)
        self._suffixes: frozenset[str] = frozenset(suffixes)

    def matches(self, hostname: str) -> bool:
        """Return True if ``hostname`` matches any configured exact or suffix rule."""
        normalized = hostname.strip().rstrip(".").lower()
        if not normalized:
            return False
        if normalized in self._exact or normalized in self._suffixes:
            return True

        idx = normalized.find(".")
        while idx != -1:
            tail = normalized[idx + 1 :]
            if tail in self._suffixes:
                return True
            idx = normalized.find(".", idx + 1)
        return False


def matches_target_domain(hostname: str, patterns: Sequence[str]) -> bool:
    """Return True if ``hostname`` matches any exact, base-domain, or ``*.`` wildcard pattern."""
    return DomainMatcher(patterns).matches(hostname)


def _merge_int_ranges(ranges: list[tuple[int, int]]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    if not ranges:
        return (), ()
    ranges.sort()
    merged: list[list[int]] = [[ranges[0][0], ranges[0][1]]]
    for lo, hi in ranges[1:]:
        if lo <= merged[-1][1] + 1:
            if hi > merged[-1][1]:
                merged[-1][1] = hi
        else:
            merged.append([lo, hi])
    return tuple(r[0] for r in merged), tuple(r[1] for r in merged)


class IpCidrMatcher:
    """Fast O(log N) IPv4/IPv6 CIDR matcher using merged interval bisect + bounded LRU cache."""

    def __init__(self, cidrs: Sequence[str]) -> None:
        v4_ranges: list[tuple[int, int]] = []
        v6_ranges: list[tuple[int, int]] = []
        for raw in cidrs:
            text = raw.split("#", 1)[0].strip()
            if not text:
                continue
            try:
                net = ipaddress.ip_network(text, strict=False)
                lo, hi = int(net.network_address), int(net.broadcast_address)
                if isinstance(net, ipaddress.IPv4Network):
                    v4_ranges.append((lo, hi))
                else:
                    v6_ranges.append((lo, hi))
            except ValueError:
                continue
        self._v4_starts, self._v4_ends = _merge_int_ranges(v4_ranges)
        self._v6_starts, self._v6_ends = _merge_int_ranges(v6_ranges)

        @lru_cache(maxsize=8192)
        def _check(addr_str: str) -> bool:
            try:
                ip = ipaddress.ip_address(addr_str)
            except ValueError:
                return False
            val = int(ip)
            if isinstance(ip, ipaddress.IPv4Address):
                starts, ends = self._v4_starts, self._v4_ends
            else:
                starts, ends = self._v6_starts, self._v6_ends
            if not starts:
                return False
            idx = bisect_right(starts, val) - 1
            return idx >= 0 and val <= ends[idx]

        self._check = _check

    @property
    def enabled(self) -> bool:
        return bool(self._v4_starts or self._v6_starts)

    def matches(self, addr: str) -> bool:
        if not addr or not self.enabled:
            return False
        return self._check(addr)


class FlowTracker:
    """Bounded LRU tracker counting initial outbound payload packets per TCP flow."""

    EXHAUSTED_IDLE_SEC = 900.0
    HELLO_RETRANSMIT_WINDOW_SEC = 30.0
    RST_INJECTION_WINDOW_SEC = 0.8
    FALLBACK_FAIL_THRESHOLD = 2
    RST_FAIL_THRESHOLD = 4
    FALLBACK_LEVEL_TTL_SEC = 3600.0
    DEAD_SUBNET_COOLDOWN_SEC = 180.0

    def __init__(self, *, max_flows: int = 4096, ttl_sec: float = 60.0) -> None:
        self._max_flows = max_flows
        self._ttl_sec = ttl_sec
        self._flows: OrderedDict[tuple[int, str, int], tuple[int, float]] = OrderedDict()
        self._udp_flows: OrderedDict[tuple[int, str, int], tuple[int, float]] = OrderedDict()
        self._tls_flows: OrderedDict[tuple[int, str, int], float] = OrderedDict()
        self._learned_ips: OrderedDict[str, float] = OrderedDict()
        # (src_port, dst, dst_port) -> (tcp_seq, attempt, last_seen, start_level)
        self._hellos: OrderedDict[tuple[int, str, int], tuple[int, int, float, int]] = OrderedDict()
        # subnet -> [level, consecutive_fails_at_level, last_update, rotations, cooldown_until]
        self._subnet_levels: OrderedDict[str, list[float]] = OrderedDict()
        self.last_discord_endpoint: str = ""

    def reset_network_state(self) -> None:
        """Clear flow/subnet/learned-IP caches on sleep/wake or network switch."""
        self._flows.clear()
        self._udp_flows.clear()
        self._tls_flows.clear()
        self._learned_ips.clear()
        self._hellos.clear()
        self._subnet_levels.clear()
        self.last_discord_endpoint = ""

    @staticmethod
    def subnet_key(addr: str) -> str:
        """Group destinations by /24 (IPv4) or /48 (IPv6) so one CDN node pool shares a level."""
        ip = addr.strip()
        if ":" in ip:
            try:
                return str(ipaddress.ip_network(f"{ip}/48", strict=False))
            except ValueError:
                return ip
        parts = ip.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
        return ip

    def fallback_level(self, addr: str) -> int:
        """Return the current adaptive strategy level for ``addr``'s subnet (0 = configured)."""
        entry = self._subnet_levels.get(self.subnet_key(addr))
        if entry is None:
            return 0
        if (time.monotonic() - entry[2]) > self.FALLBACK_LEVEL_TTL_SEC:
            self._subnet_levels.pop(self.subnet_key(addr), None)
            return 0
        return int(entry[0])

    def note_client_hello(
        self, src_port: int, dst_addr: str, dst_port: int, seq: int
    ) -> tuple[int, int]:
        """Record a ClientHello/HTTP request; return ``(attempt, start_level)``.

        ``attempt`` is 1 for a fresh request and grows when the OS retransmits the very same
        segment (same flow + same TCP seq), i.e. the server never acknowledged it.
        """
        key = (src_port, dst_addr, dst_port)
        now = time.monotonic()
        entry = self._hellos.get(key)
        if (
            entry is not None
            and entry[0] == seq
            and (now - entry[2]) <= self.HELLO_RETRANSMIT_WINDOW_SEC
        ):
            attempt, start_level = entry[1] + 1, entry[3]
        else:
            attempt, start_level = 1, self.fallback_level(dst_addr)
        self._hellos[key] = (seq, attempt, now, start_level)
        self._hellos.move_to_end(key)
        while len(self._hellos) > self._max_flows:
            self._hellos.popitem(last=False)
        return attempt, start_level

    def note_inbound_rst(
        self, local_port: int, remote_addr: str, remote_port: int, *, levels: int
    ) -> int | None:
        """Record an inbound TCP RST shortly after our ClientHello (active DPI injection)."""
        key = (local_port, remote_addr, remote_port)
        entry = self._hellos.pop(key, None)
        if entry is None or (time.monotonic() - entry[2]) > self.RST_INJECTION_WINDOW_SEC or levels <= 1:
            return None
        used_level = (entry[3] + entry[1] - 1) % levels
        return self.report_fallback_failure(
            remote_addr, used_level, levels=levels, threshold=self.RST_FAIL_THRESHOLD
        )

    def report_fallback_failure(
        self,
        addr: str,
        failed_level: int,
        *,
        levels: int,
        threshold: int | None = None,
    ) -> int | None:
        """Count a failed handshake at ``failed_level``; escalate the subnet when the threshold hits.

        Returns the new level when escalation happened, otherwise ``None``.
        If a subnet exhausts a full cycle of all ``levels``, dampens further rotations for
        ``DEAD_SUBNET_COOLDOWN_SEC`` so dead/IP-blocked nodes do not spam log rotations.
        """
        if levels <= 1:
            return None
        eff_threshold = threshold if threshold is not None else self.FALLBACK_FAIL_THRESHOLD
        subnet = self.subnet_key(addr)
        now = time.monotonic()
        entry = self._subnet_levels.get(subnet)
        if entry is None or (now - entry[2]) > self.FALLBACK_LEVEL_TTL_SEC:
            entry = [0, 0, now, 0, 0.0]
        if now < entry[4]:
            return None
        level = int(entry[0])
        if failed_level != level:
            return None
        entry[1] = int(entry[1]) + 1
        entry[2] = now
        new_level: int | None = None
        if entry[1] >= eff_threshold:
            new_level = (level + 1) % levels
            entry[0], entry[1] = new_level, 0
            entry[3] = int(entry[3]) + 1
            if entry[3] >= levels:
                entry[3] = 0
                entry[4] = now + self.DEAD_SUBNET_COOLDOWN_SEC
        self._subnet_levels[subnet] = entry
        self._subnet_levels.move_to_end(subnet)
        while len(self._subnet_levels) > self._max_flows:
            self._subnet_levels.popitem(last=False)
        return new_level

    def mark_tls_flow(self, src_port: int, dst_addr: str, dst_port: int) -> None:
        """Remember a TCP flow that already began as TLS/HTTP so mid-stream records are skipped."""
        key = (src_port, dst_addr, dst_port)
        now = time.monotonic()
        if key in self._tls_flows:
            self._tls_flows[key] = now
            self._tls_flows.move_to_end(key)
            return
        self._tls_flows[key] = now
        while len(self._tls_flows) > self._max_flows:
            self._tls_flows.popitem(last=False)

    def is_tls_flow(self, src_port: int, dst_addr: str, dst_port: int) -> bool:
        """Return True if ``key`` was previously identified as an active TLS/HTTP flow."""
        key = (src_port, dst_addr, dst_port)
        ts = self._tls_flows.get(key)
        if ts is None:
            return False
        now = time.monotonic()
        if (now - ts) > 3600.0:
            self._tls_flows.pop(key, None)
            return False
        self._tls_flows[key] = now
        self._tls_flows.move_to_end(key)
        return True

    def remember_target_ip(self, addr: str) -> None:
        """Record an IP seen serving a matched target domain (for PQ truncated ClientHellos)."""
        ip = addr.strip()
        if not ip:
            return
        now = time.monotonic()
        if ip in self._learned_ips:
            self._learned_ips[ip] = now
            self._learned_ips.move_to_end(ip)
            return
        self._learned_ips[ip] = now
        while len(self._learned_ips) > self._max_flows:
            self._learned_ips.popitem(last=False)

    def is_learned_target_ip(self, addr: str) -> bool:
        """Return True if ``addr`` recently served a matched target domain."""
        ip = addr.strip()
        ts = self._learned_ips.get(ip)
        if ts is None:
            return False
        if (time.monotonic() - ts) > 3600.0:
            self._learned_ips.pop(ip, None)
            return False
        return True

    def should_desync_non_tls(
        self,
        src_port: int,
        dst_addr: str,
        dst_port: int,
        *,
        max_packets: int = 2,
    ) -> bool:
        """Return True for the first ``max_packets`` payload packets on a non-TLS TCP flow."""
        if self.is_tls_flow(src_port, dst_addr, dst_port):
            return False
        key = (src_port, dst_addr, dst_port)
        now = time.monotonic()

        entry = self._flows.get(key)
        if entry is not None:
            count, ts = entry
            idle = now - ts
            if count >= max_packets:
                # Exhausted flows stay exhausted while active: refresh the timestamp on every
                # packet so long-lived MTProto sessions (keepalive pings) never re-arm the desync.
                if idle <= max(self._ttl_sec, self.EXHAUSTED_IDLE_SEC):
                    self._flows[key] = (count, now)
                    self._flows.move_to_end(key)
                    return False
                count = 0
            elif idle > self._ttl_sec:
                count = 0
            self._flows[key] = (count + 1, now)
            self._flows.move_to_end(key)
            return True

        self._flows[key] = (1, now)
        while len(self._flows) > self._max_flows:
            self._flows.popitem(last=False)
        return True

    def should_desync_udp(
        self,
        src_port: int,
        dst_addr: str,
        dst_port: int,
        *,
        max_packets: int = 2,
        idle_reset_sec: float = 60.0,
    ) -> bool:
        """Return True only for the first ``max_packets`` UDP handshake packets of an active flow.

        Once ``max_packets`` is reached, every subsequent packet refreshes the flow timestamp so
        active Discord voice calls and game matches never re-arm decoy injection mid-session.
        """
        key = (src_port, dst_addr, dst_port)
        now = time.monotonic()
        entry = self._udp_flows.get(key)
        if entry is not None:
            count, ts = entry
            idle = now - ts
            if count >= max_packets:
                if idle <= idle_reset_sec:
                    self._udp_flows[key] = (count, now)
                    self._udp_flows.move_to_end(key)
                    return False
                count = 0
            elif idle > idle_reset_sec:
                count = 0
            self._udp_flows[key] = (count + 1, now)
            self._udp_flows.move_to_end(key)
            return True

        self._udp_flows[key] = (1, now)
        while len(self._udp_flows) > self._max_flows:
            self._udp_flows.popitem(last=False)
        return True
