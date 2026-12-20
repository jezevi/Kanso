"""Auto-TTL estimator based on inbound TCP SYN-ACK TTL values (like zapret --dpi-desync-autottl)."""

from __future__ import annotations

from collections import OrderedDict
import threading
from typing import Any

from strategies.packet_utils import _parse_ip_l4_offset

_STANDARD_INITIAL_TTLS = (64, 128, 255)
_TCP_PROTOCOL = 6
_TCP_SYN_ACK_MASK = 0x12


def estimate_hop_distance(observed_ttl: int) -> int:
    """Infer hop count from an inbound packet's TTL assuming standard initial TTLs (64/128/255)."""
    ttl = max(1, min(255, int(observed_ttl)))
    for base in _STANDARD_INITIAL_TTLS:
        if ttl <= base:
            return max(1, base - ttl)
    return 1


class AutoTTLTracker:
    """Thread-safe cache mapping remote server IP -> inferred hop distance & decoy TTL."""

    def __init__(
        self,
        *,
        delta: int = 2,
        min_ttl: int = 2,
        max_ttl: int = 12,
        fallback_ttl: int = 4,
        max_entries: int = 4096,
    ) -> None:
        self.delta = max(1, int(delta))
        self.min_ttl = min_ttl
        self.max_ttl = max_ttl
        self.fallback_ttl = fallback_ttl
        self._max_entries = max(64, int(max_entries))
        self._hops_by_ip: OrderedDict[str, int] = OrderedDict()
        self._lock = threading.Lock()

    def clear(self) -> None:
        """Clear cached hop counts (used on wake from sleep or network switch)."""
        with self._lock:
            self._hops_by_ip.clear()

    def observe_inbound_syn_ack(self, packet: Any) -> int | None:
        """Record hop estimate if ``packet`` is an inbound TCP SYN-ACK. Returns decoy TTL or None."""
        if getattr(packet, "is_outbound", True) or getattr(packet, "tcp", None) is None:
            return None

        raw = bytes(packet.raw)
        try:
            ip_ver, l4_off = _parse_ip_l4_offset(
                raw, expected_protocol=_TCP_PROTOCOL, min_l4_len=20
            )
        except ValueError:
            return None

        if (raw[l4_off + 13] & _TCP_SYN_ACK_MASK) != _TCP_SYN_ACK_MASK:
            return None

        ttl = raw[8] if ip_ver == 4 else raw[7]

        src_addr = str(getattr(packet, "src_addr", "") or "")
        if not src_addr:
            return None

        hops = estimate_hop_distance(ttl)
        with self._lock:
            self._hops_by_ip[src_addr] = hops
            self._hops_by_ip.move_to_end(src_addr)
            while len(self._hops_by_ip) > self._max_entries:
                self._hops_by_ip.popitem(last=False)
        return self._compute_decoy_ttl(hops)

    def get_decoy_ttl(self, dst_addr: str) -> int:
        """Return calculated decoy TTL for ``dst_addr`` or ``fallback_ttl`` if unknown."""
        with self._lock:
            hops = self._hops_by_ip.get(str(dst_addr))
        if hops is None:
            return self.fallback_ttl
        return self._compute_decoy_ttl(hops)

    def _compute_decoy_ttl(self, hops: int) -> int:
        # Target slightly before server (hops - delta) so ISP DPI sees it but server does not
        candidate = hops - self.delta
        if candidate < self.min_ttl:
            candidate = max(self.min_ttl, hops - 1)
        return max(self.min_ttl, min(self.max_ttl, candidate))
