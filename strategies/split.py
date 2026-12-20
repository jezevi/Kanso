"""Strategy A: TCP segmentation (2-split or 3-segment MultiSplit with optional disorder)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from sniffer import SNIInfo
from strategies.packet_utils import build_tcp_packet, parse_tcp_layout

_MAX_TCP_SEGMENT_PAYLOAD = 1400


@dataclass(frozen=True)
class SplitResult:
    """Metadata describing the TCP split performed on a ClientHello packet."""

    split_pos: int
    segment_sizes: tuple[int, ...]
    segment_seqs: tuple[int, ...]
    split_applied: bool
    disordered: bool = False


def apply_split_strategy(
    win_divert: Any,
    packet: Any,
    sni_info: SNIInfo | None,
    *,
    split_offset_in_sni: int = 1,
    disorder: bool = False,
    multisplit: bool = False,
    ip_id_zero: bool = False,
    packet_factory: Callable[..., Any] | None = None,
) -> SplitResult:
    """Split a ClientHello TCP segment into 2 or 3 segments with valid in-window seqs.

    When ``multisplit=True`` (and ``sni_info`` is available), cuts at both byte 1 and inside
    SNI (``sni_offset + split_offset_in_sni``), capping every chunk <= 1300B for PPPoE/L2TP.
    When ``disorder=True``, segments are transmitted in reverse order.
    """
    payload = bytes(packet.payload)
    orig_seq = int(packet.tcp.seq_num)

    if len(payload) < 2:
        win_divert.send(packet, recalculate_checksum=True)
        return SplitResult(
            split_pos=0,
            segment_sizes=(len(payload),),
            segment_seqs=(orig_seq,),
            split_applied=False,
            disordered=False,
        )

    offset_in_sni = max(1, split_offset_in_sni)
    sni_split = (
        sni_info.sni_offset + offset_in_sni
        if sni_info is not None
        else max(1, len(payload) // 2)
    )
    if sni_split <= 0 or sni_split >= len(payload):
        sni_split = max(1, len(payload) // 2)

    cut_points: list[int] = []
    if multisplit and sni_split > 1:
        cut_points = [1, sni_split]
    else:
        cut_points = [sni_split]

    # Slice payload at cut_points, also ensuring no chunk exceeds _MAX_TCP_SEGMENT_PAYLOAD
    raw_chunks: list[tuple[int, bytes]] = []
    prev = 0
    for cut in [*cut_points, len(payload)]:
        while prev < cut:
            end = min(cut, prev + _MAX_TCP_SEGMENT_PAYLOAD)
            raw_chunks.append(((orig_seq + prev) & 0xFFFFFFFF, payload[prev:end]))
            prev = end

    layout = parse_tcp_layout(bytes(packet.raw), len(payload))
    built_packets = [
        build_tcp_packet(
            packet,
            layout,
            chunk_data,
            chunk_seq,
            ip_id_delta=0 if ip_id_zero else idx,
            ip_id_zero=ip_id_zero,
            clear_psh=(idx < len(raw_chunks) - 1),
            recalculate_checksums=False,
            packet_factory=packet_factory,
        )
        for idx, (chunk_seq, chunk_data) in enumerate(raw_chunks)
    ]

    ordered_indices = (
        list(reversed(range(len(built_packets))))
        if disorder
        else list(range(len(built_packets)))
    )
    for idx in ordered_indices:
        win_divert.send(built_packets[idx], recalculate_checksum=True)

    return SplitResult(
        split_pos=cut_points[0],
        segment_sizes=tuple(len(raw_chunks[i][1]) for i in ordered_indices),
        segment_seqs=tuple(raw_chunks[i][0] for i in ordered_indices),
        split_applied=True,
        disordered=disorder,
    )
