"""Zapret-style fake + multisplit + seqovl strategy (mirrors FAKE TLS AUTO ALT2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from strategies.fake import (
    DEFAULT_BAD_ACK_OFFSET,
    FakeResult,
    build_fake_client_hello,
    patch_tls_client_hello,
    send_fake_packet,
)
from strategies.packet_utils import build_tcp_packet, parse_tcp_layout

_MAX_TCP_SEGMENT_PAYLOAD = 1400


@dataclass(frozen=True)
class ZapretComboResult:
    """Metadata describing the fake burst + multisplit/seqovl segments sent."""

    fake_result: FakeResult
    split_pos: int
    seqovl: int
    segment_sizes: tuple[int, ...]
    segment_seqs: tuple[int, ...]


def _build_seqovl_prefix(
    seqovl: int,
    *,
    fake_sni: str,
    session_id: bytes,
    pattern: bytes | None,
    payload_override: bytes | None = None,
) -> bytes:
    """Return ``seqovl`` bytes of decoy pattern (repeating or padding if needed)."""
    if seqovl <= 0:
        return b""
    if payload_override:
        base = payload_override
    elif pattern:
        base = patch_tls_client_hello(pattern, session_id=session_id)
    else:
        base = build_fake_client_hello(
            fake_sni,
            session_id=session_id,
            target_len=max(seqovl, 120),
        )
    if len(base) >= seqovl:
        return base[:seqovl]
    reps = (seqovl // len(base)) + 1
    return (base * reps)[:seqovl]


def apply_zapret_combo_strategy(
    win_divert: Any,
    packet: Any,
    *,
    split_pos: int = 1,
    seqovl: int = 681,
    fake_sni: str = "www.google.com",
    fake_method: str = "bad_seq",
    seq_offset: int = 10_000_000,
    ack_offset: int = DEFAULT_BAD_ACK_OFFSET,
    fake_ttl: int = 4,
    repeats: int = 8,
    session_id: bytes = b"",
    ip_id_zero: bool = False,
    disorder: bool = False,
    fake_tls_pattern: bytes | None = None,
    seqovl_pattern: bytes | None = None,
    fake_payload_override: bytes | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> ZapretComboResult:
    """Send fake ClientHello repeats, then split the real payload with sequence overlap.

    Matches ``zapret`` ``multisplit`` + ``--dpi-desync-split-seqovl=681`` + ``split-pos=1``:
      1. Send ``repeats`` decoy packets with ``badseq`` (``seq + seq_offset``, ``ack + ack_offset``).
      2. Prepend ``seqovl`` decoy bytes to the FIRST split segment (``payload[:split_pos]``)
         with ``seq = orig_seq - seqovl`` so the server trims the overlap before ``RCV.NXT``
         and DPI inspects the decoy pattern as the start of the stream.
      3. Send ``payload[split_pos:]`` cleanly at ``orig_seq + split_pos``.
    """
    payload = bytes(packet.payload)
    orig_seq = int(packet.tcp.seq_num)
    layout = parse_tcp_layout(bytes(packet.raw), len(payload))

    fake_res = send_fake_packet(
        win_divert,
        packet,
        fake_sni=fake_sni,
        fake_method=fake_method,
        seq_offset=seq_offset,
        ack_offset=ack_offset,
        fake_ttl=fake_ttl,
        repeats=repeats,
        session_id=session_id,
        ip_id_zero=ip_id_zero,
        fake_tls_pattern=fake_tls_pattern,
        fake_payload_override=fake_payload_override,
        layout=layout,
        packet_factory=packet_factory,
    )

    if len(payload) < 2:
        win_divert.send(packet, recalculate_checksum=True)
        return ZapretComboResult(
            fake_result=fake_res,
            split_pos=0,
            seqovl=0,
            segment_sizes=(len(payload),),
            segment_seqs=(orig_seq,),
        )

    pos = max(1, min(split_pos, len(payload) - 1))

    chunk1 = payload[:pos]
    remaining = payload[pos:]

    effective_ovl = max(0, min(int(seqovl), _MAX_TCP_SEGMENT_PAYLOAD - pos))
    ovl_bytes = _build_seqovl_prefix(
        effective_ovl,
        fake_sni=fake_sni,
        session_id=session_id,
        pattern=seqovl_pattern or fake_tls_pattern,
        payload_override=fake_payload_override,
    )

    seg1_seq = (orig_seq - len(ovl_bytes)) & 0xFFFFFFFF
    seg1_data = ovl_bytes + chunk1
    seg1_pkt = build_tcp_packet(
        packet,
        layout,
        seg1_data,
        seg1_seq,
        ip_id_delta=0,
        ip_id_zero=ip_id_zero,
        clear_psh=True,
        recalculate_checksums=False,
        packet_factory=packet_factory,
    )

    tail_chunks: list[tuple[int, bytes]] = []
    cursor = 0
    while cursor < len(remaining):
        part = remaining[cursor : cursor + _MAX_TCP_SEGMENT_PAYLOAD]
        part_seq = (orig_seq + pos + cursor) & 0xFFFFFFFF
        tail_chunks.append((part_seq, part))
        cursor += len(part)

    tail_pkts = [
        build_tcp_packet(
            packet,
            layout,
            seg_data,
            seg_seq,
            ip_id_delta=0 if ip_id_zero else idx + 1,
            ip_id_zero=ip_id_zero,
            clear_psh=(idx < len(tail_chunks) - 1),
            recalculate_checksums=False,
            packet_factory=packet_factory,
        )
        for idx, (seg_seq, seg_data) in enumerate(tail_chunks)
    ]

    if disorder:
        for pkt in tail_pkts:
            win_divert.send(pkt, recalculate_checksum=True)
        win_divert.send(seg1_pkt, recalculate_checksum=True)
        sent_sizes = tuple(len(d) for _, d in tail_chunks) + (len(seg1_data),)
        sent_seqs = tuple(s for s, _ in tail_chunks) + (seg1_seq,)
    else:
        win_divert.send(seg1_pkt, recalculate_checksum=True)
        for pkt in tail_pkts:
            win_divert.send(pkt, recalculate_checksum=True)
        sent_sizes = (len(seg1_data),) + tuple(len(d) for _, d in tail_chunks)
        sent_seqs = (seg1_seq,) + tuple(s for s, _ in tail_chunks)

    return ZapretComboResult(
        fake_result=fake_res,
        split_pos=pos,
        seqovl=len(ovl_bytes),
        segment_sizes=sent_sizes,
        segment_seqs=sent_seqs,
    )
