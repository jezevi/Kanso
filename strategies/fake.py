"""Fake packet builders and injection strategies (TLS, HTTP, QUIC, STUN/Discord UDP)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Callable

from strategies.packet_utils import (
    PacketLayout,
    build_tcp_packet,
    build_udp_packet,
    has_tcp_timestamp,
    parse_tcp_layout,
    parse_udp_layout,
)

VALID_FAKE_METHODS = frozenset({"bad_checksum", "bad_seq", "bad_ts", "low_ttl", "auto_ttl", "both"})
DEFAULT_BAD_ACK_OFFSET = -66_000
DEFAULT_BAD_TS_DELTA = -600_000


@dataclass(frozen=True)
class FakeResult:
    """Metadata describing the fake + real packet sequence sent."""

    fake_sni: str
    fake_method: str
    fake_payload_size: int
    real_payload_size: int
    fake_seq: int
    real_seq: int
    fake_ttl: int | None = None
    repeats: int = 1


@dataclass(frozen=True)
class UdpFakeResult:
    """Metadata describing fake UDP packets + real UDP packet sent."""

    kind: str
    repeats: int
    fake_payload_size: int
    real_payload_size: int


def patch_tls_client_hello(pattern: bytes, *, session_id: bytes = b"") -> bytes:
    """Randomize TLS Random bytes and optionally patch matching-length Session ID (``dupsid``)."""
    buf = bytearray(pattern)
    if len(buf) >= 43 and buf[0] == 0x16 and buf[5] == 0x01:
        buf[11:43] = os.urandom(32)
        if session_id and len(buf) > 44:
            sid_len = buf[43]
            if sid_len == len(session_id) and 44 + sid_len <= len(buf):
                buf[44 : 44 + sid_len] = session_id
    return bytes(buf)


def build_fake_client_hello(
    fake_sni: str,
    *,
    session_id: bytes = b"",
    target_len: int | None = None,
) -> bytes:
    """Construct a realistic TLS 1.3/1.2 ClientHello carrying ``fake_sni``.

    Optionally copies ``session_id`` (``dupsid``) and pads to ``target_len`` bytes via
    TLS Padding extension (``0x0015``).
    """
    sni_bytes = fake_sni.encode("ascii")
    if not sni_bytes or len(sni_bytes) > 255:
        raise ValueError(f"Invalid fake SNI length for {fake_sni!r}.")
    if len(session_id) > 32:
        session_id = session_id[:32]

    sni_entry = b"\x00" + len(sni_bytes).to_bytes(2, "big") + sni_bytes
    sni_list = len(sni_entry).to_bytes(2, "big") + sni_entry
    sni_extension = b"\x00\x00" + len(sni_list).to_bytes(2, "big") + sni_list

    # Realistic Chrome-like extensions (supported_groups, ec_point_formats, ALPN,
    # signature_algorithms, supported_versions, key_share x25519)
    ext_groups = b"\x00\x0a\x00\x08\x00\x06\x00\x1d\x00\x17\x00\x18"
    ext_ec_pts = b"\x00\x0b\x00\x02\x01\x00"
    ext_alpn = b"\x00\x10\x00\x0e\x00\x0c\x02h2\x08http/1.1"
    ext_sig_algs = b"\x00\x0d\x00\x10\x00\x0e\x04\x03\x08\x04\x04\x01\x05\x03\x08\x05\x05\x01\x02\x01"
    ext_versions = b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
    ext_key_share = b"\x00\x33\x00\x26\x00\x24\x00\x1d\x00\x20" + os.urandom(32)

    extensions = bytearray(
        sni_extension
        + ext_groups
        + ext_ec_pts
        + ext_alpn
        + ext_sig_algs
        + ext_versions
        + ext_key_share
    )

    client_version = b"\x03\x03"
    random_bytes = os.urandom(32)
    session_id_block = bytes([len(session_id)]) + session_id
    cipher_suites = (
        b"\x00\x12"
        b"\x13\x01\x13\x02\x13\x03"
        b"\xc0\x2b\xc0\x2f\xc0\x2c\xc0\x30\xcc\xa9\xcc\xa8"
    )
    compression_methods = b"\x01\x00"

    base_len = (
        5
        + 4
        + len(client_version)
        + len(random_bytes)
        + len(session_id_block)
        + len(cipher_suites)
        + len(compression_methods)
        + 2
        + len(extensions)
    )
    if target_len is not None and target_len >= base_len + 4:
        pad_len = target_len - (base_len + 4)
        extensions.extend(b"\x00\x15" + pad_len.to_bytes(2, "big") + (b"\x00" * pad_len))

    extensions_block = len(extensions).to_bytes(2, "big") + bytes(extensions)

    body = (
        client_version
        + random_bytes
        + session_id_block
        + cipher_suites
        + compression_methods
        + extensions_block
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def build_fake_http_request(host: str = "www.sferum.ru") -> bytes:
    """Construct a benign HTTP/1.1 GET request for HTTP DPI desync."""
    safe_host = host.replace("\r", "").replace("\n", "").strip() or "www.sferum.ru"
    return f"GET / HTTP/1.1\r\nHost: {safe_host}\r\nUser-Agent: Mozilla/5.0\r\n\r\n".encode("ascii")


def build_fake_quic_initial(size: int = 1200) -> bytes:
    """Construct a QUIC v1 Initial-shaped UDP packet of ``size`` bytes (>= 1200)."""
    pkt_size = max(1200, size)
    dcid = os.urandom(8)
    scid = os.urandom(8)
    header = bytearray(
        b"\xc0\x00\x00\x00\x01"
        + bytes([len(dcid)])
        + dcid
        + bytes([len(scid)])
        + scid
        + b"\x00"
    )
    rem_len = pkt_size - len(header) - 2
    header.extend((0x4000 | (rem_len & 0x3FFF)).to_bytes(2, "big"))
    header.extend(os.urandom(rem_len))
    return bytes(header[:pkt_size])


def build_fake_discord_udp() -> bytes:
    """Construct a decoy STUN Binding Request payload for Discord UDP desync."""
    return b"\x00\x01\x00\x00\x21\x12\xa4\x42" + os.urandom(12)


def send_fake_packet(
    win_divert: Any,
    packet: Any,
    *,
    fake_sni: str = "www.google.com",
    fake_method: str = "bad_seq",
    seq_offset: int = 10_000_000,
    ack_offset: int = DEFAULT_BAD_ACK_OFFSET,
    fake_ttl: int = 4,
    repeats: int = 1,
    session_id: bytes = b"",
    ip_id_zero: bool = False,
    fake_tls_pattern: bytes | None = None,
    fake_payload_override: bytes | None = None,
    layout: PacketLayout | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> FakeResult:
    """Build and send ``repeats`` decoy TCP packets without sending ``packet``."""
    if fake_method not in VALID_FAKE_METHODS:
        raise ValueError(
            f"Unsupported fake_method {fake_method!r}; expected one of {sorted(VALID_FAKE_METHODS)}."
        )

    raw_bytes = bytes(packet.raw)
    real_payload = bytes(packet.payload)
    pkt_layout = layout if layout is not None else parse_tcp_layout(raw_bytes, len(real_payload))
    orig_seq = int(packet.tcp.seq_num)
    orig_ack = int.from_bytes(raw_bytes[pkt_layout.l4_offset + 8 : pkt_layout.l4_offset + 12], "big")

    corrupt_checksum = fake_method in ("bad_checksum", "both")
    use_bad_ts = fake_method == "bad_ts" and has_tcp_timestamp(
        raw_bytes, pkt_layout.l4_offset, pkt_layout.header_len
    )
    # If bad_ts was requested on a connection without TCP timestamps, fall back to bad_seq
    # so we never transmit an un-fooled decoy that could corrupt the real TCP stream.
    use_bad_seq = fake_method in ("bad_seq", "both") or (fake_method == "bad_ts" and not use_bad_ts)
    eff_seq_offset = -10_000 if (fake_method == "bad_ts" and not use_bad_ts) else seq_offset
    eff_ack_offset = DEFAULT_BAD_ACK_OFFSET if (fake_method == "bad_ts" and not use_bad_ts) else ack_offset
    fake_seq = (orig_seq + eff_seq_offset) & 0xFFFFFFFF if use_bad_seq else orig_seq
    fake_ack = (orig_ack + eff_ack_offset) & 0xFFFFFFFF if (use_bad_seq and eff_ack_offset) else None
    applied_ttl = fake_ttl if fake_method in ("low_ttl", "auto_ttl") else None
    ts_delta = DEFAULT_BAD_TS_DELTA if use_bad_ts else 0

    repeat_count = max(1, int(repeats))
    last_fake_len = 0

    for idx in range(repeat_count):
        if fake_payload_override is not None:
            fake_payload = fake_payload_override
        elif fake_tls_pattern is not None:
            fake_payload = patch_tls_client_hello(fake_tls_pattern, session_id=session_id)
        else:
            fake_payload = build_fake_client_hello(fake_sni, session_id=session_id)

        last_fake_len = len(fake_payload)
        fake_packet = build_tcp_packet(
            packet,
            pkt_layout,
            fake_payload,
            fake_seq,
            ack_num=fake_ack,
            ip_id_delta=0 if ip_id_zero else idx,
            ip_id_zero=ip_id_zero,
            ttl=applied_ttl,
            tcp_ts_delta=ts_delta,
            corrupt_tcp_checksum=corrupt_checksum,
            recalculate_checksums=corrupt_checksum,
            packet_factory=packet_factory,
        )
        win_divert.send(fake_packet, recalculate_checksum=not corrupt_checksum)

    return FakeResult(
        fake_sni=fake_sni,
        fake_method=fake_method,
        fake_payload_size=last_fake_len,
        real_payload_size=len(real_payload),
        fake_seq=fake_seq,
        real_seq=orig_seq,
        fake_ttl=applied_ttl,
        repeats=repeat_count,
    )


def apply_fake_strategy(
    win_divert: Any,
    packet: Any,
    *,
    fake_sni: str = "www.google.com",
    fake_method: str = "bad_checksum",
    seq_offset: int = 10_000_000,
    ack_offset: int = DEFAULT_BAD_ACK_OFFSET,
    fake_ttl: int = 4,
    repeats: int = 1,
    session_id: bytes = b"",
    ip_id_zero: bool = False,
    fake_tls_pattern: bytes | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> FakeResult:
    """Send decoy TCP packets followed by the real packet."""
    result = send_fake_packet(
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
        packet_factory=packet_factory,
    )
    win_divert.send(packet, recalculate_checksum=True)
    return result


def apply_udp_fake_strategy(
    win_divert: Any,
    packet: Any,
    *,
    kind: str,
    repeats: int,
    ttl: int | None = None,
    fake_payload_pattern: bytes | None = None,
    alt_fake_payload_pattern: bytes | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> UdpFakeResult:
    """Send ``repeats`` decoy UDP packets (QUIC Initial, Discord Voice, or Game) then the real packet.

    IMPORTANT: Real ``.bin`` QUIC Initial patterns (such as ``ACTIVE_DISCORD_UDP.bin`` =
    ``steamcommunity.com`` and ``ACTIVE_GAME_UDP.bin`` = ``4pda.to``) MUST be transmitted
    byte-for-byte intact without mutating the DCID — in RFC 9001 the Initial packet is
    AEAD-encrypted using the DCID as HKDF salt, so altering the DCID breaks DPI SNI
    decryption of the whitelisted decoy domain.
    """
    real_payload = bytes(packet.payload)
    layout = parse_udp_layout(bytes(packet.raw), len(real_payload))
    repeat_count = max(1, int(repeats))
    last_fake_len = 0

    for idx in range(repeat_count):
        use_alt = (
            alt_fake_payload_pattern is not None
            and repeat_count >= 3
            and idx >= repeat_count - 2
        )
        if use_alt:
            fake_payload = alt_fake_payload_pattern
        elif fake_payload_pattern is not None:
            fake_payload = fake_payload_pattern
        else:
            fake_payload = build_fake_quic_initial() if kind == "quic" else build_fake_discord_udp()
        last_fake_len = len(fake_payload)
        fake_pkt = build_udp_packet(
            packet,
            layout,
            fake_payload,
            ip_id_delta=idx + 1,
            ttl=ttl,
            recalculate_checksums=False,
            packet_factory=packet_factory,
        )
        win_divert.send(fake_pkt, recalculate_checksum=True)

    win_divert.send(packet, recalculate_checksum=True)
    return UdpFakeResult(
        kind=kind,
        repeats=repeat_count,
        fake_payload_size=last_fake_len,
        real_payload_size=len(real_payload),
    )
