"""Unit tests for fixnet_proto (including Zapret FAKE TLS AUTO ALT2 profile)."""

from __future__ import annotations

import json
import logging
import shutil
import sys
import tempfile
import types
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import MagicMock, patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import anticheat as app_anticheat  # noqa: E402
import autotune as app_autotune  # noqa: E402
import autottl as app_autottl  # noqa: E402
import diagnostics as app_diag  # noqa: E402
import engine as app_engine  # noqa: E402
import gui as app_gui  # noqa: E402
import main as app_main  # noqa: E402
import paths as app_paths  # noqa: E402
import tg_ws_bridge as app_tg_ws  # noqa: E402
import tray as app_tray  # noqa: E402
from sniffer import (  # noqa: E402
    DomainMatcher,
    FlowTracker,
    IpCidrMatcher,
    extract_http_host,
    extract_sni,
    is_discord_voice_or_stun,
    is_quic_initial,
    is_tls_client_hello,
    matches_target_domain,
    parse_client_hello,
)
from strategies.fake import (  # noqa: E402
    apply_fake_strategy,
    build_fake_client_hello,
    build_fake_quic_initial,
)
from strategies.split import apply_split_strategy  # noqa: E402
from strategies.zapret_combo import apply_zapret_combo_strategy  # noqa: E402


class FakeTcpHeader:
    """Minimal TCP header wrapper over raw bytes matching pydivert's interface."""

    def __init__(self, raw: bytearray, tcp_offset: int) -> None:
        self._raw = raw
        self._off = tcp_offset

    @property
    def src_port(self) -> int:
        return int.from_bytes(self._raw[self._off : self._off + 2], "big")

    @property
    def dst_port(self) -> int:
        return int.from_bytes(self._raw[self._off + 2 : self._off + 4], "big")

    @property
    def seq_num(self) -> int:
        return int.from_bytes(self._raw[self._off + 4 : self._off + 8], "big")

    @property
    def ack_num(self) -> int:
        return int.from_bytes(self._raw[self._off + 8 : self._off + 12], "big")

    @property
    def flags(self) -> int:
        return self._raw[self._off + 13]

    @property
    def cksum(self) -> int:
        return int.from_bytes(self._raw[self._off + 16 : self._off + 18], "big")


class FakeUdpHeader:
    """Minimal UDP header wrapper over raw bytes matching pydivert's interface."""

    def __init__(self, raw: bytearray, udp_offset: int) -> None:
        self._raw = raw
        self._off = udp_offset

    @property
    def src_port(self) -> int:
        return int.from_bytes(self._raw[self._off : self._off + 2], "big")

    @property
    def dst_port(self) -> int:
        return int.from_bytes(self._raw[self._off + 2 : self._off + 4], "big")

    @property
    def len(self) -> int:
        return int.from_bytes(self._raw[self._off + 4 : self._off + 6], "big")


class FakePacket:
    """Test double for pydivert.Packet backing real IPv4/IPv6 + TCP/UDP raw bytes."""

    def __init__(
        self,
        raw: bytes | bytearray,
        interface: tuple[int, int] = (1, 0),
        direction: int = 0,
        *,
        is_outbound: bool = True,
        process_id: int | None = None,
    ) -> None:
        self.raw = bytearray(raw)
        self.interface = interface
        self.direction = direction
        self.is_outbound = is_outbound
        if process_id is not None:
            self.process_id = process_id

        ip_ver = self.raw[0] >> 4
        if ip_ver == 4:
            self._l4_offset = (self.raw[0] & 0x0F) * 4
            proto = self.raw[9]
            self.src_addr = "192.168.1.65"
            self.dst_addr = "162.159.135.232"
        elif ip_ver == 6:
            self._l4_offset = 40
            proto = self.raw[6]
            self.src_addr = "2001:db8::1"
            self.dst_addr = "2606:4700::1"
        else:
            raise ValueError(f"Unsupported IP version {ip_ver}")

        self.tcp = None
        self.udp = None
        if proto == 6:
            l4_hdr_len = ((self.raw[self._l4_offset + 12] >> 4) & 0x0F) * 4
            self._header_len = self._l4_offset + l4_hdr_len
            self.tcp = FakeTcpHeader(self.raw, self._l4_offset)
            self.src_port = self.tcp.src_port
            self.dst_port = self.tcp.dst_port
        elif proto == 17:
            self._header_len = self._l4_offset + 8
            self.udp = FakeUdpHeader(self.raw, self._l4_offset)
            self.src_port = self.udp.src_port
            self.dst_port = self.udp.dst_port
        else:
            raise ValueError(f"Unsupported protocol {proto}")

    @property
    def payload(self) -> bytes:
        return bytes(self.raw[self._header_len :])

    def recalculate_checksums(self) -> int:
        if (self.raw[0] >> 4) == 4:
            self.raw[10:12] = b"\x12\x34"
        if self.tcp is not None:
            self.raw[self._l4_offset + 16 : self._l4_offset + 18] = b"\xab\xcd"
        elif self.udp is not None:
            self.raw[self._l4_offset + 6 : self._l4_offset + 8] = b"\xef\x01"
        return 2


def build_ipv4_tcp_packet(
    payload: bytes,
    *,
    src_port: int = 51234,
    dst_port: int = 443,
    seq_num: int = 1000,
    ip_id: int = 42,
    flags: int = 0x18,
    process_id: int | None = None,
) -> FakePacket:
    total_len = 20 + 20 + len(payload)
    ip_header = bytearray(
        [
            0x45,
            0x00,
            (total_len >> 8) & 0xFF,
            total_len & 0xFF,
            (ip_id >> 8) & 0xFF,
            ip_id & 0xFF,
            0x40,
            0x00,
            64,
            6,
            0x00,
            0x00,
            192,
            168,
            1,
            65,
            162,
            159,
            135,
            232,
        ]
    )
    tcp_header = bytearray(
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + seq_num.to_bytes(4, "big")
        + (5000).to_bytes(4, "big")
        + bytes([0x50, flags])
        + (65535).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
    )
    pkt = FakePacket(ip_header + tcp_header + payload, process_id=process_id)
    pkt.recalculate_checksums()
    return pkt


def build_ipv4_udp_packet(
    payload: bytes,
    *,
    src_port: int = 52000,
    dst_port: int = 443,
    ip_id: int = 77,
) -> FakePacket:
    total_len = 20 + 8 + len(payload)
    udp_len = 8 + len(payload)
    ip_header = bytearray(
        [
            0x45,
            0x00,
            (total_len >> 8) & 0xFF,
            total_len & 0xFF,
            (ip_id >> 8) & 0xFF,
            ip_id & 0xFF,
            0x40,
            0x00,
            64,
            17,
            0x00,
            0x00,
            192,
            168,
            1,
            65,
            142,
            250,
            74,
            14,
        ]
    )
    udp_header = bytearray(
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + udp_len.to_bytes(2, "big")
        + b"\x00\x00"
    )
    pkt = FakePacket(ip_header + udp_header + payload)
    pkt.recalculate_checksums()
    return pkt


def build_ipv6_tcp_packet(
    payload: bytes,
    *,
    src_port: int = 51234,
    dst_port: int = 443,
    seq_num: int = 2000,
    flags: int = 0x18,
) -> FakePacket:
    payload_len = 20 + len(payload)
    ip6_header = bytearray(
        b"\x60\x00\x00\x00"
        + payload_len.to_bytes(2, "big")
        + bytes([6, 64])
        + b"\x20\x01\x0d\xb8"
        + b"\x00" * 11
        + b"\x01"
        + b"\x26\x06\x47\x00"
        + b"\x00" * 11
        + b"\x01"
    )
    tcp_header = bytearray(
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + seq_num.to_bytes(4, "big")
        + (7000).to_bytes(4, "big")
        + bytes([0x50, flags])
        + (65535).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
    )
    pkt = FakePacket(ip6_header + tcp_header + payload)
    pkt.recalculate_checksums()
    return pkt


class MockWinDivert:
    def __init__(self) -> None:
        self.sent: list[tuple[FakePacket, bool]] = []

    def send(self, packet: FakePacket, recalculate_checksum: bool = True) -> None:
        self.sent.append((packet, recalculate_checksum))


class SnifferTests(unittest.TestCase):
    def test_extract_sni_and_session_id(self) -> None:
        sid = bytes(range(32))
        payload = build_fake_client_hello("discord.com", session_id=sid, target_len=681)
        self.assertEqual(len(payload), 681)
        self.assertTrue(is_tls_client_hello(payload))

        info = extract_sni(payload)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.hostname, "discord.com")
        self.assertEqual(info.session_id, sid)
        self.assertEqual(
            payload[info.sni_offset : info.sni_offset + info.sni_length],
            b"discord.com",
        )

    def test_http_quic_and_stun_detectors(self) -> None:
        self.assertEqual(
            extract_http_host(b"GET /watch?v=1 HTTP/1.1\r\nHost: www.youtube.com:80\r\n\r\n"),
            "www.youtube.com",
        )
        self.assertIsNone(extract_http_host(b"\x16\x03\x01\x00\x10"))

        self.assertTrue(is_quic_initial(build_fake_quic_initial()))
        self.assertFalse(is_quic_initial(b"\x40\x01\x02"))  # Short header

        stun_req = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"\xaa" * 12
        discord_disc = b"\x00\x01\x00\x46" + b"\x00" * 70
        self.assertTrue(is_discord_voice_or_stun(stun_req))
        self.assertTrue(is_discord_voice_or_stun(discord_disc))
        self.assertFalse(is_discord_voice_or_stun(b"\x80\x6f" + b"\x00" * 30))

    def test_domain_matching(self) -> None:
        patterns = ["discord.com", "*.discord.gg", "youtube.com"]
        self.assertTrue(matches_target_domain("discord.com", patterns))
        self.assertTrue(matches_target_domain("updates.discord.com", patterns))
        self.assertTrue(matches_target_domain("gateway.discord.gg", patterns))
        self.assertTrue(matches_target_domain("www.youtube.com", patterns))
        self.assertFalse(matches_target_domain("notdiscord.com", patterns))
        self.assertFalse(matches_target_domain("google.com", patterns))


class StrategyTests(unittest.TestCase):
    def test_split_strategy_ipv4_and_ipv6(self) -> None:
        payload = build_fake_client_hello("discord.com")
        sni_info = extract_sni(payload)
        assert sni_info is not None

        orig_pkt = build_ipv4_tcp_packet(payload, seq_num=10_000, ip_id=100)
        wd = MockWinDivert()
        res = apply_split_strategy(
            wd, orig_pkt, sni_info, split_offset_in_sni=1, packet_factory=FakePacket
        )
        self.assertTrue(res.split_applied)
        seg1, _ = wd.sent[0]
        seg2, _ = wd.sent[1]
        self.assertEqual(seg1.payload + seg2.payload, payload)
        self.assertEqual(seg1.tcp.seq_num, 10_000)
        self.assertEqual(seg2.tcp.seq_num, 10_000 + len(seg1.payload))

        pkt6 = build_ipv6_tcp_packet(payload, seq_num=0xFFFFFFFC)
        wd6 = MockWinDivert()
        apply_split_strategy(wd6, pkt6, sni_info, split_offset_in_sni=1, packet_factory=FakePacket)
        s6_1, _ = wd6.sent[0]
        s6_2, _ = wd6.sent[1]
        self.assertEqual(s6_1.payload + s6_2.payload, payload)
        self.assertEqual(s6_2.tcp.seq_num, (0xFFFFFFFC + len(s6_1.payload)) & 0xFFFFFFFF)

    def test_fake_strategy_bad_checksum_and_bad_seq(self) -> None:
        payload = build_fake_client_hello("discord.com")
        orig_pkt = build_ipv4_tcp_packet(payload, seq_num=42_000)
        wd = MockWinDivert()
        apply_fake_strategy(
            wd, orig_pkt, fake_sni="tracker.gg", fake_method="bad_checksum", packet_factory=FakePacket
        )
        fake_pkt, fake_recalc = wd.sent[0]
        self.assertFalse(fake_recalc)
        self.assertEqual(extract_sni(fake_pkt.payload).hostname, "tracker.gg")
        self.assertNotEqual(fake_pkt.tcp.cksum, 0xABCD)

    def test_zapret_combo_alt2_small_and_large_client_hello(self) -> None:
        sid = b"\x55" * 32
        small_hello = build_fake_client_hello("updates.discord.com", session_id=sid, target_len=175)
        pkt_small = build_ipv4_tcp_packet(small_hello, seq_num=1_000_000)
        wd_small = MockWinDivert()

        res = apply_zapret_combo_strategy(
            wd_small,
            pkt_small,
            split_pos=1,
            seqovl=681,
            fake_sni="www.google.com",
            fake_method="bad_seq",
            seq_offset=10_000_000,
            ack_offset=-66_000,
            repeats=8,
            session_id=sid,
            ip_id_zero=True,
            packet_factory=FakePacket,
        )

        # 8 fake packets + 2 real split packets (seg1=681+1=682B, seg2=174B)
        self.assertEqual(len(wd_small.sent), 10)
        for i in range(8):
            f_pkt, f_recalc = wd_small.sent[i]
            self.assertTrue(f_recalc)
            self.assertEqual(f_pkt.tcp.seq_num, 11_000_000)
            self.assertEqual(f_pkt.tcp.ack_num, (5000 - 66_000) & 0xFFFFFFFF)
            self.assertEqual(int.from_bytes(f_pkt.raw[4:6], "big"), 0)
            f_info = extract_sni(f_pkt.payload)
            self.assertEqual(f_info.hostname, "www.google.com")
            self.assertEqual(f_info.session_id, sid)

        seg1, _ = wd_small.sent[8]
        seg2, _ = wd_small.sent[9]
        self.assertEqual(seg1.tcp.seq_num, 1_000_000 - 681)
        self.assertEqual(len(seg1.payload), 681 + 1)
        self.assertEqual(seg2.tcp.seq_num, 1_000_000 + 1)
        self.assertEqual(len(seg2.payload), len(small_hello) - 1)
        # After trimming the 681-byte overlap on seg1, stream reassembles to exact original ClientHello
        self.assertEqual(seg1.payload[681:] + seg2.payload, small_hello)
        self.assertEqual(res.seqovl, 681)

        # Large post-quantum ClientHello (1388B) fits in seg1 (682B) + seg2 (1387B <= 1400B)
        large_hello = build_fake_client_hello(
            "gateway-us-east1-c.discord.gg", session_id=sid, target_len=1388
        )
        pkt_large = build_ipv4_tcp_packet(large_hello, seq_num=2_000_000)
        wd_large = MockWinDivert()
        res_large = apply_zapret_combo_strategy(
            wd_large,
            pkt_large,
            split_pos=1,
            seqovl=681,
            repeats=8,
            session_id=sid,
            packet_factory=FakePacket,
        )
        self.assertEqual(len(wd_large.sent), 10)
        self.assertTrue(all(size <= 1400 for size in res_large.segment_sizes))
        l_seg1, _ = wd_large.sent[8]
        l_tail = b"".join(pkt.payload for pkt, _ in wd_large.sent[9:])
        self.assertEqual(l_seg1.payload[681:] + l_tail, large_hello)

    def test_multisplit_three_segments_disorder_and_mtu_cap(self) -> None:
        payload = build_fake_client_hello("web.telegram.org")
        sni_info = extract_sni(payload)
        assert sni_info is not None

        orig_pkt = build_ipv4_tcp_packet(payload, seq_num=10_000, ip_id=100)
        wd = MockWinDivert()
        res = apply_split_strategy(
            wd,
            orig_pkt,
            sni_info,
            split_offset_in_sni=1,
            disorder=True,
            multisplit=True,
            packet_factory=FakePacket,
        )
        self.assertTrue(res.split_applied)
        self.assertTrue(res.disordered)
        self.assertEqual(len(wd.sent), 3)
        # Disorder sends segments in reverse order: seg3, seg2, seg1
        seg3, _ = wd.sent[0]
        seg2, _ = wd.sent[1]
        seg1, _ = wd.sent[2]
        self.assertEqual(seg1.tcp.seq_num, 10_000)
        self.assertEqual(len(seg1.payload), 1)
        self.assertEqual(seg2.tcp.seq_num, 10_001)
        self.assertEqual(seg3.tcp.seq_num, 10_001 + len(seg2.payload))
        self.assertEqual(seg1.payload + seg2.payload + seg3.payload, payload)

        # Large ClientHello (>1400B) splits safely <= 1400B per segment
        big_hello = build_fake_client_hello("www.youtube.com", target_len=1520)
        big_sni = extract_sni(big_hello)
        assert big_sni is not None
        wd_big = MockWinDivert()
        res_big = apply_split_strategy(
            wd_big,
            build_ipv4_tcp_packet(big_hello, seq_num=20_000),
            big_sni,
            split_offset_in_sni=1,
            disorder=False,
            multisplit=True,
            packet_factory=FakePacket,
        )
        self.assertTrue(all(size <= 1400 for size in res_big.segment_sizes))
        reassembled = b"".join(pkt.payload for pkt, _ in wd_big.sent)
        self.assertEqual(reassembled, big_hello)

    def test_truncated_client_hello_fallback(self) -> None:
        # Simulate Chrome 1800B PQ ClientHello truncated before reaching SNI extension
        # Put a 1200-byte dummy extension (0x0033) first, truncated at 600 bytes
        hello_header = (
            b"\x16\x03\x01\x05\xdc"  # TLS record len = 1500
            b"\x01\x00\x05\xd8"      # Handshake ClientHello len = 1496
            b"\x03\x03" + (b"\x11" * 32)
            + b"\x00"                # session_id len = 0
            + b"\x00\x02\x13\x01"    # cipher suites
            + b"\x01\x00"            # compression
            + b"\x05\xb0"            # extensions len
            + b"\x00\x33\x04\xb0"    # key_share extension (1200 bytes)
            + (b"\x22" * 600)        # truncated at TCP MSS before SNI!
        )
        parsed = parse_client_hello(hello_header)
        self.assertTrue(parsed.is_client_hello)
        self.assertTrue(parsed.truncated)
        self.assertIsNone(parsed.sni_info)

        cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        logger = logging.getLogger("test_truncated_ch")
        logger.handlers.clear()
        logger.setLevel(logging.INFO)
        tracker = app_main.ProcessTracker(cfg.target_processes)
        wd = MockWinDivert()

        pkt = build_ipv4_tcp_packet(hello_header, seq_num=333_333)
        action = app_main.handle_packet(
            wd, pkt, cfg, tracker, logger, packet_factory=FakePacket
        )
        self.assertEqual(action, "zapret_alt2")
        self.assertEqual(len(wd.sent), 10)


class MainFlowTests(unittest.TestCase):
    def test_load_config_and_validate_windivert_filter(self) -> None:
        import pydivert

        cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        self.assertEqual(cfg.strategy, "zapret_alt2")
        self.assertIn("telegram.org", cfg.target_domains)
        self.assertIn("telegram-cdn.org", cfg.target_domains)
        self.assertNotIn("store.steampowered.com", cfg.target_domains)
        self.assertNotIn("steamstatic.com", cfg.target_domains)
        self.assertIn("discord.com", cfg.target_domains)
        self.assertIn("youtube.com", cfg.target_domains)
        self.assertIn("instagram.com", cfg.target_domains)
        self.assertIn("x.com", cfg.target_domains)
        self.assertIn("viber.com", cfg.target_domains)
        self.assertIn("signal.org", cfg.target_domains)
        self.assertIn("soundcloud.com", cfg.target_domains)
        self.assertIn("speedtest.net", cfg.target_domains)
        self.assertIn("149.154.160.0/20", cfg.telegram_cidrs)
        self.assertEqual(cfg.quic_mode, "drop")
        self.assertTrue(cfg.multisplit)
        self.assertTrue(cfg.auto_tune_on_new_network)
        self.assertNotIn("tcp.Syn and tcp.Ack", app_main.build_windivert_filter(cfg))
        self.assertIn("tcp.Rst and tcp.PayloadLength == 0", app_main.build_windivert_filter(cfg))
        # Geo-blocked AI/streaming services must NOT be present
        self.assertNotIn("chatgpt.com", cfg.target_domains)
        self.assertNotIn("openai.com", cfg.target_domains)
        self.assertNotIn("gemini.google.com", cfg.target_domains)
        self.assertNotIn("spotify.com", cfg.target_domains)
        self.assertFalse(matches_target_domain("chatgpt.com", cfg.target_domains))
        self.assertFalse(matches_target_domain("gemini.google.com", cfg.target_domains))

        wd_filter = app_main.build_windivert_filter(cfg)
        ok, pos, msg = pydivert.WinDivert.check_filter(wd_filter)
        self.assertTrue(ok, f"Invalid WinDivert filter at {pos}: {msg} ({wd_filter})")

    def test_handle_tcp_and_udp_alt2_routing(self) -> None:
        cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        logger = logging.getLogger("test_alt2_flow")
        logger.handlers.clear()
        logger.setLevel(logging.INFO)

        tracker = app_main.ProcessTracker(cfg.target_processes)
        wd = MockWinDivert()

        # 1) Non-target domain -> untouched passthrough
        other_pkt = build_ipv4_tcp_packet(build_fake_client_hello("example.org"))
        self.assertEqual(
            app_main.handle_packet(wd, other_pkt, cfg, tracker, logger, packet_factory=FakePacket),
            "passthrough",
        )
        self.assertEqual(len(wd.sent), 1)
        self.assertFalse(wd.sent[0][1])

        # 2) YouTube ClientHello -> zapret_alt2 with ip_id_zero=True
        wd.sent.clear()
        yt_pkt = build_ipv4_tcp_packet(build_fake_client_hello("www.youtube.com"), ip_id=999)
        with self.assertLogs(logger, level="INFO") as cm:
            action = app_main.handle_packet(
                wd, yt_pkt, cfg, tracker, logger, packet_factory=FakePacket
            )
        self.assertEqual(action, "zapret_alt2")
        self.assertEqual(len(wd.sent), 10)
        self.assertTrue(any("ip_id_zero=True" in line and "www.youtube.com" in line for line in cm.output))

        # 3) QUIC Initial on UDP:443 -> quic_mode="fake" sends 11 fake + 1 real
        wd.sent.clear()
        quic_pkt = build_ipv4_udp_packet(build_fake_quic_initial(), dst_port=443)
        cfg_fake_quic = replace(cfg, quic_mode="fake")
        self.assertEqual(
            app_main.handle_packet(wd, quic_pkt, cfg_fake_quic, tracker, logger, packet_factory=FakePacket),
            "udp_quic",
        )
        self.assertEqual(len(wd.sent), 12)

        # 3b) Default quic_mode="drop" -> drops QUIC Initial so browser uses TCP
        wd.sent.clear()
        self.assertEqual(
            app_main.handle_packet(
                wd, quic_pkt, cfg, tracker, logger, packet_factory=FakePacket
            ),
            "udp_quic_dropped",
        )
        self.assertEqual(len(wd.sent), 0)

        # 4) Discord Voice STUN on UDP:50001 -> 6 fake STUN packets + 1 real
        wd.sent.clear()
        stun_pkt = build_ipv4_udp_packet(
            b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"\x11" * 12,
            dst_port=50001,
        )
        self.assertEqual(
            app_main.handle_packet(wd, stun_pkt, cfg, tracker, logger, packet_factory=FakePacket),
            "udp_discord_udp",
        )
        self.assertEqual(len(wd.sent), 7)

    def test_process_tracker_port_lookup_and_process_id(self) -> None:
        fake_proc = MagicMock()
        fake_proc.info = {"pid": 777, "name": "Discord.exe"}
        conn_discord = types.SimpleNamespace(pid=777, laddr=types.SimpleNamespace(port=55123))

        with (
            patch.object(app_main.psutil, "process_iter", return_value=[fake_proc]),
            patch.object(app_main.psutil, "net_connections", return_value=[conn_discord]),
        ):
            tracker = app_main.ProcessTracker(
                ("Discord.exe",), cache_ttl_sec=60.0, min_force_refresh_interval_sec=0.0
            )
            self.assertTrue(
                tracker.is_packet_from_target(
                    build_ipv4_tcp_packet(b"hello", src_port=55123), is_handshake=True
                )
            )
            self.assertFalse(
                tracker.is_packet_from_target(
                    build_ipv4_tcp_packet(b"hello", src_port=60123), is_handshake=True
                )
            )
            self.assertTrue(
                tracker.is_packet_from_target(
                    build_ipv4_tcp_packet(b"hello", src_port=9999, process_id=777)
                )
            )

    def test_real_pydivert_packet_zapret_combo(self) -> None:
        import pydivert

        sid = b"\x22" * 32
        payload = build_fake_client_hello("discord.com", session_id=sid, target_len=300)
        synth = build_ipv4_tcp_packet(payload, seq_num=77_777, ip_id=12)
        real_pkt = pydivert.Packet(
            raw=bytes(synth.raw),
            interface=(1, 0),
            direction=pydivert.Direction.OUTBOUND,
        )
        real_pkt.recalculate_checksums()

        wd = MockWinDivert()
        apply_zapret_combo_strategy(
            wd, real_pkt, split_pos=1, seqovl=681, repeats=8, session_id=sid
        )
        self.assertEqual(len(wd.sent), 10)
        seg1, _ = wd.sent[8]
        seg2, _ = wd.sent[9]
        self.assertIsInstance(seg1, pydivert.Packet)
        self.assertIsInstance(seg2, pydivert.Packet)
        self.assertEqual(bytes(seg1.payload)[681:] + bytes(seg2.payload), payload)

    def test_run_proxy_handles_error_and_keyboard_interrupt(self) -> None:
        cfg = replace(app_main.load_config(PROJECT_ROOT / "config.json"), log_file="")
        logger = logging.getLogger("test_errors")
        logger.handlers.clear()

        def failing_factory(_flt: str) -> object:
            raise OSError("Access denied")

        self.assertEqual(app_main.run_proxy(cfg, logger, divert_factory=failing_factory), 1)

        closed = {"flag": False}

        class InterruptingHandle:
            def __enter__(self) -> "InterruptingHandle":
                return self

            def __exit__(self, *_args: object) -> None:
                closed["flag"] = True

            def __iter__(self) -> "InterruptingHandle":
                return self

            def __next__(self) -> FakePacket:
                raise KeyboardInterrupt()

        self.assertEqual(
            app_main.run_proxy(cfg, logger, divert_factory=lambda _flt: InterruptingHandle()),
            0,
        )
        self.assertTrue(closed["flag"])

    def test_bypass_engine_and_desktop_bridge_lifecycle(self) -> None:
        self.assertTrue((PROJECT_ROOT / "ui" / "index.html").is_file())
        self.assertTrue((PROJECT_ROOT / "Kanso.pyw").is_file())
        self.assertTrue((PROJECT_ROOT / "Kanso.vbs").is_file())

        matcher = DomainMatcher(["^discord.com", "youtube.com"])
        self.assertTrue(matcher.matches("discord.com"))
        self.assertFalse(matcher.matches("sub.discord.com"))
        self.assertTrue(matcher.matches("www.youtube.com"))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)

            sent_packets: list[FakePacket] = []
            yielded = {"done": False}

            class FakeHandle:
                def __enter__(self) -> "FakeHandle":
                    return self

                def __exit__(self, *_args: object) -> None:
                    return None

                def recv(self, timeout: float | None = None) -> FakePacket:
                    if not yielded["done"]:
                        yielded["done"] = True
                        return build_ipv4_tcp_packet(build_fake_client_hello("discord.com"))
                    raise TimeoutError()

                def send(self, pkt: FakePacket, recalculate_checksum: bool = True) -> None:
                    sent_packets.append(pkt)

            eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda _flt: FakeHandle())
            bridge = app_gui.DesktopBridge(eng)

            st0 = bridge.get_state()
            self.assertFalse(st0["running"])
            self.assertEqual(st0["strategy"], "zapret_alt2")

            st1 = bridge.start()
            self.assertTrue(st1["running"])
            # Wait briefly for fake packet to be processed
            import time

            for _ in range(20):
                if eng.get_state()["stats"]["tls"] >= 1:
                    break
                time.sleep(0.02)

            st_active = bridge.get_state()
            self.assertGreaterEqual(st_active["stats"]["tls"], 1)
            self.assertGreaterEqual(len(sent_packets), 10)

            # Update services & strategy while running triggers clean hot-restart
            st_upd = bridge.set_services(
                {
                    "telegram": True,
                    "discord": True,
                    "youtube": False,
                    "meta_x": True,
                    "popular": True,
                    "rf_registry": False,
                }
            )
            self.assertTrue(st_upd["running"])
            saved = json.loads(tmp_cfg.read_text(encoding="utf-8"))
            self.assertIn("telegram.org", saved["target_domains"])
            self.assertIn("instagram.com", saved["target_domains"])
            self.assertIn("speedtest.net", saved["target_domains"])
            self.assertNotIn("youtube.com", saved["target_domains"])
            self.assertNotIn("chatgpt.com", saved["target_domains"])

            st_stopped = bridge.stop()
            self.assertFalse(st_stopped["running"])

    def test_autottl_estimator_and_filter_validation(self) -> None:
        import pydivert

        self.assertEqual(app_autottl.estimate_hop_distance(54), 10)  # 64 - 54
        self.assertEqual(app_autottl.estimate_hop_distance(118), 10)  # 128 - 118

        tracker = app_autottl.AutoTTLTracker(delta=3, min_ttl=2, max_ttl=12, fallback_ttl=4)
        self.assertEqual(tracker.get_decoy_ttl("162.159.135.232"), 4)

        syn_ack = build_ipv4_tcp_packet(b"", src_port=443, dst_port=55555, flags=0x12)
        syn_ack.is_outbound = False
        syn_ack.src_addr = "162.159.135.232"
        syn_ack.raw[8] = 56  # 64 - 56 = 8 hops -> decoy TTL = 8 - 3 = 5
        self.assertEqual(tracker.observe_inbound_syn_ack(syn_ack), 5)
        self.assertEqual(tracker.get_decoy_ttl("162.159.135.232"), 5)

        cfg = replace(
            app_main.load_config(PROJECT_ROOT / "config.json"),
            strategy="fake_split",
            fake_method="auto_ttl",
        )
        wd_filter = app_main.build_windivert_filter(cfg)
        self.assertIn("inbound and tcp", wd_filter)
        self.assertIn("tcp.Syn and tcp.Ack", wd_filter)
        ok, pos, msg = pydivert.WinDivert.check_filter(wd_filter)
        self.assertTrue(ok, f"Invalid auto_ttl filter at {pos}: {msg} ({wd_filter})")

    def test_autotune_selects_working_candidate_and_persists(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)

            class DummyDivert:
                def __init__(self, _flt: str) -> None:
                    pass

                def __enter__(self) -> "DummyDivert":
                    return self

                def __exit__(self, *_args: object) -> None:
                    return None

                def recv(self, timeout: float | None = None) -> FakePacket:
                    raise TimeoutError()

                def send(self, pkt: FakePacket, recalculate_checksum: bool = True) -> None:
                    return None

            probe_calls = {"count": 0}

            def fake_probe(host: str, port: int, timeout: float) -> tuple[bool, float]:
                # Fail first 3 candidates (6 calls: ALT2, ALT11, MultiSplit), succeed on 4th (Fake + Split Auto-TTL-2)
                probe_calls["count"] += 1
                if probe_calls["count"] <= 6:
                    return False, 200.0
                return True, 35.0

            with patch.object(app_autotune, "get_network_key", return_value="gw:192.168.0.1"):
                res = app_autotune.run_autotune(
                    tmp_cfg,
                    probe_hosts=("discord.com", "www.youtube.com"),
                    probe_fn=fake_probe,
                    divert_factory=lambda flt: DummyDivert(flt),
                )
            self.assertTrue(res.success)
            self.assertEqual(res.selected_name, "Fake + Split (Auto-TTL-2 + Disorder)")
            saved = json.loads(tmp_cfg.read_text(encoding="utf-8"))
            self.assertEqual(saved["strategy"], "fake_split")
            self.assertEqual(saved["fake"]["fake_method"], "auto_ttl")
            prof_file = Path(tmpdir) / "network_profiles.json"
            self.assertTrue(prof_file.is_file())
            self.assertEqual(
                json.loads(prof_file.read_text(encoding="utf-8"))["gw:192.168.0.1"]["strategy"],
                "fake_split",
            )

            # Strict tie-breaker: if Candidate 1 passes 1/2 (500ms) and later candidates also
            # pass at most 1/2 (10ms), Candidate 1 (ALT2) MUST NOT be overwritten.
            tie_calls = {"count": 0}

            def tie_probe(host: str, port: int, timeout: float) -> tuple[bool, float]:
                tie_calls["count"] += 1
                is_first = host == "discord.com"
                ms = 500.0 if tie_calls["count"] <= 2 else 10.0
                return is_first, ms

            res_tie = app_autotune.run_autotune(
                tmp_cfg,
                probe_hosts=("discord.com", "www.youtube.com"),
                probe_fn=tie_probe,
                divert_factory=lambda flt: DummyDivert(flt),
            )
            self.assertTrue(res_tie.success)
            self.assertEqual(res_tie.selected_name, "ALT2 (bad_seq + seqovl=681)")

    def test_frozen_paths_seed_config_and_lists(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            app_dir = root / "app"
            bundle_dir = root / "bundle"
            app_dir.mkdir()
            (bundle_dir / "ui").mkdir(parents=True)
            (bundle_dir / "lists").mkdir(parents=True)
            (bundle_dir / "bin").mkdir(parents=True)

            (bundle_dir / "ui" / "index.html").write_text("<html></html>", encoding="utf-8")
            (bundle_dir / "lists" / "rf_official_blocked.txt").write_text("viber.com\n", encoding="utf-8")
            shutil.copyfile(PROJECT_ROOT / "config.json", bundle_dir / "config.json")

            fake_exe = app_dir / "OpenGate.exe"
            fake_exe.write_bytes(b"")

            with (
                patch.object(sys, "frozen", True, create=True),
                patch.object(sys, "_MEIPASS", str(bundle_dir), create=True),
                patch.object(sys, "executable", str(fake_exe)),
            ):
                cfg = app_paths.ensure_writable_config()
                self.assertEqual(cfg, app_dir / "config.json")
                self.assertTrue(cfg.is_file())
                self.assertEqual(app_paths.get_ui_index(), bundle_dir / "ui" / "index.html")
                lists_dir = app_paths.get_lists_dir()
                self.assertTrue((lists_dir / "rf_official_blocked.txt").is_file())
                self.assertEqual(app_paths.get_bin_dirs()[0], app_dir / "bin")
                self.assertEqual(app_paths.get_bin_dirs()[1], bundle_dir / "bin")

    def test_telegram_dc_mtproto_and_stun_bypass(self) -> None:
        cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        logger = logging.getLogger("test_telegram")
        logger.handlers.clear()
        tracker = app_main.ProcessTracker(cfg.target_processes)
        tg_matcher = IpCidrMatcher(cfg.telegram_cidrs)
        flow_tracker = FlowTracker()

        self.assertTrue(tg_matcher.matches("149.154.167.50"))
        self.assertTrue(tg_matcher.matches("91.108.56.100"))
        self.assertTrue(tg_matcher.matches("95.161.76.100"))
        self.assertFalse(tg_matcher.matches("8.8.8.8"))

        wd = MockWinDivert()
        # Obfuscated MTProto handshake (non-TLS, non-HTTP) to Telegram DC IP
        mtproto_payload = b"\xef" + (b"\x44" * 63)
        for idx in range(3):
            pkt = build_ipv4_tcp_packet(
                mtproto_payload, src_port=59001, dst_port=443, seq_num=1000 + idx * 64
            )
            pkt.dst_addr = "149.154.167.50"
            action = app_main.handle_packet(
                wd,
                pkt,
                cfg,
                tracker,
                logger,
                telegram_ip_matcher=tg_matcher,
                flow_tracker=flow_tracker,
                packet_factory=FakePacket,
            )
            # Only first 2 payload packets of the flow are desynced; 3rd passes untouched
            self.assertEqual(action, "zapret_alt2" if idx < 2 else "passthrough")

        # Telegram UDP STUN call packet on arbitrary port to Telegram DC IP
        wd.sent.clear()
        tg_stun = build_ipv4_udp_packet(
            b"\x00\x01\x00\x00\x21\x12\xa4\x42" + b"\x99" * 12,
            dst_port=1400,
        )
        tg_stun.dst_addr = "149.154.167.50"
        udp_action = app_main.handle_packet(
            wd,
            tg_stun,
            cfg,
            tracker,
            logger,
            telegram_ip_matcher=tg_matcher,
            packet_factory=FakePacket,
        )
        self.assertEqual(udp_action, "udp_discord_udp")
        self.assertEqual(len(wd.sent), 7)

    def test_truncated_client_hello_multisplit_and_fake_split(self) -> None:
        base_cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        logger = logging.getLogger("test_truncated_ch")
        logger.handlers.clear()
        tracker = app_main.ProcessTracker(base_cfg.target_processes)

        # Build a valid ClientHello header and truncate before SNI so extract_sni() is None
        full_hello = build_fake_client_hello("web.telegram.org")
        truncated_payload = full_hello[:24]
        self.assertTrue(parse_client_hello(truncated_payload).is_client_hello)
        self.assertIsNone(extract_sni(truncated_payload))

        for strat in ("multisplit", "fake_split"):
            cfg = replace(base_cfg, strategy=strat, apply_to_truncated_client_hello=True)
            wd = MockWinDivert()
            pkt = build_ipv4_tcp_packet(truncated_payload, seq_num=77_000, dst_port=443)
            action = app_main.handle_packet(
                wd, pkt, cfg, tracker, logger, packet_factory=FakePacket
            )
            self.assertEqual(action, strat)
            self.assertGreaterEqual(len(wd.sent), 2)

        # Steam process packets must pass untouched even on <truncated-clienthello>
        fake_steam = MagicMock()
        fake_steam.info = {"pid": 888, "name": "steamwebhelper.exe"}
        conn_steam = types.SimpleNamespace(pid=888, laddr=types.SimpleNamespace(port=61234))
        with (
            patch.object(app_main.psutil, "process_iter", return_value=[fake_steam]),
            patch.object(app_main.psutil, "net_connections", return_value=[conn_steam]),
        ):
            excl = app_main.ProcessTracker(("steam.exe", "steamwebhelper.exe"), min_force_refresh_interval_sec=0.0)
            wd_s = MockWinDivert()
            pkt_s = build_ipv4_tcp_packet(truncated_payload, src_port=61234, dst_port=443)
            act_s = app_main.handle_packet(
                wd_s, pkt_s, base_cfg, tracker, logger, excluded_tracker=excl, packet_factory=FakePacket
            )
            self.assertEqual(act_s, "passthrough")
            self.assertEqual(len(wd_s.sent), 1)

        # Unrelated CDN IPs (e.g. Steam 62.115.252.177) must NOT trigger <truncated-clienthello>,
        # whereas dynamically learned target IPs (e.g. GGC 212.188.37.13 after googlevideo SNI) must.
        ft = FlowTracker()
        wd_cdn = MockWinDivert()
        pkt_steam_cdn = build_ipv4_tcp_packet(truncated_payload, src_port=61235, dst_port=443)
        pkt_steam_cdn.dst_addr = "62.115.252.177"
        self.assertEqual(
            app_main.handle_packet(
                wd_cdn, pkt_steam_cdn, base_cfg, tracker, logger, flow_tracker=ft, packet_factory=FakePacket
            ),
            "passthrough",
        )
        ggc_sni_pkt = build_ipv4_tcp_packet(
            build_fake_client_hello("rr2---sn-jvhnu5g-c35d.googlevideo.com"), src_port=61236, dst_port=443
        )
        ggc_sni_pkt.dst_addr = "212.188.37.13"
        self.assertEqual(
            app_main.handle_packet(
                MockWinDivert(), ggc_sni_pkt, base_cfg, tracker, logger, flow_tracker=ft, packet_factory=FakePacket
            ),
            "zapret_alt2",
        )
        wd_ggc = MockWinDivert()
        pkt_ggc_trunc = build_ipv4_tcp_packet(truncated_payload, src_port=61237, dst_port=443)
        pkt_ggc_trunc.dst_addr = "212.188.37.13"
        self.assertEqual(
            app_main.handle_packet(
                wd_ggc, pkt_ggc_trunc, base_cfg, tracker, logger, flow_tracker=ft, packet_factory=FakePacket
            ),
            "zapret_alt2",
        )

    def test_network_profile_apply_and_bridge_quic_drop(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)

            # Save a network profile and verify apply_saved_network_profile restores it
            cand = app_autotune.CandidateProfile(
                name="MultiSplit Disorder",
                strategy="multisplit",
                patch={
                    "split": {"split_offset_in_sni": 1, "disorder": True, "multisplit": True},
                    "udp": {"quic_mode": "drop"},
                },
            )
            with patch.object(app_autotune, "get_network_key", return_value="gw:192.168.0.1"):
                app_autotune.save_network_profile(Path(tmpdir), cand)
                applied = app_autotune.apply_saved_network_profile(tmp_cfg)
            self.assertEqual(applied, "MultiSplit Disorder")
            raw_after = json.loads(tmp_cfg.read_text(encoding="utf-8"))
            self.assertEqual(raw_after["strategy"], "multisplit")

            # Bridge set_quic_drop toggles config.json udp.quic_mode between drop and fake
            eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
            bridge = app_gui.DesktopBridge(eng)
            st1 = bridge.set_quic_drop(False)
            self.assertFalse(st1["quic_drop"])
            self.assertEqual(json.loads(tmp_cfg.read_text(encoding="utf-8"))["udp"]["quic_mode"], "fake")
            st2 = bridge.set_quic_drop(True)
            self.assertTrue(st2["quic_drop"])
            self.assertEqual(json.loads(tmp_cfg.read_text(encoding="utf-8"))["udp"]["quic_mode"], "drop")
            self.assertFalse(matches_target_domain("store.steampowered.com", app_main.load_config(tmp_cfg).target_domains))
            self.assertTrue(matches_target_domain("web.telegram.org", app_main.load_config(tmp_cfg).target_domains))

            tg_st = eng.open_telegram_proxy(launch_uri=False)
            try:
                self.assertTrue(tg_st["tg_proxy"]["enabled"])
                self.assertGreater(tg_st["tg_proxy"]["port"], 0)
            finally:
                eng.stop()

    def test_telegram_ws_bridge_socks5_and_obfuscated2_relay(self) -> None:
        import os
        import queue
        import socket
        import struct
        import threading

        class _MemSocket:
            def __init__(self, rx: queue.Queue[bytes | None], tx: queue.Queue[bytes | None]) -> None:
                self._rx = rx
                self._tx = tx
                self._buf = bytearray()
                self._closed = False

            def settimeout(self, _t: float | None) -> None:
                return None

            def sendall(self, data: bytes) -> None:
                if self._closed:
                    raise OSError("closed")
                self._tx.put(bytes(data))

            def recv(self, n: int) -> bytes:
                while not self._buf:
                    item = self._rx.get(timeout=5.0)
                    if item is None:
                        return b""
                    self._buf.extend(item)
                out = bytes(self._buf[:n])
                del self._buf[:n]
                return out

            def shutdown(self, _how: int) -> None:
                self._tx.put(None)

            def close(self) -> None:
                if not self._closed:
                    self._closed = True
                    self._tx.put(None)

        def _mem_pair() -> tuple[_MemSocket, _MemSocket]:
            q1: queue.Queue[bytes | None] = queue.Queue()
            q2: queue.Queue[bytes | None] = queue.Queue()
            return _MemSocket(q1, q2), _MemSocket(q2, q1)

        # 1) Verify AES-256-CTR obfuscated2 DC extraction (normal DC2 and media DC4)
        for raw_dc_val, expected in ((2, (2, False)), (-10004, (4, True))):
            seed = bytearray(os.urandom(64))
            plain_tail = b"\xee\xee\xee\xee" + struct.pack("<h", raw_dc_val) + b"\x00\x00"
            key = bytes(seed[8:40])
            iv = bytes(seed[40:56])
            enc_seed = app_tg_ws.aes256_ctr_xor_windows(key, iv, bytes(seed[:56]) + plain_tail)
            assert enc_seed is not None
            crafted = bytes(seed[:56]) + enc_seed[56:64]
            self.assertEqual(app_tg_ws.extract_obfuscated2_dc(crafted), expected)

        self.assertIsNone(app_tg_ws.extract_obfuscated2_dc(b"GET / HTTP/1.1\r\n" + b"A" * 50))
        self.assertEqual(app_tg_ws.ip_to_telegram_dc("149.154.175.53"), 1)
        self.assertEqual(app_tg_ws.ip_to_telegram_dc("95.161.76.100"), 2)
        self.assertEqual(app_tg_ws.ip_to_telegram_dc("91.108.56.100"), 5)
        self.assertIn("kws2.web.telegram.org", app_tg_ws.candidate_ws_hosts(2))
        self.assertEqual(app_tg_ws.candidate_ws_hosts(4, is_media=True)[0], "kws4-1.web.telegram.org")

        # 2) Full SOCKS5 + RFC-6455 binary WebSocket frame framing roundtrip over in-memory sockets
        ws_client_sock, ws_server_sock = _mem_pair()
        seen_dc: list[tuple[int, bool]] = []

        def _ws_echo_server() -> None:
            # Read 1 masked client binary frame, unmask it, echo back unmasked binary frame (+ PING first)
            h = ws_server_sock.recv(2)
            ln = h[1] & 0x7F
            mask = b""
            while len(mask) < 4:
                mask += ws_server_sock.recv(4 - len(mask))
            payload = bytearray()
            while len(payload) < ln:
                payload.extend(ws_server_sock.recv(ln - len(payload)))
            plain = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            ws_server_sock.sendall(b"\x89\x02hi")  # server PING -> WebSocketClient responds PONG
            ws_server_sock.sendall(bytes([0x82, len(plain)]) + plain)
            ws_server_sock.close()

        ws_srv_th = threading.Thread(target=_ws_echo_server, daemon=True)
        ws_srv_th.start()

        def _local_ws_connector(dc_id: int, is_media: bool) -> app_tg_ws.WebSocketClient:
            seen_dc.append((dc_id, is_media))
            return app_tg_ws.WebSocketClient(ws_client_sock)  # type: ignore[arg-type]

        cli_sock, srv_sock = _mem_pair()
        bridge = app_tg_ws.TelegramWsBridge(port=0, ws_connector=_local_ws_connector)
        handler_th = threading.Thread(target=bridge._handle_client, args=(srv_sock,), daemon=True)
        handler_th.start()

        seed = bytearray(os.urandom(64))
        plain_tail = b"\xee\xee\xee\xee" + struct.pack("<h", 2) + b"\x00\x00"
        enc_seed = app_tg_ws.aes256_ctr_xor_windows(
            bytes(seed[8:40]), bytes(seed[40:56]), bytes(seed[:56]) + plain_tail
        )
        assert enc_seed is not None
        init_pkt = bytes(seed[:56]) + enc_seed[56:64]

        cli_sock.sendall(b"\x05\x01\x00")
        self.assertEqual(cli_sock.recv(2), b"\x05\x00")
        cli_sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("149.154.167.51") + struct.pack("!H", 443))
        self.assertEqual(cli_sock.recv(10)[:2], b"\x05\x00")
        cli_sock.sendall(init_pkt)

        echoed = b""
        while len(echoed) < 64:
            chunk = cli_sock.recv(64 - len(echoed))
            if not chunk:
                break
            echoed += chunk
        cli_sock.close()
        handler_th.join(timeout=2.0)
        ws_srv_th.join(timeout=2.0)

        self.assertEqual(echoed, init_pkt)
        self.assertEqual(seen_dc, [(2, False)])
        self.assertEqual(bridge.stats()["ws_relayed"], 1)

        # Verify trailing bytes from HTTP 101 handshake buffer are preserved in WebSocketClient
        dummy_rx, _ = _mem_pair()
        ws_prefetched = app_tg_ws.WebSocketClient(dummy_rx, initial_rx=b"\x82\x02hi")  # type: ignore[arg-type]
        self.assertEqual(ws_prefetched.recv_binary(), b"hi")

        # Verify _connect_ipv4_first prioritizes fallback gateway IP ahead of DNS records
        attempted_ips: list[str] = []

        class _MockSock:
            def settimeout(self, _t: float | None) -> None:
                return None

            def setsockopt(self, *_args: object) -> None:
                return None

            def connect(self, sa: tuple[object, ...]) -> None:
                attempted_ips.append(str(sa[0]))
                if sa[0] == "149.154.167.220":
                    return None
                raise TimeoutError("blocked")

            def close(self) -> None:
                return None

        with (
            patch.object(app_tg_ws.socket, "socket", return_value=_MockSock()),
            patch.object(
                app_tg_ws.socket,
                "getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("149.154.167.50", 443))],
            ),
        ):
            app_tg_ws._connect_ipv4_first(
                "kws2-1.web.telegram.org",
                443,
                fallback_ip=("149.154.167.220", "149.154.175.205"),
            )
        self.assertEqual(attempted_ips[0], "149.154.167.220")

    def test_tg_ws_bridge_reports_all_failed_ips_and_worker_fallback(self) -> None:
        import os
        import socket

        skip_ips: set[str] = set()

        class _AlwaysTimeoutSock:
            def settimeout(self, _t: float | None) -> None:
                return None

            def setsockopt(self, *_args: object) -> None:
                return None

            def connect(self, _sa: tuple[object, ...]) -> None:
                raise TimeoutError("timed out")

            def close(self) -> None:
                return None

        with (
            patch.object(app_tg_ws.socket, "socket", return_value=_AlwaysTimeoutSock()),
            patch.object(
                app_tg_ws.socket,
                "getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("149.154.167.99", 443))],
            ),
        ):
            with self.assertRaises(OSError) as ctx:
                app_tg_ws._connect_ipv4_first(
                    "kws2-1.web.telegram.org",
                    443,
                    timeout=0.5,
                    fallback_ip=("149.154.167.220", "149.154.175.205"),
                    skip_ips=skip_ips,
                )
        msg = str(ctx.exception)
        self.assertIn("149.154.167.220:443=", msg)
        self.assertIn("149.154.175.205:443=", msg)
        self.assertIn("149.154.167.99:443=", msg)
        self.assertEqual(skip_ips, {"149.154.167.220", "149.154.175.205", "149.154.167.99"})

        self.assertEqual(app_tg_ws._normalize_worker_host("https://my-relay.workers.dev/path"), "my-relay.workers.dev")
        sys_info = app_tg_ws.inspect_windows_system_proxy()
        self.assertIn("enabled", sys_info)

        # Verify _connect_ws uses worker host path /<ws_host>/apiws when direct WSS fails
        worker_calls: list[tuple[str, str]] = []
        sentinel_ws = object()

        def _fake_ws_connect(host: str, **kwargs: object) -> object:
            worker_calls.append((host, str(kwargs.get("path", "/apiws"))))
            if host == "relay.example.workers.dev":
                return sentinel_ws
            raise ConnectionError("blocked")

        bridge = app_tg_ws.TelegramWsBridge(port=0)
        with (
            patch.dict(os.environ, {"OPENGATE_TG_WORKER": "wss://relay.example.workers.dev"}),
            patch.object(app_tg_ws.WebSocketClient, "connect", side_effect=_fake_ws_connect),
        ):
            res = bridge._connect_ws(2, is_media=False)
        self.assertIs(res, sentinel_ws)
        self.assertEqual(worker_calls[-1], ("relay.example.workers.dev", "/kws2-1.web.telegram.org/apiws"))

    def test_anticheat_detection_and_bridge_auto_pause_toggle(self) -> None:
        strict, advisory = app_anticheat.detect_active_anticheats(
            ["explorer.exe", "vgc.exe", "FACEITService.exe", "BEService.exe", "cs2.exe"]
        )
        self.assertEqual(strict, ["FACEIT AC", "Riot Vanguard"])
        self.assertEqual(advisory, ["BattlEye"])

        strict_clean, adv_clean = app_anticheat.detect_active_anticheats(
            ["explorer.exe", "cs2.exe", "steam.exe", "Discord.exe"]
        )
        self.assertEqual(strict_clean, [])
        self.assertEqual(adv_clean, [])

        # Snapshot on live sandbox returns lowercase names without crashing or opening protected handles
        snap = app_anticheat.snapshot_process_names()
        self.assertIsInstance(snap, set)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)
            eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
            bridge = app_gui.DesktopBridge(eng)
            st_off = bridge.set_anticheat_auto_pause(False)
            self.assertFalse(st_off["anticheat"]["auto_pause"])
            self.assertFalse(json.loads(tmp_cfg.read_text(encoding="utf-8"))["auto_pause_anticheat"])
            st_on = bridge.set_anticheat_auto_pause(True)
            self.assertTrue(st_on["anticheat"]["auto_pause"])
            eng.stop()

    def test_diagnostics_probe_classification_worker_and_proxy_repair(self) -> None:
        import socket
        import ssl
        import winreg

        class _Sock:
            def __init__(self, fail_tcp: bool = False) -> None:
                self._fail = fail_tcp
                self.closed = False

            def settimeout(self, _t: float | None) -> None:
                return None

            def connect(self, _addr: object) -> None:
                if self._fail:
                    raise TimeoutError("syn drop")

            def close(self) -> None:
                self.closed = True

        # 1) ip_blocked (TCP SYN timeout)
        with (
            patch.object(app_diag.socket, "socket", return_value=_Sock(fail_tcp=True)),
            patch.object(
                app_diag.socket,
                "getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("149.154.167.220", 443))],
            ),
        ):
            r_ip = app_diag.probe_endpoint(
                app_diag.DiagnosticTarget("telegram_ws", "Telegram WS", "kws2-1.web.telegram.org")
            )
        self.assertEqual(r_ip["status"], "ip_blocked")

        # 2) dpi_blocked (TCP OK, TLS reset/error)
        ctx_dpi = MagicMock()
        ctx_dpi.wrap_socket.side_effect = ssl.SSLError("EOF occurred in violation of protocol")
        with (
            patch.object(app_diag.socket, "socket", return_value=_Sock(fail_tcp=False)),
            patch.object(app_diag.ssl, "create_default_context", return_value=ctx_dpi),
            patch.object(
                app_diag.socket,
                "getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.251.1.1", 443))],
            ),
        ):
            r_dpi = app_diag.probe_endpoint(app_diag.DiagnosticTarget("youtube", "YouTube", "www.youtube.com"))
        self.assertEqual(r_dpi["status"], "dpi_blocked")

        # 3) ok (TCP OK + TLS OK)
        ctx_ok = MagicMock()
        ctx_ok.wrap_socket.return_value = _Sock(fail_tcp=False)
        with (
            patch.object(app_diag.socket, "socket", return_value=_Sock(fail_tcp=False)),
            patch.object(app_diag.ssl, "create_default_context", return_value=ctx_ok),
            patch.object(
                app_diag.socket,
                "getaddrinfo",
                return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("1.1.1.1", 443))],
            ),
        ):
            r_ok = app_diag.probe_endpoint(app_diag.DiagnosticTarget("cloudflare", "Cloudflare", "workers.dev"))
        self.assertEqual(r_ok["status"], "ok")

        # 4) run_network_diagnostics + worker check
        mock_ws = MagicMock()
        with (
            patch.object(app_diag, "inspect_windows_system_proxy", return_value={"enabled": True, "server": "127.0.0.1:10809", "local_alive": False}),
            patch.object(app_diag, "probe_endpoint", side_effect=lambda t: {"key": t.key, "title": t.title, "host": t.host, "ip": "1.1.1.1", "status": "ok", "label": "OK", "detail": "OK", "latency_ms": 5}),
            patch.object(app_diag.WebSocketClient, "connect", return_value=mock_ws),
        ):
            report = app_diag.run_network_diagnostics(worker_host="https://my-tg.workers.dev/")
        self.assertTrue(report["system_proxy"]["enabled"])
        self.assertEqual(report["items"][-1]["key"], "tg_worker")
        self.assertEqual(report["items"][-1]["status"], "ok")
        mock_ws.close.assert_called_once()

        # 5) disable_windows_system_proxy with mocked winreg
        mock_key = MagicMock()
        mock_cm = MagicMock()
        mock_cm.__enter__.return_value = mock_key
        with (
            patch.object(winreg, "OpenKey", return_value=mock_cm),
            patch.object(winreg, "QueryValueEx", return_value=(1, winreg.REG_DWORD)),
            patch.object(winreg, "SetValueEx") as set_val,
            patch.object(app_diag, "_notify_wininet_refresh") as refresh_fn,
            patch.object(app_diag, "inspect_windows_system_proxy", return_value={"enabled": False, "server": "127.0.0.1:10809", "local_alive": None}),
        ):
            res = app_diag.disable_windows_system_proxy()
        self.assertTrue(res["fixed"])
        self.assertFalse(res["enabled"])
        set_val.assert_called_once()
        refresh_fn.assert_called_once()

    def test_ru_domain_protection_excluded_udp_and_custom_settings(self) -> None:
        self.assertTrue(app_main.is_protected_ru_domain("gosuslugi.ru"))
        self.assertTrue(app_main.is_protected_ru_domain("online.sberbank.ru"))
        self.assertTrue(app_main.is_protected_ru_domain("xn--d1acpjx3f.xn--p1ai"))
        self.assertTrue(app_main.is_protected_ru_domain("sub.vk.com"))
        self.assertFalse(app_main.is_protected_ru_domain("youtube.com"))
        self.assertFalse(app_main.is_protected_ru_domain("discord.com"))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)
            cfg = replace(
                app_main.load_config(tmp_cfg),
                target_domains=("youtube.com", "gosuslugi.ru", "sberbank.ru"),
                ru_bypass_protect=True,
                excluded_processes=("steam.exe", "cs2.exe"),
            )
            wd = MockWinDivert()
            tracker = app_main.ProcessTracker((), cache_ttl_sec=1.0)
            excluded = app_main.ProcessTracker(("steam.exe", "cs2.exe"), cache_ttl_sec=1.0)
            excluded.is_packet_from_target = MagicMock(return_value=False)  # type: ignore[method-assign]
            logger = logging.getLogger("test_ru_protect")

            # Protected .ru domain is passed through untouched even if present in target_domains
            ru_hello = build_fake_client_hello("online.sberbank.ru", session_id=b"\xaa" * 32)
            ru_pkt = build_ipv4_tcp_packet(ru_hello, src_port=52000, dst_port=443)
            action = app_main.handle_packet(
                wd, ru_pkt, cfg, tracker, logger, excluded_tracker=excluded
            )
            self.assertEqual(action, "passthrough")
            self.assertEqual(len(wd.sent), 1)

            # Excluded process UDP STUN packet on port 3478 must pass through untouched
            excluded.is_packet_from_target = MagicMock(return_value=True)  # type: ignore[method-assign]
            stun_payload = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + (b"\x11" * 12)
            stun_pkt = build_ipv4_udp_packet(stun_payload, src_port=55000, dst_port=3478)
            udp_action = app_main.handle_packet(
                wd, stun_pkt, cfg, tracker, logger, excluded_tracker=excluded
            )
            self.assertEqual(udp_action, "passthrough")

            # BypassEngine persists dev_media, custom_domains, excluded_processes, tg_ws_worker, ru_bypass_protect
            eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
            st = eng.update_settings(
                services={"dev_media": True},
                custom_domains=["example.org", "chatgpt.com"],
                excluded_processes=["steam.exe", "cs2.exe"],
                tg_ws_worker="https://my-cf.workers.dev/",
                ru_bypass_protect=False,
                minimize_to_tray=False,
            )
            self.assertTrue(st["services"]["dev_media"])
            self.assertEqual(st["custom_domains"], ["example.org"])
            self.assertEqual(st["excluded_processes"], ["steam.exe", "cs2.exe"])
            self.assertEqual(st["tg_ws_worker"], "my-cf.workers.dev")
            self.assertFalse(st["ru_bypass_protect"])
            self.assertFalse(st["minimize_to_tray"])
            self.assertEqual(eng._get_tg_worker_from_config(), "my-cf.workers.dev")
            eng.stop()

    def test_desktop_bridge_v2_controls_tray_hide_and_autostart(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)
            eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
            bridge = app_gui.DesktopBridge(eng, check_autostart=False)

            mock_win = MagicMock()
            mock_tray = MagicMock()
            bridge.attach_window(mock_win, tray=mock_tray)

            # close() hides window to tray when minimize_to_tray=True
            bridge.close()
            mock_win.hide.assert_called_once()
            mock_win.destroy.assert_not_called()

            # Diagnostics, proxy fix, worker check, and autostart via bridge
            with (
                patch.object(app_engine, "run_network_diagnostics", return_value={"checked_at": "23:20:00", "system_proxy": {"enabled": False, "server": "", "local_alive": None}, "items": [], "summary": {"ok": 5, "dpi_blocked": 1, "ip_blocked": 0}}),
                patch.object(app_engine, "disable_windows_system_proxy", return_value={"enabled": False, "server": "", "local_alive": None, "fixed": True}),
                patch.object(app_engine, "check_tg_worker", return_value=(True, "Worker OK")),
                patch.object(app_gui, "set_autostart_enabled", return_value=(True, "Автозапуск включён")),
            ):
                st_diag = bridge.run_diagnostics()
                self.assertEqual(st_diag["diagnostics"]["summary"]["ok"], 5)
                st_fix = bridge.fix_system_proxy()
                self.assertIn("отключён", st_fix["last_autotune"].lower())
                st_w = bridge.test_tg_worker("https://w.workers.dev/")
                self.assertEqual(st_w["tg_ws_worker"], "w.workers.dev")
                st_as = bridge.set_autostart(True)
                self.assertTrue(st_as["autostart"])

            # quit_app stops engine, tray, and destroys window
            bridge.quit_app()
            mock_tray.stop.assert_called_once()
            mock_win.destroy.assert_called_once()

        # Verify schtasks invocation wrapper cleanly
        with patch.object(app_tray.subprocess, "run") as mock_run:
            mock_run.return_value = types.SimpleNamespace(returncode=0, stdout="", stderr="")
            ok, msg = app_tray.set_autostart_enabled(True, '"OpenGate.exe"')
            self.assertTrue(ok)
            self.assertIn("включён", msg)
            self.assertTrue(app_tray.get_autostart_enabled())

    def test_mtproto_frame_splitter_and_stream_offset(self) -> None:
        import os
        import struct

        key = os.urandom(32)
        iv = os.urandom(16)

        # Verify byte_offset partial-block CTR decryption matches full continuous encryption
        full_plain = os.urandom(110)
        full_cipher = app_tg_ws.aes256_ctr_xor_windows(key, iv, full_plain, byte_offset=0)
        assert full_cipher is not None
        tail_dec = app_tg_ws.aes256_ctr_xor_windows(key, iv, full_cipher[74:], byte_offset=74)
        self.assertEqual(tail_dec, full_plain[74:])

        # Intermediate (0xeeeeeeee) and Padded Intermediate (0xdddddddd): coalesced + split across chunks
        for tag in (b"\xee\xee\xee\xee", b"\xdd\xdd\xdd\xdd"):
            pkt1_plain = struct.pack("<I", 12) + (b"\x11" * 12)
            pkt2_plain = struct.pack("<I", 20) + (b"\x22" * 20)
            stream_plain = (b"\x00" * 64) + pkt1_plain + pkt2_plain
            stream_cipher = app_tg_ws.aes256_ctr_xor_windows(key, iv, stream_plain, byte_offset=0)
            assert stream_cipher is not None

            splitter = app_tg_ws.MtprotoFrameSplitter(key, iv, tag)
            # Feed 1: part of pkt1 (5 bytes)
            self.assertEqual(splitter.feed(stream_cipher[64:69]), [])
            # Feed 2: rest of pkt1 + partial pkt2 (11 + 6 bytes) -> emits pkt1 exactly
            out1 = splitter.feed(stream_cipher[69:86])
            self.assertEqual(len(out1), 1)
            self.assertEqual(out1[0], stream_cipher[64:80])
            # Feed 3: rest of pkt2 -> emits pkt2 cleanly
            out2 = splitter.feed(stream_cipher[86:])
            self.assertEqual(len(out2), 1)
            self.assertEqual(out2[0], stream_cipher[80:])

        # Abridged (0xefefefef): 1-byte length * 4 and long 0x7f prefix
        abr_p1 = bytes([3]) + (b"\x33" * 12)  # 1 + 12 = 13B
        abr_p2 = bytes([0x7F]) + (10).to_bytes(3, "little") + (b"\x44" * 40)  # 4 + 40 = 44B
        abr_plain = (b"\x00" * 64) + abr_p1 + abr_p2
        abr_cipher = app_tg_ws.aes256_ctr_xor_windows(key, iv, abr_plain, byte_offset=0)
        assert abr_cipher is not None
        abr_split = app_tg_ws.MtprotoFrameSplitter(key, iv, b"\xef\xef\xef\xef")
        frames = abr_split.feed(abr_cipher[64:])
        self.assertEqual(len(frames), 2)
        self.assertEqual(frames[0], abr_cipher[64 : 64 + 13])
        self.assertEqual(frames[1], abr_cipher[64 + 13 :])

    def test_telegram_dc_skips_midstream_tls_records_and_tracked_tls_flows(self) -> None:
        import time

        cfg = replace(
            app_main.load_config(PROJECT_ROOT / "config.json"),
            strategy="fake_split",
            fake_method="auto_ttl",
            autottl_delta=1,
            fake_repeats=2,
        )
        wd = MockWinDivert()
        tracker = app_main.ProcessTracker((), cache_ttl_sec=60.0)
        flow_tracker = FlowTracker(ttl_sec=0.01)
        tg_matcher = IpCidrMatcher(("149.154.160.0/20",))
        target_matcher = DomainMatcher(cfg.target_domains)
        zero_matcher = DomainMatcher(cfg.google_zero_ip_id_domains)
        autottl = app_autottl.AutoTTLTracker(delta=cfg.autottl_delta, fallback_ttl=4)

        def _tg_pkt(data: bytes, port: int) -> FakePacket:
            pkt = build_ipv4_tcp_packet(data, src_port=port, dst_port=443)
            pkt.dst_addr = "149.154.167.220"
            return pkt

        hello = build_fake_client_hello("kws2.web.telegram.org")
        pkt1 = _tg_pkt(hello, 58376)
        self.assertEqual(
            app_main.handle_packet(
                wd, pkt1, cfg, tracker, logging.getLogger("test"),
                autottl=autottl, target_matcher=target_matcher,
                zero_ip_matcher=zero_matcher, telegram_ip_matcher=tg_matcher,
                flow_tracker=flow_tracker, packet_factory=FakePacket,
            ),
            "fake_split",
        )
        sent_after_hello = len(wd.sent)

        # Follow-up TLS Finished (0x14 0x03 0x03) and TLS AppData (0x17 0x03 0x03) MUST pass through
        for tls_rec in (b"\x14\x03\x03\x00\x01\x01" + b"\xaa" * 80, b"\x17\x03\x03\x00\xe0" + b"\xbb" * 220):
            pkt = _tg_pkt(tls_rec, 58376)
            self.assertEqual(
                app_main.handle_packet(
                    wd, pkt, cfg, tracker, logging.getLogger("test"),
                    autottl=autottl, target_matcher=target_matcher,
                    zero_ip_matcher=zero_matcher, telegram_ip_matcher=tg_matcher,
                    flow_tracker=flow_tracker, packet_factory=FakePacket,
                ),
                "passthrough",
            )
        self.assertEqual(len(wd.sent), sent_after_hello + 2)

        # Even if non-TLS counter TTL expires (>0.01s), tracked TLS flow skips raw MTProto desync
        time.sleep(0.03)
        late_data = b"\xaa\xbb\xcc\xdd\xee" * 40
        pkt_late = _tg_pkt(late_data, 58376)
        self.assertEqual(
            app_main.handle_packet(
                wd, pkt_late, cfg, tracker, logging.getLogger("test"),
                telegram_ip_matcher=tg_matcher, flow_tracker=flow_tracker, packet_factory=FakePacket,
            ),
            "passthrough",
        )

        # Raw non-TLS MTProto flow on a different port STILL gets desynced on initial packet
        raw_mt = b"\xaa\xbb\xcc\xdd\xee" * 16
        pkt_mt = _tg_pkt(raw_mt, 59999)
        self.assertEqual(
            app_main.handle_packet(
                wd, pkt_mt, cfg, tracker, logging.getLogger("test"),
                autottl=autottl, target_matcher=target_matcher,
                telegram_ip_matcher=tg_matcher, flow_tracker=flow_tracker, packet_factory=FakePacket,
            ),
            "fake_split",
        )

    def test_autottl_delta_and_strict_youtube_candidates(self) -> None:
        from autottl import AutoTTLTracker

        # Default delta=2 gives TTL=4 on 6-hop local Google GGC (not TTL=3), and delta=1 gives TTL=5
        self.assertEqual(AutoTTLTracker()._compute_decoy_ttl(6), 4)
        self.assertEqual(AutoTTLTracker(delta=1)._compute_decoy_ttl(6), 5)

        seen_profiles: list[str] = []

        class _StubDivert:
            def __init__(self, *_args: Any, **_kwargs: Any) -> None:
                pass

            def __enter__(self) -> "_StubDivert":
                return self

            def __exit__(self, *_args: Any) -> None:
                pass

            def recv(self, timeout: float = 0.1) -> Any:
                raise TimeoutError

        def fake_probe(host: str, _port: int, _timeout: float) -> tuple[bool, float]:
            if len(seen_profiles) < 12:
                # Track how many host checks happened: first 3 profiles (6 probes) -> only discord passes on #3
                seen_profiles.append(host)
                idx = len(seen_profiles) - 1
                prof_idx = idx // 2
                if prof_idx == 3 and host == "discord.com":
                    return True, 120.0
                if prof_idx >= 4:
                    return True, 150.0
                return False, 1500.0
            return True, 150.0

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)
            with patch.object(app_autotune, "save_network_profile"):
                res = app_autotune.run_autotune(
                    tmp_cfg,
                    probe_fn=fake_probe,
                    divert_factory=_StubDivert,
                )
            self.assertTrue(res.success)
            self.assertIn("Auto-TTL-1", res.selected_name)
            self.assertEqual(len(res.passed_hosts), 2)
            saved = json.loads(tmp_cfg.read_text(encoding="utf-8"))
            self.assertEqual(saved["autottl_delta"], 1)
            self.assertEqual(saved["fake"]["repeats"], 6)

    def test_tg_bridge_uses_non_conflicting_port_and_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            shutil.copyfile(PROJECT_ROOT / "config.json", tmp_cfg)
            eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
            bridge = app_gui.DesktopBridge(eng, check_autostart=False)

            st0 = bridge.get_state()
            self.assertEqual(st0["tg_proxy"]["requested_port"], 1445)
            self.assertNotIn(1443, app_tg_ws._PREFERRED_PORTS)
            self.assertTrue(st0["tg_ws_enabled"])

            st_off = bridge.set_tg_ws_enabled(False)
            self.assertFalse(st_off["tg_ws_enabled"])
            saved = json.loads(tmp_cfg.read_text(encoding="utf-8"))
            self.assertFalse(saved["tg_ws_enabled"])

    def test_windivert_filter_excludes_rtp_audio_and_nonblocking_tracker(self) -> None:
        import pydivert

        cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        wd_filter = app_main.build_windivert_filter(cfg)
        self.assertIn("udp.Payload[0] == 0 and udp.Payload[1] == 1", wd_filter)
        self.assertIn("udp.PayloadLength >= 1200 and udp.Payload[0] >= 192", wd_filter)
        ok, pos, msg = pydivert.WinDivert.check_filter(wd_filter)
        self.assertTrue(ok, f"Invalid WinDivert filter at {pos}: {msg}")

        # Non-blocking ProcessTracker never calls psutil inside packet hot path
        fake_proc = MagicMock()
        fake_proc.info = {"pid": 900, "name": "steam.exe"}
        conn_steam = types.SimpleNamespace(pid=900, laddr=types.SimpleNamespace(port=49500))
        with (
            patch.object(app_main.psutil, "process_iter", return_value=[fake_proc]) as p_iter,
            patch.object(app_main.psutil, "net_connections", return_value=[conn_steam]) as p_conns,
        ):
            nb = app_main.ProcessTracker(("steam.exe",), nonblocking=True)
            nb.refresh(force=True)
            self.assertEqual(p_iter.call_count, 1)
            self.assertEqual(p_conns.call_count, 1)

            self.assertTrue(nb.is_packet_from_target(build_ipv4_tcp_packet(b"a", src_port=49500), is_handshake=True))
            self.assertFalse(nb.is_packet_from_target(build_ipv4_tcp_packet(b"a", src_port=49501), is_handshake=True))
            # Hot-path checks triggered zero additional psutil calls
            self.assertEqual(p_iter.call_count, 1)
            self.assertEqual(p_conns.call_count, 1)

        # QUIC fake mode rate-limits retries on the same UDP flow to 1 desync burst
        wd = MockWinDivert()
        ft = FlowTracker()
        tr = app_main.ProcessTracker(())
        cfg_fake_quic = replace(cfg, quic_mode="fake")
        quic_pkt = build_ipv4_udp_packet(build_fake_quic_initial(), src_port=58914, dst_port=443)
        self.assertEqual(
            app_main.handle_packet(wd, quic_pkt, cfg_fake_quic, tr, logging.getLogger("test"), flow_tracker=ft, packet_factory=FakePacket),
            "udp_quic",
        )
        self.assertEqual(len(wd.sent), 12)
        wd.sent.clear()
        self.assertEqual(
            app_main.handle_packet(wd, quic_pkt, cfg_fake_quic, tr, logging.getLogger("test"), flow_tracker=ft, packet_factory=FakePacket),
            "passthrough",
        )
        self.assertEqual(len(wd.sent), 1)

        # Asynchronous RingLogHandler flushes queued disk lines cleanly on close()
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "async.log"
            handler = app_engine.RingLogHandler(maxlen=10, log_file=log_path)
            logger = logging.getLogger("test_async_ring")
            logger.handlers.clear()
            logger.setLevel(logging.INFO)
            logger.addHandler(handler)
            logger.info("hello async log")
            handler.close()
            logger.handlers.clear()
            self.assertIn("hello async log", log_path.read_text(encoding="utf-8"))

    def test_long_lived_mtproto_cap_and_adaptive_fallback_on_retransmit(self) -> None:
        import time

        # Long-lived Telegram flow: once 2 desyncs are spent, keepalives must NOT re-arm desync
        # even after the per-flow TTL elapses (log: 350 bursts on one flow over 4 hours).
        ft = FlowTracker(ttl_sec=0.01)
        self.assertTrue(ft.should_desync_non_tls(57402, "149.154.167.50", 443))
        self.assertTrue(ft.should_desync_non_tls(57402, "149.154.167.50", 443))
        time.sleep(0.03)
        self.assertFalse(ft.should_desync_non_tls(57402, "149.154.167.50", 443))
        # A fresh flow still gets its initial desync
        self.assertTrue(ft.should_desync_non_tls(57403, "149.154.167.50", 443))

        self.assertEqual(app_main._mid_sld_offset("rr7---sn-jvhnu5g-n8vr.googlevideo.com"), 27)
        self.assertEqual(FlowTracker.subnet_key("212.188.35.210"), "212.188.35.0/24")

        cfg = replace(app_main.load_config(PROJECT_ROOT / "config.json"), strategy="zapret_alt2")
        self.assertEqual(app_main._fallback_chain(cfg), ("disorder", "fake_disorder"))
        tracker = app_main.ProcessTracker((), cache_ttl_sec=60.0)
        logger = logging.getLogger("test_fallback")
        ft = FlowTracker()
        hello = build_fake_client_hello("rr7---sn-jvhnu5g-n8vr.googlevideo.com")

        def _send(src_port: int, dst: str) -> str:
            wd = MockWinDivert()
            pkt = build_ipv4_tcp_packet(hello, src_port=src_port, dst_port=443)
            pkt.dst_addr = dst
            return app_main.handle_packet(
                wd, pkt, cfg, tracker, logger, flow_tracker=ft, packet_factory=FakePacket
            )

        # Flow 1: primary, then OS retransmits the same segment -> rotate to disorder, fake_disorder
        self.assertEqual(_send(61608, "212.188.35.12"), "zapret_alt2")
        self.assertEqual(_send(61608, "212.188.35.12"), "fallback_disorder")
        self.assertEqual(_send(61608, "212.188.35.12"), "fallback_fake_disorder")
        self.assertEqual(ft.fallback_level("212.188.35.12"), 0)
        # Flow 2 fails at primary too -> the whole /24 escalates to disorder for new flows
        self.assertEqual(_send(61609, "212.188.35.19"), "zapret_alt2")
        self.assertEqual(_send(61609, "212.188.35.19"), "fallback_disorder")
        self.assertEqual(ft.fallback_level("212.188.35.210"), 1)
        self.assertEqual(_send(61610, "212.188.35.210"), "fallback_disorder")
        # Other Google nodes that answer keep using the configured strategy
        self.assertEqual(_send(61611, "142.251.153.4"), "zapret_alt2")
        self.assertEqual(_send(61612, "142.251.153.4"), "zapret_alt2")

    def test_v206_audit_fixes_bad_ts_profiles_bom_and_tg_bridge(self) -> None:
        import socket
        import struct

        # 1) bad_ts patches RFC 7323 TCP Timestamp option when present, else falls back to bad_seq
        base_pkt = build_ipv4_tcp_packet(build_fake_client_hello("discord.com"), seq_num=50000)
        wd_nots = MockWinDivert()
        res_nots = app_main.send_fake_packet(
            wd_nots, base_pkt, fake_method="bad_ts", packet_factory=FakePacket
        )
        self.assertNotEqual(res_nots.fake_seq, 50000)  # safely fell back to bad_seq

        # Build a packet with TCP Timestamp option (NOP, NOP, Kind=8, Len=10, TSval=1_000_000, TSecr=0)
        raw_orig = bytearray(base_pkt.raw)
        tcp_opts = b"\x01\x01\x08\x0a" + struct.pack("!II", 1_000_000, 0)
        new_tcp_hdr = bytearray(raw_orig[20:40]) + tcp_opts
        new_tcp_hdr[12] = ((len(new_tcp_hdr) // 4) << 4) | (new_tcp_hdr[12] & 0x0F)
        ts_raw = bytearray(raw_orig[:20]) + new_tcp_hdr + raw_orig[40:]
        ts_raw[2:4] = len(ts_raw).to_bytes(2, "big")
        ts_pkt = FakePacket(ts_raw)
        wd_ts = MockWinDivert()
        res_ts = app_main.send_fake_packet(
            wd_ts, ts_pkt, fake_method="bad_ts", packet_factory=FakePacket
        )
        self.assertEqual(res_ts.fake_seq, 50000)  # seq untouched when TS option present
        sent_raw = bytes(wd_ts.sent[0][0].raw)
        patched_tsval = struct.unpack("!I", sent_raw[44:48])[0]
        self.assertEqual(patched_tsval, 400_000)

        # 2) User quic_drop toggle persists into network_profiles.json and isn't reverted on restart,
        #    and config.json with UTF-8 BOM loads cleanly.
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            bom_bytes = b"\xef\xbb\xbf" + (PROJECT_ROOT / "config.json").read_bytes()
            tmp_cfg.write_bytes(bom_bytes)
            cfg_loaded = app_main.load_config(tmp_cfg)
            self.assertEqual(cfg_loaded.quic_mode, "drop")

            cand = app_autotune.CandidateProfile(
                name="ALT2",
                strategy="zapret_alt2",
                patch={"udp": {"quic_mode": "fake"}},
            )
            with patch.object(app_autotune, "get_network_key", return_value="gw:test"):
                app_autotune.save_network_profile(Path(tmpdir), cand)
                eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
                bridge = app_gui.DesktopBridge(eng, check_autostart=False)
                bridge.set_quic_drop(True)
                app_autotune.apply_saved_network_profile(tmp_cfg)
                self.assertEqual(
                    json.loads(tmp_cfg.read_text(encoding="utf-8-sig"))["udp"]["quic_mode"],
                    "drop",
                )

                # Selecting fake_split restores auto_ttl defaults; set_lists updates both atomically
                bridge.set_strategy("fake_split")
                raw_after = json.loads(tmp_cfg.read_text(encoding="utf-8-sig"))
                self.assertEqual(raw_after["fake"]["fake_method"], "auto_ttl")
                st_lists = bridge.set_lists(["example.net"], ["cs2.exe"])
                self.assertEqual(st_lists["custom_domains"], ["example.net"])
                self.assertEqual(st_lists["excluded_processes"], ["cs2.exe"])

                # quit_app is idempotent
                mock_win = MagicMock()
                mock_tray = MagicMock()
                bridge.attach_window(mock_win, tray=mock_tray)
                bridge.quit_app()
                bridge.quit_app()
                mock_tray.stop.assert_called_once()
                mock_win.destroy.assert_called_once()

        # 3) AutoTTLTracker bounds cache size; paths.get_config_path exists; extended RU protection works
        tracker_ttl = app_autottl.AutoTTLTracker(max_entries=64)
        for i in range(100):
            pkt_syn = FakePacket(
                bytearray(b"\x45\x00\x00\x28\x00\x00\x00\x00\x3a\x06\x00\x00" + bytes([10, 0, i // 256, i % 256]) + b"\x7f\x00\x00\x01" + b"\x00" * 20),
                direction=1,
            )
            pkt_syn.is_outbound = False
            pkt_syn.src_addr = f"10.0.{i // 256}.{i % 256}"
            tracker_ttl.observe_inbound_syn_ack(pkt_syn)
        self.assertLessEqual(len(tracker_ttl._hops_by_ip), 64)
        self.assertTrue(str(app_paths.get_config_path()).endswith("config.json"))
        self.assertTrue(app_main.is_protected_ru_domain("store.steampowered.com"))
        self.assertTrue(app_main.is_protected_ru_domain("yastatic.net"))

        # 4) Fast multi-block AES-256-CTR + vectorized WS mask + exclusive port bind on Windows
        key = bytes(range(32))
        iv = bytes(range(16))
        plain = b"OpenGate-fast-aes-ctr-block-check!" * 20
        ct = app_tg_ws.aes256_ctr_xor_windows(key, iv, plain, byte_offset=19)
        self.assertIsNotNone(ct)
        assert ct is not None
        rt = app_tg_ws.aes256_ctr_xor_windows(key, iv, ct, byte_offset=19)
        self.assertEqual(rt, plain)
        self.assertEqual(app_tg_ws._mask_ws_payload(app_tg_ws._mask_ws_payload(plain, b"\x12\x34\x56\x78"), b"\x12\x34\x56\x78"), plain)

        # Two TelegramWsBridge instances requesting the same port MUST NOT double-bind on Windows
        b1 = app_tg_ws.TelegramWsBridge(port=0)
        b1_port = b1.start()
        b2 = app_tg_ws.TelegramWsBridge(port=b1_port)
        try:
            b2_port = b2.start()
            self.assertNotEqual(b1_port, b2_port)
        finally:
            b2.stop()
            b1.stop()

        # Worker fast-path: after direct WSS fails once, 2nd call goes straight to Worker
        calls: list[str] = []
        sentinel = object()

        def _ws_mock(host: str, **kwargs: object) -> object:
            calls.append(host)
            if host == "fast.workers.dev":
                return sentinel
            raise ConnectionError("blocked")

        b_worker = app_tg_ws.TelegramWsBridge(port=0, worker_getter=lambda: "fast.workers.dev")
        with patch.object(app_tg_ws.WebSocketClient, "connect", side_effect=_ws_mock):
            self.assertIs(b_worker._connect_ws(2, is_media=False), sentinel)
            calls.clear()
            self.assertIs(b_worker._connect_ws(2, is_media=False), sentinel)
        self.assertEqual(calls, ["fast.workers.dev"])

    def test_v207_kernel_tls_filter_udp_dcid_mixing_and_quic_migration(self) -> None:
        import pydivert

        # 1) Kernel WinDivert filter restricts TLS ports to ClientHello only (zero bulk HTTPS in Python)
        cfg = app_main.load_config(PROJECT_ROOT / "config.json")
        wd_filter = app_main.build_windivert_filter(cfg)
        self.assertIn(
            "tcp.PayloadLength >= 9 and tcp.Payload[0] == 22 and tcp.Payload[1] == 3 and tcp.Payload[5] == 1",
            wd_filter,
        )
        ok, pos, msg = pydivert.WinDivert.check_filter(wd_filter)
        self.assertTrue(ok, f"Invalid WinDivert filter at {pos}: {msg}")

        # 2) Discord UDP fakes randomize QUIC DCID, mix alt pattern, and never collide IP ID with real pkt
        wd = MockWinDivert()
        real_pkt = build_ipv4_udp_packet(
            b"\x00\x01\x00\x46" + b"\x00" * 70, dst_port=19319
        )
        orig_ip_id = int.from_bytes(real_pkt.raw[4:6], "big")
        p1 = build_fake_quic_initial(1200)
        p2 = build_fake_quic_initial(1250)
        app_main.apply_udp_fake_strategy(
            wd,
            real_pkt,
            kind="discord_udp",
            repeats=6,
            fake_payload_pattern=p1,
            alt_fake_payload_pattern=p2,
            packet_factory=FakePacket,
        )
        self.assertEqual(len(wd.sent), 7)
        fake_sizes = [len(p.payload) for p, _ in wd.sent[:6]]
        self.assertEqual(fake_sizes, [1200, 1200, 1200, 1200, 1250, 1250])
        # Fake #0 IP ID must differ from original packet IP ID, and real QUIC Initial bytes
        # stay intact (preserving RFC 9001 AEAD key / whitelisted SNI for DPI).
        fake0_ip_id = int.from_bytes(wd.sent[0][0].raw[4:6], "big")
        self.assertEqual(fake0_ip_id, (orig_ip_id + 1) & 0xFFFF)
        self.assertEqual(bytes(wd.sent[0][0].payload), p1)
        self.assertEqual(bytes(wd.sent[4][0].payload), p2)

        # 3) Legacy config.json + network_profiles.json with quic_mode='fake' auto-migrate once to 'drop'
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_cfg = Path(tmpdir) / "config.json"
            raw = json.loads((PROJECT_ROOT / "config.json").read_text(encoding="utf-8-sig"))
            raw["udp"]["quic_mode"] = "fake"
            raw.pop("config_version", None)
            tmp_cfg.write_text(json.dumps(raw), encoding="utf-8")
            with patch.object(app_autotune, "get_network_key", return_value="gw:legacy"):
                app_autotune.save_network_profile(
                    Path(tmpdir),
                    app_autotune.CandidateProfile(
                        name="ALT2",
                        strategy="zapret_alt2",
                        patch={"udp": {"quic_mode": "fake"}},
                    ),
                )
                eng = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
                self.assertTrue(eng.get_state()["quic_drop"])
                prof_after = json.loads((Path(tmpdir) / "network_profiles.json").read_text(encoding="utf-8"))
                self.assertEqual(prof_after["gw:legacy"]["patch"]["udp"]["quic_mode"], "drop")
                # Explicit user toggle back to fake is respected after migration
                eng.update_settings(quic_drop=False)
                eng2 = app_engine.BypassEngine(tmp_cfg, divert_factory=lambda *_: MockWinDivert())
                self.assertFalse(eng2.get_state()["quic_drop"])


if __name__ == "__main__":
    unittest.main()
