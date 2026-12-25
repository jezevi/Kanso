"""Production hardening & regression test suite for Kanso v2.2.0."""

from __future__ import annotations

import ctypes
import json
import logging
from pathlib import Path
import re
import socket
import ssl
import struct
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from autottl import AutoTTLTracker
from diagnostics import (
    DiagnosticTarget,
    build_diagnostic_export,
    probe_endpoint,
    sanitize_log_line,
)
from engine import BypassEngine
import gui
import main as core_main
from paths import get_bin_dirs, resolve_safe_log_path
from sniffer import FlowTracker, parse_client_hello
from strategies.fake import build_fake_client_hello, build_fake_http_request
from strategies.packet_utils import (
    build_tcp_packet,
    build_udp_packet,
    parse_tcp_layout,
    parse_udp_layout,
)
from strategies.zapret_combo import apply_zapret_combo_strategy
from tg_ws_bridge import WebSocketClient, _is_safe_redirect_target


class _MockPacket:
    def __init__(
        self,
        raw: bytearray | bytes,
        *,
        is_outbound: bool = True,
        src_addr: str = "192.168.1.10",
        dst_addr: str = "142.250.74.46",
        src_port: int = 54321,
        dst_port: int = 443,
        seq_num: int = 1000,
        is_udp: bool = False,
        interface: tuple[int, int] = (1, 0),
        direction: int = 0,
    ) -> None:
        self.raw = bytearray(raw)
        self.is_outbound = is_outbound
        self.src_addr = src_addr
        self.dst_addr = dst_addr
        self.src_port = src_port
        self.dst_port = dst_port
        self.interface = interface
        self.direction = direction
        self.recalc_calls = 0
        ip_ver = self.raw[0] >> 4
        l4_off = (self.raw[0] & 0x0F) * 4 if ip_ver == 4 else 40
        if is_udp:
            self.tcp = None
            self.udp = SimpleNamespace(src_port=src_port, dst_port=dst_port)
            self.payload = bytes(self.raw[l4_off + 8 :])
        else:
            tcp_len = ((self.raw[l4_off + 12] >> 4) & 0x0F) * 4
            self.udp = None
            self.tcp = SimpleNamespace(src_port=src_port, dst_port=dst_port, seq_num=seq_num)
            self.payload = bytes(self.raw[l4_off + tcp_len :])

    def recalculate_checksums(self) -> None:
        self.recalc_calls += 1


def _make_ipv4_tcp(
    payload: bytes,
    *,
    flags: int = 0x18,
    frag_offset: int = 0,
    ttl: int = 64,
    seq: int = 1000,
    src_port: int = 54321,
    dst_port: int = 443,
) -> bytearray:
    total_len = 20 + 20 + len(payload)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        frag_offset & 0x1FFF,
        ttl,
        6,
        0,
        socket.inet_aton("192.168.1.10"),
        socket.inet_aton("142.250.74.46"),
    )
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq,
        5000,
        0x50,
        flags,
        65535,
        0,
        0,
    )
    return bytearray(ip_hdr + tcp_hdr + payload)


def _make_ipv6_frag_tcp(payload: bytes, *, frag_offset: int) -> bytearray:
    frag_hdr = struct.pack("!BBHI", 6, 0, (frag_offset & 0x1FFF) << 3, 0xCAFEBABE)
    tcp_hdr = struct.pack("!HHIIBBHHH", 54321, 443, 1000, 5000, 0x50, 0x18, 65535, 0, 0)
    body = frag_hdr + tcp_hdr + payload
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(body),
        44,  # Fragment Header
        64,
        socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
        socket.inet_pton(socket.AF_INET6, "2001:db8::2"),
    )
    return bytearray(ip6_hdr + body)


class _DummyWinDivert:
    def __init__(self) -> None:
        self.sent: list[tuple[object, bool]] = []

    def send(self, pkt: object, recalculate_checksum: bool = True) -> None:
        self.sent.append((pkt, recalculate_checksum))


class TestKansoHardening(unittest.TestCase):
    def test_ipv4_and_ipv6_non_initial_fragments_rejected(self) -> None:
        v4_frag = _make_ipv4_tcp(b"hello", frag_offset=8)
        with self.assertRaises(ValueError):
            parse_tcp_layout(bytes(v4_frag), 5)

        v6_non_init = _make_ipv6_frag_tcp(b"hello", frag_offset=4)
        with self.assertRaises(ValueError):
            parse_tcp_layout(bytes(v6_non_init), 5)

        v6_init = _make_ipv6_frag_tcp(b"hello", frag_offset=0)
        layout = parse_tcp_layout(bytes(v6_init), 5)
        self.assertEqual(layout.ip_version, 6)
        self.assertEqual(layout.l4_offset, 48)

    def test_oversized_packet_raises_value_error(self) -> None:
        raw = _make_ipv4_tcp(b"abc")
        pkt = _MockPacket(raw)
        layout = parse_tcp_layout(bytes(raw), 3)
        with self.assertRaises(ValueError):
            build_tcp_packet(
                pkt,
                layout,
                b"A" * 65530,
                1000,
                packet_factory=lambda raw, interface, direction: _MockPacket(raw),
            )

        ip_udp = struct.pack(
            "!BBHHHBBH4s4s",
            0x45,
            0,
            20 + 8 + 4,
            1,
            0,
            64,
            17,
            0,
            socket.inet_aton("192.168.1.10"),
            socket.inet_aton("8.8.8.8"),
        ) + struct.pack("!HHHH", 50000, 3478, 12, 0) + b"1234"
        upkt = _MockPacket(ip_udp, is_udp=True)
        ulayout = parse_udp_layout(ip_udp, 4)
        with self.assertRaises(ValueError):
            build_udp_packet(
                upkt,
                ulayout,
                b"B" * 65530,
                packet_factory=lambda raw, interface, direction: _MockPacket(raw, is_udp=True),
            )

    def test_malformed_short_client_hello_not_marked_truncated(self) -> None:
        # Complete TLS record of length 10 (5 + 10 == 15 <= len), far shorter than ClientHello fixed fields.
        malformed = b"\x16\x03\x01\x00\x0a\x01\x00\x00\x06\x03\x03\x00\x00\x00\x00"
        res = parse_client_hello(malformed)
        self.assertTrue(res.is_client_hello)
        self.assertIsNone(res.sni_info)
        self.assertFalse(res.truncated)

        # Actually truncated record: claims record_length=400, only 20 bytes present.
        real_trunc = b"\x16\x03\x01\x01\x90\x01\x00\x01\x8c" + b"\x00" * 11
        res2 = parse_client_hello(real_trunc)
        self.assertTrue(res2.is_client_hello)
        self.assertTrue(res2.truncated)

    def test_autottl_strict_syn_ack_and_clear(self) -> None:
        tracker = AutoTTLTracker(delta=2, fallback_ttl=4)
        rst_pkt = _MockPacket(
            _make_ipv4_tcp(b"", flags=0x04, ttl=58, src_port=443, dst_port=54321),
            is_outbound=False,
            src_addr="142.250.74.46",
        )
        self.assertIsNone(tracker.observe_inbound_syn_ack(rst_pkt))
        self.assertEqual(tracker.get_decoy_ttl("142.250.74.46"), 4)

        syn_ack = _MockPacket(
            _make_ipv4_tcp(b"", flags=0x12, ttl=54, src_port=443, dst_port=54321),
            is_outbound=False,
            src_addr="142.250.74.46",
        )
        # 64 - 54 = 10 hops -> decoy ttl = 10 - 2 = 8
        self.assertEqual(tracker.observe_inbound_syn_ack(syn_ack), 8)
        self.assertEqual(tracker.get_decoy_ttl("142.250.74.46"), 8)
        tracker.clear()
        self.assertEqual(tracker.get_decoy_ttl("142.250.74.46"), 4)

    def test_flow_tracker_inbound_rst_escalation_and_dead_subnet_cooldown(self) -> None:
        ft = FlowTracker()
        # Four consecutive fast RSTs (< 0.8s) right after ClientHello escalate 212.188.35.0/24 from level 0 -> 1.
        for port in (50001, 50002, 50003):
            ft.note_client_hello(port, "212.188.35.14", 443, port)
            self.assertIsNone(ft.note_inbound_rst(port, "212.188.35.14", 443, levels=3))
        ft.note_client_hello(50004, "212.188.35.14", 443, 50004)
        self.assertEqual(ft.note_inbound_rst(50004, "212.188.35.14", 443, levels=3), 1)
        self.assertEqual(ft.fallback_level("212.188.35.99"), 1)

        # Rotate through remaining levels (1->2, 2->0) -> triggers dead-subnet cooldown.
        for lvl, expected in ((1, 2), (2, 0)):
            ft.report_fallback_failure("212.188.35.14", lvl, levels=3)
            self.assertEqual(ft.report_fallback_failure("212.188.35.14", lvl, levels=3), expected)

        # Further failures during cooldown do NOT spam rotations.
        ft.report_fallback_failure("212.188.35.14", 0, levels=3)
        self.assertIsNone(ft.report_fallback_failure("212.188.35.14", 0, levels=3))

        # Network reset clears everything cleanly.
        ft.reset_network_state()
        self.assertEqual(ft.fallback_level("212.188.35.14"), 0)

    def test_http_seqovl_uses_http_decoy_and_single_checksum(self) -> None:
        http_payload = b"GET /watch HTTP/1.1\r\nHost: www.youtube.com\r\n\r\n"
        raw = _make_ipv4_tcp(http_payload, dst_port=80)
        pkt = _MockPacket(raw, dst_port=80)
        wd = _DummyWinDivert()
        http_decoy = build_fake_http_request("www.sferum.ru")

        apply_zapret_combo_strategy(
            wd,
            pkt,
            split_pos=2,
            seqovl=40,
            repeats=1,
            fake_method="bad_seq",
            fake_payload_override=http_decoy,
            packet_factory=lambda raw, interface, direction: _MockPacket(raw, dst_port=80),
        )
        # fake (1) + seg1 (1) + tail (1) = 3 packets, none doubly recalculated before send
        self.assertEqual(len(wd.sent), 3)
        seg1_pkt, recalc = wd.sent[1]
        self.assertTrue(recalc)
        self.assertEqual(seg1_pkt.recalc_calls, 0)
        self.assertTrue(seg1_pkt.payload.startswith(b"GET / HTTP/1.1"))

    def test_ws_frame_limit_and_redirect_guard(self) -> None:
        # 64-bit frame claiming 64 MiB must raise ConnectionError before allocation.
        oversized_hdr = bytes([0x82, 127]) + struct.pack("!Q", 64 * 1024 * 1024)

        class _FakeSock:
            def recv(self, _n: int) -> bytes:
                return b""

        ws = WebSocketClient(_FakeSock(), initial_rx=oversized_hdr)  # type: ignore[arg-type]
        with self.assertRaises(ConnectionError):
            ws.recv_binary()

        self.assertFalse(_is_safe_redirect_target("kws2.web.telegram.org", "127.0.0.1"))
        self.assertFalse(_is_safe_redirect_target("kws2.web.telegram.org", "localhost"))
        self.assertFalse(_is_safe_redirect_target("kws2.web.telegram.org", "192.168.1.1"))
        self.assertFalse(_is_safe_redirect_target("kws2.web.telegram.org", "evil.example.com"))
        self.assertTrue(_is_safe_redirect_target("kws2.web.telegram.org", "kws4.web.telegram.org"))

    def test_path_traversal_blocked_for_log_and_bin_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            safe = resolve_safe_log_path(base, "../../Windows/System32/evil.log")
            self.assertEqual(safe, (base / "evil.log").resolve())
            self.assertIsNone(resolve_safe_log_path(base, ".."))
            dirs = get_bin_dirs("../../outside_dir")
            for d in dirs:
                self.assertNotIn("outside_dir", str(d))

    def test_windivert_filter_compiles_with_real_dll_normal_and_game_mode(self) -> None:
        import pydivert.windivert_dll as wd_dll

        repo = Path(__file__).resolve().parent.parent
        cfg = core_main.load_config(repo / "config.json")
        for game_mode in (False, True):
            test_cfg = core_main.AppConfig(**{**cfg.__dict__, "game_mode": game_mode})
            flt = core_main.build_windivert_filter(test_cfg)
            err_str = ctypes.c_char_p()
            err_pos = ctypes.c_uint(0)
            buf = ctypes.create_string_buffer(16384)
            ok = wd_dll.WinDivertHelperCompileFilter(
                flt.encode("ascii"), 0, buf, len(buf), ctypes.byref(err_str), ctypes.byref(err_pos)
            )
            self.assertEqual(ok, 1, f"Filter failed (game_mode={game_mode}): {err_str.value} at {err_pos.value}")
            if game_mode:
                self.assertIn("udp.DstPort >= 7777 and udp.DstPort <= 9999", flt)

    def test_diagnostics_tls_mitm_and_sanitized_export(self) -> None:
        target = DiagnosticTarget("test", "Test", "example.com", ip_override="93.184.216.34")
        with patch("socket.socket") as mock_sock_cls, patch("ssl.create_default_context") as mock_ctx:
            mock_ctx.return_value.wrap_socket.side_effect = ssl.SSLCertVerificationError("self-signed")
            res = probe_endpoint(target)
        self.assertEqual(res["status"], "tls_mitm")

        redacted = sanitize_log_line(
            "192.168.1.44 -> 10.214.2.137 my-secret.example.org my-tg.workers.dev",
            private_domains=["my-secret.example.org"],
            worker_host="my-tg.workers.dev",
        )
        self.assertNotIn("192.168.1.44", redacted)
        self.assertNotIn("10.214.2.137", redacted)
        self.assertNotIn("my-secret.example.org", redacted)
        self.assertNotIn("my-tg.workers.dev", redacted)

        report = build_diagnostic_export(
            {
                "is_admin": True,
                "running": True,
                "strategy": "zapret_alt2",
                "active_profile_label": "ALT11 · bad_ts · seqovl=681",
                "domain_count": 500,
                "udp_enabled": True,
                "quic_drop": True,
                "game_mode": True,
                "ru_bypass_protect": True,
                "tg_ws_worker": "my-tg.workers.dev",
                "custom_domains": ["my-secret.example.org"],
                "stats": {"tls": 10, "udp": 2, "passthrough": 5, "uptime_sec": 30},
                "tg_proxy": {"enabled": True, "port": 1445},
                "system_proxy": {"enabled": False, "server": ""},
            },
            ["12:00:00 [INFO] SNI=my-secret.example.org 192.168.0.5"],
            include_private=False,
        )
        self.assertNotIn("192.168.0.5", report)
        self.assertNotIn("my-secret.example.org", report)
        self.assertNotIn("my-tg.workers.dev", report)
        self.assertIn("Game Mode: True", report)

    def test_engine_hot_reload_and_game_mode_and_shutdown(self) -> None:
        repo = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text((repo / "config.json").read_text(encoding="utf-8"), encoding="utf-8")

            open_count = 0

            class _FakeWD:
                def __init__(self, _flt: str) -> None:
                    nonlocal open_count
                    open_count += 1

                def __enter__(self) -> "_FakeWD":
                    return self

                def __exit__(self, *args: object) -> None:
                    pass

                def recv(self, timeout: float | None = None) -> None:
                    time.sleep(0.03)
                    raise TimeoutError()

            engine = BypassEngine(cfg_path, divert_factory=_FakeWD)
            try:
                engine.start(skip_profile_apply=True)
                self.assertEqual(open_count, 1)
                gen_before = engine._worker_gen

                # Custom domains change does NOT change WinDivert filter -> hot-reload without restart!
                engine.update_settings(custom_domains=["example.org"])
                self.assertEqual(open_count, 1)
                self.assertEqual(engine._worker_gen, gen_before)

                # Enabling game_mode DOES change WinDivert filter -> restarts cleanly and enables udp
                # WITHOUT forcing services["fortnite"] True (matches Flowseal list-exclude.txt).
                st = engine.update_settings(game_mode=True)
                self.assertTrue(st["game_mode"])
                self.assertFalse(st["services"]["fortnite"])
                self.assertTrue(st["udp_enabled"])
                self.assertEqual(open_count, 2)

                exp = engine.export_diagnostics(include_private=False)
                self.assertTrue(exp["sanitized"])
                self.assertTrue(Path(exp["path"]).is_file())
            finally:
                engine.shutdown()
            self.assertFalse(engine.is_running)

    def test_ui_api_parity_and_offline_assets_and_real_bins(self) -> None:
        repo = Path(__file__).resolve().parent.parent
        html = (repo / "ui" / "index.html").read_text(encoding="utf-8")

        # 1. Zero external stylesheet/script CDN URLs
        self.assertNotIn("cdn.tailwindcss.com", html)
        self.assertNotIn("fonts.googleapis.com", html)
        self.assertIn("pywebview-drag-region", html)
        self.assertIn("made by Jez", html)
        self.assertIn("game_mode", html)
        self.assertIn("fortnite", html)

        # 2. Every apiCall('method') in JS exists on DesktopBridge
        js_methods = set(re.findall(r"""apiCall\(['"](\w+)['"]""", html))
        for m in (
            "set_game_mode",
            "set_ru_bypass_protect",
            "set_udp",
            "set_quic_drop",
            "set_anticheat_auto_pause",
            "set_minimize_to_tray",
            "set_autostart",
            "set_lists",
            "start",
            "stop",
        ):
            js_methods.add(m)
        for method in sorted(js_methods):
            self.assertTrue(
                hasattr(gui.DesktopBridge, method),
                f"JS calls apiCall('{method}') which is missing from gui.DesktopBridge!",
            )

        # 3. Real Zapret 2.0.0 .bin decoy patterns are intact (NOT 20-byte stubs!)
        bin_dir = repo / "bin"
        self.assertGreaterEqual((bin_dir / "ACTIVE_DISCORD_UDP.bin").stat().st_size, 1200)
        self.assertGreaterEqual((bin_dir / "ACTIVE_GAME_UDP.bin").stat().st_size, 1200)
        self.assertGreaterEqual((bin_dir / "quic_initial_www_google_com.bin").stat().st_size, 1200)
        self.assertGreaterEqual((bin_dir / "quic_initial_www_google_com_2.bin").stat().st_size, 1200)
        self.assertEqual((bin_dir / "tls_clienthello_www_google_com.bin").stat().st_size, 681)
        self.assertTrue((repo / "lists" / "ipset-all.txt").is_file())
        all_m, excl_m = core_main.load_game_ip_matchers(repo / "lists")
        self.assertIsNotNone(all_m)
        assert all_m is not None
        self.assertTrue(all_m.matches("18.133.164.208"))  # AWS eu-west-2 Fortnite server
        self.assertFalse(all_m.matches("192.168.1.1"))

    def test_discord_udp_no_cutoff_intact_bin_and_game_udp_cutoff_and_ipset(self) -> None:
        repo = Path(__file__).resolve().parent.parent
        cfg = core_main.load_config(repo / "config.json")
        game_cfg = core_main.AppConfig(**{**cfg.__dict__, "game_mode": True})
        patterns = core_main.load_patterns("bin")
        all_m, excl_m = core_main.load_game_ip_matchers(repo / "lists")
        proc_tracker = core_main.ProcessTracker([])
        flow_tracker = FlowTracker()
        logger = logging.getLogger("test.kanso.udp")
        wd = _DummyWinDivert()
        pkt_factory = lambda raw, interface, direction: _MockPacket(raw, is_udp=True)

        # 1. Discord Voice IP Discovery (74 bytes) on port 19298:
        # Must send pure unmodified ACTIVE_DISCORD_UDP.bin x6 + original, on EVERY packet (no cutoff!).
        disc_payload = b"\x00\x01\x00\x46" + b"\x00" * 70
        disc_raw = (
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + 8 + len(disc_payload), 1, 0, 64, 17, 0,
                socket.inet_aton("192.168.1.10"), socket.inet_aton("104.29.132.10"),
            )
            + struct.pack("!HHHH", 55000, 19298, 8 + len(disc_payload), 0)
            + disc_payload
        )
        for idx in range(4):
            wd.sent.clear()
            pkt = _MockPacket(disc_raw, dst_addr="104.29.132.10", src_port=55000, dst_port=19298, is_udp=True)
            res = core_main.handle_packet(
                wd, pkt, game_cfg, proc_tracker, logger,
                patterns=patterns,
                game_ip_matcher=all_m,
                game_exclude_matcher=excl_m,
                flow_tracker=flow_tracker,
                packet_factory=pkt_factory,
            )
            self.assertEqual(res, "udp_discord_udp")
            self.assertEqual(len(wd.sent), 7, f"Discord packet #{idx + 1} must NOT be cut off")
            for fake_pkt, _ in wd.sent[:6]:
                self.assertEqual(fake_pkt.payload, patterns.discord_udp)

        # 2. Fortnite Game UDP on AWS IP (in ipset-all) port 15009:
        # Packet #1 and #2 -> ACTIVE_GAME_UDP.bin x12 + original (13 packets).
        # Packet #3 -> cutoff=2 -> passthrough (1 packet).
        game_payload = b"\x80\x01\x02\x03" + b"X" * 40
        game_raw = (
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + 8 + len(game_payload), 2, 0, 64, 17, 0,
                socket.inet_aton("192.168.1.10"), socket.inet_aton("18.133.164.208"),
            )
            + struct.pack("!HHHH", 56000, 15009, 8 + len(game_payload), 0)
            + game_payload
        )
        for idx in range(2):
            wd.sent.clear()
            pkt = _MockPacket(game_raw, dst_addr="18.133.164.208", src_port=56000, dst_port=15009, is_udp=True)
            res = core_main.handle_packet(
                wd, pkt, game_cfg, proc_tracker, logger,
                patterns=patterns,
                game_ip_matcher=all_m,
                game_exclude_matcher=excl_m,
                flow_tracker=flow_tracker,
                packet_factory=pkt_factory,
            )
            self.assertEqual(res, "udp_game_udp")
            self.assertEqual(len(wd.sent), 13, f"Game UDP packet #{idx + 1} must send 12 fakes + 1 real")
            self.assertEqual(wd.sent[0][0].payload, patterns.game_udp)

        wd.sent.clear()
        pkt3 = _MockPacket(game_raw, dst_addr="18.133.164.208", src_port=56000, dst_port=15009, is_udp=True)
        res3 = core_main.handle_packet(
            wd, pkt3, game_cfg, proc_tracker, logger,
            patterns=patterns,
            game_ip_matcher=all_m,
            game_exclude_matcher=excl_m,
            flow_tracker=flow_tracker,
            packet_factory=pkt_factory,
        )
        self.assertEqual(res3, "passthrough")
        self.assertEqual(len(wd.sent), 1, "Game UDP packet #3 must pass through directly (cutoff=2)")

        # 3. Non-ipset local/RU IP on port 15009 must NOT get Game UDP fake flood
        wd.sent.clear()
        local_raw = (
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + 8 + len(game_payload), 3, 0, 64, 17, 0,
                socket.inet_aton("192.168.1.10"), socket.inet_aton("192.168.1.50"),
            )
            + struct.pack("!HHHH", 56001, 15009, 8 + len(game_payload), 0)
            + game_payload
        )
        pkt_local = _MockPacket(local_raw, dst_addr="192.168.1.50", src_port=56001, dst_port=15009, is_udp=True)
        res_local = core_main.handle_packet(
            wd, pkt_local, game_cfg, proc_tracker, logger,
            patterns=patterns,
            game_ip_matcher=all_m,
            game_exclude_matcher=excl_m,
            flow_tracker=flow_tracker,
            packet_factory=pkt_factory,
        )
        self.assertEqual(res_local, "passthrough")
        self.assertEqual(len(wd.sent), 1)

    def test_stateful_dpi_retransmits_do_not_wrap_subnet_back_to_broken_strategy(self) -> None:
        # When 2 sockets start on level 0 (broken) and each retransmits 5 times on a
        # statefully blackholed 5-tuple, the /24 subnet must escalate 0 -> 1 and STAY at 1
        # (NOT blame untested level 1/2/3 and wrap back to level 0 with a 180s cooldown!).
        repo = Path(__file__).resolve().parent.parent
        cfg = core_main.load_config(repo / "config.json")
        split_cfg = core_main.AppConfig(**{**cfg.__dict__, "strategy": "split"})
        patterns = core_main.load_patterns("bin")
        proc_tracker = core_main.ProcessTracker([])
        flow_tracker = FlowTracker()
        logger = logging.getLogger("test.kanso.fallback")
        wd = _DummyWinDivert()
        pkt_factory = lambda raw, interface, direction: _MockPacket(raw, dst_addr="104.18.12.27", dst_port=443)
        ch = build_fake_client_hello("www.youtube.com")
        for src_port in (60001, 60002):
            raw = _make_ipv4_tcp(ch, src_port=src_port, dst_port=443, seq=10000 + src_port)
            for _retransmit in range(5):
                pkt = _MockPacket(raw, dst_addr="104.18.12.27", src_port=src_port, dst_port=443, seq_num=10000 + src_port)
                core_main.handle_packet(
                    wd, pkt, split_cfg, proc_tracker, logger,
                    patterns=patterns, flow_tracker=flow_tracker, packet_factory=pkt_factory,
                )
        # Subnet escalated cleanly from 0 -> 1 and did NOT wrap back to 0!
        self.assertEqual(flow_tracker.fallback_level("104.18.12.27"), 1)
        # Office/Edge/ChatGPT must remain protected even under Game Mode ipset-all
        self.assertTrue(core_main.is_protected_ru_domain("substrate.office.com"))
        self.assertTrue(core_main.is_protected_ru_domain("ws.chatgpt.com"))
        self.assertTrue(core_main.is_protected_ru_domain("arm-ring.msedge.net"))

    def test_v222_game_stun_cutoff_and_epic_ipset_exclusion(self) -> None:
        repo = Path(__file__).resolve().parent.parent
        cfg = core_main.load_config(repo / "config.json")
        game_cfg = core_main.AppConfig(**{**cfg.__dict__, "game_mode": True})
        patterns = core_main.load_patterns("bin")
        all_m, excl_m = core_main.load_game_ip_matchers(repo / "lists")
        proc_tracker = core_main.ProcessTracker([])
        flow_tracker = FlowTracker()
        logger = logging.getLogger("test.kanso.v222")
        wd = _DummyWinDivert()

        # 1) Epic Games locker API (mcp-gc.live.fngw.ol.epicgames.com -> 104.18.13.166, inside ipset-all)
        #    and DoH (dns.google.com, mozilla.cloudflare-dns.com) must pass through untouched
        #    when fortnite service is OFF, even in Game Mode.
        tcp_factory = lambda raw, interface, direction: _MockPacket(raw, dst_addr="104.18.13.166", dst_port=443)
        for host, ip in (
            ("mcp-gc.live.fngw.ol.epicgames.com", "104.18.13.166"),
            ("dns.google.com", "8.8.8.8"),
            ("mozilla.cloudflare-dns.com", "162.159.61.4"),
        ):
            wd.sent.clear()
            ch = build_fake_client_hello(host)
            raw = _make_ipv4_tcp(ch, src_port=51111, dst_port=443, seq=5000)
            pkt = _MockPacket(raw, dst_addr=ip, src_port=51111, dst_port=443, seq_num=5000)
            res = core_main.handle_packet(
                wd, pkt, game_cfg, proc_tracker, logger,
                patterns=patterns, game_ip_matcher=all_m, game_exclude_matcher=excl_m,
                flow_tracker=flow_tracker, packet_factory=tcp_factory,
            )
            self.assertEqual(res, "passthrough", f"{host} must NOT be hijacked by ipset-all")
            self.assertEqual(len(wd.sent), 1)

        # If user explicitly adds epicgames.com (fortnite toggle ON), target_matcher overrides exclusion.
        wd.sent.clear()
        explicit_cfg = core_main.AppConfig(**{**game_cfg.__dict__, "target_domains": ("epicgames.com",)})
        ch_epic = build_fake_client_hello("mcp-gc.live.fngw.ol.epicgames.com")
        raw_epic = _make_ipv4_tcp(ch_epic, src_port=51112, dst_port=443, seq=6000)
        pkt_epic = _MockPacket(raw_epic, dst_addr="104.18.13.166", src_port=51112, dst_port=443, seq_num=6000)
        res_explicit = core_main.handle_packet(
            wd, pkt_epic, explicit_cfg, proc_tracker, logger,
            patterns=patterns, game_ip_matcher=all_m, game_exclude_matcher=excl_m,
            flow_tracker=flow_tracker, packet_factory=tcp_factory,
        )
        self.assertEqual(res_explicit, "zapret_alt2")

        # 2) Game Mode STUN keepalive on non-Discord port (13.50.41.43:34778, 104B RFC5389 STUN):
        #    Packets #1 and #2 get ACTIVE_DISCORD_UDP.bin x6; packet #3+ MUST pass through (cutoff=2).
        stun_payload = b"\x00\x01\x00\x54\x21\x12\xa4\x42" + b"\x00" * 96
        stun_raw = (
            struct.pack(
                "!BBHHHBBH4s4s",
                0x45, 0, 20 + 8 + len(stun_payload), 9, 0, 64, 17, 0,
                socket.inet_aton("192.168.1.101"), socket.inet_aton("13.50.41.43"),
            )
            + struct.pack("!HHHH", 59000, 34778, 8 + len(stun_payload), 0)
            + stun_payload
        )
        udp_factory = lambda raw, interface, direction: _MockPacket(raw, is_udp=True)
        for idx in range(2):
            wd.sent.clear()
            pkt = _MockPacket(stun_raw, dst_addr="13.50.41.43", src_port=59000, dst_port=34778, is_udp=True)
            res = core_main.handle_packet(
                wd, pkt, game_cfg, proc_tracker, logger,
                patterns=patterns, game_ip_matcher=all_m, game_exclude_matcher=excl_m,
                flow_tracker=flow_tracker, packet_factory=udp_factory,
            )
            self.assertEqual(res, "udp_discord_udp")
            self.assertEqual(len(wd.sent), 7, f"Game STUN packet #{idx + 1} must send 6 fakes + 1 real")

        wd.sent.clear()
        pkt3 = _MockPacket(stun_raw, dst_addr="13.50.41.43", src_port=59000, dst_port=34778, is_udp=True)
        res3 = core_main.handle_packet(
            wd, pkt3, game_cfg, proc_tracker, logger,
            patterns=patterns, game_ip_matcher=all_m, game_exclude_matcher=excl_m,
            flow_tracker=flow_tracker, packet_factory=udp_factory,
        )
        self.assertEqual(res3, "passthrough", "Game STUN keepalive #3 must be cut off to prevent ping spikes")
        self.assertEqual(len(wd.sent), 1)

    def test_gui_serve_window_accepts_start_minimized(self) -> None:
        calls: dict[str, object] = {}

        class _FakeWindow:
            def destroy(self) -> None:
                pass

        class _FakeWebview:
            def create_window(self, **kwargs: object) -> _FakeWindow:
                calls["hidden"] = kwargs.get("hidden")
                return _FakeWindow()

            def start(self, **kwargs: object) -> None:
                calls["started"] = True

        with tempfile.TemporaryDirectory() as td:
            repo = Path(__file__).resolve().parent.parent
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text((repo / "config.json").read_text(encoding="utf-8"), encoding="utf-8")
            eng = BypassEngine(cfg_path)
            try:
                rc = gui._serve_window(_FakeWebview(), eng, start_minimized=True)
                self.assertEqual(rc, 0)
                self.assertIs(calls["hidden"], True)
                self.assertIs(calls["started"], True)
            finally:
                eng.shutdown()

    def test_v224_worker_saved_only_after_successful_probe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(__file__).resolve().parent.parent
            cfg_path = Path(td) / "config.json"
            raw_cfg = json.loads((repo / "config.json").read_text(encoding="utf-8-sig"))
            raw_cfg["tg_ws_worker"] = "working.workers.dev"
            cfg_path.write_text(json.dumps(raw_cfg), encoding="utf-8")
            eng = BypassEngine(cfg_path)
            try:
                with patch("engine.check_tg_worker", return_value=(False, "Worker timeout")):
                    st_fail = eng.test_tg_worker("https://broken.workers.dev/")
                self.assertFalse(st_fail["worker_ok"])
                self.assertEqual(st_fail["tg_ws_worker"], "working.workers.dev")
                saved_after_fail = json.loads(cfg_path.read_text(encoding="utf-8"))
                self.assertEqual(saved_after_fail["tg_ws_worker"], "working.workers.dev")

                with patch("engine.check_tg_worker", return_value=(True, "Worker OK")):
                    st_ok = eng.test_tg_worker("https://new-good.workers.dev/")
                self.assertTrue(st_ok["worker_ok"])
                self.assertEqual(st_ok["tg_ws_worker"], "new-good.workers.dev")

                st_clear = eng.test_tg_worker("")
                self.assertTrue(st_clear["worker_ok"])
                self.assertEqual(st_clear["tg_ws_worker"], "")
            finally:
                eng.shutdown()

    def test_v224_tg_tcp_fallback_blocked_by_default_and_configurable(self) -> None:
        import tg_ws_bridge

        def _fake_socks_client() -> tuple[socket.socket, socket.socket]:
            s_srv, s_cli = socket.socketpair()
            return s_srv, s_cli

        # Default: allow_tcp_fallback=False must NOT invoke _pump_tcp
        bridge_default = tg_ws_bridge.TelegramWsBridge(port=0)
        srv_sock, cli_sock = _fake_socks_client()
        try:
            with (
                patch.object(bridge_default, "_socks5_handshake", return_value=("149.154.167.50", 443)),
                patch.object(bridge_default, "_connect_ws", side_effect=ConnectionError("wss down")),
                patch.object(bridge_default, "_pump_tcp") as mock_tcp,
            ):
                cli_sock.sendall(b"\x16\x03\x01\x00\x05" + b"X" * 64)
                bridge_default._handle_client(srv_sock)
                mock_tcp.assert_not_called()
        finally:
            cli_sock.close()

        # Opt-in: allow_tcp_fallback=True invokes _pump_tcp on allowed Telegram DC
        bridge_opt_in = tg_ws_bridge.TelegramWsBridge(port=0, allow_tcp_fallback=True)
        srv_sock2, cli_sock2 = _fake_socks_client()
        try:
            with (
                patch.object(bridge_opt_in, "_socks5_handshake", return_value=("149.154.167.50", 443)),
                patch.object(bridge_opt_in, "_connect_ws", side_effect=ConnectionError("wss down")),
                patch.object(bridge_opt_in, "_pump_tcp") as mock_tcp2,
            ):
                cli_sock2.sendall(b"\x16\x03\x01\x00\x05" + b"X" * 64)
                bridge_opt_in._handle_client(srv_sock2)
                mock_tcp2.assert_called_once()
        finally:
            cli_sock2.close()

    def test_v224_cli_main_respects_shared_single_instance_mutex(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(__file__).resolve().parent.parent
            cfg_path = Path(td) / "config.json"
            raw_cfg = json.loads((repo / "config.json").read_text(encoding="utf-8-sig"))
            raw_cfg["log_file"] = ""
            cfg_path.write_text(json.dumps(raw_cfg), encoding="utf-8")
            with (
                patch.object(core_main, "_acquire_cli_single_instance_mutex", return_value=None),
                patch.object(core_main, "run_proxy") as mock_run,
            ):
                rc = core_main.main(["-c", str(cfg_path)])
            self.assertEqual(rc, 1)
            mock_run.assert_not_called()

    def test_v224_autostart_repair_if_stale(self) -> None:
        import types
        import tray as app_tray

        with tempfile.TemporaryDirectory() as td:
            existing_exe = Path(td) / "Kanso.exe"
            existing_exe.write_bytes(b"MZ")
            missing_exe = Path(td) / "MovedAway" / "Kanso.exe"
            xml_missing = (
                '<?xml version="1.0" encoding="UTF-16"?>'
                '<Task><Actions><Exec>'
                f'<Command>"{missing_exe}"</Command>'
                '</Exec></Actions></Task>'
            ).encode("utf-16")
            xml_valid = (
                '<?xml version="1.0" encoding="UTF-16"?>'
                '<Task><Actions><Exec>'
                f'<Command>"{existing_exe}"</Command>'
                '</Exec></Actions></Task>'
            ).encode("utf-16")

            fake_ok_missing = types.SimpleNamespace(returncode=0, stdout=xml_missing, stderr=b"")
            fake_ok_valid = types.SimpleNamespace(returncode=0, stdout=xml_valid, stderr=b"")

            with (
                patch.object(app_tray.sys, "platform", "win32"),
                patch.object(app_tray, "_scheduler_path", return_value="schtasks.exe"),
                patch.object(app_tray.subprocess, "run", return_value=fake_ok_missing),
                patch.object(app_tray, "set_autostart_enabled", return_value=(True, "ok")) as mock_set,
            ):
                repaired, _ = app_tray.repair_autostart_if_stale(f'"{existing_exe}" --minimized')
            self.assertTrue(repaired)
            mock_set.assert_called_once_with(True, f'"{existing_exe}" --minimized')

            with (
                patch.object(app_tray.sys, "platform", "win32"),
                patch.object(app_tray, "_scheduler_path", return_value="schtasks.exe"),
                patch.object(app_tray.subprocess, "run", return_value=fake_ok_valid),
                patch.object(app_tray, "set_autostart_enabled", return_value=(True, "ok")) as mock_set2,
            ):
                repaired2, _ = app_tray.repair_autostart_if_stale(f'"{existing_exe}" --minimized')
            self.assertFalse(repaired2)
            mock_set2.assert_not_called()

    def test_v224_rkn_download_backup_user_agent_and_custom_domains_preserved(self) -> None:
        import autotune as app_autotune

        seen_ua: list[str] = []
        body_lines = "\n".join(f"blocked{i}.example" for i in range(120)).encode("utf-8")

        class _FakeResp:
            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                pass

            def read(self, limit: int = -1) -> bytes:
                return body_lines if limit < 0 else body_lines[:limit]

        def _fake_urlopen(req: object, timeout: float = 8.0) -> _FakeResp:
            seen_ua.append(req.get_header("User-agent"))  # type: ignore[attr-defined]
            return _FakeResp()

        with tempfile.TemporaryDirectory() as td:
            lists_dir = Path(td) / "lists"
            lists_dir.mkdir()
            out_file = lists_dir / "rkn_domains.txt"
            out_file.write_text("old.example\n", encoding="utf-8")

            with patch.object(app_autotune.urllib.request, "urlopen", side_effect=_fake_urlopen):
                ok, count, _ = app_autotune.download_rkn_registry(lists_dir, urls=("https://example.invalid/list",))
            self.assertTrue(ok)
            self.assertEqual(count, 120)
            self.assertEqual(seen_ua, ["Kanso/2.3.0"])
            self.assertEqual((lists_dir / "rkn_domains.txt.bak").read_text(encoding="utf-8"), "old.example\n")

            # Verify custom_domains survives settings update
            repo = Path(__file__).resolve().parent.parent
            cfg_path = Path(td) / "config.json"
            raw_cfg = json.loads((repo / "config.json").read_text(encoding="utf-8-sig"))
            raw_cfg["custom_domains"] = ["my-custom-site.org"]
            cfg_path.write_text(json.dumps(raw_cfg), encoding="utf-8")
            eng = BypassEngine(cfg_path)
            try:
                eng.update_settings(tg_ws_allow_tcp_fallback=True)
                st = eng.get_state()
                self.assertEqual(st["custom_domains"], ["my-custom-site.org"])
                self.assertTrue(st["tg_ws_allow_tcp_fallback"])
            finally:
                eng.shutdown()

    def test_v224_tg_dc_fallbacks_and_startup_proxy_notice(self) -> None:
        import tg_ws_bridge

        # DC1, DC3, DC5 MUST NOT try DC2/DC4 gateway 149.154.167.220 (TLS cert mismatch)
        for dc in (1, 3, 5):
            self.assertNotIn("149.154.167.220", tg_ws_bridge._DC_WS_FALLBACK_IPS[dc])
        for dc in (2, 4):
            self.assertIn("149.154.167.220", tg_ws_bridge._DC_WS_FALLBACK_IPS[dc])
        self.assertNotIn("149.154.175.205", tg_ws_bridge._DC_WS_FALLBACK_IPS[5])

        # Bridge logs system-proxy warning immediately on start (before first TG client connects)
        bridge = tg_ws_bridge.TelegramWsBridge(port=0)
        with patch.object(bridge, "_log_system_proxy_notice_once") as mock_notice:
            bridge.start()
            try:
                mock_notice.assert_called_once()
                bridge.reset_network_state()
                self.assertFalse(getattr(bridge, "_sys_proxy_checked", False))
            finally:
                bridge.stop()

    def test_v230_version_game_profiles_discord_endpoint_and_blob_safety(self) -> None:
        import engine as app_engine

        self.assertEqual(app_engine.APP_VERSION, "2.3.0")
        self.assertEqual(core_main._safe_bin_filename("../evil.bin"), "ACTIVE_DISCORD_UDP.bin")
        self.assertEqual(core_main._safe_bin_filename("quic_initial_www_google_com.bin"), "quic_initial_www_google_com.bin")
        blobs = core_main.list_discord_fake_blobs("bin")
        self.assertIn("ACTIVE_DISCORD_UDP.bin", blobs)
        self.assertNotIn("tls_clienthello_www_google_com.bin", blobs)

        self.assertEqual(app_engine._describe_discord_endpoint("104.29.149.39:19298"), "Cloudflare (104.29.149.39:19298)")
        self.assertEqual(app_engine._describe_discord_endpoint("35.217.53.23:50003"), "GCP (35.217.53.23:50003)")

        with tempfile.TemporaryDirectory() as td:
            repo = Path(__file__).resolve().parent.parent
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text((repo / "config.json").read_text(encoding="utf-8"), encoding="utf-8")
            eng = BypassEngine(cfg_path)
            try:
                st = eng.get_state()
                self.assertEqual(st["version"], "2.3.0")
                self.assertEqual(st["game_udp_profile"], "all")

                st_fn = eng.update_settings(game_udp_profile="fortnite")
                self.assertEqual(st_fn["game_udp_profile"], "fortnite")
                raw = json.loads(cfg_path.read_text(encoding="utf-8"))
                self.assertEqual(raw["udp"]["game_udp_port_ranges"], [[7777, 9999], [15000, 15999]])

                st_src = eng.update_settings(game_udp_profile="source")
                self.assertEqual(st_src["game_udp_profile"], "source")

                with self.assertRaises(ValueError):
                    eng.update_settings(game_udp_profile="unknown")

                st_blob = eng.update_settings(discord_fake_blob="../bad.bin")
                self.assertEqual(st_blob["discord_fake_blob"], "ACTIVE_DISCORD_UDP.bin")
            finally:
                eng.shutdown()

    def test_v230_network_key_legacy_fallback_and_tg_dc_probe_and_updater(self) -> None:
        import autotune as app_autotune
        import diagnostics as app_diag
        import tg_ws_bridge

        # Legacy gw#ifindex profile still applies when new DNS-hashed key is not yet saved
        with tempfile.TemporaryDirectory() as td:
            repo = Path(__file__).resolve().parent.parent
            cfg_path = Path(td) / "config.json"
            cfg_path.write_text((repo / "config.json").read_text(encoding="utf-8"), encoding="utf-8")
            prof_path = Path(td) / "network_profiles.json"
            prof_path.write_text(
                json.dumps({"192.168.1.1#7": {"name": "Legacy", "strategy": "split", "patch": {}}}),
                encoding="utf-8",
            )
            with (
                patch.object(app_autotune, "_get_legacy_network_key", return_value="192.168.1.1#7"),
                patch.object(app_autotune, "_get_network_dns_ipv6_signature", return_value="deadbeef"),
            ):
                self.assertEqual(app_autotune.get_network_key(), "192.168.1.1#7@deadbeef")
                self.assertEqual(app_autotune.apply_saved_network_profile(cfg_path), "Legacy")

        # probe_telegram_dcs reports DC1..DC5 cleanly
        class _FakeWs:
            def close(self) -> None:
                pass

        def _fake_connect(host: str, **kwargs: object) -> _FakeWs:
            if host.startswith("kws2") or host.startswith("kws4"):
                return _FakeWs()
            raise OSError("timed out")

        with patch.object(tg_ws_bridge.WebSocketClient, "connect", side_effect=_fake_connect):
            res = tg_ws_bridge.probe_telegram_dcs(timeout=0.5)
        self.assertEqual([r["dc"] for r in res], [1, 2, 3, 4, 5])
        self.assertEqual([r["ok"] for r in res], [False, True, False, True, False])

        # check_for_updates detects newer version and handles up-to-date
        class _FakeResp:
            def __init__(self, payload: dict[str, object]) -> None:
                self._b = json.dumps(payload).encode("utf-8")

            def __enter__(self) -> "_FakeResp":
                return self

            def __exit__(self, *args: object) -> None:
                pass

            def read(self, n: int = -1) -> bytes:
                return self._b

        with patch("urllib.request.urlopen", return_value=_FakeResp({
            "tag_name": "v2.4.0",
            "html_url": "https://github.com/jezevi/Kanso/releases/tag/v2.4.0",
            "assets": [{"name": "Kanso-Portable-Win64.zip", "size": 123, "digest": "sha256:abc"}],
        })):
            upd = app_diag.check_for_updates("2.3.0")
        self.assertTrue(upd["ok"])
        self.assertTrue(upd["has_update"])
        self.assertEqual(upd["latest"], "2.4.0")

        with patch("urllib.request.urlopen", return_value=_FakeResp({
            "tag_name": "v2.3.0",
            "html_url": "https://github.com/jezevi/Kanso/releases/tag/v2.3.0",
            "assets": [],
        })):
            upd_same = app_diag.check_for_updates("2.3.0")
        self.assertTrue(upd_same["ok"])
        self.assertFalse(upd_same["has_update"])


if __name__ == "__main__":
    unittest.main()
