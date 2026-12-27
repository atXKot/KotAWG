"""Unit tests verifying 3 routing modes, IP-DoH/198.19 Fake-IP, AmneziaVPN interception, and route tester."""

from __future__ import annotations

import sys
import unittest

import yaml

from config_builder.generator import (
    DIRECT_PHYSICAL_PROXY_NAME,
    GOOGLE_CLOUDFLARE_DOH,
    NETGATE_FAKE_IP_RANGE,
    TUN_DEVICE_NAME,
    TUNNEL_1_PROXY_NAME,
    generate_mihomo_config,
)
from config_builder.models import AppConfig, RoutingMode, RoutingRule, RuleType, StreamType
from network.route_tester import test_route
from utils.formatting import sanitize_domain


class TestKotAWGThreeModes(unittest.TestCase):
    def test_sanitize_domain_flat_rules(self) -> None:
        self.assertEqual(sanitize_domain("https://YouTube.com/watch?v=123"), "youtube.com")
        self.assertEqual(sanitize_domain("*.openai.com"), "openai.com")
        self.assertEqual(sanitize_domain("госуслуги.рф"), "xn--c1aapkosapc.xn--p1ai")
        with self.assertRaises(ValueError):
            sanitize_domain("sub.*.example.com")

    def test_mode_1_split_ru_vpn(self) -> None:
        """Mode 1: RU -> Ethernet 3, Foreign -> AmneziaVPN, Fake-IP 198.19/16, IP-DoH, Sniffer ON."""
        cfg = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, intercept_external_vpn=True)
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_host_cidrs=["153.76.151.108/32"],
            external_vpn_dns=["100.64.0.1", "8.8.4.4"],
        )
        parsed = yaml.safe_load(res.yaml_text)

        # 100% ALL DNS strictly via AmneziaVPN's internal SmartDNS (100.64.0.1) — ZERO direct DNS leaks!
        self.assertEqual(parsed["dns"]["fake-ip-range"], NETGATE_FAKE_IP_RANGE)
        self.assertFalse(parsed["dns"]["respect-rules"])
        self.assertEqual(
            parsed["dns"]["nameserver"],
            [
                "udp://100.64.0.1:53#TUNNEL-1",
                "tcp://100.64.0.1:53#TUNNEL-1",
            ],
        )
        self.assertNotIn("direct-nameserver", parsed["dns"])
        # RU domains keep 100.64.0.1 as priority #1 and Amnezia's 2nd DNS (8.8.4.4) strictly inside #TUNNEL-1
        ru_policy = parsed["dns"]["nameserver-policy"]
        self.assertEqual(
            ru_policy["+.ru"],
            [
                "udp://100.64.0.1:53#TUNNEL-1",
                "tcp://100.64.0.1:53#TUNNEL-1",
                "https://8.8.4.4/dns-query#TUNNEL-1",
            ],
        )
        self.assertIn("geosite:category-ru", ru_policy)
        self.assertIn("+.vk.com", ru_policy)
        for servers in ru_policy.values():
            for srv in servers:
                self.assertTrue(srv.endswith("#TUNNEL-1"))
        self.assertNotIn("8.8.4.4:53", parsed["tun"]["dns-hijack"])
        self.assertIn("IP-CIDR,8.8.4.4/32,TUNNEL-1,no-resolve", parsed["rules"])
        self.assertTrue(parsed["sniffer"]["enable"])
        self.assertTrue(parsed["sniffer"]["sniff"]["TLS"]["override-destination"])
        self.assertTrue(parsed["sniffer"]["sniff"]["QUIC"]["override-destination"])
        self.assertEqual(parsed["tun"]["device"], TUN_DEVICE_NAME)
        self.assertFalse(parsed["tun"]["strict-route"])
        self.assertEqual(parsed["tun"]["mtu"], 1500)
        expected_routes = (
            ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
            if sys.platform == "darwin"
            else ["0.0.0.0/1", "128.0.0.0/1"]
        )
        self.assertEqual(parsed["tun"]["route-address"], expected_routes)
        self.assertNotIn("route-exclude-address", parsed["tun"])
        # Anti-FakeIP-Poisoning: dns-hijack MUST NOT hijack 100.64.0.1:53 or use wildcard any:53!
        hijack = parsed["tun"]["dns-hijack"]
        self.assertNotIn("any:53", hijack)
        self.assertNotIn("100.64.0.1:53", hijack)
        self.assertIn("1.1.1.1:53", hijack)
        self.assertIn("198.19.0.2:53", hijack)

        proxies = {p["name"]: p for p in parsed["proxies"]}
        self.assertEqual(proxies[DIRECT_PHYSICAL_PROXY_NAME]["interface-name"], "Ethernet 3")
        self.assertTrue(proxies[DIRECT_PHYSICAL_PROXY_NAME]["udp"])
        self.assertEqual(proxies[TUNNEL_1_PROXY_NAME]["interface-name"], "AmneziaVPN")
        self.assertTrue(proxies[TUNNEL_1_PROXY_NAME]["udp"])

        rules = parsed["rules"]
        self.assertEqual(rules[0], f"IP-CIDR,153.76.151.108/32,{DIRECT_PHYSICAL_PROXY_NAME},no-resolve")
        # mihomo.exe must NOT be routed to DIRECT-PHYSICAL (prevents silent loopback leak)
        self.assertNotIn(f"PROCESS-NAME,mihomo.exe,{DIRECT_PHYSICAL_PROXY_NAME}", rules)
        # 100.64.0.1 and 100.64.0.0/10 MUST route into TUNNEL-1
        self.assertIn("IP-CIDR,100.64.0.1/32,TUNNEL-1,no-resolve", rules)
        self.assertIn("IP-CIDR,100.64.0.0/10,TUNNEL-1,no-resolve", rules)
        # Third-party browser DoH/DoT blocked so Chrome/Edge/Firefox use 100.64.0.1
        self.assertIn("DOMAIN,dns.google,REJECT", rules)
        self.assertIn("DOMAIN,cloudflare-dns.com,REJECT", rules)
        self.assertIn("DST-PORT,853,REJECT", rules)
        # All Google (incl. google.ru) & AI MUST appear before RU preset
        google_ru_idx = rules.index("DOMAIN-SUFFIX,google.ru,TUNNEL-1")
        ai_idx = rules.index("DOMAIN-SUFFIX,chatgpt.com,TUNNEL-1")
        ru_idx = rules.index(f"GEOSITE,category-ru,{DIRECT_PHYSICAL_PROXY_NAME}")
        self.assertLess(google_ru_idx, ru_idx)
        self.assertLess(ai_idx, ru_idx)
        self.assertIn("GEOSITE,google,TUNNEL-1", rules)
        self.assertIn("GEOSITE,openai,TUNNEL-1", rules)
        self.assertEqual(rules[-1], "MATCH,TUNNEL-1")

    def test_ai_killswitch_when_amnezia_offline(self) -> None:
        """When AmneziaVPN is NOT connected, AI domains must be REJECTed (zero region leak!)."""
        cfg = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, intercept_external_vpn=True)
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="",
        )
        parsed = yaml.safe_load(res.yaml_text)
        rules = parsed["rules"]
        self.assertIn("DOMAIN-SUFFIX,chatgpt.com,REJECT", rules)
        self.assertIn("DOMAIN-SUFFIX,gemini.google.com,REJECT", rules)
        gemini_proc = "Gemini" if sys.platform != "win32" else "Gemini.exe"
        self.assertIn(f"PROCESS-NAME,{gemini_proc},REJECT", rules)
        self.assertFalse(parsed["tun"]["strict-route"])

    def test_mode_2_all_vpn(self) -> None:
        """Mode 2: All internet traffic goes through AmneziaVPN (only LAN & Anti-Loop go DIRECT)."""
        cfg = AppConfig(routing_mode=RoutingMode.ALL_VPN, intercept_external_vpn=True)
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_host_cidrs=["153.76.151.108/32"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        rules = parsed["rules"]
        self.assertNotIn(f"GEOSITE,category-ru,{DIRECT_PHYSICAL_PROXY_NAME}", rules)
        amnezia_proc = "AmneziaVPN" if sys.platform != "win32" else "AmneziaVPN.exe"
        self.assertIn(f"PROCESS-NAME,{amnezia_proc},{DIRECT_PHYSICAL_PROXY_NAME}", rules)
        self.assertEqual(rules[-1], "MATCH,TUNNEL-1")

    def test_mode_3_all_direct_ru(self) -> None:
        """Mode 3: All internet traffic goes directly through Ethernet 3 bypassing AmneziaVPN."""
        cfg = AppConfig(routing_mode=RoutingMode.ALL_DIRECT, intercept_external_vpn=True)
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
        )
        parsed = yaml.safe_load(res.yaml_text)
        self.assertEqual(parsed["rules"][-1], f"MATCH,{DIRECT_PHYSICAL_PROXY_NAME}")

    def test_route_tester_all_three_modes(self) -> None:
        # Mode 1: split
        cfg1 = AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            rules=[RoutingRule(RuleType.DOMAIN_SUFFIX, "custom-direct.com", StreamType.DIRECT)],
        )
        self.assertEqual(
            test_route("online.sberbank.ru", cfg1, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.DIRECT,
        )
        self.assertEqual(
            test_route("chatgpt.com", cfg1, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.TUNNEL_1,
        )
        self.assertEqual(
            test_route("claude.ai", cfg1, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.TUNNEL_1,
        )
        self.assertEqual(
            test_route("youtube.com", cfg1, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.TUNNEL_1,
        )
        self.assertEqual(
            test_route("custom-direct.com", cfg1, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.DIRECT,
        )

        # Mode 2: all VPN (even sberbank.ru -> VPN, but AmneziaVPN still Anti-Loop DIRECT)
        import sys

        cfg2 = AppConfig(routing_mode=RoutingMode.ALL_VPN)
        self.assertEqual(
            test_route("online.sberbank.ru", cfg2, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.TUNNEL_1,
        )
        amnezia_proc = "AmneziaVPN" if sys.platform != "win32" else "AmneziaVPN.exe"
        self.assertEqual(
            test_route(amnezia_proc, cfg2, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.DIRECT,
        )

        # Mode 3: all direct (even youtube.com -> DIRECT)
        cfg3 = AppConfig(routing_mode=RoutingMode.ALL_DIRECT)
        self.assertEqual(
            test_route("youtube.com", cfg3, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.DIRECT,
        )

    def test_custom_settings_and_yaml_mtu(self) -> None:
        """Custom MTU, Fake-IP, DoH/AI toggles, and GeoIP/GeoSite URLs persist and reflect in YAML."""
        cfg = AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            tun_mtu=1380,
            tun_stack="gvisor",
            fake_ip_range="198.20.0.1/16",
            all_dns_via_amnezia=False,
            block_browser_doh=False,
            force_google_ai_via_vpn=False,
            ai_killswitch_when_offline=False,
            sniffer_override_destination=False,
            use_split_slash1_routes=False,
            tcp_concurrent=True,
            geoip_url="https://example.com/custom-geoip.dat",
            geosite_url="https://example.com/custom-geosite.dat",
        )
        restored = AppConfig.from_dict(cfg.to_dict())
        self.assertEqual(restored.tun_mtu, 1380)
        self.assertEqual(restored.tun_stack, "gvisor")
        self.assertEqual(restored.fake_ip_range, "198.20.0.1/16")
        self.assertFalse(restored.all_dns_via_amnezia)
        self.assertFalse(restored.block_browser_doh)
        self.assertFalse(restored.force_google_ai_via_vpn)
        self.assertFalse(restored.ai_killswitch_when_offline)
        self.assertFalse(restored.sniffer_override_destination)
        self.assertFalse(restored.use_split_slash1_routes)
        self.assertTrue(restored.tcp_concurrent)
        self.assertEqual(restored.geoip_url, "https://example.com/custom-geoip.dat")
        self.assertEqual(restored.geosite_url, "https://example.com/custom-geosite.dat")

        res = generate_mihomo_config(
            app_config=restored,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        self.assertEqual(parsed["tun"]["mtu"], 1380)
        self.assertEqual(parsed["tun"]["stack"], "gvisor")
        self.assertNotIn("route-address", parsed["tun"])
        self.assertEqual(parsed["dns"]["fake-ip-range"], "198.20.0.1/16")
        self.assertTrue(parsed["tcp-concurrent"])
        self.assertFalse(parsed["sniffer"]["sniff"]["TLS"]["override-destination"])
        self.assertNotIn("DOMAIN,dns.google,REJECT", parsed["rules"])
        self.assertNotIn("DOMAIN-SUFFIX,chatgpt.com,TUNNEL-1", parsed["rules"])

    def test_mtu_default_1500_and_state_store_persistence(self) -> None:
        """Default MTU is 1500; user-modified MTU persists across restarts (even 1280); legacy unedited 1280 migrates."""
        import json
        import tempfile
        from pathlib import Path

        from core.state_store import StateStore

        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "kotawg_state.json"
            store = StateStore(path=state_path)

            # Fresh config defaults to MTU = 1500
            fresh = store.load()
            self.assertEqual(fresh.tun_mtu, 1500)
            self.assertFalse(fresh.tun_mtu_user_set)

            # User changes MTU to 1360 -> persists across restart
            fresh.tun_mtu = 1360
            fresh.tun_mtu_user_set = True
            store.save(fresh)
            reloaded = StateStore(path=state_path).load()
            self.assertEqual(reloaded.tun_mtu, 1360)
            self.assertTrue(reloaded.tun_mtu_user_set)

            # User explicitly picks 1280 -> persists as 1280 across restart
            reloaded.tun_mtu = 1280
            reloaded.tun_mtu_user_set = True
            store.save(reloaded)
            reloaded_1280 = StateStore(path=state_path).load()
            self.assertEqual(reloaded_1280.tun_mtu, 1280)
            self.assertTrue(reloaded_1280.tun_mtu_user_set)

            # Legacy JSON with old hardcoded default 1280 and no tun_mtu_user_set migrates to 1500
            legacy_raw = {"routing_mode": "SPLIT_RU_VPN", "tun_mtu": 1280}
            state_path.write_text(json.dumps(legacy_raw), encoding="utf-8")
            migrated = StateStore(path=state_path).load()
            self.assertEqual(migrated.tun_mtu, 1500)

    def test_amnezia_vless_mode_dns_and_antiloop(self) -> None:
        """AmneziaVPN VLESS uses strictly Amnezia adapter DNS on port 53 (UDP+TCP) inside TUNNEL-1 & Amnezia path bypass."""
        cfg = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, intercept_external_vpn=True)
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="tun2",
            external_vpn_host_cidrs=["185.10.20.30/32"],
            external_vpn_dns=["1.1.1.1", "1.0.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        self.assertEqual(
            parsed["dns"]["nameserver"],
            [
                "udp://1.1.1.1:53#TUNNEL-1",
                "tcp://1.1.1.1:53#TUNNEL-1",
            ],
        )
        self.assertNotIn("any:53", parsed["tun"]["dns-hijack"])
        self.assertNotIn("1.1.1.1:53", parsed["tun"]["dns-hijack"])
        self.assertIn("198.19.0.2:53", parsed["tun"]["dns-hijack"])
        self.assertIn(f"PROCESS-PATH-REGEX,(?i).*amneziavpn.*,{DIRECT_PHYSICAL_PROXY_NAME}", parsed["rules"])
        xray_proc = "xray" if sys.platform != "win32" else "xray.exe"
        self.assertIn(f"PROCESS-NAME,{xray_proc},{DIRECT_PHYSICAL_PROXY_NAME}", parsed["rules"])
        self.assertIn(f"IP-CIDR,185.10.20.30/32,{DIRECT_PHYSICAL_PROXY_NAME},no-resolve", parsed["rules"])

    def test_v101_unified_route_tester_reject_and_antiloop(self) -> None:
        """Route tester mirrors real Mihomo rules: DoH REJECT, offline AI KillSwitch REJECT, and /32 VPN endpoint bypass."""
        cfg = AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            intercept_external_vpn=True,
            rules=[RoutingRule(RuleType.DOMAIN_SUFFIX, "youtube.com", StreamType.DIRECT)],
        )
        # 1. Browser DoH endpoint must report REJECT
        doh_res = test_route("dns.google", cfg, "Ethernet 3", True, "AmneziaVPN")
        self.assertTrue(doh_res.is_rejected)
        self.assertEqual(doh_res.matched_rule, "DOMAIN,dns.google,REJECT")

        # 2. Explicit user custom rules MUST override built-in Google/AI presets in Mode 1
        yt_res = test_route("youtube.com", cfg, "Ethernet 3", True, "AmneziaVPN")
        self.assertFalse(yt_res.is_rejected)
        self.assertEqual(yt_res.target_stream, StreamType.DIRECT)

        # 3. When AmneziaVPN is offline, AI KillSwitch reports REJECT (not fallback DIRECT!)
        ai_offline = test_route("chatgpt.com", cfg, "Ethernet 3", True, "")
        self.assertTrue(ai_offline.is_rejected)
        self.assertIn("REJECT", ai_offline.matched_rule)

        # 4. External VPN server /32 endpoint reports Anti-Loop DIRECT
        ep_res = test_route(
            "185.10.20.30",
            cfg,
            "Ethernet 3",
            True,
            "AmneziaVPN",
            external_vpn_host_cidrs=["185.10.20.30/32"],
        )
        self.assertFalse(ep_res.is_rejected)
        self.assertEqual(ep_res.target_stream, StreamType.DIRECT)

    def test_v101_adapter_classification_and_injection_guards(self) -> None:
        """Word-boundary virtual detection, Tailscale/bridge exclusion, CIDR & iface sanitization, and rule validation."""
        from network.interface_detector import (
            _is_external_vpn_name,
            _is_virtual_name,
        )
        from network.route_guard import _sanitize_iface, _sanitize_ipv4_cidrs

        # "Fortuna" / "NetTuning" must NOT match short 'tun' keyword
        self.assertFalse(_is_virtual_name("Fortuna Ethernet", "Realtek PCIe GbE NetTuning"))
        if sys.platform == "darwin":
            # macOS utun / bridge / awdl are virtual
            self.assertTrue(_is_virtual_name("utun3", ""))
            self.assertTrue(_is_virtual_name("awdl0", ""))
        # Radmin VPN / Tailscale / WSL must NOT be hijacked as AmneziaVPN internet tunnel
        self.assertFalse(_is_external_vpn_name("Radmin VPN", "Famatech Radmin VPN Ethernet Adapter"))
        self.assertFalse(_is_external_vpn_name("Tailscale", "Tailscale Tunnel"))
        self.assertFalse(_is_external_vpn_name("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"))
        # Legitimate AmneziaVPN / utun adapters MUST match (and own utun19 must NOT match)
        self.assertTrue(_is_external_vpn_name("utun4", "External VPN (AmneziaVPN / WireGuard)"))
        self.assertFalse(_is_external_vpn_name("utun19", "", own_tun_name="utun19"))
        self.assertTrue(_is_external_vpn_name("AmneziaVPN", "AmneziaWG Tunnel"))
        self.assertTrue(_is_external_vpn_name("tun2", "Userspace Tunnel"))

        # Interface sanitization blocks shell injection
        self.assertEqual(_sanitize_iface("en0"), "en0")
        self.assertEqual(_sanitize_iface("utun4"), "utun4")
        self.assertEqual(_sanitize_iface("en0; rm -rf /"), "")

        # Untrusted/injected strings in backup JSON are stripped by _sanitize_ipv4_cidrs
        cleaned_cidrs = _sanitize_ipv4_cidrs(
            [
                "100.64.0.1/32",
                "1.2.3.4/32'); Start-Process calc.exe; #/32",
                "$(whoami)",
                "100.64.0.0/10",
            ]
        )
        self.assertEqual(cleaned_cidrs, ["100.64.0.1/32", "100.64.0.0/10"])

        # Corrupted or comma-injected rules in kotawg_state.json are safely rejected without crashing AppConfig.from_dict
        dirty_state = {
            "routing_mode": "SPLIT_RU_VPN",
            "rules": [
                {"rule_type": "DOMAIN", "value": "evil.com,DIRECT,no-resolve", "target": "DIRECT"},
                {"rule_type": "DOMAIN-SUFFIX", "value": "valid-example.org", "target": "DIRECT"},
            ],
        }
        loaded_cfg = AppConfig.from_dict(dirty_state)
        self.assertEqual(len(loaded_cfg.rules), 1)
        self.assertEqual(loaded_cfg.rules[0].value, "valid-example.org")

    @unittest.skipUnless(sys.platform == "darwin", "macOS only")
    def test_macos_native_env_and_binary(self) -> None:
        """Verify macOS arm64 mihomo binary, utun19 device name, and macOS app process routing."""
        from core.engine import GatewayEngine

        self.assertEqual(TUN_DEVICE_NAME, "utun19")
        engine = GatewayEngine()
        ver, bin_path = engine.get_local_mihomo_version()
        self.assertIsNotNone(bin_path)
        self.assertTrue(ver.startswith("v"), f"Expected semver tag, got: {ver}")

        cfg = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, intercept_external_vpn=True)
        self.assertEqual(
            test_route("AmneziaVPN", cfg, "en0", True, "utun4").target_stream,
            StreamType.DIRECT,
        )
        self.assertEqual(
            test_route("Claude", cfg, "en0", True, "utun4").target_stream,
            StreamType.TUNNEL_1,
        )

    def test_custom_app_process_rules_and_no_builtin_game_presets(self) -> None:
        """No built-in game/P2P presets are injected; users add apps explicitly as custom PROCESS-NAME rules."""
        cfg = AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            intercept_external_vpn=True,
            rules=[
                RoutingRule(rule_type=RuleType.PROCESS_NAME, value="bf6.exe", target=StreamType.DIRECT),
            ],
        )
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        # Secure loopback binding by default (no open LAN proxy unless explicitly enabled)
        self.assertFalse(parsed["allow-lan"])
        self.assertEqual(parsed["bind-address"], "127.0.0.1")
        self.assertIn(f"PROCESS-NAME,bf6.exe,{DIRECT_PHYSICAL_PROXY_NAME}", parsed["rules"])
        self.assertEqual(test_route("bf6.exe", cfg, "Ethernet 3", True, "AmneziaVPN").target_stream, StreamType.DIRECT)

    def test_routing_rule_str_enum_coercion_and_core_check_ts(self) -> None:
        """RoutingRule coerces raw str from QVariant into Enum so generator never hits `'str' has no attribute 'value'`."""
        rule = RoutingRule(rule_type="DOMAIN-SUFFIX", value="ggsel.net", target="DIRECT")  # type: ignore[arg-type]
        self.assertIsInstance(rule.rule_type, RuleType)
        self.assertIsInstance(rule.target, StreamType)
        cfg = AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            rules=[rule],
            last_core_check_ts=1734000000.5,
        )
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        self.assertIn(f"DOMAIN-SUFFIX,ggsel.net,{DIRECT_PHYSICAL_PROXY_NAME}", parsed["rules"])
        restored = AppConfig.from_dict(cfg.to_dict())
        self.assertAlmostEqual(restored.last_core_check_ts, 1734000000.5)

    def test_audit_hardening_and_geodata_timestamp(self) -> None:
        """Audit hardening regression checks: domain/process/rule sanitization, traffic formatting, and last_geo_check_ts."""
        from utils.formatting import format_traffic_mb_gb_tb, normalize_process_name, sanitize_domain

        with self.assertRaises(ValueError):
            sanitize_domain("2001:db8::1")
        with self.assertRaises(ValueError):
            sanitize_domain("foobar")
        with self.assertRaises(ValueError):
            normalize_process_name("app,DIRECT,x.exe")
        with self.assertRaises(ValueError):
            RoutingRule(rule_type=RuleType.DOMAIN, value="a.com,DIRECT", target=StreamType.TUNNEL_1)

        self.assertEqual(format_traffic_mb_gb_tb(500), "< 0.1 МБ")
        self.assertEqual(format_traffic_mb_gb_tb(int(1023.7 * 1024 * 1024)), "1 ГБ")

        cfg = AppConfig(last_geo_check_ts=1734000456.5, ru_preset_enabled=False)
        restored = AppConfig.from_dict(cfg.to_dict())
        self.assertAlmostEqual(restored.last_geo_check_ts, 1734000456.5)
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        self.assertNotIn(f"GEOSITE,category-ru,{DIRECT_PHYSICAL_PROXY_NAME}", parsed["rules"])

    def test_mode_3_all_direct_with_vpn_exception(self) -> None:
        """Mode 3 (ALL_DIRECT) must still apply user custom VPN exceptions before MATCH,DIRECT-PHYSICAL."""
        cfg = AppConfig(
            routing_mode=RoutingMode.ALL_DIRECT,
            intercept_external_vpn=True,
            rules=[RoutingRule(rule_type=RuleType.DOMAIN_SUFFIX, value="chatgpt.com", target=StreamType.TUNNEL_1)],
        )
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        ns_policy = parsed["dns"]["nameserver-policy"]
        self.assertIn("+.chatgpt.com", ns_policy)
        self.assertIn("udp://100.64.0.1:53#TUNNEL-1", ns_policy["+.chatgpt.com"])
        rules = parsed["rules"]
        self.assertIn("IP-CIDR,100.64.0.1/32,TUNNEL-1,no-resolve", rules)
        idx_exc = rules.index("DOMAIN-SUFFIX,chatgpt.com,TUNNEL-1")
        idx_match = rules.index(f"MATCH,{DIRECT_PHYSICAL_PROXY_NAME}")
        self.assertLess(idx_exc, idx_match)
        self.assertEqual(
            test_route("chatgpt.com", cfg, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.TUNNEL_1,
        )
        self.assertEqual(
            test_route("vk.com", cfg, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.DIRECT,
        )

    def test_routing_lists_bulk_parsing_counts_and_mode3_dns(self) -> None:
        """RoutingList parses bulk domains + IPs, counts them, caps at 10, and routes DNS via AmneziaVPN."""
        from config_builder.models import MAX_ROUTING_LISTS, RoutingList, parse_routing_list_entries

        entries, d_cnt, ip_cnt, invalid = parse_routing_list_entries(
            [
                "youtube.com",
                "https://googlevideo.com/videoplayback",
                "# comment",
                "142.250.0.0/15",
                "8.8.4.4",
                "invalid entry with spaces",
            ]
        )
        self.assertEqual(d_cnt, 2)
        self.assertEqual(ip_cnt, 2)
        self.assertEqual(invalid, ["invalid entry with spaces"])
        self.assertEqual(entries, ["youtube.com", "googlevideo.com", "142.250.0.0/15", "8.8.4.4/32"])

        rlist = RoutingList(name="YouTube", entries=entries, target=StreamType.TUNNEL_1)
        cfg = AppConfig(
            routing_mode=RoutingMode.ALL_DIRECT,
            intercept_external_vpn=True,
            routing_lists=[rlist],
        )
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(res.yaml_text)
        self.assertIn("+.youtube.com", parsed["dns"]["nameserver-policy"])
        self.assertIn("DOMAIN-SUFFIX,youtube.com,TUNNEL-1", parsed["rules"])
        self.assertIn("IP-CIDR,142.250.0.0/15,TUNNEL-1,no-resolve", parsed["rules"])
        self.assertEqual(
            test_route("m.youtube.com", cfg, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.TUNNEL_1,
        )

        # Cap at MAX_ROUTING_LISTS (10) and MAX_LIST_ENTRIES (100) on load, allow empty lists
        from config_builder.models import MAX_LIST_ENTRIES

        self.assertEqual(MAX_LIST_ENTRIES, 100)
        empty_list = RoutingList.from_dict({"name": "Empty", "entries": []})
        self.assertEqual(empty_list.entries, [])

        many = [RoutingList(name=f"L{i}", entries=["example.com"]).to_dict() for i in range(15)]
        loaded = AppConfig.from_dict({"routing_lists": many})
        self.assertEqual(len(loaded.routing_lists), MAX_ROUTING_LISTS)

        big_list = RoutingList.from_dict({"name": "Big", "entries": [f"s{i}.example.com" for i in range(200)]})
        self.assertEqual(len(big_list.entries), MAX_LIST_ENTRIES)

    def test_traffic_stats_store_and_mb_gb_tb_formatting(self) -> None:
        """TrafficStatsStore tracks RU/VPN deltas across 1h/1d/1m, resets per period, and formats MB/GB/TB."""
        import tempfile
        from pathlib import Path
        from core.traffic_stats import TrafficStatsStore
        from utils.formatting import format_traffic_mb_gb_tb

        self.assertEqual(format_traffic_mb_gb_tb(0), "0 МБ")
        self.assertEqual(format_traffic_mb_gb_tb(500 * 1024 * 1024), "500 МБ")
        self.assertEqual(format_traffic_mb_gb_tb(2 * 1024 * 1024 * 1024), "2 ГБ")
        self.assertEqual(format_traffic_mb_gb_tb(2 * 1024 * 1024 * 1024 * 1024), "2 ТБ")

        with tempfile.TemporaryDirectory() as tmp:
            store = TrafficStatsStore(Path(tmp) / "stats.json")
            store.record_delta(100, 50, 300, 150)
            self.assertEqual(store.get_totals("1h"), (100, 50, 300, 150))
            self.assertEqual(store.get_totals("1m"), (100, 50, 300, 150))
            store.reset("1h")
            self.assertEqual(store.get_totals("1h"), (0, 0, 0, 0))
            self.assertEqual(store.get_totals("1m"), (100, 50, 300, 150))

    def test_mode_3_yandex_and_cloudflare_dns(self) -> None:
        """Mode 3 supports Yandex DNS (77.88.8.8/77.88.8.1) and DoH Cloudflare & Google (1.1.1.1/8.8.8.8) without Amnezia."""
        cfg_ya = AppConfig(routing_mode=RoutingMode.ALL_DIRECT, direct_dns_mode="yandex_dns")
        res_ya = generate_mihomo_config(
            app_config=cfg_ya,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
        )
        parsed_ya = yaml.safe_load(res_ya.yaml_text)
        self.assertEqual(
            parsed_ya["dns"]["nameserver"],
            [f"77.88.8.8#{DIRECT_PHYSICAL_PROXY_NAME}", f"77.88.8.1#{DIRECT_PHYSICAL_PROXY_NAME}"],
        )

        cfg_cf = AppConfig(routing_mode=RoutingMode.ALL_DIRECT, direct_dns_mode="google_cloudflare")
        res_cf = generate_mihomo_config(
            app_config=cfg_cf,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
        )
        parsed_cf = yaml.safe_load(res_cf.yaml_text)
        self.assertEqual(
            parsed_cf["dns"]["nameserver"],
            [f"{u}#{DIRECT_PHYSICAL_PROXY_NAME}" for u in GOOGLE_CLOUDFLARE_DOH],
        )

    def test_prr_p0_p3_hardening_and_performance(self) -> None:
        """Verify P0-P3 audit fixes: label_en, IP-CIDR6, IPv6 DNS filter, safe config load, stats rollup, ZipSlip/ZipBomb."""
        import json
        import tempfile
        import time
        import zipfile
        from pathlib import Path

        from core.state_store import StateStore
        from core.traffic_stats import TrafficStatsStore
        from core.updater_win import _safe_extract_zip

        # 1. RuleType.label_en must exist for all rule types (fixes English Edit Rule crash)
        for rt in RuleType:
            self.assertTrue(bool(rt.label_ru))
            self.assertTrue(bool(rt.label_en))

        # 2. IPv6 rules emit IP-CIDR6 and IPv6 DNS servers do not break IPv4 /32 rules
        ipv6_rule = RoutingRule(RuleType.IP_CIDR, "2001:db8::/32", StreamType.TUNNEL_1)
        self.assertEqual(ipv6_rule.to_mihomo_rule(), "IP-CIDR6,2001:db8::/32,TUNNEL-1,no-resolve")

        cfg = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, rules=[ipv6_rule])
        res = generate_mihomo_config(
            app_config=cfg,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["2001:4860:4860::8888", "100.64.0.1"],
            render_yaml=False,
        )
        self.assertEqual(res.yaml_text, "")
        rules = res.config_dict["rules"]
        self.assertIn("IP-CIDR6,2001:db8::/32,TUNNEL-1,no-resolve", rules)
        self.assertNotIn("IP-CIDR,2001:4860:4860::8888/32,TUNNEL-1,no-resolve", rules)
        # PRIVATE_SUBNETS short-circuit before PROCESS-NAME rules
        lan_idx = rules.index(f"IP-CIDR,192.168.0.0/16,{DIRECT_PHYSICAL_PROXY_NAME},no-resolve")
        first_proc_idx = next(i for i, r in enumerate(rules) if r.startswith("PROCESS-NAME,"))
        self.assertLess(lan_idx, first_proc_idx)

        # Mode 3 without custom PROCESS-NAME rules disables find-process-mode
        cfg_direct = AppConfig(routing_mode=RoutingMode.ALL_DIRECT)
        res_direct = generate_mihomo_config(
            app_config=cfg_direct,
            physical_interface="Ethernet 3",
            api_secret="sec",
            render_yaml=False,
        )
        self.assertEqual(res_direct.config_dict["find-process-mode"], "off")

        # 3. AppConfig.from_dict tolerates corrupted numeric fields without dropping rules
        corrupt_fields = {
            "routing_mode": "SPLIT_RU_VPN",
            "tun_mtu": "not-a-number",
            "api_port": None,
            "mixed_port": "bad",
            "last_core_check_ts": "oops",
            "rules": [{"rule_type": "DOMAIN", "value": "example.org", "target": "DIRECT"}],
        }
        safe_cfg = AppConfig.from_dict(corrupt_fields)
        self.assertEqual(safe_cfg.tun_mtu, 1500)
        self.assertEqual(safe_cfg.api_port, 9090)
        self.assertEqual(len(safe_cfg.rules), 1)

        # StateStore backs up unparseable JSON before resetting
        with tempfile.TemporaryDirectory() as tmp:
            sp = Path(tmp) / "kotawg_state.json"
            sp.write_text("{broken json", encoding="utf-8")
            StateStore(sp).load()
            self.assertTrue(sp.with_suffix(".corrupt.bak").is_file())

        # 4. TrafficStatsStore two-tier rollup preserves totals across >2h buckets
        with tempfile.TemporaryDirectory() as tmp:
            stats_path = Path(tmp) / "traffic_stats.json"
            old_min = int((time.time() - 5 * 3600) // 60)  # 5 hours ago
            stats_path.write_text(
                json.dumps({"buckets": {str(old_min): [1000, 2000, 3000, 4000]}, "resets": {}}),
                encoding="utf-8",
            )
            st = TrafficStatsStore(stats_path)
            self.assertEqual(len(st._buckets), 0)
            self.assertEqual(len(st._hourly), 1)
            self.assertEqual(st.get_totals("1h"), (0, 0, 0, 0))
            self.assertEqual(st.get_totals("1d"), (1000, 2000, 3000, 4000))
            st.record_delta(500, 100, 200, 300)
            self.assertEqual(st.get_totals("1h"), (500, 100, 200, 300))
            self.assertEqual(st.get_totals("1d"), (1500, 2100, 3200, 4300))
            st.save(force=True)

        # 5. ZipSlip guard blocks path traversal during safe extraction
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "evil.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../escape.txt", "pwned")
            with self.assertRaises(RuntimeError):
                _safe_extract_zip(zpath, Path(tmp) / "out")

        # 6. macOS privileged supervisor rejects untrusted binary / system paths
        from core.mac_privileged_supervisor import _validate_safe_session_path, _validate_trusted_mihomo_bin

        with self.assertRaises((PermissionError, FileNotFoundError)):
            _validate_trusted_mihomo_bin("/tmp/evil_binary")
        with self.assertRaises(PermissionError):
            _validate_safe_session_path("/etc/sudoers", expected_name="mihomo.log")

    def test_custom_exceptions_and_safari_macos_all_three_modes(self) -> None:
        """User exceptions (apps incl. Safari/WebKit, domains, CIDRs, lists) MUST work in all 3 modes."""
        from unittest import mock
        from config_builder.models import RoutingList

        with mock.patch("sys.platform", "darwin"):
            # 1. Mode 3 (ALL_DIRECT / RU) + Safari via AmneziaVPN
            cfg_m3 = AppConfig(
                routing_mode=RoutingMode.ALL_DIRECT,
                intercept_external_vpn=True,
                rules=[RoutingRule(rule_type=RuleType.PROCESS_NAME, value="Safari", target=StreamType.TUNNEL_1)],
            )
            res_m3 = generate_mihomo_config(
                app_config=cfg_m3,
                physical_interface="en0",
                api_secret="sec",
                has_geodata=True,
                external_vpn_interface="utun4",
                external_vpn_dns=["100.64.0.1"],
            )
            p3 = yaml.safe_load(res_m3.yaml_text)
            self.assertEqual(p3["find-process-mode"], "strict")
            self.assertIn("PROCESS-NAME,Safari,TUNNEL-1", p3["rules"])
            self.assertIn("PROCESS-NAME,com.apple.WebKit.Networking,TUNNEL-1", p3["rules"])
            self.assertLess(
                p3["rules"].index("PROCESS-NAME,com.apple.WebKit.Networking,TUNNEL-1"),
                p3["rules"].index(f"MATCH,{DIRECT_PHYSICAL_PROXY_NAME}"),
            )
            # DNS must route via AmneziaVPN when a VPN app rule is active in Mode 3 (prevents ISP DNS poisoning)
            self.assertIn("udp://100.64.0.1:53#TUNNEL-1", p3["dns"]["nameserver"])
            self.assertIn("IP-CIDR,100.64.0.1/32,TUNNEL-1,no-resolve", p3["rules"])
            self.assertEqual(
                test_route("Safari", cfg_m3, "en0", True, "utun4").target_stream,
                StreamType.TUNNEL_1,
            )
            self.assertEqual(
                test_route("com.apple.WebKit.Networking", cfg_m3, "en0", True, "utun4").target_stream,
                StreamType.TUNNEL_1,
            )
            self.assertEqual(
                test_route("vk.com", cfg_m3, "en0", True, "utun4").target_stream,
                StreamType.DIRECT,
            )

            # 2. Mode 1 (SPLIT_RU_VPN): user overrides MUST beat BOTH built-in AI/Google VPN and RU presets
            cfg_m1 = AppConfig(
                routing_mode=RoutingMode.SPLIT_RU_VPN,
                intercept_external_vpn=True,
                force_google_ai_via_vpn=True,
                ru_preset_enabled=True,
                rules=[
                    RoutingRule(rule_type=RuleType.DOMAIN_SUFFIX, value="youtube.com", target=StreamType.DIRECT),
                    RoutingRule(rule_type=RuleType.DOMAIN_SUFFIX, value="sberbank.ru", target=StreamType.TUNNEL_1),
                    RoutingRule(rule_type=RuleType.PROCESS_NAME, value="Safari", target=StreamType.DIRECT),
                ],
            )
            self.assertEqual(
                test_route("youtube.com", cfg_m1, "en0", True, "utun4").target_stream,
                StreamType.DIRECT,
            )
            self.assertEqual(
                test_route("sberbank.ru", cfg_m1, "en0", True, "utun4").target_stream,
                StreamType.TUNNEL_1,
            )
            self.assertEqual(
                test_route("com.apple.WebKit.Networking", cfg_m1, "en0", True, "utun4").target_stream,
                StreamType.DIRECT,
            )

            # 3. Mode 2 (ALL_VPN): user DIRECT exceptions (app + domain + CIDR) MUST beat MATCH,TUNNEL-1
            cfg_m2 = AppConfig(
                routing_mode=RoutingMode.ALL_VPN,
                intercept_external_vpn=True,
                rules=[
                    RoutingRule(rule_type=RuleType.PROCESS_NAME, value="Safari", target=StreamType.DIRECT),
                    RoutingRule(rule_type=RuleType.DOMAIN_SUFFIX, value="sberbank.ru", target=StreamType.DIRECT),
                    RoutingRule(rule_type=RuleType.IP_CIDR, value="1.2.3.4/32", target=StreamType.DIRECT),
                ],
            )
            self.assertEqual(
                test_route("com.apple.WebKit.Networking", cfg_m2, "en0", True, "utun4").target_stream,
                StreamType.DIRECT,
            )
            self.assertEqual(
                test_route("sberbank.ru", cfg_m2, "en0", True, "utun4").target_stream,
                StreamType.DIRECT,
            )
            self.assertEqual(
                test_route("1.2.3.4", cfg_m2, "en0", True, "utun4").target_stream,
                StreamType.DIRECT,
            )
            self.assertEqual(
                test_route("example.com", cfg_m2, "en0", True, "utun4").target_stream,
                StreamType.TUNNEL_1,
            )

            # 4. RoutingList with macOS app entry survives round-trip serialization
            rl = RoutingList.from_dict({"name": "Apps", "entries": ["Safari.app", "chatgpt.com"], "target": "TUNNEL-1"})
            reloaded = RoutingList.from_dict(rl.to_dict())
            expanded = reloaded.to_routing_rules()
            self.assertEqual([r.rule_type for r in expanded], [RuleType.PROCESS_NAME, RuleType.DOMAIN_SUFFIX])
            self.assertEqual([r.value for r in expanded], ["Safari", "chatgpt.com"])

    def test_all_python_files_have_no_undefined_names_or_missing_imports(self) -> None:
        """Static AST guard across every .py file in src/ (catches missing imports on macOS & Windows alike)."""
        import ast
        import builtins
        from pathlib import Path

        src_root = Path(__file__).resolve().parent.parent
        builtin_names = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__package__", "__spec__"}
        failures: list[str] = []

        for py_file in sorted(src_root.rglob("*.py")):
            if any(part in ("__pycache__", "build", "dist") for part in py_file.parts):
                continue
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            defined = set(builtin_names)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    defined.add(node.name)
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                            defined.add(a.arg)
                        if node.args.vararg:
                            defined.add(node.args.vararg.arg)
                        if node.args.kwarg:
                            defined.add(node.args.kwarg.arg)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        defined.add(alias.asname or alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        defined.add(alias.asname or alias.name)
                elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    defined.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    defined.add(node.name)
                elif isinstance(node, ast.comprehension):
                    for n in ast.walk(node.target):
                        if isinstance(n, ast.Name):
                            defined.add(n.id)
                elif isinstance(node, ast.Lambda):
                    for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
                        defined.add(a.arg)
                    if node.args.vararg:
                        defined.add(node.args.vararg.arg)
                    if node.args.kwarg:
                        defined.add(node.args.kwarg.arg)

            ann_nodes: set[int] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.AnnAssign):
                    for n in ast.walk(node.annotation):
                        ann_nodes.add(id(n))
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.returns:
                        for n in ast.walk(node.returns):
                            ann_nodes.add(id(n))
                    all_args = (
                        node.args.posonlyargs
                        + node.args.args
                        + node.args.kwonlyargs
                        + ([node.args.vararg] if node.args.vararg else [])
                        + ([node.args.kwarg] if node.args.kwarg else [])
                    )
                    for a in all_args:
                        if a.annotation:
                            for n in ast.walk(a.annotation):
                                ann_nodes.add(id(n))

            for node in ast.walk(tree):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and id(node) not in ann_nodes:
                    if node.id not in defined:
                        rel = py_file.relative_to(src_root)
                        failures.append(f"{rel}:{node.lineno}: undefined name '{node.id}'")

        self.assertEqual(failures, [], "Undefined names / missing imports found:\n" + "\n".join(failures))

    def test_audit_p0_p3_regression_fixes(self) -> None:
        """Regression tests for P0-P3 audit fixes: RoutingList macOS apps, SSRF URL guard, macOS 100.64/10, URI parsers, stats reset rollup."""
        import base64
        import ipaddress
        import json
        import tempfile
        import time
        from pathlib import Path
        from unittest import mock
        from config_builder.models import RoutingList
        from config_builder.parsers.uri_parser import parse_single_uri
        from core.traffic_stats import TrafficStatsStore
        from core.updater_win import _validate_safe_https_url
        from network.interface_detector_mac import compute_non_colliding_tun_routes

        # 1. AUD-05: macOS .app with spaces survives RoutingList round-trip & to_routing_rules()
        with mock.patch.object(sys, "platform", "darwin"):
            rl = RoutingList.from_dict({"name": "Browsers", "entries": ["Google Chrome.app", "Brave Browser.app"], "target": "TUNNEL-1"})
            rules = rl.to_routing_rules()
            self.assertEqual([r.rule_type for r in rules], [RuleType.PROCESS_NAME, RuleType.PROCESS_NAME])
            self.assertEqual([r.value for r in rules], ["Google Chrome", "Brave Browser"])
            rl_reloaded = RoutingList.from_dict(rl.to_dict())
            self.assertEqual([r.value for r in rl_reloaded.to_routing_rules()], ["Google Chrome", "Brave Browser"])

        # 2. AUD-06: SSRF / HTTP downgrade URL guard
        for bad_url in ("http://example.com/a", "https://127.0.0.1/a", "https://localhost/a", "https://192.168.1.1/a", "https://"):
            with self.assertRaises(ValueError):
                _validate_safe_https_url(bad_url)
        self.assertEqual(_validate_safe_https_url("https://github.com/MetaCubeX/mihomo"), "https://github.com/MetaCubeX/mihomo")

        # 3. AUD-08: macOS compute_non_colliding_tun_routes never overlaps 100.64.0.0/10 or 10.0.0.0/8
        fake_netstat = "Destination Gateway Flags Netif\n100.64/10 link#20 UCS utun4\n0/1 link#20 UCS utun4\n128.0/1 link#20 UCS utun4\n"
        tun_cidrs = compute_non_colliding_tun_routes("utun19", netstat_out=fake_netstat)
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        rfc10 = ipaddress.ip_network("10.0.0.0/8")
        for c in tun_cidrs:
            net = ipaddress.ip_network(c)
            self.assertFalse(net.overlaps(cgnat), f"utun19 route {c} overlaps AmneziaVPN 100.64.0.0/10!")
            self.assertFalse(net.overlaps(rfc10), f"utun19 route {c} overlaps 10.0.0.0/8!")

        # 4. AUD-09: sanitize_domain & URI parsers (SIP002 ss://, trojan:// with colons, non-dict vmess://)
        self.assertEqual(sanitize_domain("example.com?a=1"), "example.com")
        self.assertEqual(sanitize_domain("example.com#top"), "example.com")
        self.assertEqual(sanitize_domain("//example.com/path"), "example.com")
        ss_prof = parse_single_uri("ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388/#MyServer")
        self.assertEqual(ss_prof.port, 8388)
        tr_prof = parse_single_uri("trojan://a:b:c@example.com:443#T")
        self.assertEqual(tr_prof.raw_proxy["password"], "a:b:c")
        bad_vmess = "vmess://" + base64.b64encode(json.dumps([1, 2, 3]).encode()).decode()
        with self.assertRaises(ValueError):
            parse_single_uri(bad_vmess)

        # 5. AUD-10: TrafficStatsStore.reset("1d") must NOT resurrect traffic after hourly rollup
        with tempfile.TemporaryDirectory() as td:
            st = TrafficStatsStore(Path(td) / "stats.json")
            now_sec = time.time()
            cur_min = int(now_sec // 60)
            cur_hour_start_min = (cur_min // 60) * 60
            # Simulate traffic earlier in the same hour and in cur_min
            st._buckets[cur_hour_start_min] = [500_000, 0, 0, 0]
            st._buckets[cur_min] = [100_000, 0, 0, 0]
            st.reset("1d")
            self.assertEqual(st.get_totals("1d"), (0, 0, 0, 0))
            # Force rollup 3 hours later
            st._rollup_and_prune(now_sec + 3 * 3600)
            st._invalidate_cache()
            self.assertEqual(st.get_totals("1d"), (0, 0, 0, 0))

        # 6. AUD-13: Mode 3 with domain VPN exception keeps find-process-mode: strict
        cfg_m3 = AppConfig(
            routing_mode=RoutingMode.ALL_DIRECT,
            intercept_external_vpn=True,
            rules=[RoutingRule(rule_type=RuleType.DOMAIN_SUFFIX, value="openai.com", target=StreamType.TUNNEL_1)],
        )
        gen = generate_mihomo_config(
            app_config=cfg_m3,
            physical_interface="Ethernet 3",
            api_secret="sec",
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed = yaml.safe_load(gen.yaml_text)
        self.assertEqual(parsed["find-process-mode"], "strict")

    def test_linux_port_modules_and_guards(self) -> None:
        """Verify Linux adapter detection, route sanitization, SSRF URL guard, and UI labels."""
        from unittest import mock
        from core.updater_linux import _validate_safe_https_url as linux_validate_url
        from network.interface_detector_linux import (
            _is_external_vpn_name as linux_is_ext_vpn,
            _is_virtual_name as linux_is_virtual,
        )
        from network.route_guard_linux import (
            _sanitize_iface as linux_sanitize_iface,
            _sanitize_ipv4_cidrs as linux_sanitize_cidrs,
        )

        # Physical vs virtual vs external VPN classification on Linux
        self.assertFalse(linux_is_virtual("enp3s0"))
        self.assertFalse(linux_is_virtual("wlp2s0"))
        self.assertFalse(linux_is_virtual("eth0"))
        self.assertTrue(linux_is_virtual("docker0"))
        self.assertTrue(linux_is_virtual("veth1a2b3c"))
        self.assertTrue(linux_is_virtual("tailscale0"))
        self.assertTrue(linux_is_virtual("kotawg0"))

        self.assertTrue(linux_is_ext_vpn("amn0", own_tun_name="kotawg0"))
        self.assertTrue(linux_is_ext_vpn("awg0", own_tun_name="kotawg0"))
        self.assertTrue(linux_is_ext_vpn("wg0", own_tun_name="kotawg0"))
        self.assertTrue(linux_is_ext_vpn("tun0", own_tun_name="kotawg0"))
        self.assertFalse(linux_is_ext_vpn("kotawg0", own_tun_name="kotawg0"))
        self.assertFalse(linux_is_ext_vpn("tailscale0", own_tun_name="kotawg0"))
        self.assertFalse(linux_is_ext_vpn("docker0", own_tun_name="kotawg0"))
        self.assertFalse(linux_is_ext_vpn("enp3s0", own_tun_name="kotawg0"))

        # Route guard sanitization
        self.assertEqual(linux_sanitize_iface("enp3s0"), "enp3s0")
        self.assertEqual(linux_sanitize_iface("amn0"), "amn0")
        self.assertEqual(linux_sanitize_iface("eth0; rm -rf /"), "")
        self.assertEqual(
            linux_sanitize_cidrs(["185.10.20.30/32", "bad;cmd", "10.0.0.1"]),
            ["185.10.20.30/32", "10.0.0.1/32"],
        )

        # Linux updater URL guard
        for bad_url in ("http://github.com/a", "https://127.0.0.1/a", "https://localhost/a"):
            with self.assertRaises(ValueError):
                linux_validate_url(bad_url)
        self.assertEqual(
            linux_validate_url("https://github.com/MetaCubeX/mihomo/releases/latest"),
            "https://github.com/MetaCubeX/mihomo/releases/latest",
        )

        # Linux RuleType labels
        with mock.patch.object(sys, "platform", "linux"):
            self.assertIn("процесс", RuleType.PROCESS_NAME.label_ru)
            self.assertIn("process", RuleType.PROCESS_NAME.label_en)

    def test_v105_ruthless_audit_security_and_reliability_regressions(self) -> None:
        """Verify all v1.05 audit fixes: LAN auth, macOS RFC1918 route exclusion, sub_hour persistence,
        RoutingList app counts, URL+port route tester, Linux physical iface prefix, and YAML secret masking."""
        import ipaddress
        import re
        import tempfile
        import time
        from pathlib import Path
        from config_builder.models import RoutingList
        from core.traffic_stats import TrafficStatsStore
        from network.interface_detector_linux import _is_physical_iface as linux_is_phys
        from network.interface_detector_mac import compute_non_colliding_tun_routes

        # 1. F-08: allow_lan=True must always include authentication token (never open LAN proxy)
        cfg_lan = AppConfig(allow_lan=True)
        gen_lan = generate_mihomo_config(
            app_config=cfg_lan,
            physical_interface="Ethernet 3",
            api_secret="0123456789abcdef0123456789abcdef",
            external_vpn_interface="AmneziaVPN",
            external_vpn_dns=["100.64.0.1"],
        )
        parsed_lan = yaml.safe_load(gen_lan.yaml_text)
        self.assertTrue(parsed_lan["allow-lan"])
        self.assertEqual(parsed_lan["authentication"], ["kotawg:0123456789abcdef01234567"])

        # 2. F-11: Linux _is_physical_iface must not match arbitrary 'p*' names, only real biosdevname p<N>p<M>
        self.assertFalse(linux_is_phys("p0", "kotawg0"))
        self.assertFalse(linux_is_phys("proxy0", "kotawg0"))
        self.assertFalse(linux_is_phys("podman0", "kotawg0"))
        self.assertTrue(linux_is_phys("p2p1", "kotawg0"))
        self.assertTrue(linux_is_phys("enp3s0", "kotawg0"))

        # 3. F-11: macOS compute_non_colliding_tun_routes must exclude 172.16/12, 192.168/16, 169.254/16
        fake_netstat = "Destination Gateway Flags Netif\n0/1 link#20 UCS utun4\n128.0/1 link#20 UCS utun4\n"
        tun_cidrs = compute_non_colliding_tun_routes("utun19", netstat_out=fake_netstat)
        forbidden_nets = [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("100.64.0.0/10"),
            ipaddress.ip_network("169.254.0.0/16"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
        ]
        for c in tun_cidrs:
            net = ipaddress.ip_network(c)
            for fnet in forbidden_nets:
                self.assertFalse(net.overlaps(fnet), f"macOS utun route {c} overlaps forbidden {fnet}!")

        # 4. F-11: TrafficStatsStore persists sub_hour reset offsets across reload
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "stats.json"
            st1 = TrafficStatsStore(p)
            now_sec = time.time()
            cur_min = int(now_sec // 60)
            cur_hour_start_min = (cur_min // 60) * 60
            st1._buckets[cur_hour_start_min] = [400_000, 100_000, 200_000, 50_000]
            st1._buckets[cur_min] = [100_000, 20_000, 30_000, 10_000]
            st1.reset("1d")
            st1.save(force=True)
            st2 = TrafficStatsStore(p)
            self.assertEqual(st2.get_totals("1d"), (0, 0, 0, 0))
            st2._rollup_and_prune(now_sec + 3 * 3600)
            st2._invalidate_cache()
            self.assertEqual(st2.get_totals("1d"), (0, 0, 0, 0))

        # 5. F-13: RoutingList.counts_with_apps() counts domains, IPs, and apps
        rl = RoutingList(name="Mix", entries=["example.com", "1.2.3.4/32", "discord.exe", "app:Google Chrome"])
        self.assertEqual(rl.counts(), (1, 1))
        self.assertEqual(rl.counts_with_apps(), (1, 1, 2))

        # 6. F-13: route_tester extracts :port even when URL has https:// scheme, and matches GEOSITE,category-ru
        cfg_m1 = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, block_browser_doh=True, ru_preset_enabled=True)
        res_doh = test_route("https://8.8.8.8:853/dns-query", cfg_m1, "Ethernet 3", True, "AmneziaVPN")
        self.assertTrue(res_doh.is_rejected)
        res_ru = test_route("some-unknown-site.ru", cfg_m1, "Ethernet 3", True, "AmneziaVPN", has_geodata=True)
        self.assertEqual(res_ru.target_stream, StreamType.DIRECT)

        # 7. F-10: about_page must never use setOpenExternalLinks(True) (High-IL browser launch guard)
        about_src = (Path(__file__).resolve().parent.parent / "ui" / "pages" / "about_page.py").read_text(encoding="utf-8")
        self.assertNotIn("setOpenExternalLinks(True)", about_src)
        self.assertIn("linkActivated.connect(_open_external_url)", about_src)

        # 8. F-10: YAML secret masking regex strips both secret and kotawg LAN auth token
        masked = re.sub(r"(?m)^secret:\s*.*$", "secret: '<SESSION_SECRET>'", gen_lan.yaml_text)
        masked = re.sub(r"(?m)^(\s*-\s*)['\"]?kotawg:[^\s'\"#]+['\"]?", r"\1kotawg:<SESSION_SECRET>", masked)
        self.assertNotIn("0123456789abcdef", masked)
        self.assertIn("secret: '<SESSION_SECRET>'", masked)
        self.assertIn("kotawg:<SESSION_SECRET>", masked)

    def test_v105_performance_auto_mtu_routing_ics_and_zero_leak(self) -> None:
        """Verify Auto MTU, zero-leak find-process-mode: off, sniffer/GSO/geodata optimizations, Win32 iphlpapi, ICS & UI pause."""
        from pathlib import Path
        from types import SimpleNamespace
        from unittest import mock
        from config_builder.presets import RU_DIRECT_DOMAIN_SUFFIXES
        from core.traffic_stats import SAVE_INTERVAL_SEC
        from network import mtu_helper

        # 1. Auto MTU calculation across Mode 1/2/3, WireGuard, VLESS & PPPoE
        fake_stats = {
            "Ethernet 3": SimpleNamespace(mtu=1500, isup=True),
            "PPPoE": SimpleNamespace(mtu=1492, isup=True),
            "AmneziaVPN": SimpleNamespace(mtu=1376, isup=True),
            "AmneziaWG_Unset": SimpleNamespace(mtu=1500, isup=True),
            "tun12": SimpleNamespace(mtu=1500, isup=True),
        }
        with mock.patch.object(mtu_helper.psutil, "net_if_stats", return_value=fake_stats):
            self.assertEqual(mtu_helper.compute_auto_mtu(RoutingMode.ALL_DIRECT, "Ethernet 3", "AmneziaVPN"), 1500)
            self.assertEqual(mtu_helper.compute_auto_mtu(RoutingMode.ALL_DIRECT, "PPPoE", "AmneziaVPN"), 1492)
            self.assertEqual(mtu_helper.compute_auto_mtu(RoutingMode.SPLIT_RU_VPN, "Ethernet 3", "AmneziaVPN"), 1376)
            self.assertEqual(mtu_helper.compute_auto_mtu(RoutingMode.SPLIT_RU_VPN, "Ethernet 3", "AmneziaWG_Unset"), 1400)
            self.assertEqual(mtu_helper.compute_auto_mtu(RoutingMode.SPLIT_RU_VPN, "Ethernet 3", "tun12"), 1420)

        # 2. AppConfig.auto_mtu defaults, serialization & legacy migration
        default_cfg = AppConfig()
        self.assertTrue(default_cfg.auto_mtu)
        self.assertTrue(default_cfg.tcp_concurrent)
        legacy_manual = AppConfig.from_dict({"tun_mtu": 1376, "tun_mtu_user_set": True})
        self.assertFalse(legacy_manual.auto_mtu)
        self.assertEqual(legacy_manual.tun_mtu, 1376)
        legacy_auto = AppConfig.from_dict({"tun_mtu": 1500, "tun_mtu_user_set": False})
        self.assertTrue(legacy_auto.auto_mtu)
        roundtrip = AppConfig.from_dict(AppConfig(auto_mtu=False, tun_mtu=1420).to_dict())
        self.assertFalse(roundtrip.auto_mtu)
        self.assertEqual(roundtrip.tun_mtu, 1420)

        # 3. Smart find-process-mode: off when /32 endpoints known + zero DNS/AI leaks
        cfg1 = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, intercept_external_vpn=True)
        res_fast = generate_mihomo_config(
            app_config=cfg1,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_host_cidrs=["185.10.20.30/32"],
            external_vpn_dns=["100.64.0.1"],
            tun_mtu_override=1376,
        )
        pf = res_fast.config_dict
        self.assertEqual(pf["find-process-mode"], "off")
        self.assertEqual(pf["tun"]["mtu"], 1376)
        self.assertEqual(pf["log-level"], "warning")
        self.assertEqual(pf["geodata-loader"], "memconservative")
        self.assertTrue(pf["tun"]["endpoint-independent-nat"])
        self.assertEqual(pf["sniffer"]["sniff"]["HTTP"]["ports"], [80, 8080, 8880])
        self.assertIn("192.168.0.0/16", pf["sniffer"]["skip-dst-address"])
        # Zero DNS leak & AI protection still 100% locked
        self.assertEqual(pf["dns"]["nameserver"], ["udp://100.64.0.1:53#TUNNEL-1", "tcp://100.64.0.1:53#TUNNEL-1"])
        self.assertIn("IP-CIDR,185.10.20.30/32,DIRECT-PHYSICAL,no-resolve", pf["rules"])
        self.assertIn("DOMAIN-SUFFIX,openai.com,TUNNEL-1", pf["rules"])
        self.assertIn("DOMAIN-SUFFIX,google.ru,TUNNEL-1", pf["rules"])
        self.assertIn("DST-PORT,853,REJECT", pf["rules"])

        # Without /32 endpoints -> stays strict for Anti-Loop safety
        res_no_ep = generate_mihomo_config(
            app_config=cfg1,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_host_cidrs=[],
            external_vpn_dns=["100.64.0.1"],
        )
        self.assertEqual(res_no_ep.config_dict["find-process-mode"], "strict")

        # With custom PROCESS-NAME rule -> stays strict even when /32 endpoints known
        cfg1_proc = AppConfig(
            routing_mode=RoutingMode.SPLIT_RU_VPN,
            rules=[RoutingRule(rule_type=RuleType.PROCESS_NAME, value="game.exe", target=StreamType.DIRECT)],
        )
        res_proc = generate_mihomo_config(
            app_config=cfg1_proc,
            physical_interface="Ethernet 3",
            api_secret="sec",
            has_geodata=True,
            external_vpn_interface="AmneziaVPN",
            external_vpn_host_cidrs=["185.10.20.30/32"],
            external_vpn_dns=["100.64.0.1"],
        )
        self.assertEqual(res_proc.config_dict["find-process-mode"], "strict")

        # Linux GSO enabled in TUN section
        with mock.patch("sys.platform", "linux"):
            res_lin = generate_mihomo_config(
                app_config=cfg1,
                physical_interface="eth0",
                api_secret="sec",
                has_geodata=True,
                external_vpn_interface="amn0",
                external_vpn_host_cidrs=["185.10.20.30/32"],
                external_vpn_dns=["100.64.0.1"],
            )
            self.assertTrue(res_lin.config_dict["tun"]["gso"])
            self.assertEqual(res_lin.config_dict["tun"]["gso-max-size"], 65536)

        # Redundant .ru entries removed while .ru banking/gov domains still match DIRECT
        self.assertNotIn("gosuslugi.ru", RU_DIRECT_DOMAIN_SUFFIXES)
        self.assertIn("ru", RU_DIRECT_DOMAIN_SUFFIXES)
        self.assertEqual(
            test_route("gosuslugi.ru", cfg1, "Ethernet 3", True, "AmneziaVPN").target_stream,
            StreamType.DIRECT,
        )

        # 4. TrafficStatsStore periodic save interval raised to 300s (fewer SSD fsyncs)
        self.assertGreaterEqual(SAVE_INTERVAL_SEC, 300.0)

        # 5. Windows route_guard_win ICS & multicast/LAN protection checks
        rg_win_src = (Path(__file__).resolve().parent.parent / "network" / "route_guard_win.py").read_text(encoding="utf-8")
        self.assertIn("SharedAccess", rg_win_src)
        self.assertIn("192.168.137.1", rg_win_src)
        self.assertIn("224.0.0.0/4", rg_win_src)
        self.assertIn("added_phys_lan_routes", rg_win_src)

        # 6. Native Win32 iphlpapi live smoke check on Windows
        if sys.platform == "win32":
            from network import interface_detector_win as id_win

            native_adapters = id_win._list_adapters_win32_native()
            self.assertIsNotNone(native_adapters)
            self.assertIsInstance(native_adapters, list)

        # 7. Headless UI check: DashboardPage Auto MTU dimmed "(XXXX)" + animation timer paused when hidden/inactive
        import os

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from core.engine import GatewayState
        from ui.pages.about_page import BigCatLogoWidget
        from ui.pages.dashboard_page import DashboardPage
        from ui.theme import resolve_palette
        from ui.widgets.gateway_button import CatGatewayCircleButton

        app = QApplication.instance() or QApplication([])
        pal = resolve_palette("dark")
        dash = DashboardPage(pal)
        dash.set_auto_mtu_state(True, 1376, 1500)
        self.assertTrue(dash.is_auto_mtu_enabled())
        self.assertEqual(dash._mtu_edit.text(), "(1376)")
        self.assertFalse(dash._mtu_edit.isEnabled())
        self.assertFalse(dash._mtu_apply_btn.isEnabled())
        self.assertEqual(dash.current_mtu(), 1500)

        dash.set_auto_mtu_state(False, 1376, 1500)
        self.assertFalse(dash.is_auto_mtu_enabled())
        self.assertEqual(dash._mtu_edit.text(), "1500")
        self.assertTrue(dash._mtu_edit.isEnabled())
        self.assertTrue(dash._mtu_apply_btn.isEnabled())

        cat_btn = CatGatewayCircleButton(pal)
        cat_btn.set_state(GatewayState.RUNNING)
        self.assertFalse(cat_btn._timer.isActive())

        big_cat = BigCatLogoWidget(pal)
        big_cat._sync_timer()
        self.assertFalse(big_cat._timer.isActive())


if __name__ == "__main__":
    unittest.main()
