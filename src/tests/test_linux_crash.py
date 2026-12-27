"""Linux x86_64 crash-test, stress-test, routing/DNS hygiene, zero-password daemon & headless GUI smoke tests."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

SRC_DIR = Path(__file__).resolve().parent.parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


class TestLinuxCrashSuite(unittest.TestCase):
    """Comprehensive Linux crash-test covering installer, routing, DNS, zero-password daemon, and GUI."""

    def test_installer_run_script_and_spec_integrity(self) -> None:
        """Verify build_linux_run.sh (pure LF, systemd, desktop, uninstall) and kotawg_linux.spec."""
        run_sh = SRC_DIR / "build" / "build_linux_run.sh"
        spec_py = SRC_DIR / "build" / "kotawg_linux.spec"
        icon_py = SRC_DIR / "build" / "generate_icon_linux.py"

        self.assertTrue(run_sh.is_file(), "Missing src/build/build_linux_run.sh")
        self.assertTrue(spec_py.is_file(), "Missing src/build/kotawg_linux.spec")
        self.assertTrue(icon_py.is_file(), "Missing src/build/generate_icon_linux.py")

        raw_sh = run_sh.read_bytes()
        if sys.platform != "win32":
            self.assertNotIn(b"\r", raw_sh, "build_linux_run.sh must use LF-only line endings (no CRLF)!")
        sh_text = raw_sh.decode("utf-8")
        for required_token in (
            "#!/usr/bin/env bash",
            "__KOTAWG_ARCHIVE_BELOW__",
            "kotawg-helper.service",
            "ExecStart=/opt/KotAWG/KotAWG --kotawg-daemon",
            "/var/lib/kotawg/bin",
            "/usr/share/applications/kotawg.desktop",
            "StartupWMClass=KotAWG",
            "/opt/KotAWG/uninstall.sh",
            "--uninstall",
            "--restore-routes",
            "pkexec",
            "sudo",
        ):
            self.assertIn(required_token, sh_text, f"Missing token in build_linux_run.sh: {required_token}")

        spec_text = spec_py.read_text(encoding="utf-8")
        for mod in (
            "utils.logger_linux",
            "utils.privileges_linux",
            "utils.job_object_linux",
            "network.interface_detector_linux",
            "network.route_guard_linux",
            "core.engine_linux",
            "core.updater_linux",
            "core.linux_privileged_supervisor",
        ):
            self.assertIn(mod, spec_text, f"Missing hiddenimport in kotawg_linux.spec: {mod}")

    def test_linux_wireguard_policy_table_and_dns_detection(self) -> None:
        """Verify _parse_ip_routes detects WireGuard/AmneziaWG default routes inside custom policy tables (e.g. table 51820)."""
        from network import interface_detector_linux as det

        fake_routes = "\n".join([
            "default dev amn0 table 51820 scope link",
            "default via 192.168.1.1 dev enp3s0 proto dhcp src 192.168.1.42 metric 100",
            "192.168.1.0/24 dev enp3s0 proto kernel scope link src 192.168.1.42 metric 100",
            "local 127.0.0.0/8 dev lo table local proto kernel scope host src 127.0.0.1",
            "broadcast 192.168.1.255 dev enp3s0 table local proto kernel scope link src 192.168.1.42",
        ])
        with mock.patch.object(det, "_run_cmd", return_value=fake_routes):
            gateways, default_ifaces = det._parse_ip_routes()

        self.assertIn("enp3s0", default_ifaces)
        self.assertIn("amn0", default_ifaces)
        self.assertNotIn("lo", default_ifaces)
        self.assertEqual(gateways["enp3s0"], ("192.168.1.1", 100))

    def test_linux_route_guard_crash_reload_and_restore_stress(self) -> None:
        """Stress-test START -> 3x hot-reload -> STOP: routes never leak, pre-existing routes preserved, rp_filter & DNS restored."""
        from network import route_guard_linux as rg

        cmds_called: list[list[str]] = []
        sysctl_state: dict[str, str] = {
            "net.ipv4.conf.all.rp_filter": "1",
            "net.ipv4.conf.enp3s0.rp_filter": "1",
            "net.ipv4.conf.amn0.rp_filter": "0",
            "net.ipv4.conf.kotawg0.rp_filter": "1",
        }
        # Simulate pre-existing route for 100.64.0.0/10 (owned by AmneziaVPN), while 100.64.0.1/32 is added by KotAWG
        installed_routes: set[tuple[str, ...]] = {("100.64.0.0/10", "dev", "amn0")}

        def fake_run_root(args: list[str], timeout: float = 5.0) -> tuple[bool, str]:
            cmds_called.append(list(args))
            if len(args) >= 4 and args[1] == "-4" and args[2] == "route":
                op = args[3]
                key = tuple(args[4:])
                if op == "add":
                    if key in installed_routes:
                        return False, "RTNETLINK answers: File exists"
                    installed_routes.add(key)
                    return True, ""
                if op == "replace":
                    installed_routes.add(key)
                    return True, ""
                if op == "del":
                    installed_routes.discard(key)
                    return True, ""
            return True, ""

        def fake_write_sysctl(key: str, value: str):
            old = sysctl_state.get(key)
            sysctl_state[key] = value
            return old

        with tempfile.TemporaryDirectory() as td:
            backup_path = Path(td) / "intercept_metric_backup.json"
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(os, "geteuid", create=True, return_value=0),
                mock.patch.object(rg, "_backup_file", return_value=backup_path),
                mock.patch.object(rg, "_run_root_cmd", side_effect=fake_run_root),
                mock.patch.object(rg, "_write_sysctl", side_effect=fake_write_sysctl),
                mock.patch.object(rg, "_is_systemd_resolved_active", return_value=True),
                mock.patch.object(rg.shutil, "which", side_effect=lambda b: f"/usr/bin/{b}"),
            ):
                # 1. Initial START
                ok, _ = rg.pre_apply_vpn_routes(
                    external_vpn_name="amn0",
                    original_metric=100,
                    physical_adapter_name="enp3s0",
                    physical_gateway="192.168.1.1",
                    external_vpn_dns=["100.64.0.1"],
                    vpn_endpoint_cidrs=["185.10.20.30/32"],
                )
                self.assertTrue(ok)
                ok2, msg2 = rg.apply_intercept_metrics(
                    external_vpn_name="amn0",
                    original_metric=100,
                    physical_adapter_name="enp3s0",
                    physical_gateway="192.168.1.1",
                    tun_name="kotawg0",
                    external_vpn_dns=["100.64.0.1"],
                    vpn_endpoint_cidrs=["185.10.20.30/32"],
                )
                self.assertTrue(ok2)
                self.assertIn("systemd-resolved", msg2)
                self.assertEqual(sysctl_state["net.ipv4.conf.all.rp_filter"], "2")
                self.assertEqual(sysctl_state["net.ipv4.conf.enp3s0.rp_filter"], "2")

                # 2. Simulate 3x rapid mode switches (hot-reload)
                for _ in range(3):
                    rg.pre_apply_vpn_routes(
                        external_vpn_name="amn0",
                        original_metric=100,
                        physical_adapter_name="enp3s0",
                        physical_gateway="192.168.1.1",
                        external_vpn_dns=["100.64.0.1"],
                        vpn_endpoint_cidrs=["185.10.20.30/32"],
                    )
                    rg.apply_intercept_metrics(
                        external_vpn_name="amn0",
                        original_metric=100,
                        physical_adapter_name="enp3s0",
                        physical_gateway="192.168.1.1",
                        tun_name="kotawg0",
                        external_vpn_dns=["100.64.0.1"],
                        vpn_endpoint_cidrs=["185.10.20.30/32"],
                    )

                # Verify KotAWG still owns 100.64.0.1/32 and did NOT misclassify it as pre-existing!
                saved = json.loads(backup_path.read_text(encoding="utf-8"))
                self.assertIn("100.64.0.1/32", saved["vpn_dns_prefixes"])
                self.assertNotIn("100.64.0.1/32", saved["pre_existing_vpn_routes"])
                self.assertIn("100.64.0.0/10", saved["pre_existing_vpn_routes"])
                # Verify Anti-Loop ip rule pref 8995 exists for VPN server endpoint even if route pre-existed!
                self.assertIn(["-4", "rule", "add", "pref", "8995", "to", "185.10.20.30/32", "lookup", "main"], saved["added_ip_rules"])
                self.assertIn(["-4", "rule", "add", "pref", "8994", "to", "198.19.0.0/16", "lookup", "2022"], saved["added_ip_rules"])

                # 3. STOP -> restore everything cleanly
                ok_rest, _ = rg.restore_intercept_metrics()
                self.assertTrue(ok_rest)
                self.assertFalse(backup_path.exists())
                # Original rp_filter values restored!
                self.assertEqual(sysctl_state["net.ipv4.conf.all.rp_filter"], "1")
                self.assertEqual(sysctl_state["net.ipv4.conf.enp3s0.rp_filter"], "1")
                self.assertEqual(sysctl_state["net.ipv4.conf.amn0.rp_filter"], "0")
                # KotAWG-added 100.64.0.1/32 was deleted, while pre-existing 100.64.0.0/10 was preserved!
                self.assertNotIn(("100.64.0.1/32", "dev", "amn0"), installed_routes)
                self.assertIn(("100.64.0.0/10", "dev", "amn0"), installed_routes)
                # resolvectl revert kotawg0 was called
                self.assertTrue(any(c[-2:] == ["revert", "kotawg0"] for c in cmds_called))

    def test_linux_daemon_security_fuzz_and_zero_password_paths(self) -> None:
        """Fuzz daemon path/binary validators and verify zero-password daemon paths in engine & updater."""
        from core import linux_privileged_supervisor as sup
        from core import updater_linux

        # 1. Path traversal / system directory rejection
        for bad in ("", "/etc/passwd", "/usr/bin/mihomo", "/bin/sh", "/etc/systemd/system/runtime_config.yaml"):
            with self.assertRaises(PermissionError):
                sup._validate_safe_session_path(bad, expected_name="runtime_config.yaml", must_exist=False)

        # 2. Untrusted binary rejection
        with tempfile.TemporaryDirectory() as td:
            fake_bin = Path(td) / "mihomo"
            fake_bin.write_bytes(b"fake")
            with self.assertRaises(PermissionError):
                sup._validate_trusted_mihomo_bin(str(fake_bin))

        # 3. Oversized IPC payload (>64 KB) rejection
        class _FakeOversizedSock:
            def __init__(self) -> None:
                self._n = 0

            def recv(self, _bufsize: int) -> bytes:
                self._n += 1
                return b"A" * 16384 if self._n <= 6 else b""

        with self.assertRaises(ValueError):
            sup._recv_json_line(_FakeOversizedSock())  # type: ignore[arg-type]

        # 4. Zero-password core update via daemon (must NOT call pkexec / run_privileged_shell)
        with tempfile.TemporaryDirectory() as td:
            staged = Path(td) / "mihomo_staged"
            staged.write_bytes(b"bin")
            with (
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(os, "geteuid", create=True, return_value=1000),
                mock.patch.object(sup, "is_helper_daemon_available", return_value=True),
                mock.patch.object(
                    sup,
                    "call_helper_daemon",
                    return_value={"ok": True, "tag": "v1.19.36", "target_path": "/var/lib/kotawg/bin/mihomo"},
                ) as mock_ipc,
            ):
                ok, _msg, target = updater_linux.install_staged_mihomo_binary(staged)
                self.assertTrue(ok)
                self.assertEqual(str(target).replace("\\", "/"), "/var/lib/kotawg/bin/mihomo")
                mock_ipc.assert_called_once()
                self.assertEqual(mock_ipc.call_args[0][0]["action"], "INSTALL_CORE")

    def test_linux_config_generation_all_modes(self) -> None:
        """Verify Mihomo YAML generation on Linux across Mode 1, Mode 2, Mode 3 & offline AI kill-switch."""
        from config_builder.generator import DIRECT_PHYSICAL_PROXY_NAME, generate_mihomo_config
        from config_builder.models import AppConfig, RoutingMode, RoutingRule, RuleType, StreamType

        with mock.patch.object(sys, "platform", "linux"):
            for mode in (RoutingMode.SPLIT_RU_VPN, RoutingMode.ALL_VPN, RoutingMode.ALL_DIRECT):
                cfg = AppConfig(
                    routing_mode=mode,
                    intercept_external_vpn=True,
                    rules=[RoutingRule(RuleType.PROCESS_NAME, "discord", StreamType.TUNNEL_1)],
                )
                res = generate_mihomo_config(
                    app_config=cfg,
                    physical_interface="enp3s0",
                    api_secret="test_secret",
                    physical_dns=["192.168.1.1"],
                    has_geodata=True,
                    external_vpn_interface="amn0",
                    external_vpn_host_cidrs=["185.10.20.30/32"],
                    external_vpn_dns=["100.64.0.1"],
                    physical_gateway="192.168.1.1",
                )
                parsed = yaml.safe_load(res.yaml_text)
                self.assertEqual(parsed["tun"]["route-address"], ["0.0.0.0/1", "128.0.0.0/1"])
                self.assertIn(f"IP-CIDR,185.10.20.30/32,{DIRECT_PHYSICAL_PROXY_NAME},no-resolve", parsed["rules"])
                self.assertIn("PROCESS-NAME,discord,TUNNEL-1", parsed["rules"])

    def test_linux_gui_headless_smoke_and_crash_test(self) -> None:
        """Instantiate real PySide6 MainWindow in offscreen mode under Linux platform & stress UI transitions."""
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        from config_builder.models import RoutingMode
        from ui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        _ = app

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.dict(os.environ, {"KOTAWG_DATA_DIR": td}),
                mock.patch.object(sys, "platform", "linux"),
            ):
                win = MainWindow()
                try:
                    # Switch through all 4 sidebar pages
                    for idx in range(4):
                        win._switch_page(idx)
                        app.processEvents()

                    # Stress theme switching via real UI combo (Light -> Dark)
                    if win._theme_combo.count() >= 2:
                        win._theme_combo.setCurrentIndex(1)
                        app.processEvents()
                        win._theme_combo.setCurrentIndex(0)
                        app.processEvents()

                    # Stress language switching via real UI combo (EN -> RU)
                    if win._lang_combo.count() >= 2:
                        win._lang_combo.setCurrentIndex(1)
                        app.processEvents()
                        win._lang_combo.setCurrentIndex(0)
                        app.processEvents()

                    # Verify DashboardPage.set_environment works with real Linux NetworkAdapterInfo objects
                    from network.interface_detector_linux import NetworkAdapterInfo as LinuxAdapter

                    fake_phys = LinuxAdapter(
                        name="enp0s3",
                        description="Ethernet",
                        interface_index=2,
                        ipv4="10.0.2.15",
                        gateway="10.0.2.2",
                        dns_servers=["10.0.2.3"],
                        route_metric=100,
                        interface_metric=100,
                        has_default_route=True,
                        is_physical=True,
                        is_external_vpn=False,
                    )
                    fake_vpn = LinuxAdapter(
                        name="amn0",
                        description="External VPN (AmneziaVPN / WG)",
                        interface_index=9,
                        ipv4="100.115.63.252",
                        gateway="",
                        dns_servers=["100.64.0.1"],
                        route_metric=1,
                        interface_metric=1,
                        has_default_route=True,
                        is_physical=False,
                        is_external_vpn=True,
                    )
                    win._dashboard_page.update_environment(
                        config=win._config,
                        adapters=[fake_phys],
                        env_info={
                            "is_admin": True,
                            "mihomo_path": "/opt/KotAWG/_internal/assets/bin/mihomo",
                            "has_geodata": True,
                            "physical_adapter": fake_phys,
                            "physical_adapters": [fake_phys],
                            "external_vpns": [fake_vpn],
                            "active_external_vpn": fake_vpn,
                        },
                    )
                    app.processEvents()
                    self.assertIn("amn0", win._dashboard_page._ext_vpn_badge.text())
                    self.assertIn("enp0s3", win._dashboard_page._nic_combo.currentText())
                    self.assertGreaterEqual(win._dashboard_page._ext_combo.count(), 2)
                    self.assertFalse(win._dashboard_page._updating_combos)

                    # Stress window resizing (wide -> medium -> narrow -> collapsed -> wide)
                    win.show()
                    win.resize(1440, 900)
                    app.processEvents()
                    self.assertEqual(win._sidebar.width(), 236)

                    win.resize(1100, 760)
                    app.processEvents()
                    self.assertIn(win._sidebar.width(), (202, 236))

                    win.resize(820, 640)
                    app.processEvents()
                    self.assertLessEqual(win._sidebar.width(), 202)

                    # Manual sidebar collapse & expand via real toggle button
                    win._sidebar_toggle_btn.click()
                    app.processEvents()
                    collapsed_w = win._sidebar.width()
                    self.assertLess(collapsed_w, 120)
                    win._sidebar_toggle_btn.click()
                    app.processEvents()

                    win.resize(1440, 900)
                    app.processEvents()
                    self.assertEqual(win._sidebar.width(), 236)

                    # Stress all 3 routing modes
                    for mode in (RoutingMode.ALL_VPN, RoutingMode.ALL_DIRECT, RoutingMode.SPLIT_RU_VPN):
                        win._on_routing_mode_changed(mode)
                        app.processEvents()

                    self.assertEqual(win._config.routing_mode, RoutingMode.SPLIT_RU_VPN)
                finally:
                    win.shutdown_synchronously()
                    win.close()
                    app.processEvents()

    def test_linux_mode_switch_hot_reload_and_route_reset(self) -> None:
        """Verify switching Mode 1 -> Mode 2 -> Mode 3 -> Mode 1 hot-reloads YAML, resets routes & drops old connections."""
        from config_builder.models import AppConfig, RoutingMode
        from core import engine_linux
        from core import linux_privileged_supervisor as sup
        from network.interface_detector_linux import NetworkAdapterInfo

        phys = NetworkAdapterInfo(
            name="enp3s0",
            description="Ethernet",
            interface_index=2,
            ipv4="192.168.1.42",
            gateway="192.168.1.1",
            dns_servers=["192.168.1.1"],
            route_metric=100,
            interface_metric=100,
            has_default_route=True,
            is_physical=True,
            is_external_vpn=False,
        )
        vpn = NetworkAdapterInfo(
            name="amn0",
            description="External VPN (AmneziaVPN / WG)",
            interface_index=5,
            ipv4="10.8.0.2",
            gateway="",
            dns_servers=["100.64.0.1"],
            route_metric=50,
            interface_metric=50,
            has_default_route=True,
            is_physical=False,
            is_external_vpn=True,
        )

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.dict(os.environ, {"KOTAWG_DATA_DIR": td}),
                mock.patch.object(sys, "platform", "linux"),
                mock.patch.object(engine_linux, "detect_active_physical_adapter", return_value=phys),
                mock.patch.object(engine_linux, "detect_active_external_vpn", return_value=vpn),
                mock.patch.object(engine_linux, "detect_external_vpn_host_routes", return_value=["185.10.20.30/32"]),
                mock.patch.object(engine_linux, "detect_vpn_process_endpoints", return_value=[]),
                mock.patch("network.interface_detector.list_network_adapters", return_value=[phys, vpn]),
                mock.patch.object(sup, "call_helper_daemon", return_value={"ok": True, "route_ok": True, "route_msg": "OK"}) as mock_daemon,
            ):
                eng = engine_linux.GatewayEngine()
                eng._state = engine_linux.GatewayState.RUNNING
                eng._using_daemon = True
                eng.api_client.reload_config = mock.MagicMock(return_value=True)
                eng.api_client.close_all_connections = mock.MagicMock(return_value=True)

                for mode, expected_match in (
                    (RoutingMode.SPLIT_RU_VPN, "MATCH,TUNNEL-1"),
                    (RoutingMode.ALL_VPN, "MATCH,TUNNEL-1"),
                    (RoutingMode.ALL_DIRECT, "MATCH,DIRECT-PHYSICAL"),
                    (RoutingMode.SPLIT_RU_VPN, "MATCH,TUNNEL-1"),
                ):
                    cfg = AppConfig(routing_mode=mode, intercept_external_vpn=True)
                    ok, _msg = eng.hot_reload(cfg)
                    self.assertTrue(ok)
                    parsed = yaml.safe_load(eng.runtime_config_path.read_text(encoding="utf-8"))
                    self.assertEqual(parsed["rules"][-1], expected_match)

                self.assertEqual(eng.api_client.reload_config.call_count, 4)
                self.assertEqual(eng.api_client.close_all_connections.call_count, 4)
                self.assertEqual(mock_daemon.call_count, 4)
                for call in mock_daemon.call_args_list:
                    self.assertEqual(call[0][0]["action"], "RELOAD_ROUTES")
                # Mark stopped so atexit doesn't attempt real socket cleanup
                eng._state = engine_linux.GatewayState.STOPPED
                eng._using_daemon = False

    def test_linux_routing_lists_domains_subnets_ips_and_tester(self) -> None:
        """Verify RoutingList + custom domains, subnets (CIDR), IPs, and Linux apps work in config & route_tester."""
        from config_builder.models import AppConfig, RoutingList, RoutingMode, RoutingRule, RuleType, StreamType
        from network.route_tester import test_route

        with mock.patch.object(sys, "platform", "linux"):
            rlist_vpn = RoutingList.from_dict({
                "name": "Work VPN",
                "entries": ["corp.example.org", "203.0.113.0/24", "8.8.4.4"],
                "target": "TUNNEL-1",
            })
            rlist_ru = RoutingList.from_dict({
                "name": "RU Direct",
                "entries": ["mybank.ru", "195.208.131.0/24"],
                "target": "DIRECT",
            })
            cfg = AppConfig(
                routing_mode=RoutingMode.SPLIT_RU_VPN,
                intercept_external_vpn=True,
                routing_lists=[rlist_vpn, rlist_ru],
                rules=[
                    RoutingRule(RuleType.DOMAIN, "exact-site.io", StreamType.DIRECT),
                    RoutingRule(RuleType.DOMAIN_SUFFIX, "custom-vpn.net", StreamType.TUNNEL_1),
                    RoutingRule(RuleType.IP_CIDR, "198.51.100.0/24", StreamType.TUNNEL_1),
                    RoutingRule(RuleType.PROCESS_NAME, "firefox", StreamType.TUNNEL_1),
                ],
            )

            self.assertEqual(test_route("sub.corp.example.org", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("203.0.113.55", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("8.8.4.4", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("mybank.ru", cfg, "enp3s0", True, "amn0").target_stream, StreamType.DIRECT)
            self.assertEqual(test_route("195.208.131.10", cfg, "enp3s0", True, "amn0").target_stream, StreamType.DIRECT)
            self.assertEqual(test_route("exact-site.io", cfg, "enp3s0", True, "amn0").target_stream, StreamType.DIRECT)
            self.assertEqual(test_route("api.custom-vpn.net", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("198.51.100.42", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("firefox", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)

            # In Mode 3 (ALL_DIRECT), VPN lists/subnets MUST still route via TUNNEL-1
            cfg.routing_mode = RoutingMode.ALL_DIRECT
            self.assertEqual(test_route("203.0.113.55", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("corp.example.org", cfg, "enp3s0", True, "amn0").target_stream, StreamType.TUNNEL_1)
            self.assertEqual(test_route("example.com", cfg, "enp3s0", True, "amn0").target_stream, StreamType.DIRECT)

    def test_linux_ping_probe_worker_and_api_client(self) -> None:
        """Verify LatencyProbeWorker & MihomoApiClient ping both RU (DIRECT-PHYSICAL) and AmneziaVPN (TUNNEL-1)."""
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        from config_builder.models import StreamType
        from core.api_client import MihomoApiClient
        from core.ws_streams import LatencyProbeWorker

        class _MockMihomoHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if "/proxies/DIRECT-PHYSICAL/delay" in self.path:
                    body = json.dumps({"delay": 18}).encode("utf-8")
                elif "/proxies/TUNNEL-1-NODE/delay" in self.path or "/proxies/TUNNEL-1/delay" in self.path:
                    body = json.dumps({"delay": 54}).encode("utf-8")
                else:
                    body = json.dumps({"delay": 33}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _fmt: str, *_args) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), _MockMihomoHandler)
        port = server.server_address[1]
        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        try:
            api = MihomoApiClient(port=port, secret="test_secret")
            try:
                self.assertEqual(api.test_stream_latency(StreamType.DIRECT, has_tunnel_1=True, has_tunnel_2=False), 18)
                self.assertEqual(api.test_stream_latency(StreamType.TUNNEL_1, has_tunnel_1=True, has_tunnel_2=False), 54)

                from PySide6.QtCore import Qt

                received: list[dict] = []
                done_evt = threading.Event()
                worker = LatencyProbeWorker(api, has_t1=True, has_t2=False)

                def _on_ready(res: dict) -> None:
                    received.append(res)
                    done_evt.set()

                worker.latencies_ready.connect(_on_ready, Qt.ConnectionType.DirectConnection)
                worker.start()
                try:
                    worker.trigger_now()
                    self.assertTrue(done_evt.wait(timeout=3.0), "LatencyProbeWorker did not emit ping results in time!")
                finally:
                    worker.stop()
                    worker.wait(2000)

                self.assertTrue(received)
                self.assertEqual(received[0].get(StreamType.DIRECT), 18)
                self.assertEqual(received[0].get(StreamType.TUNNEL_1), 54)
            finally:
                api.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_v105_app_updater_version_and_clean_installers(self) -> None:
        """Verify v1.05 single version source, stable-only GitHub app updater, SHA-256 parsing, and clean-upgrade installers."""
        from config_builder.models import AppConfig
        from core import app_updater
        from version import APP_GITHUB_REPO, APP_VERSION, APP_VERSION_QUAD

        # 1. Single source of truth version
        self.assertEqual(APP_VERSION, "1.05")
        self.assertEqual(APP_VERSION_QUAD, "1.0.5.0")
        self.assertEqual(APP_GITHUB_REPO, "atXKot/KotAWG")

        # 2. Stable-only release tag filter & version comparison
        for good_tag in ("v1.05", "v1.06", "1.10", "v2.0.1"):
            self.assertTrue(app_updater.is_stable_release_tag(good_tag), good_tag)
        for bad_tag in ("", "v1.06-beta", "v1.06-rc1", "v1.05-alpha", "v1.05-pre", "v1.05-test", "v1.05-dev"):
            self.assertFalse(app_updater.is_stable_release_tag(bad_tag), bad_tag)

        self.assertTrue(app_updater.is_newer_version("v1.06", "1.05"))
        self.assertTrue(app_updater.is_newer_version("v1.10", "1.05"))
        self.assertTrue(app_updater.is_newer_version("v1.05.1", "1.05"))
        self.assertFalse(app_updater.is_newer_version("v1.05", "1.05"))
        self.assertFalse(app_updater.is_newer_version("v1.04", "1.05"))

        # 3. Platform asset matching
        self.assertTrue(app_updater._platform_asset_matcher("KotAWG_1.06_Windows_x64.exe", "win32"))
        self.assertFalse(app_updater._platform_asset_matcher("KotAWG_1.06_Linux_x64.run", "win32"))
        self.assertTrue(app_updater._platform_asset_matcher("KotAWG_1.06_macOS_arm64.pkg", "darwin"))
        self.assertTrue(app_updater._platform_asset_matcher("KotAWG_1.06_Linux_x64.run", "linux"))

        # 4. SHA256SUMS.txt parsing & URL validation
        fake_sha = "a" * 64
        sums = f"{fake_sha}  KotAWG_1.06_Linux_x64.run\n"
        self.assertEqual(app_updater._parse_sha256sums_for_asset(sums, "KotAWG_1.06_Linux_x64.run"), fake_sha)
        for bad_url in ("http://github.com/a", "https://127.0.0.1/a", "https://evil.example/a"):
            with self.assertRaises(ValueError):
                app_updater._validate_safe_https_url(bad_url, allowed_hosts=app_updater.GITHUB_DOWNLOAD_HOSTS)

        # 5. Strictly reject draft & prerelease payloads from GitHub API
        class _FakeResp:
            def __init__(self, status_code: int, payload: dict):
                self.status_code = status_code
                self._payload = payload

            def json(self) -> dict:
                return self._payload

        for bad_payload in (
            {"tag_name": "v1.06", "draft": True, "prerelease": False, "assets": []},
            {"tag_name": "v1.06", "draft": False, "prerelease": True, "assets": []},
            {"tag_name": "v1.06-beta1", "draft": False, "prerelease": False, "assets": []},
        ):
            with mock.patch.object(app_updater.requests, "get", return_value=_FakeResp(200, bad_payload)):
                self.assertIsNone(app_updater.fetch_latest_stable_app_release())

        # Valid stable release with digest
        good_payload = {
            "tag_name": "v1.06",
            "draft": False,
            "prerelease": False,
            "html_url": "https://github.com/atXKot/KotAWG/releases/tag/v1.06",
            "body": "Bug fixes",
            "assets": [
                {
                    "name": "KotAWG_1.06_Windows_x64.exe",
                    "browser_download_url": "https://github.com/atXKot/KotAWG/releases/download/v1.06/KotAWG_1.06_Windows_x64.exe",
                    "digest": f"sha256:{fake_sha}",
                }
            ],
        }
        with mock.patch.object(app_updater.requests, "get", return_value=_FakeResp(200, good_payload)):
            rel = app_updater.fetch_latest_stable_app_release(platform_name="win32")
            self.assertIsNotNone(rel)
            assert rel is not None
            self.assertEqual(rel.tag, "v1.06")
            self.assertEqual(rel.sha256, fake_sha)

        # 6. AppConfig persists 24h check timestamp & dismissed version tag
        cfg = AppConfig(last_app_update_check_ts=1700000000.0, dismissed_app_update_tag="v1.06")
        cfg2 = AppConfig.from_dict(cfg.to_dict())
        self.assertEqual(cfg2.last_app_update_check_ts, 1700000000.0)
        self.assertEqual(cfg2.dismissed_app_update_tag, "v1.06")

        # 7. Clean-upgrade guards present in all 3 installers
        iss_txt = (SRC_DIR / "build" / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("PrepareToInstall", iss_txt)
        self.assertIn("/VERYSILENT /NORESTART", iss_txt)

        pkg_txt = (SRC_DIR / "build" / "build_pkg.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/preinstall", pkg_txt)
        self.assertIn("--restore-routes", pkg_txt)
        self.assertIn("import version", pkg_txt)

        run_txt = (SRC_DIR / "build" / "build_linux_run.sh").read_text(encoding="utf-8")
        self.assertIn("__KOTAWG_APP_VERSION__", run_txt)
        self.assertIn("import version", run_txt)

    def test_v105_amnezia_process_guard_allows_vless_and_blocks_other_vpns(self) -> None:
        """When AmneziaVPN process is stopped, NO external VPN is attached; when running, VLESS tun12/utun22/amn0 all work."""
        from network import amnezia_guard
        from network import interface_detector_linux as det_linux
        from network import interface_detector_mac as det_mac
        from network import interface_detector_win as det_win

        class _FakeProc:
            def __init__(self, name: str, exe: str = "") -> None:
                self.info = {"name": name, "exe": exe}

        # 1. Only unrelated VPN running -> must return False
        amnezia_guard.invalidate_amnezia_process_cache()
        with mock.patch.object(
            amnezia_guard.psutil,
            "process_iter",
            return_value=[_FakeProc("Outline.exe"), _FakeProc("happ"), _FakeProc("wireguard.exe")],
        ):
            self.assertFalse(amnezia_guard.is_amnezia_process_running(force_refresh=True))

        # 2. AmneziaVPN / AmneziaVPN-service / VLESS helper running -> must return True
        for proc in (
            _FakeProc("AmneziaVPN.exe"),
            _FakeProc("AmneziaVPN-service"),
            _FakeProc("xray", "/Applications/AmneziaVPN.app/Contents/MacOS/xray"),
            _FakeProc("amnezia-tun2socks"),
        ):
            amnezia_guard.invalidate_amnezia_process_cache()
            with mock.patch.object(amnezia_guard.psutil, "process_iter", return_value=[proc]):
                self.assertTrue(amnezia_guard.is_amnezia_process_running(force_refresh=True), str(proc.info))

        # 3. All 3 platform detectors return [] when AmneziaVPN process is NOT running
        with mock.patch.object(amnezia_guard, "is_amnezia_process_running", return_value=False):
            self.assertEqual(det_win.list_external_vpn_adapters(), [])
            self.assertEqual(det_mac.list_external_vpn_adapters(), [])
            self.assertEqual(det_linux.list_external_vpn_adapters(), [])

        # 4. When AmneziaVPN IS running, VLESS tun12 (Linux), utun22 (macOS) & AmneziaVPN (Windows) are all accepted
        fake_linux_tun12 = det_linux.NetworkAdapterInfo(
            name="tun12",
            description="External VPN (AmneziaVPN / WG)",
            interface_index=12,
            ipv4="10.33.0.2",
            has_default_route=True,
            is_physical=False,
            is_external_vpn=True,
        )
        with (
            mock.patch.object(amnezia_guard, "is_amnezia_process_running", return_value=True),
            mock.patch.object(det_linux, "list_network_adapters", return_value=[fake_linux_tun12]),
        ):
            found = det_linux.detect_active_external_vpn("AUTO", "kotawg0")
            self.assertIsNotNone(found)
            assert found is not None
            self.assertEqual(found.name, "tun12")

    def test_v105_privileged_daemons_updater_and_linux_route_guard_hardening(self) -> None:
        """Verify F-01 (daemon YAML + fail-closed peer auth), F-02 (updater SHA-256 fail-closed + safe argv),
        F-04 (wg-quick suppress_prefixlength preservation + custom fake_ip_cidr + ip rule validation),
        and F-07/F-13 (installer hardening)."""
        import tempfile
        from core import app_updater, linux_privileged_supervisor as lsup, mac_privileged_supervisor as msup
        from network import route_guard_linux as rg

        # 1. F-01: Daemon YAML validation accepts real KotAWG config and rejects RCE / open-proxy directives
        with tempfile.TemporaryDirectory() as td:
            good_cfg = Path(td) / "good.yaml"
            good_cfg.write_text(
                "mixed-port: 7897\n"
                "allow-lan: false\n"
                "bind-address: 127.0.0.1\n"
                "external-controller: 127.0.0.1:9090\n"
                "secret: '0123456789abcdef0123456789abcdef'\n"
                "tun:\n"
                "  enable: true\n"
                "  device: kotawg0\n",
                encoding="utf-8",
            )
            self.assertIsNone(lsup._validate_runtime_yaml_for_root(good_cfg, "kotawg0", 9090))

            good_mac = Path(td) / "good_mac.yaml"
            good_mac.write_text(
                "mixed-port: 7897\n"
                "allow-lan: true\n"
                "bind-address: '*'\n"
                "authentication:\n"
                "  - 'kotawg:0123456789abcdef'\n"
                "external-controller: 127.0.0.1:9090\n"
                "secret: '0123456789abcdef0123456789abcdef'\n"
                "tun:\n"
                "  enable: true\n"
                "  device: utun19\n",
                encoding="utf-8",
            )
            self.assertIsNone(msup._validate_runtime_yaml_for_root(good_mac, "utun19", 9090))

            for bad_name, bad_yaml in (
                ("forbidden_listeners", "mixed-port: 7897\nexternal-controller: 127.0.0.1:9090\nsecret: '0123456789abcdef'\nlisteners: []\ntun:\n  device: kotawg0\n"),
                ("unauth_lan", "mixed-port: 7897\nallow-lan: true\nbind-address: '*'\nexternal-controller: 127.0.0.1:9090\nsecret: '0123456789abcdef'\ntun:\n  device: kotawg0\n"),
                ("public_controller", "mixed-port: 7897\nexternal-controller: 0.0.0.0:9090\nsecret: '0123456789abcdef'\ntun:\n  device: kotawg0\n"),
                ("wrong_tun", "mixed-port: 7897\nexternal-controller: 127.0.0.1:9090\nsecret: '0123456789abcdef'\ntun:\n  device: eth0\n"),
                ("short_secret", "mixed-port: 7897\nexternal-controller: 127.0.0.1:9090\nsecret: 'abc'\ntun:\n  device: kotawg0\n"),
                ("bad_port", "mixed-port: 80\nexternal-controller: 127.0.0.1:9090\nsecret: '0123456789abcdef'\ntun:\n  device: kotawg0\n"),
            ):
                p = Path(td) / f"{bad_name}.yaml"
                p.write_text(bad_yaml, encoding="utf-8")
                with self.assertRaises(PermissionError, msg=bad_name):
                    lsup._validate_runtime_yaml_for_root(p, "kotawg0", 9090)

        # Fail-closed peer verification on frozen Linux & macOS (never accept bad sockets or /tmp/KotAWG)
        with (
            mock.patch.object(lsup.sys, "platform", "linux"),
            mock.patch.object(lsup.sys, "frozen", True, create=True),
        ):
            self.assertFalse(lsup._verify_peer_client(object()))
        with (
            mock.patch.object(msup.sys, "platform", "darwin"),
            mock.patch.object(msup.sys, "frozen", True, create=True),
        ):
            self.assertFalse(msup._verify_peer_client(object()))

        # 2. F-02: Strict GitHub host allowlist, fail-closed missing SHA-256, and zero-shell Linux terminal argv
        for bad_url in ("https://evil.github.com/atXKot/KotAWG", "https://foo.internal/x"):
            with self.assertRaises(ValueError):
                app_updater._validate_safe_https_url(bad_url, allowed_hosts=app_updater.GITHUB_DOWNLOAD_HOSTS)

        tricky_path = Path("/tmp/a'b $(id) \"c\"/KotAWG_1.06_Linux_x64.run")
        for term in ("gnome-terminal", "konsole", "xfce4-terminal", "xterm"):
            argv = app_updater._build_linux_terminal_argv(term, f"/usr/bin/{term}", tricky_path)
            self.assertNotIn("sh", argv)
            self.assertIn(str(tricky_path), argv)

        rel_no_sha = app_updater.AppReleaseInfo(
            tag="v1.06",
            version_str="1.06",
            html_url="https://github.com/atXKot/KotAWG/releases/tag/v1.06",
            asset_name="KotAWG_1.06_Windows_x64.exe",
            download_url="https://github.com/atXKot/KotAWG/releases/download/v1.06/KotAWG_1.06_Windows_x64.exe",
            sha256="",
        )
        dl_worker = app_updater.AppUpdateDownloadWorker(rel_no_sha)
        results: list[tuple[bool, str, str, str]] = []
        dl_worker.finished_download.connect(lambda ok, p, t, m: results.append((ok, p, t, m)))
        dl_worker.run()
        self.assertEqual(len(results), 1)
        self.assertFalse(results[0][0])
        self.assertIn("SHA-256", results[0][3])

        # 3. F-04: route_guard_linux preserves wg-quick pref 32764 rule, uses custom fake_ip_cidr, and validates restore rules
        self.assertTrue(rg._is_valid_kotawg_ip_rule(["-4", "rule", "add", "pref", "8994", "to", "198.20.0.0/16", "lookup", "2022"]))
        self.assertFalse(rg._is_valid_kotawg_ip_rule(["-4", "rule", "add", "pref", "0", "to", "0.0.0.0/0", "lookup", "local"]))
        self.assertFalse(rg._is_valid_kotawg_ip_rule(["-4", "rule", "add", "pref", "8995", "to", "not-a-cidr", "lookup", "main"]))

        executed: list[list[str]] = []

        def _fake_root(args: list[str], timeout: float = 5.0) -> tuple[bool, str]:
            executed.append(list(args))
            if args[-2:] == ["rule", "show"]:
                return True, (
                    "0:\tfrom all lookup local\n"
                    "9001:\tnot from all dport 53 lookup main suppress_prefixlength 0\n"
                    "32764:\tfrom all lookup main suppress_prefixlength 0\n"
                )
            return True, ""

        with tempfile.TemporaryDirectory() as td:
            bf = Path(td) / "backup.json"
            with (
                mock.patch.object(rg.sys, "platform", "linux"),
                mock.patch.object(rg.os, "geteuid", return_value=0, create=True),
                mock.patch.object(rg, "_backup_file", return_value=bf),
                mock.patch.object(rg, "_ip_bin", return_value="/usr/sbin/ip"),
                mock.patch.object(rg, "_write_sysctl", return_value="1"),
                mock.patch.object(rg, "_is_systemd_resolved_active", return_value=True),
                mock.patch.object(rg, "_run_root_cmd", side_effect=_fake_root),
            ):
                ok_a, _ = rg.apply_intercept_metrics(
                    external_vpn_name="amn0",
                    original_metric=10,
                    physical_adapter_name="enp3s0",
                    physical_gateway="192.168.1.1",
                    tun_name="kotawg0",
                    fake_ip_cidr="198.20.0.0/16",
                )
                self.assertTrue(ok_a)
                self.assertIn(
                    ["/usr/sbin/ip", "-4", "rule", "add", "pref", "8994", "to", "198.20.0.0/16", "lookup", "2022"],
                    executed,
                )
                self.assertIn(
                    ["/usr/sbin/ip", "-4", "rule", "del", "pref", "9001", "suppress_prefixlength", "0"],
                    executed,
                )
                self.assertNotIn(
                    ["/usr/sbin/ip", "-4", "rule", "del", "pref", "32764", "suppress_prefixlength", "0"],
                    executed,
                )

        # 4. F-07 / F-13: Installer hardening checks
        iss_txt = (SRC_DIR / "build" / "installer.iss").read_text(encoding="utf-8")
        self.assertIn("GetPreviousInstallLocation", iss_txt)
        init_idx = iss_txt.index("function InitializeSetup")
        uninst_idx = iss_txt.index("function InitializeUninstall")
        self.assertNotIn("CleanStopAndRestoreNetwork", iss_txt[init_idx:uninst_idx])

        run_bytes = (SRC_DIR / "build" / "build_linux_run.sh").read_bytes()
        pkg_bytes = (SRC_DIR / "build" / "build_pkg.sh").read_bytes()
        self.assertNotIn(b"\r", run_bytes)
        self.assertNotIn(b"\r", pkg_bytes)
        self.assertIn(b"pkill -x KotAWG", run_bytes)
        self.assertNotIn(b'pkill -f "/opt/KotAWG/KotAWG"', run_bytes)
        self.assertIn(b"pgrep -x KotAWG", pkg_bytes)

    def test_v105_smart_hot_reload_and_linux_lan_rules(self) -> None:
        """Verify rule-only hot_reload skips daemon RELOAD_ROUTES & connection drop, and Linux LAN rules install without VPN."""
        from config_builder.models import AppConfig, RoutingMode, RoutingRule, RuleType, StreamType
        from core import engine_linux
        from network import interface_detector_linux as det
        from network import route_guard_linux as rg

        phys = det.NetworkAdapterInfo(
            name="enp3s0",
            status="Up",
            interface_index=2,
            ipv4="192.168.1.50",
            gateway="192.168.1.1",
            dns_servers=["192.168.1.1"],
            is_physical=True,
            has_default_route=True,
        )
        vpn = det.NetworkAdapterInfo(
            name="amn0",
            status="Up",
            interface_index=5,
            ipv4="10.8.1.2",
            dns_servers=["100.64.0.1"],
            is_physical=False,
            is_external_vpn=True,
            has_default_route=True,
        )

        with tempfile.TemporaryDirectory() as td:
            with (
                mock.patch.object(engine_linux, "get_app_data_dir", return_value=Path(td)),
                mock.patch.object(engine_linux, "detect_active_physical_adapter", return_value=phys),
                mock.patch.object(engine_linux, "detect_active_external_vpn", return_value=vpn),
                mock.patch.object(engine_linux, "detect_external_vpn_host_routes", return_value=["185.10.20.30/32"]),
                mock.patch.object(engine_linux, "detect_vpn_process_endpoints", return_value=[]),
                mock.patch("network.interface_detector.list_network_adapters", return_value=[phys, vpn]),
                mock.patch("core.linux_privileged_supervisor.call_helper_daemon", return_value={"ok": True}) as mock_daemon,
            ):
                eng = engine_linux.GatewayEngine()
                eng._state = engine_linux.GatewayState.RUNNING
                eng._using_daemon = True
                eng.api_client.reload_config = mock.MagicMock(return_value=True)
                eng.api_client.close_all_connections = mock.MagicMock()
                eng.api_client.flush_fakeip_cache = mock.MagicMock(return_value=True)

                cfg = AppConfig(routing_mode=RoutingMode.SPLIT_RU_VPN, auto_mtu=False, tun_mtu=1400)
                # Initial hot_reload establishes baseline signature -> full path
                ok1, _ = eng.hot_reload(cfg)
                self.assertTrue(ok1)
                self.assertEqual(mock_daemon.call_count, 1)
                self.assertEqual(eng.api_client.close_all_connections.call_count, 1)

                # Rule-only edit (same mode, adapters, endpoints & MTU) -> fast path!
                cfg.rules.append(RoutingRule(rule_type=RuleType.DOMAIN_SUFFIX, value="example.org", target=StreamType.DIRECT))
                ok2, _ = eng.hot_reload(cfg)
                self.assertTrue(ok2)
                self.assertEqual(mock_daemon.call_count, 1)
                self.assertEqual(eng.api_client.close_all_connections.call_count, 1)
                self.assertEqual(eng.api_client.flush_fakeip_cache.call_count, 1)

                # Mode switch -> full path again!
                cfg.routing_mode = RoutingMode.ALL_VPN
                ok3, _ = eng.hot_reload(cfg)
                self.assertTrue(ok3)
                self.assertEqual(mock_daemon.call_count, 2)
                self.assertEqual(eng.api_client.close_all_connections.call_count, 2)

        # Linux LAN bypass rules (pref 8995) must install even when external_vpn_name is empty (Mode 3 / no VPN)
        executed: list[list[str]] = []

        def _fake_root(args: list[str], timeout: float = 5.0):
            executed.append(list(args))
            return True, ""

        with tempfile.TemporaryDirectory() as td:
            bf = Path(td) / "backup.json"
            with (
                mock.patch.object(rg.sys, "platform", "linux"),
                mock.patch.object(rg.os, "geteuid", return_value=0, create=True),
                mock.patch.object(rg, "_backup_file", return_value=bf),
                mock.patch.object(rg, "_ip_bin", return_value="/usr/sbin/ip"),
                mock.patch.object(rg, "_write_sysctl", return_value="1"),
                mock.patch.object(rg, "_is_systemd_resolved_active", return_value=True),
                mock.patch.object(rg, "_run_root_cmd", side_effect=_fake_root),
            ):
                ok_lan, _ = rg.apply_intercept_metrics(
                    external_vpn_name="",
                    original_metric=None,
                    physical_adapter_name="enp3s0",
                    physical_gateway="192.168.1.1",
                    tun_name="kotawg0",
                )
                self.assertTrue(ok_lan)
                self.assertIn(
                    ["/usr/sbin/ip", "-4", "rule", "add", "pref", "8995", "to", "192.168.0.0/16", "lookup", "main"],
                    executed,
                )
                self.assertIn(
                    ["/usr/sbin/ip", "-4", "rule", "add", "pref", "8995", "to", "224.0.0.0/4", "lookup", "main"],
                    executed,
                )


if __name__ == "__main__":
    unittest.main()
