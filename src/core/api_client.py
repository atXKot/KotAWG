"""Mihomo external-controller REST API client (thread-safe, strictly bypassing system HTTP proxy)."""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

import requests
from requests.adapters import HTTPAdapter

from config_builder.generator import (
    DIRECT_PHYSICAL_PROXY_NAME,
    TUNNEL_1_PROXY_NAME,
    TUNNEL_2_PROXY_NAME,
)
from config_builder.models import StreamType

logger = logging.getLogger("netgate.api_client")

# Always bypass system proxies for local loopback controller calls
_NO_PROXY = {"http": None, "https": None}


class MihomoApiClient:
    """Thread-safe REST client for Mihomo external-controller using a shared bounded HTTP pool."""

    def __init__(self, port: int = 9090, secret: str = "") -> None:
        self._lock = threading.RLock()
        self.port = port
        self.secret = secret
        self._session: Optional[requests.Session] = None

    def _get_session(self) -> requests.Session:
        with self._lock:
            if self._session is None:
                sess = requests.Session()
                sess.trust_env = False  # Ignore HTTP_PROXY / HTTPS_PROXY env vars
                adapter = HTTPAdapter(pool_connections=4, pool_maxsize=12)
                sess.mount("http://", adapter)
                sess.mount("https://", adapter)
                self._session = sess
            return self._session

    def close(self) -> None:
        with self._lock:
            sess = self._session
            self._session = None
        if sess is not None:
            try:
                sess.close()
            except Exception:
                pass

    def _endpoint_and_headers(self) -> tuple[str, dict[str, str]]:
        with self._lock:
            port = self.port
            secret = self.secret
        headers = {"Content-Type": "application/json"}
        if secret:
            headers["Authorization"] = f"Bearer {secret}"
        return f"http://127.0.0.1:{port}", headers

    @property
    def base_url(self) -> str:
        with self._lock:
            return f"http://127.0.0.1:{self.port}"

    def configure(self, port: int, secret: str) -> None:
        with self._lock:
            self.port = int(port)
            self.secret = str(secret)

    def is_alive(self, timeout: float = 1.0) -> bool:
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().get(
                f"{base}/version",
                headers=headers,
                proxies=_NO_PROXY,
                timeout=timeout,
            )
            if resp.status_code != 200:
                return False
            data = resp.json()
            return isinstance(data, dict) and "version" in data
        except (requests.RequestException, ValueError):
            return False

    def get_version(self) -> Optional[dict[str, Any]]:
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().get(
                f"{base}/version",
                headers=headers,
                proxies=_NO_PROXY,
                timeout=2.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                return data if isinstance(data, dict) else None
        except (requests.RequestException, ValueError, TypeError):
            pass
        return None

    def get_proxies(self) -> dict[str, Any]:
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().get(
                f"{base}/proxies",
                headers=headers,
                proxies=_NO_PROXY,
                timeout=3.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    proxies = data.get("proxies")
                    return proxies if isinstance(proxies, dict) else {}
        except (requests.RequestException, ValueError, TypeError, AttributeError) as exc:
            logger.debug("get_proxies failed: %s", exc)
        return {}

    def test_proxy_delay(
        self,
        proxy_name: str,
        test_url: str = "https://www.gstatic.com/generate_204",
        timeout_ms: int = 3000,
    ) -> Optional[int]:
        """Measure latency (ms) through a named Mihomo proxy/outbound."""
        base, headers = self._endpoint_and_headers()
        encoded = quote(proxy_name, safe="")
        try:
            resp = self._get_session().get(
                f"{base}/proxies/{encoded}/delay",
                params={"url": test_url, "timeout": timeout_ms},
                headers=headers,
                proxies=_NO_PROXY,
                timeout=(timeout_ms / 1000.0) + 1.2,
            )
            if resp.status_code == 200:
                data = resp.json()
                if isinstance(data, dict):
                    delay = data.get("delay")
                    return int(delay) if delay is not None else None
        except (requests.RequestException, ValueError, TypeError, AttributeError):
            pass
        return None

    def test_stream_latency(
        self,
        stream: StreamType,
        has_tunnel_1: bool,
        has_tunnel_2: bool,
    ) -> Optional[int]:
        """Measure latency strictly bound to the target stream's Mihomo outbound (never leaks across TUN)."""
        if stream == StreamType.DIRECT:
            for proxy_name in (DIRECT_PHYSICAL_PROXY_NAME, "DIRECT"):
                delay = self.test_proxy_delay(
                    proxy_name,
                    test_url="https://ya.ru",
                    timeout_ms=2200,
                )
                if delay is not None:
                    return delay
                delay = self.test_proxy_delay(
                    proxy_name,
                    test_url="http://cp.cloudflare.com/generate_204",
                    timeout_ms=2200,
                )
                if delay is not None:
                    return delay
            return None

        if stream == StreamType.TUNNEL_1:
            if not has_tunnel_1:
                return None
            return self.test_proxy_delay(TUNNEL_1_PROXY_NAME, timeout_ms=3200)

        if stream == StreamType.TUNNEL_2:
            if not has_tunnel_2:
                return None
            return self.test_proxy_delay(TUNNEL_2_PROXY_NAME, timeout_ms=3200)

        return None

    def reload_config(self, config_path: Path) -> bool:
        """Hot-reload runtime_config.yaml without tearing down KotAWG."""
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().put(
                f"{base}/configs",
                params={"force": "true"},
                json={"path": str(config_path.resolve())},
                headers=headers,
                proxies=_NO_PROXY,
                timeout=5.0,
            )
            return resp.status_code in (200, 204)
        except requests.RequestException as exc:
            logger.error("Config hot-reload failed: %s", exc)
            return False

    def close_all_connections(self, timeout: float = 0.5) -> None:
        """Politely close active tracked connections prior to graceful shutdown."""
        base, headers = self._endpoint_and_headers()
        try:
            self._get_session().delete(
                f"{base}/connections",
                headers=headers,
                proxies=_NO_PROXY,
                timeout=timeout,
            )
        except requests.RequestException:
            pass

    def flush_fakeip_cache(self, timeout: float = 1.5) -> bool:
        """Flush Mihomo's in-memory Fake-IP DNS mapping cache."""
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().post(
                f"{base}/cache/fakeip/flush",
                headers=headers,
                proxies=_NO_PROXY,
                timeout=timeout,
            )
            return resp.status_code in (200, 204)
        except requests.RequestException:
            return False

    def set_log_level(self, level: str = "warning", timeout: float = 1.5) -> bool:
        """Dynamically switch Mihomo log-level ('warning' idle vs 'info' when Diagnostics recording is ON)."""
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().patch(
                f"{base}/configs",
                json={"log-level": str(level)},
                headers=headers,
                proxies=_NO_PROXY,
                timeout=timeout,
            )
            return resp.status_code in (200, 204)
        except requests.RequestException as exc:
            logger.debug("set_log_level(%s) PATCH failed: %s", level, exc)
            return False

    def disable_tun(self, timeout: float = 1.2) -> bool:
        """Cleanly close KotAWG inside Mihomo (sing-tun Close) before stopping the process."""
        base, headers = self._endpoint_and_headers()
        try:
            resp = self._get_session().patch(
                f"{base}/configs",
                json={"tun": {"enable": False}},
                headers=headers,
                proxies=_NO_PROXY,
                timeout=timeout,
            )
            return resp.status_code in (200, 204)
        except requests.RequestException as exc:
            logger.debug("disable_tun PATCH failed: %s", exc)
            return False
