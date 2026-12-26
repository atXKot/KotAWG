"""GitHub Releases self-updater for KotAWG (stable releases only, SHA-256 verified, 24h check)."""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from PySide6.QtCore import QThread, Signal

from utils.logger import get_app_data_dir
from version import APP_GITHUB_REPO, APP_VERSION

logger = logging.getLogger("netgate.app_updater")

USER_AGENT = f"KotAWG-AppUpdater/{APP_VERSION}"
MAX_INSTALLER_BYTES = 260 * 1024 * 1024  # 260 MB safety cap
MAX_DOWNLOAD_SECONDS = 300.0
APP_UPDATE_CHECK_INTERVAL_SEC = 24 * 3600

GITHUB_DOWNLOAD_HOSTS = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
)

_PRERELEASE_TOKENS_RE = re.compile(r"(?i)(alpha|beta|rc\d*|dev|pre|test|nightly|snapshot)")


@dataclass(frozen=True)
class AppReleaseInfo:
    """Metadata for a stable GitHub release of KotAWG."""

    tag: str
    version_str: str
    html_url: str
    asset_name: str
    download_url: str
    sha256: str = ""
    notes: str = ""


def parse_version_tuple(raw: str) -> tuple[int, ...]:
    """Parse version/tag string like 'v1.05', '1.06', 'v1.10.2' into comparable int tuple."""
    cleaned = (raw or "").strip()
    m = re.match(r"^[vV]?(\d+(?:\.\d+)*)", cleaned)
    if not m:
        return ()
    return tuple(int(part) for part in m.group(1).split("."))


def is_stable_release_tag(tag: str) -> bool:
    """Return True only for clean stable release tags (rejects alpha/beta/rc/dev/pre/test)."""
    t = (tag or "").strip()
    if not t:
        return False
    if _PRERELEASE_TOKENS_RE.search(t):
        return False
    return bool(re.match(r"^[vV]?\d+(?:\.\d+)+$", t))


def is_newer_version(latest_tag: str, current_version: str = APP_VERSION) -> bool:
    """Return True if latest_tag is strictly newer than current_version."""
    lv = parse_version_tuple(latest_tag)
    cv = parse_version_tuple(current_version)
    if not lv or not cv:
        return False
    # Pad shorter tuple with zeros so (1, 5) == (1, 5, 0) and (1, 5, 1) > (1, 5)
    max_len = max(len(lv), len(cv))
    lv_pad = lv + (0,) * (max_len - len(lv))
    cv_pad = cv + (0,) * (max_len - len(cv))
    return lv_pad > cv_pad


def _validate_safe_https_url(url: str, allowed_hosts: Optional[tuple[str, ...]] = None) -> str:
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"Разрешены только безопасные HTTPS URL: {cleaned}")
    host = parsed.hostname.lower().rstrip(".")
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        raise ValueError(f"Запрещённый локальный хост: {host}")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_multicast:
            raise ValueError(f"Запрещённый локальный IP-адрес: {host}")
    except ValueError as exc:
        if "Запрещённый" in str(exc):
            raise
    if allowed_hosts and host not in allowed_hosts:
        raise ValueError(f"Недоверенный хост загрузки: {host}")
    return cleaned


def _platform_asset_matcher(asset_name: str, platform_name: Optional[str] = None) -> bool:
    """Match the official KotAWG installer filename for the current OS."""
    plat = platform_name or sys.platform
    low = (asset_name or "").strip().lower()
    if not low.startswith("kotawg"):
        return False
    if plat == "win32":
        return low.endswith(".exe") and ("windows" in low or "setup" in low)
    if plat == "darwin":
        return low.endswith(".pkg")
    if plat.startswith("linux"):
        return low.endswith(".run")
    return False


def _parse_sha256sums_for_asset(text: str, asset_name: str) -> str:
    target = asset_name.lower()
    for line in (text or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            fname = parts[1].lstrip("*").split("/")[-1].lower()
            if fname == target:
                return parts[0].lower()
    return ""


def _fetch_sha256_from_sums_url(
    sums_url: str,
    asset_name: str,
    timeout: float = 8.0,
    session: Optional[requests.Session] = None,
) -> str:
    try:
        _validate_safe_https_url(sums_url, allowed_hosts=GITHUB_DOWNLOAD_HOSTS)
        client = session if session is not None else requests
        resp = client.get(sums_url, headers={"User-Agent": USER_AGENT}, timeout=timeout)
        if resp.status_code == 200:
            return _parse_sha256sums_for_asset(resp.text, asset_name)
    except Exception as exc:
        logger.debug("Could not fetch SHA256SUMS.txt: %s", exc)
    return ""


def _fetch_sha256_from_expanded_assets(
    repo: str,
    tag: str,
    asset_name: str,
    timeout: float = 8.0,
    session: Optional[requests.Session] = None,
) -> str:
    try:
        client = session if session is not None else requests
        ea_resp = client.get(
            f"https://github.com/{repo}/releases/expanded_assets/{tag}",
            headers={"User-Agent": USER_AGENT},
            timeout=timeout,
        )
        if ea_resp.status_code == 200:
            m_ea = re.search(
                rf"/releases/download/{re.escape(tag)}/{re.escape(asset_name)}(?:(?!</li>).)*?sha256:([a-fA-F0-9]{{64}})",
                ea_resp.text,
                re.S,
            )
            if m_ea:
                return m_ea.group(1).lower()
    except Exception as exc:
        logger.debug("Could not fetch expanded_assets digest: %s", exc)
    return ""


def fetch_latest_stable_app_release(
    repo: str = APP_GITHUB_REPO,
    timeout: float = 10.0,
    platform_name: Optional[str] = None,
    session: Optional[requests.Session] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Optional[AppReleaseInfo]:
    """Query GitHub Releases for the latest STABLE KotAWG release (strictly ignores draft/prerelease/beta).

    Returns AppReleaseInfo if a stable release exists, or None if no stable release is published yet.
    """
    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Проверка обновлений отменена.")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": USER_AGENT}
    client = session if session is not None else requests

    # 1. Primary: GitHub REST API `/releases/latest` (automatically excludes drafts & pre-releases)
    try:
        api_resp = client.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers=headers,
            timeout=timeout,
        )
        if api_resp.status_code == 404:
            return None
        if api_resp.status_code == 200:
            data = api_resp.json()
            if isinstance(data, dict):
                if data.get("draft") or data.get("prerelease"):
                    return None
                tag = str(data.get("tag_name") or "").strip()
                if not is_stable_release_tag(tag):
                    return None
                html_url = str(data.get("html_url") or f"https://github.com/{repo}/releases/tag/{tag}")
                notes = str(data.get("body") or "").strip()
                assets = data.get("assets") or []

                chosen_name = ""
                chosen_url = ""
                chosen_sha = ""
                sums_url = ""

                for asset in assets:
                    if not isinstance(asset, dict):
                        continue
                    a_name = str(asset.get("name") or "")
                    a_url = str(asset.get("browser_download_url") or "")
                    if a_name.lower() in ("sha256sums.txt", "sha256sums"):
                        sums_url = a_url
                    if not chosen_url and _platform_asset_matcher(a_name, platform_name=platform_name):
                        chosen_name = a_name
                        chosen_url = a_url
                        raw_digest = str(asset.get("digest") or "").strip()
                        if raw_digest.lower().startswith("sha256:"):
                            hex_part = raw_digest.split(":", 1)[1].strip().lower()
                            if re.fullmatch(r"[0-9a-f]{64}", hex_part):
                                chosen_sha = hex_part

                if chosen_name and not chosen_sha and sums_url:
                    chosen_sha = _fetch_sha256_from_sums_url(sums_url, chosen_name, session=session)
                if chosen_name and not chosen_sha:
                    chosen_sha = _fetch_sha256_from_expanded_assets(repo, tag, chosen_name, session=session)

                return AppReleaseInfo(
                    tag=tag,
                    version_str=tag.lstrip("vV"),
                    html_url=html_url,
                    asset_name=chosen_name,
                    download_url=chosen_url,
                    sha256=chosen_sha,
                    notes=notes,
                )
    except requests.RequestException as exc:
        logger.debug("GitHub API /releases/latest failed, trying redirect fallback: %s", exc)

    if cancel_event is not None and cancel_event.is_set():
        raise RuntimeError("Проверка обновлений отменена.")

    # 2. Fallback: github.com/releases/latest redirect (zero API rate-limit, also skips draft/prerelease)
    resp = client.get(
        f"https://github.com/{repo}/releases/latest",
        headers={"User-Agent": USER_AGENT},
        allow_redirects=False,
        timeout=timeout,
    )
    if resp.status_code not in (301, 302, 303, 307, 308):
        if resp.status_code == 404:
            return None
        raise RuntimeError(f"GitHub вернул статус {resp.status_code}")

    location = resp.headers.get("Location", "")
    m = re.search(r"/releases/tag/([^/?#]+)", location)
    if not m:
        return None
    tag = m.group(1).strip()
    if not is_stable_release_tag(tag):
        return None
    ver_clean = tag.lstrip("vV")
    plat = platform_name or sys.platform
    if plat == "win32":
        expected_name = f"KotAWG_{ver_clean}_Windows_x64.exe"
    elif plat == "darwin":
        expected_name = f"KotAWG_{ver_clean}_macOS_arm64.pkg"
    else:
        expected_name = f"KotAWG_{ver_clean}_Linux_x64.run"

    dl_url = f"https://github.com/{repo}/releases/download/{tag}/{expected_name}"
    sums_url = f"https://github.com/{repo}/releases/download/{tag}/SHA256SUMS.txt"
    sha = _fetch_sha256_from_sums_url(sums_url, expected_name, session=session)
    if not sha:
        sha = _fetch_sha256_from_expanded_assets(repo, tag, expected_name, session=session)
    return AppReleaseInfo(
        tag=tag,
        version_str=ver_clean,
        html_url=f"https://github.com/{repo}/releases/tag/{tag}",
        asset_name=expected_name,
        download_url=dl_url,
        sha256=sha,
    )


def _stream_download_installer(
    url: str,
    dest: Path,
    timeout: tuple[float, float] = (15.0, 45.0),
    session: Optional[requests.Session] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[int, str]:
    """Download installer over HTTPS with redirect allowlist, size cap, and SHA-256."""
    cur_url = _validate_safe_https_url(url, allowed_hosts=GITHUB_DOWNLOAD_HOSTS)
    client = session or requests
    headers = {"User-Agent": USER_AGENT}

    resp = None
    for _ in range(6):
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Загрузка отменена.")
        r = client.get(cur_url, headers=headers, stream=True, timeout=timeout, allow_redirects=False)
        if r.status_code in (301, 302, 303, 307, 308):
            loc = r.headers.get("Location", "")
            r.close()
            if not loc:
                raise RuntimeError("Пустой redirect при загрузке обновления.")
            cur_url = _validate_safe_https_url(urljoin(cur_url, loc), allowed_hosts=GITHUB_DOWNLOAD_HOSTS)
            continue
        resp = r
        break

    if resp is None:
        raise RuntimeError("Слишком много перенаправлений при загрузке обновления.")

    with resp:
        resp.raise_for_status()
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" in content_type:
            raise RuntimeError(f"Сервер вернул HTML-страницу вместо установщика ({cur_url}).")
        h = hashlib.sha256()
        total = 0
        deadline = time.monotonic() + MAX_DOWNLOAD_SECONDS
        with dest.open("wb") as fp:
            for chunk in resp.iter_content(chunk_size=131072):
                if cancel_event is not None and cancel_event.is_set():
                    raise RuntimeError("Загрузка отменена.")
                if time.monotonic() > deadline:
                    raise RuntimeError("Превышено максимальное время загрузки установщика.")
                if chunk:
                    total += len(chunk)
                    if total > MAX_INSTALLER_BYTES:
                        raise RuntimeError("Файл установщика превышает допустимый размер (260 МБ).")
                    fp.write(chunk)
                    h.update(chunk)
        return total, h.hexdigest().lower()


def _build_linux_terminal_argv(term: str, term_bin: str, resolved: Path) -> list[str]:
    """Build argument list for Linux terminal emulators without shell string interpolation."""
    if term == "gnome-terminal":
        return [term_bin, "--", "/bin/bash", str(resolved)]
    if term == "xfce4-terminal":
        return [term_bin, "-x", "/bin/bash", str(resolved)]
    return [term_bin, "-e", "/bin/bash", str(resolved)]


def launch_downloaded_installer(installer_path: Path) -> None:
    """Launch the downloaded platform installer cleanly."""
    resolved = installer_path.resolve(strict=True)
    if sys.platform == "win32":
        subprocess.Popen([str(resolved)], close_fds=True)
        return
    if sys.platform == "darwin":
        subprocess.Popen(["/usr/bin/open", str(resolved)], close_fds=True)
        return
    if sys.platform.startswith("linux"):
        resolved.chmod(resolved.stat().st_mode | stat.S_IXUSR)
        pkexec = shutil.which("pkexec")
        if pkexec:
            subprocess.Popen([pkexec, "/bin/bash", str(resolved)], start_new_session=True)
            return
        for term in ("gnome-terminal", "konsole", "xfce4-terminal", "x-terminal-emulator", "xterm"):
            term_bin = shutil.which(term)
            if term_bin:
                subprocess.Popen(_build_linux_terminal_argv(term, term_bin, resolved), start_new_session=True)
                return
        subprocess.Popen(["/bin/bash", str(resolved)], start_new_session=True)


class AppUpdateCheckWorker(QThread):
    """Checks GitHub Releases for a newer stable KotAWG release off the GUI thread."""

    finished_check = Signal(bool, bool, str, object, str)  # ok, has_update, latest_tag, AppReleaseInfo|None, msg

    def __init__(
        self,
        current_version: str = APP_VERSION,
        repo: str = APP_GITHUB_REPO,
        manual: bool = True,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._current_version = current_version
        self._repo = repo
        self._manual = manual
        self._cancel = threading.Event()
        self._session = requests.Session()

    def stop(self) -> None:
        self._cancel.set()
        self.requestInterruption()
        try:
            self._session.close()
        except Exception:
            pass

    def run(self) -> None:
        try:
            rel = fetch_latest_stable_app_release(
                repo=self._repo,
                timeout=10.0,
                session=self._session,
                cancel_event=self._cancel,
            )
            if self._cancel.is_set() or self.isInterruptionRequested():
                return
            if rel is None:
                self.finished_check.emit(
                    True,
                    False,
                    f"v{self._current_version}",
                    None,
                    f"Версия актуальна (v{self._current_version}).",
                )
                return

            if is_newer_version(rel.tag, self._current_version):
                self.finished_check.emit(
                    True,
                    True,
                    rel.tag,
                    rel,
                    f"Доступно обновление KotAWG: v{self._current_version} → {rel.tag}.",
                )
            else:
                self.finished_check.emit(
                    True,
                    False,
                    rel.tag,
                    rel,
                    f"Версия актуальна (v{self._current_version}).",
                )
        except Exception as exc:
            if self._cancel.is_set() or self.isInterruptionRequested():
                return
            logger.debug("App update check failed: %s", exc)
            self.finished_check.emit(
                False,
                False,
                "",
                None,
                f"Не удалось проверить обновления на GitHub: {exc}",
            )
        finally:
            try:
                self._session.close()
            except Exception:
                pass


class AppUpdateDownloadWorker(QThread):
    """Downloads and strictly SHA-256 verifies the official KotAWG installer for the current OS."""

    progress = Signal(str)
    finished_download = Signal(bool, str, str, str)  # ok, installer_path, tag, message

    def __init__(self, release_info: AppReleaseInfo, parent=None) -> None:
        super().__init__(parent)
        self._rel = release_info
        self._cancel = threading.Event()
        self._session = requests.Session()

    def stop(self) -> None:
        self._cancel.set()
        self.requestInterruption()
        try:
            self._session.close()
        except Exception:
            pass

    def run(self) -> None:
        updates_root = get_app_data_dir() / "updates"
        updates_root.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            try:
                os.chmod(updates_root, 0o700)
            except OSError:
                pass
        # Clean up stale previous downloads before creating a fresh private staging dir
        for old_entry in updates_root.glob("kotawg_app_upd_*"):
            shutil.rmtree(old_entry, ignore_errors=True)
        tmp_dir = Path(tempfile.mkdtemp(prefix="kotawg_app_upd_", dir=str(updates_root)))
        if sys.platform != "win32":
            try:
                os.chmod(tmp_dir, 0o700)
            except OSError:
                pass
        try:
            if not self._rel.download_url or not self._rel.asset_name:
                raise RuntimeError(
                    f"В релизе {self._rel.tag} не найден установщик для вашей ОС."
                )
            if not self._rel.sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", self._rel.sha256.strip()):
                raise RuntimeError(
                    f"Не удалось получить контрольную сумму SHA-256 для релиза {self._rel.tag} — установка отменена."
                )
            safe_name = Path(self._rel.asset_name).name
            dest = tmp_dir / safe_name

            self.progress.emit(f"Скачивание {safe_name} ({self._rel.tag}) с GitHub...")
            size, actual_sha = _stream_download_installer(
                self._rel.download_url,
                dest,
                timeout=(15.0, 45.0),
                session=self._session,
                cancel_event=self._cancel,
            )
            if size < 1_000_000:
                raise RuntimeError(f"Файл установщика слишком мал ({size} байт).")
            if actual_sha != self._rel.sha256.strip().lower():
                dest.unlink(missing_ok=True)
                raise RuntimeError("Контрольная сумма SHA-256 установщика KotAWG не совпала!")

            if sys.platform.startswith("linux"):
                dest.chmod(dest.stat().st_mode | stat.S_IXUSR)

            self.finished_download.emit(
                True,
                str(dest),
                self._rel.tag,
                f"Установщик KotAWG {self._rel.tag} загружен (SHA-256 подтверждён).",
            )
        except Exception as exc:
            logger.error("App update download failed: %s", exc)
            shutil.rmtree(tmp_dir, ignore_errors=True)
            if not (self._cancel.is_set() or self.isInterruptionRequested()):
                self.finished_download.emit(False, "", self._rel.tag, f"Ошибка загрузки обновления: {exc}")
        finally:
            try:
                self._session.close()
            except Exception:
                pass
