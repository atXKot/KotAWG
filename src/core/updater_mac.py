"""Background updaters for Mihomo core (macOS Apple Silicon via GitHub Releases with SHA-256 verification) and GeoIP / GeoSite rule databases."""

from __future__ import annotations

import datetime
import gzip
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
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from PySide6.QtCore import QThread, Signal

from config_builder.models import DEFAULT_MIHOMO_REPO
from utils.logger import get_executable_dir, get_privileged_bin_dir, get_project_root

from version import APP_VERSION

logger = logging.getLogger("netgate.updater")

USER_AGENT = f"KotAWG-Updater/{APP_VERSION}"
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 160 * 1024 * 1024  # 160 MB guard
MAX_DOWNLOAD_SECONDS = 240.0
MIHOMO_BIN_NAME = "mihomo"
GITHUB_DOWNLOAD_HOSTS = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "github-releases.githubusercontent.com",
)


def _validate_safe_https_url(url: str, allowed_hosts: Optional[tuple[str, ...]] = None) -> str:
    """Validate that `url` uses HTTPS, a public hostname (no SSRF to loopback/RFC1918), and optional allowlist."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme != "https" or not host:
        raise ValueError(f"Разрешены только корректные защищённые HTTPS-ссылки: {url}")
    if host in ("localhost", "localhost.localdomain") or host.endswith((".local", ".internal")):
        raise ValueError(f"Запрещён локальный хост в URL: {host}")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"Запрещён внутренний IP-адрес в URL: {host}")
    except ValueError as exc:
        if "Запрещён" in str(exc):
            raise
    if allowed_hosts is not None and host not in allowed_hosts:
        raise ValueError(f"Недоверенный хост загрузки: {host}")
    return cleaned


def _find_geodata_file(home_dir: Path, filename: str) -> Optional[Path]:
    for d in (
        home_dir,
        get_executable_dir() / "assets" / "geodata",
        get_project_root() / "assets" / "geodata",
    ):
        p = d / filename
        if p.is_file() and p.stat().st_size > 10_000:
            return p
    return None


def get_geodata_status(home_dir: Path) -> dict[str, object]:
    """Return size and last-modified timestamp for geoip.dat and geosite.dat."""
    result: dict[str, object] = {}
    for key, fname in (("geoip", "geoip.dat"), ("geosite", "geosite.dat")):
        path = _find_geodata_file(home_dir, fname)
        if path is not None:
            st = path.stat()
            dt = datetime.datetime.fromtimestamp(st.st_mtime)
            result[key] = {
                "exists": True,
                "path": str(path),
                "size_mb": st.st_size / (1024.0 * 1024.0),
                "updated_str": dt.strftime("%d.%m.%Y %H:%M"),
            }
        else:
            result[key] = {
                "exists": False,
                "path": "",
                "size_mb": 0.0,
                "updated_str": "не найден",
            }
    return result


def resolve_latest_mihomo_release(
    repo: str = DEFAULT_MIHOMO_REPO,
    timeout: float = 15.0,
    session: Optional[requests.Session] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[str, str, str]:
    """Resolve (tag, gz_download_url, expected_sha256_hex) for the latest Mihomo macOS arm64 release."""
    headers = {"User-Agent": USER_AGENT}
    http_client = session if session is not None else requests
    expected_sha256 = ""
    tag = ""
    dl_url = ""

    def _check_cancel() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Операция отменена.")

    _check_cancel()
    try:
        api_resp = http_client.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers=headers,
            timeout=timeout,
        )
        if api_resp.status_code == 200:
            payload = api_resp.json()
            if not isinstance(payload, dict):
                payload = {}
            tag = str(payload.get("tag_name") or "").strip()
            assets = payload.get("assets") if isinstance(payload.get("assets"), list) else []
            target_name = f"mihomo-darwin-arm64-{tag}.gz" if tag else ""
            checksum_url = ""
            for asset in assets:
                if not isinstance(asset, dict):
                    continue
                aname = str(asset.get("name") or "")
                burl = str(asset.get("browser_download_url") or "")
                if target_name and aname == target_name:
                    dl_url = burl
                    digest = str(asset.get("digest") or "").strip().lower()
                    if digest.startswith("sha256:") and len(digest) == 71:
                        expected_sha256 = digest.split(":", 1)[1]
                elif aname.lower() in ("sha256sums", "checksums.txt", f"{target_name}.sha256"):
                    checksum_url = burl

            if tag and not expected_sha256 and checksum_url:
                _check_cancel()
                try:
                    cs_resp = http_client.get(checksum_url, headers=headers, timeout=10.0)
                    if cs_resp.status_code == 200 and target_name:
                        for line in cs_resp.text.splitlines():
                            if target_name in line:
                                m_hash = re.search(r"\b([a-fA-F0-9]{64})\b", line)
                                if m_hash:
                                    expected_sha256 = m_hash.group(1).lower()
                                    break
                except requests.RequestException:
                    pass
    except (requests.RequestException, ValueError, TypeError):
        pass

    _check_cancel()
    if not tag:
        latest_url = f"https://github.com/{repo}/releases/latest"
        resp = http_client.get(latest_url, headers=headers, allow_redirects=False, timeout=timeout)
        loc = resp.headers.get("Location", "")
        m = re.search(r"/tag/([^/?#]+)", loc)
        if m:
            tag = m.group(1).strip()

    if not tag:
        raise RuntimeError("Не удалось определить последний тег релиза Mihomo на GitHub.")

    gz_name = f"mihomo-darwin-arm64-{tag}.gz"
    if not dl_url:
        dl_url = f"https://github.com/{repo}/releases/download/{tag}/{gz_name}"

    # 3. If API was rate-limited (common on shared VPN IPs -> HTTP 403), parse the official
    #    SHA-256 digest from GitHub's `releases/expanded_assets/<tag>` page (no API rate limit).
    _check_cancel()
    if not expected_sha256:
        try:
            ea_resp = http_client.get(
                f"https://github.com/{repo}/releases/expanded_assets/{tag}",
                headers=headers,
                timeout=timeout,
            )
            if ea_resp.status_code == 200:
                m_ea = re.search(
                    rf"/releases/download/{re.escape(tag)}/{re.escape(gz_name)}(?:(?!</li>).)*?sha256:([a-fA-F0-9]{{64}})",
                    ea_resp.text,
                    re.S,
                )
                if m_ea:
                    expected_sha256 = m_ea.group(1).lower()
        except requests.RequestException:
            pass

    # 4. Legacy fallback: check standalone checksum release files if present
    if not expected_sha256:
        for cs_name in (f"{gz_name}.sha256", "sha256sums", "checksums.txt"):
            _check_cancel()
            try:
                cs_resp = http_client.get(
                    f"https://github.com/{repo}/releases/download/{tag}/{cs_name}",
                    headers=headers,
                    timeout=10.0,
                )
                if cs_resp.status_code == 200:
                    for line in cs_resp.text.splitlines():
                        if gz_name in line or cs_name.endswith(".sha256"):
                            m_hash = re.search(r"\b([a-fA-F0-9]{64})\b", line)
                            if m_hash:
                                expected_sha256 = m_hash.group(1).lower()
                                break
                    if expected_sha256:
                        break
            except requests.RequestException:
                continue

    return tag, dl_url, expected_sha256


def check_latest_mihomo_release(
    repo: str = DEFAULT_MIHOMO_REPO,
    timeout: float = 15.0,
    session: Optional[requests.Session] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[str, str]:
    """Return (tag, download_url) for backwards compatibility."""
    tag, dl_url, _sha = resolve_latest_mihomo_release(
        repo=repo, timeout=timeout, session=session, cancel_event=cancel_event
    )
    return tag, dl_url


def _stream_download(
    url: str,
    dst: Path,
    timeout: float | tuple[float, float] = (15.0, 30.0),
    max_bytes: int = MAX_ARCHIVE_UNCOMPRESSED_BYTES,
    allowed_hosts: Optional[tuple[str, ...]] = None,
    session: Optional[requests.Session] = None,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[int, str]:
    """Stream HTTPS download to `dst` with strict redirect validation, size cap, and cancellation."""
    cur_url = _validate_safe_https_url(url, allowed_hosts=allowed_hosts)
    headers = {"User-Agent": USER_AGENT}
    http_client = session if session is not None else requests
    hasher = hashlib.sha256()

    for _hop in range(6):
        if cancel_event is not None and cancel_event.is_set():
            raise RuntimeError("Загрузка отменена.")
        with http_client.get(cur_url, headers=headers, stream=True, timeout=timeout, allow_redirects=False) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = (resp.headers.get("Location") or "").strip()
                if not loc:
                    raise RuntimeError(f"Пустой редирект при загрузке: {cur_url}")
                next_url = urljoin(cur_url, loc)
                cur_url = _validate_safe_https_url(next_url, allowed_hosts=allowed_hosts)
                continue
            resp.raise_for_status()
            content_type = (resp.headers.get("Content-Type") or "").lower()
            if "text/html" in content_type:
                raise RuntimeError(f"Сервер вернул HTML-страницу вместо файла ({cur_url}). Проверьте ссылку.")
            total = 0
            deadline = time.monotonic() + MAX_DOWNLOAD_SECONDS
            with dst.open("wb") as fh:
                for chunk in resp.iter_content(chunk_size=131072):
                    if cancel_event is not None and cancel_event.is_set():
                        raise RuntimeError("Загрузка отменена.")
                    if time.monotonic() > deadline:
                        raise RuntimeError("Превышено максимальное время загрузки файла.")
                    if chunk:
                        total += len(chunk)
                        if total > max_bytes:
                            raise RuntimeError(
                                f"Превышен допустимый размер загружаемого файла ({max_bytes // (1024 * 1024)} МБ)."
                            )
                        fh.write(chunk)
                        hasher.update(chunk)
            return total, hasher.hexdigest().lower()
    raise RuntimeError(f"Слишком много перенаправлений при загрузке: {url}")


def _safe_extract_gz(gz_path: Path, output_bin: Path) -> None:
    """Safely decompress a .gz Mihomo binary with size guard."""
    total = 0
    with gzip.open(gz_path, "rb") as gz_in, output_bin.open("wb") as out_fp:
        while True:
            chunk = gz_in.read(262144)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                raise RuntimeError("Превышен допустимый размер архива Mihomo (защита от переполнения).")
            out_fp.write(chunk)
    output_bin.chmod(output_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _atomic_replace_with_retry(src: Path, dst: Path, retries: int = 5) -> None:
    tmp_dst = dst.with_name(f"{dst.name}.new")
    shutil.copy2(src, tmp_dst)
    try:
        for attempt in range(retries):
            try:
                tmp_dst.replace(dst)
                return
            except PermissionError:
                if attempt == retries - 1:
                    raise
                time.sleep(0.15 * (attempt + 1))
    except Exception:
        tmp_dst.unlink(missing_ok=True)
        raise


def install_staged_mihomo_binary(staged_bin: Path) -> tuple[bool, str, Path]:
    """Atomically install verified mihomo arm64 binary into root-owned privileged binary directory."""
    if sys.platform == "darwin" and os.geteuid() != 0:
        from core.mac_privileged_supervisor import call_helper_daemon, is_helper_daemon_available

        if is_helper_daemon_available():
            resp = call_helper_daemon(
                {"action": "INSTALL_CORE", "repo": DEFAULT_MIHOMO_REPO},
                timeout=150.0,
            )
            if resp and resp.get("ok"):
                target_bin = Path(str(resp.get("target_path") or "/Library/Application Support/KotAWG/bin/mihomo"))
                return True, f"Ядро Mihomo успешно обновлено ({target_bin}).", target_bin
            err = (resp or {}).get("error") or "Служба KotAWG не смогла установить ядро."
            raise RuntimeError(str(err))

        # Fallback without LaunchDaemon: elevate once via native macOS admin prompt
        import shlex
        from utils.privileges import run_privileged_shell

        target_dir = "/Library/Application Support/KotAWG/bin"
        target_path = f"{target_dir}/{MIHOMO_BIN_NAME}"
        cmd = (
            f"mkdir -p {shlex.quote(target_dir)} && "
            f"cp {shlex.quote(str(staged_bin.resolve()))} {shlex.quote(target_path + '.new')} && "
            f"chown root:wheel {shlex.quote(target_path + '.new')} && "
            f"chmod 755 {shlex.quote(target_path + '.new')} && "
            f"codesign --force --sign - {shlex.quote(target_path + '.new')} >/dev/null 2>&1 || true; "
            f"mv -f {shlex.quote(target_path + '.new')} {shlex.quote(target_path)}"
        )
        ok_priv, err_priv = run_privileged_shell(cmd)
        if not ok_priv:
            raise RuntimeError(f"Не удалось установить ядро Mihomo в {target_path}: {err_priv}")
        return True, f"Ядро Mihomo успешно обновлено ({target_path}).", Path(target_path)

    priv_bin_dir = get_privileged_bin_dir()
    priv_bin_dir.mkdir(parents=True, exist_ok=True)
    target_bin = priv_bin_dir / MIHOMO_BIN_NAME

    _atomic_replace_with_retry(staged_bin, target_bin)
    target_bin.chmod(target_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    # Best-effort ad-hoc sign on Apple Silicon
    if sys.platform == "darwin":
        try:
            subprocess.run(
                ["/usr/bin/codesign", "--force", "--sign", "-", str(target_bin)],
                capture_output=True,
                timeout=10.0,
            )
        except Exception:
            pass

    for candidate_dir in (get_executable_dir() / "assets" / "bin", get_project_root() / "assets" / "bin"):
        if candidate_dir.is_dir() and candidate_dir.resolve() != priv_bin_dir.resolve():
            try:
                dst = candidate_dir / MIHOMO_BIN_NAME
                _atomic_replace_with_retry(target_bin, dst, retries=2)
                dst.chmod(dst.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                break
            except Exception:
                pass

    return True, f"Ядро Mihomo успешно обновлено ({target_bin}).", target_bin


class GeodataUpdateWorker(QThread):
    """Downloads fresh geoip.dat and geosite.dat over HTTPS in the background."""

    progress = Signal(str)
    finished_update = Signal(bool, str)

    def __init__(self, geoip_url: str, geosite_url: str, home_dir: Path, parent=None) -> None:
        super().__init__(parent)
        self._geoip_url = geoip_url.strip()
        self._geosite_url = geosite_url.strip()
        self._home_dir = home_dir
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
        tmp_dir = Path(tempfile.mkdtemp(prefix="kotawg_geo_"))
        try:
            self._home_dir.mkdir(parents=True, exist_ok=True)
            targets = [
                ("geoip.dat", self._geoip_url),
                ("geosite.dat", self._geosite_url),
            ]
            summary_parts: list[str] = []
            for fname, url in targets:
                if self._cancel.is_set() or self.isInterruptionRequested():
                    return
                _validate_safe_https_url(url)
                self.progress.emit(f"Скачивание {fname}...")
                tmp_file = tmp_dir / fname
                size, _sha = _stream_download(
                    url,
                    tmp_file,
                    timeout=(15.0, 30.0),
                    session=self._session,
                    cancel_event=self._cancel,
                )
                if size < 10_000:
                    raise RuntimeError(f"Файл {fname} слишком мал ({size} байт) — возможно, ссылка устарела.")
                dst = self._home_dir / fname
                _atomic_replace_with_retry(tmp_file, dst)

                for geo_dir in (get_executable_dir() / "assets" / "geodata", get_project_root() / "assets" / "geodata"):
                    if geo_dir.is_dir() and geo_dir.resolve() != self._home_dir.resolve():
                        try:
                            _atomic_replace_with_retry(dst, geo_dir / fname, retries=2)
                            break
                        except Exception:
                            pass

                summary_parts.append(f"{fname} ({size / (1024 * 1024):.1f} МБ)")

            self.finished_update.emit(True, "Обновлены базы правил: " + ", ".join(summary_parts) + ".")
        except Exception as exc:
            logger.error("Geodata update failed: %s", exc)
            self.finished_update.emit(False, f"Ошибка обновления GeoIP/GeoSite: {exc}")
        finally:
            try:
                self._session.close()
            except Exception:
                pass
            shutil.rmtree(tmp_dir, ignore_errors=True)


class CoreCheckWorker(QThread):
    """Checks installed local mihomo version and queries latest release tag on GitHub."""

    finished_check = Signal(bool, str, str, str)

    def __init__(self, local_version: str, check_github: bool = True, parent=None) -> None:
        super().__init__(parent)
        self._local_version = local_version
        self._check_github = check_github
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
        if not self._check_github:
            self.finished_check.emit(True, self._local_version, "", "")
            return
        try:
            tag, _url = check_latest_mihomo_release(
                session=self._session,
                cancel_event=self._cancel,
            )
            if self._cancel.is_set() or self.isInterruptionRequested():
                return
            def _pv(s: str) -> tuple[int, ...]:
                m = re.match(r"^[vV]?(\d+(?:\.\d+)*)", (s or "").strip())
                return tuple(int(p) for p in m.group(1).split(".")) if m else ()
            lv, tv = _pv(self._local_version), _pv(tag)
            if lv and tv and tv <= lv:
                msg = f"Установлена актуальная версия ({self._local_version})."
            else:
                msg = f"Доступно обновление: {self._local_version} → {tag}."
            self.finished_check.emit(True, self._local_version, tag, msg)
        except Exception as exc:
            if not self._cancel.is_set() and not self.isInterruptionRequested():
                self.finished_check.emit(False, self._local_version, "", f"Не удалось проверить GitHub: {exc}")
        finally:
            try:
                self._session.close()
            except Exception:
                pass


class CoreDownloadWorker(QThread):
    """Downloads latest Mihomo macOS arm64 binary from GitHub, verifies SHA-256 & `-v`, and stages it."""

    progress = Signal(str)
    ready_to_install = Signal(bool, str, str, str)

    def __init__(self, repo: str = DEFAULT_MIHOMO_REPO, parent=None) -> None:
        super().__init__(parent)
        self._repo = repo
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
        tmp_dir = Path(tempfile.mkdtemp(prefix="kotawg_core_"))
        try:
            self.progress.emit("Поиск последнего релиза Mihomo (macOS arm64) на GitHub...")
            tag, dl_url, expected_sha256 = resolve_latest_mihomo_release(
                self._repo,
                session=self._session,
                cancel_event=self._cancel,
            )
            if self._cancel.is_set() or self.isInterruptionRequested():
                return
            if not re.fullmatch(r"v?[A-Za-z0-9._-]+", tag):
                raise RuntimeError(f"Некорректный тег релиза Mihomo: {tag}")
            _validate_safe_https_url(dl_url, allowed_hosts=GITHUB_DOWNLOAD_HOSTS)
            if not expected_sha256:
                raise RuntimeError("Не удалось получить контрольную сумму SHA-256 для проверки Mihomo.")
            gz_path = tmp_dir / f"mihomo-{tag}.gz"

            self.progress.emit(f"Скачивание Mihomo {tag} (Apple Silicon) с GitHub...")
            size, actual_sha256 = _stream_download(
                dl_url,
                gz_path,
                timeout=(15.0, 30.0),
                allowed_hosts=GITHUB_DOWNLOAD_HOSTS,
                session=self._session,
                cancel_event=self._cancel,
            )
            if size < 1_000_000:
                raise RuntimeError(f"Архив Mihomo слишком мал ({size} байт).")

            if actual_sha256 != expected_sha256.lower():
                raise RuntimeError(
                    f"Контрольная сумма SHA-256 архива Mihomo не совпала! "
                    f"Ожидалось {expected_sha256[:16]}…, получено {actual_sha256[:16]}…."
                )

            self.progress.emit(f"Распаковка и проверка Mihomo {tag}...")
            bin_file = tmp_dir / "mihomo"
            _safe_extract_gz(gz_path, bin_file)

            if sys.platform == "darwin":
                subprocess.run(
                    ["/usr/bin/codesign", "--force", "--sign", "-", str(bin_file)],
                    capture_output=True,
                    timeout=10.0,
                )

            proc = subprocess.run(
                [str(bin_file), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6.0,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Скачанный бинарник не прошёл проверку (-v): {proc.stderr or proc.stdout}")

            staged_dir = get_privileged_bin_dir() / "staging"
            staged_dir.mkdir(parents=True, exist_ok=True)
            staged_path = staged_dir / "mihomo_staged"
            shutil.copy2(bin_file, staged_path)
            staged_path.chmod(staged_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            sha_note = " (SHA-256 подтверждён)" if expected_sha256 else ""
            self.ready_to_install.emit(True, tag, str(staged_path), f"Mihomo {tag} загружен и проверен{sha_note}.")
        except Exception as exc:
            logger.error("Core download failed: %s", exc)
            self.ready_to_install.emit(False, "", "", f"Ошибка загрузки ядра с GitHub: {exc}")
        finally:
            try:
                self._session.close()
            except Exception:
                pass
            shutil.rmtree(tmp_dir, ignore_errors=True)


class CoreInstallWorker(QThread):
    """Installs staged mihomo binary and queries its version off the GUI thread."""

    finished_install = Signal(bool, str, str, str, bool)

    def __init__(self, engine, tag: str, staged_exe: Path, restart_after: bool, parent=None) -> None:
        super().__init__(parent)
        self._engine = engine
        self._tag = tag
        self._staged_exe = staged_exe
        self._restart_after = restart_after

    def run(self) -> None:
        try:
            _ok, _msg, target_path = install_staged_mihomo_binary(self._staged_exe)
            try:
                self._staged_exe.unlink(missing_ok=True)
            except OSError:
                pass
            if hasattr(self._engine, "_version_cache"):
                self._engine._version_cache = None
            ver, _ = self._engine.get_local_mihomo_version()
            self.finished_install.emit(True, self._tag, ver, str(target_path), self._restart_after)
        except Exception as exc:
            self.finished_install.emit(False, self._tag, "", str(exc), False)
