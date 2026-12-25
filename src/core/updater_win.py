"""Background updaters for Mihomo core (via GitHub Releases with SHA-256 verification) and GeoIP / GeoSite rule databases."""

from __future__ import annotations

import datetime
import hashlib
import logging
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Optional

import requests
from PySide6.QtCore import QThread, Signal

from config_builder.models import DEFAULT_MIHOMO_REPO
from utils.logger import get_executable_dir, get_privileged_bin_dir, get_project_root

logger = logging.getLogger("netgate.updater")

USER_AGENT = "KotAWG-Updater/1.03"
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 160 * 1024 * 1024  # 160 MB ZipBomb guard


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
) -> tuple[str, str, str]:
    """Resolve (tag, zip_download_url, expected_sha256_hex) for the latest Mihomo Windows amd64 release."""
    headers = {"User-Agent": USER_AGENT}
    expected_sha256 = ""
    tag = ""
    dl_url = ""

    # 1. Try GitHub REST API first to obtain official asset digest (`sha256:...`) when available
    try:
        api_resp = requests.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers=headers,
            timeout=timeout,
        )
        if api_resp.status_code == 200:
            payload = api_resp.json()
            tag = str(payload.get("tag_name") or "").strip()
            assets = payload.get("assets") if isinstance(payload.get("assets"), list) else []
            target_name = f"mihomo-windows-amd64-{tag}.zip" if tag else ""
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
                try:
                    cs_resp = requests.get(checksum_url, headers=headers, timeout=10.0)
                    if cs_resp.status_code == 200 and target_name:
                        for line in cs_resp.text.splitlines():
                            if target_name in line:
                                m_hash = re.search(r"\b([a-fA-F0-9]{64})\b", line)
                                if m_hash:
                                    expected_sha256 = m_hash.group(1).lower()
                                    break
                except requests.RequestException:
                    pass
    except requests.RequestException:
        pass

    # 2. Fallback to github.com/releases/latest redirect if API was rate-limited
    if not tag:
        latest_url = f"https://github.com/{repo}/releases/latest"
        resp = requests.get(latest_url, headers=headers, allow_redirects=False, timeout=timeout)
        loc = resp.headers.get("Location", "")
        m = re.search(r"/tag/([^/?#]+)", loc)
        if m:
            tag = m.group(1).strip()

    if not tag:
        raise RuntimeError("Не удалось определить последний тег релиза Mihomo на GitHub.")

    zip_name = f"mihomo-windows-amd64-{tag}.zip"
    if not dl_url:
        dl_url = f"https://github.com/{repo}/releases/download/{tag}/{zip_name}"

    # 3. If API was rate-limited (common on shared VPN IPs -> HTTP 403), parse the official
    #    SHA-256 digest from GitHub's `releases/expanded_assets/<tag>` page (no API rate limit).
    if not expected_sha256:
        try:
            ea_resp = requests.get(
                f"https://github.com/{repo}/releases/expanded_assets/{tag}",
                headers=headers,
                timeout=timeout,
            )
            if ea_resp.status_code == 200:
                m_ea = re.search(
                    rf"/releases/download/{re.escape(tag)}/{re.escape(zip_name)}(?:(?!</li>).)*?sha256:([a-fA-F0-9]{{64}})",
                    ea_resp.text,
                    re.S,
                )
                if m_ea:
                    expected_sha256 = m_ea.group(1).lower()
        except requests.RequestException:
            pass

    # 4. Legacy fallback: check standalone checksum release files if present
    if not expected_sha256:
        for cs_name in (f"{zip_name}.sha256", "sha256sums", "checksums.txt"):
            try:
                cs_resp = requests.get(
                    f"https://github.com/{repo}/releases/download/{tag}/{cs_name}",
                    headers=headers,
                    timeout=10.0,
                )
                if cs_resp.status_code == 200:
                    for line in cs_resp.text.splitlines():
                        if zip_name in line or cs_name.endswith(".sha256"):
                            m_hash = re.search(r"\b([a-fA-F0-9]{64})\b", line)
                            if m_hash:
                                expected_sha256 = m_hash.group(1).lower()
                                break
                    if expected_sha256:
                        break
            except requests.RequestException:
                continue

    return tag, dl_url, expected_sha256


def check_latest_mihomo_release(repo: str = DEFAULT_MIHOMO_REPO, timeout: float = 15.0) -> tuple[str, str]:
    """Return (tag, zip_download_url) for backwards compatibility."""
    tag, dl_url, _sha = resolve_latest_mihomo_release(repo=repo, timeout=timeout)
    return tag, dl_url


def _stream_download(url: str, dst: Path, timeout: float = 60.0) -> tuple[int, str]:
    """Stream HTTPS download to `dst`, returning `(byte_size, sha256_hex)`."""
    if not url.lower().startswith("https://"):
        raise ValueError(f"Разрешены только защищённые HTTPS-ссылки: {url}")
    headers = {"User-Agent": USER_AGENT}
    hasher = hashlib.sha256()
    with requests.get(url, headers=headers, stream=True, timeout=timeout) as resp:
        resp.raise_for_status()
        content_type = (resp.headers.get("Content-Type") or "").lower()
        if "text/html" in content_type:
            raise RuntimeError(f"Сервер вернул HTML-страницу вместо файла ({url}). Проверьте ссылку.")
        total = 0
        with dst.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=131072):
                if chunk:
                    fh.write(chunk)
                    hasher.update(chunk)
                    total += len(chunk)
        return total, hasher.hexdigest().lower()


def _safe_extract_zip(zip_path: Path, extract_dir: Path) -> None:
    """Extract ZIP archive safely with ZipSlip path-traversal and streaming actual-byte ZipBomb checks."""
    extract_root = extract_dir.resolve()
    extract_root.mkdir(parents=True, exist_ok=True)
    total_written = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            member_target = (extract_root / info.filename).resolve()
            if extract_root not in member_target.parents and member_target != extract_root:
                raise RuntimeError(f"Небезопасный путь внутри архива: {info.filename}")
            if info.is_dir():
                member_target.mkdir(parents=True, exist_ok=True)
                continue
            member_target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src_fp, member_target.open("wb") as dst_fp:
                while True:
                    chunk = src_fp.read(262144)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                        raise RuntimeError("Превышен допустимый размер архива Mihomo (защита от ZipBomb).")
                    dst_fp.write(chunk)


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


def install_staged_mihomo_binary(staged_exe: Path) -> tuple[bool, str, Path]:
    """Atomically install verified mihomo.exe into privileged binary directory (and assets/bin if writable)."""
    priv_bin_dir = get_privileged_bin_dir()
    priv_bin_dir.mkdir(parents=True, exist_ok=True)
    target_exe = priv_bin_dir / "mihomo.exe"

    _atomic_replace_with_retry(staged_exe, target_exe)

    # Best-effort mirror to bundled assets/bin if writable and distinct
    for candidate_dir in (get_executable_dir() / "assets" / "bin", get_project_root() / "assets" / "bin"):
        if candidate_dir.is_dir() and candidate_dir.resolve() != priv_bin_dir.resolve():
            try:
                _atomic_replace_with_retry(target_exe, candidate_dir / "mihomo.exe", retries=2)
                break
            except Exception:
                pass

    return True, f"Ядро Mihomo успешно обновлено ({target_exe}).", target_exe


class GeodataUpdateWorker(QThread):
    """Downloads fresh geoip.dat and geosite.dat over HTTPS in the background."""

    progress = Signal(str)
    finished_update = Signal(bool, str)

    def __init__(self, geoip_url: str, geosite_url: str, home_dir: Path, parent=None) -> None:
        super().__init__(parent)
        self._geoip_url = geoip_url.strip()
        self._geosite_url = geosite_url.strip()
        self._home_dir = home_dir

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
                if not url or not url.lower().startswith("https://"):
                    raise ValueError(f"Требуется защищённая HTTPS-ссылка для {fname}: «{url}»")
                self.progress.emit(f"Скачивание {fname}...")
                tmp_file = tmp_dir / fname
                size, _sha = _stream_download(url, tmp_file, timeout=90.0)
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
            shutil.rmtree(tmp_dir, ignore_errors=True)


class CoreCheckWorker(QThread):
    """Checks installed local mihomo version and queries latest release tag on GitHub."""

    finished_check = Signal(bool, str, str, str)  # ok, local_ver, latest_ver, message

    def __init__(self, local_version: str, check_github: bool = True, parent=None) -> None:
        super().__init__(parent)
        self._local_version = local_version
        self._check_github = check_github

    def run(self) -> None:
        if not self._check_github:
            self.finished_check.emit(True, self._local_version, "", "")
            return
        try:
            tag, _url = check_latest_mihomo_release()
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
            self.finished_check.emit(False, self._local_version, "", f"Не удалось проверить GitHub: {exc}")


class CoreDownloadWorker(QThread):
    """Downloads latest Mihomo Windows amd64 binary from GitHub, verifies SHA-256 & `-v`, and stages it."""

    progress = Signal(str)
    ready_to_install = Signal(bool, str, str, str)  # ok, tag, staged_exe_path, message

    def __init__(self, repo: str = DEFAULT_MIHOMO_REPO, parent=None) -> None:
        super().__init__(parent)
        self._repo = repo

    def run(self) -> None:
        tmp_dir = Path(tempfile.mkdtemp(prefix="kotawg_core_"))
        try:
            from urllib.parse import urlparse

            self.progress.emit("Поиск последнего релиза Mihomo на GitHub...")
            tag, dl_url, expected_sha256 = resolve_latest_mihomo_release(self._repo)
            if not re.fullmatch(r"v?[A-Za-z0-9._-]+", tag):
                raise RuntimeError(f"Некорректный тег релиза Mihomo: {tag}")
            _parsed = urlparse((dl_url or "").strip())
            if _parsed.scheme != "https" or (_parsed.hostname or "").lower() not in (
                "github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
                "github-releases.githubusercontent.com",
            ):
                raise RuntimeError(f"Недоверенный URL загрузки Mihomo: {dl_url}")
            if not expected_sha256:
                raise RuntimeError("Не удалось получить контрольную сумму SHA-256 для проверки Mihomo.")
            zip_path = tmp_dir / f"mihomo-{tag}.zip"

            self.progress.emit(f"Скачивание Mihomo {tag} с GitHub...")
            size, actual_sha256 = _stream_download(dl_url, zip_path, timeout=120.0)
            if size < 1_000_000:
                raise RuntimeError(f"Архив Mihomo слишком мал ({size} байт).")

            if actual_sha256 != expected_sha256.lower():
                raise RuntimeError(
                    f"Контрольная сумма SHA-256 архива Mihomo не совпала! "
                    f"Ожидалось {expected_sha256[:16]}…, получено {actual_sha256[:16]}…."
                )

            self.progress.emit(f"Распаковка и проверка Mihomo {tag}...")
            extract_dir = tmp_dir / "extracted"
            _safe_extract_zip(zip_path, extract_dir)

            exes = [p for p in extract_dir.rglob("*.exe") if "mihomo" in p.name.lower()] or list(
                extract_dir.rglob("*.exe")
            )
            if not exes:
                raise RuntimeError("В архиве GitHub не найден исполняемый файл mihomo.exe.")
            exe_file = exes[0]

            proc = subprocess.run(
                [str(exe_file), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=6.0,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"Скачанный бинарник не прошёл проверку (-v): {proc.stderr or proc.stdout}")

            staged_dir = get_privileged_bin_dir() / "staging"
            staged_dir.mkdir(parents=True, exist_ok=True)
            staged_path = staged_dir / "mihomo_staged.exe"
            shutil.copy2(exe_file, staged_path)

            sha_note = " (SHA-256 подтверждён)" if expected_sha256 else ""
            self.ready_to_install.emit(True, tag, str(staged_path), f"Mihomo {tag} загружен и проверен{sha_note}.")
        except OSError as exc:
            logger.error("Core download failed: %s", exc)
            if getattr(exc, "winerror", None) == 225:
                msg = "Пожалуйста, обновите ядро Mihomo."
            else:
                msg = f"Ошибка загрузки ядра с GitHub: {exc}"
            self.ready_to_install.emit(False, "", "", msg)
        except Exception as exc:
            logger.error("Core download failed: %s", exc)
            self.ready_to_install.emit(False, "", "", f"Ошибка загрузки ядра с GitHub: {exc}")
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)


class CoreInstallWorker(QThread):
    """Installs staged mihomo.exe and queries its version off the GUI thread (zero UI freeze)."""

    finished_install = Signal(bool, str, str, str, bool)  # ok, tag, ver, target_path_or_err, restart_after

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
        except OSError as exc:
            logger.error("Core install failed: %s", exc)
            msg = "Пожалуйста, обновите ядро Mihomo." if getattr(exc, "winerror", None) == 225 else str(exc)
            self.finished_install.emit(False, self._tag, "", msg, False)
        except Exception as exc:
            self.finished_install.emit(False, self._tag, "", str(exc), False)
