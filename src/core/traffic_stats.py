"""Persistent per-interface traffic statistics (1h / 1d / 1m) using two-tier minute+hour buckets and async saves."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Literal

from utils.logger import get_app_data_dir

logger = logging.getLogger("netgate.traffic_stats")

RETENTION_SECONDS = 31 * 24 * 3600  # 31 days
MINUTE_TIER_SECONDS = 2 * 3600  # Keep 1-minute resolution for the last 2 hours (<=120 buckets)
SAVE_INTERVAL_SEC = 300.0  # 5 min periodic flush (force=True always saves on shutdown/reset)

PeriodKey = Literal["1h", "1d", "1m"]


class TrafficStatsStore:
    """Tracks cumulative RU (DIRECT) and AmneziaVPN (TUNNEL-1/2) traffic with O(1) cached totals and compact storage."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = path or (get_app_data_dir() / "traffic_stats.json")
        self._lock = threading.RLock()
        # Recent minute buckets (last 2 hours): minute_epoch -> [ru_rx, ru_tx, vpn_rx, vpn_tx]
        self._buckets: dict[int, list[int]] = {}
        # Rolled-up hourly buckets (older than 2 hours, up to 31 days): hour_epoch -> [ru_rx, ru_tx, vpn_rx, vpn_tx]
        self._hourly: dict[int, list[int]] = {}
        # Map period ("1h" | "1d" | "1m") -> {"cutoff_min": int, "sub": [ru_rx, ru_tx, vpn_rx, vpn_tx]}
        self._resets: dict[str, dict[str, object]] = {}
        self._dirty = False
        self._saving_async = False
        self._save_thread: threading.Thread | None = None
        self._last_save_ts = 0.0
        # Cached running totals per period for the current minute (O(1) reads during telemetry ticks)
        self._cache_minute: int = -1
        self._totals_cache: dict[str, list[int]] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            self._invalidate_cache()
            if not self._path.is_file():
                self._buckets = {}
                self._hourly = {}
                self._resets = {}
                return
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
                now_sec = time.time()
                cutoff_min = int((now_sec - RETENTION_SECONDS) // 60)
                cutoff_hour = cutoff_min // 60

                parsed_min: dict[int, list[int]] = {}
                parsed_hr: dict[int, list[int]] = {}

                hourly_raw = raw.get("hourly") if isinstance(raw, dict) else {}
                if isinstance(hourly_raw, dict):
                    for k, v in hourly_raw.items():
                        try:
                            h = int(k)
                            if h < cutoff_hour or not isinstance(v, list) or len(v) != 4:
                                continue
                            parsed_hr[h] = [max(0, int(x)) for x in v]
                        except (TypeError, ValueError):
                            continue

                buckets_raw = raw.get("buckets") if isinstance(raw, dict) else {}
                if isinstance(buckets_raw, dict):
                    for k, v in buckets_raw.items():
                        try:
                            m = int(k)
                            if m < cutoff_min or not isinstance(v, list) or len(v) != 4:
                                continue
                            parsed_min[m] = [max(0, int(x)) for x in v]
                        except (TypeError, ValueError):
                            continue

                self._buckets = parsed_min
                self._hourly = parsed_hr
                self._rollup_and_prune(now_sec)

                resets_raw = raw.get("resets") if isinstance(raw, dict) else {}
                parsed_resets: dict[str, dict[str, object]] = {}
                if isinstance(resets_raw, dict):
                    for pkey in ("1h", "1d", "1m"):
                        entry = resets_raw.get(pkey)
                        if isinstance(entry, dict):
                            c_min = int(entry.get("cutoff_min", 0) or 0)
                            sub = entry.get("sub")
                            sub_hour = entry.get("sub_hour")
                            if isinstance(sub, list) and len(sub) == 4:
                                item: dict[str, object] = {
                                    "cutoff_min": c_min,
                                    "sub": [max(0, int(x)) for x in sub],
                                }
                                if isinstance(sub_hour, list) and len(sub_hour) == 4:
                                    item["sub_hour"] = [max(0, int(x)) for x in sub_hour]
                                parsed_resets[pkey] = item
                self._resets = parsed_resets
            except Exception as exc:
                logger.warning("Failed to load traffic_stats.json: %s", exc)
                self._buckets = {}
                self._hourly = {}
                self._resets = {}

    def _invalidate_cache(self) -> None:
        self._cache_minute = -1
        self._totals_cache.clear()

    def _rollup_and_prune(self, now_sec: float | None = None) -> None:
        """Roll minute buckets older than 2 hours into compact hourly buckets and prune >31d entries."""
        t = time.time() if now_sec is None else now_sec
        cutoff_min = int((t - RETENTION_SECONDS) // 60)
        rollup_before_min = int((t - MINUTE_TIER_SECONDS) // 60)
        cutoff_hour = cutoff_min // 60

        stale_min: list[int] = []
        for m, vals in self._buckets.items():
            if m < cutoff_min:
                stale_min.append(m)
            elif m < rollup_before_min:
                h = m // 60
                hb = self._hourly.get(h)
                if hb is None:
                    self._hourly[h] = [vals[0], vals[1], vals[2], vals[3]]
                else:
                    hb[0] += vals[0]
                    hb[1] += vals[1]
                    hb[2] += vals[2]
                    hb[3] += vals[3]
                stale_min.append(m)
        for m in stale_min:
            self._buckets.pop(m, None)

        stale_hr = [h for h in self._hourly if h < cutoff_hour]
        for h in stale_hr:
            self._hourly.pop(h, None)

    def _write_payload_to_disk(self, payload_json: str) -> None:
        tmp: Path | None = None
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_name(f"{self._path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            with tmp.open("w", encoding="utf-8") as fp:
                fp.write(payload_json)
                fp.flush()
                os.fsync(fp.fileno())
            for attempt in range(8):
                try:
                    tmp.replace(self._path)
                    return
                except PermissionError:
                    if attempt == 7:
                        tmp.unlink(missing_ok=True)
                        logger.warning("Could not atomically replace traffic_stats.json (file locked); preserving existing file.")
                        return
                    time.sleep(0.03 * (attempt + 1))
        except Exception as exc:
            if tmp is not None:
                tmp.unlink(missing_ok=True)
            logger.debug("Failed to save traffic_stats.json: %s", exc)

    def save(self, force: bool = False) -> None:
        prev_thread: threading.Thread | None = None
        if force:
            with self._lock:
                prev_thread = self._save_thread
            if prev_thread is not None and prev_thread.is_alive() and prev_thread is not threading.current_thread():
                prev_thread.join(timeout=2.0)

        payload_json: str | None = None
        bg_thread: threading.Thread | None = None
        with self._lock:
            if not self._dirty and not force:
                return
            now = time.monotonic()
            if not force and (now - self._last_save_ts < SAVE_INTERVAL_SEC or self._saving_async):
                return
            self._rollup_and_prune()
            payload = {
                "buckets": {str(k): v for k, v in self._buckets.items()},
                "hourly": {str(k): v for k, v in self._hourly.items()},
                "resets": self._resets,
            }
            payload_json = json.dumps(payload, separators=(",", ":"))
            self._dirty = False
            self._last_save_ts = now
            if not force:
                self._saving_async = True
                snap = payload_json

                def _bg_save() -> None:
                    try:
                        self._write_payload_to_disk(snap)
                    finally:
                        with self._lock:
                            self._saving_async = False
                            if self._save_thread is threading.current_thread():
                                self._save_thread = None

                bg_thread = threading.Thread(target=_bg_save, name="TrafficStatsSave", daemon=True)
                self._save_thread = bg_thread

        if payload_json is None:
            return
        if bg_thread is not None:
            bg_thread.start()
        else:
            self._write_payload_to_disk(payload_json)

    def record_delta(self, ru_rx: int, ru_tx: int, vpn_rx: int, vpn_tx: int) -> None:
        if ru_rx <= 0 and ru_tx <= 0 and vpn_rx <= 0 and vpn_tx <= 0:
            return
        r_rx = max(0, int(ru_rx))
        r_tx = max(0, int(ru_tx))
        v_rx = max(0, int(vpn_rx))
        v_tx = max(0, int(vpn_tx))

        with self._lock:
            cur_min = int(time.time() // 60)
            bucket = self._buckets.get(cur_min)
            if bucket is None:
                bucket = [0, 0, 0, 0]
                self._buckets[cur_min] = bucket
            bucket[0] += r_rx
            bucket[1] += r_tx
            bucket[2] += v_rx
            bucket[3] += v_tx
            self._dirty = True

            # Increment O(1) cached totals if still in the same minute
            if self._cache_minute == cur_min:
                for cached in self._totals_cache.values():
                    cached[0] += r_rx
                    cached[1] += r_tx
                    cached[2] += v_rx
                    cached[3] += v_tx
            else:
                self._invalidate_cache()

        self.save(force=False)

    def get_totals(self, period: PeriodKey) -> tuple[int, int, int, int]:
        """Return (ru_rx, ru_tx, vpn_rx, vpn_tx) in bytes for '1h', '1d', or '1m' (O(1) cached per minute)."""
        with self._lock:
            now_sec = time.time()
            cur_min = int(now_sec // 60)
            if self._cache_minute == cur_min and period in self._totals_cache:
                c = self._totals_cache[period]
                return c[0], c[1], c[2], c[3]

            if self._cache_minute != cur_min:
                self._cache_minute = cur_min
                self._totals_cache.clear()

            seconds = {"1h": 3600, "1d": 24 * 3600, "1m": 30 * 24 * 3600}[period]
            window_start_min = int((now_sec - seconds) // 60)

            reset_info = self._resets.get(period)
            reset_min = int(reset_info.get("cutoff_min", 0)) if reset_info else 0  # type: ignore[arg-type]
            effective_start_min = max(window_start_min, reset_min)
            effective_start_hour = effective_start_min // 60

            ru_rx = ru_tx = vpn_rx = vpn_tx = 0
            for m, b in self._buckets.items():
                if m >= effective_start_min:
                    ru_rx += b[0]
                    ru_tx += b[1]
                    vpn_rx += b[2]
                    vpn_tx += b[3]

            # Hourly buckets only contain data older than 2 hours (never overlaps 1h window!)
            if period != "1h" and self._hourly:
                for h, b in self._hourly.items():
                    if h >= effective_start_hour:
                        ru_rx += b[0]
                        ru_tx += b[1]
                        vpn_rx += b[2]
                        vpn_tx += b[3]

            if reset_info and reset_min >= window_start_min:
                reset_hour = reset_min // 60
                # If the reset hour has been rolled into _hourly, subtract the full pre-reset portion of that hour;
                # otherwise only cur_min (still in _buckets) needs to be subtracted.
                if period != "1h" and reset_hour in self._hourly:
                    sub = reset_info.get("sub_hour") or reset_info.get("sub") or [0, 0, 0, 0]
                else:
                    sub = reset_info.get("sub") or [0, 0, 0, 0]
                ru_rx = max(0, ru_rx - int(sub[0]))  # type: ignore[index]
                ru_tx = max(0, ru_tx - int(sub[1]))  # type: ignore[index]
                vpn_rx = max(0, vpn_rx - int(sub[2]))  # type: ignore[index]
                vpn_tx = max(0, vpn_tx - int(sub[3]))  # type: ignore[index]

            self._totals_cache[period] = [ru_rx, ru_tx, vpn_rx, vpn_tx]
            return ru_rx, ru_tx, vpn_rx, vpn_tx

    def reset(self, period: PeriodKey = "1m") -> None:
        """Reset only the specified period ('1h', '1d', or '1m') without affecting other periods."""
        with self._lock:
            cur_min = int(time.time() // 60)
            cur_hour = cur_min // 60
            cur_bucket = self._buckets.get(cur_min, [0, 0, 0, 0])
            # Pre-compute full same-hour traffic <= cur_min so rolling up the hour 2h later never resurrects reset bytes!
            hour_sub = [0, 0, 0, 0]
            existing_hr = self._hourly.get(cur_hour)
            if existing_hr:
                for i in range(4):
                    hour_sub[i] += int(existing_hr[i])
            for m, vals in self._buckets.items():
                if m // 60 == cur_hour and m <= cur_min:
                    for i in range(4):
                        hour_sub[i] += int(vals[i])
            self._resets[period] = {
                "cutoff_min": cur_min,
                "sub": [int(cur_bucket[0]), int(cur_bucket[1]), int(cur_bucket[2]), int(cur_bucket[3])],
                "sub_hour": hour_sub,
            }
            self._dirty = True
            self._invalidate_cache()
        self.save(force=True)
