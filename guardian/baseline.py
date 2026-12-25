"""Learns what this server's traffic normally looks like and reports what does not fit.

It compares each 10 minutes with the same time of day on earlier days, so a nightly backup or a busy
evening is normal, while the same amount of traffic at another hour is not.
"""
from __future__ import annotations

import logging
import statistics
import threading
import time

from .config import Config
from .events import Event
from .store import Store

log = logging.getLogger("guardian.baseline")
STEP = 600
DAYS = 14
MIN_DAYS = 3
# metric: (smallest amount worth reporting, kind, severity, title)
METRICS = {
    "requests": (3000, "traffic", "medium", "Far more visits than normal"),
    "errors": (60, "traffic", "medium", "The website is failing far more than normal"),
    "logins": (60, "login-surge", "medium", "Far more website login attempts than normal"),
    "mails": (200, "mail-surge", "high", "Far more email is leaving the server than normal"),
    "bytes_out": (500_000_000, "traffic-out", "high", "Far more data is leaving the server than normal"),
}


def judge(value: float, floor: float, usual: list[float]) -> float | None:
    """How many times normal this is, or None if it is ordinary.

    Median and median deviation, because one earlier attack must not teach it that attacks are normal."""
    middle = statistics.median(usual)
    spread = 1.4826 * statistics.median(abs(u - middle) for u in usual)
    if value < max(floor, 4 * middle, middle + 8 * spread):
        return None
    return value / max(middle, 1.0)


def bytes_out() -> int | None:
    """Bytes sent so far by the network card that leads to the internet."""
    try:
        with open("/proc/net/route") as f:
            card = next(line.split()[0] for line in f.readlines()[1:] if line.split()[1] == "00000000")
        with open("/proc/net/dev") as f:
            return next(int(line.split(":")[1].split()[8]) for line in f if line.strip().startswith(f"{card}:"))
    except (OSError, StopIteration, ValueError, IndexError):
        return None


class Baseline:
    def __init__(self, cfg: Config, store: Store, emit, take_totals):
        self.cfg, self.store, self.emit, self.take_totals = cfg, store, emit, take_totals
        self.sent = bytes_out()

    def usual(self, metric: str, bucket: int) -> list[float]:
        """Amounts from the same time of day, give or take an hour, if enough days are known."""
        rows = self.store.rows("SELECT bucket, value FROM traffic WHERE metric=? AND bucket<? AND bucket>?",
                               metric, bucket - 43200, bucket - DAYS * 86400 - 3600)
        near = [r for r in rows if min(d := (bucket - r["bucket"]) % 86400, 86400 - d) <= 3600]
        days = {round((bucket - r["bucket"]) / 86400) for r in near}
        return [r["value"] for r in near] if len(days) >= MIN_DAYS else []

    def close_bucket(self, bucket: int) -> None:
        for metric, (floor, kind, severity, title) in METRICS.items():
            row = self.store.row("SELECT value FROM traffic WHERE bucket=? AND metric=?", bucket, metric)
            value, usual = row["value"] if row else 0.0, self.usual(metric, bucket)
            times = judge(value, floor, usual) if usual else None
            if times:
                shown = f"{value / 1e6:,.0f} MB" if metric == "bytes_out" else f"{value:,.0f}"
                normal = statistics.median(usual)
                normal_shown = f"{normal / 1e6:,.0f} MB" if metric == "bytes_out" else f"{normal:,.0f}"
                self.emit(Event("baseline", kind, title, severity, subject=metric, detail={
                    "in_10_minutes": shown, "normal_for_this_time": normal_shown,
                    "times_normal": f"{times:,.0f}" if normal else "normally none"}))

    def tick(self) -> None:
        now = time.time()
        bucket = int(now // STEP * STEP)
        amounts = {k: v for k, v in self.take_totals().items() if v}
        sent = bytes_out()
        if sent is not None:
            if self.sent is not None and sent >= self.sent:  # smaller after the card was reset
                amounts["bytes_out"] = sent - self.sent
            self.sent = sent
        for metric in METRICS:
            self.store.run("INSERT INTO traffic VALUES(?,?,?) ON CONFLICT(bucket,metric) DO UPDATE SET value=value+excluded.value",
                           bucket, metric, amounts.get(metric, 0))
        done = self.store.get("traffic_done")
        if done is not None and done < bucket - STEP:
            self.close_bucket(bucket - STEP)
        self.store.set("traffic_done", bucket - STEP)

    def run(self, stop: threading.Event) -> None:
        while not stop.is_set():
            self.tick()
            stop.wait(30)
