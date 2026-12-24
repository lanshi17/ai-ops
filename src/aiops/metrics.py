"""Small dependency-free Prometheus text exposition."""

from __future__ import annotations

import threading
from bisect import bisect_left
from collections import defaultdict

DEFAULT_HISTOGRAM_BUCKETS = (
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
    30.0,
    60.0,
    120.0,
    300.0,
    900.0,
    3600.0,
)


class Metrics:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._histograms: dict[
            tuple[str, tuple[tuple[str, str], ...]], dict[str, object]
        ] = {}

    @staticmethod
    def _labels(labels: dict[str, str] | None) -> tuple[tuple[str, str], ...]:
        if not labels:
            return ()
        return tuple(sorted((str(k), str(v)) for k, v in labels.items()))

    def inc(self, name: str, amount: float = 1.0, **labels: str) -> None:
        key = (name, self._labels(labels))
        with self._lock:
            self._counters[key] += float(amount)

    def set_gauge(self, name: str, value: float, **labels: str) -> None:
        key = (name, self._labels(labels))
        with self._lock:
            self._gauges[key] = float(value)

    def inc_gauge(self, name: str, amount: float = 1.0, **labels: str) -> None:
        key = (name, self._labels(labels))
        with self._lock:
            self._gauges[key] = self._gauges.get(key, 0.0) + float(amount)

    def observe(
        self,
        name: str,
        value: float,
        *,
        buckets: tuple[float, ...] = DEFAULT_HISTOGRAM_BUCKETS,
        **labels: str,
    ) -> None:
        key = (name, self._labels(labels))
        numeric = max(0.0, float(value))
        ordered = tuple(sorted(float(bucket) for bucket in buckets))
        with self._lock:
            entry = self._histograms.get(key)
            if entry is None:
                entry = {
                    "buckets": ordered,
                    "counts": [0 for _ in ordered],
                    "count": 0,
                    "sum": 0.0,
                }
                self._histograms[key] = entry
            counts = entry["counts"]  # type: ignore[assignment]
            index = bisect_left(ordered, numeric)
            if index < len(ordered):
                counts[index] += 1  # type: ignore[index]
            entry["count"] = int(entry["count"]) + 1  # type: ignore[arg-type]
            entry["sum"] = float(entry["sum"]) + numeric  # type: ignore[arg-type]

    def render(self) -> str:
        with self._lock:
            counters = dict(self._counters)
            gauges = dict(self._gauges)
            histograms = {
                key: {
                    "buckets": value["buckets"],
                    "counts": list(value["counts"]),  # type: ignore[arg-type]
                    "count": value["count"],
                    "sum": value["sum"],
                }
                for key, value in self._histograms.items()
            }
        lines: list[str] = []
        for (name, labels), value in sorted(counters.items()):
            lines.append(f"# TYPE {name} counter")
            lines.append(f"{name}{self._format_labels(labels)} {value:g}")
        for (name, labels), value in sorted(gauges.items()):
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name}{self._format_labels(labels)} {value:g}")
        for (name, labels), histogram in sorted(histograms.items()):
            lines.append(f"# TYPE {name} histogram")
            buckets = histogram["buckets"]
            counts = histogram["counts"]
            cumulative = 0
            for bucket, bucket_count in zip(buckets, counts):
                cumulative += bucket_count
                bucket_labels = self._format_labels(
                    labels + (("le", f"{bucket:g}"),)
                )
                lines.append(f"{name}_bucket{bucket_labels} {cumulative:g}")
            total = int(histogram["count"])
            lines.append(
                f"{name}_bucket{self._format_labels(labels + (('le', '+Inf'),))} {total:g}"
            )
            lines.append(f"{name}_sum{self._format_labels(labels)} {float(histogram['sum']):g}")
            lines.append(f"{name}_count{self._format_labels(labels)} {total:g}")
        if not lines:
            lines.append("# no metrics recorded yet")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
        if not labels:
            return ""
        body = ",".join(
            f'{key}="{value.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"'
            for key, value in labels
        )
        return "{" + body + "}"
