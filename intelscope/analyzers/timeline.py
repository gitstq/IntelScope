"""Timeline analysis analyzer.

Sorts intelligence events chronologically, groups them by date,
and identifies periods of concentrated intelligence activity.
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from ..models import IntelItem
from .base import BaseAnalyzer


class TimelineAnalyzer(BaseAnalyzer):
    """Analyzer that organizes intelligence items along a timeline.

    Sorts events by timestamp, groups them into daily buckets,
    and highlights hot periods where intelligence activity spikes.
    """

    name: str = "timeline"
    description: str = (
        "Organizes intelligence events chronologically and "
        "identifies periods of concentrated activity."
    )

    # Default threshold: a hot period is defined as a time window
    # containing significantly more events than average.
    DEFAULT_HOT_PERIOD_THRESHOLD: float = 2.0
    DEFAULT_WINDOW_SECONDS: int = 3600  # 1 hour window

    def analyze(
        self,
        items: List[IntelItem],
        hot_threshold: Optional[float] = None,
        window_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Analyze intelligence items along a timeline.

        Args:
            items: List of IntelItem objects to analyze.
            hot_threshold: Multiplier above average to qualify as a hot period.
                            Defaults to DEFAULT_HOT_PERIOD_THRESHOLD.
            window_seconds: Time window size in seconds for hot period detection.
                             Defaults to DEFAULT_WINDOW_SECONDS.

        Returns:
            Dictionary containing:
            - events: Chronologically sorted list of event summaries.
            - daily_summary: Items grouped by date with counts.
            - hot_periods: List of detected high-activity time windows.
        """
        if not items:
            return {"events": [], "daily_summary": {}, "hot_periods": []}

        threshold = hot_threshold or self.DEFAULT_HOT_PERIOD_THRESHOLD
        window = window_seconds or self.DEFAULT_WINDOW_SECONDS

        sorted_items = self._sort_by_timestamp(items)
        events = self._build_event_list(sorted_items)
        daily_summary = self._group_by_date(sorted_items)
        hot_periods = self._detect_hot_periods(sorted_items, threshold, window)

        return {
            "events": events,
            "daily_summary": daily_summary,
            "hot_periods": hot_periods,
        }

    def _sort_by_timestamp(self, items: List[IntelItem]) -> List[IntelItem]:
        """Sort intelligence items by timestamp in ascending order.

        Args:
            items: List of IntelItem objects.

        Returns:
            New list sorted by timestamp.
        """
        return sorted(items, key=lambda item: item.timestamp)

    def _build_event_list(
        self, sorted_items: List[IntelItem]
    ) -> List[Dict[str, Any]]:
        """Build a list of event summaries from sorted items.

        Args:
            sorted_items: Timestamp-sorted list of IntelItem objects.

        Returns:
            List of event dictionaries with timestamp, type, value, etc.
        """
        events: List[Dict[str, Any]] = []
        for item in sorted_items:
            dt = datetime.fromtimestamp(item.timestamp, tz=timezone.utc)
            events.append({
                "timestamp": item.timestamp,
                "datetime_utc": dt.isoformat(),
                "date": dt.strftime("%Y-%m-%d"),
                "type": item.intel_type.value,
                "value": item.value,
                "source": item.source,
                "confidence": item.confidence.value,
                "tags": item.tags,
            })
        return events

    def _group_by_date(
        self, sorted_items: List[IntelItem]
    ) -> Dict[str, Dict[str, Any]]:
        """Group items by date and compute daily statistics.

        Args:
            sorted_items: Timestamp-sorted list of IntelItem objects.

        Returns:
            Dictionary mapping date strings to daily summaries.
        """
        daily: Dict[str, List[IntelItem]] = defaultdict(list)
        for item in sorted_items:
            dt = datetime.fromtimestamp(item.timestamp, tz=timezone.utc)
            date_key = dt.strftime("%Y-%m-%d")
            daily[date_key].append(item)

        summary: Dict[str, Dict[str, Any]] = {}
        for date_key, day_items in sorted(daily.items()):
            types: Dict[str, int] = defaultdict(int)
            sources: Dict[str, int] = defaultdict(int)
            for item in day_items:
                types[item.intel_type.value] += 1
                sources[item.source] += 1

            summary[date_key] = {
                "count": len(day_items),
                "types": dict(types),
                "sources": dict(sources),
                "first_event": day_items[0].timestamp,
                "last_event": day_items[-1].timestamp,
            }

        return summary

    def _detect_hot_periods(
        self,
        sorted_items: List[IntelItem],
        threshold: float,
        window_seconds: int,
    ) -> List[Dict[str, Any]]:
        """Identify time windows with unusually high event density.

        Uses a sliding window approach to count events within each
        window, then flags windows where the count exceeds the
        average by the specified threshold multiplier.

        Args:
            sorted_items: Timestamp-sorted list of IntelItem objects.
            threshold: Multiplier above average event count to flag.
            window_seconds: Size of the sliding window in seconds.

        Returns:
            List of hot period dictionaries with time range and event details.
        """
        if len(sorted_items) < 2:
            return []

        timestamps = [item.timestamp for item in sorted_items]
        total_duration = timestamps[-1] - timestamps[0]

        if total_duration <= 0:
            return []

        # Calculate average events per window
        num_windows = max(1, int(total_duration / window_seconds))
        avg_per_window = len(sorted_items) / num_windows
        hot_threshold_count = avg_per_window * threshold

        # Sliding window detection
        hot_periods: List[Dict[str, Any]] = []
        window_start_idx = 0

        for window_end_idx in range(len(sorted_items)):
            current_time = sorted_items[window_end_idx].timestamp
            window_start_time = current_time - window_seconds

            # Advance start index to keep within window
            while (
                window_start_idx < window_end_idx
                and sorted_items[window_start_idx].timestamp < window_start_time
            ):
                window_start_idx += 1

            window_count = window_end_idx - window_start_idx + 1

            if window_count >= hot_threshold_count and hot_threshold_count >= 1:
                start_dt = datetime.fromtimestamp(
                    sorted_items[window_start_idx].timestamp, tz=timezone.utc
                )
                end_dt = datetime.fromtimestamp(current_time, tz=timezone.utc)

                window_items = sorted_items[window_start_idx : window_end_idx + 1]
                types_in_window: Dict[str, int] = defaultdict(int)
                for item in window_items:
                    types_in_window[item.intel_type.value] += 1

                hot_periods.append({
                    "start_time": sorted_items[window_start_idx].timestamp,
                    "end_time": current_time,
                    "start_datetime_utc": start_dt.isoformat(),
                    "end_datetime_utc": end_dt.isoformat(),
                    "event_count": window_count,
                    "types": dict(types_in_window),
                    "events": [
                        {
                            "type": item.intel_type.value,
                            "value": item.value,
                            "source": item.source,
                        }
                        for item in window_items
                    ],
                })

        # Deduplicate overlapping hot periods by merging adjacent ones
        return self._merge_hot_periods(hot_periods)

    def _merge_hot_periods(
        self, periods: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """Merge overlapping or adjacent hot periods.

        Args:
            periods: List of detected hot period dictionaries.

        Returns:
            Deduplicated list of merged hot periods.
        """
        if not periods:
            return []

        merged: List[Dict[str, Any]] = []
        current = periods[0].copy()

        for period in periods[1:]:
            # If the next period starts before or within the current one ends,
            # merge them into a single larger hot period.
            if period["start_time"] <= current["end_time"]:
                current["end_time"] = max(current["end_time"], period["end_time"])
                current["end_datetime_utc"] = period["end_datetime_utc"]
                current["event_count"] += period["event_count"]
                # Merge type counts
                for t, count in period["types"].items():
                    current["types"][t] = current["types"].get(t, 0) + count
                current["events"].extend(period["events"])
            else:
                merged.append(current)
                current = period.copy()

        merged.append(current)
        return merged
