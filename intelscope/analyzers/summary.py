"""Summary statistics analyzer.

Generates a comprehensive statistical summary of intelligence items
including type distribution, source breakdown, time range coverage,
and key findings identification.
"""

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..models import IntelItem, IntelType, Confidence
from .base import BaseAnalyzer


class SummaryAnalyzer(BaseAnalyzer):
    """Analyzer that produces statistical summaries of intelligence data.

    Computes aggregate statistics across all items including type counts,
    source distribution, temporal coverage, and highlights the most
    significant findings.
    """

    name: str = "summary"
    description: str = (
        "Generates statistical summaries of intelligence items "
        "including type distribution, source breakdown, and key findings."
    )

    # Default number of top findings to return
    DEFAULT_TOP_FINDINGS: int = 5

    def analyze(
        self,
        items: List[IntelItem],
        top_n: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Analyze intelligence items and produce a summary.

        Args:
            items: List of IntelItem objects to analyze.
            top_n: Number of key findings to return. Defaults to
                   DEFAULT_TOP_FINDINGS.

        Returns:
            Dictionary containing:
            - total_items: Total number of items analyzed.
            - by_type: Count of items per intelligence type.
            - by_source: Count of items per data source.
            - time_range: Temporal coverage of the dataset.
            - key_findings: Top N most significant items.
            - statistics: Additional aggregate statistics.
        """
        if not items:
            return {
                "total_items": 0,
                "by_type": {},
                "by_source": {},
                "time_range": {"start": None, "end": None, "span_seconds": 0},
                "key_findings": [],
                "statistics": {},
            }

        n = top_n or self.DEFAULT_TOP_FINDINGS

        return {
            "total_items": len(items),
            "by_type": self._count_by_type(items),
            "by_source": self._count_by_source(items),
            "time_range": self._compute_time_range(items),
            "key_findings": self._extract_key_findings(items, n),
            "statistics": self._compute_statistics(items),
        }

    def _count_by_type(self, items: List[IntelItem]) -> Dict[str, int]:
        """Count intelligence items by their type.

        Args:
            items: List of IntelItem objects.

        Returns:
            Dictionary mapping type names to counts.
        """
        counter: Counter = Counter()
        for item in items:
            counter[item.intel_type.value] += 1
        return dict(counter.most_common())

    def _count_by_source(self, items: List[IntelItem]) -> Dict[str, int]:
        """Count intelligence items by their data source.

        Args:
            items: List of IntelItem objects.

        Returns:
            Dictionary mapping source names to counts.
        """
        counter: Counter = Counter()
        for item in items:
            source = item.source or "unknown"
            counter[source] += 1
        return dict(counter.most_common())

    def _compute_time_range(
        self, items: List[IntelItem]
    ) -> Dict[str, Any]:
        """Compute the temporal range of the intelligence dataset.

        Args:
            items: List of IntelItem objects.

        Returns:
            Dictionary with start time, end time, and span duration.
        """
        timestamps = [item.timestamp for item in items]
        start_ts = min(timestamps)
        end_ts = max(timestamps)
        span = end_ts - start_ts

        start_dt = datetime.fromtimestamp(start_ts, tz=timezone.utc)
        end_dt = datetime.fromtimestamp(end_ts, tz=timezone.utc)

        return {
            "start": start_ts,
            "end": end_ts,
            "start_datetime_utc": start_dt.isoformat(),
            "end_datetime_utc": end_dt.isoformat(),
            "span_seconds": span,
            "span_human": self._format_duration(span),
        }

    def _extract_key_findings(
        self, items: List[IntelItem], top_n: int
    ) -> List[Dict[str, Any]]:
        """Extract the top N most significant intelligence items.

        Items are ranked by a composite significance score based on
        confidence level, presence of risk-related tags, and
        metadata signals.

        Args:
            items: List of IntelItem objects.
            top_n: Maximum number of findings to return.

        Returns:
            List of key finding dictionaries sorted by significance.
        """
        scored_items: List[tuple] = []

        risk_tags = {
            "malicious", "phishing", "c2", "malware", "botnet",
            "suspicious", "critical", "threat",
        }

        for item in items:
            score = 0

            # Confidence scoring
            confidence_scores = {
                Confidence.HIGH: 30,
                Confidence.MEDIUM: 20,
                Confidence.LOW: 10,
                Confidence.UNVERIFIED: 5,
            }
            score += confidence_scores.get(item.confidence, 0)

            # Risk tag bonus
            item_tags = set(t.lower() for t in item.tags)
            risk_overlap = item_tags & risk_tags
            score += len(risk_overlap) * 15

            # Metadata risk signals
            risk_metadata_keys = {
                "is_malicious", "is_blacklisted", "is_tor_exit",
                "is_proxy", "in_breach", "malware_family",
                "is_malicious_url", "is_newly_registered",
            }
            for key in risk_metadata_keys:
                if item.metadata.get(key):
                    score += 20

            # Source diversity bonus (items from unique sources are more notable)
            score += 5

            scored_items.append((score, item))

        # Sort by score descending, then by timestamp descending
        scored_items.sort(key=lambda x: (x[0], x[1].timestamp), reverse=True)

        findings: List[Dict[str, Any]] = []
        for score, item in scored_items[:top_n]:
            dt = datetime.fromtimestamp(item.timestamp, tz=timezone.utc)
            findings.append({
                "value": item.value,
                "type": item.intel_type.value,
                "source": item.source,
                "timestamp": item.timestamp,
                "datetime_utc": dt.isoformat(),
                "confidence": item.confidence.value,
                "tags": item.tags,
                "significance_score": score,
            })

        return findings

    def _compute_statistics(self, items: List[IntelItem]) -> Dict[str, Any]:
        """Compute additional aggregate statistics.

        Args:
            items: List of IntelItem objects.

        Returns:
            Dictionary with various aggregate statistics.
        """
        # Confidence distribution
        confidence_dist: Counter = Counter()
        for item in items:
            confidence_dist[item.confidence.value] += 1

        # Unique values count
        unique_values = len({item.value for item in items})

        # Unique sources count
        unique_sources = len({item.source for item in items if item.source})

        # Tag statistics
        all_tags: Counter = Counter()
        for item in items:
            for tag in item.tags:
                all_tags[tag.lower()] += 1

        # Items with metadata
        items_with_metadata = sum(
            1 for item in items if item.metadata
        )

        # Average tags per item
        total_tags = sum(len(item.tags) for item in items)
        avg_tags = round(total_tags / len(items), 2) if items else 0

        return {
            "confidence_distribution": dict(confidence_dist.most_common()),
            "unique_values": unique_values,
            "unique_sources": unique_sources,
            "total_tags": total_tags,
            "unique_tags": len(all_tags),
            "top_tags": dict(all_tags.most_common(10)),
            "average_tags_per_item": avg_tags,
            "items_with_metadata": items_with_metadata,
            "items_without_metadata": len(items) - items_with_metadata,
        }

    @staticmethod
    def _format_duration(seconds: float) -> str:
        """Format a duration in seconds to a human-readable string.

        Args:
            seconds: Duration in seconds.

        Returns:
            Human-readable duration string.
        """
        if seconds < 60:
            return f"{seconds:.0f} seconds"
        elif seconds < 3600:
            minutes = seconds / 60
            return f"{minutes:.1f} minutes"
        elif seconds < 86400:
            hours = seconds / 3600
            return f"{hours:.1f} hours"
        else:
            days = seconds / 86400
            return f"{days:.1f} days"
