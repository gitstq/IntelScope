"""CSV report exporter.

Exports intelligence items from an IntelReport to a CSV table
using the standard library csv module.
"""

import csv
import os
from typing import TYPE_CHECKING, List

from .base import BaseExporter

if TYPE_CHECKING:
    from ..models import IntelReport


class CSVExporter(BaseExporter):
    """Export intelligence report items to CSV format.

    Produces a CSV file with one row per intelligence item,
    including type, value, source, timestamp, confidence,
    and metadata fields.
    """

    name: str = "csv"
    format_extension: str = ".csv"
    description: str = "Export report items to CSV format"

    # Column headers for the CSV output
    _HEADERS: List[str] = [
        "index",
        "type",
        "value",
        "source",
        "timestamp",
        "confidence",
        "tags",
        "metadata",
    ]

    def export(self, report: "IntelReport", output_path: str) -> str:
        """Export the report items to a CSV file.

        Args:
            report: The IntelReport to export.
            output_path: Destination file path.

        Returns:
            Absolute path to the written CSV file.
        """
        resolved_path = self._resolve_path(output_path)
        self._ensure_directory(resolved_path)

        with open(resolved_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f, quoting=csv.QUOTE_ALL)
            writer.writerow(self._HEADERS)

            for idx, item in enumerate(report.items, start=1):
                writer.writerow([
                    idx,
                    item.intel_type.value,
                    item.value,
                    item.source,
                    item.timestamp,
                    item.confidence.value,
                    ", ".join(item.tags) if item.tags else "",
                    self._flatten_metadata(item.metadata),
                ])

        return resolved_path

    @staticmethod
    def _flatten_metadata(metadata: dict) -> str:
        """Flatten a metadata dictionary into a semicolon-separated string.

        Args:
            metadata: Dictionary of metadata key-value pairs.

        Returns:
            Semicolon-separated string of key=value pairs.
        """
        if not metadata:
            return ""
        parts: List[str] = []
        for key, value in metadata.items():
            parts.append(f"{key}={value}")
        return "; ".join(parts)
