"""JSON report exporter.

Exports IntelReport data to a formatted JSON file with
pretty-printed output for readability.
"""

import json
from typing import TYPE_CHECKING

from .base import BaseExporter

if TYPE_CHECKING:
    from ..models import IntelReport


class JSONExporter(BaseExporter):
    """Export intelligence reports to JSON format.

    Produces a well-formatted JSON file with 2-space indentation
    and non-ASCII character preservation.
    """

    name: str = "json"
    format_extension: str = ".json"
    description: str = "Export report to JSON format"

    def export(self, report: "IntelReport", output_path: str) -> str:
        """Export the report to a JSON file.

        Args:
            report: The IntelReport to export.
            output_path: Destination file path.

        Returns:
            Absolute path to the written JSON file.
        """
        resolved_path = self._resolve_path(output_path)
        self._ensure_directory(resolved_path)

        json_content = report.to_json(indent=2)

        with open(resolved_path, "w", encoding="utf-8") as f:
            f.write(json_content)
            f.write("\n")

        return resolved_path
