"""Exporter registry and initialization.

Manages all available report exporters and provides
a registry for looking up exporters by format name.
"""

from typing import Dict, List, Optional

from .base import BaseExporter
from .json_exporter import JSONExporter
from .html_exporter import HTMLExporter
from .markdown_exporter import MarkdownExporter
from .csv_exporter import CSVExporter

__all__ = [
    "BaseExporter",
    "JSONExporter",
    "HTMLExporter",
    "MarkdownExporter",
    "CSVExporter",
    "ExporterRegistry",
]


class ExporterRegistry:
    """Registry for managing report exporters.

    Provides lookup of exporters by name or file extension,
    and listing of all available exporters.
    """

    def __init__(self) -> None:
        """Initialize the registry with all built-in exporters."""
        self._exporters: Dict[str, BaseExporter] = {}
        self._extension_map: Dict[str, str] = {}

        # Register built-in exporters
        self.register(JSONExporter())
        self.register(HTMLExporter())
        self.register(MarkdownExporter())
        self.register(CSVExporter())

    def register(self, exporter: BaseExporter) -> None:
        """Register an exporter instance.

        Args:
            exporter: A BaseExporter instance to register.
        """
        self._exporters[exporter.name] = exporter
        ext = exporter.format_extension.lstrip(".")
        self._extension_map[ext] = exporter.name

    def get(self, name: str) -> Optional[BaseExporter]:
        """Get an exporter by name.

        Args:
            name: The exporter name (e.g. 'json', 'html').

        Returns:
            The exporter instance or None if not found.
        """
        return self._exporters.get(name)

    def get_by_extension(self, extension: str) -> Optional[BaseExporter]:
        """Get an exporter by file extension.

        Args:
            extension: File extension without dot (e.g. 'json', 'html').

        Returns:
            The exporter instance or None if not found.
        """
        ext = extension.lstrip(".")
        name = self._extension_map.get(ext)
        if name:
            return self._exporters.get(name)
        return None

    def get_all(self) -> List[BaseExporter]:
        """Get all registered exporters.

        Returns:
            List of all exporter instances.
        """
        return list(self._exporters.values())

    def list_names(self) -> List[str]:
        """List all registered exporter names.

        Returns:
            List of exporter name strings.
        """
        return list(self._exporters.keys())

    def __repr__(self) -> str:
        return f"ExporterRegistry({len(self._exporters)} exporters)"
