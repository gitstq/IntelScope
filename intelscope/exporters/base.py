"""Base exporter class for all report exporters.

Provides the abstract interface that all exporters must implement,
along with common utility methods for file output.
"""

import os
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import IntelReport


class BaseExporter(ABC):
    """Abstract base class for report exporters.

    All exporters must inherit from this class and implement the
    export() method. Each exporter declares its name and the
    file format extension it produces.
    """

    # Subclasses should override these
    name: str = "base"
    format_extension: str = ".txt"
    description: str = "Base exporter"

    @abstractmethod
    def export(self, report: "IntelReport", output_path: str) -> str:
        """Export a report to a file.

        Args:
            report: The IntelReport to export.
            output_path: Destination file path for the exported file.

        Returns:
            The absolute path to the written file.
        """
        raise NotImplementedError

    def _ensure_directory(self, output_path: str) -> None:
        """Ensure the parent directory of the output path exists.

        Args:
            output_path: The file path whose parent directory to create.
        """
        directory = os.path.dirname(output_path)
        if directory:
            os.makedirs(directory, exist_ok=True)

    def _resolve_path(self, output_path: str) -> str:
        """Resolve the output path to an absolute path.

        If the output_path does not end with the correct extension,
        the extension is appended automatically.

        Args:
            output_path: The file path to resolve.

        Returns:
            Absolute file path with correct extension.
        """
        abs_path = os.path.abspath(output_path)
        if not abs_path.endswith(self.format_extension):
            abs_path += self.format_extension
        return abs_path

    def info(self) -> dict:
        """Get exporter metadata.

        Returns:
            Dictionary with exporter information.
        """
        return {
            "name": self.name,
            "format_extension": self.format_extension,
            "description": self.description,
        }

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name='{self.name}' ext='{self.format_extension}'>"
