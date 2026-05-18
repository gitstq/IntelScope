"""Base analyzer class for all intelligence analyzers.

Provides the abstract interface that all analyzers must implement,
along with common utility methods for analysis operations.
"""

from abc import ABC, abstractmethod
from typing import Any, Dict, List


class BaseAnalyzer(ABC):
    """Abstract base class for intelligence analyzers.

    All analyzers must inherit from this class and implement the
    analyze() method. Each analyzer declares a unique name and
    description for identification within the registry.
    """

    # Subclasses should override these
    name: str = "base"
    description: str = "Base analyzer"

    @abstractmethod
    def analyze(self, items: list) -> dict:
        """Analyze intelligence items and return analysis results.

        Args:
            items: List of IntelItem objects to analyze.

        Returns:
            Dictionary containing analysis results. The exact
            structure depends on the specific analyzer implementation.
        """
        raise NotImplementedError

    def info(self) -> Dict[str, Any]:
        """Get analyzer metadata.

        Returns:
            Dictionary with analyzer information.
        """
        return {
            "name": self.name,
            "description": self.description,
        }

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name='{self.name}'>"
