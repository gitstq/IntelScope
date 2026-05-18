"""Analyzer registry and initialization.

Manages all available intelligence analyzers and provides
a registry for looking up analyzers by name.
"""

from typing import Dict, List, Optional

from .base import BaseAnalyzer
from .correlation import CorrelationAnalyzer
from .timeline import TimelineAnalyzer
from .risk import RiskAnalyzer
from .summary import SummaryAnalyzer

__all__ = [
    "BaseAnalyzer",
    "CorrelationAnalyzer",
    "TimelineAnalyzer",
    "RiskAnalyzer",
    "SummaryAnalyzer",
    "AnalyzerRegistry",
]


class AnalyzerRegistry:
    """Registry for managing intelligence analyzers.

    Provides lookup of analyzers by name, listing of all available
    analyzers, and retrieval of all registered instances. Follows
    the same pattern as CollectorRegistry for consistency.
    """

    def __init__(self) -> None:
        """Initialize the registry with all built-in analyzers."""
        self._analyzers: Dict[str, BaseAnalyzer] = {}

        # Register built-in analyzers
        self.register(CorrelationAnalyzer())
        self.register(TimelineAnalyzer())
        self.register(RiskAnalyzer())
        self.register(SummaryAnalyzer())

    def register(self, analyzer: BaseAnalyzer) -> None:
        """Register an analyzer instance.

        Args:
            analyzer: A BaseAnalyzer instance to register.
        """
        self._analyzers[analyzer.name] = analyzer

    def get(self, name: str) -> Optional[BaseAnalyzer]:
        """Get an analyzer by name.

        Args:
            name: The analyzer name.

        Returns:
            The analyzer instance or None if not found.
        """
        return self._analyzers.get(name)

    def get_all(self) -> List[BaseAnalyzer]:
        """Get all registered analyzers.

        Returns:
            List of all analyzer instances.
        """
        return list(self._analyzers.values())

    def list_names(self) -> List[str]:
        """List all registered analyzer names.

        Returns:
            List of analyzer name strings.
        """
        return list(self._analyzers.keys())

    def __repr__(self) -> str:
        return f"AnalyzerRegistry({len(self._analyzers)} analyzers)"
