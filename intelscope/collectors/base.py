"""Base collector class for all intelligence collectors.

Provides the abstract interface that all collectors must implement,
along with common utility methods.
"""

import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from ..models import IntelItem, IntelType, Confidence
from ..utils.http import HttpClient
from ..utils.config import Config


class BaseCollector(ABC):
    """Abstract base class for intelligence collectors.

    All collectors must inherit from this class and implement the
    collect() method. Each collector declares which target types
    it supports via the supported_types attribute.
    """

    # Subclasses should override these
    name: str = "base"
    description: str = "Base collector"
    supported_types: List[str] = []

    def __init__(self, config: Optional[Config] = None):
        """Initialize the collector.

        Args:
            config: Optional configuration instance.
        """
        self.config = config or Config()
        self.http = HttpClient(
            timeout=self.config.get("collectors.timeout", 30),
            retries=self.config.get("http.retries", 2),
        )
        self._results: List[IntelItem] = []

    @abstractmethod
    def collect(self, target: str) -> List[IntelItem]:
        """Collect intelligence for a given target.

        Args:
            target: The target string to collect intelligence for.

        Returns:
            List of IntelItem objects containing collected intelligence.
        """
        raise NotImplementedError

    def _add_item(
        self,
        intel_type: IntelType,
        value: str,
        source: str = "",
        confidence: Confidence = Confidence.UNVERIFIED,
        metadata: Optional[Dict[str, Any]] = None,
        raw_data: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
    ) -> IntelItem:
        """Create and track an intelligence item.

        Args:
            intel_type: Type of intelligence.
            value: Primary value.
            source: Data source identifier.
            confidence: Confidence level.
            metadata: Additional metadata.
            raw_data: Raw source data.
            tags: Categorization tags.

        Returns:
            The created IntelItem.
        """
        item = IntelItem(
            intel_type=intel_type,
            value=value,
            source=source or self.name,
            timestamp=time.time(),
            confidence=confidence,
            metadata=metadata or {},
            raw_data=raw_data or {},
            tags=tags or [],
        )
        self._results.append(item)
        return item

    def get_results(self) -> List[IntelItem]:
        """Get all collected items from the last collect() call.

        Returns:
            List of IntelItem objects.
        """
        return self._results.copy()

    def clear_results(self) -> None:
        """Clear all collected results."""
        self._results.clear()

    def info(self) -> Dict[str, Any]:
        """Get collector metadata.

        Returns:
            Dictionary with collector information.
        """
        return {
            "name": self.name,
            "description": self.description,
            "supported_types": self.supported_types,
        }

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} name='{self.name}' types={self.supported_types}>"
