"""Collector registry and initialization.

Manages all available intelligence collectors and provides
a registry for looking up collectors by target type.
"""

from typing import Dict, List, Optional, Type

from .base import BaseCollector
from .dns import DNSCollector
from .ip import IPCollector
from .domain import DomainCollector
from .url import URLCollector
from .hash import HashCollector
from .email import EmailCollector
from .social import SocialCollector

__all__ = [
    "BaseCollector",
    "DNSCollector",
    "IPCollector",
    "DomainCollector",
    "URLCollector",
    "HashCollector",
    "EmailCollector",
    "SocialCollector",
    "CollectorRegistry",
]


class CollectorRegistry:
    """Registry for managing intelligence collectors.

    Provides lookup of collectors by name or target type,
    and listing of all available collectors.
    """

    def __init__(self):
        """Initialize the registry with all built-in collectors."""
        self._collectors: Dict[str, BaseCollector] = {}
        self._type_map: Dict[str, List[str]] = {}

        # Register built-in collectors
        self.register(DNSCollector())
        self.register(IPCollector())
        self.register(DomainCollector())
        self.register(URLCollector())
        self.register(HashCollector())
        self.register(EmailCollector())
        self.register(SocialCollector())

    def register(self, collector: BaseCollector) -> None:
        """Register a collector instance.

        Args:
            collector: A BaseCollector instance to register.
        """
        self._collectors[collector.name] = collector
        for target_type in collector.supported_types:
            if target_type not in self._type_map:
                self._type_map[target_type] = []
            if collector.name not in self._type_map[target_type]:
                self._type_map[target_type].append(collector.name)

    def get(self, name: str) -> Optional[BaseCollector]:
        """Get a collector by name.

        Args:
            name: The collector name.

        Returns:
            The collector instance or None.
        """
        return self._collectors.get(name)

    def get_by_type(self, target_type: str) -> List[BaseCollector]:
        """Get all collectors that support a target type.

        Args:
            target_type: The target type (ip, domain, url, etc.).

        Returns:
            List of matching collector instances.
        """
        names = self._type_map.get(target_type, [])
        return [self._collectors[n] for n in names if n in self._collectors]

    def get_all(self) -> List[BaseCollector]:
        """Get all registered collectors.

        Returns:
            List of all collector instances.
        """
        return list(self._collectors.values())

    def list_names(self) -> List[str]:
        """List all registered collector names.

        Returns:
            List of collector name strings.
        """
        return list(self._collectors.keys())

    def __repr__(self) -> str:
        return f"CollectorRegistry({len(self._collectors)} collectors)"
