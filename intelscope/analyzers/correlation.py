"""Intelligence correlation analyzer.

Discovers relationships and connections between intelligence items
by grouping them by type, extracting co-occurrence patterns, and
building an association graph.
"""

import ipaddress
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

from ..models import IntelItem, IntelType
from .base import BaseAnalyzer


class CorrelationAnalyzer(BaseAnalyzer):
    """Analyzer that discovers correlations between intelligence items.

    Groups items by type, identifies co-occurrence relationships
    (e.g., the same IP appearing across multiple items), and
    constructs an association graph for visualization or further analysis.
    """

    name: str = "correlation"
    description: str = (
        "Discovers relationships and co-occurrence patterns "
        "between intelligence items."
    )

    def analyze(self, items: List[IntelItem]) -> Dict[str, Any]:
        """Analyze intelligence items for correlations.

        Args:
            items: List of IntelItem objects to analyze.

        Returns:
            Dictionary containing:
            - groups: Items grouped by intelligence type.
            - connections: List of co-occurrence relationships.
            - graph: Adjacency representation of the association graph.
        """
        if not items:
            return {"groups": {}, "connections": [], "graph": {}}

        groups = self._group_by_type(items)
        connections = self._extract_connections(items)
        graph = self._build_graph(connections)

        return {
            "groups": groups,
            "connections": connections,
            "graph": graph,
        }

    def _group_by_type(self, items: List[IntelItem]) -> Dict[str, List[Dict[str, Any]]]:
        """Group intelligence items by their type.

        Args:
            items: List of IntelItem objects.

        Returns:
            Dictionary mapping type names to lists of item summaries.
        """
        groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for item in items:
            type_key = item.intel_type.value
            groups[type_key].append({
                "value": item.value,
                "source": item.source,
                "timestamp": item.timestamp,
                "tags": item.tags,
                "confidence": item.confidence.value,
            })
        return dict(groups)

    def _extract_connections(
        self, items: List[IntelItem]
    ) -> List[Dict[str, Any]]:
        """Extract co-occurrence relationships between items.

        Two items are considered connected if they share a common
        value in their metadata or if one item's value appears in
        another item's metadata/raw_data fields.

        Args:
            items: List of IntelItem objects.

        Returns:
            List of connection dictionaries with source, target,
            and relationship type.
        """
        connections: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str, str]] = set()

        # Build a value-to-items index for fast lookup
        value_index: Dict[str, List[IntelItem]] = defaultdict(list)
        for item in items:
            normalized = self._normalize_value(item.value)
            value_index[normalized].append(item)

        # Check for shared metadata values across items
        for i, item_a in enumerate(items):
            for j, item_b in enumerate(items):
                if i >= j:
                    continue

                rel_type = self._find_relationship(item_a, item_b)
                if rel_type:
                    key = (item_a.value, item_b.value, rel_type)
                    if key not in seen:
                        seen.add(key)
                        connections.append({
                            "source": item_a.value,
                            "source_type": item_a.intel_type.value,
                            "target": item_b.value,
                            "target_type": item_b.intel_type.value,
                            "relationship": rel_type,
                        })

        return connections

    def _find_relationship(
        self, item_a: IntelItem, item_b: IntelItem
    ) -> str:
        """Determine the relationship type between two items.

        Checks for shared source, shared tags, cross-references in
        metadata, and value containment in raw_data.

        Args:
            item_a: First intelligence item.
            item_b: Second intelligence item.

        Returns:
            Relationship type string, or empty string if no relationship.
        """
        # Same source indicates correlated collection
        if item_a.source and item_b.source and item_a.source == item_b.source:
            return "shared_source"

        # Shared tags indicate thematic correlation
        shared_tags = set(item_a.tags) & set(item_b.tags)
        if shared_tags:
            return f"shared_tags:{','.join(sorted(shared_tags))}"

        # Check if item_a's value appears in item_b's metadata or raw_data
        a_in_b = self._value_in_data(item_a.value, item_b)
        if a_in_b:
            return f"referenced_in:{a_in_b}"

        # Check reverse: item_b's value in item_a's data
        b_in_a = self._value_in_data(item_b.value, item_a)
        if b_in_a:
            return f"referenced_in:{b_in_a}"

        # Check for shared metadata keys/values
        shared_meta = self._shared_metadata(item_a, item_b)
        if shared_meta:
            return f"shared_metadata:{shared_meta}"

        return ""

    def _value_in_data(self, value: str, item: IntelItem) -> str:
        """Check if a value appears in an item's metadata or raw_data.

        Args:
            value: The value to search for.
            item: The intelligence item to search within.

        Returns:
            The field path where the value was found, or empty string.
        """
        normalized = self._normalize_value(value)

        for key, val in item.metadata.items():
            if isinstance(val, str) and normalized == self._normalize_value(val):
                return f"metadata.{key}"

        for key, val in item.raw_data.items():
            if isinstance(val, str) and normalized in self._normalize_value(val):
                return f"raw_data.{key}"

        return ""

    def _shared_metadata(
        self, item_a: IntelItem, item_b: IntelItem
    ) -> str:
        """Find shared metadata keys with matching values.

        Args:
            item_a: First intelligence item.
            item_b: Second intelligence item.

        Returns:
            Comma-separated list of shared metadata keys, or empty string.
        """
        shared = []
        for key in item_a.metadata:
            if key in item_b.metadata:
                val_a = str(item_a.metadata[key]).lower()
                val_b = str(item_b.metadata[key]).lower()
                if val_a and val_a == val_b:
                    shared.append(key)
        return ",".join(sorted(shared))

    def _build_graph(
        self, connections: List[Dict[str, Any]]
    ) -> Dict[str, List[str]]:
        """Build an adjacency graph from connection data.

        Args:
            connections: List of connection dictionaries.

        Returns:
            Dictionary mapping node identifiers to lists of
            connected node identifiers.
        """
        graph: Dict[str, List[str]] = defaultdict(set)
        for conn in connections:
            source = f"{conn['source_type']}:{conn['source']}"
            target = f"{conn['target_type']}:{conn['target']}"
            graph[source].add(target)
            graph[target].add(source)

        return {k: sorted(v) for k, v in sorted(graph.items())}

    @staticmethod
    def _normalize_value(value: str) -> str:
        """Normalize a value for comparison purposes.

        Strips whitespace and converts to lowercase for
        case-insensitive matching.

        Args:
            value: The value to normalize.

        Returns:
            Normalized string.
        """
        return value.strip().lower()
