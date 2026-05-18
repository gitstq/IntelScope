"""Data models for IntelScope intelligence items and reports.

Defines the core data structures used throughout the application:
- IntelItem: A single intelligence data point
- IntelReport: A complete intelligence report
- RiskScore: Risk assessment result
"""

import json
import time
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional


class IntelType(Enum):
    """Enumeration of supported intelligence types."""
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    EMAIL = "email"
    DNS = "dns"
    SOCIAL = "social"
    UNKNOWN = "unknown"


class RiskLevel(Enum):
    """Risk level enumeration."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Confidence(Enum):
    """Confidence level for intelligence data."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNVERIFIED = "unverified"


@dataclass
class IntelItem:
    """Represents a single intelligence data point.

    Attributes:
        intel_type: The type of intelligence (IP, domain, etc.).
        value: The primary value of the intelligence item.
        source: Where this intelligence was collected from.
        timestamp: When this intelligence was collected (Unix timestamp).
        confidence: Confidence level of the data.
        metadata: Additional key-value metadata about this item.
        raw_data: Original raw data from the source.
        tags: List of tags for categorization.
    """
    intel_type: IntelType
    value: str
    source: str = ""
    timestamp: float = field(default_factory=time.time)
    confidence: Confidence = Confidence.UNVERIFIED
    metadata: Dict[str, Any] = field(default_factory=dict)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for serialization."""
        result = asdict(self)
        result["intel_type"] = self.intel_type.value
        result["confidence"] = self.confidence.value
        return result

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IntelItem":
        """Create an IntelItem from a dictionary."""
        data = data.copy()
        if "intel_type" in data and isinstance(data["intel_type"], str):
            data["intel_type"] = IntelType(data["intel_type"])
        if "confidence" in data and isinstance(data["confidence"], str):
            data["confidence"] = Confidence(data["confidence"])
        return cls(**data)

    def __str__(self) -> str:
        return f"[{self.intel_type.value.upper()}] {self.value} (source: {self.source})"


@dataclass
class RiskScore:
    """Represents a risk assessment score.

    Attributes:
        score: Numeric risk score from 0 to 100.
        level: Categorical risk level.
        details: Human-readable explanation of the score.
        factors: List of risk factors that contributed to the score.
    """
    score: int = 0
    level: RiskLevel = RiskLevel.UNKNOWN
    details: str = ""
    factors: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        """Automatically determine risk level from score."""
        if self.level == RiskLevel.UNKNOWN:
            self.level = self._score_to_level(self.score)

    @staticmethod
    def _score_to_level(score: int) -> RiskLevel:
        """Convert a numeric score to a risk level."""
        if score >= 80:
            return RiskLevel.CRITICAL
        elif score >= 60:
            return RiskLevel.HIGH
        elif score >= 40:
            return RiskLevel.MEDIUM
        elif score >= 20:
            return RiskLevel.LOW
        else:
            return RiskLevel.INFO

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "score": self.score,
            "level": self.level.value,
            "details": self.details,
            "factors": self.factors,
        }

    def __str__(self) -> str:
        return f"Risk: {self.score}/100 ({self.level.value}) - {self.details}"


@dataclass
class AnalysisResult:
    """Result from an analyzer.

    Attributes:
        analyzer_name: Name of the analyzer that produced this result.
        result_type: Type of analysis performed.
        data: The analysis data (structure depends on analyzer).
        summary: Human-readable summary of findings.
        confidence: Confidence in the analysis results.
    """
    analyzer_name: str = ""
    result_type: str = ""
    data: Dict[str, Any] = field(default_factory=dict)
    summary: str = ""
    confidence: Confidence = Confidence.MEDIUM

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "analyzer_name": self.analyzer_name,
            "result_type": self.result_type,
            "data": self.data,
            "summary": self.summary,
            "confidence": self.confidence.value,
        }


@dataclass
class IntelReport:
    """A complete intelligence report.

    Attributes:
        title: Report title.
        target: The primary target that was investigated.
        items: List of intelligence items collected.
        analysis_results: List of analysis results.
        risk_score: Overall risk assessment.
        created_at: Report creation timestamp.
        metadata: Additional report metadata.
    """
    title: str = ""
    target: str = ""
    items: List[IntelItem] = field(default_factory=list)
    analysis_results: List[AnalysisResult] = field(default_factory=list)
    risk_score: Optional[RiskScore] = None
    created_at: float = field(default_factory=time.time)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def add_item(self, item: IntelItem) -> None:
        """Add an intelligence item to the report."""
        self.items.append(item)

    def add_analysis(self, result: AnalysisResult) -> None:
        """Add an analysis result to the report."""
        self.analysis_results.append(result)

    def to_dict(self) -> Dict[str, Any]:
        """Convert the entire report to a dictionary."""
        return {
            "title": self.title,
            "target": self.target,
            "created_at": self.created_at,
            "items": [item.to_dict() for item in self.items],
            "analysis_results": [ar.to_dict() for ar in self.analysis_results],
            "risk_score": self.risk_score.to_dict() if self.risk_score else None,
            "metadata": self.metadata,
            "stats": {
                "total_items": len(self.items),
                "item_types": self._count_item_types(),
                "total_analyses": len(self.analysis_results),
            },
        }

    def _count_item_types(self) -> Dict[str, int]:
        """Count items by type."""
        counts: Dict[str, int] = {}
        for item in self.items:
            t = item.intel_type.value
            counts[t] = counts.get(t, 0) + 1
        return counts

    def to_json(self, indent: int = 2) -> str:
        """Serialize the report to a JSON string."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IntelReport":
        """Create a report from a dictionary."""
        items = [IntelItem.from_dict(i) for i in data.get("items", [])]
        analyses = []
        for ar in data.get("analysis_results", []):
            ar_copy = ar.copy()
            if "confidence" in ar_copy and isinstance(ar_copy["confidence"], str):
                ar_copy["confidence"] = Confidence(ar_copy["confidence"])
            analyses.append(AnalysisResult(**ar_copy))
        risk = None
        if data.get("risk_score"):
            rs = data["risk_score"]
            risk = RiskScore(
                score=rs["score"],
                level=RiskLevel(rs["level"]),
                details=rs.get("details", ""),
                factors=rs.get("factors", []),
            )
        return cls(
            title=data.get("title", ""),
            target=data.get("target", ""),
            items=items,
            analysis_results=analyses,
            risk_score=risk,
            created_at=data.get("created_at", time.time()),
            metadata=data.get("metadata", {}),
        )

    @classmethod
    def from_json(cls, json_str: str) -> "IntelReport":
        """Deserialize a report from a JSON string."""
        return cls.from_dict(json.loads(json_str))

    @classmethod
    def from_json_file(cls, filepath: str) -> "IntelReport":
        """Load a report from a JSON file."""
        with open(filepath, "r", encoding="utf-8") as f:
            return cls.from_json(f.read())
