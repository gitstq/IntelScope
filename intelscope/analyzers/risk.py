"""Risk assessment analyzer.

Evaluates intelligence items against a set of risk rules to produce
an overall risk score with contributing factors and recommendations.
"""

import ipaddress
import re
from typing import Any, Dict, List, Optional, Set

from ..models import IntelItem, IntelType, RiskLevel, RiskScore
from .base import BaseAnalyzer


# Precompiled patterns for performance
_PRIVATE_IP_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

_OPEN_REDIRECT_PATTERN = re.compile(
    r"(url=|redirect=|next=|return=|continue=|dest=|destination=|rurl=|redir=)",
    re.IGNORECASE,
)

_SUSPICIOUS_TLD_PATTERN = re.compile(
    r"\.(tk|ml|ga|cf|gq|xyz|top|work|click|link|info|online|site|club|icu)$",
    re.IGNORECASE,
)

_KNOWN_MALICIOUS_HASH_PREFIXES: Set[str] = set()


class RiskAnalyzer(BaseAnalyzer):
    """Analyzer that evaluates risk based on rule-based scoring.

    Applies a comprehensive set of risk rules to each intelligence
    item, computes individual and aggregate risk scores, identifies
    contributing risk factors, and generates actionable recommendations.
    """

    name: str = "risk"
    description: str = (
        "Evaluates intelligence items against risk rules and "
        "produces an overall risk score with factors and recommendations."
    )

    # Risk score weights for each rule category
    WEIGHT_CRITICAL = 30
    WEIGHT_HIGH = 20
    WEIGHT_MEDIUM = 10
    WEIGHT_LOW = 5

    def analyze(self, items: List[IntelItem]) -> Dict[str, Any]:
        """Analyze intelligence items for risk assessment.

        Applies risk rules to each item, computes an aggregate score,
        and generates recommendations based on identified risk factors.

        Args:
            items: List of IntelItem objects to analyze.

        Returns:
            Dictionary containing:
            - risk_score: A RiskScore object with aggregate assessment.
            - risk_factors: List of individual risk factor descriptions.
            - recommendations: List of actionable security recommendations.
        """
        if not items:
            risk_score = RiskScore(
                score=0,
                level=RiskLevel.INFO,
                details="No intelligence items to assess.",
            )
            return {
                "risk_score": risk_score,
                "risk_factors": [],
                "recommendations": [],
            }

        all_factors: List[Dict[str, Any]] = []
        for item in items:
            factors = self._evaluate_item(item)
            all_factors.extend(factors)

        risk_score = self._compute_aggregate_score(all_factors, len(items))
        recommendations = self._generate_recommendations(all_factors)

        return {
            "risk_score": risk_score,
            "risk_factors": [
                {
                    "description": f["description"],
                    "severity": f["severity"],
                    "item_value": f["item_value"],
                    "item_type": f["item_type"],
                    "score_impact": f["score_impact"],
                }
                for f in all_factors
            ],
            "recommendations": recommendations,
        }

    def _evaluate_item(self, item: IntelItem) -> List[Dict[str, Any]]:
        """Evaluate a single intelligence item against all risk rules.

        Args:
            item: The IntelItem to evaluate.

        Returns:
            List of risk factor dictionaries identified for this item.
        """
        factors: List[Dict[str, Any]] = []
        value = item.value
        intel_type = item.intel_type

        # Type-specific rules
        if intel_type == IntelType.IP:
            factors.extend(self._evaluate_ip(value, item))
        elif intel_type == IntelType.DOMAIN:
            factors.extend(self._evaluate_domain(value, item))
        elif intel_type == IntelType.URL:
            factors.extend(self._evaluate_url(value, item))
        elif intel_type == IntelType.HASH:
            factors.extend(self._evaluate_hash(value, item))
        elif intel_type == IntelType.EMAIL:
            factors.extend(self._evaluate_email(value, item))

        # Confidence-based risk adjustment
        if item.confidence.value == "unverified":
            factors.append({
                "description": f"Unverified intelligence: {value}",
                "severity": "low",
                "item_value": value,
                "item_type": intel_type.value,
                "score_impact": self.WEIGHT_LOW,
            })

        # Tag-based risk indicators
        malicious_tags = {"malicious", "phishing", "c2", "malware", "botnet"}
        item_tags = set(t.lower() for t in item.tags)
        risky_tags = item_tags & malicious_tags
        if risky_tags:
            factors.append({
                "description": (
                    f"Item tagged with risk indicators: "
                    f"{', '.join(sorted(risky_tags))}"
                ),
                "severity": "high",
                "item_value": value,
                "item_type": intel_type.value,
                "score_impact": self.WEIGHT_HIGH,
            })

        return factors

    def _evaluate_ip(
        self, value: str, item: IntelItem
    ) -> List[Dict[str, Any]]:
        """Evaluate an IP address for risk indicators.

        Args:
            value: The IP address string.
            item: The associated IntelItem.

        Returns:
            List of risk factors for this IP.
        """
        factors: List[Dict[str, Any]] = []

        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            factors.append({
                "description": f"Invalid IP address format: {value}",
                "severity": "medium",
                "item_value": value,
                "item_type": IntelType.IP.value,
                "score_impact": self.WEIGHT_MEDIUM,
            })
            return factors

        # Private/reserved IP - low risk
        if self._is_private_ip(ip):
            factors.append({
                "description": f"Private/reserved IP address: {value}",
                "severity": "low",
                "item_value": value,
                "item_type": IntelType.IP.value,
                "score_impact": self.WEIGHT_LOW,
            })
        else:
            # Public IP - medium risk baseline
            factors.append({
                "description": f"Public IP address: {value}",
                "severity": "medium",
                "item_value": value,
                "item_type": IntelType.IP.value,
                "score_impact": self.WEIGHT_MEDIUM,
            })

            # Check metadata for additional risk signals
            if item.metadata.get("is_tor_exit"):
                factors.append({
                    "description": f"Tor exit node detected: {value}",
                    "severity": "high",
                    "item_value": value,
                    "item_type": IntelType.IP.value,
                    "score_impact": self.WEIGHT_HIGH,
                })

            if item.metadata.get("is_proxy"):
                factors.append({
                    "description": f"Proxy/VPN IP detected: {value}",
                    "severity": "medium",
                    "item_value": value,
                    "item_type": IntelType.IP.value,
                    "score_impact": self.WEIGHT_MEDIUM,
                })

            if item.metadata.get("is_blacklisted"):
                factors.append({
                    "description": f"IP found on blacklist: {value}",
                    "severity": "critical",
                    "item_value": value,
                    "item_type": IntelType.IP.value,
                    "score_impact": self.WEIGHT_CRITICAL,
                })

        return factors

    def _evaluate_domain(
        self, value: str, item: IntelItem
    ) -> List[Dict[str, Any]]:
        """Evaluate a domain name for risk indicators.

        Args:
            value: The domain string.
            item: The associated IntelItem.

        Returns:
            List of risk factors for this domain.
        """
        factors: List[Dict[str, Any]] = []

        # Suspicious TLD
        if _SUSPICIOUS_TLD_PATTERN.search(value):
            factors.append({
                "description": f"Domain uses suspicious TLD: {value}",
                "severity": "high",
                "item_value": value,
                "item_type": IntelType.DOMAIN.value,
                "score_impact": self.WEIGHT_HIGH,
            })

        # No SPF record (from metadata)
        if item.metadata.get("has_spf") is False:
            factors.append({
                "description": f"Domain has no SPF record: {value}",
                "severity": "medium",
                "item_value": value,
                "item_type": IntelType.DOMAIN.value,
                "score_impact": self.WEIGHT_MEDIUM,
            })

        # Newly registered domain
        if item.metadata.get("is_newly_registered"):
            factors.append({
                "description": f"Newly registered domain: {value}",
                "severity": "high",
                "item_value": value,
                "item_type": IntelType.DOMAIN.value,
                "score_impact": self.WEIGHT_HIGH,
            })

        # Free email provider subdomain
        if item.metadata.get("is_disposable"):
            factors.append({
                "description": f"Disposable/temporary domain: {value}",
                "severity": "medium",
                "item_value": value,
                "item_type": IntelType.DOMAIN.value,
                "score_impact": self.WEIGHT_MEDIUM,
            })

        return factors

    def _evaluate_url(
        self, value: str, item: IntelItem
    ) -> List[Dict[str, Any]]:
        """Evaluate a URL for risk indicators.

        Args:
            value: The URL string.
            item: The associated IntelItem.

        Returns:
            List of risk factors for this URL.
        """
        factors: List[Dict[str, Any]] = []

        # Open redirect indicators
        if _OPEN_REDIRECT_PATTERN.search(value):
            factors.append({
                "description": f"URL contains open redirect parameters: {value}",
                "severity": "high",
                "item_value": value,
                "item_type": IntelType.URL.value,
                "score_impact": self.WEIGHT_HIGH,
            })

        # HTTP (not HTTPS)
        if value.lower().startswith("http://"):
            factors.append({
                "description": f"URL uses insecure HTTP: {value}",
                "severity": "low",
                "item_value": value,
                "item_type": IntelType.URL.value,
                "score_impact": self.WEIGHT_LOW,
            })

        # Suspicious TLD in URL
        if _SUSPICIOUS_TLD_PATTERN.search(value):
            factors.append({
                "description": f"URL uses suspicious TLD: {value}",
                "severity": "high",
                "item_value": value,
                "item_type": IntelType.URL.value,
                "score_impact": self.WEIGHT_HIGH,
            })

        # Known malicious URL from metadata
        if item.metadata.get("is_malicious_url"):
            factors.append({
                "description": f"URL flagged as malicious: {value}",
                "severity": "critical",
                "item_value": value,
                "item_type": IntelType.URL.value,
                "score_impact": self.WEIGHT_CRITICAL,
            })

        return factors

    def _evaluate_hash(
        self, value: str, item: IntelItem
    ) -> List[Dict[str, Any]]:
        """Evaluate a file hash for risk indicators.

        Args:
            value: The hash string.
            item: The associated IntelItem.

        Returns:
            List of risk factors for this hash.
        """
        factors: List[Dict[str, Any]] = []

        # Known malicious hash from metadata
        if item.metadata.get("is_malicious"):
            factors.append({
                "description": f"Known malicious file hash: {value}",
                "severity": "critical",
                "item_value": value,
                "item_type": IntelType.HASH.value,
                "score_impact": self.WEIGHT_CRITICAL,
            })
        else:
            # Unrecognized hash - medium risk baseline
            factors.append({
                "description": f"Unrecognized file hash: {value}",
                "severity": "medium",
                "item_value": value,
                "item_type": IntelType.HASH.value,
                "score_impact": self.WEIGHT_MEDIUM,
            })

        # Check for known malware family
        malware_family = item.metadata.get("malware_family")
        if malware_family:
            factors.append({
                "description": (
                    f"Hash associated with malware family: {malware_family}"
                ),
                "severity": "critical",
                "item_value": value,
                "item_type": IntelType.HASH.value,
                "score_impact": self.WEIGHT_CRITICAL,
            })

        return factors

    def _evaluate_email(
        self, value: str, item: IntelItem
    ) -> List[Dict[str, Any]]:
        """Evaluate an email address for risk indicators.

        Args:
            value: The email address string.
            item: The associated IntelItem.

        Returns:
            List of risk factors for this email.
        """
        factors: List[Dict[str, Any]] = []

        # Disposable email from metadata
        if item.metadata.get("is_disposable"):
            factors.append({
                "description": f"Disposable email address: {value}",
                "severity": "medium",
                "item_value": value,
                "item_type": IntelType.EMAIL.value,
                "score_impact": self.WEIGHT_MEDIUM,
            })

        # Email in breach database
        if item.metadata.get("in_breach"):
            factors.append({
                "description": f"Email found in data breach: {value}",
                "severity": "high",
                "item_value": value,
                "item_type": IntelType.EMAIL.value,
                "score_impact": self.WEIGHT_HIGH,
            })

        # Free email provider
        if item.metadata.get("is_free_provider"):
            factors.append({
                "description": f"Free email provider: {value}",
                "severity": "low",
                "item_value": value,
                "item_type": IntelType.EMAIL.value,
                "score_impact": self.WEIGHT_LOW,
            })

        return factors

    def _compute_aggregate_score(
        self, factors: List[Dict[str, Any]], item_count: int
    ) -> RiskScore:
        """Compute an aggregate risk score from all identified factors.

        The score is normalized to 0-100 based on the total impact
        of all factors relative to the number of items analyzed.

        Args:
            factors: List of all identified risk factor dictionaries.
            item_count: Total number of intelligence items analyzed.

        Returns:
            A RiskScore object with the computed assessment.
        """
        if not factors:
            return RiskScore(
                score=0,
                level=RiskLevel.INFO,
                details="No risk factors identified.",
            )

        total_impact = sum(f["score_impact"] for f in factors)

        # Normalize: divide by item count and cap at 100
        # Using a diminishing returns formula to prevent
        # a single item from dominating the score.
        raw_score = total_impact / max(item_count, 1)
        normalized_score = min(100, int(raw_score * 2.5))

        # Determine severity distribution for details
        severity_counts: Dict[str, int] = {}
        for f in factors:
            sev = f["severity"]
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        details_parts = []
        for severity in ("critical", "high", "medium", "low"):
            count = severity_counts.get(severity, 0)
            if count > 0:
                details_parts.append(f"{count} {severity}")

        details = "Risk factors: " + ", ".join(details_parts) + "."

        # Collect all factor descriptions for the RiskScore
        factor_descriptions = [f["description"] for f in factors]

        return RiskScore(
            score=normalized_score,
            details=details,
            factors=factor_descriptions,
        )

    def _generate_recommendations(
        self, factors: List[Dict[str, Any]]
    ) -> List[str]:
        """Generate actionable security recommendations.

        Args:
            factors: List of identified risk factor dictionaries.

        Returns:
            List of recommendation strings.
        """
        recommendations: List[str] = []
        seen: set = set()

        for factor in factors:
            desc = factor["description"]
            severity = factor["severity"]

            rec = self._factor_to_recommendation(desc, severity)
            if rec and rec not in seen:
                seen.add(rec)
                recommendations.append(rec)

        return recommendations

    @staticmethod
    def _factor_to_recommendation(
        description: str, severity: str
    ) -> Optional[str]:
        """Map a risk factor description to a recommendation.

        Args:
            description: The risk factor description string.
            severity: The severity level string.

        Returns:
            A recommendation string, or None if no specific
            recommendation applies.
        """
        desc_lower = description.lower()

        if "blacklist" in desc_lower or "malicious" in desc_lower:
            return (
                "Immediately block the identified malicious indicator "
                "at perimeter defenses and investigate related assets."
            )
        if "tor exit" in desc_lower:
            return (
                "Consider blocking or monitoring traffic from Tor exit "
                "nodes depending on your security policy."
            )
        if "open redirect" in desc_lower:
            return (
                "Review and sanitize URL redirect parameters to prevent "
                "open redirect vulnerabilities."
            )
        if "no spf" in desc_lower:
            return (
                "Configure SPF records for the domain to prevent "
                "email spoofing."
            )
        if "suspicious tld" in desc_lower:
            return (
                "Consider blocking or restricting access to suspicious TLDs "
                "and monitor related traffic."
            )
        if "insecure http" in desc_lower:
            return (
                "Enforce HTTPS for all communications and implement "
                "HSTS headers."
            )
        if "data breach" in desc_lower:
            return (
                "Notify affected users and enforce password resets for "
                "accounts associated with breached credentials."
            )
        if "proxy" in desc_lower or "vpn" in desc_lower:
            return (
                "Review proxy/VPN access policies and consider implementing "
                "geo-restriction rules."
            )
        if "disposable" in desc_lower:
            return (
                "Block disposable email/temporary domain registrations "
                "and require verified email addresses."
            )
        if "newly registered" in desc_lower:
            return (
                "Apply heightened monitoring to newly registered domains "
                "associated with your organization."
            )
        if "unverified" in desc_lower:
            return (
                "Corroborate unverified intelligence with additional sources "
                "before taking action."
            )

        if severity == "critical":
            return (
                "Investigate critical-risk indicators immediately and "
                "escalate to the security operations team."
            )
        if severity == "high":
            return (
                "Prioritize investigation of high-risk indicators and "
                "consider temporary containment measures."
            )

        return None

    @staticmethod
    def _is_private_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Check if an IP address is private or reserved.

        Args:
            ip: An IPv4Address or IPv6Address object.

        Returns:
            True if the IP is private or reserved, False otherwise.
        """
        for network in _PRIVATE_IP_RANGES:
            if ip in network:
                return True
        return False
