"""Hash value intelligence collector.

Queries hash reputation from VirusTotal free API (optional,
skips gracefully when no API key is configured).
"""

from typing import Any, Dict, List, Optional

from .base import BaseCollector
from ..models import IntelItem, IntelType, Confidence
from ..utils.http import HTTPError
from ..utils.validators import Validators


class HashCollector(BaseCollector):
    """Collector for hash value intelligence.

    Supports MD5, SHA1, SHA256, and SHA512 hash lookups.
    Uses VirusTotal API when an API key is available.
    """

    name = "hash"
    description = "Hash value intelligence collector"
    supported_types = ["hash"]

    # VirusTotal API endpoints
    VT_REPORT_URL = "https://www.virustotal.com/api/v3/files/{hash}"
    VT_SEARCH_URL = "https://www.virustotal.com/ui/search?query={hash}"

    def collect(self, target: str) -> List[IntelItem]:
        """Collect intelligence for a hash value.

        Args:
            target: Hash string (MD5, SHA1, SHA256, SHA512).

        Returns:
            List of IntelItem objects with hash intelligence.
        """
        self.clear_results()

        is_valid, hash_type = Validators.is_hash(target)
        if not is_valid:
            return self._results

        # Basic hash info
        self._add_item(
            intel_type=IntelType.HASH,
            value=target,
            source="local",
            confidence=Confidence.HIGH,
            metadata={
                "hash_type": hash_type,
                "hash_length": len(target),
            },
            tags=["hash", hash_type],
        )

        # Try VirusTotal API
        api_key = self.config.get("api.virustotal_api_key", "")
        if api_key:
            self._query_virustotal(target, api_key)
        else:
            self._add_item(
                intel_type=IntelType.HASH,
                value=target,
                source="virustotal",
                confidence=Confidence.UNVERIFIED,
                metadata={
                    "note": "VirusTotal API key not configured. "
                            "Set 'api.virustotal_api_key' in config to enable.",
                },
                tags=["hash", "virustotal", "skipped"],
            )

        return self._results

    def _query_virustotal(self, hash_value: str, api_key: str) -> None:
        """Query VirusTotal for hash reputation.

        Args:
            hash_value: The hash to look up.
            api_key: VirusTotal API key.
        """
        try:
            url = self.VT_REPORT_URL.format(hash=hash_value)
            headers = {"x-apikey": api_key}
            data = self.http.get_json(url, headers=headers)

            # Parse response
            attributes = data.get("data", {}).get("attributes", {})
            stats = attributes.get("last_analysis_stats", {})
            total_votes = attributes.get("total_votes", {})

            self._add_item(
                intel_type=IntelType.HASH,
                value=hash_value,
                source="virustotal",
                confidence=Confidence.HIGH,
                metadata={
                    "detection_ratio": f"{stats.get('malicious', 0)}/{sum(stats.values())}",
                    "malicious": stats.get("malicious", 0),
                    "suspicious": stats.get("suspicious", 0),
                    "harmless": stats.get("harmless", 0),
                    "undetected": stats.get("undetected", 0),
                    "total_votes": total_votes,
                    "type_description": attributes.get("type_description", ""),
                    "names": attributes.get("names", [])[:5],
                    "size": attributes.get("size", 0),
                },
                raw_data=data,
                tags=["hash", "virustotal", "reputation"],
            )
        except HTTPError as e:
            if e.status_code == 404:
                self._add_item(
                    intel_type=IntelType.HASH,
                    value=hash_value,
                    source="virustotal",
                    confidence=Confidence.MEDIUM,
                    metadata={"note": "Hash not found in VirusTotal database"},
                    tags=["hash", "virustotal", "not_found"],
                )
            else:
                self._add_item(
                    intel_type=IntelType.HASH,
                    value=hash_value,
                    source="virustotal",
                    confidence=Confidence.LOW,
                    metadata={"error": f"HTTP {e.status_code}: {e.message}"},
                    tags=["hash", "virustotal", "error"],
                )
        except (OSError, ValueError, KeyError) as e:
            self._add_item(
                intel_type=IntelType.HASH,
                value=hash_value,
                source="virustotal",
                confidence=Confidence.LOW,
                metadata={"error": str(e)},
                tags=["hash", "virustotal", "error"],
            )
