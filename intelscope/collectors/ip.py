"""IP address intelligence collector.

Gathers IP geolocation data using free APIs (ip-api.com),
performs reverse DNS lookups, and checks IP reputation.
"""

import socket
from typing import Any, Dict, List, Optional

from .base import BaseCollector
from ..models import IntelItem, IntelType, Confidence
from ..utils.http import HTTPError
from ..utils.validators import Validators


class IPCollector(BaseCollector):
    """Collector for IP address intelligence.

    Collects geolocation, reverse DNS, and basic reputation
    information for IP addresses using free APIs.
    """

    name = "ip"
    description = "IP address intelligence collector"
    supported_types = ["ip"]

    # Free IP geolocation API
    GEO_API_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,query"

    def collect(self, target: str) -> List[IntelItem]:
        """Collect intelligence for an IP address.

        Args:
            target: IP address (v4 or v6).

        Returns:
            List of IntelItem objects with IP intelligence.
        """
        self.clear_results()

        if not Validators.is_ip(target):
            return self._results

        # Geolocation lookup
        self._geolocate(target)

        # Reverse DNS lookup
        self._reverse_dns(target)

        # Check if it is a private/reserved IP
        self._check_ip_class(target)

        return self._results

    def _geolocate(self, ip: str) -> None:
        """Query IP geolocation using ip-api.com.

        Args:
            ip: IP address to geolocate.
        """
        try:
            url = self.GEO_API_URL.format(ip=ip)
            data = self.http.get_json(url)

            if data.get("status") == "success":
                self._add_item(
                    intel_type=IntelType.IP,
                    value=ip,
                    source="ip-api.com",
                    confidence=Confidence.MEDIUM,
                    metadata={
                        "country": data.get("country", ""),
                        "region": data.get("regionName", ""),
                        "city": data.get("city", ""),
                        "zip": data.get("zip", ""),
                        "latitude": data.get("lat"),
                        "longitude": data.get("lon"),
                        "timezone": data.get("timezone", ""),
                        "isp": data.get("isp", ""),
                        "org": data.get("org", ""),
                        "as": data.get("as", ""),
                    },
                    raw_data=data,
                    tags=["ip", "geolocation"],
                )
            else:
                self._add_item(
                    intel_type=IntelType.IP,
                    value=ip,
                    source="ip-api.com",
                    confidence=Confidence.LOW,
                    metadata={"error": data.get("message", "Unknown error")},
                    tags=["ip", "error"],
                )
        except (HTTPError, OSError, ValueError) as e:
            self._add_item(
                intel_type=IntelType.IP,
                value=ip,
                source="ip-api.com",
                confidence=Confidence.LOW,
                metadata={"error": str(e)},
                tags=["ip", "error"],
            )

    def _reverse_dns(self, ip: str) -> None:
        """Perform reverse DNS lookup.

        Args:
            ip: IP address to look up.
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if hostname:
                self._add_item(
                    intel_type=IntelType.IP,
                    value=f"{ip} -> {hostname}",
                    source="reverse_dns",
                    confidence=Confidence.HIGH,
                    metadata={
                        "ip": ip,
                        "hostname": hostname,
                    },
                    tags=["ip", "reverse_dns"],
                )
        except (socket.herror, socket.gaierror, OSError):
            pass

    def _check_ip_class(self, ip: str) -> None:
        """Check if the IP is private, reserved, or public.

        Args:
            ip: IP address to classify.
        """
        import ipaddress

        try:
            addr = ipaddress.ip_address(ip)
            categories = []

            if addr.is_private:
                categories.append("private")
            if addr.is_reserved:
                categories.append("reserved")
            if addr.is_loopback:
                categories.append("loopback")
            if addr.is_link_local:
                categories.append("link_local")
            if addr.is_multicast:
                categories.append("multicast")
            if not categories:
                categories.append("public")

            self._add_item(
                intel_type=IntelType.IP,
                value=ip,
                source="classification",
                confidence=Confidence.HIGH,
                metadata={
                    "categories": categories,
                    "version": "IPv4" if addr.version == 4 else "IPv6",
                    "is_private": addr.is_private,
                },
                tags=["ip", "classification"],
            )
        except ValueError:
            pass
