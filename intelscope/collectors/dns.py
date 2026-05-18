"""DNS intelligence collector.

Queries DNS records (A, AAAA, MX, TXT, NS, CNAME) using
socket.getaddrinfo and subprocess calls to nslookup/dig.
"""

import socket
import subprocess
import re
from typing import Any, Dict, List, Optional

from .base import BaseCollector
from ..models import IntelItem, IntelType, Confidence
from ..utils.validators import Validators


class DNSCollector(BaseCollector):
    """Collector for DNS record intelligence.

    Supports querying A, AAAA, MX, TXT, NS, and CNAME records
    using system DNS resolution tools.
    """

    name = "dns"
    description = "DNS record intelligence collector"
    supported_types = ["domain", "ip", "url"]

    # DNS record types to query
    RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]

    def collect(self, target: str) -> List[IntelItem]:
        """Collect DNS records for a target.

        Args:
            target: Domain name, IP address, or URL.

        Returns:
            List of IntelItem objects with DNS intelligence.
        """
        self.clear_results()
        hostname = self._extract_hostname(target)

        if not hostname:
            return self._results

        # Query each record type
        for record_type in self.RECORD_TYPES:
            try:
                records = self._query_dns(hostname, record_type)
                if records:
                    self._add_item(
                        intel_type=IntelType.DNS,
                        value=f"{hostname} {record_type}",
                        source=f"dns:{record_type}",
                        confidence=Confidence.HIGH,
                        metadata={
                            "hostname": hostname,
                            "record_type": record_type,
                            "records": records,
                        },
                        tags=["dns", record_type.lower()],
                    )
            except Exception:
                # Continue with other record types on failure
                continue

        # Try reverse DNS if target is an IP
        if Validators.is_ip(target):
            self._reverse_dns(target)

        return self._results

    def _extract_hostname(self, target: str) -> Optional[str]:
        """Extract hostname from target string.

        Args:
            target: Domain, IP, or URL.

        Returns:
            Hostname string or None.
        """
        if Validators.is_ip(target):
            return None  # Will use reverse DNS separately

        if Validators.is_url(target):
            return Validators.extract_domain_from_url(target)

        if Validators.is_domain(target):
            return target

        # Try as-is (might be a hostname without TLD)
        return target if target else None

    def _query_dns(self, hostname: str, record_type: str) -> List[str]:
        """Query DNS records using system tools.

        Args:
            hostname: The hostname to query.
            record_type: DNS record type (A, AAAA, MX, etc.).

        Returns:
            List of record values.
        """
        records: List[str] = []

        # Use socket for A/AAAA records
        if record_type in ("A", "AAAA"):
            try:
                family = socket.AF_INET if record_type == "A" else socket.AF_INET6
                results = socket.getaddrinfo(hostname, None, family, socket.SOCK_STREAM)
                seen = set()
                for result in results:
                    addr = result[4][0]
                    if addr not in seen:
                        seen.add(addr)
                        records.append(addr)
            except socket.gaierror:
                pass

        # Use nslookup for other record types
        try:
            records.extend(self._nslookup(hostname, record_type))
        except Exception:
            pass

        return records

    def _nslookup(self, hostname: str, record_type: str) -> List[str]:
        """Query DNS using nslookup command.

        Args:
            hostname: The hostname to query.
            record_type: DNS record type.

        Returns:
            List of record values.
        """
        records: List[str] = []
        try:
            result = subprocess.run(
                ["nslookup", "-type=" + record_type, hostname],
                capture_output=True,
                text=True,
                timeout=10,
            )
            output = result.stdout + result.stderr

            # Parse nslookup output
            lines = output.strip().split("\n")
            for line in lines:
                line = line.strip()
                # Match record lines (format varies by platform)
                if record_type == "MX":
                    match = re.search(r"mail\s+exchanger\s*=\s*\d+\s+(.+)", line, re.IGNORECASE)
                    if match:
                        records.append(match.group(1).strip())
                elif record_type == "NS":
                    match = re.search(r"nameserver\s*=\s*(.+)", line, re.IGNORECASE)
                    if match:
                        records.append(match.group(1).strip())
                elif record_type == "TXT":
                    match = re.search(r'"(.+)"', line)
                    if match:
                        records.append(match.group(1))
                elif record_type == "CNAME":
                    match = re.search(r"canonical\s+name\s*=\s*(.+)", line, re.IGNORECASE)
                    if match:
                        records.append(match.group(1).strip())
                elif record_type in ("A", "AAAA"):
                    match = re.search(r"Address:\s*([\d.:a-fA-F]+)", line)
                    if match and not match.group(1).endswith("#"):
                        records.append(match.group(1))
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

        return records

    def _reverse_dns(self, ip: str) -> None:
        """Perform reverse DNS lookup for an IP address.

        Args:
            ip: IP address to look up.
        """
        try:
            hostname, _, _ = socket.gethostbyaddr(ip)
            if hostname:
                self._add_item(
                    intel_type=IntelType.DNS,
                    value=f"{ip} -> {hostname}",
                    source="dns:reverse",
                    confidence=Confidence.HIGH,
                    metadata={
                        "ip": ip,
                        "hostname": hostname,
                        "record_type": "PTR",
                    },
                    tags=["dns", "reverse", "ptr"],
                )
        except (socket.herror, socket.gaierror, OSError):
            pass
