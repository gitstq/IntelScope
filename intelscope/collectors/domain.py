"""Domain intelligence collector.

Collects WHOIS information, DNS records, and performs
basic subdomain enumeration for domain names.
"""

import socket
import subprocess
import re
from typing import Any, Dict, List, Optional

from .base import BaseCollector
from ..models import IntelItem, IntelType, Confidence
from ..utils.validators import Validators


class DomainCollector(BaseCollector):
    """Collector for domain name intelligence.

    Collects WHOIS data, DNS records, and attempts subdomain
    enumeration using common prefix lists.
    """

    name = "domain"
    description = "Domain name intelligence collector"
    supported_types = ["domain", "url"]

    # Common subdomain prefixes for enumeration
    COMMON_SUBDOMAINS = [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop",
        "ns1", "ns2", "ns3", "dns", "dns1", "dns2", "mx", "mx1",
        "api", "dev", "staging", "test", "admin", "portal", "vpn",
        "remote", "blog", "forum", "shop", "store", "cdn", "static",
        "media", "images", "img", "assets", "app", "m", "mobile",
        "beta", "alpha", "demo", "sandbox", "docs", "wiki", "help",
        "support", "status", "monitor", "grafana", "jenkins", "ci",
        "git", "github", "gitlab", "bitbucket", "repo",
    ]

    # WHOIS server ports and common servers
    WHOIS_PORT = 43
    WHOIS_SERVERS = {
        "com": "whois.verisign-grs.com",
        "net": "whois.verisign-grs.com",
        "org": "whois.pir.org",
        "info": "whois.afilias.net",
        "io": "whois.nic.io",
        "cn": "whois.cnnic.cn",
        "uk": "whois.nic.uk",
        "de": "whois.denic.de",
        "ru": "whois.tcinet.ru",
        "jp": "whois.jprs.jp",
    }

    def collect(self, target: str) -> List[IntelItem]:
        """Collect intelligence for a domain name.

        Args:
            target: Domain name or URL.

        Returns:
            List of IntelItem objects with domain intelligence.
        """
        self.clear_results()
        domain = self._extract_domain(target)

        if not domain:
            return self._results

        # WHOIS lookup
        self._whois_lookup(domain)

        # DNS resolution
        self._resolve_domain(domain)

        # Subdomain enumeration
        self._enumerate_subdomains(domain)

        return self._results

    def _extract_domain(self, target: str) -> Optional[str]:
        """Extract domain from target.

        Args:
            target: Domain name or URL.

        Returns:
            Clean domain name or None.
        """
        if Validators.is_url(target):
            return Validators.extract_domain_from_url(target)
        if Validators.is_domain(target):
            return target
        return None

    def _whois_lookup(self, domain: str) -> None:
        """Perform WHOIS lookup for a domain.

        Args:
            domain: Domain name to look up.
        """
        tld = domain.split(".")[-1].lower()
        server = self.WHOIS_SERVERS.get(tld, "whois.iana.org")

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((server, self.WHOIS_PORT))
            sock.send((domain + "\r\n").encode("utf-8"))

            response = b""
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                response += data
            sock.close()

            whois_text = response.decode("utf-8", errors="replace")
            parsed = self._parse_whois(whois_text)

            self._add_item(
                intel_type=IntelType.DOMAIN,
                value=domain,
                source=f"whois://{server}",
                confidence=Confidence.HIGH,
                metadata=parsed,
                raw_data={"whois_raw": whois_text},
                tags=["domain", "whois"],
            )
        except (socket.timeout, socket.error, OSError) as e:
            self._add_item(
                intel_type=IntelType.DOMAIN,
                value=domain,
                source="whois",
                confidence=Confidence.LOW,
                metadata={"error": f"WHOIS lookup failed: {str(e)}"},
                tags=["domain", "whois", "error"],
            )

    def _parse_whois(self, text: str) -> Dict[str, str]:
        """Parse WHOIS response text into structured data.

        Args:
            text: Raw WHOIS response.

        Returns:
            Dictionary of parsed WHOIS fields.
        """
        result: Dict[str, str] = {}
        patterns = {
            "registrar": r"(?:Registrar|Sponsoring Registrar):\s*(.+)",
            "creation_date": r"(?:Creation Date|Created On|Registered On):\s*(.+)",
            "expiration_date": r"(?:Registry Expiry Date|Expiry Date|Expires On):\s*(.+)",
            "name_servers": r"(?:Name Server|nserver):\s*(.+)",
            "registrant": r"(?:Registrant(?: Organization)?|OrgName):\s*(.+)",
            "status": r"(?:Domain Status|Status):\s*(.+)",
            "dnssec": r"(?:DNSSEC|dnssec):\s*(.+)",
            "updated_date": r"(?:Updated Date|Last Updated On):\s*(.+)",
        }

        for field, pattern in patterns.items():
            matches = re.findall(pattern, text, re.IGNORECASE)
            if matches:
                if field == "name_servers":
                    result[field] = [m.strip().lower().rstrip(".") for m in matches]
                elif field == "status":
                    result[field] = [m.strip() for m in matches]
                else:
                    result[field] = matches[0].strip()

        return result

    def _resolve_domain(self, domain: str) -> None:
        """Resolve domain to IP addresses.

        Args:
            domain: Domain name to resolve.
        """
        try:
            results = socket.getaddrinfo(domain, None, socket.AF_INET, socket.SOCK_STREAM)
            ips = list(set(r[4][0] for r in results))

            if ips:
                self._add_item(
                    intel_type=IntelType.DOMAIN,
                    value=domain,
                    source="dns_resolution",
                    confidence=Confidence.HIGH,
                    metadata={
                        "ip_addresses": ips,
                        "count": len(ips),
                    },
                    tags=["domain", "dns", "resolution"],
                )
        except socket.gaierror:
            pass

    def _enumerate_subdomains(self, domain: str) -> None:
        """Enumerate common subdomains for a domain.

        Uses a list of common subdomain prefixes and attempts
        DNS resolution for each.

        Args:
            domain: Domain name to enumerate.
        """
        found_subdomains: List[str] = []

        for prefix in self.COMMON_SUBDOMAINS:
            subdomain = f"{prefix}.{domain}"
            try:
                socket.gethostbyname(subdomain)
                found_subdomains.append(subdomain)
            except socket.gaierror:
                continue

        if found_subdomains:
            self._add_item(
                intel_type=IntelType.DOMAIN,
                value=domain,
                source="subdomain_enum",
                confidence=Confidence.MEDIUM,
                metadata={
                    "subdomains": found_subdomains,
                    "count": len(found_subdomains),
                    "checked": len(self.COMMON_SUBDOMAINS),
                },
                tags=["domain", "subdomain", "enumeration"],
            )
