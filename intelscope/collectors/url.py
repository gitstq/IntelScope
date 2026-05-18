"""URL intelligence collector.

Analyzes HTTP headers, follows redirect chains, and
attempts basic technology stack identification.
"""

import socket
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from .base import BaseCollector
from ..models import IntelItem, IntelType, Confidence
from ..utils.http import HTTPError
from ..utils.validators import Validators


class URLCollector(BaseCollector):
    """Collector for URL intelligence.

    Analyzes HTTP headers, tracks redirect chains, and identifies
    technology stack from server responses.
    """

    name = "url"
    description = "URL intelligence collector"
    supported_types = ["url"]

    # Technology fingerprint signatures
    TECH_SIGNATURES = {
        "server": {
            "nginx": "Nginx",
            "apache": "Apache HTTPD",
            "cloudflare": "Cloudflare",
            "amazon": "Amazon Web Services",
            "microsoft-iis": "Microsoft IIS",
            "openresty": "OpenResty",
            "caddy": "Caddy",
            "tomcat": "Apache Tomcat",
            "jetty": "Eclipse Jetty",
        },
        "x-powered-by": {
            "express": "Express.js",
            "php": "PHP",
            "asp.net": "ASP.NET",
            "next": "Next.js",
            "nuxt": "Nuxt.js",
            "ruby": "Ruby on Rails",
            "django": "Django",
            "flask": "Flask",
        },
        "x-frame-options": {
            "sameorigin": "X-Frame-Options: SameOrigin",
            "deny": "X-Frame-Options: Deny",
        },
    }

    def collect(self, target: str) -> List[IntelItem]:
        """Collect intelligence for a URL.

        Args:
            target: URL to analyze.

        Returns:
            List of IntelItem objects with URL intelligence.
        """
        self.clear_results()

        if not Validators.is_url(target):
            return self._results

        # Ensure URL has scheme
        if not target.startswith(("http://", "https://")):
            target = "https://" + target

        # Analyze HTTP headers
        self._analyze_headers(target)

        # Follow redirect chain
        self._follow_redirects(target)

        # Identify technology stack
        self._identify_tech(target)

        # Extract domain info
        domain = Validators.extract_domain_from_url(target)
        if domain:
            self._resolve_domain(domain)

        return self._results

    def _analyze_headers(self, url: str) -> None:
        """Analyze HTTP response headers.

        Args:
            url: URL to analyze.
        """
        try:
            headers = self.http.head(url)
            parsed_headers = self._parse_security_headers(headers)

            self._add_item(
                intel_type=IntelType.URL,
                value=url,
                source="http_headers",
                confidence=Confidence.HIGH,
                metadata={
                    "headers": dict(headers),
                    "security_analysis": parsed_headers,
                },
                tags=["url", "http", "headers"],
            )
        except (HTTPError, OSError, ValueError) as e:
            self._add_item(
                intel_type=IntelType.URL,
                value=url,
                source="http_headers",
                confidence=Confidence.LOW,
                metadata={"error": str(e)},
                tags=["url", "error"],
            )

    def _parse_security_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
        """Analyze security-related HTTP headers.

        Args:
            headers: HTTP response headers.

        Returns:
            Security analysis results.
        """
        analysis: Dict[str, Any] = {
            "security_headers": {},
            "missing_headers": [],
            "risks": [],
        }

        security_checks = {
            "strict-transport-security": "HSTS",
            "x-content-type-options": "X-Content-Type-Options",
            "x-frame-options": "X-Frame-Options",
            "x-xss-protection": "X-XSS-Protection",
            "content-security-policy": "Content-Security-Policy",
            "referrer-policy": "Referrer-Policy",
            "permissions-policy": "Permissions-Policy",
        }

        headers_lower = {k.lower(): v for k, v in headers.items()}

        for header, label in security_checks.items():
            if header in headers_lower:
                analysis["security_headers"][label] = headers_lower[header]
            else:
                analysis["missing_headers"].append(label)

        # Risk assessment
        if "strict-transport-security" not in headers_lower:
            analysis["risks"].append("Missing HSTS - site not enforcing HTTPS")
        if "x-frame-options" not in headers_lower:
            analysis["risks"].append("Missing X-Frame-Options - vulnerable to clickjacking")
        if "content-security-policy" not in headers_lower:
            analysis["risks"].append("Missing CSP - no Content-Security-Policy defined")

        analysis["risk_count"] = len(analysis["risks"])

        return analysis

    def _follow_redirects(self, url: str) -> None:
        """Follow and record the redirect chain.

        Args:
            url: Starting URL.
        """
        chain = [url]
        visited = {url}
        current = url

        for _ in range(10):  # Max 10 redirects
            try:
                body, status = self.http.get(current)
                # urllib follows redirects automatically, so we check
                # the final URL
                break
            except HTTPError as e:
                if e.status_code in (301, 302, 303, 307, 308):
                    location = None
                    # Try to get redirect location from error headers
                    break
                break
            except (OSError, ValueError):
                break

        # Use a simpler approach: just get the final URL after redirects
        try:
            req_headers = self.http._build_headers()
            req = __import__("urllib.request", fromlist=["Request"]).Request(
                url, headers=req_headers, method="HEAD"
            )
            import urllib.request
            opener = urllib.request.build_opener(urllib.request.HTTPRedirectHandler)
            response = opener.open(req, timeout=self.http.timeout)
            final_url = response.url
            if final_url != url:
                chain.append(final_url)
        except Exception:
            pass

        if len(chain) > 1:
            self._add_item(
                intel_type=IntelType.URL,
                value=url,
                source="redirect_chain",
                confidence=Confidence.HIGH,
                metadata={
                    "chain": chain,
                    "redirect_count": len(chain) - 1,
                    "final_url": chain[-1],
                },
                tags=["url", "redirect"],
            )

    def _identify_tech(self, url: str) -> None:
        """Identify technology stack from HTTP headers.

        Args:
            url: URL to analyze.
        """
        try:
            headers = self.http.head(url)
            detected_tech: List[str] = []

            headers_lower = {k.lower(): v.lower() for k, v in headers.items()}

            for header_name, signatures in self.TECH_SIGNATURES.items():
                header_value = headers_lower.get(header_name, "")
                for sig, tech_name in signatures.items():
                    if sig in header_value:
                        detected_tech.append(tech_name)

            if detected_tech:
                self._add_item(
                    intel_type=IntelType.URL,
                    value=url,
                    source="tech_detection",
                    confidence=Confidence.MEDIUM,
                    metadata={
                        "technologies": detected_tech,
                        "count": len(detected_tech),
                    },
                    tags=["url", "technology", "fingerprint"],
                )
        except (HTTPError, OSError):
            pass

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
                    intel_type=IntelType.URL,
                    value=domain,
                    source="dns_resolution",
                    confidence=Confidence.HIGH,
                    metadata={"ip_addresses": ips},
                    tags=["url", "dns"],
                )
        except socket.gaierror:
            pass
