"""Social media intelligence collector.

Checks username existence across multiple social media platforms
by querying user profile pages and analyzing HTTP response codes.
"""

from typing import Any, Dict, List, Optional, Tuple

from .base import BaseCollector
from ..models import IntelItem, IntelType, Confidence
from ..utils.http import HTTPError


class SocialCollector(BaseCollector):
    """Collector for social media username intelligence.

    Checks whether a given username exists on various social media
    platforms by sending HTTP requests to user profile pages and
    inspecting the response status codes.
    """

    name = "social"
    description = "Social media intelligence collector"
    supported_types = ["social", "unknown"]

    # Platform definitions: (platform_name, url_template)
    PLATFORMS: List[Tuple[str, str]] = [
        ("GitHub", "https://github.com/{username}"),
        ("Twitter/X", "https://twitter.com/{username}"),
        ("Reddit", "https://www.reddit.com/user/{username}"),
        ("Instagram", "https://www.instagram.com/{username}/"),
        ("Medium", "https://medium.com/@{username}"),
        ("HackerNews", "https://news.ycombinator.com/user?id={username}"),
    ]

    # Status codes that indicate a profile exists
    EXISTS_CODES = {200}

    # Status codes that indicate the profile does not exist
    NOT_FOUND_CODES = {404, 410}

    # Request timeout in seconds
    REQUEST_TIMEOUT = 5

    def collect(self, target: str) -> List[IntelItem]:
        """Collect social media intelligence for a username.

        Args:
            target: Username to search for across platforms.

        Returns:
            List of IntelItem objects with platform check results.
        """
        self.clear_results()

        if not target or not target.strip():
            return self._results

        username = target.strip()

        for platform_name, url_template in self.PLATFORMS:
            self._check_platform(username, platform_name, url_template)

        return self._results

    def _check_platform(
        self, username: str, platform_name: str, url_template: str
    ) -> None:
        """Check if a username exists on a specific platform.

        Args:
            username: The username to check.
            platform_name: Human-readable platform name.
            url_template: URL template with {username} placeholder.
        """
        url = url_template.format(username=username)

        try:
            # Create a temporary HTTP client with shorter timeout
            client = self.http
            original_timeout = client.timeout
            client.timeout = self.REQUEST_TIMEOUT

            try:
                _, status_code = client.get(url)
            finally:
                client.timeout = original_timeout

            if status_code in self.EXISTS_CODES:
                exists = True
                confidence = Confidence.HIGH
            elif status_code in self.NOT_FOUND_CODES:
                exists = False
                confidence = Confidence.HIGH
            else:
                # Redirects (3xx) or other codes are inconclusive
                exists = None
                confidence = Confidence.LOW

            self._add_item(
                intel_type=IntelType.SOCIAL,
                value=username,
                source=platform_name,
                confidence=confidence,
                metadata={
                    "platform": platform_name,
                    "username": username,
                    "url": url,
                    "exists": exists,
                    "status_code": status_code,
                },
                tags=["social", platform_name.lower().replace("/", "_")],
            )

        except (HTTPError, OSError) as e:
            # Network errors: mark as unknown
            status_code = getattr(e, "status_code", 0)
            self._add_item(
                intel_type=IntelType.SOCIAL,
                value=username,
                source=platform_name,
                confidence=Confidence.LOW,
                metadata={
                    "platform": platform_name,
                    "username": username,
                    "url": url,
                    "exists": "unknown",
                    "status_code": status_code,
                    "error": str(e),
                },
                tags=["social", platform_name.lower().replace("/", "_"), "error"],
            )
