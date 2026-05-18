"""Input validation utilities for IntelScope.

Provides validation functions for various intelligence target types:
IP addresses, domains, URLs, email addresses, and hash values.
"""

import re
import socket
from typing import Optional, Tuple
from urllib.parse import urlparse


class ValidationError(Exception):
    """Raised when input validation fails."""

    def __init__(self, field: str, value: str, reason: str):
        self.field = field
        self.value = value
        self.reason = reason
        super().__init__(f"Validation failed for {field}='{value}': {reason}")


class Validators:
    """Static validation methods for intelligence target types."""

    # Regex patterns
    IPV4_PATTERN = re.compile(
        r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )
    IPV6_PATTERN = re.compile(
        r"^(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|"
        r"^::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}$|"
        r"^[0-9a-fA-F]{1,4}::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4}$|"
        r"^(?:[0-9a-fA-F]{1,4}:){1,2}:(?:[0-9a-fA-F]{1,4}:){0,4}[0-9a-fA-F]{1,4}$|"
        r"^(?:[0-9a-fA-F]{1,4}:){1,3}:(?:[0-9a-fA-F]{1,4}:){0,3}[0-9a-fA-F]{1,4}$|"
        r"^(?:[0-9a-fA-F]{1,4}:){1,4}:(?:[0-9a-fA-F]{1,4}:){0,2}[0-9a-fA-F]{1,4}$|"
        r"^(?:[0-9a-fA-F]{1,4}:){1,5}:(?:[0-9a-fA-F]{1,4}:)?[0-9a-fA-F]{1,4}$|"
        r"^(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}$"
    )
    DOMAIN_PATTERN = re.compile(
        r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,}$"
    )
    EMAIL_PATTERN = re.compile(
        r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
    )
    HASH_PATTERNS = {
        "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
        "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
        "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
        "sha512": re.compile(r"^[a-fA-F0-9]{128}$"),
    }
    URL_PATTERN = re.compile(
        r"^(https?|ftp)://[^\s/$.?#].[^\s]*$",
        re.IGNORECASE,
    )

    @staticmethod
    def is_ipv4(value: str) -> bool:
        """Check if a string is a valid IPv4 address.

        Args:
            value: String to validate.

        Returns:
            True if valid IPv4 address.
        """
        return bool(Validators.IPV4_PATTERN.match(value))

    @staticmethod
    def is_ipv6(value: str) -> bool:
        """Check if a string is a valid IPv6 address.

        Args:
            value: String to validate.

        Returns:
            True if valid IPv6 address.
        """
        return bool(Validators.IPV6_PATTERN.match(value))

    @staticmethod
    def is_ip(value: str) -> bool:
        """Check if a string is a valid IP address (v4 or v6).

        Args:
            value: String to validate.

        Returns:
            True if valid IP address.
        """
        return Validators.is_ipv4(value) or Validators.is_ipv6(value)

    @staticmethod
    def is_domain(value: str) -> bool:
        """Check if a string is a valid domain name.

        Args:
            value: String to validate.

        Returns:
            True if valid domain name.
        """
        if not value or len(value) > 253:
            return False
        return bool(Validators.DOMAIN_PATTERN.match(value))

    @staticmethod
    def is_url(value: str) -> bool:
        """Check if a string is a valid URL.

        Args:
            value: String to validate.

        Returns:
            True if valid URL.
        """
        if not Validators.URL_PATTERN.match(value):
            return False
        try:
            result = urlparse(value)
            return bool(result.scheme) and bool(result.netloc)
        except Exception:
            return False

    @staticmethod
    def is_email(value: str) -> bool:
        """Check if a string is a valid email address.

        Args:
            value: String to validate.

        Returns:
            True if valid email address.
        """
        return bool(Validators.EMAIL_PATTERN.match(value))

    @staticmethod
    def is_hash(value: str) -> Tuple[bool, Optional[str]]:
        """Check if a string is a valid hash value.

        Args:
            value: String to validate.

        Returns:
            Tuple of (is_valid, hash_type_or_None).
        """
        value = value.strip()
        for hash_type, pattern in Validators.HASH_PATTERNS.items():
            if pattern.match(value):
                return True, hash_type
        return False, None

    @staticmethod
    def is_cidr(value: str) -> bool:
        """Check if a string is a valid CIDR notation.

        Args:
            value: String to validate.

        Returns:
            True if valid CIDR notation.
        """
        if "/" not in value:
            return False
        parts = value.split("/")
        if len(parts) != 2:
            return False
        ip_part, mask_part = parts
        if not Validators.is_ip(ip_part):
            return False
        try:
            mask = int(mask_part)
            if Validators.is_ipv4(ip_part):
                return 0 <= mask <= 32
            else:
                return 0 <= mask <= 128
        except ValueError:
            return False

    @staticmethod
    def detect_target_type(value: str) -> str:
        """Automatically detect the type of an intelligence target.

        Detection priority: URL > Email > IP > Hash > Domain > Unknown

        Args:
            value: The target string to identify.

        Returns:
            String identifier: 'ip', 'domain', 'url', 'email', 'hash', or 'unknown'.
        """
        value = value.strip()

        # URL detection (must be before domain)
        if Validators.is_url(value):
            return "url"

        # Email detection
        if Validators.is_email(value):
            return "email"

        # IP detection
        if Validators.is_ip(value):
            return "ip"

        # CIDR detection
        if Validators.is_cidr(value):
            return "ip"

        # Hash detection
        is_hash, hash_type = Validators.is_hash(value)
        if is_hash:
            return "hash"

        # Domain detection
        if Validators.is_domain(value):
            return "domain"

        return "unknown"

    @staticmethod
    def validate_target(value: str) -> Tuple[str, bool]:
        """Validate a target and return its type.

        Args:
            value: The target string to validate.

        Returns:
            Tuple of (target_type, is_valid).
        """
        target_type = Validators.detect_target_type(value)
        return target_type, target_type != "unknown"

    @staticmethod
    def resolve_hostname(hostname: str) -> Optional[str]:
        """Resolve a hostname to an IP address.

        Args:
            hostname: The hostname to resolve.

        Returns:
            IP address string or None if resolution fails.
        """
        try:
            result = socket.gethostbyname(hostname)
            return result
        except socket.gaierror:
            return None

    @staticmethod
    def extract_domain_from_url(url: str) -> Optional[str]:
        """Extract the domain name from a URL.

        Args:
            url: The URL to extract from.

        Returns:
            Domain name or None.
        """
        try:
            parsed = urlparse(url)
            return parsed.netloc.split(":")[0] if parsed.netloc else None
        except Exception:
            return None

    @staticmethod
    def extract_domain_from_email(email: str) -> Optional[str]:
        """Extract the domain name from an email address.

        Args:
            email: The email address.

        Returns:
            Domain name or None.
        """
        if "@" in email:
            return email.split("@")[1]
        return None
