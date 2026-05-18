"""HTTP client utility based on urllib.

Provides a simple HTTP client with timeout, retry logic,
and custom User-Agent support using only the standard library.
"""

import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple


# Default User-Agent string
DEFAULT_USER_AGENT = (
    "IntelScope/1.0 (OSINT Intelligence Aggregation Engine; "
    "+https://github.com/intelscope)"
)

# Default timeout in seconds
DEFAULT_TIMEOUT = 15

# Default number of retries
DEFAULT_RETRIES = 2


class HTTPError(Exception):
    """Custom HTTP error with status code and body."""

    def __init__(self, status_code: int, message: str, body: str = ""):
        self.status_code = status_code
        self.message = message
        self.body = body
        super().__init__(f"HTTP {status_code}: {message}")


class HttpClient:
    """Lightweight HTTP client built on urllib.

    Features:
        - Configurable timeout and retries
        - Custom User-Agent
        - JSON response parsing
        - Error handling
    """

    def __init__(
        self,
        timeout: int = DEFAULT_TIMEOUT,
        retries: int = DEFAULT_RETRIES,
        user_agent: str = DEFAULT_USER_AGENT,
        headers: Optional[Dict[str, str]] = None,
    ):
        """Initialize the HTTP client.

        Args:
            timeout: Request timeout in seconds.
            retries: Number of retry attempts on failure.
            user_agent: User-Agent header value.
            headers: Additional default headers.
        """
        self.timeout = timeout
        self.retries = retries
        self.user_agent = user_agent
        self.default_headers = headers or {}

    def _build_headers(self, extra_headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Build request headers by merging defaults with extras."""
        headers = {"User-Agent": self.user_agent}
        headers.update(self.default_headers)
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _make_request(
        self,
        url: str,
        method: str = "GET",
        data: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[bytes, int]:
        """Make an HTTP request with retry logic.

        Args:
            url: The URL to request.
            method: HTTP method (GET, POST, etc.).
            data: Request body as bytes.
            headers: Additional request headers.

        Returns:
            Tuple of (response_body, status_code).

        Raises:
            HTTPError: On HTTP error responses.
            urllib.error.URLError: On connection failures.
        """
        req_headers = self._build_headers(headers)
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method)

        last_error = None
        for attempt in range(self.retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    body = resp.read()
                    return body, resp.status
            except urllib.error.HTTPError as e:
                body = ""
                try:
                    body = e.read().decode("utf-8", errors="replace")
                except Exception:
                    pass
                if e.code >= 500 and attempt < self.retries:
                    last_error = e
                    continue
                raise HTTPError(e.code, str(e.reason), body)
            except (urllib.error.URLError, socket.timeout, OSError) as e:
                if attempt < self.retries:
                    last_error = e
                    continue
                raise

        # Should not reach here, but just in case
        if last_error:
            raise last_error
        raise HTTPError(0, "Unknown error")

    def get(
        self,
        url: str,
        params: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[bytes, int]:
        """Perform a GET request.

        Args:
            url: The URL to request.
            params: Query parameters to append.
            headers: Additional request headers.

        Returns:
            Tuple of (response_body, status_code).
        """
        if params:
            url_parts = list(urllib.parse.urlparse(url))
            existing_params = urllib.parse.parse_qs(url_parts[4])
            existing_params.update(params)
            url_parts[4] = urllib.parse.urlencode(existing_params, doseq=True)
            url = urllib.parse.urlunparse(url_parts)
        return self._make_request(url, method="GET", headers=headers)

    def post(
        self,
        url: str,
        data: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[bytes, int]:
        """Perform a POST request.

        Args:
            url: The URL to request.
            data: Form data to send.
            json_data: JSON data to send (sets Content-Type to application/json).
            headers: Additional request headers.

        Returns:
            Tuple of (response_body, status_code).
        """
        body: Optional[bytes] = None
        req_headers = headers or {}

        if json_data is not None:
            body = json.dumps(json_data).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        elif data is not None:
            body = urllib.parse.urlencode(data).encode("utf-8")
            req_headers["Content-Type"] = "application/x-www-form-urlencoded"

        return self._make_request(url, method="POST", data=body, headers=req_headers)

    def get_json(
        self,
        url: str,
        params: Optional[Dict[str, str]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Perform a GET request and parse JSON response.

        Args:
            url: The URL to request.
            params: Query parameters.
            headers: Additional request headers.

        Returns:
            Parsed JSON response as a dictionary.

        Raises:
            json.JSONDecodeError: If response is not valid JSON.
            HTTPError: On HTTP errors.
        """
        body, status = self.get(url, params=params, headers=headers)
        return json.loads(body.decode("utf-8"))

    def post_json(
        self,
        url: str,
        json_data: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        """Perform a POST request and parse JSON response.

        Args:
            url: The URL to request.
            json_data: JSON data to send.
            headers: Additional request headers.

        Returns:
            Parsed JSON response as a dictionary.
        """
        body, status = self.post(url, json_data=json_data, headers=headers)
        return json.loads(body.decode("utf-8"))

    def head(self, url: str, headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        """Perform a HEAD request and return response headers.

        Args:
            url: The URL to request.
            headers: Additional request headers.

        Returns:
            Dictionary of response headers.
        """
        req_headers = self._build_headers(headers)
        req = urllib.request.Request(url, headers=req_headers, method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return dict(resp.headers)
        except urllib.error.HTTPError as e:
            return dict(e.headers)
