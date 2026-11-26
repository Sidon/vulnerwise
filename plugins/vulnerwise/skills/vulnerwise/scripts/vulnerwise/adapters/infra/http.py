"""HTTP transport on the standard library (``urllib``), and an offline variant.

The runtime has no third-party HTTP client: only HTTPS is allowed, every request
sends a ``vulnerwise/<version>`` User-Agent, and transient errors (429 and 5xx) are
retried with a short backoff. Every failure becomes a `NetworkError`, which the
cache layer turns into STALE or UNAVAILABLE.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any, Protocol

from vulnerwise import __version__

USER_AGENT = f"vulnerwise/{__version__}"


class NetworkError(Exception):
    """A network failure, an HTTP error or a response that is not JSON.

    Sources catch it and report the failure instead of stopping the audit.
    """


class Transport(Protocol):
    """JSON over HTTPS, as the sources need it. Implementations raise `NetworkError`."""

    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> Any:
        """GET a URL and decode the JSON response."""
        ...

    def post_json(self, url: str, body: Any) -> Any:
        """POST a JSON body and decode the JSON response."""
        ...


class UrllibTransport:
    """`Transport` on ``urllib.request``.

    Args:
        timeout: Seconds per request.
        retries: Extra attempts after a 429 or 5xx answer; waits 2 s, 4 s...
        sleep: Waits between attempts (replaced in tests).
    """

    def __init__(
        self,
        timeout: float = 20.0,
        retries: int = 2,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._timeout = timeout
        self._retries = retries
        self._sleep = sleep

    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> Any:
        """GET a URL and decode the JSON response.

        Args:
            url: HTTPS URL.
            headers: Extra headers, e.g. an API key.

        Returns:
            The decoded JSON.

        Raises:
            NetworkError: Not HTTPS, unreachable, HTTP error after retries, or not JSON.
        """
        return self._send(self._request(url, headers))

    def post_json(self, url: str, body: Any) -> Any:
        """POST a JSON body and decode the JSON response.

        Raises:
            NetworkError: As for `get_json`.
        """
        data = json.dumps(body).encode()
        return self._send(self._request(url, {"Content-Type": "application/json"}, data))

    @staticmethod
    def _request(
        url: str, extra: Mapping[str, str] | None, data: bytes | None = None
    ) -> urllib.request.Request:
        """Build a request; refuse anything but HTTPS."""
        if not url.startswith("https://"):
            raise NetworkError(f"only HTTPS is allowed: {url}")
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **(extra or {})}
        method = "POST" if data is not None else "GET"
        return urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310

    def _send(self, request: urllib.request.Request) -> Any:
        """Send with retries on 429/5xx and turn every failure into `NetworkError`."""
        for attempt in range(self._retries + 1):
            try:
                with urllib.request.urlopen(request, timeout=self._timeout) as resp:  # noqa: S310
                    return json.loads(resp.read())
            except urllib.error.HTTPError as exc:
                retryable = exc.code in (429, 500, 502, 503, 504)
                if retryable and attempt < self._retries:
                    self._sleep(2.0 * (attempt + 1))
                    continue
                raise NetworkError(f"HTTP {exc.code} from {request.full_url}") from exc
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                raise NetworkError(f"cannot reach {request.full_url}: {exc}") from exc
            except json.JSONDecodeError as exc:
                raise NetworkError(f"response is not JSON from {request.full_url}") from exc
        raise NetworkError(f"failed after {self._retries + 1} attempts: {request.full_url}")


class OfflineTransport:
    """Transport for ``--offline``: every request fails at once, without network access."""

    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> Any:
        """Raise `NetworkError` ("offline mode")."""
        raise NetworkError("offline mode")

    def post_json(self, url: str, body: Any) -> Any:
        """Raise `NetworkError` ("offline mode")."""
        raise NetworkError("offline mode")
