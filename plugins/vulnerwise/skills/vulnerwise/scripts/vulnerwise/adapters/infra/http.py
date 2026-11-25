"""HTTP transport using urllib (standard library) and an offline variant."""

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
    """Network failure, HTTP error or invalid response."""


class Transport(Protocol):
    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> Any: ...

    def post_json(self, url: str, body: Any) -> Any: ...


class UrllibTransport:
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
        return self._send(self._request(url, headers))

    def post_json(self, url: str, body: Any) -> Any:
        data = json.dumps(body).encode()
        return self._send(self._request(url, {"Content-Type": "application/json"}, data))

    @staticmethod
    def _request(
        url: str, extra: Mapping[str, str] | None, data: bytes | None = None
    ) -> urllib.request.Request:
        if not url.startswith("https://"):
            raise NetworkError(f"only HTTPS is allowed: {url}")
        headers = {"User-Agent": USER_AGENT, "Accept": "application/json", **(extra or {})}
        method = "POST" if data is not None else "GET"
        return urllib.request.Request(url, data=data, headers=headers, method=method)  # noqa: S310

    def _send(self, request: urllib.request.Request) -> Any:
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
    """Used with --offline: any network access fails immediately."""

    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> Any:
        raise NetworkError("offline mode")

    def post_json(self, url: str, body: Any) -> Any:
        raise NetworkError("offline mode")
