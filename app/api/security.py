"""HTTP security helpers: request body limit, login throttling, safe download headers."""

import json
import re
import time
from collections import deque
from collections.abc import Callable
from urllib.parse import quote

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Characters kept as they are in the ASCII fallback of a download file name
_UNSAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._ -]")


def content_disposition(filename: str) -> str:
    """Return an attachment Content-Disposition header that cannot be broken by the name.

    The ASCII fallback keeps only safe characters (no quote, semicolon or control
    character); the exact name goes in ``filename*`` (RFC 6266, RFC 5987).
    """
    fallback = _UNSAFE_FILENAME_CHARS.sub("_", filename).strip(" .") or "download"
    return f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(filename, safe='')}"


async def _send_error(send: Send, status: int, detail: str) -> None:
    """Send a JSON error response."""
    body = json.dumps({"detail": detail}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class BodySizeLimitMiddleware:
    """Refuse request bodies larger than a limit, whether announced or streamed.

    A Content-Length above the limit is refused before the body is read. A body sent
    without Content-Length (chunked) or longer than announced is counted while it is
    received, and the request ends with 413 as soon as it goes over the limit.
    """

    def __init__(
        self, app: ASGIApp, max_body_size: Callable[[], int], detail: Callable[[], str]
    ) -> None:
        self.app = app
        self.max_body_size = max_body_size
        self.detail = detail

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Apply the limit to an HTTP request."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = self.max_body_size()
        length = dict(scope["headers"]).get(b"content-length")
        if length is not None:
            try:
                announced = int(length)
            except ValueError:
                await _send_error(send, 400, "Invalid Content-Length")
                return
            if announced > limit:
                await _send_error(send, 413, self.detail())
                return

        received = 0
        exceeded = False
        replaced = False
        started = False

        async def limited_receive() -> Message:
            nonlocal received, exceeded
            if exceeded:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal replaced, started
            if replaced:
                return  # the body of the response replaced by the 413
            if message["type"] == "http.response.start":
                if exceeded:
                    # Whatever the application answered to the cut body, the client gets 413
                    replaced = True
                    await _send_error(send, 413, self.detail())
                    return
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, guarded_send)
        except Exception:
            if not exceeded or started:
                raise
            if not replaced:
                await _send_error(send, 413, self.detail())


class LoginThrottle:
    """Count the failed logins of each client and block it after too many in a window.

    The state is kept in the memory of the process: the image runs one API process.
    The number of tracked clients is bounded, so a flood of addresses cannot exhaust memory.
    """

    def __init__(self, max_failures: int, window: float, max_clients: int = 10_000) -> None:
        self.max_failures = max_failures
        self.window = window
        self.max_clients = max_clients
        self._failures: dict[str, deque[float]] = {}

    def _recent(self, client: str, now: float) -> deque[float]:
        """Drop the failures older than the window and return the remaining ones."""
        failures = self._failures.get(client, deque())
        while failures and now - failures[0] >= self.window:
            failures.popleft()
        if not failures:
            self._failures.pop(client, None)
        return failures

    def retry_after(self, client: str) -> int:
        """Seconds the client must wait before trying again, 0 when it is not blocked."""
        if self.max_failures <= 0:
            return 0
        now = time.monotonic()
        failures = self._recent(client, now)
        if len(failures) < self.max_failures:
            return 0
        return max(1, int(self.window - (now - failures[0])) + 1)

    def record_failure(self, client: str) -> None:
        """Count one failed login of the client."""
        if self.max_failures <= 0:
            return  # limit disabled: nothing to count
        now = time.monotonic()
        self._recent(client, now)
        if client not in self._failures and len(self._failures) >= self.max_clients:
            for key in list(self._failures):
                self._recent(key, now)
            if len(self._failures) >= self.max_clients:
                # Forget the client tracked for the longest time
                self._failures.pop(next(iter(self._failures)))
        self._failures.setdefault(client, deque()).append(now)

    def reset(self, client: str) -> None:
        """Forget the failures of a client after a successful login."""
        self._failures.pop(client, None)

    def clear(self) -> None:
        """Forget every client."""
        self._failures.clear()
