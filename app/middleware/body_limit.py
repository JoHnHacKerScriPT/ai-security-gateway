"""Request body size cap (Denial-of-Wallet / memory-exhaustion protection).

A pure ASGI middleware rather than a BaseHTTPMiddleware, because it has to
control `receive` itself: checking only the Content-Length header would let a
chunked request (no Content-Length) stream an unbounded body.

The body is read here, chunk by chunk, and refused with 413 as soon as it
crosses `max_bytes`; otherwise the buffered body (at most `max_bytes`) is
replayed to the app. Buffering keeps the decision in one place instead of
depending on how an exception raised mid-read travels through the framework.
"""
from __future__ import annotations

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


def _too_large_response(max_bytes: int) -> JSONResponse:
    return JSONResponse(
        status_code=413,
        content={"error": "request_too_large", "message": f"Request body exceeds {max_bytes} bytes."},
    )


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for name, value in scope["headers"]:
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    declared = self.max_bytes + 1
                if declared > self.max_bytes:
                    await _too_large_response(self.max_bytes)(scope, receive, send)
                    return

        chunks: list[bytes] = []
        received = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            body = message.get("body", b"")
            received += len(body)
            if received > self.max_bytes:
                await _too_large_response(self.max_bytes)(scope, receive, send)
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay_receive() -> Message:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()  # afterwards: wait for http.disconnect as usual

        await self.app(scope, replay_receive, send)
