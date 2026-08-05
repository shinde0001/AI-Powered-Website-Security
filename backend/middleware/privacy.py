"""Privacy and security middleware — protects the dashboard itself."""

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response


class PrivacySecurityMiddleware(BaseHTTPMiddleware):
    """Adds security headers to every response and enforces request limits."""

    async def dispatch(self, request: Request, call_next) -> Response:
        # Block oversized request bodies (4KB max)
        content_length = request.headers.get("content-length")
        if content_length and int(content_length) > 4096:
            return Response(
                content='{"error": "Request too large", "detail": "Max body size is 4KB."}',
                status_code=413,
                media_type="application/json",
            )

        response = await call_next(request)

        # Security headers on every response
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "0"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), payment=()"
        )
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "frame-ancestors 'none';"
        )

        return response
