"""FastAPI application entry point — Security Dashboard Backend."""

import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from api.routes import router
from config import FRONTEND_ORIGIN
from middleware.privacy import PrivacySecurityMiddleware
from middleware.rate_limiter import limiter

app = FastAPI(
    title="AI-Powered Website Security Dashboard",
    description="Defensive security scanner with AI-powered remediation guidance.",
    version="1.0.0",
    docs_url=None,  # Disable Swagger UI in production
    redoc_url=None,  # Disable ReDoc in production
)

# --- Middleware Stack (order matters: last added = first executed) ---

# 1. CORS — locked to frontend origin only
app.add_middleware(
    CORSMiddleware,
    allow_origins=[FRONTEND_ORIGIN],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-Client-Id"],
)

# 2. Security headers + request size limit
app.add_middleware(PrivacySecurityMiddleware)

# 3. Rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# --- Routes ---
app.include_router(router)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=os.getenv("RELOAD", "1") == "1")
