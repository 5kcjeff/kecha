from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from starlette.middleware.cors import CORSMiddleware

from app.core.config import settings
from app.routers import auth, api, forms, admin


def create_app() -> FastAPI:
    app = FastAPI(title="autospareparts", docs_url="/docs", redoc_url="/redoc")

    # Security headers
    @app.middleware("http")
    async def security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        return response

    # Session middleware
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.SECRET_KEY,
        max_age=1800,  # 30 minutes inactivity timeout
        same_site="lax",
        https_only=settings.SECURE_COOKIES,
    )

    # CORS (adjust origins as needed)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Include routers
    app.include_router(auth.router, prefix="/auth", tags=["auth"])
    app.include_router(api.router, prefix="/api", tags=["api"])
    app.include_router(forms.router, prefix="/forms", tags=["forms"])
    app.include_router(admin.router, prefix="/admin", tags=["admin"])

    return app

app = create_app()
