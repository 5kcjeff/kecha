"""FastAPI application entry point"""

from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from app.core.config import settings
from app.routers import auth, api, forms, admin

app = FastAPI(title="autospareparts")

# Session middleware with secure cookie settings
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.SECRET_KEY,
    session_cookie="session",
    max_age=settings.SESSION_TIMEOUT,
    https_only=not settings.DEBUG,
    same_site="strict",
)

# Include routers
app.include_router(auth.router, prefix="/auth", tags=["auth"])
app.include_router(api.router, prefix="/api", tags=["api"])
app.include_router(forms.router, prefix="/forms", tags=["forms"])
app.include_router(admin.router, prefix="/admin", tags=["admin"])

# Root endpoint
@app.get("/", response_class="HTMLResponse")
async def root():
    return "<h1>Welcome to autospareparts</h1>"
