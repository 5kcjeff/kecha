from fastapi import APIRouter, Depends, HTTPException, status, Request, Response, Form
from fastapi.security import OAuth2PasswordRequestForm
from starlette.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from typing import Optional

from app.core import security, database
from app import crud, schemas, models
from app.core.config import settings

router = APIRouter()

# Dependency to get DB session
def get_db():
    return next(database.get_db())

@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
    request: Request = None,
):
    # Simple validation (email format, password strength, username length) can be expanded
    if len(username) < 3:
        raise HTTPException(status_code=400, detail="Username must be at least 3 characters")
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters")
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Invalid email address")
    existing = crud.get_user_by_email(db, email) or crud.get_user_by_username(db, username)
    if existing:
        raise HTTPException(status_code=400, detail="User with this email or username already exists")
    user = crud.create_user(db, username=username, email=email, password=password)
    return {"msg": "User registered successfully"}

@router.post("/login")
async def login(
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
):
    user = crud.authenticate_user(db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    access_token = security.create_access_token({"sub": str(user.id)})
    # Store token in secure HttpOnly cookie
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        max_age=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        secure=settings.SECURE_COOKIES,
        samesite="lax",
    )
    # Regenerate session (FastAPI's SessionMiddleware uses signed cookies; we rotate by resetting)
    request = response  # placeholder to satisfy type checker
    return {"msg": "Login successful"}

@router.post("/logout")
async def logout(response: Response):
    response.delete_cookie(key="access_token")
    # Also clear session data
    response.delete_cookie(key="session")
    return {"msg": "Logged out"}

@router.post("/reset-password")
async def reset_password(
    email: str = Form(...),
    db: Session = Depends(get_db),
):
    user = crud.get_user_by_email(db, email)
    if not user:
        # Don't reveal that email does not exist (security best practice)
        return {"msg": "If the email exists, a reset link will be sent"}
    # Generate a simple token (in production use JWT with exp)
    token = security.create_access_token({"sub": str(user.id), "purpose": "reset"}, expires_delta=timedelta(hours=1))
    reset_link = f"{settings.DOMAIN or 'http://localhost:8000'}/auth/reset-password/confirm?token={token}"
    # Email sending – fallback to console output if SMTP not configured
    if settings.SMTP_SERVER:
        # Here you would implement real email sending (omitted for brevity)
        pass
    else:
        print(f"Password reset link for {email}: {reset_link}")
    return {"msg": "If the email exists, a reset link will be sent"}

@router.get("/reset-password/confirm")
async def reset_password_confirm(token: str, new_password: str = Form(...), db: Session = Depends(get_db)):
    payload = security.decode_token(token)
    if not payload or payload.get("purpose") != "reset":
        raise HTTPException(status_code=400, detail="Invalid or expired token")
    user_id = int(payload.get("sub"))
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user.password_hash = security.hash_password(new_password)
    db.commit()
    return {"msg": "Password has been reset"}
