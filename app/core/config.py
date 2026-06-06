import os
from pydantic import BaseSettings, Field, validator

class Settings(BaseSettings):
    DEBUG: bool = False
    # Core secret for JWT and session signing
    SECRET_KEY: str = Field(default="123456789", env="SECRET_KEY")
    SESSION_SECRET: str = Field(default="123456789", env="SESSION_SECRET")
    JWT_ALGO: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    SESSION_TIMEOUT: int = 1800  # seconds (30 minutes)
    SECURE_COOKIES: bool = True  # set to True when served over HTTPS (domain provided)
    DOMAIN: str = Field(default="", env="DOMAIN")  # optional custom domain
    DATABASE_URL: str = Field(default="postgresql+psycopg2://postgres:postgres@db:5432/autospareparts", env="DATABASE_URL")
    # Email settings – using console fallback when no SMTP credentials
    SMTP_SERVER: str = Field(default="", env="SMTP_SERVER")
    SMTP_PORT: int = Field(default=0, env="SMTP_PORT")
    SMTP_USER: str = Field(default="", env="SMTP_USER")
    SMTP_PASSWORD: str = Field(default="", env="SMTP_PASSWORD")
    ADMIN_EMAIL: str = Field(default="kechajefferson@gmail.com", env="ADMIN_EMAIL")
    ADMIN_PASSWORD: str = Field(default="AdminPass123", env="ADMIN_PASSWORD")
    RATE_LIMIT: str = Field(default="5/minute", env="RATE_LIMIT")

    @validator("SECRET_KEY", "SESSION_SECRET")
    def secret_not_empty(cls, v, field):
        if not v:
            raise ValueError(f"{field.name} must not be empty")
        return v

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"

settings = Settings()
