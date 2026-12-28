"""Centralized configuration loaded from environment variables / .env file.

Security note: secrets (API keys, SECRET_KEY) are read strictly on the backend
and never returned to frontend clients.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


def _resolve_path(raw: str | None, default_rel: str) -> Path:
    value = (raw or default_rel).strip()
    p = Path(value)
    if not p.is_absolute():
        p = PROJECT_ROOT / p
    return p.resolve()


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_int(raw: str | None, default: int, minimum: int = 1) -> int:
    try:
        val = int((raw or "").strip())
        return max(minimum, val)
    except (ValueError, TypeError):
        return default


class Config:
    APP_NAME = "AI-Powered Memory Forensics & Threat Detection System"
    APP_SHORT_NAME = "MemForensics SOC"
    APP_VERSION = "1.0.0"

    FLASK_HOST = os.getenv("FLASK_HOST", "127.0.0.1").strip() or "127.0.0.1"
    FLASK_PORT = _parse_int(os.getenv("FLASK_PORT"), 5000, minimum=1)
    FLASK_DEBUG = _parse_bool(os.getenv("FLASK_DEBUG"), False)

    # Generate an ephemeral CSPRNG secret if none is set in env
    SECRET_KEY = os.getenv("SECRET_KEY", "").strip() or secrets.token_hex(32)

    # Upload security settings
    ALLOWED_EXTENSIONS = frozenset({".raw", ".mem", ".dmp"})
    MAX_UPLOAD_SIZE_MB = _parse_int(os.getenv("MAX_UPLOAD_SIZE_MB"), 512, minimum=1)
    MAX_CONTENT_LENGTH = MAX_UPLOAD_SIZE_MB * 1024 * 1024
    # Streaming hash/copy chunk size (4 MiB)
    STREAM_CHUNK_SIZE = 4 * 1024 * 1024

    # Storage directories
    DATABASE_PATH = _resolve_path(os.getenv("DATABASE_PATH"), "database/forensics.db")
    UPLOADS_DIR = _resolve_path(os.getenv("UPLOADS_DIR"), "uploads")
    REPORTS_DIR = _resolve_path(os.getenv("REPORTS_DIR"), "reports")
    FRONTEND_DIR = (PROJECT_ROOT / "frontend").resolve()

    # Volatility 3 settings
    VOLATILITY_PATH = os.getenv("VOLATILITY_PATH", "").strip()
    VOLATILITY_TIMEOUT_SECONDS = _parse_int(
        os.getenv("VOLATILITY_TIMEOUT_SECONDS"), 180, minimum=15
    )
    VOLATILITY_SYMBOL_DIRS = [
        s.strip()
        for s in os.getenv("VOLATILITY_SYMBOL_DIRS", "").split(os.pathsep)
        if s.strip()
    ]

    # Modular AI settings (never exposed to frontend)
    AI_PROVIDER = (os.getenv("AI_PROVIDER", "none") or "none").strip().lower()
    OPENAI_API_KEY = (os.getenv("OPENAI_API_KEY") or "").strip()
    OPENAI_MODEL = (os.getenv("OPENAI_MODEL") or "gpt-4o-mini").strip()
    OPENAI_BASE_URL = (
        os.getenv("OPENAI_BASE_URL") or "https://api.openai.com/v1"
    ).strip().rstrip("/")

    GEMINI_API_KEY = (os.getenv("GEMINI_API_KEY") or "").strip()
    GEMINI_MODEL = (os.getenv("GEMINI_MODEL") or "gemini-2.0-flash").strip()

    AI_TIMEOUT_SECONDS = _parse_int(os.getenv("AI_TIMEOUT_SECONDS"), 30, minimum=5)

    ALLOWED_ORIGINS = [
        o.strip()
        for o in os.getenv("ALLOWED_ORIGINS", "").split(",")
        if o.strip()
    ]

    @classmethod
    def ensure_directories(cls) -> None:
        cls.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        cls.UPLOADS_DIR.mkdir(parents=True, exist_ok=True)
        cls.REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    @classmethod
    def public_ai_status(cls) -> dict:
        """Return non-secret status metadata about the AI analysis engine."""
        if cls.AI_PROVIDER == "openai" and cls.OPENAI_API_KEY:
            return {
                "configured": True,
                "provider": "openai",
                "engine_label": f"External AI ({cls.OPENAI_MODEL})",
                "model": cls.OPENAI_MODEL,
                "mode": "external_ai",
                "fallback_note": "If the external API fails or times out, rule-based explanations are used and labeled clearly.",
            }
        if cls.AI_PROVIDER == "gemini" and cls.GEMINI_API_KEY:
            return {
                "configured": True,
                "provider": "gemini",
                "engine_label": f"External AI ({cls.GEMINI_MODEL})",
                "model": cls.GEMINI_MODEL,
                "mode": "external_ai",
                "fallback_note": "If the external API fails or times out, rule-based explanations are used and labeled clearly.",
            }
        reason = "No external AI API provider configured (AI_PROVIDER=none)."
        if cls.AI_PROVIDER == "openai" and not cls.OPENAI_API_KEY:
            reason = "AI_PROVIDER is 'openai' but OPENAI_API_KEY is empty in backend .env."
        elif cls.AI_PROVIDER == "gemini" and not cls.GEMINI_API_KEY:
            reason = "AI_PROVIDER is 'gemini' but GEMINI_API_KEY is empty in backend .env."
        elif cls.AI_PROVIDER not in {"none", "openai", "gemini"}:
            reason = f"Unsupported AI_PROVIDER '{cls.AI_PROVIDER}'. Using rule-based engine."

        return {
            "configured": False,
            "provider": "rule_based",
            "engine_label": "Rule-Based Explanation Engine (No External AI Configured)",
            "model": "deterministic-rules-v1",
            "mode": "rule_based",
            "reason": reason,
            "fallback_note": "Explanations are generated deterministically from forensic evidence and detection rules — not by an LLM.",
        }
