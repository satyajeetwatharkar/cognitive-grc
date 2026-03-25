"""
config.py - Centralized configuration management for the GRC Tool.
Loads environment variables and exposes them as typed settings.
"""

import os
from dotenv import load_dotenv

# Load .env file if present and override existing environment variables
load_dotenv(override=True)


class Settings:
    """Central settings object. Access via `from config import settings`."""

    # LLM
    GOOGLE_API_KEY: str = os.getenv("GOOGLE_API_KEY", "")
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

    # Tavily (Vendor OSINT)
    TAVILY_API_KEY: str = os.getenv("TAVILY_API_KEY", "")

    # Slack
    SLACK_WEBHOOK_URL: str = os.getenv("SLACK_WEBHOOK_URL", "")

    # AWS (moto mocks these for local dev)
    AWS_ACCESS_KEY_ID: str = os.getenv("AWS_ACCESS_KEY_ID", "testing")
    AWS_SECRET_ACCESS_KEY: str = os.getenv("AWS_SECRET_ACCESS_KEY", "testing")
    AWS_DEFAULT_REGION: str = os.getenv("AWS_DEFAULT_REGION", "us-east-1")

    # GitHub
    GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")

    # ChromaDB
    CHROMA_PERSIST_DIR: str = os.getenv("CHROMA_PERSIST_DIR", "./data/chroma_db")
    CHROMA_COLLECTION_NAME: str = "grc_framework_docs"

    # Directories
    DATA_DIR: str = "./data"
    POLICIES_DIR: str = "./data/policies"
    UPLOADS_DIR: str = "./data/uploads"

    # App
    APP_ENV: str = os.getenv("APP_ENV", "development")
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")


settings = Settings()
